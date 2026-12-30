// SPDX-FileCopyrightText: 2026 Wisbendji Fimerlus <archledger236@gmail.com>
// SPDX-License-Identifier: GPL-3.0-or-later
//
// Overview: the machine's face-auth readiness card, grouped Plasma 6 status
// cards with inline TUI handoff buttons, and navigation rows for deeper
// read-only pages. Strictly read-only over Machine API contract 1 with one
// status query per view render and zero background polling.
pragma ComponentBehavior: Bound

import QtQuick
import QtQuick.Layouts
import QtQuick.Controls as Controls
import org.kde.kirigami as Kirigami
import org.kde.kcmutils as KCMUtils

import "labels.js" as L

KCMUtils.SimpleKCM {
    id: root

    property var versionDoc: null
    property var statusDoc: null
    property bool versionPending: false
    property bool statusPending: false
    property string versionFailure: ""
    property string statusFailure: ""
    property string launchFailure: ""

    readonly property bool pending: root.versionPending || root.statusPending
    // The module looks for the irlume command once; without it, asking
    // again cannot help.
    readonly property bool cliFound: kcm.irlumePath().length > 0
    // Top-down card width budget derived strictly from the page width so
    // nested wrapping checks never feed back into layout sizing.
    readonly property real cardMaxWidth: Kirigami.Units.gridUnit * 38
    readonly property real cardWidth: Math.min(root.cardMaxWidth,
        Math.max(Kirigami.Units.gridUnit * 14,
            root.width - root.leftPadding - root.rightPadding - Kirigami.Units.gridUnit * 2))
    readonly property bool contractOk: {
        if (root.versionDoc === null || root.versionDoc.ok !== true || root.versionDoc.contract_version !== 1) {
            return false;
        }
        const range = root.versionDoc.data && root.versionDoc.data.contract_versions;
        if (!range || typeof range !== "object") {
            return true;
        }
        const minOk = typeof range.min !== "number" || range.min <= 1;
        const maxOk = typeof range.max !== "number" || range.max >= 1;
        return minOk && maxOk;
    }
    readonly property var caps: root.contractOk && root.versionDoc.data
        ? L.list(root.versionDoc.data.capabilities) : []
    readonly property bool hasStatusCap: root.contractOk && root.caps.indexOf("status-json") >= 0
    readonly property bool initialLoading: root.statusDoc === null && root.pending
    // The status data when version/capability negotiation passed and status is usable, else null.
    readonly property var status: root.hasStatusCap && root.statusDoc !== null
        && root.statusDoc.ok === true && root.statusDoc.contract_version === 1
        && root.statusDoc.data ? root.statusDoc.data : null
    readonly property bool captureBlocked: !!root.status && !!root.status.camera
        && root.status.camera.capture_blocked === true
    readonly property bool daemonReady: !!root.status && root.status.daemon === "running"
    readonly property bool hasCameraRgb: !!root.status && !!root.status.camera
        && root.status.camera.known === true && root.status.camera.rgb === true
    readonly property bool hasIrPair: root.hasCameraRgb && root.status.camera.ir === true
    readonly property bool rgbOnly: root.hasCameraRgb && root.status.camera.ir !== true
    readonly property bool fpPresent: !!root.status && root.status.fingerprint_known === true
        && root.status.fingerprint === true
    readonly property bool fpAbsent: !!root.status && root.status.fingerprint_known === true
        && root.status.fingerprint === false
    readonly property bool tpmAbsent: !!root.status && !!root.status.recovery
        && root.status.recovery.known === true && root.status.recovery.tpm_present === false
    readonly property bool walletHardwareReady: root.hasIrPair || root.fpPresent

    // Sub-objects are guaranteed by the contract, but a short or malformed
    // document must degrade to "not determined" rows, never a TypeError.
    readonly property var daemonRow: {
        const d = root.status ? root.status.daemon : undefined;
        switch (d) {
        case "running":
            return {level: L.GOOD, value: "running", hint: "", badge: "Active"};
        case "starting":
            return {level: L.ATTENTION, value: "starting",
                    hint: "Loading its models; refresh in a few seconds.", badge: "Starting"};
        case "access-denied":
            return {level: L.PROBLEM, value: "this account cannot reach irlumed", hint: "", badge: "Denied"};
        case "unreachable":
            return {level: L.PROBLEM, value: "not reachable",
                    hint: "Face login is unavailable; the password still works.", badge: "Unavailable"};
        default:
            return {level: L.UNKNOWN, value: d === undefined ? "not determined" : String(d), hint: "", badge: ""};
        }
    }
    readonly property bool faceEnrolled: !!root.status && !!root.status.enrollment
        && root.status.enrollment.known === true && typeof root.status.enrollment.profiles === "number"
        && root.status.enrollment.profiles > 0
    // Confirmed zero compatible scans for the active recognizer (Contract 1
    // additive boolean; omitted when unknown/legacy/empty so unknown != 0).
    readonly property bool enrollmentIncompatible: root.faceEnrolled
        && root.status.enrollment.has_compatible_scans === false
    readonly property var enrollmentRow: {
        const e = (root.status && root.status.enrollment) || {};
        if (e.known !== true || typeof e.profiles !== "number") {
            return {level: L.UNKNOWN, value: "not determined", hint: ""};
        }
        if (e.profiles > 0) {
            const scans = typeof e.scans === "number" ? (", " + L.plural(e.scans, "scan", "scans")) : "";
            if (root.enrollmentIncompatible) {
                return {
                    level: root.status.face_disabled === true ? L.NEUTRAL : L.ATTENTION,
                    value: L.plural(e.profiles, "profile", "profiles") + scans
                        + " (none compatible with active recognizer)",
                    hint: "Stored profiles belong to another recognizer or backend. Enroll for the active recognizer or review backends in irlume."
                };
            }
            return {level: L.GOOD, value: L.plural(e.profiles, "profile", "profiles") + scans, hint: ""};
        }
        if (root.status.face_disabled === true) {
            return {level: L.NEUTRAL, value: "no face enrolled", hint: ""};
        }
        return {level: L.ATTENTION, value: "no face enrolled yet", hint: ""};
    }
    readonly property string enrollmentActionText: {
        if (!root.daemonReady || root.captureBlocked) {
            return "";
        }
        if (root.faceEnrolled) {
            return root.hasCameraRgb ? "Manage faces" : "Open irlume";
        }
        if (root.hasCameraRgb && root.status && root.status.face_disabled !== true
                && root.status.enrollment && root.status.enrollment.known === true) {
            return "Enroll face";
        }
        return "";
    }
    readonly property string enrollmentActionTarget: root.hasCameraRgb ? "faces" : "overview"
    readonly property bool keyringArmed: !!root.status && !!root.status.keyring
        && root.status.keyring.armed === true
    readonly property var keyringRow: {
        const k = (root.status && root.status.keyring) || {};
        const policy = k.policy ? ("Sealing: " + L.sealTier(k.policy)) : "";
        if (k.armed === true) {
            return {level: L.GOOD, value: "armed", hint: policy};
        }
        if (k.armed === false) {
            if (root.tpmAbsent) {
                return {
                    level: L.NEUTRAL,
                    value: "not armed",
                    hint: "No TPM is available on this host to seal wallet unlock."
                };
            }
            if (root.status && root.status.camera && root.status.camera.known === true
                    && !root.hasIrPair && root.fpAbsent) {
                return {
                    level: L.NEUTRAL,
                    value: "not armed",
                    hint: "Wallet unlock requires an RGB + IR camera pair or a fingerprint reader."
                };
            }
            return {level: L.NEUTRAL, value: "not armed", hint: ""};
        }
        return {level: L.UNKNOWN, value: "not determined", hint: ""};
    }
    readonly property string walletActionText: {
        if (!root.daemonReady) {
            return "";
        }
        if (root.keyringArmed) {
            return "Manage wallet unlock";
        }
        const k = root.status && root.status.keyring;
        if (!k || k.known !== true || k.armed !== false) {
            return "";
        }
        if (root.tpmAbsent || !root.walletHardwareReady) {
            return "";
        }
        return "Arm wallet unlock";
    }
    readonly property string walletActionTarget: root.walletHardwareReady ? "wallet" : "overview"
    readonly property bool passphraseSet: !!root.status && !!root.status.recovery
        && root.status.recovery.passphrase_set === true
    readonly property bool templateKeyMissing: !!root.status && root.status.templates === "encrypted"
        && !!root.status.recovery && root.status.recovery.key_present === false
    readonly property string recoverySetupState: {
        const s = root.status;
        if (!s || !s.recovery || s.recovery.known !== true) {
            return "unknown";
        }
        const r = s.recovery;
        if (r.recovery_setup_available === true) {
            return "yes";
        }
        if (r.recovery_setup_available === false) {
            return "no";
        }
        if (r.tpm_present === false) {
            return "no";
        }
        if (s.templates === "encrypted") {
            if (r.key_present === false) {
                return "no";
            }
            if (r.key_present === true) {
                return "yes";
            }
            return "unknown";
        }
        if (s.templates === "plaintext") {
            if (r.tpm_present === true) {
                if (s.enrollment && s.enrollment.known === true) {
                    return (s.enrollment.profiles || 0) > 0 ? "yes" : "no";
                }
                return "unknown";
            }
            return "unknown";
        }
        return "unknown";
    }
    readonly property var templatesRow: {
        const s = root.status || {};
        const r = s.recovery || {};
        switch (s.templates) {
        case "encrypted":
            if (r.key_present === false) {
                return {level: L.PROBLEM, value: "encrypted, key missing",
                        hint: r.passphrase_set === true
                              ? (r.tpm_present === false
                                  ? "The templates cannot be opened, and no TPM is available on this host to restore the sealed key."
                                  : "The templates cannot be opened. Run irlume recovery restore to recreate the key from the recovery passphrase.")
                              : (root.captureBlocked
                                  ? "The templates cannot be opened. Clear the camera capture block before re-enrolling."
                                  : "The templates cannot be opened. Enroll again to use face login.")};
            }
            return {level: L.GOOD, value: "encrypted", hint: ""};
        case "plaintext":
            if (r.tpm_present === false) {
                return {level: L.NEUTRAL, value: "not encrypted (no TPM found)",
                        hint: "irlume finds no TPM on this host to seal a template key."};
            }
            return {level: L.ATTENTION, value: "not encrypted yet", hint: ""};
        default:
            return {level: L.UNKNOWN,
                    value: s.templates === undefined || s.templates === "unknown" ? "not determined" : String(s.templates),
                    hint: ""};
        }
    }
    readonly property string templatesActionText: {
        if (!root.daemonReady || !root.templateKeyMissing) {
            return "";
        }
        if (root.passphraseSet) {
            return root.tpmAbsent ? "" : "Restore key";
        }
        if (root.captureBlocked || !root.hasCameraRgb) {
            return "";
        }
        return "Enroll again";
    }
    readonly property string templatesActionTarget: root.passphraseSet
        ? (root.hasCameraRgb ? "recovery" : "overview") : "faces"
    readonly property var recoveryRow: {
        const s = root.status || {};
        const r = s.recovery || {};
        if (r.passphrase_set === true) {
            if (root.templateKeyMissing) {
                if (r.tpm_present === false) {
                    return {
                        level: L.ATTENTION,
                        value: "set (no TPM found)",
                        hint: "A recovery backup exists, but no TPM is available on this host to restore the sealed template key."
                    };
                }
                return {level: L.GOOD, value: "set", hint: ""};
            }
            if (root.recoverySetupState === "no") {
                return {
                    level: L.NEUTRAL,
                    value: "set",
                    hint: r.tpm_present === false
                        ? "A recovery backup exists, but no TPM is available on this host to change the passphrase."
                        : "A recovery backup exists, but prerequisites to change the passphrase are not currently met."
                };
            }
            if (root.recoverySetupState === "unknown") {
                return {
                    level: L.GOOD,
                    value: "set",
                    hint: "Prerequisites to change the recovery passphrase could not be confirmed. Open irlume to check."
                };
            }
            return {level: L.GOOD, value: "set", hint: ""};
        }
        if (r.passphrase_set === false) {
            if (root.templateKeyMissing) {
                return {
                    level: L.NEUTRAL,
                    value: "not set",
                    hint: root.captureBlocked
                        ? "The sealed template key is missing; clear the camera capture block before re-enrolling and setting a recovery passphrase."
                        : "Enroll again before setting a recovery passphrase (the sealed template key is missing)."
                };
            }
            if (root.recoverySetupState === "yes") {
                return {level: L.ATTENTION, value: "not set", hint: ""};
            }
            if (root.recoverySetupState === "no") {
                if (r.tpm_present === false) {
                    return {
                        level: L.NEUTRAL,
                        value: "not available (no TPM)",
                        hint: "No TPM is available on this host to seal or back up a template key."
                    };
                }
                return {
                    level: L.NEUTRAL,
                    value: "not set",
                    hint: "Enroll a face first so a template key exists to back up."
                };
            }
            return {
                level: L.NEUTRAL,
                value: "not set",
                hint: "Recovery setup requires an encrypted template key or a TPM. Open irlume to check."
            };
        }
        return {level: L.UNKNOWN, value: "not determined", hint: ""};
    }
    readonly property string recoveryActionText: {
        if (!root.daemonReady) {
            return "";
        }
        if (root.templateKeyMissing) {
            return root.passphraseSet && !root.tpmAbsent ? "Restore recovery key" : "";
        }
        if (root.recoverySetupState === "yes") {
            return root.passphraseSet ? "Change recovery passphrase" : "Set recovery passphrase";
        }
        if (root.recoverySetupState === "unknown" && root.status && root.status.recovery
                && root.status.recovery.known === true) {
            return "Open recovery";
        }
        return "";
    }
    readonly property string recoveryActionTarget: root.hasCameraRgb ? "recovery" : "overview"
    readonly property var sensorsRow: {
        const s = root.status || {};
        const cam = s.camera || {};
        if (cam.capture_blocked === true) {
            return {
                level: L.PROBLEM,
                value: s.face_disabled === true
                    ? "capture blocked (face sign-in disabled)"
                    : "capture blocked",
                hint: "The daemon could not confirm a camera stream stopped and refuses further capture. Disconnect the camera if possible, keep your session open, and use your password. After checking that no sign-in is underway (see the troubleshooting guide for integrated cameras), inspect Diagnostics and restart irlumed."
            };
        }
        if (s.face_disabled === true) {
            return {level: L.NEUTRAL, value: "not used (the sign-in method is fingerprint only)", hint: ""};
        }
        if (cam.known === true) {
            if (cam.rgb === true && cam.ir === true) {
                return {level: L.GOOD, value: "RGB + IR (secure tier)", hint: ""};
            }
            if (cam.ir === true) {
                return {level: L.GOOD, value: "IR", hint: ""};
            }
            if (cam.rgb === true) {
                return {
                    level: L.ATTENTION,
                    value: "RGB only",
                    hint: "Standard tier without IR anti-spoofing: eligible live-session lock screens only, not login or wallet unlock."
                };
            }
            return {level: L.PROBLEM, value: "none classified", hint: ""};
        }
        const configured = cam.rgb === true && cam.ir === true ? "RGB + IR configured"
            : cam.ir === true ? "IR configured"
            : cam.rgb === true ? "RGB configured"
            : "none configured";
        const why = s.daemon === "starting" ? " (daemon still starting)"
            : s.daemon === "access-denied" ? " (daemon not reachable from this account)"
            : s.daemon === "unreachable" ? " (daemon not reachable)"
            : "";
        return {level: L.UNKNOWN, value: configured + ", not checked" + why, hint: ""};
    }
    readonly property string sensorsActionText: {
        if (!root.daemonReady || root.captureBlocked
                || (root.status && root.status.face_disabled === true)) {
            return "";
        }
        return "Choose cameras";
    }
    readonly property bool showFingerprintRow: {
        const s = root.status;
        if (!s) {
            return false;
        }
        // Hide the quiet "none found" row on face-enabled hosts without a reader,
        // while keeping it visible whenever a reader exists, is required, or is unknown.
        return s.fingerprint === true || s.fingerprint_known !== true
            || s.auth_method === "fingerprint" || s.face_disabled === true;
    }
    readonly property var fingerprintRow: {
        const s = root.status || {};
        if (s.fingerprint_known !== true) {
            return {level: L.UNKNOWN, value: "not determined"};
        }
        if (s.fingerprint === true) {
            return {level: L.GOOD, value: "found"};
        }
        return s.auth_method === "fingerprint" || s.face_disabled === true
            ? {level: L.ATTENTION, value: "none found (the sign-in method is fingerprint)"}
            : {level: L.NEUTRAL, value: "none found"};
    }

    // Derived solely from `statusDoc` (zero extra CLI subprocesses).
    readonly property var readiness: {
        const s = root.status;
        if (!s) {
            return {level: L.UNKNOWN, title: "", detail: "",
                    primaryText: "", primaryTarget: "", primaryNav: "",
                    secondaryText: "", secondaryTarget: "", secondaryNav: ""};
        }
        const hasDiag = root.caps.indexOf("doctor-json") >= 0;
        const hasLogin = root.caps.indexOf("login-status-json") >= 0;
        if (s.daemon === "unreachable" || s.daemon === "access-denied") {
            return {
                level: L.PROBLEM,
                title: s.daemon === "access-denied"
                    ? "This account cannot reach the irlume daemon"
                    : "The irlume daemon is not reachable",
                detail: s.daemon === "access-denied"
                    ? "This account was denied access to the daemon status socket; daemon health was not determined. Your password still works."
                    : "Face login is unavailable; your password still works.",
                primaryText: hasDiag ? "Inspect diagnostics" : "Open irlume",
                primaryTarget: hasDiag ? "" : "diagnostics",
                primaryNav: hasDiag ? "DiagnosticsPage.qml" : "",
                secondaryText: hasDiag ? "Open irlume" : "",
                secondaryTarget: hasDiag ? "diagnostics" : "",
                secondaryNav: ""
            };
        }
        if (s.daemon === "starting") {
            return {
                level: L.ATTENTION,
                title: "The irlume daemon is starting",
                detail: "Models are still loading. Refresh in a few seconds for full status.",
                primaryText: "Open irlume",
                primaryTarget: "overview",
                primaryNav: "",
                secondaryText: "",
                secondaryTarget: "",
                secondaryNav: ""
            };
        }
        if (root.captureBlocked) {
            let extra = "";
            if (s.face_disabled === true && root.fpPresent) {
                extra += " Fingerprint sign-in remains configured.";
            }
            if (root.templateKeyMissing) {
                extra += " The sealed template key is also missing.";
            }
            return {
                level: L.PROBLEM,
                title: "Camera capture is blocked",
                detail: "The daemon could not confirm a camera stream stopped and refuses further face capture. Disconnect the camera if possible, keep your session open, and use your password. After checking that no sign-in is underway (see the troubleshooting guide for integrated cameras), inspect diagnostics and restart irlumed." + extra,
                primaryText: hasDiag ? "Inspect diagnostics" : "Open irlume",
                primaryTarget: hasDiag ? "" : "diagnostics",
                primaryNav: hasDiag ? "DiagnosticsPage.qml" : "",
                secondaryText: hasDiag ? "Open irlume" : "",
                secondaryTarget: hasDiag ? "diagnostics" : "",
                secondaryNav: ""
            };
        }
        if (s.face_disabled === true) {
            if (root.fingerprintRow.level === L.UNKNOWN || root.daemonRow.level === L.UNKNOWN) {
                return {
                    level: L.UNKNOWN,
                    title: "Sign-in status could not be determined",
                    detail: "Some status details were not reported. Refresh or inspect diagnostics. Your password always remains available.",
                    primaryText: hasDiag ? "Inspect diagnostics" : "Open irlume",
                    primaryTarget: hasDiag ? "" : "overview",
                    primaryNav: hasDiag ? "DiagnosticsPage.qml" : "",
                    secondaryText: "",
                    secondaryTarget: "",
                    secondaryNav: ""
                };
            }
            if (root.fingerprintRow.level === L.ATTENTION) {
                return {
                    level: L.ATTENTION,
                    title: "Fingerprint sign-in needs a reader",
                    detail: "No fingerprint reader was found while the sign-in method is set to fingerprint only. Inspect diagnostics to check fprintd and reader status. Your password always remains available.",
                    primaryText: hasDiag ? "Inspect diagnostics" : "Open irlume",
                    primaryTarget: hasDiag ? "" : "diagnostics",
                    primaryNav: hasDiag ? "DiagnosticsPage.qml" : "",
                    secondaryText: hasDiag ? "Open irlume" : "",
                    secondaryTarget: hasDiag ? "diagnostics" : "",
                    secondaryNav: ""
                };
            }
            if (root.templateKeyMissing) {
                const canRestore = root.passphraseSet && !root.tpmAbsent;
                return {
                    level: L.PROBLEM,
                    title: "Stored face templates cannot be unlocked",
                    detail: canRestore
                        ? "Fingerprint sign-in is active, but the sealed face template key is missing. Restore it with your recovery passphrase or open preferences. Your password still works."
                        : (root.passphraseSet && root.tpmAbsent
                            ? "Fingerprint sign-in is active, but the sealed face template key is missing and no TPM is available on this host to restore it. Your password still works."
                            : "Fingerprint sign-in is active, but the sealed face template key is missing and no recovery passphrase is set. Open preferences or enroll again if you switch back to face login. Your password still works."),
                    primaryText: canRestore ? "Restore in irlume"
                        : (root.passphraseSet && root.tpmAbsent
                            ? (hasDiag ? "Inspect diagnostics" : "Open irlume")
                            : "Open preferences"),
                    primaryTarget: canRestore ? (root.hasCameraRgb ? "recovery" : "overview")
                        : (root.passphraseSet && root.tpmAbsent
                            ? (hasDiag ? "" : "diagnostics")
                            : "settings"),
                    primaryNav: root.passphraseSet && root.tpmAbsent && hasDiag ? "DiagnosticsPage.qml" : "",
                    secondaryText: !(root.passphraseSet && root.tpmAbsent) && hasDiag ? "Inspect diagnostics" : "",
                    secondaryTarget: "",
                    secondaryNav: !(root.passphraseSet && root.tpmAbsent) && hasDiag ? "DiagnosticsPage.qml" : ""
                };
            }
            return {
                level: L.GOOD,
                title: "Fingerprint sign-in configured",
                detail: "Face sensors are disabled by the active sign-in method. Check Login & apps to verify login wiring. Your password always remains available.",
                primaryText: "Open irlume",
                primaryTarget: "overview",
                primaryNav: "",
                secondaryText: "Login & apps",
                secondaryTarget: hasLogin ? "" : "login",
                secondaryNav: hasLogin ? "LoginPage.qml" : ""
            };
        }
        if (root.templateKeyMissing) {
            if (root.passphraseSet && !root.tpmAbsent) {
                return {
                    level: L.PROBLEM,
                    title: "Face templates cannot be unlocked",
                    detail: "The sealed template key is missing. Restore it with your recovery passphrase. Your password still works.",
                    primaryText: "Restore in irlume",
                    primaryTarget: root.hasCameraRgb ? "recovery" : "overview",
                    primaryNav: "",
                    secondaryText: hasDiag ? "Inspect diagnostics" : "",
                    secondaryTarget: "",
                    secondaryNav: hasDiag ? "DiagnosticsPage.qml" : ""
                };
            }
            if (root.passphraseSet && root.tpmAbsent) {
                return {
                    level: L.PROBLEM,
                    title: "Face templates cannot be unlocked",
                    detail: "The sealed template key is missing and no TPM is available on this host to restore it. Inspect diagnostics. Your password still works.",
                    primaryText: hasDiag ? "Inspect diagnostics" : "Open irlume",
                    primaryTarget: hasDiag ? "" : "diagnostics",
                    primaryNav: hasDiag ? "DiagnosticsPage.qml" : "",
                    secondaryText: hasDiag ? "Open irlume" : "",
                    secondaryTarget: hasDiag ? "diagnostics" : "",
                    secondaryNav: ""
                };
            }
            return {
                level: L.PROBLEM,
                title: "Face templates cannot be unlocked",
                detail: root.hasCameraRgb
                    ? "The sealed template key is missing and no recovery passphrase is set. Enroll again in irlume. Your password still works."
                    : "The sealed template key is missing and no recovery passphrase is set, and no RGB camera is currently available to re-enroll. Inspect diagnostics. Your password still works.",
                primaryText: root.hasCameraRgb ? "Enroll face"
                    : (hasDiag ? "Inspect diagnostics" : "Open irlume"),
                primaryTarget: root.hasCameraRgb ? "faces" : (hasDiag ? "" : "diagnostics"),
                primaryNav: !root.hasCameraRgb && hasDiag ? "DiagnosticsPage.qml" : "",
                secondaryText: root.hasCameraRgb && hasDiag ? "Inspect diagnostics" : "",
                secondaryTarget: "",
                secondaryNav: root.hasCameraRgb && hasDiag ? "DiagnosticsPage.qml" : ""
            };
        }
        if (root.sensorsRow.level === L.PROBLEM) {
            return {
                level: L.PROBLEM,
                title: "No supported face camera classified",
                detail: "Pick or inspect cameras in irlume. Your password still works.",
                primaryText: "Choose cameras",
                primaryTarget: "cameras",
                primaryNav: "",
                secondaryText: root.caps.indexOf("camera-census") >= 0 ? "Inspect cameras" : "",
                secondaryTarget: "",
                secondaryNav: root.caps.indexOf("camera-census") >= 0 ? "CamerasPage.qml" : ""
            };
        }
        if (root.enrollmentIncompatible) {
            return {
                level: L.ATTENTION,
                title: "Stored face profiles need compatible scans",
                detail: "Stored profiles exist, but none of their scans match the active recognizer. Enroll for the active recognizer or review backends in irlume. Your password always remains available.",
                primaryText: root.hasCameraRgb ? "Manage faces in irlume" : "Open irlume",
                primaryTarget: root.hasCameraRgb ? "faces" : "overview",
                primaryNav: "",
                secondaryText: hasDiag ? "Inspect diagnostics" : "",
                secondaryTarget: "",
                secondaryNav: hasDiag ? "DiagnosticsPage.qml" : ""
            };
        }
        if (root.enrollmentRow.level === L.ATTENTION && root.sensorsRow.level !== L.UNKNOWN) {
            if (!root.hasCameraRgb) {
                return {
                    level: L.ATTENTION,
                    title: "Face enrollment requires an RGB camera",
                    detail: "No face is enrolled yet, and no RGB camera is classified to capture enrollment scans. Inspect cameras or diagnostics in irlume. Your password always remains available.",
                    primaryText: hasDiag ? "Inspect diagnostics" : "Choose cameras",
                    primaryTarget: hasDiag ? "" : "cameras",
                    primaryNav: hasDiag ? "DiagnosticsPage.qml" : "",
                    secondaryText: hasDiag ? "Choose cameras" : "Open irlume",
                    secondaryTarget: hasDiag ? "cameras" : "overview",
                    secondaryNav: ""
                };
            }
            if (root.rgbOnly) {
                return {
                    level: L.ATTENTION,
                    title: "Enroll your face for lock-screen unlock",
                    detail: root.fpPresent
                        ? "RGB-only cameras support eligible live-session lock screens only, not login or wallet unlock (your fingerprint reader can handle sign-in and wallet unlock). Enroll your face in irlume, then wire your lock screen. Your password always remains available."
                        : "RGB-only cameras support eligible live-session lock screens only, not login or wallet unlock. Enroll your face in irlume, then wire your lock screen. Your password always remains available.",
                    primaryText: "Enroll face in irlume",
                    primaryTarget: "faces",
                    primaryNav: "",
                    secondaryText: "Open setup",
                    secondaryTarget: "overview",
                    secondaryNav: ""
                };
            }
            return {
                level: L.ATTENTION,
                title: "Finish setup: enroll your face",
                detail: "Enroll your face in irlume, then wire your login and lock screens. Your password always remains available.",
                primaryText: "Enroll face in irlume",
                primaryTarget: "faces",
                primaryNav: "",
                secondaryText: "Open setup",
                secondaryTarget: "overview",
                secondaryNav: ""
            };
        }
        if (root.daemonRow.level === L.UNKNOWN || root.enrollmentRow.level === L.UNKNOWN
                || root.sensorsRow.level === L.UNKNOWN || root.templatesRow.level === L.UNKNOWN
                || root.recoveryRow.level === L.UNKNOWN) {
            return {
                level: L.UNKNOWN,
                title: "Face authentication status is incomplete",
                detail: "Some status details could not be determined. Refresh or inspect diagnostics. Your password always remains available.",
                primaryText: hasDiag ? "Inspect diagnostics" : "Open irlume",
                primaryTarget: hasDiag ? "" : "overview",
                primaryNav: hasDiag ? "DiagnosticsPage.qml" : "",
                secondaryText: hasDiag ? "Open irlume" : "",
                secondaryTarget: hasDiag ? "overview" : "",
                secondaryNav: ""
            };
        }
        if (root.templatesRow.level === L.ATTENTION || root.recoveryRow.level === L.ATTENTION
                || root.sensorsRow.level === L.ATTENTION) {
            const detail = root.recoveryRow.level === L.ATTENTION
                ? "Set a recovery passphrase so templates stay recoverable after a TPM or firmware reset."
                : (root.sensorsRow.level === L.ATTENTION
                    ? ("Running on RGB only (standard tier without IR anti-spoofing): face unlock is limited to eligible live-session lock screens, not login or wallet unlock"
                        + (root.fpPresent ? " (fingerprint remains available for sign-in)" : "")
                        + ". Your password always remains available.")
                    : "Face templates are not encrypted yet. Open irlume to review encryption and recovery.");
            return {
                level: L.ATTENTION,
                title: "Face authentication needs attention",
                detail: detail,
                primaryText: root.recoveryRow.level === L.ATTENTION ? "Set recovery passphrase" : "Open irlume",
                primaryTarget: root.recoveryRow.level === L.ATTENTION
                    ? (root.hasCameraRgb ? "recovery" : "overview") : "overview",
                primaryNav: "",
                secondaryText: "Login & apps",
                secondaryTarget: hasLogin ? "" : "login",
                secondaryNav: hasLogin ? "LoginPage.qml" : ""
            };
        }
        return {
            level: L.GOOD,
            title: "Face sensors are ready",
            detail: root.sensorsRow.value + " active. Check Login & apps to verify login wiring. Your password always remains available.",
            primaryText: "Open irlume",
            primaryTarget: "overview",
            primaryNav: "",
            secondaryText: "Login & apps",
            secondaryTarget: hasLogin ? "" : "login",
            secondaryNav: hasLogin ? "LoginPage.qml" : ""
        };
    }

    readonly property bool hasDetailsCard: root.caps.indexOf("login-status-json") >= 0
        || root.caps.indexOf("camera-census") >= 0
        || root.caps.indexOf("doctor-json") >= 0

    function refresh() {
        root.versionFailure = "";
        root.statusFailure = "";
        root.versionPending = true;
        root.statusPending = false;
        kcm.request("version");
    }

    function launch(page) {
        root.launchFailure = "";
        kcm.launchTui(page, "overview");
    }

    Component.onCompleted: root.refresh()

    Connections {
        target: kcm

        function onDocumentReady(name, doc) {
            if (name === "version") {
                root.versionDoc = doc;
                root.versionFailure = "";
                if (root.hasStatusCap) {
                    root.statusPending = true;
                    root.versionPending = false;
                    kcm.request("status");
                } else {
                    root.statusDoc = null;
                    root.statusPending = false;
                    root.versionPending = false;
                    if (doc && doc.ok === true) {
                        root.statusFailure = root.contractOk
                            ? "the installed irlume does not advertise the status-json capability"
                            : "the installed irlume uses an incompatible Machine API contract version";
                    } else {
                        root.statusFailure = "";
                    }
                }
            } else if (name === "status") {
                if (!root.statusPending || !root.hasStatusCap) {
                    return;
                }
                root.statusDoc = doc;
                root.statusFailure = (doc && doc.ok === true && doc.contract_version !== 1)
                    ? "the status document uses an incompatible Machine API contract version"
                    : "";
                root.statusPending = false;
            }
        }
        function onRequestFailed(name, reason) {
            if (name === "version") {
                root.versionDoc = null;
                root.statusDoc = null;
                root.versionFailure = reason;
                root.versionPending = false;
                root.statusPending = false;
            } else if (name === "status") {
                if (!root.statusPending || !root.hasStatusCap) {
                    return;
                }
                root.statusDoc = null;
                root.statusFailure = reason;
                root.statusPending = false;
            }
        }
        function onLaunchFailed(origin, reason) {
            if (origin === "overview") {
                root.launchFailure = reason;
            }
        }
    }

    header: ColumnLayout {
        spacing: 0

        PageMessage {
            objectName: "statusMessage"
            action: "read the status"
            failure: root.statusFailure
            refusal: root.statusDoc
            pending: root.pending
            failureRetryable: root.cliFound
            onRetryRequested: root.refresh()
        }
        PageMessage {
            objectName: "versionMessage"
            action: "read the irlume version"
            failure: root.versionFailure
            refusal: root.versionDoc
            pending: root.pending
            failureRetryable: root.cliFound
            onRetryRequested: root.refresh()
        }
        PageMessage {
            objectName: "launchMessage"
            action: "open irlume"
            failure: root.launchFailure
            canRetry: false
        }
    }

    ColumnLayout {
        spacing: Kirigami.Units.largeSpacing
        Layout.fillWidth: true

        Kirigami.LoadingPlaceholder {
            objectName: "loading"
            Layout.alignment: Qt.AlignHCenter
            Layout.topMargin: Kirigami.Units.gridUnit * 4
            visible: root.initialLoading
            text: "Reading status…"
        }

        // Top Readiness Hero Card
        SectionCard {
            id: readinessCard
            objectName: "readinessCard"
            maxWidth: root.cardMaxWidth
            cardWidth: root.cardWidth
            tintLevel: root.readiness.level
            visible: root.status !== null && !root.initialLoading

            property string level: root.readiness.level

            Item {
                id: heroBody
                Layout.fillWidth: true
                implicitHeight: heroGrid.implicitHeight + 2 * (Kirigami.Units.largeSpacing + Kirigami.Units.smallSpacing)

                readonly property real heroInner: Math.max(Kirigami.Units.gridUnit * 12,
                    root.cardWidth - 2 * (Kirigami.Units.largeSpacing + Kirigami.Units.smallSpacing))
                readonly property real buttonsNeed:
                    (heroPrimary.visible ? heroPrimary.implicitWidth : 0)
                    + (heroSecondary.visible ? heroSecondary.implicitWidth + Kirigami.Units.smallSpacing : 0)
                readonly property bool heroWide: heroInner - buttonsNeed - Kirigami.Units.largeSpacing
                    >= Kirigami.Units.gridUnit * 14

                GridLayout {
                    id: heroGrid
                    anchors.left: parent.left
                    anchors.right: parent.right
                    anchors.top: parent.top
                    anchors.margins: Kirigami.Units.largeSpacing + Kirigami.Units.smallSpacing
                    columns: heroBody.heroWide ? 2 : 1
                    columnSpacing: Kirigami.Units.largeSpacing
                    rowSpacing: Kirigami.Units.largeSpacing

                    RowLayout {
                        Layout.fillWidth: true
                        Layout.minimumWidth: 0
                        spacing: Kirigami.Units.largeSpacing

                        Kirigami.Icon {
                            Layout.alignment: Qt.AlignTop
                            implicitWidth: Kirigami.Units.iconSizes.smallMedium
                            implicitHeight: Kirigami.Units.iconSizes.smallMedium
                            source: L.levelIcon(root.readiness.level)
                            Accessible.ignored: true
                        }

                        ColumnLayout {
                            Layout.fillWidth: true
                            Layout.minimumWidth: 0
                            spacing: Kirigami.Units.smallSpacing / 2

                            Controls.Label {
                                Layout.fillWidth: true
                                Layout.minimumWidth: 0
                                text: root.readiness.title
                                textFormat: Text.PlainText
                                font.weight: Font.DemiBold
                                wrapMode: Text.Wrap
                            }
                            SecondaryLabel {
                                Layout.fillWidth: true
                                Layout.minimumWidth: 0
                                text: root.readiness.detail
                                wrapMode: Text.Wrap
                            }
                        }
                    }

                    Flow {
                        Layout.alignment: heroBody.heroWide ? (Qt.AlignRight | Qt.AlignVCenter) : Qt.AlignLeft
                        Layout.fillWidth: !heroBody.heroWide
                        spacing: Kirigami.Units.smallSpacing

                        Controls.Button {
                            id: heroPrimary
                            objectName: "readinessPrimaryButton"
                            visible: root.readiness.primaryText.length > 0
                            highlighted: true
                            text: root.readiness.primaryText
                            icon.name: root.readiness.primaryNav.length > 0 ? "tools-report-bug" : "utilities-terminal"
                            onClicked: {
                                if (root.readiness.primaryNav.length > 0) {
                                    kcm.push(root.readiness.primaryNav);
                                } else {
                                    root.launch(root.readiness.primaryTarget);
                                }
                            }
                        }
                        Controls.Button {
                            id: heroSecondary
                            objectName: "readinessSecondaryButton"
                            visible: root.readiness.secondaryText.length > 0
                            text: root.readiness.secondaryText
                            icon.name: root.readiness.secondaryNav === "CamerasPage.qml" ? "camera-video"
                                : (root.readiness.secondaryNav === "LoginPage.qml" ? "preferences-system-users"
                                    : (root.readiness.secondaryNav.length > 0 ? "tools-report-bug" : "utilities-terminal"))
                            onClicked: {
                                if (root.readiness.secondaryNav.length > 0) {
                                    kcm.push(root.readiness.secondaryNav);
                                } else {
                                    root.launch(root.readiness.secondaryTarget);
                                }
                            }
                        }
                    }
                }
            }
        }

        // Grouped Status & Inline Actions Card
        SectionCard {
            id: statusCard
            objectName: "statusCard"
            headerObjectName: "statusSection"
            title: "Face & Security"
            caption: "Read-only · edits open in irlume"
            maxWidth: root.cardMaxWidth
            cardWidth: root.cardWidth
            visible: root.status !== null && !root.initialLoading

            StatusRow {
                objectName: "daemonRow"
                rowWidth: root.cardWidth
                showDivider: false
                label: "Daemon"
                level: root.daemonRow.level
                value: root.daemonRow.value
                hint: root.daemonRow.hint
                badgeText: root.daemonRow.badge
                badgeLevel: root.daemonRow.level
            }
            StatusRow {
                objectName: "enrollmentRow"
                rowWidth: root.cardWidth
                showDivider: true
                label: "Enrollment"
                level: root.enrollmentRow.level
                value: root.enrollmentRow.value
                hint: L.text(root.enrollmentRow.hint)
                actionObjectName: "enrollmentButton"
                actionText: root.enrollmentActionText
                onActionTriggered: root.launch(root.enrollmentActionTarget)
            }
            StatusRow {
                objectName: "sensorsRow"
                rowWidth: root.cardWidth
                showDivider: true
                label: "Face sensors"
                level: root.sensorsRow.level
                value: root.sensorsRow.value
                hint: root.sensorsRow.hint
                actionObjectName: "camerasButton"
                actionText: root.sensorsActionText
                onActionTriggered: root.launch("cameras")
            }
            StatusRow {
                objectName: "keyringRow"
                rowWidth: root.cardWidth
                showDivider: true
                label: "Keyring unlock"
                level: root.keyringRow.level
                value: root.keyringRow.value
                hint: root.keyringRow.hint
                actionObjectName: "walletButton"
                actionText: root.walletActionText
                onActionTriggered: root.launch(root.walletActionTarget)
            }
            StatusRow {
                objectName: "templatesRow"
                rowWidth: root.cardWidth
                showDivider: true
                label: "Templates at rest"
                level: root.templatesRow.level
                value: root.templatesRow.value
                hint: root.templatesRow.hint
                actionObjectName: "templatesButton"
                actionText: root.templatesActionText
                actionHighlighted: root.templateKeyMissing && root.templatesActionText.length > 0
                onActionTriggered: root.launch(root.templatesActionTarget)
            }
            StatusRow {
                objectName: "recoveryRow"
                rowWidth: root.cardWidth
                showDivider: true
                label: "Recovery passphrase"
                level: root.recoveryRow.level
                value: root.recoveryRow.value
                hint: root.recoveryRow.hint
                actionObjectName: "recoveryButton"
                actionText: root.recoveryActionText
                onActionTriggered: root.launch(root.recoveryActionTarget)
            }
            StatusRow {
                objectName: "fingerprintRow"
                visible: root.showFingerprintRow
                rowWidth: root.cardWidth
                showDivider: true
                label: "Fingerprint reader"
                level: root.fingerprintRow.level
                value: root.fingerprintRow.value
                actionObjectName: "fingerprintButton"
                actionText: root.fpPresent ? "Manage fingerprint" : ""
                onActionTriggered: root.launch("fingerprint")
            }
        }

        Kirigami.PlaceholderMessage {
            objectName: "noStatus"
            Layout.alignment: Qt.AlignHCenter
            Layout.fillWidth: true
            Layout.maximumWidth: root.cardMaxWidth
            Layout.leftMargin: Kirigami.Units.largeSpacing
            Layout.rightMargin: Kirigami.Units.largeSpacing
            visible: root.status === null && !root.pending
            icon.name: "dialog-warning"
            text: "No status available"
            explanation: "The message at the top says why. Refresh to ask again."
        }

        // Navigation & Deeper Inspection Card
        SectionCard {
            id: detailsCard
            objectName: "detailsCard"
            headerObjectName: "detailsSection"
            bodyObjectName: "detailsActions"
            title: "Inspect & Configure"
            maxWidth: root.cardMaxWidth
            cardWidth: root.cardWidth
            visible: !root.initialLoading && root.hasDetailsCard

            NavRow {
                id: navLogin
                objectName: "navLogin"
                rowWidth: root.cardWidth
                showDivider: false
                visible: root.caps.indexOf("login-status-json") >= 0
                leadingIcon: "preferences-system-users"
                title: "Login wiring"
                subtitle: "Display manager, lock screen, sudo, and app prompts"
                onClicked: kcm.push("LoginPage.qml")
            }
            NavRow {
                id: navCameras
                objectName: "navCameras"
                rowWidth: root.cardWidth
                showDivider: navLogin.visible
                visible: root.caps.indexOf("camera-census") >= 0
                leadingIcon: "camera-video"
                title: "Cameras"
                subtitle: root.status !== null ? root.sensorsRow.value : "Inspect detected cameras and sensor pairing"
                onClicked: kcm.push("CamerasPage.qml")
            }
            NavRow {
                id: navDiagnostics
                objectName: "navDiagnostics"
                rowWidth: root.cardWidth
                showDivider: navLogin.visible || navCameras.visible
                visible: root.caps.indexOf("doctor-json") >= 0
                leadingIcon: "tools-report-bug"
                title: "Diagnostics"
                subtitle: "Hardware, TPM, model, and PAM health checks"
                onClicked: kcm.push("DiagnosticsPage.qml")
            }
            NavRow {
                id: navSettings
                objectName: "navSettings"
                rowWidth: root.cardWidth
                showDivider: navLogin.visible || navCameras.visible || navDiagnostics.visible
                visible: root.cliFound
                leadingIcon: "configure"
                title: "Preferences in irlume"
                subtitle: "Auth method, timeouts, and advanced settings"
                trailingBadge: "Terminal"
                onClicked: root.launch("settings")
            }
        }

        // Quiet version & read-only footer caption
        SecondaryLabel {
            objectName: "versionRow"
            Layout.alignment: Qt.AlignHCenter
            Layout.fillWidth: true
            Layout.maximumWidth: root.cardMaxWidth
            Layout.leftMargin: Kirigami.Units.largeSpacing
            Layout.rightMargin: Kirigami.Units.largeSpacing
            Layout.bottomMargin: Kirigami.Units.smallSpacing
            visible: !root.initialLoading
            horizontalAlignment: Text.AlignHCenter
            font: Kirigami.Theme.smallFont
            wrapMode: Text.Wrap
            text: {
                const ver = root.contractOk
                    ? ("irlume " + root.versionDoc.engine_version
                       + " · Machine API contract " + root.versionDoc.contract_version)
                    : (root.versionPending ? ""
                        : (root.versionDoc && root.versionDoc.ok === true
                           && root.versionDoc.contract_version !== undefined
                            ? ("irlume " + L.text(root.versionDoc.engine_version)
                               + " · Machine API contract " + L.text(root.versionDoc.contract_version)
                               + " (unsupported)")
                            : "irlume version: not determined"));
                const note = "Changes open in the irlume terminal interface with confirmation.";
                return ver.length > 0 ? (ver + " · " + note) : note;
            }
        }
    }

    footer: PageFooter {
        busy: root.pending
        busyText: root.statusDoc === null ? "" : "Reading status…"
        active: root.isCurrentPage
        onRefreshRequested: root.refresh()
    }
}
