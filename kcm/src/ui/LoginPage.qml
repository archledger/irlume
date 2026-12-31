// SPDX-FileCopyrightText: 2026 Wisbendji Fimerlus <archledger236@gmail.com>
// SPDX-License-Identifier: GPL-3.0-or-later
//
// Login wiring: the login-status document rendered as two aligned Plasma 6
// cards: System (login manager + SELinux module) and Authentication surfaces
// leading with human role names, PAM service IDs + trigger modes underneath,
// and clear Wired / Not wired badges. Changes happen transactionally in the TUI.
pragma ComponentBehavior: Bound

import QtQuick
import QtQuick.Layouts
import org.kde.kirigami as Kirigami
import org.kde.kcmutils as KCMUtils

import "labels.js" as L

KCMUtils.SimpleKCM {
    id: root

    title: "Login wiring"

    property var doc: null
    property bool pending: false
    property string failure: ""
    property string launchFailure: ""

    readonly property bool loaded: root.doc !== null && root.doc.ok === true
        && root.doc.contract_version === 1
    readonly property bool cliFound: kcm.irlumePath().length > 0
    readonly property real cardMaxWidth: Kirigami.Units.gridUnit * 38
    readonly property real cardWidth: Math.min(root.cardMaxWidth,
        Math.max(Kirigami.Units.gridUnit * 14,
            root.width - root.leftPadding - root.rightPadding - Kirigami.Units.gridUnit * 2))
    readonly property var loginData: root.loaded && root.doc.data ? root.doc.data : ({})
    readonly property var manager: root.loginData.login_manager || null
    readonly property var services: root.manager ? L.list(root.manager.services) : []
    readonly property var allSurfaces: L.list(root.loginData.surfaces).filter(s => !!s)
    readonly property var surfaces: root.allSurfaces.filter(
        s => s.present === true || s.wired === true
            || L.text(s.read_error).length > 0
            || s.blocked_reason === "remote_seat_lightdm")
    // Services the login manager consults that have no surface entry: irlume
    // has no wiring recipe for them (MACHINE-API.md).
    readonly property var unmapped: root.services.filter(
        service => !root.allSurfaces.some(s => s.id === service))

    readonly property bool isDeclarativeNixOs: root.loaded && root.loginData.declarative_pam === true
    readonly property string declarativeGuidance: root.isDeclarativeNixOs
        ? "NixOS manages PAM declaratively. Configure services.irlume.pam.services in your system configuration and rebuild; imperative wiring changes are disabled on this host."
        : ""
    readonly property var excludedSurfaces: root.loaded
        ? root.surfaces.filter(s => s && s.blocked_reason === "remote_seat_lightdm")
        : []
    readonly property bool hasRemoteSeatLightdmExclusion: root.excludedSurfaces.length > 0
    readonly property bool managerExcluded: root.loaded
        && root.excludedSurfaces.some(s => root.services.indexOf(L.text(s.id)) >= 0)
    readonly property string governedExclusionText: {
        if (!root.hasRemoteSeatLightdmExclusion) {
            return "";
        }
        const target = root.managerExcluded && root.manager && L.text(root.manager.name).length > 0
            ? L.text(root.manager.name)
            : root.excludedSurfaces.map(s => L.text(s.id)).filter(id => id.length > 0).join(", ");
        const reason = L.loginBlockedReason("remote_seat_lightdm");
        return (target.length > 0 ? (target + ": ") : "")
            + reason
            + ". Your password still works, and other surfaces remain usable.";
    }

    readonly property var managerRow: {
        const m = root.manager;
        if (!root.loaded) {
            return {level: L.UNKNOWN, value: "", badge: ""};
        }
        if (!m) {
            return {level: L.UNKNOWN, value: "not determined", badge: ""};
        }
        if (m.known !== true) {
            return {level: L.UNKNOWN, value: "not determined (no display-manager.service is set)", badge: ""};
        }
        const name = L.text(m.name).length > 0 ? L.text(m.name) : "unnamed login manager";
        if (m.recognized === false) {
            return {level: L.ATTENTION, value: name + " (irlume cannot wire face login for it)", badge: "Unsupported"};
        }
        if (m.recognized !== true) {
            return {level: L.UNKNOWN, value: name, badge: ""};
        }
        if (root.managerExcluded) {
            return {level: L.ATTENTION, value: name + " (face and fingerprint kept off for remote seats)", badge: "Excluded"};
        }
        return {level: L.GOOD, value: name, badge: "Supported"};
    }
    readonly property var selinuxRow: {
        switch (root.loginData.selinux_module) {
        case "loaded":
            return {level: L.GOOD, value: "loaded", hint: ""};
        case "not-loaded":
            return {level: L.ATTENTION, value: "not loaded", hint: ""};
        case "unknown":
            return {level: L.UNKNOWN, value: "not determined",
                    hint: "Reading it needs administrator rights on SELinux systems."};
        default:
            return {level: L.UNKNOWN, value: L.text(root.loginData.selinux_module), hint: ""};
        }
    }

    function refresh() {
        root.failure = "";
        root.pending = true;
        kcm.request("login");
    }

    function launch() {
        root.launchFailure = "";
        kcm.launchTui("login", "login");
    }

    Component.onCompleted: root.refresh()

    Connections {
        target: kcm

        function onDocumentReady(name, document) {
            if (name === "login") {
                root.doc = document;
                root.failure = (document && document.ok === true && document.contract_version !== 1)
                    ? "the login wiring document uses an incompatible Machine API contract version"
                    : "";
                root.pending = false;
            }
        }
        function onRequestFailed(name, reason) {
            if (name === "login") {
                root.doc = null;
                root.failure = reason;
                root.pending = false;
            }
        }
        function onLaunchFailed(origin, reason) {
            if (origin === "login") {
                root.launchFailure = reason;
            }
        }
    }

    header: ColumnLayout {
        spacing: 0

        PageMessage {
            objectName: "requestMessage"
            action: "read the login wiring"
            failure: root.failure
            refusal: root.doc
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
        Kirigami.InlineMessage {
            objectName: "unmappedMessage"
            Layout.fillWidth: true
            position: Kirigami.InlineMessage.Position.Header
            visible: root.unmapped.length > 0
            type: Kirigami.MessageType.Warning
            text: root.unmapped.length > 0
                  ? L.escapeStyled("irlume has no wiring recipe for " + root.unmapped.join(", ")
                      + ", which the login manager uses.")
                  : ""
        }
        Kirigami.InlineMessage {
            objectName: "declarativeMessage"
            Layout.fillWidth: true
            position: Kirigami.InlineMessage.Position.Header
            visible: root.isDeclarativeNixOs
            type: Kirigami.MessageType.Information
            text: L.escapeStyled(root.declarativeGuidance)
        }
        Kirigami.InlineMessage {
            objectName: "governedExclusionMessage"
            Layout.fillWidth: true
            position: Kirigami.InlineMessage.Position.Header
            visible: root.hasRemoteSeatLightdmExclusion
            type: Kirigami.MessageType.Warning
            text: L.escapeStyled(root.governedExclusionText)
        }
    }

    ColumnLayout {
        spacing: Kirigami.Units.largeSpacing
        Layout.fillWidth: true

        Kirigami.LoadingPlaceholder {
            objectName: "loading"
            Layout.alignment: Qt.AlignHCenter
            Layout.topMargin: Kirigami.Units.gridUnit * 4
            visible: root.doc === null && root.pending
            text: "Reading the login wiring…"
        }

        Kirigami.PlaceholderMessage {
            objectName: "unavailable"
            Layout.alignment: Qt.AlignHCenter
            Layout.fillWidth: true
            Layout.maximumWidth: root.cardMaxWidth
            Layout.topMargin: Kirigami.Units.gridUnit * 2
            Layout.leftMargin: Kirigami.Units.largeSpacing
            Layout.rightMargin: Kirigami.Units.largeSpacing
            visible: !root.loaded && !root.pending
            icon.name: "dialog-warning"
            text: "No login wiring available"
            explanation: "The message at the top says why. Refresh to ask again."
        }

        SectionCard {
            objectName: "loginForm"
            title: "System"
            maxWidth: root.cardMaxWidth
            cardWidth: root.cardWidth
            visible: root.loaded

            StatusRow {
                objectName: "managerRow"
                rowWidth: root.cardWidth
                showDivider: false
                label: "Login manager"
                level: root.managerRow.level
                value: root.managerRow.value
                badgeText: root.managerRow.badge
                badgeLevel: root.managerRow.level
            }
            StatusRow {
                objectName: "selinuxRow"
                rowWidth: root.cardWidth
                showDivider: true
                visible: root.loginData.selinux_module !== undefined && root.loginData.selinux_module !== null
                label: "SELinux module"
                level: root.selinuxRow.level
                value: root.selinuxRow.value
                hint: L.text(root.selinuxRow.hint)
            }
        }

        SectionCard {
            objectName: "surfacesCard"
            headerObjectName: "surfacesSection"
            title: "Authentication surfaces"
            caption: root.isDeclarativeNixOs
                ? "Managed declaratively via services.irlume.pam.services"
                : "Changes verify & roll back in irlume"
            maxWidth: root.cardMaxWidth
            cardWidth: root.cardWidth
            visible: root.loaded

            Item {
                Layout.fillWidth: true
                visible: root.surfaces.length === 0
                implicitHeight: noSurfacesLabel.implicitHeight + 2 * Kirigami.Units.largeSpacing

                SecondaryLabel {
                    id: noSurfacesLabel
                    objectName: "noSurfaces"
                    anchors.left: parent.left
                    anchors.right: parent.right
                    anchors.top: parent.top
                    anchors.margins: Kirigami.Units.largeSpacing
                    text: "None of the login surfaces irlume knows is present on this machine."
                    wrapMode: Text.Wrap
                    horizontalAlignment: Text.AlignHCenter
                }
            }

            // Dedicated layout holding only the Repeater so rows preserve model order.
            ColumnLayout {
                objectName: "surfaceList"
                Layout.fillWidth: true
                spacing: 0
                visible: root.surfaces.length > 0

                Repeater {
                    model: root.surfaces

                    delegate: StatusRow {
                        id: surface

                        required property int index
                        required property var modelData
                        readonly property string surfaceId: L.text(surface.modelData.id)
                        readonly property string roleTitle: L.loginRole(surface.modelData.role) || surface.surfaceId
                        readonly property bool wired: surface.modelData.wired === true
                        readonly property string readError: L.text(surface.modelData.read_error)
                        readonly property bool ownLoginScreen: root.services.indexOf(surface.surfaceId) >= 0
                        readonly property string modeWord: surface.wired
                            ? L.loginMode(surface.modelData.mode, surface.surfaceId, surface.modelData.role) : ""
                        readonly property string blockedReason: L.text(surface.modelData.blocked_reason).trim()
                        readonly property bool surfaceExcluded: surface.blockedReason === "remote_seat_lightdm"
                        readonly property string surfaceExclusionReason: L.loginBlockedReason(surface.blockedReason)
                        readonly property var rowState: {
                            if (surface.readError === "unreadable") {
                                return {
                                    level: L.PROBLEM,
                                    badge: "Unreadable",
                                    hint: surface.surfaceId + " · PAM file could not be read"
                                };
                            }
                            if (surface.readError === "non-utf8") {
                                const modePart = surface.modeWord.length > 0 ? (" · " + surface.modeWord) : "";
                                return {
                                    level: L.ATTENTION,
                                    badge: surface.wired ? "Wired (non-UTF-8)" : "Not wired (non-UTF-8)",
                                    hint: surface.surfaceId + modePart + " · Non-UTF-8 PAM file; inspected lossily"
                                };
                            }
                            if (surface.readError.length > 0) {
                                const modePart = surface.modeWord.length > 0 ? (" · " + surface.modeWord) : "";
                                return {
                                    level: L.ATTENTION,
                                    badge: surface.wired ? "Wired" : "Unreadable",
                                    hint: surface.surfaceId + modePart + " · PAM read error (" + surface.readError + ")"
                                };
                            }
                            if (surface.surfaceExcluded) {
                                const modePart = surface.wired && surface.modeWord.length > 0
                                    ? (" · " + surface.modeWord) : "";
                                return {
                                    level: L.ATTENTION,
                                    badge: surface.wired ? "Wired (excluded)" : "Excluded",
                                    hint: surface.surfaceId + modePart + " · " + surface.surfaceExclusionReason
                                };
                            }
                            return {
                                level: surface.wired ? L.GOOD
                                    : surface.ownLoginScreen ? L.ATTENTION : L.NEUTRAL,
                                badge: surface.wired ? "Wired" : "Not wired",
                                hint: surface.surfaceId + (surface.modeWord.length > 0 ? (" · " + surface.modeWord) : "")
                            };
                        }

                        objectName: "surface-" + surface.surfaceId
                        rowWidth: root.cardWidth
                        showDivider: surface.index > 0
                        label: surface.roleTitle
                        inlineTagText: surface.ownLoginScreen ? "Active login manager" : ""
                        inlineTagLevel: "info"
                        level: surface.rowState.level
                        showValue: false
                        value: surface.surfaceId
                        hint: surface.rowState.hint
                        badgeText: surface.rowState.badge
                        badgeLevel: surface.level
                    }
                }
            }
        }
    }

    footer: PageFooter {
        busy: root.pending
        busyText: root.doc === null ? "" : "Reading the login wiring…"
        active: root.isCurrentPage
        actionText: root.loaded && !root.isDeclarativeNixOs ? "Change wiring in irlume" : ""
        onActionTriggered: root.launch()
        onRefreshRequested: root.refresh()
    }
}
