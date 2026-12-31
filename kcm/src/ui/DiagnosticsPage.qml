// SPDX-FileCopyrightText: 2026 Wisbendji Fimerlus <archledger236@gmail.com>
// SPDX-License-Identifier: GPL-3.0-or-later
//
// Diagnostics: the doctor document grouped by state inside collapsible Plasma
// cards, problems first. Clicking any check toggles an inline detail drawer
// with its full plain-text description and a Copy ID action (nothing hides
// behind hover-only tooltips). Footer offers a share-safe Copy summary action.
pragma ComponentBehavior: Bound

import QtQuick
import QtQuick.Layouts
import QtQuick.Controls as Controls
import org.kde.kirigami as Kirigami
import org.kde.kcmutils as KCMUtils

import "labels.js" as L

KCMUtils.SimpleKCM {
    id: root

    title: "Diagnostics"

    property var doc: null
    property bool pending: false
    property string failure: ""
    property string launchFailure: ""
    property string copyNotice: ""
    property bool terminalLauncherPresent: kcm.hasTerminalLauncher()
    property bool desktopEntryFallback: false

    readonly property bool loaded: root.doc !== null && root.doc.ok === true
        && root.doc.contract_version === 1
    readonly property bool cliFound: kcm.irlumePath().length > 0
    readonly property real cardMaxWidth: Kirigami.Units.gridUnit * 38
    readonly property real cardWidth: Math.min(root.cardMaxWidth,
        Math.max(Kirigami.Units.gridUnit * 14,
            root.width - root.leftPadding - root.rightPadding - Kirigami.Units.gridUnit * 2))
    // Counts per contract state, from the rows actually shown. `admin`
    // counts the root-only checks among the undetermined ones.
    property var counts: ({fail: 0, warn: 0, unknown: 0, pass: 0, info: 0, other: 0, admin: 0})
    // Structured groups for collapsible card rendering.
    property var groups: []
    // Per-group open/collapsed map keyed by groupKey ("fail", "warn", ...).
    property var openGroups: ({})
    // Per-check expanded drawer overrides keyed by checkId.
    property var expandedChecks: ({})

    // Whether anything calls for a look in irlume. The root-only checks
    // are left out: they are undetermined for every ordinary account, and
    // the terminal interface cannot settle them either.
    readonly property bool needsLook: root.counts.fail + root.counts.warn + root.counts.other
        + (root.counts.unknown - root.counts.admin) > 0

    readonly property string summary: {
        const c = root.counts;
        const parts = [];
        if (c.fail > 0) {
            parts.push(c.fail + " failing");
        }
        if (c.warn > 0) {
            parts.push(L.plural(c.warn, "warning", "warnings"));
        }
        if (c.unknown > 0) {
            parts.push(c.unknown + " not determined");
        }
        if (c.other > 0) {
            parts.push(c.other + " in another state");
        }
        parts.push(c.pass + " passing");
        let text = parts.join(", ") + ".";
        if (c.admin > 0) {
            text += " " + (c.admin === 1 ? "1 check needs" : (c.admin + " checks need"))
                + " administrator rights: run sudo irlume doctor in a terminal.";
        }
        return text;
    }

    function toggleGroup(key) {
        const next = {};
        for (const k in root.openGroups) {
            next[k] = root.openGroups[k];
        }
        next[key] = !next[key];
        root.openGroups = next;
    }

    function isRowExpanded(checkId, defaultOpen) {
        if (checkId in root.expandedChecks) {
            return root.expandedChecks[checkId] === true;
        }
        return defaultOpen;
    }

    function toggleCheck(checkId, defaultOpen) {
        const next = {};
        for (const k in root.expandedChecks) {
            next[k] = root.expandedChecks[k];
        }
        next[checkId] = !root.isRowExpanded(checkId, defaultOpen);
        root.expandedChecks = next;
    }

    function copyCheckId(checkId) {
        const id = L.text(checkId).trim();
        if (id.length === 0) {
            return;
        }
        kcm.copyToClipboard(id);
        root.copyNotice = "Copied " + id + " to clipboard.";
    }

    function copySummary() {
        const ver = root.doc && root.doc.engine_version ? L.text(root.doc.engine_version) : "";
        kcm.copyToClipboard(L.formatDiagnosticsSummary(ver, checks));
        root.copyNotice = "Copied check IDs and states to clipboard.";
    }

    // The model is built from the document alone (never from the theme),
    // so it is rebuilt only when a new document arrives.
    function rebuild() {
        checks.clear();
        const c = {fail: 0, warn: 0, unknown: 0, pass: 0, info: 0, other: 0, admin: 0};
        const doc = root.doc;
        // Read directly from `doc` rather than the `root.loaded` binding:
        // onDocChanged invokes rebuild() synchronously before dependent
        // bindings re-evaluate.
        const data = doc !== null && doc.ok === true && doc.contract_version === 1 && doc.data
            ? doc.data : {};
        const rows = [];
        const all = L.list(data.checks);
        const keys = ["fail", "warn", "unknown", "pass", "info"];
        for (let i = 0; i < all.length; ++i) {
            const check = all[i] || {};
            if (L.checkHidden(check.id)) {
                continue;
            }
            const group = L.checkGroupIndex(check.state);
            const key = keys[group] === undefined ? "other" : keys[group];
            c[key] += 1;
            if (L.checkNeedsAdmin(check)) {
                c.admin += 1;
            }
            rows.push({order: i, group: group, key: key, check: check});
        }
        rows.sort((a, b) => a.group !== b.group ? a.group - b.group : a.order - b.order);
        const perGroup = {};
        for (const row of rows) {
            perGroup[row.group] = (perGroup[row.group] || 0) + 1;
        }

        const builtGroups = [];
        const groupMap = {};
        for (const row of rows) {
            const check = row.check;
            const detail = L.text(check.detail);
            const state = L.text(check.state);
            let shown = detail;
            let raw = detail;
            let full = true;
            if (L.checkNeedsAdmin(check)) {
                shown = "Checked only with administrator rights (run: sudo irlume doctor).";
                raw = "";
            } else if ((state === "warn" || state === "fail") && detail.length === 0) {
                shown = "Details: open irlume, or run irlume doctor in a terminal.";
            } else if (state === "unknown" && detail.length === 0) {
                shown = "This check could not be carried out.";
            } else if (state === "pass" || state === "info") {
                full = false;
            }
            const sectionText = L.checkGroupTitle(row.group) + " (" + perGroup[row.group] + ")";
            const entry = {
                checkId: L.text(check.id),
                title: L.checkTitle(check.id),
                checkState: state,
                level: L.checkLevel(check.state),
                shown: shown,
                raw: raw,
                wrap: full,
                section: sectionText,
                groupKey: row.key,
                defaultExpanded: state === "fail" || state === "warn"
            };
            checks.append(entry);
            if (!(row.key in groupMap)) {
                const g = {
                    key: row.key,
                    section: sectionText,
                    level: entry.level,
                    items: []
                };
                groupMap[row.key] = g;
                builtGroups.push(g);
            }
            groupMap[row.key].items.push(entry);
        }

        const hasAttention = c.fail + c.warn + c.other + (c.unknown - c.admin) > 0;
        root.counts = c;
        root.groups = builtGroups;
        root.expandedChecks = {};
        root.openGroups = {
            fail: true,
            warn: true,
            unknown: true,
            other: true,
            pass: !hasAttention,
            info: !hasAttention
        };
    }

    function refresh() {
        root.failure = "";
        root.copyNotice = "";
        root.desktopEntryFallback = false;
        root.terminalLauncherPresent = kcm.hasTerminalLauncher();
        root.pending = true;
        kcm.request("doctor");
    }

    function launch() {
        root.launchFailure = "";
        root.desktopEntryFallback = false;
        kcm.launchTui("diagnostics", "diagnostics");
    }

    onDocChanged: root.rebuild()
    Component.onCompleted: root.refresh()

    ListModel {
        id: checks
    }

    Connections {
        target: kcm

        function onDocumentReady(name, document) {
            if (name === "doctor") {
                root.doc = document;
                root.failure = (document && document.ok === true && document.contract_version !== 1)
                    ? "the diagnostics document uses an incompatible Machine API contract version"
                    : "";
                root.pending = false;
            }
        }
        function onRequestFailed(name, reason) {
            if (name === "doctor") {
                root.doc = null;
                root.failure = reason;
                root.pending = false;
            }
        }
        function onLaunchFailed(origin, reason) {
            if (origin === "diagnostics") {
                root.launchFailure = reason;
            }
        }
        function onLaunchFallbackUsed(origin, page) {
            if (origin === "diagnostics") {
                root.desktopEntryFallback = true;
            }
        }
    }

    headerPaddingEnabled: false
    header: ColumnLayout {
        spacing: 0

        PageMessage {
            objectName: "requestMessage"
            action: "run the diagnostics"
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
            objectName: "summaryMessage"
            Layout.fillWidth: true
            position: Kirigami.InlineMessage.Position.Header
            visible: root.loaded && checks.count > 0
            type: root.counts.fail > 0 ? Kirigami.MessageType.Error
                : root.counts.warn > 0 ? Kirigami.MessageType.Warning
                : root.needsLook ? Kirigami.MessageType.Information
                : Kirigami.MessageType.Positive
            text: root.loaded && checks.count > 0 ? L.escapeStyled(root.summary) : ""
            actions: [
                Kirigami.Action {
                    text: "Open irlume"
                    icon.name: "utilities-terminal"
                    visible: root.needsLook
                    onTriggered: root.launch()
                }
            ]
        }
    }

    ColumnLayout {
        id: listContainer
        objectName: "checkList"
        readonly property alias model: checks
        Layout.fillWidth: true
        spacing: Kirigami.Units.largeSpacing

        Kirigami.LoadingPlaceholder {
            objectName: "loading"
            Layout.alignment: Qt.AlignHCenter
            Layout.topMargin: Kirigami.Units.gridUnit * 4
            visible: root.doc === null && root.pending
            text: "Running the diagnostics…"
        }

        Kirigami.PlaceholderMessage {
            objectName: "empty"
            Layout.alignment: Qt.AlignHCenter
            Layout.fillWidth: true
            Layout.maximumWidth: root.cardMaxWidth
            Layout.topMargin: Kirigami.Units.gridUnit * 2
            Layout.leftMargin: Kirigami.Units.largeSpacing
            Layout.rightMargin: Kirigami.Units.largeSpacing
            visible: checks.count === 0 && !(root.doc === null && root.pending)
            icon.name: root.loaded ? "tools-report-bug" : "dialog-warning"
            text: root.loaded ? "No checks were reported" : "No diagnostics available"
            explanation: root.loaded ? "irlume answered without any checks. Refresh to ask again."
                                     : "The message at the top says why. Refresh to ask again."
        }

        ColumnLayout {
            Layout.alignment: Qt.AlignHCenter
            Layout.fillWidth: true
            Layout.maximumWidth: root.cardMaxWidth
            spacing: Kirigami.Units.largeSpacing
            visible: checks.count > 0

            Repeater {
                model: root.groups

                delegate: SectionCard {
                    id: groupCard
                    required property var modelData
                    readonly property var group: groupCard.modelData || ({key: "", section: "", level: L.NEUTRAL, items: []})
                    readonly property bool isOpen: root.openGroups[groupCard.group.key] === true
                    readonly property real innerRoom: Math.max(Kirigami.Units.gridUnit * 10,
                        root.cardWidth - 2 * (Kirigami.Units.largeSpacing + Kirigami.Units.smallSpacing) - 2)

                    maxWidth: root.cardMaxWidth
                    cardWidth: root.cardWidth

                    // Collapsible Group Header
                    Controls.ItemDelegate {
                        id: groupHeader
                        objectName: "group-" + groupCard.group.key
                        Layout.fillWidth: true
                        hoverEnabled: true
                        topPadding: Kirigami.Units.largeSpacing * 0.75
                        bottomPadding: Kirigami.Units.largeSpacing * 0.75
                        leftPadding: Kirigami.Units.largeSpacing + Kirigami.Units.smallSpacing
                        rightPadding: Kirigami.Units.largeSpacing + Kirigami.Units.smallSpacing

                        Accessible.name: groupCard.group.section + (groupCard.isOpen ? ", expanded" : ", collapsed")
                        Keys.onReturnPressed: clicked()
                        Keys.onEnterPressed: clicked()
                        onClicked: root.toggleGroup(groupCard.group.key)

                        background: Rectangle {
                            color: groupHeader.hovered
                                ? Kirigami.ColorUtils.linearInterpolation(Kirigami.Theme.backgroundColor, Kirigami.Theme.textColor, 0.08)
                                : Kirigami.ColorUtils.linearInterpolation(Kirigami.Theme.backgroundColor, Kirigami.Theme.textColor, 0.04)
                            border.width: groupHeader.visualFocus ? 2 : 0
                            border.color: Kirigami.Theme.highlightColor
                        }

                        contentItem: RowLayout {
                            spacing: Kirigami.Units.smallSpacing

                            Kirigami.Icon {
                                implicitWidth: Kirigami.Units.iconSizes.small
                                implicitHeight: Kirigami.Units.iconSizes.small
                                source: L.levelIcon(groupCard.group.level)
                                Accessible.ignored: true
                            }
                            Controls.Label {
                                objectName: "section"
                                Layout.fillWidth: true
                                Layout.minimumWidth: 0
                                text: groupCard.group.section
                                textFormat: Text.PlainText
                                font.weight: Font.DemiBold
                                wrapMode: Text.Wrap
                                Accessible.ignored: true
                            }
                            SecondaryLabel {
                                text: groupCard.isOpen ? "Hide" : "Show"
                                font: Kirigami.Theme.smallFont
                                Accessible.ignored: true
                            }
                            Kirigami.Icon {
                                implicitWidth: Kirigami.Units.iconSizes.small
                                implicitHeight: Kirigami.Units.iconSizes.small
                                source: groupCard.isOpen ? "go-down-symbolic" : "go-next-symbolic"
                                Accessible.ignored: true
                            }
                        }
                    }

                    // Expandable check rows inside this group
                    ColumnLayout {
                        Layout.fillWidth: true
                        spacing: 0
                        visible: groupCard.isOpen

                        Repeater {
                            model: groupCard.isOpen ? groupCard.group.items : []

                            delegate: ColumnLayout {
                                id: rowWrap
                                required property var modelData
                                readonly property var entry: rowWrap.modelData || ({})
                                readonly property bool expanded: root.isRowExpanded(rowWrap.entry.checkId, rowWrap.entry.defaultExpanded === true)
                                readonly property real rowTextRoom: Math.max(Kirigami.Units.gridUnit * 8,
                                    groupCard.innerRoom - 2 * Kirigami.Units.iconSizes.small - 2 * Kirigami.Units.largeSpacing)

                                objectName: "check-" + rowWrap.entry.checkId
                                Layout.fillWidth: true
                                spacing: 0

                                Rectangle {
                                    Layout.fillWidth: true
                                    Layout.preferredHeight: 1
                                    color: Kirigami.ColorUtils.linearInterpolation(Kirigami.Theme.backgroundColor, Kirigami.Theme.textColor, 0.09)
                                }

                                Controls.ItemDelegate {
                                    id: checkButton
                                    objectName: "checkToggle-" + rowWrap.entry.checkId
                                    Layout.fillWidth: true
                                    hoverEnabled: true
                                    topPadding: Kirigami.Units.largeSpacing * 0.8
                                    bottomPadding: rowWrap.expanded ? Kirigami.Units.smallSpacing : Kirigami.Units.largeSpacing * 0.8
                                    leftPadding: Kirigami.Units.largeSpacing + Kirigami.Units.smallSpacing
                                    rightPadding: Kirigami.Units.largeSpacing + Kirigami.Units.smallSpacing

                                    Accessible.name: rowWrap.entry.title + ", " + L.levelWord(rowWrap.entry.level)
                                        + (rowWrap.expanded ? ", expanded" : ", collapsed")
                                    Accessible.description: (rowWrap.entry.title !== rowWrap.entry.checkId
                                        ? ("Check " + rowWrap.entry.checkId + ". ") : "")
                                        + rowWrap.entry.shown
                                        + (rowWrap.entry.raw.length > 0 && rowWrap.entry.raw !== rowWrap.entry.shown
                                           ? (" " + rowWrap.entry.raw) : "")

                                    Keys.onReturnPressed: clicked()
                                    Keys.onEnterPressed: clicked()
                                    onClicked: root.toggleCheck(rowWrap.entry.checkId, rowWrap.entry.defaultExpanded === true)

                                    contentItem: RowLayout {
                                        spacing: Kirigami.Units.largeSpacing * 0.75

                                        Kirigami.Icon {
                                            Layout.alignment: Qt.AlignTop
                                            Layout.topMargin: 2
                                            implicitWidth: Kirigami.Units.iconSizes.small
                                            implicitHeight: Kirigami.Units.iconSizes.small
                                            source: L.levelIcon(rowWrap.entry.level)
                                            Accessible.ignored: true
                                        }

                                        ColumnLayout {
                                            Layout.fillWidth: true
                                            Layout.minimumWidth: 0
                                            spacing: 3

                                            Flow {
                                                Layout.fillWidth: true
                                                spacing: Kirigami.Units.smallSpacing

                                                Controls.Label {
                                                    width: Math.min(Math.ceil(implicitWidth) + 1, rowWrap.rowTextRoom)
                                                    text: rowWrap.entry.title
                                                    textFormat: Text.PlainText
                                                    font.weight: Font.DemiBold
                                                    wrapMode: Text.Wrap
                                                    color: (checkButton.highlighted || checkButton.down)
                                                        ? Kirigami.Theme.highlightedTextColor : Kirigami.Theme.textColor
                                                    Accessible.ignored: true
                                                }

                                                StatusBadge {
                                                    visible: rowWrap.entry.title !== rowWrap.entry.checkId
                                                    text: rowWrap.entry.checkId
                                                    level: "chip"
                                                    maxWidth: rowWrap.rowTextRoom
                                                }
                                            }

                                            SecondaryLabel {
                                                objectName: "detail"
                                                Layout.fillWidth: true
                                                Layout.minimumWidth: 0
                                                visible: !rowWrap.expanded && rowWrap.entry.shown.length > 0
                                                text: rowWrap.entry.shown
                                                wrapMode: Text.NoWrap
                                                maximumLineCount: 1
                                                elide: Text.ElideRight
                                                selected: checkButton.highlighted || checkButton.down
                                                Accessible.ignored: true
                                            }
                                        }

                                        Kirigami.Icon {
                                            Layout.alignment: Qt.AlignTop
                                            Layout.topMargin: 2
                                            implicitWidth: Kirigami.Units.iconSizes.small
                                            implicitHeight: Kirigami.Units.iconSizes.small
                                            source: rowWrap.expanded ? "go-down-symbolic" : "go-next-symbolic"
                                            Accessible.ignored: true
                                        }
                                    }
                                }

                                // Expanded detail drawer (full unwrapped plain text + Copy ID)
                                ColumnLayout {
                                    visible: rowWrap.expanded
                                    Layout.fillWidth: true
                                    Layout.leftMargin: Kirigami.Units.largeSpacing + Kirigami.Units.smallSpacing
                                        + Kirigami.Units.iconSizes.small + Kirigami.Units.largeSpacing * 0.75
                                    Layout.rightMargin: Kirigami.Units.largeSpacing + Kirigami.Units.smallSpacing
                                    Layout.bottomMargin: Kirigami.Units.largeSpacing * 0.9
                                    spacing: Kirigami.Units.smallSpacing

                                    SecondaryLabel {
                                        objectName: "detail"
                                        Layout.fillWidth: true
                                        Layout.minimumWidth: 0
                                        visible: rowWrap.entry.shown.length > 0
                                        text: rowWrap.entry.shown
                                        wrapMode: Text.Wrap
                                        Accessible.ignored: true
                                    }

                                    RowLayout {
                                        Layout.fillWidth: true
                                        spacing: Kirigami.Units.smallSpacing

                                        SecondaryLabel {
                                            Layout.fillWidth: true
                                            Layout.minimumWidth: 0
                                            text: "Check ID: " + rowWrap.entry.checkId
                                            font.family: "monospace"
                                            font.pointSize: Kirigami.Theme.smallFont.pointSize
                                            wrapMode: Text.Wrap
                                            Accessible.ignored: true
                                        }
                                        Controls.Button {
                                            objectName: "copyId-" + rowWrap.entry.checkId
                                            text: "Copy ID"
                                            icon.name: "edit-copy"
                                            Accessible.name: "Copy check ID " + rowWrap.entry.checkId
                                            onClicked: root.copyCheckId(rowWrap.entry.checkId)
                                        }
                                    }
                                }
                            }
                        }
                    }
                }
            }

            // Explicit handoff to create a share-safe support report in the
            // terminal UI (zero automatic report creation or camera probes).
            SectionCard {
                id: supportReportCard
                objectName: "supportReportCard"
                title: "Support report"
                caption: "Created explicitly in irlume"
                maxWidth: root.cardMaxWidth
                cardWidth: root.cardWidth
                visible: root.loaded && checks.count > 0

                readonly property real innerRoom: Math.max(Kirigami.Units.gridUnit * 10,
                    root.cardWidth - 2 * (Kirigami.Units.largeSpacing + Kirigami.Units.smallSpacing) - 2)

                Item {
                    Layout.fillWidth: true
                    implicitHeight: supportBody.implicitHeight + 2 * Kirigami.Units.largeSpacing

                    ColumnLayout {
                        id: supportBody
                        anchors.left: parent.left
                        anchors.right: parent.right
                        anchors.top: parent.top
                        anchors.leftMargin: Kirigami.Units.largeSpacing + Kirigami.Units.smallSpacing
                        anchors.rightMargin: Kirigami.Units.largeSpacing + Kirigami.Units.smallSpacing
                        anchors.topMargin: Kirigami.Units.largeSpacing
                        spacing: Kirigami.Units.smallSpacing

                        SecondaryLabel {
                            objectName: "supportReportNotice"
                            Layout.fillWidth: true
                            Layout.minimumWidth: 0
                            wrapMode: Text.Wrap
                            text: "No report is created automatically and no camera probe runs from here. "
                                + "In irlume, choose Create Support Report explicitly. "
                                + "The in-terminal preview can be truncated; inspect the full file before sharing."
                        }

                        SecondaryLabel {
                            objectName: "supportReportFallbackNotice"
                            Layout.fillWidth: true
                            Layout.minimumWidth: 0
                            visible: root.desktopEntryFallback || !root.terminalLauncherPresent
                            wrapMode: Text.Wrap
                            text: root.desktopEntryFallback
                                ? "Opened via the desktop entry without a page link: in irlume, open Diagnostics -> Create Support Report."
                                : "Desktop entry fallback only (xdg-terminal-exec not found): after irlume opens, go to Diagnostics -> Create Support Report."
                        }

                        Controls.Button {
                            id: supportReportButton
                            objectName: "supportReportButton"
                            Layout.alignment: Qt.AlignLeft
                            Layout.maximumWidth: supportReportCard.innerRoom
                            text: "Open Diagnostics to create a support report"
                            Accessible.name: supportReportButton.text
                            onClicked: root.launch()

                            contentItem: RowLayout {
                                spacing: Kirigami.Units.smallSpacing

                                Kirigami.Icon {
                                    implicitWidth: Kirigami.Units.iconSizes.small
                                    implicitHeight: Kirigami.Units.iconSizes.small
                                    source: "utilities-terminal"
                                    Accessible.ignored: true
                                }

                                Controls.Label {
                                    Layout.fillWidth: true
                                    Layout.minimumWidth: 0
                                    text: supportReportButton.text
                                    textFormat: Text.PlainText
                                    wrapMode: Text.Wrap
                                    color: supportReportButton.down || supportReportButton.highlighted
                                        ? Kirigami.Theme.highlightedTextColor : Kirigami.Theme.textColor
                                    Accessible.ignored: true
                                }
                            }
                        }
                    }
                }
            }
        }
    }

    footer: PageFooter {
        busy: root.pending
        busyText: root.doc === null ? "" : "Running the diagnostics…"
        noticeText: root.copyNotice
        active: root.isCurrentPage
        secondaryActionText: root.loaded && checks.count > 0 ? "Copy check IDs and states" : ""
        secondaryActionIcon: "edit-copy"
        actionText: root.loaded && !root.needsLook ? "Open irlume" : ""
        onSecondaryActionTriggered: root.copySummary()
        onActionTriggered: root.launch()
        onRefreshRequested: root.refresh()
    }
}
