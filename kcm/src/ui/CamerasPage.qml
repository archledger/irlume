// SPDX-FileCopyrightText: 2026 Wisbendji Fimerlus <archledger236@gmail.com>
// SPDX-License-Identifier: GPL-3.0-or-later
//
// Cameras: the read-only V4L2/sysfs census document rendered as grouped
// physical-device cards (paired RGB + IR nodes sharing a passive USB ID group
// together; unpaired and MIPI entries render individually) with plain-text
// wrapping evidence chips. Picking the pair happens in the TUI.
pragma ComponentBehavior: Bound

import QtQuick
import QtQuick.Layouts
import QtQuick.Controls as Controls
import org.kde.kirigami as Kirigami
import org.kde.kcmutils as KCMUtils

import "labels.js" as L

KCMUtils.SimpleKCM {
    id: root

    title: "Cameras"

    property var doc: null
    property bool pending: false
    property string failure: ""
    property string launchFailure: ""

    readonly property bool loaded: root.doc !== null && root.doc.ok === true
    readonly property bool cliFound: kcm.irlumePath().length > 0
    readonly property real cardMaxWidth: Kirigami.Units.gridUnit * 38
    readonly property real cardWidth: Math.min(root.cardMaxWidth,
        Math.max(Kirigami.Units.gridUnit * 14,
            root.width - root.leftPadding - root.rightPadding - Kirigami.Units.gridUnit * 2))
    readonly property var censusData: root.loaded && root.doc.data ? root.doc.data : ({})
    readonly property var entries: L.list(root.censusData.entries)
    readonly property var devices: root.entries.filter(entry => !L.censusIsAside(entry || {}))
    readonly property var asides: root.entries.filter(entry => L.censusIsAside(entry || {}))
    readonly property string listingError: L.text(root.censusData.listing_error)

    // Group paired USB camera nodes sharing the same passive USB ID into one
    // physical-device card while keeping model order intact.
    readonly property var deviceGroups: {
        const groups = [];
        const byUsb = {};
        for (let i = 0; i < root.devices.length; ++i) {
            const entry = root.devices[i] || {};
            const usbId = L.censusUsbId(entry);
            if (entry.paired === true && usbId.length > 0) {
                if (!(usbId in byUsb)) {
                    const g = {
                        title: L.censusLocation(entry) || "Camera device",
                        usbId: usbId,
                        paired: true,
                        items: []
                    };
                    byUsb[usbId] = g;
                    groups.push(g);
                }
                byUsb[usbId].items.push(entry);
            } else {
                groups.push({
                    title: L.censusLocation(entry) || (L.text(entry.node).length > 0 ? "Camera device" : "Camera hardware"),
                    usbId: usbId,
                    paired: entry.paired === true,
                    items: [entry]
                });
            }
        }
        return groups;
    }

    // "/dev/video1, /dev/video3 (metadata interfaces, not cameras)", one
    // group per class.
    readonly property string asideText: {
        const groups = {};
        const order = [];
        for (const entry of root.asides) {
            const key = L.text(entry["class"]);
            if (!(key in groups)) {
                groups[key] = [];
                order.push(key);
            }
            groups[key].push(L.censusTitle(entry).split(": ")[0]);
        }
        const parts = [];
        for (const key of order) {
            const nodes = groups[key];
            let what;
            if (key === "metadata_only") {
                what = nodes.length === 1 ? "metadata interface, not a camera" : "metadata interfaces, not cameras";
            } else if (key === "dummy_node") {
                what = nodes.length === 1 ? "test device, not hardware" : "test devices, not hardware";
            } else {
                what = L.censusClass({"class": key});
            }
            parts.push(nodes.join(", ") + " (" + what + ")");
        }
        return parts.join("; ");
    }

    readonly property var shutterNodes: root.entries
        .filter(entry => entry && entry.privacy_engaged === true)
        .map(entry => L.text(entry.node).length > 0 ? L.text(entry.node) : L.censusTitle(entry))

    function groupVerdictBadge(items) {
        let hasShutter = false;
        let worst = L.GOOD;
        let worstWord = "Supported";
        for (let i = 0; i < items.length; ++i) {
            const it = items[i] || {};
            if (it.privacy_engaged === true) {
                hasShutter = true;
            }
            const lvl = L.censusVerdictLevel(it.verdict);
            if (lvl === L.PROBLEM) {
                worst = L.PROBLEM;
                worstWord = L.censusVerdictWord(it.verdict);
            } else if (lvl === L.ATTENTION && worst !== L.PROBLEM) {
                worst = L.ATTENTION;
                worstWord = L.censusVerdictWord(it.verdict);
            } else if (lvl === L.UNKNOWN && worst === L.GOOD) {
                worst = L.UNKNOWN;
                worstWord = L.censusVerdictWord(it.verdict);
            }
        }
        if (worst === L.PROBLEM) {
            return {level: worst, word: worstWord};
        }
        if (hasShutter) {
            return {level: L.ATTENTION, word: "Shutter closed"};
        }
        return {level: worst, word: worstWord};
    }

    function refresh() {
        root.failure = "";
        root.pending = true;
        kcm.request("census");
    }

    function launch() {
        root.launchFailure = "";
        kcm.launchTui("cameras", "cameras");
    }

    Component.onCompleted: root.refresh()

    Connections {
        target: kcm

        function onDocumentReady(name, document) {
            if (name === "census") {
                root.doc = document;
                root.failure = "";
                root.pending = false;
            }
        }
        function onRequestFailed(name, reason) {
            if (name === "census") {
                root.doc = null;
                root.failure = reason;
                root.pending = false;
            }
        }
        function onLaunchFailed(origin, reason) {
            if (origin === "cameras") {
                root.launchFailure = reason;
            }
        }
    }

    header: ColumnLayout {
        spacing: 0

        PageMessage {
            objectName: "requestMessage"
            action: "list the cameras"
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
            objectName: "shutterMessage"
            Layout.fillWidth: true
            position: Kirigami.InlineMessage.Position.Header
            visible: root.shutterNodes.length > 0
            type: Kirigami.MessageType.Warning
            text: root.shutterNodes.length === 1
                  ? ("The privacy shutter on " + root.shutterNodes[0] + " is closed; that camera sees nothing until it is opened.")
                  : ("The privacy shutters on " + root.shutterNodes.join(", ") + " are closed; those cameras see nothing until they are opened.")
        }
        Kirigami.InlineMessage {
            objectName: "listingMessage"
            Layout.fillWidth: true
            position: Kirigami.InlineMessage.Position.Header
            visible: root.listingError.length > 0
            type: Kirigami.MessageType.Warning
            text: "The list may be incomplete: the devices could not all be listed ("
                + L.breakable(root.listingError, 160) + ")."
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
            text: "Classifying camera devices…"
        }

        Kirigami.PlaceholderMessage {
            objectName: "empty"
            Layout.alignment: Qt.AlignHCenter
            Layout.fillWidth: true
            Layout.maximumWidth: root.cardMaxWidth
            Layout.topMargin: Kirigami.Units.gridUnit * 2
            Layout.leftMargin: Kirigami.Units.largeSpacing
            Layout.rightMargin: Kirigami.Units.largeSpacing
            visible: root.devices.length === 0 && !(root.doc === null && root.pending)
            icon.name: root.loaded ? "camera-video" : "dialog-warning"
            text: root.loaded ? "No cameras found" : "No camera list available"
            explanation: !root.loaded ? "The message at the top says why. Refresh to ask again."
                : root.listingError.length > 0 ? "The device list could not be read completely."
                : root.asides.length > 0 ? "Only devices that are not cameras were found."
                : "No camera-like devices were found on this machine."
        }

        RowLayout {
            Layout.alignment: Qt.AlignHCenter
            Layout.fillWidth: true
            Layout.maximumWidth: root.cardMaxWidth
            Layout.leftMargin: Kirigami.Units.smallSpacing
            Layout.rightMargin: Kirigami.Units.smallSpacing
            visible: root.devices.length > 0
            spacing: Kirigami.Units.smallSpacing

            SecondaryLabel {
                Layout.fillWidth: true
                Layout.minimumWidth: 0
                text: "Detected camera hardware"
                font.weight: Font.DemiBold
                wrapMode: Text.Wrap
            }
            SecondaryLabel {
                Layout.maximumWidth: Math.max(Kirigami.Units.gridUnit * 6, Math.floor(root.cardWidth * 0.55))
                text: "Read-only V4L2/sysfs census"
                font: Kirigami.Theme.smallFont
                wrapMode: Text.Wrap
                horizontalAlignment: Text.AlignRight
            }
        }

        // Dedicated container for the Repeater so delegates keep strict model order.
        ColumnLayout {
            objectName: "deviceList"
            Layout.alignment: Qt.AlignHCenter
            Layout.fillWidth: true
            Layout.maximumWidth: root.cardMaxWidth
            spacing: Kirigami.Units.largeSpacing
            visible: root.devices.length > 0

            Repeater {
                model: root.deviceGroups

                delegate: SectionCard {
                    id: groupCard
                    required property var modelData
                    readonly property var group: groupCard.modelData || ({items: []})
                    readonly property var badge: root.groupVerdictBadge(groupCard.group.items || [])
                    readonly property real innerRoom: Math.max(Kirigami.Units.gridUnit * 10,
                        root.cardWidth - 2 * (Kirigami.Units.largeSpacing + Kirigami.Units.smallSpacing) - 2)

                    maxWidth: root.cardMaxWidth
                    cardWidth: root.cardWidth

                    // Device Card Header
                    Rectangle {
                        Layout.fillWidth: true
                        implicitHeight: headerFlow.implicitHeight + 2 * Kirigami.Units.largeSpacing * 0.75
                        color: Kirigami.ColorUtils.linearInterpolation(Kirigami.Theme.backgroundColor, Kirigami.Theme.textColor, 0.05)

                        Flow {
                            id: headerFlow
                            anchors.left: parent.left
                            anchors.right: parent.right
                            anchors.top: parent.top
                            anchors.leftMargin: Kirigami.Units.largeSpacing + Kirigami.Units.smallSpacing
                            anchors.rightMargin: Kirigami.Units.largeSpacing + Kirigami.Units.smallSpacing
                            anchors.topMargin: Kirigami.Units.largeSpacing * 0.75
                            spacing: Kirigami.Units.smallSpacing

                            RowLayout {
                                spacing: Kirigami.Units.smallSpacing
                                width: Math.min(Math.ceil(implicitWidth) + 1, groupCard.innerRoom)

                                Kirigami.Icon {
                                    implicitWidth: Kirigami.Units.iconSizes.small
                                    implicitHeight: Kirigami.Units.iconSizes.small
                                    source: "camera-video"
                                    Accessible.ignored: true
                                }
                                Controls.Label {
                                    Layout.fillWidth: true
                                    Layout.minimumWidth: 0
                                    text: groupCard.group.title
                                    textFormat: Text.PlainText
                                    font.weight: Font.DemiBold
                                    wrapMode: Text.Wrap
                                }
                            }

                            StatusBadge {
                                visible: groupCard.group.usbId.length > 0
                                text: groupCard.group.usbId
                                level: "chip"
                                maxWidth: groupCard.innerRoom
                            }

                            StatusBadge {
                                visible: groupCard.group.paired === true
                                text: "RGB + IR pair"
                                level: "info"
                                maxWidth: groupCard.innerRoom
                            }

                            StatusBadge {
                                text: groupCard.badge.word
                                level: groupCard.badge.level
                                maxWidth: groupCard.innerRoom
                            }
                        }

                        Rectangle {
                            anchors.left: parent.left
                            anchors.right: parent.right
                            anchors.bottom: parent.bottom
                            height: 1
                            color: Kirigami.ColorUtils.linearInterpolation(Kirigami.Theme.backgroundColor, Kirigami.Theme.textColor, 0.10)
                        }
                    }

                    // Individual sensor stream rows inside this physical device card
                    ColumnLayout {
                        Layout.fillWidth: true
                        spacing: 0

                        Repeater {
                            model: groupCard.group.items || []

                            delegate: Item {
                                id: device
                                required property int index
                                required property var modelData
                                readonly property var entry: device.modelData || ({})
                                readonly property string nodePath: L.text(device.entry.node)
                                readonly property string roleTitle: {
                                    const cls = L.censusClass(device.entry);
                                    if (device.nodePath.length === 0) {
                                        return L.censusTitle(device.entry);
                                    }
                                    return cls.length > 0 ? (cls.charAt(0).toUpperCase() + cls.slice(1)) : device.nodePath;
                                }
                                readonly property string level: device.entry.privacy_engaged === true
                                    ? L.ATTENTION : L.censusVerdictLevel(device.entry.verdict)
                                readonly property var evidenceList: L.list(device.entry.evidence)
                                readonly property real streamTextRoom: Math.max(Kirigami.Units.gridUnit * 8,
                                    groupCard.innerRoom - Kirigami.Units.iconSizes.small - Kirigami.Units.largeSpacing)

                                objectName: "device-" + device.nodePath
                                Layout.fillWidth: true
                                implicitHeight: streamRow.implicitHeight + 2 * Kirigami.Units.largeSpacing + (device.index > 0 ? 1 : 0)

                                Accessible.role: Accessible.StaticText
                                Accessible.name: L.censusTitle(device.entry) + ", " + L.censusVerdictWord(device.entry.verdict)
                                    + (device.entry.paired === true ? ", " + L.pairedText : "")
                                Accessible.description: [L.text(device.entry.note), device.evidenceList.join(" · ")]
                                    .filter(part => part.length > 0).join(". ")

                                Rectangle {
                                    anchors.left: parent.left
                                    anchors.right: parent.right
                                    anchors.top: parent.top
                                    height: 1
                                    visible: device.index > 0
                                    color: Kirigami.ColorUtils.linearInterpolation(Kirigami.Theme.backgroundColor, Kirigami.Theme.textColor, 0.09)
                                }

                                RowLayout {
                                    id: streamRow
                                    anchors.left: parent.left
                                    anchors.right: parent.right
                                    anchors.top: parent.top
                                    anchors.leftMargin: Kirigami.Units.largeSpacing + Kirigami.Units.smallSpacing
                                    anchors.rightMargin: Kirigami.Units.largeSpacing + Kirigami.Units.smallSpacing
                                    anchors.topMargin: Kirigami.Units.largeSpacing + (device.index > 0 ? 1 : 0)
                                    spacing: Kirigami.Units.largeSpacing * 0.75

                                    Kirigami.Icon {
                                        Layout.alignment: Qt.AlignTop
                                        Layout.topMargin: 2
                                        implicitWidth: Kirigami.Units.iconSizes.small
                                        implicitHeight: Kirigami.Units.iconSizes.small
                                        source: L.levelIcon(device.level)
                                        Accessible.ignored: true
                                    }

                                    ColumnLayout {
                                        Layout.fillWidth: true
                                        Layout.minimumWidth: 0
                                        spacing: Kirigami.Units.smallSpacing * 0.75

                                        Flow {
                                            Layout.fillWidth: true
                                            spacing: Kirigami.Units.smallSpacing

                                            Controls.Label {
                                                width: Math.min(Math.ceil(implicitWidth) + 1, device.streamTextRoom)
                                                text: device.roleTitle
                                                textFormat: Text.PlainText
                                                font.weight: Font.DemiBold
                                                wrapMode: Text.Wrap
                                                Accessible.ignored: true
                                            }

                                            StatusBadge {
                                                visible: device.nodePath.length > 0
                                                text: device.nodePath
                                                level: "chip"
                                                maxWidth: device.streamTextRoom
                                            }
                                        }

                                        Controls.Label {
                                            Layout.fillWidth: true
                                            Layout.minimumWidth: 0
                                            text: L.censusVerdictWord(device.entry.verdict)
                                                + (device.entry.paired === true ? " · " + L.pairedText : "")
                                            textFormat: Text.PlainText
                                            wrapMode: Text.Wrap
                                            color: device.level === L.GOOD ? Kirigami.Theme.positiveTextColor
                                                 : device.level === L.ATTENTION ? Kirigami.Theme.neutralTextColor
                                                 : device.level === L.PROBLEM ? Kirigami.Theme.negativeTextColor
                                                 : Kirigami.Theme.textColor
                                            Accessible.ignored: true
                                        }

                                        Controls.Label {
                                            Layout.fillWidth: true
                                            Layout.minimumWidth: 0
                                            visible: text.length > 0
                                            text: L.text(device.entry.note)
                                            textFormat: Text.PlainText
                                            wrapMode: Text.Wrap
                                            Accessible.ignored: true
                                        }

                                        Flow {
                                            Layout.fillWidth: true
                                            visible: device.evidenceList.length > 0
                                            spacing: Kirigami.Units.smallSpacing

                                            Repeater {
                                                model: device.evidenceList

                                                delegate: StatusBadge {
                                                    required property var modelData
                                                    text: L.text(modelData)
                                                    level: "chip"
                                                    labelObjectName: "evidence"
                                                    maxWidth: device.streamTextRoom
                                                }
                                            }
                                        }
                                    }
                                }
                            }
                        }
                    }
                }
            }
        }

        // Non-camera interfaces card (metadata nodes, dummy test devices)
        SectionCard {
            maxWidth: root.cardMaxWidth
            cardWidth: root.cardWidth
            visible: root.asideText.length > 0

            Item {
                Layout.fillWidth: true
                implicitHeight: asideRow.implicitHeight + 2 * Kirigami.Units.largeSpacing

                RowLayout {
                    id: asideRow
                    anchors.left: parent.left
                    anchors.right: parent.right
                    anchors.top: parent.top
                    anchors.leftMargin: Kirigami.Units.largeSpacing + Kirigami.Units.smallSpacing
                    anchors.rightMargin: Kirigami.Units.largeSpacing + Kirigami.Units.smallSpacing
                    anchors.topMargin: Kirigami.Units.largeSpacing
                    spacing: Kirigami.Units.largeSpacing * 0.75

                    Kirigami.Icon {
                        Layout.alignment: Qt.AlignTop
                        Layout.topMargin: 2
                        implicitWidth: Kirigami.Units.iconSizes.small
                        implicitHeight: Kirigami.Units.iconSizes.small
                        source: L.levelIcon(L.NEUTRAL)
                        Accessible.ignored: true
                    }

                    ColumnLayout {
                        Layout.fillWidth: true
                        Layout.minimumWidth: 0
                        spacing: 2

                        Controls.Label {
                            Layout.fillWidth: true
                            Layout.minimumWidth: 0
                            text: "Non-camera interfaces"
                            textFormat: Text.PlainText
                            font.weight: Font.DemiBold
                            wrapMode: Text.Wrap
                        }
                        SecondaryLabel {
                            objectName: "alsoFound"
                            Layout.fillWidth: true
                            Layout.minimumWidth: 0
                            text: "Also found: " + root.asideText + "."
                            wrapMode: Text.Wrap
                        }
                    }
                }
            }
        }
    }

    footer: PageFooter {
        busy: root.pending
        busyText: root.doc === null ? "" : "Classifying camera devices…"
        active: root.isCurrentPage
        actionText: root.loaded ? "Pick the camera pair in irlume" : ""
        onActionTriggered: root.launch()
        onRefreshRequested: root.refresh()
    }
}
