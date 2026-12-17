// SPDX-FileCopyrightText: 2026 Wisbendji Fimerlus <archledger236@gmail.com>
// SPDX-License-Identifier: GPL-3.0-or-later
//
// Card row with a state icon, label, value, optional hint, and an optional
// inline action button or status badge on the right edge. Stacks the action
// below the text on narrow windows using the caller's top-down width budget
// so layout never loops.
pragma ComponentBehavior: Bound

import QtQuick
import QtQuick.Layouts
import QtQuick.Controls as Controls
import org.kde.kirigami as Kirigami

import "labels.js" as L

Item {
    id: row

    property string label: ""
    property string level: L.UNKNOWN
    property string value: ""
    property string hint: ""
    property string inlineTagText: ""
    property string inlineTagLevel: "info"
    property string badgeText: ""
    property string badgeLevel: row.level
    property string actionText: ""
    property string actionIcon: "utilities-terminal"
    property bool actionHighlighted: false
    property string actionObjectName: ""
    property bool showDivider: false
    property bool showValue: row.value.length > 0
    // Top-down width budget from the page (never read from this item's own width).
    property real rowWidth: Kirigami.Units.gridUnit * 34

    signal actionTriggered()

    readonly property bool hasRightSlot: row.actionText.length > 0 || row.badgeText.length > 0
    readonly property real padX: Kirigami.Units.largeSpacing + Kirigami.Units.smallSpacing
    readonly property real padY: Kirigami.Units.largeSpacing
    readonly property real innerRoom: Math.max(Kirigami.Units.gridUnit * 12, row.rowWidth - 2 * row.padX)
    readonly property real rightNaturalWidth: row.actionText.length > 0
        ? actionBtn.implicitWidth
        : (row.badgeText.length > 0 ? badgePill.implicitWidth : 0)
    // Keep the right slot beside the text when at least 11 gridUnits stay
    // available for the icon + label column; otherwise stack cleanly below.
    readonly property bool sideBySide: !row.hasRightSlot
        || (row.innerRoom - row.rightNaturalWidth - Kirigami.Units.largeSpacing) >= Kirigami.Units.gridUnit * 11
    readonly property real textColumnRoom: Math.max(Kirigami.Units.gridUnit * 8,
        (row.sideBySide && row.hasRightSlot
            ? (row.innerRoom - row.rightNaturalWidth - Kirigami.Units.largeSpacing)
            : row.innerRoom)
        - Kirigami.Units.iconSizes.small - Kirigami.Units.largeSpacing * 0.75)

    Layout.fillWidth: true
    implicitHeight: contentGrid.implicitHeight + 2 * row.padY + (row.showDivider ? 1 : 0)

    Accessible.role: Accessible.StaticText
    Accessible.name: row.label
        + (row.inlineTagText.length > 0 ? (" (" + row.inlineTagText + ")") : "")
        + (row.value.length > 0 ? (": " + row.value) : "")
        + " (" + L.levelWord(row.level) + ")"
        + (row.badgeText.length > 0 ? (", " + row.badgeText) : "")
    Accessible.description: row.hint

    Rectangle {
        anchors.left: parent.left
        anchors.right: parent.right
        anchors.top: parent.top
        height: 1
        visible: row.showDivider
        color: Kirigami.ColorUtils.linearInterpolation(Kirigami.Theme.backgroundColor, Kirigami.Theme.textColor, 0.09)
    }

    GridLayout {
        id: contentGrid
        anchors.left: parent.left
        anchors.right: parent.right
        anchors.top: parent.top
        anchors.leftMargin: row.padX
        anchors.rightMargin: row.padX
        anchors.topMargin: row.padY + (row.showDivider ? 1 : 0)
        columns: row.sideBySide ? 2 : 1
        columnSpacing: Kirigami.Units.largeSpacing
        rowSpacing: Kirigami.Units.smallSpacing

        RowLayout {
            Layout.fillWidth: true
            Layout.minimumWidth: 0
            spacing: Kirigami.Units.largeSpacing * 0.75

            FontMetrics {
                id: labelMetrics
                font: titleLabel.font
            }

            Kirigami.Icon {
                Layout.alignment: Qt.AlignTop
                Layout.topMargin: Math.max(0, Math.round((labelMetrics.height - height) / 2))
                implicitWidth: Kirigami.Units.iconSizes.small
                implicitHeight: Kirigami.Units.iconSizes.small
                source: L.levelIcon(row.level)
                Accessible.ignored: true
            }

            ColumnLayout {
                Layout.fillWidth: true
                Layout.minimumWidth: 0
                spacing: 2

                Flow {
                    Layout.fillWidth: true
                    spacing: Kirigami.Units.smallSpacing

                    Controls.Label {
                        id: titleLabel
                        width: Math.min(Math.ceil(implicitWidth) + 1, row.textColumnRoom)
                        text: row.label
                        textFormat: Text.PlainText
                        font.weight: Font.DemiBold
                        wrapMode: Text.Wrap
                        Accessible.ignored: true
                    }

                    StatusBadge {
                        visible: row.inlineTagText.length > 0
                        text: row.inlineTagText
                        level: row.inlineTagLevel
                        maxWidth: row.textColumnRoom
                    }
                }

                Controls.Label {
                    Layout.fillWidth: true
                    Layout.minimumWidth: 0
                    visible: row.showValue
                    text: row.value
                    textFormat: Text.PlainText
                    wrapMode: Text.Wrap
                    Accessible.ignored: true
                }

                SecondaryLabel {
                    Layout.fillWidth: true
                    Layout.minimumWidth: 0
                    visible: row.hint.length > 0
                    text: row.hint
                    wrapMode: Text.Wrap
                    Accessible.ignored: true
                }
            }
        }

        Item {
            visible: row.hasRightSlot
            Layout.alignment: row.sideBySide ? (Qt.AlignRight | Qt.AlignVCenter) : Qt.AlignLeft
            Layout.leftMargin: row.sideBySide ? 0 : (Kirigami.Units.iconSizes.small + Kirigami.Units.largeSpacing * 0.75)
            implicitWidth: row.actionText.length > 0 ? actionBtn.implicitWidth : badgePill.implicitWidth
            implicitHeight: row.actionText.length > 0 ? actionBtn.implicitHeight : badgePill.implicitHeight

            Controls.Button {
                id: actionBtn
                objectName: row.actionObjectName
                visible: row.actionText.length > 0
                text: row.actionText
                icon.name: row.actionIcon
                highlighted: row.actionHighlighted
                onClicked: row.actionTriggered()
            }

            StatusBadge {
                id: badgePill
                visible: row.actionText.length === 0 && row.badgeText.length > 0
                text: row.badgeText
                level: row.badgeLevel
                maxWidth: Math.max(Kirigami.Units.gridUnit * 8, row.innerRoom - Kirigami.Units.iconSizes.small * 2)
            }
        }
    }
}
