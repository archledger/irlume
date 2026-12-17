// SPDX-FileCopyrightText: 2026 Wisbendji Fimerlus <archledger236@gmail.com>
// SPDX-License-Identifier: GPL-3.0-or-later
//
// Grouped surface card matching modern KDE Plasma 6 System Settings pages
// without adding a kirigami-addons dependency (keeps the Qt 6.5 / KF 6.2 floor).
pragma ComponentBehavior: Bound

import QtQuick
import QtQuick.Layouts
import org.kde.kirigami as Kirigami

ColumnLayout {
    id: section

    property string title: ""
    property string caption: ""
    property real maxWidth: Kirigami.Units.gridUnit * 38
    // Optional explicit width budget computed from the page width so nested
    // rows can compute wrapping thresholds without layout feedback loops.
    property real cardWidth: section.maxWidth
    // Optional semantic card fill/border ("good", "attention", "problem", or "").
    property string tintLevel: ""
    // Exposed objectName hooks for the header row and card frame when tests
    // assert vertical ordering.
    property string headerObjectName: ""
    property string bodyObjectName: ""

    default property alias content: body.data

    readonly property color tintColor: {
        if (section.tintLevel === "good") {
            return Kirigami.Theme.positiveTextColor;
        }
        if (section.tintLevel === "attention") {
            return Kirigami.Theme.neutralTextColor;
        }
        if (section.tintLevel === "problem") {
            return Kirigami.Theme.negativeTextColor;
        }
        return Kirigami.Theme.textColor;
    }

    Layout.alignment: Qt.AlignHCenter
    Layout.fillWidth: true
    Layout.maximumWidth: section.maxWidth
    spacing: Kirigami.Units.smallSpacing

    RowLayout {
        objectName: section.headerObjectName
        Layout.fillWidth: true
        Layout.leftMargin: Kirigami.Units.smallSpacing
        Layout.rightMargin: Kirigami.Units.smallSpacing
        visible: section.title.length > 0 || section.caption.length > 0
        spacing: Kirigami.Units.smallSpacing

        SecondaryLabel {
            Layout.fillWidth: true
            Layout.minimumWidth: 0
            visible: section.title.length > 0
            text: section.title
            font.weight: Font.DemiBold
            wrapMode: Text.Wrap
        }
        SecondaryLabel {
            Layout.maximumWidth: Math.max(Kirigami.Units.gridUnit * 6, Math.floor(section.cardWidth * 0.55))
            visible: section.caption.length > 0
            text: section.caption
            font: Kirigami.Theme.smallFont
            wrapMode: Text.Wrap
            horizontalAlignment: Text.AlignRight
        }
    }

    Rectangle {
        id: frame
        objectName: section.bodyObjectName
        Kirigami.Theme.colorSet: Kirigami.Theme.View
        Kirigami.Theme.inherit: false

        Layout.fillWidth: true
        implicitHeight: body.implicitHeight + 2
        radius: Math.round(Kirigami.Units.smallSpacing * 1.5)
        color: section.tintLevel.length > 0
            ? Kirigami.ColorUtils.linearInterpolation(Kirigami.Theme.backgroundColor, section.tintColor, 0.12)
            : Kirigami.Theme.backgroundColor
        border.width: 1
        border.color: section.tintLevel.length > 0
            ? Kirigami.ColorUtils.linearInterpolation(Kirigami.Theme.backgroundColor, section.tintColor, 0.42)
            : Kirigami.ColorUtils.linearInterpolation(Kirigami.Theme.backgroundColor, Kirigami.Theme.textColor, 0.14)

        ColumnLayout {
            id: body
            anchors.left: parent.left
            anchors.right: parent.right
            anchors.top: parent.top
            anchors.margins: 1
            spacing: 0
        }
    }
}
