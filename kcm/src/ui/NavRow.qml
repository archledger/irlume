// SPDX-FileCopyrightText: 2026 Wisbendji Fimerlus <archledger236@gmail.com>
// SPDX-License-Identifier: GPL-3.0-or-later
//
// Clickable Plasma-style navigation row inside a SectionCard, with leading
// icon, title + subtitle, and trailing chevron or badge.
pragma ComponentBehavior: Bound

import QtQuick
import QtQuick.Layouts
import QtQuick.Controls as Controls
import org.kde.kirigami as Kirigami

import "labels.js" as L

Controls.ItemDelegate {
    id: nav

    property string title: ""
    property string subtitle: ""
    property string leadingIcon: ""
    property string trailingBadge: ""
    property bool showDivider: false
    property real rowWidth: Kirigami.Units.gridUnit * 34

    Layout.fillWidth: true
    hoverEnabled: true
    topPadding: Kirigami.Units.largeSpacing
    bottomPadding: Kirigami.Units.largeSpacing
    leftPadding: Kirigami.Units.largeSpacing + Kirigami.Units.smallSpacing
    rightPadding: Kirigami.Units.largeSpacing + Kirigami.Units.smallSpacing

    Accessible.name: nav.title
    Accessible.description: nav.trailingBadge.length > 0
        ? (nav.subtitle.length > 0 ? (nav.subtitle + ". " + nav.trailingBadge) : nav.trailingBadge)
        : nav.subtitle

    Keys.onReturnPressed: nav.clicked()
    Keys.onEnterPressed: nav.clicked()

    Rectangle {
        parent: nav
        anchors.left: parent.left
        anchors.right: parent.right
        anchors.top: parent.top
        height: 1
        visible: nav.showDivider
        color: Kirigami.ColorUtils.linearInterpolation(Kirigami.Theme.backgroundColor, Kirigami.Theme.textColor, 0.09)
    }

    contentItem: RowLayout {
        spacing: Kirigami.Units.largeSpacing * 0.75

        Kirigami.Icon {
            Layout.alignment: Qt.AlignVCenter
            implicitWidth: Kirigami.Units.iconSizes.smallMedium
            implicitHeight: Kirigami.Units.iconSizes.smallMedium
            source: nav.leadingIcon
            visible: nav.leadingIcon.length > 0
            Accessible.ignored: true
        }

        ColumnLayout {
            Layout.fillWidth: true
            Layout.minimumWidth: 0
            spacing: 2

            Controls.Label {
                Layout.fillWidth: true
                Layout.minimumWidth: 0
                text: nav.title
                textFormat: Text.PlainText
                font.weight: Font.DemiBold
                wrapMode: Text.Wrap
                color: (nav.highlighted || nav.down) ? Kirigami.Theme.highlightedTextColor : Kirigami.Theme.textColor
                Accessible.ignored: true
            }

            SecondaryLabel {
                Layout.fillWidth: true
                Layout.minimumWidth: 0
                visible: nav.subtitle.length > 0
                text: nav.subtitle
                wrapMode: Text.Wrap
                selected: nav.highlighted || nav.down
                Accessible.ignored: true
            }
        }

        StatusBadge {
            visible: nav.trailingBadge.length > 0
            text: nav.trailingBadge
            level: L.NEUTRAL
            maxWidth: Kirigami.Units.gridUnit * 10
        }

        Kirigami.Icon {
            visible: nav.trailingBadge.length === 0
            Layout.alignment: Qt.AlignVCenter
            implicitWidth: Kirigami.Units.iconSizes.small
            implicitHeight: Kirigami.Units.iconSizes.small
            source: "go-next-symbolic"
            Accessible.ignored: true
        }
    }
}
