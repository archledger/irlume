// SPDX-FileCopyrightText: 2026 Wisbendji Fimerlus <archledger236@gmail.com>
// SPDX-License-Identifier: GPL-3.0-or-later
//
// The footer every page shares: busy status, optional secondary action
// (such as Copy summary on Diagnostics), optional primary page action
// (which opens the irlume terminal interface), and Refresh with the
// platform's Refresh shortcut.
pragma ComponentBehavior: Bound

import QtQuick
import QtQuick.Layouts
import QtQuick.Controls as Controls
import org.kde.kirigami as Kirigami

Item {
    id: footer

    property bool busy: false
    // Shown while busy; a page leaves it empty while its loading
    // placeholder already says the same.
    property string busyText: ""
    // Optional brief status note when not busy (e.g., "Copied to clipboard").
    property string noticeText: ""
    // Only the page on screen reacts to the shortcut: the Overview stays on
    // the page stack while a detail page is open.
    property bool active: true
    property string actionText: ""
    property string actionIcon: "utilities-terminal"
    property string secondaryActionText: ""
    property string secondaryActionIcon: "edit-copy"

    signal actionTriggered()
    signal secondaryActionTriggered()
    signal refreshRequested()

    readonly property string statusLine: footer.busy ? footer.busyText : footer.noticeText

    // Whether the status text and the buttons fit on one line; otherwise the
    // buttons stack on the right (narrow windows, large fonts). Measured
    // from the buttons' own sizes and the footer's width, which the page
    // sets, so stacking never feeds back into the check.
    readonly property real buttonsWidth:
        (secondaryButton.visible ? secondaryButton.implicitWidth + Kirigami.Units.smallSpacing : 0)
        + (actionButton.visible ? actionButton.implicitWidth + Kirigami.Units.smallSpacing : 0)
        + refreshButton.implicitWidth
    readonly property bool oneLine: footer.buttonsWidth
        + (footer.statusLine.length > 0 ? Kirigami.Units.gridUnit * 6 : Kirigami.Units.gridUnit * 2)
        + 2 * Kirigami.Units.largeSpacing <= footer.width

    implicitHeight: row.implicitHeight + 2 * Kirigami.Units.smallSpacing
    implicitWidth: row.implicitWidth + 2 * Kirigami.Units.largeSpacing

    GridLayout {
        id: row
        anchors.fill: parent
        anchors.leftMargin: Kirigami.Units.largeSpacing
        anchors.rightMargin: Kirigami.Units.largeSpacing
        anchors.topMargin: Kirigami.Units.smallSpacing
        anchors.bottomMargin: Kirigami.Units.smallSpacing
        columns: footer.oneLine ? 4 : 1
        columnSpacing: Kirigami.Units.smallSpacing
        rowSpacing: Kirigami.Units.smallSpacing

        SecondaryLabel {
            Layout.fillWidth: true
            Layout.minimumWidth: 0
            visible: footer.oneLine || text.length > 0
            text: footer.statusLine
            elide: Text.ElideRight
        }
        Controls.Button {
            id: secondaryButton
            objectName: "footerSecondaryAction"
            Layout.alignment: Qt.AlignRight
            visible: footer.secondaryActionText.length > 0
            text: footer.secondaryActionText
            icon.name: footer.secondaryActionIcon
            onClicked: footer.secondaryActionTriggered()
        }
        Controls.Button {
            id: actionButton
            objectName: "footerAction"
            Layout.alignment: Qt.AlignRight
            visible: footer.actionText.length > 0
            text: footer.actionText
            icon.name: footer.actionIcon
            onClicked: footer.actionTriggered()
        }
        Controls.Button {
            id: refreshButton
            objectName: "footerRefresh"
            Layout.alignment: Qt.AlignRight
            text: "Refresh"
            icon.name: "view-refresh"
            enabled: !footer.busy
            onClicked: footer.refreshRequested()
        }
    }

    Shortcut {
        sequences: [StandardKey.Refresh]
        enabled: footer.active && !footer.busy
        onActivated: footer.refreshRequested()
    }
}
