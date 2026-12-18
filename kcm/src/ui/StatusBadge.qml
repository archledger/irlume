// SPDX-FileCopyrightText: 2026 Wisbendji Fimerlus <archledger236@gmail.com>
// SPDX-License-Identifier: GPL-3.0-or-later
//
// Compact plain-text pill badge or metadata chip adapted to the active
// Kirigami theme. Wraps safely inside `maxWidth` so long evidence strings
// never overflow narrow windows.
pragma ComponentBehavior: Bound

import QtQuick
import QtQuick.Controls as Controls
import org.kde.kirigami as Kirigami

import "labels.js" as L

Rectangle {
    id: pill

    property string text: ""
    // "good", "attention", "problem", "info", "neutral", or "chip" (subtle monospace tag).
    property string level: L.NEUTRAL
    property bool monospace: pill.level === "chip"
    property real maxWidth: Kirigami.Units.gridUnit * 20
    property string labelObjectName: ""

    readonly property int padX: Kirigami.Units.smallSpacing + 3
    readonly property int padY: Math.max(2, Math.round(Kirigami.Units.smallSpacing * 0.5))
    readonly property real innerMax: Math.max(Kirigami.Units.gridUnit * 4, pill.maxWidth - 2 * pill.padX)

    readonly property color semanticAccent: {
        switch (pill.level) {
        case L.GOOD: return Kirigami.Theme.positiveTextColor;
        case L.ATTENTION: return Kirigami.Theme.neutralTextColor;
        case L.PROBLEM: return Kirigami.Theme.negativeTextColor;
        case "info": return Kirigami.Theme.highlightColor;
        default: return Kirigami.Theme.textColor;
        }
    }

    visible: pill.text.length > 0
    radius: pill.level === "chip" ? Kirigami.Units.smallSpacing : Math.round(height / 2)
    color: pill.level === "chip" || pill.level === L.NEUTRAL || pill.level === L.UNKNOWN
        ? Kirigami.ColorUtils.linearInterpolation(Kirigami.Theme.backgroundColor, Kirigami.Theme.textColor, 0.07)
        : Kirigami.ColorUtils.linearInterpolation(Kirigami.Theme.backgroundColor, pill.semanticAccent, 0.14)
    border.width: 1
    border.color: pill.level === "chip" || pill.level === L.NEUTRAL || pill.level === L.UNKNOWN
        ? Kirigami.ColorUtils.linearInterpolation(Kirigami.Theme.backgroundColor, Kirigami.Theme.textColor, 0.15)
        : Kirigami.ColorUtils.linearInterpolation(Kirigami.Theme.backgroundColor, pill.semanticAccent, 0.42)

    implicitWidth: Math.min(pill.maxWidth, Math.ceil(label.implicitWidth) + 1 + 2 * pill.padX)
    implicitHeight: Math.ceil(label.implicitHeight) + 2 * pill.padY

    Controls.Label {
        id: label
        objectName: pill.labelObjectName
        x: pill.padX
        y: pill.padY
        width: Math.min(Math.ceil(implicitWidth) + 1, pill.innerMax)
        text: pill.text
        textFormat: Text.PlainText
        wrapMode: Text.Wrap
        font.family: pill.monospace ? "monospace" : Kirigami.Theme.smallFont.family
        font.pointSize: Kirigami.Theme.smallFont.pointSize
        font.weight: pill.level === "chip" ? Font.Normal : Font.DemiBold
        color: {
            if (pill.level === L.GOOD || pill.level === L.ATTENTION || pill.level === L.PROBLEM) {
                return Kirigami.ColorUtils.linearInterpolation(pill.semanticAccent, Kirigami.Theme.textColor, 0.25);
            }
            if (pill.level === "info") {
                return Kirigami.ColorUtils.linearInterpolation(Kirigami.Theme.highlightColor, Kirigami.Theme.textColor, 0.2);
            }
            return Kirigami.ColorUtils.linearInterpolation(Kirigami.Theme.textColor, Kirigami.Theme.backgroundColor, 0.22);
        }
        Accessible.ignored: true
    }
}
