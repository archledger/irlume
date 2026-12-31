// SPDX-FileCopyrightText: 2026 Wisbendji Fimerlus <archledger236@gmail.com>
// SPDX-License-Identifier: GPL-3.0-or-later
//
// Test stand-in for IrlumeKcm (kcm/src/irlumekcm.h): the same QML-facing
// surface, loaded the same way System Settings loads the module, but it
// answers request() from fixture files instead of running the irlume CLI.
// Built as a plugin named kcm_irlume in a test-only directory; never
// installed.
#pragma once

#include <KQuickConfigModule>

#include <QString>
#include <QStringList>
#include <QVariantList>
#include <QVariantMap>

class IrlumeFixtureKcm : public KQuickConfigModule
{
    Q_OBJECT
    Q_PROPERTY(int outstanding READ outstanding NOTIFY outstandingChanged)
    Q_PROPERTY(QStringList requests READ requests NOTIFY requestsChanged)
    Q_PROPERTY(QStringList launches READ launches NOTIFY launchesChanged)
    Q_PROPERTY(QString lastCopied READ lastCopied NOTIFY lastCopiedChanged)

public:
    /// args: the fixture directory, then the answer delay in ms.
    IrlumeFixtureKcm(QObject *parent, const KPluginMetaData &data, const QVariantList &args);
    ~IrlumeFixtureKcm() override;

    Q_INVOKABLE [[nodiscard]] QString irlumePath() const;
    Q_INVOKABLE [[nodiscard]] bool hasTerminalLauncher() const;
    Q_INVOKABLE void setHasTerminalLauncher(bool available);
    /// Answers from <fixtures>/<name>.json (documentReady) or
    /// <name>.fail.txt (requestFailed with its first line), after the
    /// delay; an unknown name is refused synchronously, as the bridge does.
    Q_INVOKABLE void request(const QString &name);
    /// Records the page; nothing is launched.
    Q_INVOKABLE void launchTui(const QString &page, const QString &origin);
    /// Records copied plain text without touching the host clipboard.
    Q_INVOKABLE void copyToClipboard(const QString &text);
    /// Reports a launch failure to `origin`, as the real module does.
    Q_INVOKABLE void failLaunch(const QString &origin, const QString &reason);
    /// Reports a desktop-entry fallback launch (no deep link) to `origin`.
    Q_INVOKABLE void notifyLaunchFallback(const QString &origin, const QString &page);
    /// Emits documentReady/requestFailed directly for race-condition tests.
    Q_INVOKABLE void emitDocumentReady(const QString &name, const QVariantMap &doc);
    Q_INVOKABLE void emitRequestFailed(const QString &name, const QString &reason);

    /// Requests not answered yet.
    [[nodiscard]] int outstanding() const;
    [[nodiscard]] QStringList requests() const;
    [[nodiscard]] QStringList launches() const;
    [[nodiscard]] QString lastCopied() const;

Q_SIGNALS:
    void documentReady(const QString &name, const QVariantMap &doc);
    void requestFailed(const QString &name, const QString &reason);
    void launchFailed(const QString &origin, const QString &reason);
    void launchFallbackUsed(const QString &origin, const QString &page);
    void outstandingChanged();
    void requestsChanged();
    void launchesChanged();
    void lastCopiedChanged();

private:
    QString m_fixtures;
    int m_delayMs = 10;
    int m_outstanding = 0;
    QStringList m_requests;
    QStringList m_launches;
    QString m_lastCopied;
    bool m_hasTerminalLauncher = true;
};
