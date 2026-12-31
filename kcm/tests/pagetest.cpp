// SPDX-FileCopyrightText: 2026 Wisbendji Fimerlus <archledger236@gmail.com>
// SPDX-License-Identifier: GPL-3.0-or-later
//
// Offscreen page test for the irlume KCM. Loads every page through
// KQuickConfigModuleLoader, the way System Settings does, with a stand-in
// module that answers from the fixture sets in kcm/tests/fixtures/ and the
// module's real QML (compiled into the stand-in at qrc:/kcm/kcm_irlume/).
// Each page is checked for every fixture set at a narrow and a wide size,
// before and after Refresh:
//   - no QML warning (a few environment lines are allowed by exact text);
//   - no text outside the page, and no text wider than its item;
//   - each check's detail and each device's evidence shown as plain text;
//   - rows in model order, actions outside the lists, section headers
//     with their counts, and the state and wording each fixture calls for.
// Exits non-zero when any check fails.
// Usage: kcm_pagetest [<stand-in module> <host.qml> <fixtures dir>]
// (the build supplies the defaults).

#include <KPluginFactory>
#include <KPluginMetaData>
#include <KQuickConfigModule>
#include <KQuickConfigModuleLoader>

#include <QAbstractItemModel>
#include <QAccessible>
#include <QApplication>
#include <QClipboard>
#include <QDir>
#include <QEventLoop>
#include <QFile>
#include <QFont>
#include <QGuiApplication>
#include <QMap>
#include <QMutex>
#include <QMutexLocker>
#include <QQmlComponent>
#include <QQmlEngine>
#include <QQmlListReference>
#include <QQuickItem>
#include <QQuickTextDocument>
#include <QQuickWindow>
#include <QSGRendererInterface>
#include <QTemporaryDir>
#include <QTextBlock>
#include <QTextDocument>
#include <QTextFormat>
#include <QTimer>

#include <cstdio>
#include <functional>
#include <initializer_list>
#include <memory>
#include <utility>

namespace
{
int g_failures = 0;
int g_checks = 0;
QString g_context;
QStringList g_warnings;

void check(bool ok, const QString &what)
{
    ++g_checks;
    if (!ok) {
        ++g_failures;
        std::printf("FAIL  %s: %s\n", qUtf8Printable(g_context), qUtf8Printable(what));
    }
}

// Lines the environment prints that say nothing about the module. Matched
// as exact substrings; anything else a page prints fails the test.
const QStringList kAllowedMessages = {
    // The offscreen platform plugin, once per window.
    QStringLiteral("This plugin does not support propagateSizeHints()"),
};

QMutex g_messageMutex;

void messageHandler(QtMsgType type, const QMessageLogContext &, const QString &message)
{
    if (type == QtDebugMsg || type == QtInfoMsg) {
        return;
    }
    QMutexLocker locker(&g_messageMutex);
    // Upstream Kirigami (6.33+ with Qt 6.12+) emits a multi-line non-bindable
    // QQuickRectangle::gradient warning inside PageRow.qml's transition
    // helper. Allow only that exact upstream QtWarningMsg and its immediate
    // continuation lines so any warning from kcm_irlume or any critical/fatal
    // message still fails.
    static bool skipKirigamiGradientContinuation = false;
    if (type == QtWarningMsg
        && message.contains(QLatin1String("org/kde/kirigami/controls/PageRow.qml:"))
        && message.contains(QLatin1String("depends on non-bindable properties:"))) {
        skipKirigamiGradientContinuation = true;
        return;
    }
    if (type == QtWarningMsg && skipKirigamiGradientContinuation
        && message.trimmed() == QLatin1String("QQuickRectangle::gradient")) {
        return;
    }
    skipKirigamiGradientContinuation = false;
    for (const QString &allowed : kAllowedMessages) {
        if (type == QtWarningMsg && message.contains(allowed)) {
            return;
        }
    }
    g_warnings << QStringLiteral("%1: %2").arg(g_context, message);
    std::fprintf(stderr, "warning [%s]: %s\n", qUtf8Printable(g_context), qUtf8Printable(message));
    if (type == QtFatalMsg) {
        std::abort();
    }
}

void spin(int ms)
{
    QEventLoop loop;
    QTimer::singleShot(ms, &loop, &QEventLoop::quit);
    loop.exec();
}

void waitSettled(QObject *module)
{
    for (int waited = 0; waited < 5000 && module->property("outstanding").toInt() > 0; waited += 10) {
        spin(10);
    }
    // Let bindings, layouts and polish settle.
    spin(150);
}

QList<QQuickItem *> allItems(QQuickItem *root)
{
    QList<QQuickItem *> out;
    QList<QQuickItem *> todo{root};
    while (!todo.isEmpty()) {
        QQuickItem *item = todo.takeFirst();
        out << item;
        todo << item->childItems();
    }
    return out;
}

QQuickItem *findItem(QQuickItem *root, const QString &name)
{
    const auto items = allItems(root);
    for (QQuickItem *item : items) {
        if (item->objectName() == name) {
            return item;
        }
    }
    return nullptr;
}

bool isDescendant(const QQuickItem *item, const QQuickItem *ancestor)
{
    for (const QQuickItem *p = item; p != nullptr; p = p->parentItem()) {
        if (p == ancestor) {
            return true;
        }
    }
    return false;
}

bool shown(const QQuickItem *item)
{
    return item != nullptr && item->isVisible() && item->opacity() > 0.0;
}

// The state the page checks read from the item tree: which text-bearing
// items (and detail/evidence labels) exist, and whether each is shown,
// sized and elided. A Refresh rebuilds list delegates over several event
// loop turns, so a fixed wait cannot say the tree has stopped changing;
// this signature can.
QString treeSignature(QQuickItem *root)
{
    QStringList parts;
    const auto items = allItems(root);
    for (const QQuickItem *item : items) {
        const QString name = item->objectName();
        const QVariant text = item->property("text");
        const bool bearing = text.isValid() && text.typeId() == QMetaType::QString && !text.toString().isEmpty();
        if (!bearing && name != QLatin1String("detail") && name != QLatin1String("evidence")) {
            continue;
        }
        const QVariant contentWidth = item->property("contentWidth");
        const QPointF origin = item->mapToScene(QPointF(0, 0));
        parts << QStringLiteral("%1|%2|%3|%4|%5x%6|%7@%8,%9")
                     .arg(QString::fromLatin1(item->metaObject()->className()), name, text.toString().left(60),
                          shown(item) ? QStringLiteral("y") : QStringLiteral("n"))
                     .arg(item->width())
                     .arg(item->height())
                     .arg(contentWidth.isValid() ? QString::number(contentWidth.toReal(), 'f', 1) : QString())
                     .arg(QString::number(origin.x(), 'f', 1), QString::number(origin.y(), 'f', 1));
    }
    parts.sort();
    return parts.join(QLatin1Char(';'));
}

// Wait until treeSignature stops changing: bindings, layouts, polish and
// lazy delegate creation have all landed. Bounded, like every other wait.
// The signature carries each item's scene position as well, because the
// bounds checks read painted coordinates: a page whose items only move
// has not settled yet either.
void waitLayoutStable(QQuickItem *page)
{
    QString signature = treeSignature(page);
    int stable = 0;
    for (int waited = 0; waited < 5000 && stable < 3; waited += 15) {
        spin(15);
        const QString next = treeSignature(page);
        if (next == signature) {
            ++stable;
        } else {
            signature = next;
            stable = 0;
        }
    }
    if (stable < 3) {
        // A page that never settles cannot be bounds-checked
        // deterministically: the checks would read a moving tree and
        // could pass by luck. That is a failure, not a warning.
        check(false, QStringLiteral("the item tree settles before the checks read it"));
    }
}

// The words an item shows: `text`, or `value` for a StatusRow.
QString textOf(const QQuickItem *item)
{
    if (item == nullptr) {
        return QString();
    }
    const QVariant text = item->property("text");
    return text.isValid() ? text.toString() : item->property("value").toString();
}

QRectF sceneRect(const QQuickItem *item)
{
    return QRectF(item->mapToScene(QPointF(0, 0)), QSizeF(item->width(), item->height()));
}

struct Page {
    QString label;
    QString file; // empty: the module's mainUi
};

struct Ctx {
    QQuickItem *page = nullptr;
    KQuickConfigModule *module = nullptr;
    QString set;

    [[nodiscard]] QQuickItem *item(const QString &name) const
    {
        return findItem(page, name);
    }
    void visible(const QString &name, bool expected = true) const
    {
        check(shown(item(name)) == expected,
              QStringLiteral("%1 is %2").arg(name, expected ? QStringLiteral("shown") : QStringLiteral("hidden")));
    }
    void textContains(const QString &name, const QString &needle) const
    {
        const QString text = textOf(item(name));
        check(text.contains(needle), QStringLiteral("%1 says \"%2\" (it says \"%3\")").arg(name, needle, text));
    }
    void level(const QString &name, const QString &expected) const
    {
        const QQuickItem *row = item(name);
        const QString actual = row != nullptr ? row->property("level").toString() : QString();
        check(actual == expected, QStringLiteral("%1 level is %2 (it is %3)").arg(name, expected, actual));
    }
    // Some item inside the named one shows exactly `expected`.
    void showsText(const QString &name, const QString &expected) const
    {
        const QQuickItem *target = item(name);
        bool found = false;
        if (target != nullptr) {
            const auto items = allItems(const_cast<QQuickItem *>(target));
            for (const QQuickItem *inner : items) {
                found = found || (shown(inner) && textOf(inner) == expected);
            }
        }
        check(found, QStringLiteral("%1 shows \"%2\"").arg(name, expected));
    }
    // Some item inside the named one shows text containing `needle`.
    void showsTextContaining(const QString &name, const QString &needle) const
    {
        const QQuickItem *target = item(name);
        bool found = false;
        if (target != nullptr) {
            const auto items = allItems(const_cast<QQuickItem *>(target));
            for (const QQuickItem *inner : items) {
                found = found || (shown(inner) && textOf(inner).contains(needle));
            }
        }
        check(found, QStringLiteral("%1 contains \"%2\"").arg(name, needle));
    }
    // No item on the page shows text containing `needle`.
    void nowhere(const QString &needle) const
    {
        const auto items = allItems(page);
        QString hit;
        for (const QQuickItem *inner : items) {
            if (shown(inner) && textOf(inner).contains(needle)) {
                hit = textOf(inner);
            }
        }
        check(hit.isEmpty(), QStringLiteral("no text says \"%1\" (found \"%2\")").arg(needle, hit));
    }
    // Every named item is shown and each starts below the one before it.
    void order(const QStringList &names) const
    {
        qreal last = -1e9;
        for (const QString &name : names) {
            const QQuickItem *row = item(name);
            if (!shown(row)) {
                check(false, QStringLiteral("%1 is shown (for the order check)").arg(name));
                return;
            }
            const qreal y = row->mapToScene(QPointF(0, 0)).y();
            check(y > last + 0.5, QStringLiteral("%1 comes after the row before it (y %2 after %3)").arg(name).arg(y).arg(last));
            last = y;
        }
    }
    // The named item is not inside the page's scrolling content: it sits in
    // the header or the footer.
    void outsideContent(const QString &name) const
    {
        const QQuickItem *target = item(name);
        auto *flickable = page->property("flickable").value<QQuickItem *>();
        if (flickable == nullptr) {
            flickable = page->property("view").value<QQuickItem *>();
        }
        check(shown(target) && flickable != nullptr && !isDescendant(target, flickable),
              QStringLiteral("%1 is outside the scrolling content").arg(name));
    }
};

// No text is painted outside the page, and none is wider than its item.
void checkBounds(const Ctx &ctx)
{
    const QRectF bounds = sceneRect(ctx.page);
    const auto items = allItems(ctx.page);
    for (QQuickItem *item : items) {
        if (!shown(item) || item->width() <= 0 || item->height() <= 0) {
            continue;
        }
        const QString type = QString::fromLatin1(item->metaObject()->className());
        if (type.startsWith(QLatin1String("KQuickStyleItem"))) {
            continue; // the desktop style repeats a button's text internally
        }
        const QVariant text = item->property("text");
        if (!text.isValid() || text.typeId() != QMetaType::QString || text.toString().isEmpty()) {
            continue;
        }
        QRectF painted = sceneRect(item);
        const QVariant contentWidth = item->property("contentWidth");
        const QVariant alignment = item->property("effectiveHorizontalAlignment");
        if (contentWidth.isValid() && alignment.isValid()) {
            const qreal cw = contentWidth.toReal();
            const int align = alignment.toInt();
            qreal left = painted.left();
            if (align & Qt::AlignRight) {
                left = painted.right() - cw;
            } else if (align & Qt::AlignHCenter) {
                left = painted.left() + (painted.width() - cw) / 2;
            }
            check(cw <= item->width() + 0.5,
                  QStringLiteral("text fits its item (%1 > %2): %3").arg(cw).arg(item->width()).arg(text.toString().left(60)));
            painted = QRectF(left, painted.top(), cw, painted.height());
        }
        check(painted.left() >= bounds.left() - 0.5 && painted.right() <= bounds.right() + 0.5,
              QStringLiteral("text inside the page (x %1..%2 in %3..%4): %5")
                  .arg(painted.left()).arg(painted.right()).arg(bounds.left()).arg(bounds.right())
                  .arg(text.toString().left(60)));
    }
}

// A check's detail and a device's evidence are shown as written:
// Text.PlainText (0), so nothing in them is read as markup.
void checkPlainText(const Ctx &ctx)
{
    const auto items = allItems(ctx.page);
    for (const QQuickItem *item : items) {
        const QString name = item->objectName();
        if (name == QLatin1String("detail") || name == QLatin1String("evidence")) {
            const QVariant format = item->property("textFormat");
            bool converted = false;
            const int value = format.toInt(&converted);
            check(format.isValid() && converted && value == Qt::PlainText,
                  QStringLiteral("%1 is shown as plain text: %2").arg(name, textOf(item).left(60)));
        }
    }
}

// Inspect the real QTextDocument rendered by a Kirigami.InlineMessage's
// internal SelectableLabel/TextEdit (which uses TextEdit.AutoText). Verifies
// that external markup renders literally with zero links or bold formatting,
// that ampersands decode to '&' without printing literal HTML entities or
// wrapper tags, and (for plain/ampersand-only banners) that SelectableLabel's
// Accessible.name stays clean plain text without wrapper tags or entities.
void checkInlineBannerRendered(const Ctx &c, const QString &name, const QStringList &expectedLiterals,
                               bool stripZwsp = false, bool expectPlainAccessible = false)
{
    c.visible(name);
    QQuickItem *banner = c.item(name);
    QQuickItem *selectableLabel = nullptr;
    QTextDocument *doc = nullptr;
    if (banner != nullptr) {
        const auto items = allItems(banner);
        for (QQuickItem *inner : items) {
            const QVariant docProp = inner->property("textDocument");
            if (auto *qtd = docProp.value<QQuickTextDocument *>()) {
                if (qtd->textDocument() != nullptr) {
                    if (selectableLabel == nullptr) {
                        selectableLabel = inner;
                    }
                    if (doc == nullptr) {
                        doc = qtd->textDocument();
                    }
                    break;
                }
            }
        }
    }
    check(doc != nullptr, QStringLiteral("%1 exposes a rendered QTextDocument").arg(name));
    if (doc == nullptr) {
        return;
    }
    const QString rendered = doc->toPlainText();
    const QString normalized = stripZwsp ? QString(rendered).remove(QChar(0x200B)) : rendered;
    for (const QString &literal : expectedLiterals) {
        check(normalized.contains(literal),
              QStringLiteral("%1 renders literal \"%2\" (got \"%3\")").arg(name, literal, normalized));
    }
    for (const QString &forbidden : {
             QStringLiteral("&amp;"),
             QStringLiteral("&lt;"),
             QStringLiteral("&gt;"),
         }) {
        bool expectedInLiteral = false;
        for (const QString &literal : expectedLiterals) {
            if (literal.contains(forbidden)) {
                expectedInLiteral = true;
                break;
            }
        }
        if (!expectedInLiteral) {
            check(!rendered.contains(forbidden),
                  QStringLiteral("%1 does not render literal \"%2\" (got \"%3\")").arg(name, forbidden, rendered));
        }
    }
    check(!rendered.startsWith(QLatin1String("<span>")) && !rendered.endsWith(QLatin1String("</span>")),
          QStringLiteral("%1 does not expose wrapper span tags (got \"%2\")").arg(name, rendered));
    if (expectPlainAccessible) {
        QAccessibleInterface *acc = selectableLabel != nullptr
            ? QAccessible::queryAccessibleInterface(selectableLabel)
            : nullptr;
        check(acc != nullptr, QStringLiteral("%1 SelectableLabel exposes an accessible interface").arg(name));
        if (acc != nullptr) {
            const QString accName = acc->text(QAccessible::Name);
            const QString accNormalized = stripZwsp ? QString(accName).remove(QChar(0x200B)) : accName;
            for (const QString &literal : expectedLiterals) {
                check(accNormalized.contains(literal),
                      QStringLiteral("%1 Accessible.name contains \"%2\" (got \"%3\")")
                          .arg(name, literal, accNormalized));
            }
            for (const QString &forbidden : {
                     QStringLiteral("<span>"),
                     QStringLiteral("</span>"),
                     QStringLiteral("&amp;"),
                 }) {
                check(!accName.contains(forbidden),
                      QStringLiteral("%1 Accessible.name omits \"%2\" (got \"%3\")").arg(name, forbidden, accName));
            }
        }
    }
    bool hasAnchor = false;
    bool hasBold = false;
    for (QTextBlock block = doc->begin(); block.isValid(); block = block.next()) {
        for (auto it = block.begin(); !it.atEnd(); ++it) {
            const QTextFragment frag = it.fragment();
            if (!frag.isValid()) {
                continue;
            }
            const QTextCharFormat fmt = frag.charFormat();
            if (fmt.isAnchor() || !fmt.anchorHref().isEmpty()) {
                hasAnchor = true;
            }
            if (fmt.fontWeight() > QFont::Normal) {
                hasBold = true;
            }
        }
    }
    check(!hasAnchor, QStringLiteral("%1 renders zero HTML anchor links (got \"%2\")").arg(name, rendered));
    check(!hasBold, QStringLiteral("%1 renders zero HTML bold markup (got \"%2\")").arg(name, rendered));
}

QList<QVariantMap> modelRows(QAbstractItemModel *model)
{
    QList<QVariantMap> rows;
    if (model == nullptr) {
        return rows;
    }
    const auto roles = model->roleNames();
    for (int row = 0; row < model->rowCount(); ++row) {
        QVariantMap values;
        for (auto it = roles.cbegin(); it != roles.cend(); ++it) {
            values.insert(QString::fromUtf8(it.value()), model->data(model->index(row, 0), it.key()));
        }
        rows << values;
    }
    return rows;
}

void checkOverview(const Ctx &c)
{
    const QStringList coreRows = {
        QStringLiteral("daemonRow"), QStringLiteral("enrollmentRow"), QStringLiteral("sensorsRow"),
        QStringLiteral("keyringRow"), QStringLiteral("templatesRow"), QStringLiteral("recoveryRow"),
    };
    const bool hasStatus = c.set != QLatin1String("refused")
        && c.set != QLatin1String("failure")
        && c.set != QLatin1String("no-status-cap")
        && c.set != QLatin1String("incompatible-version");
    const bool expectFingerprint = c.set == QLatin1String("edge")
        || c.set == QLatin1String("key-missing")
        || c.set == QLatin1String("short")
        || c.set == QLatin1String("unreachable")
        || c.set == QLatin1String("starting")
        || c.set == QLatin1String("access-denied");
    // The short set advertises only status-json; no-status-cap and
    // incompatible-version expose no usable detail-page capabilities.
    const QStringList details = (c.set == QLatin1String("short")
        || c.set == QLatin1String("no-status-cap")
        || c.set == QLatin1String("incompatible-version"))
        ? QStringList{}
        : QStringList{QStringLiteral("detailsSection"), QStringLiteral("detailsActions")};
    c.visible(QStringLiteral("detailsSection"), !details.isEmpty());
    if (hasStatus) {
        QStringList expectedOrder = QStringList{QStringLiteral("readinessCard"), QStringLiteral("statusSection")} + coreRows;
        if (expectFingerprint) {
            expectedOrder << QStringLiteral("fingerprintRow");
        }
        expectedOrder += details;
        expectedOrder << QStringLiteral("versionRow");
        c.order(expectedOrder);
        c.visible(QStringLiteral("noStatus"), false);
        c.visible(QStringLiteral("fingerprintRow"), expectFingerprint);
    } else {
        c.visible(QStringLiteral("readinessCard"), false);
        c.visible(QStringLiteral("noStatus"));
        c.visible(QStringLiteral("statusMessage"));
        c.visible(QStringLiteral("daemonRow"), false);
        c.order(QStringList{QStringLiteral("noStatus")} + details + QStringList{QStringLiteral("versionRow")});
    }
    c.outsideContent(QStringLiteral("footerRefresh"));
    if (c.set == QLatin1String("real")) {
        const QStringList reqs = c.module->property("requests").toStringList();
        const int firstVersion = reqs.indexOf(QStringLiteral("version"));
        const int firstStatus = reqs.indexOf(QStringLiteral("status"));
        check(firstVersion >= 0 && firstStatus > firstVersion,
              QStringLiteral("version negotiation precedes status request (%1)").arg(reqs.join(QStringLiteral(", "))));
        c.level(QStringLiteral("readinessCard"), QStringLiteral("good"));
        c.showsText(QStringLiteral("readinessCard"), QStringLiteral("Face sensors are ready"));
        c.showsTextContaining(QStringLiteral("readinessCard"), QStringLiteral("Login & apps"));
        c.nowhere(QStringLiteral("Face authentication is ready"));
        for (const QString &row : coreRows) {
            c.level(row, QStringLiteral("good"));
        }
        c.visible(QStringLiteral("fingerprintRow"), false);
        c.textContains(QStringLiteral("enrollmentRow"), QStringLiteral("1 profile, 16 scans"));
        c.visible(QStringLiteral("statusMessage"), false);
        c.showsText(QStringLiteral("keyringRow"), QStringLiteral("Sealing: Tier 2 \u00b7 pcrlock"));
        c.textContains(QStringLiteral("walletButton"), QStringLiteral("Manage wallet unlock"));
        c.textContains(QStringLiteral("recoveryButton"), QStringLiteral("Change recovery passphrase"));
        c.visible(QStringLiteral("navLogin"));
        c.visible(QStringLiteral("navCameras"));
        c.visible(QStringLiteral("navDiagnostics"));
        c.visible(QStringLiteral("navSettings"));
        if (QAccessibleInterface *settingsAcc = QAccessible::queryAccessibleInterface(c.item(QStringLiteral("navSettings")))) {
            check(settingsAcc->text(QAccessible::Description).contains(QLatin1String("Terminal")),
                  QStringLiteral("navSettings accessible description announces the Terminal badge"));
        } else {
            check(false, QStringLiteral("navSettings exposes an accessible interface"));
        }
        if (QAccessibleInterface *loginAcc = QAccessible::queryAccessibleInterface(c.item(QStringLiteral("navLogin")))) {
            check(loginAcc->text(QAccessible::Description)
                      == QLatin1String("Display manager, lock screen, sudo, and app prompts"),
                  QStringLiteral("chevron-only NavRow keeps subtitle-only accessible description"));
        } else {
            check(false, QStringLiteral("navLogin exposes an accessible interface"));
        }
    } else if (c.set == QLatin1String("unreachable")) {
        c.level(QStringLiteral("readinessCard"), QStringLiteral("problem"));
        c.showsTextContaining(QStringLiteral("readinessCard"), QStringLiteral("Face login is unavailable"));
        c.level(QStringLiteral("daemonRow"), QStringLiteral("problem"));
        c.level(QStringLiteral("sensorsRow"), QStringLiteral("unknown"));
        c.textContains(QStringLiteral("sensorsRow"), QStringLiteral("not checked (daemon not reachable)"));
        c.level(QStringLiteral("templatesRow"), QStringLiteral("unknown"));
    } else if (c.set == QLatin1String("starting")) {
        c.level(QStringLiteral("readinessCard"), QStringLiteral("attention"));
        c.level(QStringLiteral("daemonRow"), QStringLiteral("attention"));
        // A starting daemon is reachable; the row must not say otherwise.
        c.textContains(QStringLiteral("sensorsRow"), QStringLiteral("not checked (daemon still starting)"));
        c.nowhere(QStringLiteral("not reachable"));
    } else if (c.set == QLatin1String("access-denied")) {
        c.level(QStringLiteral("readinessCard"), QStringLiteral("problem"));
        c.showsTextContaining(QStringLiteral("readinessCard"), QStringLiteral("denied access"));
        c.nowhere(QStringLiteral("Face login is unavailable"));
        c.level(QStringLiteral("daemonRow"), QStringLiteral("problem"));
        c.textContains(QStringLiteral("sensorsRow"), QStringLiteral("(daemon not reachable from this account)"));
    } else if (c.set == QLatin1String("edge")) {
        // edge/status.json is fingerprint-only with no reader found and a missing
        // face template key: the hero leads with the missing fingerprint reader
        // and routes to Diagnostics (not Settings) while keeping the missing
        // template key flagged on its own row.
        c.level(QStringLiteral("readinessCard"), QStringLiteral("attention"));
        c.showsText(QStringLiteral("readinessCard"), QStringLiteral("Fingerprint sign-in needs a reader"));
        c.textContains(QStringLiteral("readinessPrimaryButton"), QStringLiteral("Inspect diagnostics"));
        check(c.page->property("readiness").toMap().value(QStringLiteral("primaryNav")).toString()
                  == QLatin1String("DiagnosticsPage.qml"),
              QStringLiteral("edge fingerprint-only hero routes to DiagnosticsPage.qml"));
        check(c.page->property("readiness").toMap().value(QStringLiteral("primaryTarget")).toString()
                  != QLatin1String("settings"),
              QStringLiteral("edge fingerprint-only hero does not route to settings"));
        c.level(QStringLiteral("templatesRow"), QStringLiteral("problem"));
        // Encrypted with missing key and no backup: recovery setup cannot run
        // without a template key, so the button must not offer setup.
        c.visible(QStringLiteral("recoveryButton"), false);
        c.showsTextContaining(QStringLiteral("recoveryRow"), QStringLiteral("sealed template key is missing"));
        // Fingerprint is the sign-in method and no reader was found: no
        // biometric path is left, which is not mere information.
        c.level(QStringLiteral("fingerprintRow"), QStringLiteral("attention"));
        c.textContains(QStringLiteral("fingerprintRow"), QStringLiteral("the sign-in method is fingerprint"));
    } else if (c.set == QLatin1String("short") || c.set == QLatin1String("long")) {
        // Partial or unrecognized Contract 1 status fields must never fall
        // through to "good" (ready).
        c.level(QStringLiteral("readinessCard"), QStringLiteral("unknown"));
    } else if (c.set == QLatin1String("key-missing")) {
        c.level(QStringLiteral("readinessCard"), QStringLiteral("problem"));
        c.level(QStringLiteral("templatesRow"), QStringLiteral("problem"));
        c.level(QStringLiteral("sensorsRow"), QStringLiteral("attention"));
        c.level(QStringLiteral("fingerprintRow"), QStringLiteral("good"));
        c.textContains(QStringLiteral("recoveryButton"), QStringLiteral("Restore recovery key"));
    } else if (c.set == QLatin1String("capture-blocked")) {
        c.level(QStringLiteral("readinessCard"), QStringLiteral("problem"));
        c.showsText(QStringLiteral("readinessCard"), QStringLiteral("Camera capture is blocked"));
        c.nowhere(QStringLiteral("Face sensors are ready"));
        c.level(QStringLiteral("daemonRow"), QStringLiteral("good"));
        c.level(QStringLiteral("sensorsRow"), QStringLiteral("problem"));
        c.textContains(QStringLiteral("sensorsRow"), QStringLiteral("capture blocked"));
        c.visible(QStringLiteral("enrollmentButton"), false);
        c.visible(QStringLiteral("camerasButton"), false);
        c.visible(QStringLiteral("templatesButton"), false);
        // Both capture-blocked surfaces must lead with the disconnect,
        // keep-session-open, and password precautions before restarting irlumed.
        const QString heroDetail = c.page->property("readiness").toMap().value(QStringLiteral("detail")).toString();
        const QString rowHint = c.page->property("sensorsRow").toMap().value(QStringLiteral("hint")).toString();
        for (const auto &[surface, text] :
             std::initializer_list<std::pair<QString, QString>>{
                 {QStringLiteral("readinessCard"), heroDetail},
                 {QStringLiteral("sensorsRow"), rowHint},
             }) {
            const int disconnectPos = text.indexOf(QLatin1String("Disconnect the camera"));
            const int keepOpenPos = text.indexOf(QLatin1String("keep your session open"));
            const int passwordPos = text.indexOf(QLatin1String("use your password"));
            const int integratedPos = text.indexOf(QLatin1String("integrated cameras"));
            const int restartPos = text.indexOf(QLatin1String("restart irlumed"));
            check(disconnectPos >= 0 && keepOpenPos >= 0 && passwordPos >= 0
                      && integratedPos >= 0 && restartPos >= 0,
                  QStringLiteral("%1 capture-blocked guidance includes all precautions (%2)").arg(surface, text));
            check(disconnectPos < restartPos && keepOpenPos < restartPos && passwordPos < restartPos,
                  QStringLiteral("%1 capture-blocked guidance puts disconnect/session/password before restart irlumed").arg(surface));
        }
    } else if (c.set == QLatin1String("no-status-cap")) {
        const QStringList reqs = c.module->property("requests").toStringList();
        check(!reqs.contains(QStringLiteral("status")),
              QStringLiteral("status is never requested without status-json capability (%1)").arg(reqs.join(QStringLiteral(", "))));
        c.textContains(QStringLiteral("statusMessage"), QStringLiteral("status-json"));
        // A late/stale status failure or document from a prior session must be ignored
        // when statusPending is false or status-json is not negotiated.
        const QString beforeFailure = c.page->property("statusFailure").toString();
        const QVariantMap staleStatus = {
            {QStringLiteral("ok"), true},
            {QStringLiteral("contract_version"), 1},
            {QStringLiteral("data"), QVariantMap{{QStringLiteral("daemon"), QStringLiteral("running")}}},
        };
        QMetaObject::invokeMethod(c.module, "emitRequestFailed",
                                  Q_ARG(QString, QStringLiteral("status")),
                                  Q_ARG(QString, QStringLiteral("stale status failure")));
        QMetaObject::invokeMethod(c.module, "emitDocumentReady",
                                  Q_ARG(QString, QStringLiteral("status")),
                                  Q_ARG(QVariantMap, staleStatus));
        check(c.page->property("statusFailure").toString() == beforeFailure,
              QStringLiteral("stale status failure is ignored when status is not pending/negotiated"));
        check(c.page->property("status").isNull(),
              QStringLiteral("stale status document is ignored when status-json is not negotiated"));
        // A subsequent version refusal clears stale statusFailure so versionMessage is the sole banner.
        const QVariantMap refusedVersion = {
            {QStringLiteral("ok"), false},
            {QStringLiteral("contract_version"), 1},
            {QStringLiteral("error"), QVariantMap{{QStringLiteral("code"), QStringLiteral("not-authorized")}}},
        };
        QMetaObject::invokeMethod(c.module, "emitDocumentReady",
                                  Q_ARG(QString, QStringLiteral("version")),
                                  Q_ARG(QVariantMap, refusedVersion));
        check(c.page->property("statusFailure").toString().isEmpty(),
              QStringLiteral("version refusal clears stale statusFailure"));
    } else if (c.set == QLatin1String("incompatible-version")) {
        const QStringList reqs = c.module->property("requests").toStringList();
        check(!reqs.contains(QStringLiteral("status")),
              QStringLiteral("status is never requested on incompatible contract version (%1)").arg(reqs.join(QStringLiteral(", "))));
        c.textContains(QStringLiteral("statusMessage"), QStringLiteral("incompatible"));
    } else if (c.set == QLatin1String("refused")) {
        c.textContains(QStringLiteral("statusMessage"), QStringLiteral("could not be reached"));
    } else if (c.set == QLatin1String("failure")) {
        c.textContains(QStringLiteral("statusMessage"), QStringLiteral("did not answer in time"));
    }
}

void checkDiagnostics(const Ctx &c)
{
    QQuickItem *list = c.item(QStringLiteral("checkList"));
    auto *model = list != nullptr ? list->property("model").value<QAbstractItemModel *>() : nullptr;
    check(model != nullptr, QStringLiteral("the check list has a model"));
    const auto rows = modelRows(model);
    QStringList sections;
    for (const QVariantMap &row : rows) {
        const QString section = row.value(QStringLiteral("section")).toString();
        if (sections.isEmpty() || sections.last() != section) {
            check(!sections.contains(section), QStringLiteral("section %1 is contiguous").arg(section));
            sections << section;
        }
        check(row.value(QStringLiteral("checkId")).toString() != QLatin1String("credential-release-challenge"),
              QStringLiteral("the reserved legacy check is hidden"));
    }
    c.visible(QStringLiteral("empty"), rows.isEmpty());
    c.outsideContent(QStringLiteral("footerRefresh"));
    if (c.set == QLatin1String("real")) {
        check(sections == QStringList{QStringLiteral("Warnings (1)"), QStringLiteral("Not determined (2)"),
                                      QStringLiteral("Passing (21)"), QStringLiteral("Informational (7)")},
              QStringLiteral("sections in problem-first order with counts (%1)").arg(sections.join(QStringLiteral(", "))));
        // So checkPlainText has a detail label to read.
        check(c.item(QStringLiteral("detail")) != nullptr, QStringLiteral("a check's detail is on the page"));
        for (const QVariantMap &row : rows) {
            const QString id = row.value(QStringLiteral("checkId")).toString();
            check(row.value(QStringLiteral("title")).toString() != id, QStringLiteral("%1 has a title").arg(id));
            if (id.startsWith(QLatin1String("emitter-"))) {
                check(row.value(QStringLiteral("shown")).toString().contains(QLatin1String("administrator rights")),
                      QStringLiteral("%1 explains it needs administrator rights").arg(id));
                // Nor does the permission error return in the tooltip or
                // the accessible description, which read `raw`.
                check(row.value(QStringLiteral("raw")).toString().isEmpty(),
                      QStringLiteral("%1 keeps the permission error out of its details").arg(id));
            }
            if (id == QLatin1String("capture-mode")) {
                check(!row.value(QStringLiteral("wrap")).toBool(), QStringLiteral("capture-mode detail is one line"));
            }
            if (id == QLatin1String("install-hygiene")) {
                check(!row.value(QStringLiteral("shown")).toString().isEmpty(),
                      QStringLiteral("a warning without detail says where to look"));
            }
            // Titles name what is checked, never an outcome.
            static const QMap<QString, QString> neutral = {
                {QStringLiteral("camera-nodes"), QStringLiteral("RGB and IR cameras")},
                {QStringLiteral("models"), QStringLiteral("Face models")},
                {QStringLiteral("templates"), QStringLiteral("Face template encryption")},
                {QStringLiteral("ir-stream-hello-minimum"), QStringLiteral("IR stream against the Windows Hello minimum")},
            };
            if (neutral.contains(id)) {
                check(row.value(QStringLiteral("title")).toString() == neutral.value(id),
                      QStringLiteral("%1 has a neutral title").arg(id));
            }
        }
        // The topmost section header on screen (a Refresh may leave the old
        // delegates hidden until they are released).
        const QQuickItem *header = nullptr;
        const auto items = allItems(c.page);
        for (const QQuickItem *item : items) {
            if (item->objectName() == QLatin1String("section") && shown(item)
                && (header == nullptr || item->mapToScene(QPointF(0, 0)).y() < header->mapToScene(QPointF(0, 0)).y())) {
                header = item;
            }
        }
        check(header != nullptr && textOf(header) == QLatin1String("Warnings (1)"),
              QStringLiteral("the first section header is shown (%1)").arg(textOf(header)));
        c.visible(QStringLiteral("summaryMessage"));
        c.textContains(QStringLiteral("summaryMessage"), QStringLiteral("1 warning, 2 not determined, 21 passing"));
        checkInlineBannerRendered(c, QStringLiteral("summaryMessage"),
                                  {QStringLiteral("1 warning, 2 not determined, 21 passing")},
                                  false, true);
        c.outsideContent(QStringLiteral("summaryMessage"));
        c.outsideContent(QStringLiteral("footerSecondaryAction"));
        c.visible(QStringLiteral("footerAction"), false);
        // Problem groups come above collapsed Passing and Informational cards.
        c.order({QStringLiteral("group-warn"), QStringLiteral("group-unknown"),
                 QStringLiteral("group-pass"), QStringLiteral("group-info")});
        // Passing and Informational groups start collapsed while warnings exist.
        // Leave `pass` expanded at the end of pass 1 so pass 2 (after Refresh)
        // also verifies rebuild() resets group expansion cleanly.
        c.visible(QStringLiteral("check-install-hygiene"));
        c.visible(QStringLiteral("check-tpm"), false);
        QMetaObject::invokeMethod(c.page, "toggleGroup", Q_ARG(QVariant, QStringLiteral("pass")));
        waitLayoutStable(c.page);
        c.visible(QStringLiteral("check-tpm"));
        QMetaObject::invokeMethod(c.page, "toggleCheck", Q_ARG(QVariant, QStringLiteral("tpm")), Q_ARG(QVariant, false));
        waitLayoutStable(c.page);
        QQuickItem *copyIdBtn = c.item(QStringLiteral("copyId-tpm"));
        check(shown(copyIdBtn) && copyIdBtn->isEnabled(),
              QStringLiteral("copyId-tpm button is visible and enabled"));
        if (copyIdBtn != nullptr) {
            check(QMetaObject::invokeMethod(copyIdBtn, "clicked"),
                  QStringLiteral("copyId-tpm button activates cleanly"));
        }
        check(c.module->property("lastCopied").toString() == QLatin1String("tpm"),
              QStringLiteral("copyId-tpm button copies the raw check id"));
        QQuickItem *copySummaryBtn = c.item(QStringLiteral("footerSecondaryAction"));
        check(shown(copySummaryBtn) && copySummaryBtn->isEnabled(),
              QStringLiteral("footerSecondaryAction button is visible and enabled"));
        c.textContains(QStringLiteral("footerSecondaryAction"), QStringLiteral("Copy check IDs and states"));
        if (copySummaryBtn != nullptr) {
            check(QMetaObject::invokeMethod(copySummaryBtn, "clicked"),
                  QStringLiteral("footerSecondaryAction button activates cleanly"));
        }
        const QString copiedSummary = c.module->property("lastCopied").toString();
        check(copiedSummary.contains(QLatin1String("[WARN] install-hygiene"))
                  && copiedSummary.contains(QLatin1String("Passing: 21, Informational: 7"))
                  && !copiedSummary.contains(QLatin1String("Permission denied"))
                  && !copiedSummary.contains(QLatin1String("/usr/")),
              QStringLiteral("footer Copy check IDs and states button copies a check-ID-only share-safe diagnostics summary"));
        c.visible(QStringLiteral("supportReportCard"));
        c.textContains(QStringLiteral("supportReportButton"),
                       QStringLiteral("Open Diagnostics to create a support report"));
        c.textContains(QStringLiteral("supportReportNotice"), QStringLiteral("truncated"));
    } else if (c.set == QLatin1String("edge")) {
        check(!sections.isEmpty() && sections.first() == QLatin1String("Failing (1)")
                  && sections.last() == QLatin1String("Other (1)"),
              QStringLiteral("failing first, unknown states last (%1)").arg(sections.join(QStringLiteral(", "))));
        static const QStringList newerMappedIds = {
            QStringLiteral("secure-boot-certificates"), QStringLiteral("pcr7-binding"),
            QStringLiteral("shim-validation"), QStringLiteral("tpm-firmware"),
            QStringLiteral("tpm-pcr-bank"), QStringLiteral("tpm-lockout"),
            QStringLiteral("tpm-storage-keys"), QStringLiteral("tpm-endorsement"),
            QStringLiteral("debug-tracing"), QStringLiteral("ir-node-access"),
            QStringLiteral("model-cache"), QStringLiteral("login-overrides"),
        };
        int newerFound = 0;
        for (const QVariantMap &row : rows) {
            const QString id = row.value(QStringLiteral("checkId")).toString();
            if (id == QLatin1String("ir-calibration")) {
                check(row.value(QStringLiteral("shown")).toString() == QLatin1String("This check could not be carried out."),
                      QStringLiteral("an undetermined check without detail says it could not be carried out"));
            }
            if (newerMappedIds.contains(id)) {
                ++newerFound;
                check(row.value(QStringLiteral("title")).toString() != id,
                      QStringLiteral("newer doctor check %1 has a plain-language title").arg(id));
            }
        }
        check(newerFound == newerMappedIds.size(),
              QStringLiteral("all %1 newer doctor check ids are exercised (%2 found)")
                  .arg(newerMappedIds.size())
                  .arg(newerFound));
        // Verify the clipboard invokable exists on the KCM surface and ignores empty text.
        QMetaObject::invokeMethod(c.module, "copyToClipboard", Q_ARG(QString, QStringLiteral("model-cache")));
        check(c.module->property("lastCopied").toString() == QLatin1String("model-cache"),
              QStringLiteral("copyToClipboard records plain text on the module"));
        QMetaObject::invokeMethod(c.module, "copyToClipboard", Q_ARG(QString, QString()));
        check(c.module->property("lastCopied").toString() == QLatin1String("model-cache"),
              QStringLiteral("copyToClipboard ignores empty text"));
    } else if (c.set == QLatin1String("refused")) {
        c.visible(QStringLiteral("requestMessage"));
        c.textContains(QStringLiteral("requestMessage"), QStringLiteral("could not be reached"));
        c.visible(QStringLiteral("summaryMessage"), false);
    } else if (c.set == QLatin1String("empty") || c.set == QLatin1String("short")) {
        c.visible(QStringLiteral("summaryMessage"), false);
    }
}

void checkCameras(const Ctx &c)
{
    c.outsideContent(QStringLiteral("footerRefresh"));
    if (c.set == QLatin1String("real")) {
        c.order({QStringLiteral("device-/dev/video0"), QStringLiteral("device-/dev/video2"), QStringLiteral("alsoFound")});
        // So checkPlainText has an evidence label to read.
        check(c.item(QStringLiteral("evidence")) != nullptr, QStringLiteral("a device's evidence is on the page"));
        c.visible(QStringLiteral("device-/dev/video1"), false);
        c.textContains(QStringLiteral("alsoFound"), QStringLiteral("/dev/video1, /dev/video3 (metadata interfaces, not cameras)"));
        c.outsideContent(QStringLiteral("footerAction"));
        c.textContains(QStringLiteral("footerAction"), QStringLiteral("Pick the camera pair"));
        c.visible(QStringLiteral("shutterMessage"), false);
        // `paired` is a fact about the device, not about face login.
        c.showsText(QStringLiteral("device-/dev/video0"), QStringLiteral("Supported · part of an RGB + IR pair"));
        c.nowhere(QStringLiteral("face login"));
    } else if (c.set == QLatin1String("edge")) {
        c.visible(QStringLiteral("shutterMessage"));
        // The census lists every camera, not the pair face login uses: the
        // warning speaks for the closed camera only.
        c.textContains(QStringLiteral("shutterMessage"), QStringLiteral("that camera sees nothing until it is opened"));
        c.nowhere(QStringLiteral("face login"));
        // The machine-level row has no node; it is titled from its class.
        c.visible(QStringLiteral("device-"));
        const auto items = allItems(c.item(QStringLiteral("device-")));
        bool titled = false;
        for (const QQuickItem *item : items) {
            titled = titled || textOf(item) == QLatin1String("Intel IPU6 MIPI camera pipeline");
        }
        check(titled, QStringLiteral("a row without a node is titled from its class"));
        // A busy camera's evidence reaches its label unchanged, markup
        // characters included; checkPlainText checks that it is plain text.
        c.showsText(QStringLiteral("device-/dev/video5"),
                    QStringLiteral("could not be opened (errno 16: Device or resource busy (os error 16)). "
                                   "camera busy, in use by cam & mic <2> (pid 4242). For irlumed, let it finish, then retry; otherwise close that app and retry. If irlumed keeps holding it, please report it (`irlume support-report` says where)"));
    } else if (c.set == QLatin1String("empty") || c.set == QLatin1String("short")) {
        c.visible(QStringLiteral("empty"));
    } else if (c.set == QLatin1String("refused")) {
        c.visible(QStringLiteral("requestMessage"));
    }
}

void checkLogin(const Ctx &c)
{
    c.outsideContent(QStringLiteral("footerRefresh"));
    if (c.set == QLatin1String("real")) {
        c.order({QStringLiteral("managerRow"), QStringLiteral("selinuxRow"), QStringLiteral("surfacesSection"),
                 QStringLiteral("surface-plasmalogin"), QStringLiteral("surface-kde"), QStringLiteral("surface-sudo"),
                 QStringLiteral("surface-polkit-1")});
        c.visible(QStringLiteral("surface-sddm"), false);
        c.level(QStringLiteral("selinuxRow"), QStringLiteral("unknown"));
        // `unknown` is also what a host without the SELinux tools reports,
        // so the page claims no more than the contract does.
        c.showsText(QStringLiteral("selinuxRow"), QStringLiteral("not determined"));
        c.showsText(QStringLiteral("selinuxRow"), QStringLiteral("Reading it needs administrator rights on SELinux systems."));
        c.level(QStringLiteral("surface-plasmalogin"), QStringLiteral("good"));
        c.showsText(QStringLiteral("surface-plasmalogin"), QStringLiteral("Login screen"));
        c.showsText(QStringLiteral("surface-plasmalogin"), QStringLiteral("Wired"));
        c.showsTextContaining(QStringLiteral("surface-sudo"), QStringLiteral("type yes unless hands-free"));
        c.showsTextContaining(QStringLiteral("surface-polkit-1"), QStringLiteral("type yes unless hands-free"));
        c.outsideContent(QStringLiteral("footerAction"));
        c.textContains(QStringLiteral("footerAction"), QStringLiteral("Change wiring"));
    } else if (c.set == QLatin1String("edge")) {
        c.level(QStringLiteral("managerRow"), QStringLiteral("attention"));
        c.visible(QStringLiteral("selinuxRow"), false);
        c.visible(QStringLiteral("unmappedMessage"));
        c.textContains(QStringLiteral("unmappedMessage"), QStringLiteral("lightdm-autologin"));
        c.visible(QStringLiteral("surface-lightdm"));
        // This machine's own login screen, not wired.
        c.level(QStringLiteral("surface-lightdm"), QStringLiteral("attention"));
        c.level(QStringLiteral("surface-sudo"), QStringLiteral("good"));
        c.visible(QStringLiteral("surface-plasmalogin"));
        c.showsTextContaining(QStringLiteral("surface-plasmalogin"), QStringLiteral("face on an empty Enter"));
        c.visible(QStringLiteral("surface-cosmic-greeter"));
        c.level(QStringLiteral("surface-cosmic-greeter"), QStringLiteral("good"));
        c.showsTextContaining(QStringLiteral("surface-cosmic-greeter"), QStringLiteral("type yes"));
        {
            const QQuickItem *cosmic = c.item(QStringLiteral("surface-cosmic-greeter"));
            bool hasEmptyEnter = false;
            if (cosmic != nullptr) {
                for (const QQuickItem *inner : allItems(const_cast<QQuickItem *>(cosmic))) {
                    hasEmptyEnter = hasEmptyEnter
                        || (shown(inner) && textOf(inner).contains(QLatin1String("empty Enter")));
                }
            }
            check(!hasEmptyEnter,
                  QStringLiteral("surface-cosmic-greeter does not advise empty Enter"));
        }
        // Unreadable surface must not display "Not wired".
        c.visible(QStringLiteral("surface-greetd"));
        c.level(QStringLiteral("surface-greetd"), QStringLiteral("problem"));
        c.showsText(QStringLiteral("surface-greetd"), QStringLiteral("Unreadable"));
        c.showsTextContaining(QStringLiteral("surface-greetd"), QStringLiteral("PAM file could not be read"));
        {
            const QQuickItem *greetd = c.item(QStringLiteral("surface-greetd"));
            bool saysNotWired = false;
            if (greetd != nullptr) {
                for (const QQuickItem *inner : allItems(const_cast<QQuickItem *>(greetd))) {
                    saysNotWired = saysNotWired
                        || (shown(inner) && textOf(inner) == QLatin1String("Not wired"));
                }
            }
            check(!saysNotWired, QStringLiteral("surface-greetd does not report Not wired when unreadable"));
        }
        // Non-UTF-8 wired surface shows the non-UTF-8 qualification warning.
        c.visible(QStringLiteral("surface-ly"));
        c.level(QStringLiteral("surface-ly"), QStringLiteral("attention"));
        c.showsText(QStringLiteral("surface-ly"), QStringLiteral("Wired (non-UTF-8)"));
        c.showsTextContaining(QStringLiteral("surface-ly"), QStringLiteral("Non-UTF-8 PAM file; inspected lossily"));
        // Non-UTF-8 unwired surface shows "Not wired (non-UTF-8)" plus the same warning.
        c.visible(QStringLiteral("surface-sddm"));
        c.level(QStringLiteral("surface-sddm"), QStringLiteral("attention"));
        c.showsText(QStringLiteral("surface-sddm"), QStringLiteral("Not wired (non-UTF-8)"));
        c.showsTextContaining(QStringLiteral("surface-sddm"), QStringLiteral("Non-UTF-8 PAM file; inspected lossily"));
        // Unknown read_error slug renders distinctly instead of claiming "Not wired".
        c.visible(QStringLiteral("surface-future-read-err"));
        c.level(QStringLiteral("surface-future-read-err"), QStringLiteral("attention"));
        c.showsText(QStringLiteral("surface-future-read-err"), QStringLiteral("Unreadable"));
        c.showsTextContaining(QStringLiteral("surface-future-read-err"),
                              QStringLiteral("PAM read error (future-read-error)"));
        {
            const QQuickItem *unknownErr = c.item(QStringLiteral("surface-future-read-err"));
            bool saysNotWired = false;
            if (unknownErr != nullptr) {
                for (const QQuickItem *inner : allItems(const_cast<QQuickItem *>(unknownErr))) {
                    saysNotWired = saysNotWired
                        || (shown(inner) && textOf(inner) == QLatin1String("Not wired"));
                }
            }
            check(!saysNotWired,
                  QStringLiteral("surface-future-read-err does not report Not wired on unknown read_error"));
        }
    } else if (c.set == QLatin1String("empty")) {
        c.visible(QStringLiteral("noSurfaces"));
        c.level(QStringLiteral("managerRow"), QStringLiteral("unknown"));
    } else if (c.set == QLatin1String("refused")) {
        // not-authorized is not retryable.
        c.visible(QStringLiteral("requestMessage"));
        c.textContains(QStringLiteral("requestMessage"), QStringLiteral("may not read"));
    }
}

bool runPage(const std::shared_ptr<QQmlEngine> &engine, const QString &modulePath, const QString &hostPath,
             const QString &fixtures, const Page &page, const QSize &size)
{
    const QString set = QDir(fixtures).dirName();
    g_context = QStringLiteral("%1/%2@%3x%4").arg(set, page.label).arg(size.width()).arg(size.height());

    const KPluginMetaData metaData(modulePath);
    auto result = KQuickConfigModuleLoader::loadModule(metaData, nullptr, QVariantList{fixtures, 10}, engine);
    if (!result) {
        check(false, QStringLiteral("the stand-in module loads: %1").arg(result.errorString));
        return false;
    }
    std::unique_ptr<KQuickConfigModule> module(result.plugin);

    auto window = std::make_unique<QQuickWindow>();
    window->resize(size);
    QQmlComponent hostComponent(engine.get(), QUrl::fromLocalFile(hostPath));
    std::unique_ptr<QObject> hostObject(hostComponent.createWithInitialProperties(
        {{QStringLiteral("kcm"), QVariant::fromValue<QObject *>(module.get())}}));
    auto *host = qobject_cast<QQuickItem *>(hostObject.get());
    if (host == nullptr) {
        check(false, QStringLiteral("the host loads: %1").arg(hostComponent.errorString()));
        return false;
    }
    host->setParentItem(window->contentItem());

    QQuickItem *mainUi = module->mainUi();
    if (mainUi == nullptr) {
        check(false, QStringLiteral("mainUi loads: %1").arg(module->errorString()));
        return false;
    }
    QObject::connect(module.get(), &KQuickConfigModule::pagePushed, host, [host](QQuickItem *pushed) {
        QMetaObject::invokeMethod(host, "pushPage", Q_ARG(QVariant, QVariant::fromValue<QObject *>(pushed)));
    });
    QMetaObject::invokeMethod(host, "pushPage", Q_ARG(QVariant, QVariant::fromValue<QObject *>(mainUi)));
    window->show();
    if (!page.file.isEmpty()) {
        waitSettled(module.get());
        module->push(page.file);
    }

    auto *pageStack = host->property("pageStack").value<QObject *>();
    auto *current = pageStack != nullptr ? pageStack->property("currentItem").value<QQuickItem *>() : nullptr;
    if (current == nullptr) {
        check(false, QStringLiteral("a page is on the stack"));
        return false;
    }
    // Before any answer: the loading placeholder, not bare rows.
    Ctx ctx{current, module.get(), set};
    {
        const QQuickItem *loading = findItem(current, QStringLiteral("loading"));
        check(loading != nullptr && loading->property("visible").toBool(),
              QStringLiteral("the loading placeholder shows while the first document is pending"));
    }

    const std::function<void(const Ctx &)> pageChecks = page.label == QLatin1String("overview") ? checkOverview
        : page.label == QLatin1String("diagnostics")                                         ? checkDiagnostics
        : page.label == QLatin1String("cameras")                                             ? checkCameras
                                                                                             : checkLogin;
    for (const bool refreshed : {false, true}) {
        g_context = QStringLiteral("%1/%2@%3x%4%5").arg(set, page.label).arg(size.width()).arg(size.height())
                        .arg(refreshed ? QStringLiteral(" after Refresh") : QString());
        if (refreshed) {
            QMetaObject::invokeMethod(current, "refresh");
            // While the replacement request is in flight, a refusal still on
            // screen offers no second Retry, which would supersede (and
            // kill) that request.
            int offered = 0;
            for (const QString &name : {QStringLiteral("requestMessage"), QStringLiteral("statusMessage"),
                                        QStringLiteral("versionMessage")}) {
                const QQuickItem *message = findItem(current, name);
                if (message != nullptr && message->property("visible").toBool()
                    && message->property("retryable").toBool()) {
                    ++offered;
                    // The Retry action itself, as the message draws it.
                    QQmlListReference actions(const_cast<QQuickItem *>(message), "actions");
                    const QObject *retry = actions.count() > 0 ? actions.at(0) : nullptr;
                    check(retry != nullptr && retry->property("text").toString() == QLatin1String("Retry")
                              && !retry->property("enabled").toBool(),
                          QStringLiteral("%1 disables Retry while its request is pending").arg(name));
                }
            }
            // The refused set's login refusal (not-authorized) is not
            // retryable; the other pages' daemon-unavailable ones are.
            if (set == QLatin1String("refused") && page.label != QLatin1String("login")) {
                check(offered > 0, QStringLiteral("the refused set shows a retryable refusal during Refresh"));
            }
        }
        waitSettled(module.get());
        waitLayoutStable(current);
        ctx.visible(QStringLiteral("loading"), false);
        checkBounds(ctx);
        checkPlainText(ctx);
        pageChecks(ctx);
    }
    check(module->property("launches").toStringList().isEmpty(), QStringLiteral("nothing was launched"));

    // A launch failure reaches the page that asked, whichever page is
    // current: another page's failure leaves this one (and the overview
    // underneath a subpage) alone.
    {
        const auto failureOf = [](const QQuickItem *item) {
            return item->property("launchFailure").toString();
        };
        const QString other = page.label == QLatin1String("login") ? QStringLiteral("cameras")
                                                                   : QStringLiteral("login");
        QMetaObject::invokeMethod(module.get(), "failLaunch", Q_ARG(QString, other),
                                  Q_ARG(QString, QStringLiteral("fixture launch failure")));
        waitSettled(module.get());
        check(failureOf(current).isEmpty() && failureOf(mainUi).isEmpty(),
              QStringLiteral("a launch failure from another page is not shown here"));
        QMetaObject::invokeMethod(module.get(), "failLaunch", Q_ARG(QString, page.label),
                                  Q_ARG(QString, QStringLiteral("fixture launch failure")));
        waitSettled(module.get());
        check(failureOf(current) == QLatin1String("fixture launch failure")
                  && (current == mainUi || failureOf(mainUi).isEmpty()),
              QStringLiteral("this page's launch failure is shown here only"));
    }

    window->hide();
    hostObject.reset();
    window.reset();
    module.reset();
    spin(0);
    return true;
}

void runSyntheticPage(const std::shared_ptr<QQmlEngine> &engine, const QString &modulePath,
                      const QString &hostPath, const QString &scenarioName, const Page &page,
                      const QMap<QString, QByteArray> &fixtureFiles,
                      const std::function<void(const Ctx &)> &verify)
{
    QTemporaryDir dir;
    if (!dir.isValid()) {
        check(false, QStringLiteral("temporary fixture directory created for %1").arg(scenarioName));
        return;
    }
    static const QByteArray kDefaultVersion = QByteArrayLiteral(
        "{\"contract_version\":1,\"engine_version\":\"0.21.0\",\"command\":\"version\",\"ok\":true,"
        "\"data\":{\"capabilities\":[\"version-json\",\"status-json\",\"doctor-json\","
        "\"camera-census\",\"login-status-json\"],\"contract_versions\":{\"min\":1,\"max\":1},"
        "\"limits\":{\"max_profiles\":3}}}");
    QMap<QString, QByteArray> files = fixtureFiles;
    if (!files.contains(QStringLiteral("version.json"))) {
        files.insert(QStringLiteral("version.json"), kDefaultVersion);
    }
    for (auto it = files.cbegin(); it != files.cend(); ++it) {
        QFile f(dir.filePath(it.key()));
        if (!f.open(QIODevice::WriteOnly)) {
            check(false, QStringLiteral("write synthetic fixture %1").arg(it.key()));
            return;
        }
        f.write(it.value());
        f.close();
    }

    g_context = QStringLiteral("synthetic/%1").arg(scenarioName);
    const KPluginMetaData metaData(modulePath);
    auto result = KQuickConfigModuleLoader::loadModule(metaData, nullptr, QVariantList{dir.path(), 10}, engine);
    if (!result) {
        check(false, QStringLiteral("synthetic module loads: %1").arg(result.errorString));
        return;
    }
    std::unique_ptr<KQuickConfigModule> module(result.plugin);
    auto window = std::make_unique<QQuickWindow>();
    window->resize(QSize(900, 900));
    QQmlComponent hostComponent(engine.get(), QUrl::fromLocalFile(hostPath));
    std::unique_ptr<QObject> hostObject(hostComponent.createWithInitialProperties(
        {{QStringLiteral("kcm"), QVariant::fromValue<QObject *>(module.get())}}));
    auto *host = qobject_cast<QQuickItem *>(hostObject.get());
    if (host == nullptr) {
        check(false, QStringLiteral("synthetic host loads: %1").arg(hostComponent.errorString()));
        return;
    }
    host->setParentItem(window->contentItem());
    QQuickItem *mainUi = module->mainUi();
    if (mainUi == nullptr) {
        check(false, QStringLiteral("synthetic mainUi loads: %1").arg(module->errorString()));
        return;
    }
    QObject::connect(module.get(), &KQuickConfigModule::pagePushed, host, [host](QQuickItem *pushed) {
        QMetaObject::invokeMethod(host, "pushPage", Q_ARG(QVariant, QVariant::fromValue<QObject *>(pushed)));
    });
    QMetaObject::invokeMethod(host, "pushPage", Q_ARG(QVariant, QVariant::fromValue<QObject *>(mainUi)));
    window->show();
    if (!page.file.isEmpty()) {
        waitSettled(module.get());
        module->push(page.file);
    }
    auto *pageStack = host->property("pageStack").value<QObject *>();
    auto *current = pageStack != nullptr ? pageStack->property("currentItem").value<QQuickItem *>() : nullptr;
    if (current == nullptr) {
        check(false, QStringLiteral("synthetic page is on the stack"));
        return;
    }
    waitSettled(module.get());
    waitLayoutStable(current);
    Ctx ctx{current, module.get(), scenarioName};
    checkBounds(ctx);
    checkPlainText(ctx);
    verify(ctx);

    window->hide();
    hostObject.reset();
    window.reset();
    module.reset();
    spin(0);
}
} // namespace

int main(int argc, char **argv)
{
    // Never touch the developer's display, session or configuration: an
    // offscreen software window, and private HOME and XDG directories.
    QTemporaryDir sandbox;
    if (!sandbox.isValid()) {
        std::fprintf(stderr, "cannot create a temporary directory\n");
        return 2;
    }
    for (const char *dir : {"home", "config", "cache", "data", "state", "runtime"}) {
        QDir(sandbox.path()).mkpath(QString::fromLatin1(dir));
    }
    QFile::setPermissions(sandbox.filePath(QStringLiteral("runtime")),
                          QFileDevice::ReadOwner | QFileDevice::WriteOwner | QFileDevice::ExeOwner);
    qputenv("HOME", QFile::encodeName(sandbox.filePath(QStringLiteral("home"))));
    qputenv("XDG_CONFIG_HOME", QFile::encodeName(sandbox.filePath(QStringLiteral("config"))));
    qputenv("XDG_CACHE_HOME", QFile::encodeName(sandbox.filePath(QStringLiteral("cache"))));
    qputenv("XDG_DATA_HOME", QFile::encodeName(sandbox.filePath(QStringLiteral("data"))));
    qputenv("XDG_STATE_HOME", QFile::encodeName(sandbox.filePath(QStringLiteral("state"))));
    qputenv("XDG_RUNTIME_DIR", QFile::encodeName(sandbox.filePath(QStringLiteral("runtime"))));
    qputenv("QT_QPA_PLATFORM", "offscreen");
    qputenv("QML_DISABLE_DISK_CACHE", "1");
    qunsetenv("DISPLAY");
    qunsetenv("WAYLAND_DISPLAY");
    qunsetenv("DBUS_SESSION_BUS_ADDRESS");
    QQuickWindow::setGraphicsApi(QSGRendererInterface::Software);

    QApplication app(argc, argv);
    QString modulePath = QStringLiteral(IRLUME_STANDIN_MODULE);
    QString hostPath = QStringLiteral(IRLUME_TEST_HOST);
    QString fixtureRoot = QStringLiteral(IRLUME_TEST_FIXTURES);
    if (app.arguments().size() == 4) {
        modulePath = app.arguments().at(1);
        hostPath = app.arguments().at(2);
        fixtureRoot = app.arguments().at(3);
    } else if (app.arguments().size() != 1) {
        std::fprintf(stderr, "usage: kcm_pagetest [<stand-in module> <host.qml> <fixtures dir>]\n");
        return 2;
    }
    qInstallMessageHandler(messageHandler);

    const QList<Page> pages = {
        {QStringLiteral("overview"), QString()},
        {QStringLiteral("diagnostics"), QStringLiteral("DiagnosticsPage.qml")},
        {QStringLiteral("cameras"), QStringLiteral("CamerasPage.qml")},
        {QStringLiteral("login"), QStringLiteral("LoginPage.qml")},
    };
    const QList<QSize> sizes = {QSize(420, 900), QSize(1530, 1044)};
    const QStringList sets = QDir(fixtureRoot).entryList(QDir::Dirs | QDir::NoDotAndDotDot, QDir::Name);
    check(sets.contains(QStringLiteral("real")), QStringLiteral("the fixture sets are found in %1").arg(fixtureRoot));

    auto engine = std::make_shared<QQmlEngine>();
    for (const QString &set : sets) {
        for (const Page &page : pages) {
            for (const QSize &size : sizes) {
                runPage(engine, modulePath, hostPath, QDir(fixtureRoot).filePath(set), page, size);
            }
        }
    }
    // Unit-check the pure JS helpers in labels.js against the real compiled QRC resource.
    {
        g_context = QStringLiteral("labels.js");
        QQmlComponent comp(engine.get());
        comp.setData(QByteArrayLiteral(
            "import QtQuick\n"
            "import \"qrc:/kcm/kcm_irlume/labels.js\" as L\n"
            "QtObject {\n"
            "    property ListModel sampleModel: ListModel {\n"
            "        ListElement { checkId: \"tflite-runtime\"; checkState: \"fail\"; shown: \"failed to load /home/alice/private/bad.so: cannot open shared object file\" }\n"
            "        ListElement { checkId: \"templates\\nforged\"; checkState: \"fail\"; shown: \"line1\\n[WARN] forged\" }\n"
            "        ListElement { checkId: \"emitter-undo-pending\"; checkState: \"unknown\"; shown: \"/var/lib/irlume/ir-emitter-journal: Permission denied (os error 13)\" }\n"
            "        ListElement { checkId: \"tpm\"; checkState: \"PASS \"; shown: \"ok\" }\n"
            "        ListElement { checkId: \"platform\"; checkState: \"info\"; shown: \"Fedora-family\" }\n"
            "    }\n"
            "    readonly property string titleCameraProfiles: L.checkTitle(\"camera-profiles\")\n"
            "    readonly property string titleRgbUsbStreaming: L.checkTitle(\"rgb-usb-streaming\")\n"
            "    readonly property string titleCaptureBlocked: L.checkTitle(\"capture-blocked\")\n"
            "    readonly property string titleUnknownFuture: L.checkTitle(\"future-unknown-check\")\n"
            "    readonly property string errStartupTimedOut: L.errorText({code: \"startup-timed-out\"})\n"
            "    readonly property string mipiIspAmd: L.censusClass({\"class\": \"mipi_isp\", platform: \"AMD ISP4\"})\n"
            "    readonly property string mipiIspQcom: L.censusClass({\"class\": \"mipi_isp\", platform: \"Qualcomm CAMSS\"})\n"
            "    readonly property string mipiIspFallback: L.censusClass({\"class\": \"mipi_isp\"})\n"
            "    readonly property string mipiIspBlankFallback: L.censusClass({\"class\": \"mipi_isp\", platform: \"   \"})\n"
            "    readonly property string mipiIspMachineTitle: L.censusTitle({node: null, \"class\": \"mipi_isp\", platform: \"AMD ISP4\"})\n"
            "    readonly property string mipiIspNodeTitle: L.censusTitle({node: \"/dev/video0\", \"class\": \"mipi_isp\", platform: \"AMD ISP4\"})\n"
            "    readonly property string usbDirect: L.censusUsbId({usb_id: \"1234:ABCD\"})\n"
            "    readonly property string usbPrefixed: L.censusUsbId({usb_id: \"usb 1234:abcd\"})\n"
            "    readonly property string usbWhitespaceFallback: L.censusUsbId({usb_id: \"   \", evidence: [\"driver uvcvideo on USB\", \"USB 3277:0059\", \"internal\"]})\n"
            "    readonly property string usbMalformedFallback: L.censusUsbId({usb_id: \"not-a-usb-id\", evidence: [\"USB 046d:085E\"]})\n"
            "    readonly property string usbNull: L.censusUsbId(null)\n"
            "    readonly property string usbNone: L.censusUsbId({evidence: [\"Intel IPU6\"]})\n"
            "    readonly property string locInternal: L.censusLocation({evidence: [\"USB 3277:0059\", \"internal\"]})\n"
            "    readonly property string locExternal: L.censusLocation({evidence: [\"external\"]})\n"
            "    readonly property string locNull: L.censusLocation(undefined)\n"
            "    readonly property var singlePairGroups: L.groupCensusDevices([\n"
            "        {node: \"/dev/video0\", \"class\": \"uvc_rgb\", paired: true, evidence: [\"USB 3277:0059\", \"internal\"]},\n"
            "        {node: \"/dev/video2\", \"class\": \"uvc_ir\", paired: true, evidence: [\"USB 3277:0059\", \"internal\"]}\n"
            "    ])\n"
            "    readonly property var duplicateModelGroups: L.groupCensusDevices([\n"
            "        {node: \"/dev/video0\", \"class\": \"uvc_rgb\", paired: true, privacy_engaged: true, verdict: \"supported\", evidence: [\"USB 046d:085e\", \"external\"]},\n"
            "        {node: \"/dev/video2\", \"class\": \"uvc_ir\", paired: true, verdict: \"supported\", evidence: [\"USB 046d:085e\", \"external\"]},\n"
            "        {node: \"/dev/video4\", \"class\": \"uvc_rgb\", paired: true, verdict: \"broken\", evidence: [\"USB 046d:085e\", \"external\"]},\n"
            "        {node: \"/dev/video6\", \"class\": \"uvc_ir\", paired: true, verdict: \"supported\", evidence: [\"USB 046d:085e\", \"external\"]}\n"
            "    ])\n"
            "    readonly property var splitLocationGroups: L.groupCensusDevices([\n"
            "        {node: \"/dev/video0\", \"class\": \"uvc_rgb\", paired: true, evidence: [\"USB 1234:5678\", \"internal\"]},\n"
            "        {node: \"/dev/video2\", \"class\": \"uvc_ir\", paired: true, evidence: [\"USB 1234:5678\", \"external\"]}\n"
            "    ])\n"
            "    readonly property string summaryFromModel: L.formatDiagnosticsSummary(\" 0.17.1\\n\", sampleModel)\n"
            "    readonly property string summaryFromArray: L.formatDiagnosticsSummary(\"   \", [\n"
            "        null,\n"
            "        undefined,\n"
            "        \"bad-entry\",\n"
            "        {checkId: \"install-hygiene\", checkState: \"warn\", shown: \"extra binary at /home/bob/bin/irlume\"}\n"
            "    ])\n"
            "    readonly property string summaryPrivacyMarkers: L.formatDiagnosticsSummary(\"0.21.0\", [\n"
            "        {id: \"templates\", state: \"warn\", detail: \"SYNTH_ACCT_991 synth-host-991.local /home/synth_acct_991/.local/share/secret\", extra: {nested: \"SYNTH_NESTED_991\"}},\n"
            "        {checkId: \"camera-nodes\", checkState: \"fail\", shown: \"SYNTH_PROFILE_991 SYNTH_SERIAL_991 /dev/video99 score=0.847321 SYNTH_DEBUG_PROSE_991\", raw: \"SYNTH_RAW_991\"},\n"
            "        {id: \"tpm-endorsement\", state: \"unknown\", reason: \"requires_admin\", detail: \"SYNTH_ADMIN_DETAIL_991\"},\n"
            "        {id: \"tpm\", state: \"pass\", detail: \"SYNTH_PASS_DETAIL_991\"}\n"
            "    ])\n"
            "    readonly property bool adminReasonTpm: L.checkNeedsAdmin({id: \"tpm-endorsement\", state: \"unknown\", reason: \"requires_admin\"})\n"
            "    readonly property bool adminReasonEmitterUndo: L.checkNeedsAdmin({id: \"emitter-undo-pending\", state: \"unknown\", reason: \"requires_admin\", detail: \"/var/lib/irlume/ir-emitter-journal: Permission denied (os error 13)\"})\n"
            "    readonly property bool adminReasonEmitterStream: L.checkNeedsAdmin({id: \"emitter-stream-pending\", state: \"unknown\", reason: \"requires_admin\", detail: \"/var/lib/irlume/ir-emitter-stream: Operation not permitted (os error 1)\"})\n"
            "    readonly property bool adminLegacyEmitterUndo: L.checkNeedsAdmin({id: \"emitter-undo-pending\", state: \"unknown\", detail: \"/var/lib/irlume/ir-emitter-journal: Permission denied (os error 13)\"})\n"
            "    readonly property bool adminLegacyEmitterStream: L.checkNeedsAdmin({id: \"emitter-stream-pending\", state: \"unknown\", detail: \"/var/lib/irlume/ir-emitter-stream: Operation not permitted (os error 1)\"})\n"
            "    readonly property bool adminEmitterNotDirNotAdmin: L.checkNeedsAdmin({id: \"emitter-undo-pending\", state: \"unknown\", detail: \"/var/lib/irlume/ir-emitter-journal: Not a directory (os error 20)\"})\n"
            "    readonly property bool adminEmitterIoNotAdmin: L.checkNeedsAdmin({id: \"emitter-stream-pending\", state: \"unknown\", detail: \"/var/lib/irlume/ir-emitter-stream: Input/output error (os error 5)\"})\n"
            "    readonly property bool adminEmitterBareNotAdmin: L.checkNeedsAdmin({id: \"emitter-undo-pending\", state: \"unknown\"})\n"
            "    readonly property bool adminTpmProseNotAdmin: L.checkNeedsAdmin({id: \"tpm-firmware\", state: \"unknown\", detail: \"Permission denied (os error 13)\"})\n"
            "    readonly property bool adminPlainUnknownNotAdmin: L.checkNeedsAdmin({id: \"tpm-firmware\", state: \"unknown\"})\n"
            "    readonly property bool adminPassIgnored: L.checkNeedsAdmin({id: \"tpm-endorsement\", state: \"pass\", reason: \"requires_admin\"})\n"
            "    readonly property string modeCosmic: L.loginMode(\"on-demand\", \"cosmic-greeter\")\n"
            "    readonly property string modeCosmicPath: L.loginMode(\"on-demand\", \"/etc/pam.d/cosmic-greeter\")\n"
            "    readonly property string modePlasma: L.loginMode(\"on-demand\", \"plasmalogin\")\n"
            "    readonly property string modeSddm: L.loginMode(\"on-demand\", \"sddm\")\n"
            "    readonly property string modeDefault: L.loginMode(\"on-demand\")\n"
            "    readonly property string modeVerifySudo: L.loginMode(\"verify\", \"sudo\", \"sudo\")\n"
            "    readonly property string modeVerifyPolkit: L.loginMode(\"verify\", \"polkit-1\", \"polkit\")\n"
            "    readonly property string modeVerifyLock: L.loginMode(\"verify\", \"omarchy-lock-password\", \"lock-screen\")\n"
            "    readonly property string modeVerifyGeneric: L.loginMode(\"verify\")\n"
            "    readonly property string escEmpty: L.escapeStyled(\"\")\n"
            "    readonly property string escNull: L.escapeStyled(null)\n"
            "    readonly property string escUndefined: L.escapeStyled(undefined)\n"
            "    readonly property string escWhitespace: L.escapeStyled(\"   \")\n"
            "    readonly property string escPlain: L.escapeStyled(\"plain text\")\n"
            "    readonly property string escAmp: L.escapeStyled(\"AT&T & friends\")\n"
            "    readonly property string escGtOnly: L.escapeStyled(\"a > b\")\n"
            "    readonly property string escQuotesPlain: L.escapeStyled(\"say \\\"hi\\\" & 'bye'\")\n"
            "    readonly property string escQuotesMarkup: L.escapeStyled(\"say \\\"hi\\\" & 'bye' <tag>\")\n"
            "    readonly property string escNewlinePlain: L.escapeStyled(\"line1\\nline2\\r\\nline3\")\n"
            "    readonly property string escNewlineMarkup: L.escapeStyled(\"line1 <tag>\\nline2 & more\\r\\nline3\\rline4\")\n"
            "    readonly property string escTag: L.escapeStyled(\"<b>bold</b>\")\n"
            "    readonly property string escLink: L.escapeStyled(\"<a href=\\\"https://evil.example\\\">click</a>\")\n"
            "    readonly property string escBreakout: L.escapeStyled(\"</span><a href=\\\"https://evil.example\\\">x</a><span>\")\n"
            "    readonly property string escBreakableMarkup: L.escapeStyled(L.breakable(\"/dev/a_b: <tag> & c\", 160))\n"
            "    readonly property string escBreakablePlain: L.escapeStyled(L.breakable(\"/dev/a_b: AT&T & c\", 160))\n"
            "    readonly property string escEntityLt: L.escapeStyled(\"camera &lt;b&gt; &amp; offline\")\n"
            "}\n"),
            QUrl(QStringLiteral("qrc:/kcm/kcm_irlume/labels_test.qml")));
        std::unique_ptr<QObject> probe(comp.create());
        check(probe != nullptr, QStringLiteral("labels.js test harness loads: %1").arg(comp.errorString()));
        if (probe != nullptr) {
            check(probe->property("titleCameraProfiles").toString() == QLatin1String("Camera profiles"),
                  QStringLiteral("checkTitle formats camera-profiles"));
            check(probe->property("titleRgbUsbStreaming").toString() == QLatin1String("RGB USB streaming descriptor"),
                  QStringLiteral("checkTitle formats rgb-usb-streaming"));
            check(probe->property("titleCaptureBlocked").toString() == QLatin1String("Camera stream shutdown"),
                  QStringLiteral("checkTitle formats capture-blocked"));
            check(probe->property("titleUnknownFuture").toString() == QLatin1String("future-unknown-check"),
                  QStringLiteral("checkTitle falls back to the raw id for unknown future checks"));
            check(probe->property("errStartupTimedOut").toString()
                      == QLatin1String("The camera did not deliver a first usable frame before startup timed out. Use your password or check Diagnostics."),
                  QStringLiteral("errorText formats startup-timed-out"));
            check(probe->property("mipiIspAmd").toString() == QLatin1String("AMD ISP4 MIPI camera pipeline"),
                  QStringLiteral("censusClass formats AMD ISP4 mipi_isp platform"));
            check(probe->property("mipiIspQcom").toString() == QLatin1String("Qualcomm CAMSS MIPI camera pipeline"),
                  QStringLiteral("censusClass formats Qualcomm CAMSS mipi_isp platform"));
            check(probe->property("mipiIspFallback").toString() == QLatin1String("MIPI camera pipeline"),
                  QStringLiteral("censusClass falls back cleanly when mipi_isp platform is absent"));
            check(probe->property("mipiIspBlankFallback").toString() == QLatin1String("MIPI camera pipeline"),
                  QStringLiteral("censusClass trims blank mipi_isp platform and falls back cleanly"));
            check(probe->property("mipiIspMachineTitle").toString() == QLatin1String("AMD ISP4 MIPI camera pipeline"),
                  QStringLiteral("censusTitle renders machine-level mipi_isp row using platform"));
            check(probe->property("mipiIspNodeTitle").toString() == QLatin1String("/dev/video0: AMD ISP4 MIPI camera pipeline"),
                  QStringLiteral("censusTitle renders node-level mipi_isp row with node prefix"));
            check(probe->property("usbDirect").toString() == QLatin1String("USB 1234:abcd"),
                  QStringLiteral("censusUsbId normalizes bare usb_id"));
            check(probe->property("usbPrefixed").toString() == QLatin1String("USB 1234:abcd"),
                  QStringLiteral("censusUsbId normalizes case-insensitive USB-prefixed usb_id"));
            check(probe->property("usbWhitespaceFallback").toString() == QLatin1String("USB 3277:0059"),
                  QStringLiteral("censusUsbId ignores blank usb_id and falls back to evidence"));
            check(probe->property("usbMalformedFallback").toString() == QLatin1String("USB 046d:085e"),
                  QStringLiteral("censusUsbId ignores malformed usb_id and falls back to evidence"));
            check(probe->property("usbNull").toString().isEmpty(),
                  QStringLiteral("censusUsbId handles null cleanly"));
            check(probe->property("usbNone").toString().isEmpty(),
                  QStringLiteral("censusUsbId returns empty string for non-USB devices"));
            check(probe->property("locInternal").toString() == QLatin1String("Internal camera"),
                  QStringLiteral("censusLocation identifies internal cameras"));
            check(probe->property("locExternal").toString() == QLatin1String("External camera"),
                  QStringLiteral("censusLocation identifies external cameras"));
            check(probe->property("locNull").toString().isEmpty(),
                  QStringLiteral("censusLocation handles undefined cleanly"));
            const QVariantList singlePair = probe->property("singlePairGroups").toList();
            check(singlePair.size() == 1
                      && singlePair.first().toMap().value(QStringLiteral("paired")).toBool()
                      && singlePair.first().toMap().value(QStringLiteral("items")).toList().size() == 2,
                  QStringLiteral("groupCensusDevices combines an unambiguous single RGB+IR VID:PID pair"));
            const QVariantList dupModel = probe->property("duplicateModelGroups").toList();
            check(dupModel.size() == 4
                      && !dupModel.first().toMap().value(QStringLiteral("paired")).toBool()
                      && dupModel.first().toMap().value(QStringLiteral("items")).toList().size() == 1,
                  QStringLiteral("groupCensusDevices keeps two cameras sharing a VID:PID as separate cards"));
            const QVariantList splitLoc = probe->property("splitLocationGroups").toList();
            check(splitLoc.size() == 2,
                  QStringLiteral("groupCensusDevices keeps mismatched-location entries with the same VID:PID separate"));
            const QString summary = probe->property("summaryFromModel").toString();
            check(summary.startsWith(QLatin1String("irlume 0.17.1 diagnostics summary\n")),
                  QStringLiteral("formatDiagnosticsSummary trims engine version and reads ListModel"));
            check(summary.contains(QLatin1String("[FAIL] tflite-runtime\n")),
                  QStringLiteral("formatDiagnosticsSummary keeps check state and ID"));
            check(!summary.contains(QLatin1String("/home/alice/private/bad.so"))
                      && !summary.contains(QLatin1String("alice")),
                  QStringLiteral("formatDiagnosticsSummary keeps local override paths out of copied summary"));
            check(summary.contains(QLatin1String("[FAIL] templates forged\n")),
                  QStringLiteral("formatDiagnosticsSummary collapses embedded newlines in check IDs"));
            check(summary.contains(QLatin1String("[UNKNOWN] emitter-undo-pending\n")),
                  QStringLiteral("formatDiagnosticsSummary reports root-only check state and ID without detail"));
            check(!summary.contains(QLatin1String("Permission denied")),
                  QStringLiteral("formatDiagnosticsSummary strips raw permission errors"));
            check(!summary.contains(QLatin1String("Fedora-family")) && !summary.contains(QLatin1String("[PASS]")),
                  QStringLiteral("formatDiagnosticsSummary normalizes state case and collapses pass/info rows"));
            check(summary.endsWith(QLatin1String("Passing: 1, Informational: 1")),
                  QStringLiteral("formatDiagnosticsSummary ends with accurate pass/info counts"));
            const QString arrSummary = probe->property("summaryFromArray").toString();
            check(arrSummary == QLatin1String("irlume diagnostics summary\n[WARN] install-hygiene\nPassing: 0, Informational: 0"),
                  QStringLiteral("formatDiagnosticsSummary omits arbitrary details, skips invalid items, and trims blank version"));
            const QString markerSummary = probe->property("summaryPrivacyMarkers").toString();
            check(markerSummary
                      == QLatin1String("irlume 0.21.0 diagnostics summary\n"
                                       "[WARN] templates\n"
                                       "[FAIL] camera-nodes\n"
                                       "[UNKNOWN] tpm-endorsement\n"
                                       "Passing: 1, Informational: 0"),
                  QStringLiteral("formatDiagnosticsSummary emits only check IDs, states, and counts (%1)").arg(markerSummary));
            for (const QString &forbidden : {
                     QStringLiteral("SYNTH_ACCT_991"),
                     QStringLiteral("synth-host-991.local"),
                     QStringLiteral("/home/synth_acct_991"),
                     QStringLiteral("SYNTH_NESTED_991"),
                     QStringLiteral("SYNTH_PROFILE_991"),
                     QStringLiteral("SYNTH_SERIAL_991"),
                     QStringLiteral("/dev/video99"),
                     QStringLiteral("0.847321"),
                     QStringLiteral("SYNTH_DEBUG_PROSE_991"),
                     QStringLiteral("SYNTH_RAW_991"),
                     QStringLiteral("SYNTH_ADMIN_DETAIL_991"),
                     QStringLiteral("SYNTH_PASS_DETAIL_991"),
                 }) {
                check(!markerSummary.contains(forbidden),
                      QStringLiteral("formatDiagnosticsSummary leaks zero synthetic marker %1").arg(forbidden));
            }
            check(probe->property("adminReasonTpm").toBool(),
                  QStringLiteral("checkNeedsAdmin recognizes reason=requires_admin on unknown checks"));
            check(probe->property("adminReasonEmitterUndo").toBool(),
                  QStringLiteral("checkNeedsAdmin recognizes reason=requires_admin on emitter-undo-pending"));
            check(probe->property("adminReasonEmitterStream").toBool(),
                  QStringLiteral("checkNeedsAdmin recognizes reason=requires_admin on emitter-stream-pending"));
            check(probe->property("adminLegacyEmitterUndo").toBool(),
                  QStringLiteral("checkNeedsAdmin recognizes legacy permission-denied detail on emitter-undo-pending"));
            check(probe->property("adminLegacyEmitterStream").toBool(),
                  QStringLiteral("checkNeedsAdmin recognizes legacy operation-not-permitted detail on emitter-stream-pending"));
            check(!probe->property("adminEmitterNotDirNotAdmin").toBool(),
                  QStringLiteral("checkNeedsAdmin does not hide reasonless not-a-directory detail on emitter-undo-pending"));
            check(!probe->property("adminEmitterIoNotAdmin").toBool(),
                  QStringLiteral("checkNeedsAdmin does not hide reasonless I/O detail on emitter-stream-pending"));
            check(!probe->property("adminEmitterBareNotAdmin").toBool(),
                  QStringLiteral("checkNeedsAdmin does not hide bare reasonless emitter unknown without permission prose"));
            check(!probe->property("adminTpmProseNotAdmin").toBool(),
                  QStringLiteral("checkNeedsAdmin does not match legacy prose on non-emitter check IDs"));
            check(!probe->property("adminPlainUnknownNotAdmin").toBool(),
                  QStringLiteral("checkNeedsAdmin does not hide plain TPM unknowns without reason=requires_admin"));
            check(!probe->property("adminPassIgnored").toBool(),
                  QStringLiteral("checkNeedsAdmin ignores requires_admin when state is not unknown"));
            check(probe->property("modeCosmic").toString() == QLatin1String("type yes at the prompt for face"),
                  QStringLiteral("loginMode uses type-yes wording for cosmic-greeter"));
            check(probe->property("modeCosmicPath").toString() == QLatin1String("type yes at the prompt for face"),
                  QStringLiteral("loginMode handles path-qualified cosmic-greeter surface id"));
            check(probe->property("modePlasma").toString() == QLatin1String("face on an empty Enter"),
                  QStringLiteral("loginMode keeps empty-Enter wording for plasmalogin"));
            check(probe->property("modeSddm").toString() == QLatin1String("face on an empty Enter"),
                  QStringLiteral("loginMode keeps empty-Enter wording for sddm"));
            check(probe->property("modeDefault").toString() == QLatin1String("face on an empty Enter"),
                  QStringLiteral("loginMode defaults to empty-Enter wording when surface id is omitted"));
            check(probe->property("modeVerifySudo").toString()
                      == QLatin1String("type yes unless hands-free, password as fallback"),
                  QStringLiteral("loginMode distinguishes sudo verify trigger"));
            check(probe->property("modeVerifyPolkit").toString()
                      == QLatin1String("type yes unless hands-free, password as fallback"),
                  QStringLiteral("loginMode distinguishes polkit verify trigger"));
            check(probe->property("modeVerifyLock").toString()
                      == QLatin1String("face at the prompt, password as fallback"),
                  QStringLiteral("loginMode keeps generic verify wording for non-privileged lock surface"));
            check(probe->property("modeVerifyGeneric").toString()
                      == QLatin1String("face at the prompt, password as fallback"),
                  QStringLiteral("loginMode keeps generic verify wording when role and id are omitted"));
            check(probe->property("escEmpty").toString().isEmpty(),
                  QStringLiteral("escapeStyled returns empty string for empty input"));
            check(probe->property("escNull").toString().isEmpty(),
                  QStringLiteral("escapeStyled returns empty string for null input"));
            check(probe->property("escUndefined").toString().isEmpty(),
                  QStringLiteral("escapeStyled returns empty string for undefined input"));
            check(probe->property("escWhitespace").toString() == QLatin1String("   "),
                  QStringLiteral("escapeStyled keeps whitespace-only input unchanged"));
            check(probe->property("escPlain").toString() == QLatin1String("plain text"),
                  QStringLiteral("escapeStyled returns plain text unchanged for clean Accessible.name"));
            check(probe->property("escAmp").toString() == QLatin1String("AT&T & friends"),
                  QStringLiteral("escapeStyled returns ampersand-only text unchanged"));
            check(probe->property("escGtOnly").toString() == QLatin1String("a > b"),
                  QStringLiteral("escapeStyled returns '>' without '<' unchanged"));
            check(probe->property("escQuotesPlain").toString() == QLatin1String("say \"hi\" & 'bye'"),
                  QStringLiteral("escapeStyled returns quoted plain text unchanged"));
            check(probe->property("escQuotesMarkup").toString()
                      == QLatin1String("<span>say \"hi\" &amp; 'bye' &lt;tag&gt;</span>"),
                  QStringLiteral("escapeStyled preserves quotes while escaping markup"));
            check(probe->property("escNewlinePlain").toString() == QLatin1String("line1\nline2\r\nline3"),
                  QStringLiteral("escapeStyled preserves newlines in plain text without '<'"));
            check(probe->property("escNewlineMarkup").toString()
                      == QLatin1String("<span>line1 &lt;tag&gt;<br/>line2 &amp; more<br/>line3<br/>line4</span>"),
                  QStringLiteral("escapeStyled converts CR/LF newlines to <br/> in rich-text path"));
            check(probe->property("escTag").toString() == QLatin1String("<span>&lt;b&gt;bold&lt;/b&gt;</span>"),
                  QStringLiteral("escapeStyled escapes HTML tags inside a root span"));
            check(probe->property("escLink").toString()
                      == QLatin1String("<span>&lt;a href=\"https://evil.example\"&gt;click&lt;/a&gt;</span>"),
                  QStringLiteral("escapeStyled escapes anchor tags inside a root span"));
            check(probe->property("escBreakout").toString()
                      == QLatin1String("<span>&lt;/span&gt;&lt;a href=\"https://evil.example\"&gt;x&lt;/a&gt;&lt;span&gt;</span>"),
                  QStringLiteral("escapeStyled neutralizes closing span breakout attempts"));
            check(probe->property("escBreakableMarkup").toString()
                      == QStringLiteral("<span>/\u200Bdev/\u200Ba_\u200Bb:\u200B &lt;tag&gt; &amp; c</span>"),
                  QStringLiteral("escapeStyled composes cleanly with breakable() on markup inputs"));
            check(probe->property("escBreakablePlain").toString()
                      == QStringLiteral("/\u200Bdev/\u200Ba_\u200Bb:\u200B AT&T & c"),
                  QStringLiteral("escapeStyled composes cleanly with breakable() on plain inputs"));
            check(probe->property("escEntityLt").toString()
                      == QLatin1String("<span>camera &amp;lt;b&amp;gt; &amp;amp; offline</span>"),
                  QStringLiteral("escapeStyled escapes literal &lt; entities so Qt::mightBeRichText cannot decode them"));
        }
    }
    // Synthetic page-level regressions for Track 6 PR 6C (DIAG-BUG-013,
    // DIAG-BUG-022, OVL-004, DIAG-IMP-004).
    {
        const Page overviewPage{QStringLiteral("overview"), QString()};
        const Page diagPage{QStringLiteral("diagnostics"), QStringLiteral("DiagnosticsPage.qml")};
        const Page camerasPage{QStringLiteral("cameras"), QStringLiteral("CamerasPage.qml")};

        // DIAG-BUG-013: empty camera list with listing_error says "Camera list incomplete".
        runSyntheticPage(
            engine, modulePath, hostPath, QStringLiteral("cameras-listing-error"), camerasPage,
            {{QStringLiteral("census.json"),
              QByteArrayLiteral("{\"contract_version\":1,\"engine_version\":\"0.21.0\","
                                "\"command\":\"camera.census\",\"ok\":true,"
                                "\"data\":{\"entries\":[],\"listing_error\":\"permission denied reading /dev\"}}")}},
            [](const Ctx &c) {
                c.visible(QStringLiteral("listingMessage"));
                c.visible(QStringLiteral("empty"));
                c.textContains(QStringLiteral("empty"), QStringLiteral("Camera list incomplete"));
                c.nowhere(QStringLiteral("No cameras found"));
            });

        // DIAG-BUG-022 + DIAG-IMP-004: normal user with ONLY privilege unknowns
        // (explicit reason=requires_admin on emitter + TPM checks) plus
        // synthetic privacy markers in details/extra fields.
        runSyntheticPage(
            engine, modulePath, hostPath, QStringLiteral("diag-admin-only-and-privacy"), diagPage,
            {{QStringLiteral("doctor.json"),
              QByteArrayLiteral(
                  "{\"contract_version\":1,\"engine_version\":\"0.21.0\","
                  "\"command\":\"doctor\",\"ok\":true,\"data\":{\"checks\":["
                  "{\"id\":\"tpm\",\"state\":\"pass\",\"detail\":\"SYNTH_PASS_992\"},"
                  "{\"id\":\"emitter-undo-pending\",\"state\":\"unknown\",\"reason\":\"requires_admin\",\"detail\":\"/var/lib/irlume/ir-emitter-journal: SYNTH_EMITTER_992\"},"
                  "{\"id\":\"tpm-firmware\",\"state\":\"unknown\",\"reason\":\"requires_admin\",\"detail\":\"SYNTH_ACCT_992 root required\",\"extra\":{\"secret\":\"SYNTH_EXTRA_992\"}},"
                  "{\"id\":\"tpm-endorsement\",\"state\":\"unknown\",\"reason\":\"requires_admin\",\"detail\":\"SYNTH_HOST_992 /home/synth992 /dev/video99 0.912345\"}"
                  "]}}")}},
            [](const Ctx &c) {
                const QVariantMap counts = c.page->property("counts").toMap();
                check(counts.value(QStringLiteral("admin")).toInt() == 3,
                      QStringLiteral("all 3 root-only unknowns counted in admin (%1)").arg(counts.value(QStringLiteral("admin")).toInt()));
                check(!c.page->property("needsLook").toBool(),
                      QStringLiteral("only-admin unknowns do not inflate needsLook"));
                c.textContains(QStringLiteral("summaryMessage"), QStringLiteral("3 checks need administrator rights"));
                QQuickItem *copySummaryBtn = c.item(QStringLiteral("footerSecondaryAction"));
                check(shown(copySummaryBtn) && copySummaryBtn->isEnabled(),
                      QStringLiteral("copySummary button available in synthetic diagnostics"));
                if (copySummaryBtn != nullptr) {
                    QMetaObject::invokeMethod(copySummaryBtn, "clicked");
                }
                const QString copied = c.module->property("lastCopied").toString();
                check(copied.contains(QLatin1String("[UNKNOWN] tpm-firmware"))
                          && copied.contains(QLatin1String("[UNKNOWN] tpm-endorsement"))
                          && copied.contains(QLatin1String("[UNKNOWN] emitter-undo-pending"))
                          && copied.contains(QLatin1String("Passing: 1, Informational: 0")),
                      QStringLiteral("copied summary carries check IDs and counts: %1").arg(copied));
                for (const QString &marker : {
                         QStringLiteral("SYNTH_PASS_992"),
                         QStringLiteral("SYNTH_EMITTER_992"),
                         QStringLiteral("SYNTH_ACCT_992"),
                         QStringLiteral("SYNTH_EXTRA_992"),
                         QStringLiteral("SYNTH_HOST_992"),
                         QStringLiteral("/home/synth992"),
                         QStringLiteral("/dev/video99"),
                         QStringLiteral("0.912345"),
                     }) {
                    check(!copied.contains(marker),
                          QStringLiteral("DiagnosticsPage copySummary leaks zero marker %1").arg(marker));
                }
            });

        // DIAG-BUG-022 / R2-DIAG-BUG-010 mixed case: 3 privilege unknowns
        // (legacy emitter Permission denied + typed requires_admin TPM checks)
        // + 1 reasonless non-admin unknown must keep needsLook true and count only 3 admin.
        runSyntheticPage(
            engine, modulePath, hostPath, QStringLiteral("diag-admin-mixed"), diagPage,
            {{QStringLiteral("doctor.json"),
              QByteArrayLiteral(
                  "{\"contract_version\":1,\"engine_version\":\"0.21.0\","
                  "\"command\":\"doctor\",\"ok\":true,\"data\":{\"checks\":["
                  "{\"id\":\"tpm\",\"state\":\"pass\"},"
                  "{\"id\":\"emitter-undo-pending\",\"state\":\"unknown\",\"detail\":\"/var/lib/irlume/ir-emitter-journal: Permission denied (os error 13)\"},"
                  "{\"id\":\"tpm-firmware\",\"state\":\"unknown\",\"reason\":\"requires_admin\"},"
                  "{\"id\":\"tpm-endorsement\",\"state\":\"unknown\",\"reason\":\"requires_admin\"},"
                  "{\"id\":\"tpm-lockout\",\"state\":\"unknown\",\"detail\":\"irlumed did not answer\"}"
                  "]}}")}},
            [](const Ctx &c) {
                const QVariantMap counts = c.page->property("counts").toMap();
                check(counts.value(QStringLiteral("unknown")).toInt() == 4,
                      QStringLiteral("mixed diagnostics counts 4 unknown total"));
                check(counts.value(QStringLiteral("admin")).toInt() == 3,
                      QStringLiteral("mixed diagnostics counts only 3 admin checks"));
                check(c.page->property("needsLook").toBool(),
                      QStringLiteral("non-admin unknown keeps needsLook true"));
            });

        // OVL-004 Case 1: plaintext on TPM-less host -> must NOT recommend
        // "Set recovery passphrase" in hero or recoveryButton.
        runSyntheticPage(
            engine, modulePath, hostPath, QStringLiteral("ovl004-tpm-absent"), overviewPage,
            {{QStringLiteral("status.json"),
              QByteArrayLiteral(
                  "{\"contract_version\":1,\"engine_version\":\"0.21.0\",\"command\":\"status\",\"ok\":true,"
                  "\"data\":{\"daemon\":\"running\",\"auth_method\":\"auto\",\"face_disabled\":false,"
                  "\"camera\":{\"known\":true,\"rgb\":true,\"ir\":true},"
                  "\"enrollment\":{\"known\":true,\"profiles\":1,\"scans\":8},"
                  "\"keyring\":{\"known\":true,\"armed\":false,\"policy\":null},"
                  "\"templates\":\"plaintext\","
                  "\"recovery\":{\"known\":true,\"passphrase_set\":false,\"key_present\":false,"
                  "\"tpm_present\":false,\"recovery_setup_available\":false},"
                  "\"fingerprint\":false,\"fingerprint_known\":true}}")}},
            [](const Ctx &c) {
                c.nowhere(QStringLiteral("Set recovery passphrase"));
                c.level(QStringLiteral("readinessCard"), QStringLiteral("good"));
                c.showsText(QStringLiteral("readinessCard"), QStringLiteral("Face sensors are ready"));
                c.visible(QStringLiteral("recoveryButton"), false);
                c.visible(QStringLiteral("walletButton"), false);
                c.textContains(QStringLiteral("templatesRow"), QStringLiteral("no TPM"));
            });

        // OVL-004 Case 2: plaintext + TPM configured + enrolled -> recommends setup.
        runSyntheticPage(
            engine, modulePath, hostPath, QStringLiteral("ovl004-tpm-configured-plaintext"), overviewPage,
            {{QStringLiteral("status.json"),
              QByteArrayLiteral(
                  "{\"contract_version\":1,\"engine_version\":\"0.21.0\",\"command\":\"status\",\"ok\":true,"
                  "\"data\":{\"daemon\":\"running\",\"auth_method\":\"auto\",\"face_disabled\":false,"
                  "\"camera\":{\"known\":true,\"rgb\":true,\"ir\":true},"
                  "\"enrollment\":{\"known\":true,\"profiles\":1,\"scans\":8},"
                  "\"keyring\":{\"known\":true,\"armed\":false,\"policy\":null},"
                  "\"templates\":\"plaintext\","
                  "\"recovery\":{\"known\":true,\"passphrase_set\":false,\"key_present\":false,"
                  "\"tpm_present\":true,\"recovery_setup_available\":true},"
                  "\"fingerprint\":false,\"fingerprint_known\":true}}")}},
            [](const Ctx &c) {
                c.level(QStringLiteral("readinessCard"), QStringLiteral("attention"));
                c.textContains(QStringLiteral("readinessPrimaryButton"), QStringLiteral("Set recovery passphrase"));
                c.textContains(QStringLiteral("recoveryButton"), QStringLiteral("Set recovery passphrase"));
            });

        // OVL-004 Case 3: encrypted + usable key + no backup -> recommends setup.
        runSyntheticPage(
            engine, modulePath, hostPath, QStringLiteral("ovl004-encrypted-no-backup"), overviewPage,
            {{QStringLiteral("status.json"),
              QByteArrayLiteral(
                  "{\"contract_version\":1,\"engine_version\":\"0.21.0\",\"command\":\"status\",\"ok\":true,"
                  "\"data\":{\"daemon\":\"running\",\"auth_method\":\"auto\",\"face_disabled\":false,"
                  "\"camera\":{\"known\":true,\"rgb\":true,\"ir\":true},"
                  "\"enrollment\":{\"known\":true,\"profiles\":1,\"scans\":8},"
                  "\"keyring\":{\"known\":true,\"armed\":true,\"policy\":\"Tier 2\"},"
                  "\"templates\":\"encrypted\","
                  "\"recovery\":{\"known\":true,\"passphrase_set\":false,\"key_present\":true,"
                  "\"tpm_present\":true,\"recovery_setup_available\":true},"
                  "\"fingerprint\":false,\"fingerprint_known\":true}}")}},
            [](const Ctx &c) {
                c.level(QStringLiteral("readinessCard"), QStringLiteral("attention"));
                c.textContains(QStringLiteral("readinessPrimaryButton"), QStringLiteral("Set recovery passphrase"));
                c.textContains(QStringLiteral("recoveryButton"), QStringLiteral("Set recovery passphrase"));
            });

        // OVL-004 Case 4: older engine reply (plaintext, no tpm_present or
        // recovery_setup_available, including key_present: true default) ->
        // neutral handling, never "Set recovery passphrase".
        runSyntheticPage(
            engine, modulePath, hostPath, QStringLiteral("ovl004-older-reply-plaintext"), overviewPage,
            {{QStringLiteral("status.json"),
              QByteArrayLiteral(
                  "{\"contract_version\":1,\"engine_version\":\"0.14.0\",\"command\":\"status\",\"ok\":true,"
                  "\"data\":{\"daemon\":\"running\",\"auth_method\":\"auto\",\"face_disabled\":false,"
                  "\"camera\":{\"known\":true,\"rgb\":true,\"ir\":true},"
                  "\"enrollment\":{\"known\":true,\"profiles\":1,\"scans\":8},"
                  "\"keyring\":{\"known\":true,\"armed\":false,\"policy\":null},"
                  "\"templates\":\"plaintext\","
                  "\"recovery\":{\"known\":true,\"passphrase_set\":false,\"key_present\":true},"
                  "\"fingerprint\":false,\"fingerprint_known\":true}}")}},
            [](const Ctx &c) {
                c.nowhere(QStringLiteral("Set recovery passphrase"));
                c.level(QStringLiteral("readinessCard"), QStringLiteral("attention"));
                c.textContains(QStringLiteral("readinessPrimaryButton"), QStringLiteral("Open irlume"));
                c.textContains(QStringLiteral("recoveryButton"), QStringLiteral("Open recovery"));
            });

        // OVL-004 Case 5: plaintext + TPM configured + not enrolled ->
        // recoveryButton stays hidden and recoveryRow asks to enroll first.
        runSyntheticPage(
            engine, modulePath, hostPath, QStringLiteral("ovl004-plaintext-not-enrolled"), overviewPage,
            {{QStringLiteral("status.json"),
              QByteArrayLiteral(
                  "{\"contract_version\":1,\"engine_version\":\"0.21.0\",\"command\":\"status\",\"ok\":true,"
                  "\"data\":{\"daemon\":\"running\",\"auth_method\":\"auto\",\"face_disabled\":false,"
                  "\"camera\":{\"known\":true,\"rgb\":true,\"ir\":true},"
                  "\"enrollment\":{\"known\":true,\"profiles\":0,\"scans\":0},"
                  "\"keyring\":{\"known\":true,\"armed\":false,\"policy\":null},"
                  "\"templates\":\"plaintext\","
                  "\"recovery\":{\"known\":true,\"passphrase_set\":false,\"key_present\":false,"
                  "\"tpm_present\":true,\"recovery_setup_available\":false},"
                  "\"fingerprint\":false,\"fingerprint_known\":true}}")}},
            [](const Ctx &c) {
                c.nowhere(QStringLiteral("Set recovery passphrase"));
                c.showsText(QStringLiteral("readinessCard"), QStringLiteral("Finish setup: enroll your face"));
                c.visible(QStringLiteral("recoveryButton"), false);
                c.showsTextContaining(QStringLiteral("recoveryRow"),
                                      QStringLiteral("Enroll a face first so a template key exists to back up."));
            });

        // OVL-004 Case 6: pre-0.9.0-style key_present:true default with
        // tpm_present:false (no recovery_setup_available) -> must still stay
        // unavailable and never offer "Set recovery passphrase".
        runSyntheticPage(
            engine, modulePath, hostPath, QStringLiteral("ovl004-tpm-absent-default-key-present"), overviewPage,
            {{QStringLiteral("status.json"),
              QByteArrayLiteral(
                  "{\"contract_version\":1,\"engine_version\":\"0.21.0\",\"command\":\"status\",\"ok\":true,"
                  "\"data\":{\"daemon\":\"running\",\"auth_method\":\"auto\",\"face_disabled\":false,"
                  "\"camera\":{\"known\":true,\"rgb\":true,\"ir\":true},"
                  "\"enrollment\":{\"known\":true,\"profiles\":1,\"scans\":8},"
                  "\"keyring\":{\"known\":true,\"armed\":false,\"policy\":null},"
                  "\"templates\":\"plaintext\","
                  "\"recovery\":{\"known\":true,\"passphrase_set\":false,\"key_present\":true,"
                  "\"tpm_present\":false},"
                  "\"fingerprint\":false,\"fingerprint_known\":true}}")}},
            [](const Ctx &c) {
                c.nowhere(QStringLiteral("Set recovery passphrase"));
                c.level(QStringLiteral("readinessCard"), QStringLiteral("good"));
                c.visible(QStringLiteral("recoveryButton"), false);
                c.visible(QStringLiteral("walletButton"), false);
                c.textContains(QStringLiteral("templatesRow"), QStringLiteral("no TPM"));
                c.textContains(QStringLiteral("recoveryRow"), QStringLiteral("no TPM"));
            });

        const Page loginPage{QStringLiteral("login"), QStringLiteral("LoginPage.qml")};

        // R2-DIAG-BUG-010 / R2-PARITY-006: reasonless emitter I/O and non-directory
        // errors stay visible as actionable unknowns and keep clipboard ID/state-only.
        runSyntheticPage(
            engine, modulePath, hostPath, QStringLiteral("r2-diag-emitter-io-not-admin"), diagPage,
            {{QStringLiteral("doctor.json"),
              QByteArrayLiteral(
                  "{\"contract_version\":1,\"engine_version\":\"0.22.0\","
                  "\"command\":\"doctor\",\"ok\":true,\"data\":{\"checks\":["
                  "{\"id\":\"tpm\",\"state\":\"pass\"},"
                  "{\"id\":\"emitter-undo-pending\",\"state\":\"unknown\","
                  "\"detail\":\"/var/lib/irlume/ir-emitter-journal: Not a directory (os error 20)\"},"
                  "{\"id\":\"emitter-stream-pending\",\"state\":\"unknown\","
                  "\"detail\":\"/var/lib/irlume/ir-emitter-stream: Input/output error (os error 5)\"},"
                  "{\"id\":\"tpm-endorsement\",\"state\":\"unknown\",\"reason\":\"requires_admin\","
                  "\"detail\":\"root required\"}"
                  "]}}")}},
            [](const Ctx &c) {
                const QVariantMap counts = c.page->property("counts").toMap();
                check(counts.value(QStringLiteral("unknown")).toInt() == 3,
                      QStringLiteral("emitter I/O scenario counts 3 unknowns"));
                check(counts.value(QStringLiteral("admin")).toInt() == 1,
                      QStringLiteral("only explicit requires_admin is counted in admin (%1)")
                          .arg(counts.value(QStringLiteral("admin")).toInt()));
                check(c.page->property("needsLook").toBool(),
                      QStringLiteral("reasonless emitter I/O errors set needsLook true"));
                c.visible(QStringLiteral("check-emitter-undo-pending"));
                c.visible(QStringLiteral("check-emitter-stream-pending"));
                c.visible(QStringLiteral("check-tpm"), false);
                c.showsTextContaining(QStringLiteral("check-emitter-undo-pending"),
                                      QStringLiteral("Not a directory (os error 20)"));
                c.showsTextContaining(QStringLiteral("check-emitter-stream-pending"),
                                      QStringLiteral("Input/output error (os error 5)"));
                c.showsTextContaining(QStringLiteral("check-tpm-endorsement"),
                                      QStringLiteral("administrator rights"));
                QQuickItem *copyBtn = c.item(QStringLiteral("footerSecondaryAction"));
                if (copyBtn != nullptr) {
                    QMetaObject::invokeMethod(copyBtn, "clicked");
                }
                const QString copied = c.module->property("lastCopied").toString();
                check(copied == QLatin1String("irlume 0.22.0 diagnostics summary\n"
                                              "[UNKNOWN] emitter-undo-pending\n"
                                              "[UNKNOWN] emitter-stream-pending\n"
                                              "[UNKNOWN] tpm-endorsement\n"
                                              "Passing: 1, Informational: 0"),
                      QStringLiteral("clipboard keeps exact ID/state bytes only: %1").arg(copied));
            });

        // R2-PARITY-012 Case 1: capture_blocked surfaces above fingerprint-only mode
        // and suppresses unusable capture CTAs while keeping fingerprint management.
        runSyntheticPage(
            engine, modulePath, hostPath, QStringLiteral("r2-capture-blocked-fingerprint-only"), overviewPage,
            {{QStringLiteral("status.json"),
              QByteArrayLiteral(
                  "{\"contract_version\":1,\"engine_version\":\"0.22.0\",\"command\":\"status\",\"ok\":true,"
                  "\"data\":{\"daemon\":\"running\",\"auth_method\":\"fingerprint\",\"face_disabled\":true,"
                  "\"camera\":{\"known\":true,\"rgb\":true,\"ir\":true,\"capture_blocked\":true},"
                  "\"enrollment\":{\"known\":true,\"profiles\":1,\"scans\":8},"
                  "\"keyring\":{\"known\":true,\"armed\":true,\"policy\":\"Tier 2 pcrlock\"},"
                  "\"templates\":\"encrypted\","
                  "\"recovery\":{\"known\":true,\"passphrase_set\":true,\"key_present\":true,"
                  "\"tpm_present\":true,\"recovery_setup_available\":true},"
                  "\"fingerprint\":true,\"fingerprint_known\":true}}")}},
            [](const Ctx &c) {
                c.level(QStringLiteral("readinessCard"), QStringLiteral("problem"));
                c.showsText(QStringLiteral("readinessCard"), QStringLiteral("Camera capture is blocked"));
                c.showsTextContaining(QStringLiteral("readinessCard"), QStringLiteral("Disconnect the camera"));
                c.showsTextContaining(QStringLiteral("readinessCard"), QStringLiteral("Fingerprint sign-in remains configured"));
                c.nowhere(QStringLiteral("Fingerprint sign-in configured"));
                c.level(QStringLiteral("sensorsRow"), QStringLiteral("problem"));
                c.textContains(QStringLiteral("sensorsRow"), QStringLiteral("capture blocked"));
                c.visible(QStringLiteral("enrollmentButton"), false);
                c.visible(QStringLiteral("camerasButton"), false);
                c.visible(QStringLiteral("fingerprintButton"));
            });

        // R2-PARITY-012 Case 2: capture_blocked outranks missing template key without
        // recovery backup and suppresses Enroll face / Enroll again CTAs.
        runSyntheticPage(
            engine, modulePath, hostPath, QStringLiteral("r2-capture-blocked-key-missing-no-backup"), overviewPage,
            {{QStringLiteral("status.json"),
              QByteArrayLiteral(
                  "{\"contract_version\":1,\"engine_version\":\"0.22.0\",\"command\":\"status\",\"ok\":true,"
                  "\"data\":{\"daemon\":\"running\",\"auth_method\":\"auto\",\"face_disabled\":false,"
                  "\"camera\":{\"known\":true,\"rgb\":true,\"ir\":true,\"capture_blocked\":true},"
                  "\"enrollment\":{\"known\":true,\"profiles\":1,\"scans\":8},"
                  "\"keyring\":{\"known\":true,\"armed\":false,\"policy\":null},"
                  "\"templates\":\"encrypted\","
                  "\"recovery\":{\"known\":true,\"passphrase_set\":false,\"key_present\":false,"
                  "\"tpm_present\":true,\"recovery_setup_available\":false},"
                  "\"fingerprint\":false,\"fingerprint_known\":true}}")}},
            [](const Ctx &c) {
                c.level(QStringLiteral("readinessCard"), QStringLiteral("problem"));
                c.showsText(QStringLiteral("readinessCard"), QStringLiteral("Camera capture is blocked"));
                c.nowhere(QStringLiteral("Enroll face"));
                c.nowhere(QStringLiteral("Enroll again"));
                c.visible(QStringLiteral("templatesButton"), false);
                c.visible(QStringLiteral("enrollmentButton"), false);
                c.visible(QStringLiteral("camerasButton"), false);
            });

        // R2-PARITY-012 Case 3: capture_blocked with missing key AND recovery backup
        // still leads with capture block while keeping non-capture Restore key action.
        runSyntheticPage(
            engine, modulePath, hostPath, QStringLiteral("r2-capture-blocked-key-missing-with-backup"), overviewPage,
            {{QStringLiteral("status.json"),
              QByteArrayLiteral(
                  "{\"contract_version\":1,\"engine_version\":\"0.22.0\",\"command\":\"status\",\"ok\":true,"
                  "\"data\":{\"daemon\":\"running\",\"auth_method\":\"auto\",\"face_disabled\":false,"
                  "\"camera\":{\"known\":true,\"rgb\":true,\"ir\":true,\"capture_blocked\":true},"
                  "\"enrollment\":{\"known\":true,\"profiles\":1,\"scans\":8},"
                  "\"keyring\":{\"known\":true,\"armed\":false,\"policy\":null},"
                  "\"templates\":\"encrypted\","
                  "\"recovery\":{\"known\":true,\"passphrase_set\":true,\"key_present\":false,"
                  "\"tpm_present\":true,\"recovery_setup_available\":false},"
                  "\"fingerprint\":false,\"fingerprint_known\":true}}")}},
            [](const Ctx &c) {
                c.level(QStringLiteral("readinessCard"), QStringLiteral("problem"));
                c.showsText(QStringLiteral("readinessCard"), QStringLiteral("Camera capture is blocked"));
                c.textContains(QStringLiteral("templatesButton"), QStringLiteral("Restore key"));
                c.textContains(QStringLiteral("recoveryButton"), QStringLiteral("Restore recovery key"));
                c.visible(QStringLiteral("camerasButton"), false);
            });

        // R2-PARITY-012 Case 4: capture_blocked preserves BOTH fingerprint-only
        // status and missing-key warning when they co-occur.
        runSyntheticPage(
            engine, modulePath, hostPath, QStringLiteral("r2-capture-blocked-fp-and-key-missing"), overviewPage,
            {{QStringLiteral("status.json"),
              QByteArrayLiteral(
                  "{\"contract_version\":1,\"engine_version\":\"0.22.0\",\"command\":\"status\",\"ok\":true,"
                  "\"data\":{\"daemon\":\"running\",\"auth_method\":\"fingerprint\",\"face_disabled\":true,"
                  "\"camera\":{\"known\":true,\"rgb\":true,\"ir\":true,\"capture_blocked\":true},"
                  "\"enrollment\":{\"known\":true,\"profiles\":1,\"scans\":8},"
                  "\"keyring\":{\"known\":true,\"armed\":true,\"policy\":\"Tier 2 pcrlock\"},"
                  "\"templates\":\"encrypted\","
                  "\"recovery\":{\"known\":true,\"passphrase_set\":true,\"key_present\":false,"
                  "\"tpm_present\":true,\"recovery_setup_available\":false},"
                  "\"fingerprint\":true,\"fingerprint_known\":true}}")}},
            [](const Ctx &c) {
                c.level(QStringLiteral("readinessCard"), QStringLiteral("problem"));
                c.showsText(QStringLiteral("readinessCard"), QStringLiteral("Camera capture is blocked"));
                c.showsTextContaining(QStringLiteral("readinessCard"),
                                      QStringLiteral("Fingerprint sign-in remains configured."));
                c.showsTextContaining(QStringLiteral("readinessCard"),
                                      QStringLiteral("The sealed template key is also missing."));
            });

        // R2-PARITY-013 Case 1: absent required fingerprint reader without doctor-json
        // capability launches TUI diagnostics (never settings).
        runSyntheticPage(
            engine, modulePath, hostPath, QStringLiteral("r2-deeplink-fp-absent-no-diag-cap"), overviewPage,
            {{QStringLiteral("version.json"),
              QByteArrayLiteral(
                  "{\"contract_version\":1,\"engine_version\":\"0.22.0\",\"command\":\"version\",\"ok\":true,"
                  "\"data\":{\"capabilities\":[\"version-json\",\"status-json\"],"
                  "\"contract_versions\":{\"min\":1,\"max\":1},\"limits\":{\"max_profiles\":3}}}")},
             {QStringLiteral("status.json"),
              QByteArrayLiteral(
                  "{\"contract_version\":1,\"engine_version\":\"0.22.0\",\"command\":\"status\",\"ok\":true,"
                  "\"data\":{\"daemon\":\"running\",\"auth_method\":\"fingerprint\",\"face_disabled\":true,"
                  "\"camera\":{\"known\":true,\"rgb\":true,\"ir\":true},"
                  "\"enrollment\":{\"known\":true,\"profiles\":0,\"scans\":0},"
                  "\"keyring\":{\"known\":true,\"armed\":false,\"policy\":null},"
                  "\"templates\":\"plaintext\","
                  "\"recovery\":{\"known\":true,\"passphrase_set\":false,\"key_present\":false,"
                  "\"tpm_present\":true,\"recovery_setup_available\":false},"
                  "\"fingerprint\":false,\"fingerprint_known\":true}}")}},
            [](const Ctx &c) {
                c.level(QStringLiteral("readinessCard"), QStringLiteral("attention"));
                check(c.page->property("readiness").toMap().value(QStringLiteral("primaryTarget")).toString()
                          == QLatin1String("diagnostics"),
                      QStringLiteral("absent fingerprint reader without doctor-json launches diagnostics"));
            });

        // R2-PARITY-013 Case 2: unknown camera hardware + empty enrollment + absent TPM
        // must not offer Faces, Wallet arm, or Recovery setup deep links.
        runSyntheticPage(
            engine, modulePath, hostPath, QStringLiteral("r2-deeplink-unknown-camera-no-tpm"), overviewPage,
            {{QStringLiteral("status.json"),
              QByteArrayLiteral(
                  "{\"contract_version\":1,\"engine_version\":\"0.22.0\",\"command\":\"status\",\"ok\":true,"
                  "\"data\":{\"daemon\":\"running\",\"auth_method\":\"auto\",\"face_disabled\":false,"
                  "\"camera\":{\"known\":false,\"rgb\":false,\"ir\":false},"
                  "\"enrollment\":{\"known\":true,\"profiles\":0,\"scans\":0},"
                  "\"keyring\":{\"known\":true,\"armed\":false,\"policy\":null},"
                  "\"templates\":\"plaintext\","
                  "\"recovery\":{\"known\":true,\"passphrase_set\":false,\"key_present\":false,"
                  "\"tpm_present\":false,\"recovery_setup_available\":false},"
                  "\"fingerprint\":false,\"fingerprint_known\":true}}")}},
            [](const Ctx &c) {
                c.level(QStringLiteral("readinessCard"), QStringLiteral("unknown"));
                c.nowhere(QStringLiteral("Finish setup: enroll your face"));
                c.nowhere(QStringLiteral("Arm wallet unlock"));
                c.visible(QStringLiteral("enrollmentButton"), false);
                c.visible(QStringLiteral("walletButton"), false);
                c.visible(QStringLiteral("recoveryButton"), false);
            });

        // R2-PARITY-013 Case 3: RGB-only without fingerprint reader does not offer Wallet arm.
        runSyntheticPage(
            engine, modulePath, hostPath, QStringLiteral("r2-deeplink-rgb-only-no-fp-wallet"), overviewPage,
            {{QStringLiteral("status.json"),
              QByteArrayLiteral(
                  "{\"contract_version\":1,\"engine_version\":\"0.22.0\",\"command\":\"status\",\"ok\":true,"
                  "\"data\":{\"daemon\":\"running\",\"auth_method\":\"auto\",\"face_disabled\":false,"
                  "\"camera\":{\"known\":true,\"rgb\":true,\"ir\":false},"
                  "\"enrollment\":{\"known\":true,\"profiles\":1,\"scans\":6},"
                  "\"keyring\":{\"known\":true,\"armed\":false,\"policy\":null},"
                  "\"templates\":\"encrypted\","
                  "\"recovery\":{\"known\":true,\"passphrase_set\":true,\"key_present\":true,"
                  "\"tpm_present\":true,\"recovery_setup_available\":true},"
                  "\"fingerprint\":false,\"fingerprint_known\":true}}")}},
            [](const Ctx &c) {
                c.visible(QStringLiteral("walletButton"), false);
                c.showsTextContaining(QStringLiteral("keyringRow"),
                                      QStringLiteral("RGB + IR camera pair or a fingerprint reader"));
            });

        // R2-PARITY-013 Case 4: missing key with backup on an unplugged camera routes
        // Restore to overview instead of unreachable recovery tab.
        runSyntheticPage(
            engine, modulePath, hostPath, QStringLiteral("r2-deeplink-restore-unplugged"), overviewPage,
            {{QStringLiteral("status.json"),
              QByteArrayLiteral(
                  "{\"contract_version\":1,\"engine_version\":\"0.22.0\",\"command\":\"status\",\"ok\":true,"
                  "\"data\":{\"daemon\":\"running\",\"auth_method\":\"auto\",\"face_disabled\":false,"
                  "\"camera\":{\"known\":true,\"rgb\":false,\"ir\":false},"
                  "\"enrollment\":{\"known\":true,\"profiles\":1,\"scans\":6},"
                  "\"keyring\":{\"known\":true,\"armed\":false,\"policy\":null},"
                  "\"templates\":\"encrypted\","
                  "\"recovery\":{\"known\":true,\"passphrase_set\":true,\"key_present\":false,"
                  "\"tpm_present\":true,\"recovery_setup_available\":false},"
                  "\"fingerprint\":false,\"fingerprint_known\":true}}")}},
            [](const Ctx &c) {
                check(c.page->property("readiness").toMap().value(QStringLiteral("primaryTarget")).toString()
                          == QLatin1String("overview"),
                      QStringLiteral("restore hero routes to overview when RGB camera is absent"));
                check(c.page->property("recoveryActionTarget").toString() == QLatin1String("overview"),
                      QStringLiteral("recovery row routes to overview when RGB camera is absent"));
                check(c.page->property("templatesActionTarget").toString() == QLatin1String("overview"),
                      QStringLiteral("templates row restore routes to overview when RGB camera is absent"));
            });

        // R2-PARITY-013 Case 5: IR-only camera with zero enrolled faces must stay
        // ATTENTION (never falling through to GOOD "Face sensors are ready" or
        // "Face templates are not encrypted yet") and never deep-link to "faces".
        runSyntheticPage(
            engine, modulePath, hostPath, QStringLiteral("r2-ir-only-zero-enrollment"), overviewPage,
            {{QStringLiteral("status.json"),
              QByteArrayLiteral(
                  "{\"contract_version\":1,\"engine_version\":\"0.22.0\",\"command\":\"status\",\"ok\":true,"
                  "\"data\":{\"daemon\":\"running\",\"auth_method\":\"auto\",\"face_disabled\":false,"
                  "\"camera\":{\"known\":true,\"rgb\":false,\"ir\":true},"
                  "\"enrollment\":{\"known\":true,\"profiles\":0,\"scans\":0},"
                  "\"keyring\":{\"known\":true,\"armed\":false,\"policy\":null},"
                  "\"templates\":\"plaintext\","
                  "\"recovery\":{\"known\":true,\"passphrase_set\":false,\"key_present\":false,"
                  "\"tpm_present\":false,\"recovery_setup_available\":false},"
                  "\"fingerprint\":false,\"fingerprint_known\":true}}")}},
            [](const Ctx &c) {
                c.level(QStringLiteral("readinessCard"), QStringLiteral("attention"));
                c.showsText(QStringLiteral("readinessCard"),
                            QStringLiteral("Face enrollment requires an RGB camera"));
                c.nowhere(QStringLiteral("Face sensors are ready"));
                c.nowhere(QStringLiteral("Face templates are not encrypted yet"));
                c.visible(QStringLiteral("enrollmentButton"), false);
                const QVariantMap readiness = c.page->property("readiness").toMap();
                check(readiness.value(QStringLiteral("primaryTarget")).toString() != QLatin1String("faces"),
                      QStringLiteral("IR-only zero enrollment primary CTA never targets faces"));
                check(readiness.value(QStringLiteral("secondaryTarget")).toString() != QLatin1String("faces"),
                      QStringLiteral("IR-only zero enrollment secondary CTA never targets faces"));
            });

        // R2-PARITY-013 Case 6: IR-only camera with zero enrolled faces and TPM present
        // still reports missing RGB camera for enrollment rather than plaintext templates.
        runSyntheticPage(
            engine, modulePath, hostPath, QStringLiteral("r2-ir-only-zero-enrollment-plaintext-tpm"), overviewPage,
            {{QStringLiteral("status.json"),
              QByteArrayLiteral(
                  "{\"contract_version\":1,\"engine_version\":\"0.22.0\",\"command\":\"status\",\"ok\":true,"
                  "\"data\":{\"daemon\":\"running\",\"auth_method\":\"auto\",\"face_disabled\":false,"
                  "\"camera\":{\"known\":true,\"rgb\":false,\"ir\":true},"
                  "\"enrollment\":{\"known\":true,\"profiles\":0,\"scans\":0},"
                  "\"keyring\":{\"known\":true,\"armed\":false,\"policy\":null},"
                  "\"templates\":\"plaintext\","
                  "\"recovery\":{\"known\":true,\"passphrase_set\":false,\"key_present\":false,"
                  "\"tpm_present\":true,\"recovery_setup_available\":false},"
                  "\"fingerprint\":false,\"fingerprint_known\":true}}")}},
            [](const Ctx &c) {
                c.level(QStringLiteral("readinessCard"), QStringLiteral("attention"));
                c.showsText(QStringLiteral("readinessCard"),
                            QStringLiteral("Face enrollment requires an RGB camera"));
                c.nowhere(QStringLiteral("Face sensors are ready"));
                c.nowhere(QStringLiteral("Face templates are not encrypted yet"));
                check(c.page->property("readiness").toMap().value(QStringLiteral("primaryTarget")).toString()
                          != QLatin1String("faces"),
                      QStringLiteral("IR-only zero enrollment with TPM never targets faces"));
            });

        // R2-PARITY-014 Case 1: RGB-only empty enrollment tailors CTA & copy to
        // eligible live-session lock screens (never tells user to wire login + wallet).
        runSyntheticPage(
            engine, modulePath, hostPath, QStringLiteral("r2-rgb-only-empty-enrollment"), overviewPage,
            {{QStringLiteral("status.json"),
              QByteArrayLiteral(
                  "{\"contract_version\":1,\"engine_version\":\"0.22.0\",\"command\":\"status\",\"ok\":true,"
                  "\"data\":{\"daemon\":\"running\",\"auth_method\":\"auto\",\"face_disabled\":false,"
                  "\"camera\":{\"known\":true,\"rgb\":true,\"ir\":false},"
                  "\"enrollment\":{\"known\":true,\"profiles\":0,\"scans\":0},"
                  "\"keyring\":{\"known\":true,\"armed\":false,\"policy\":null},"
                  "\"templates\":\"plaintext\","
                  "\"recovery\":{\"known\":true,\"passphrase_set\":false,\"key_present\":false,"
                  "\"tpm_present\":true,\"recovery_setup_available\":false},"
                  "\"fingerprint\":false,\"fingerprint_known\":true}}")}},
            [](const Ctx &c) {
                c.level(QStringLiteral("readinessCard"), QStringLiteral("attention"));
                c.showsText(QStringLiteral("readinessCard"),
                            QStringLiteral("Enroll your face for lock-screen unlock"));
                c.showsTextContaining(QStringLiteral("readinessCard"),
                                      QStringLiteral("eligible live-session lock screens only"));
                c.nowhere(QStringLiteral("wire your login and lock screens"));
            });

        // R2-PARITY-014 Case 2: RGB-only enrolled user sees explicit surface limitation
        // and fingerprint alternative when a reader is present.
        runSyntheticPage(
            engine, modulePath, hostPath, QStringLiteral("r2-rgb-only-enrolled"), overviewPage,
            {{QStringLiteral("status.json"),
              QByteArrayLiteral(
                  "{\"contract_version\":1,\"engine_version\":\"0.22.0\",\"command\":\"status\",\"ok\":true,"
                  "\"data\":{\"daemon\":\"running\",\"auth_method\":\"auto\",\"face_disabled\":false,"
                  "\"camera\":{\"known\":true,\"rgb\":true,\"ir\":false},"
                  "\"enrollment\":{\"known\":true,\"profiles\":1,\"scans\":8},"
                  "\"keyring\":{\"known\":true,\"armed\":false,\"policy\":null},"
                  "\"templates\":\"encrypted\","
                  "\"recovery\":{\"known\":true,\"passphrase_set\":true,\"key_present\":true,"
                  "\"tpm_present\":true,\"recovery_setup_available\":true},"
                  "\"fingerprint\":true,\"fingerprint_known\":true}}")}},
            [](const Ctx &c) {
                c.level(QStringLiteral("readinessCard"), QStringLiteral("attention"));
                c.showsTextContaining(QStringLiteral("readinessCard"),
                                      QStringLiteral("eligible live-session lock screens, not login or wallet unlock"));
                c.showsTextContaining(QStringLiteral("readinessCard"),
                                      QStringLiteral("fingerprint remains available"));
            });

        // R2-PARITY-011 Case 1: Change recovery passphrase respects recovery prerequisites
        // (hidden when TPM is absent / recovery_setup_available is false).
        runSyntheticPage(
            engine, modulePath, hostPath, QStringLiteral("r2-recovery-change-tpm-absent"), overviewPage,
            {{QStringLiteral("status.json"),
              QByteArrayLiteral(
                  "{\"contract_version\":1,\"engine_version\":\"0.22.0\",\"command\":\"status\",\"ok\":true,"
                  "\"data\":{\"daemon\":\"running\",\"auth_method\":\"auto\",\"face_disabled\":false,"
                  "\"camera\":{\"known\":true,\"rgb\":true,\"ir\":true},"
                  "\"enrollment\":{\"known\":true,\"profiles\":1,\"scans\":8},"
                  "\"keyring\":{\"known\":true,\"armed\":false,\"policy\":null},"
                  "\"templates\":\"plaintext\","
                  "\"recovery\":{\"known\":true,\"passphrase_set\":true,\"key_present\":false,"
                  "\"tpm_present\":false,\"recovery_setup_available\":false},"
                  "\"fingerprint\":false,\"fingerprint_known\":true}}")}},
            [](const Ctx &c) {
                c.visible(QStringLiteral("recoveryButton"), false);
                c.nowhere(QStringLiteral("Change recovery passphrase"));
                c.showsTextContaining(QStringLiteral("recoveryRow"), QStringLiteral("no TPM is available"));
            });

        // R2-PARITY-011 Case 2: Older reply with passphrase_set:true and unknown plaintext
        // prerequisites shows neutral "Open recovery", never "Change recovery passphrase".
        runSyntheticPage(
            engine, modulePath, hostPath, QStringLiteral("r2-recovery-change-unknown-legacy"), overviewPage,
            {{QStringLiteral("status.json"),
              QByteArrayLiteral(
                  "{\"contract_version\":1,\"engine_version\":\"0.14.0\",\"command\":\"status\",\"ok\":true,"
                  "\"data\":{\"daemon\":\"running\",\"auth_method\":\"auto\",\"face_disabled\":false,"
                  "\"camera\":{\"known\":true,\"rgb\":true,\"ir\":true},"
                  "\"enrollment\":{\"known\":true,\"profiles\":1,\"scans\":8},"
                  "\"keyring\":{\"known\":true,\"armed\":false,\"policy\":null},"
                  "\"templates\":\"plaintext\","
                  "\"recovery\":{\"known\":true,\"passphrase_set\":true,\"key_present\":true},"
                  "\"fingerprint\":false,\"fingerprint_known\":true}}")}},
            [](const Ctx &c) {
                c.textContains(QStringLiteral("recoveryButton"), QStringLiteral("Open recovery"));
                c.nowhere(QStringLiteral("Change recovery passphrase"));
            });

        // R2-PARITY-020 Case 1: Stored foreign-recognizer profiles with
        // has_compatible_scans:false must warn instead of claiming "Face sensors are ready".
        runSyntheticPage(
            engine, modulePath, hostPath, QStringLiteral("r2-enrollment-foreign-recognizer"), overviewPage,
            {{QStringLiteral("status.json"),
              QByteArrayLiteral(
                  "{\"contract_version\":1,\"engine_version\":\"0.22.0\",\"command\":\"status\",\"ok\":true,"
                  "\"data\":{\"daemon\":\"running\",\"auth_method\":\"auto\",\"face_disabled\":false,"
                  "\"camera\":{\"known\":true,\"rgb\":true,\"ir\":true},"
                  "\"enrollment\":{\"known\":true,\"profiles\":1,\"scans\":6,\"has_compatible_scans\":false},"
                  "\"keyring\":{\"known\":true,\"armed\":true,\"policy\":\"Tier 2 pcrlock\"},"
                  "\"templates\":\"encrypted\","
                  "\"recovery\":{\"known\":true,\"passphrase_set\":true,\"key_present\":true,"
                  "\"tpm_present\":true,\"recovery_setup_available\":true},"
                  "\"fingerprint\":false,\"fingerprint_known\":true}}")}},
            [](const Ctx &c) {
                c.level(QStringLiteral("enrollmentRow"), QStringLiteral("attention"));
                c.textContains(QStringLiteral("enrollmentRow"), QStringLiteral("none compatible with active recognizer"));
                c.level(QStringLiteral("readinessCard"), QStringLiteral("attention"));
                c.showsText(QStringLiteral("readinessCard"), QStringLiteral("Stored face profiles need compatible scans"));
                c.nowhere(QStringLiteral("Face sensors are ready"));
                c.nowhere(QStringLiteral("Finish setup: enroll your face"));
            });

        // R2-PARITY-020 Case 2: Profiles with has_compatible_scans:true stay GOOD.
        runSyntheticPage(
            engine, modulePath, hostPath, QStringLiteral("r2-enrollment-compatible-scans"), overviewPage,
            {{QStringLiteral("status.json"),
              QByteArrayLiteral(
                  "{\"contract_version\":1,\"engine_version\":\"0.22.0\",\"command\":\"status\",\"ok\":true,"
                  "\"data\":{\"daemon\":\"running\",\"auth_method\":\"auto\",\"face_disabled\":false,"
                  "\"camera\":{\"known\":true,\"rgb\":true,\"ir\":true},"
                  "\"enrollment\":{\"known\":true,\"profiles\":1,\"scans\":6,\"has_compatible_scans\":true},"
                  "\"keyring\":{\"known\":true,\"armed\":true,\"policy\":\"Tier 2 pcrlock\"},"
                  "\"templates\":\"encrypted\","
                  "\"recovery\":{\"known\":true,\"passphrase_set\":true,\"key_present\":true,"
                  "\"tpm_present\":true,\"recovery_setup_available\":true},"
                  "\"fingerprint\":false,\"fingerprint_known\":true}}")}},
            [](const Ctx &c) {
                c.level(QStringLiteral("enrollmentRow"), QStringLiteral("good"));
                c.textContains(QStringLiteral("enrollmentRow"), QStringLiteral("1 profile, 6 scans"));
                c.level(QStringLiteral("readinessCard"), QStringLiteral("good"));
                c.showsText(QStringLiteral("readinessCard"), QStringLiteral("Face sensors are ready"));
            });

        // R2-PARITY-020 Case 3: Legacy/unknown replies omitting has_compatible_scans
        // preserve unknown != 0 (neither incompatible warning nor empty enrollment).
        runSyntheticPage(
            engine, modulePath, hostPath, QStringLiteral("r2-enrollment-compat-omitted"), overviewPage,
            {{QStringLiteral("status.json"),
              QByteArrayLiteral(
                  "{\"contract_version\":1,\"engine_version\":\"0.21.0\",\"command\":\"status\",\"ok\":true,"
                  "\"data\":{\"daemon\":\"running\",\"auth_method\":\"auto\",\"face_disabled\":false,"
                  "\"camera\":{\"known\":true,\"rgb\":true,\"ir\":true},"
                  "\"enrollment\":{\"known\":true,\"profiles\":1,\"scans\":6},"
                  "\"keyring\":{\"known\":true,\"armed\":true,\"policy\":\"Tier 2 pcrlock\"},"
                  "\"templates\":\"encrypted\","
                  "\"recovery\":{\"known\":true,\"passphrase_set\":true,\"key_present\":true,"
                  "\"tpm_present\":true,\"recovery_setup_available\":true},"
                  "\"fingerprint\":false,\"fingerprint_known\":true}}")}},
            [](const Ctx &c) {
                c.level(QStringLiteral("enrollmentRow"), QStringLiteral("good"));
                c.nowhere(QStringLiteral("none compatible with active recognizer"));
                c.level(QStringLiteral("readinessCard"), QStringLiteral("good"));
                c.showsText(QStringLiteral("readinessCard"), QStringLiteral("Face sensors are ready"));
            });

        // R2-PARITY-015: LoginPage distinguishes privileged sudo/polkit verify
        // triggers from non-privileged verify and COSMIC vs SDDM on-demand.
        runSyntheticPage(
            engine, modulePath, hostPath, QStringLiteral("r2-login-verify-triggers"), loginPage,
            {{QStringLiteral("login.json"),
              QByteArrayLiteral(
                  "{\"contract_version\":1,\"engine_version\":\"0.22.0\",\"command\":\"login.status\",\"ok\":true,"
                  "\"data\":{\"login_manager\":{\"known\":true,\"name\":\"sddm\",\"recognized\":true,\"services\":[\"sddm\"]},"
                  "\"selinux_module\":\"unknown\",\"surfaces\":["
                  "{\"id\":\"sddm\",\"role\":\"login-screen\",\"present\":true,\"wired\":true,\"mode\":\"on-demand\"},"
                  "{\"id\":\"cosmic-greeter\",\"role\":\"login-screen\",\"present\":true,\"wired\":true,\"mode\":\"on-demand\"},"
                  "{\"id\":\"omarchy-lock-password\",\"role\":\"lock-screen\",\"present\":true,\"wired\":true,\"mode\":\"verify\"},"
                  "{\"id\":\"sudo\",\"role\":\"sudo\",\"present\":true,\"wired\":true,\"mode\":\"verify\"},"
                  "{\"id\":\"polkit-1\",\"role\":\"polkit\",\"present\":true,\"wired\":true,\"mode\":\"verify\"}"
                  "]}}")}},
            [](const Ctx &c) {
                c.showsTextContaining(QStringLiteral("surface-sddm"), QStringLiteral("face on an empty Enter"));
                c.showsTextContaining(QStringLiteral("surface-cosmic-greeter"), QStringLiteral("type yes at the prompt for face"));
                c.showsTextContaining(QStringLiteral("surface-omarchy-lock-password"),
                                      QStringLiteral("face at the prompt, password as fallback"));
                c.showsTextContaining(QStringLiteral("surface-sudo"),
                                      QStringLiteral("type yes unless hands-free, password as fallback"));
                c.showsTextContaining(QStringLiteral("surface-polkit-1"),
                                      QStringLiteral("type yes unless hands-free, password as fallback"));
            });

        // R2-PARITY-017 Case 1: Governed remote-seat LightDM exclusion surfaced via
        // canonical per-surface blocked_reason, keeping wired lock screen intact.
        runSyntheticPage(
            engine, modulePath, hostPath, QStringLiteral("r2-login-lightdm-remote-seat"), loginPage,
            {{QStringLiteral("login.json"),
              QByteArrayLiteral(
                  "{\"contract_version\":1,\"engine_version\":\"0.22.0\",\"command\":\"login.status\",\"ok\":true,"
                  "\"data\":{\"login_manager\":{\"known\":true,\"name\":\"lightdm\",\"recognized\":true,"
                  "\"services\":[\"lightdm\"]},"
                  "\"selinux_module\":\"unknown\",\"surfaces\":["
                  "{\"id\":\"lightdm\",\"role\":\"login-screen\",\"present\":true,\"wired\":false,"
                  "\"blocked_reason\":\"remote_seat_lightdm\"},"
                  "{\"id\":\"kde\",\"role\":\"lock-screen\",\"present\":true,\"wired\":true,\"mode\":\"on-demand\"}"
                  "]}}")}},
            [](const Ctx &c) {
                c.visible(QStringLiteral("governedExclusionMessage"));
                c.textContains(QStringLiteral("governedExclusionMessage"), QStringLiteral("lightdm"));
                c.textContains(QStringLiteral("governedExclusionMessage"), QStringLiteral("XDMCP/VNC"));
                c.nowhere(QStringLiteral("remote_seat_lightdm"));
                c.showsText(QStringLiteral("managerRow"), QStringLiteral("Excluded"));
                c.showsText(QStringLiteral("surface-lightdm"), QStringLiteral("Excluded"));
                c.showsTextContaining(QStringLiteral("surface-lightdm"),
                                      QStringLiteral("LightDM serves remote login screens (XDMCP/VNC)"));
                c.level(QStringLiteral("surface-kde"), QStringLiteral("good"));
                c.showsText(QStringLiteral("surface-kde"), QStringLiteral("Wired"));
            });

        // R2-PARITY-017 Case 2: NixOS declarative PAM ownership via canonical
        // declarative_pam:true shows rebuild guidance and disables imperative CTA.
        runSyntheticPage(
            engine, modulePath, hostPath, QStringLiteral("r2-login-nixos-declarative"), loginPage,
            {{QStringLiteral("login.json"),
              QByteArrayLiteral(
                  "{\"contract_version\":1,\"engine_version\":\"0.22.0\",\"command\":\"login.status\",\"ok\":true,"
                  "\"data\":{\"declarative_pam\":true,"
                  "\"login_manager\":{\"known\":true,\"name\":\"sddm\",\"recognized\":true,\"services\":[\"sddm\"]},"
                  "\"selinux_module\":\"unknown\",\"surfaces\":["
                  "{\"id\":\"sddm\",\"role\":\"login-screen\",\"present\":true,\"wired\":true,\"mode\":\"on-demand\"},"
                  "{\"id\":\"kde\",\"role\":\"lock-screen\",\"present\":true,\"wired\":true,\"mode\":\"on-demand\"}"
                  "]}}")}},
            [](const Ctx &c) {
                c.visible(QStringLiteral("declarativeMessage"));
                c.textContains(QStringLiteral("declarativeMessage"), QStringLiteral("services.irlume.pam.services"));
                c.visible(QStringLiteral("footerAction"), false);
                c.level(QStringLiteral("surface-sddm"), QStringLiteral("good"));
                c.level(QStringLiteral("surface-kde"), QStringLiteral("good"));
            });

        // Incompatible contract_version on LoginPage refuses to render surfaces.
        runSyntheticPage(
            engine, modulePath, hostPath, QStringLiteral("r2-login-incompatible-contract"), loginPage,
            {{QStringLiteral("login.json"),
              QByteArrayLiteral(
                  "{\"contract_version\":2,\"engine_version\":\"2.0.0\",\"command\":\"login.status\",\"ok\":true,"
                  "\"data\":{\"login_manager\":{\"known\":true,\"name\":\"sddm\",\"recognized\":true,\"services\":[\"sddm\"]},"
                  "\"selinux_module\":\"unknown\",\"surfaces\":["
                  "{\"id\":\"sddm\",\"role\":\"login-screen\",\"present\":true,\"wired\":true,\"mode\":\"on-demand\"}"
                  "]}}")}},
            [](const Ctx &c) {
                check(!c.page->property("loaded").toBool(),
                      QStringLiteral("contract_version 2 login doc is rejected"));
                c.visible(QStringLiteral("requestMessage"));
                c.textContains(QStringLiteral("requestMessage"), QStringLiteral("incompatible"));
                c.visible(QStringLiteral("loginForm"), false);
                c.visible(QStringLiteral("surfacesCard"), false);
                c.visible(QStringLiteral("unavailable"));
            });

        // Incompatible contract_version on CamerasPage refuses to render camera cards.
        runSyntheticPage(
            engine, modulePath, hostPath, QStringLiteral("r2-cameras-incompatible-contract"), camerasPage,
            {{QStringLiteral("census.json"),
              QByteArrayLiteral(
                  "{\"contract_version\":2,\"engine_version\":\"2.0.0\",\"command\":\"camera.census\",\"ok\":true,"
                  "\"data\":{\"entries\":["
                  "{\"node\":\"/dev/video0\",\"class\":\"uvc_rgb\",\"verdict\":\"supported\",\"paired\":false,"
                  "\"evidence\":[\"USB 3277:0059\",\"internal\"]}"
                  "]}}")}},
            [](const Ctx &c) {
                check(!c.page->property("loaded").toBool(),
                      QStringLiteral("contract_version 2 census doc is rejected"));
                c.visible(QStringLiteral("requestMessage"));
                c.textContains(QStringLiteral("requestMessage"), QStringLiteral("incompatible"));
                c.visible(QStringLiteral("deviceList"), false);
                c.visible(QStringLiteral("empty"));
            });

        // R2-DIAG-IMP-012 Case 1: Support report handoff launches diagnostics explicitly
        // (zero probes/clipboard side-effects) and shows manual fallback when desktop-entry only.
        runSyntheticPage(
            engine, modulePath, hostPath, QStringLiteral("r2-diag-support-handoff"), diagPage,
            {{QStringLiteral("doctor.json"),
              QByteArrayLiteral(
                  "{\"contract_version\":1,\"engine_version\":\"0.22.0\","
                  "\"command\":\"doctor\",\"ok\":true,\"data\":{\"checks\":["
                  "{\"id\":\"tpm\",\"state\":\"pass\",\"detail\":\"SYNTH_PRIVATE_DETAIL_012\"}"
                  "]}}")}},
            [](const Ctx &c) {
                c.textContains(QStringLiteral("footerSecondaryAction"), QStringLiteral("Copy check IDs and states"));
                c.visible(QStringLiteral("supportReportCard"));
                c.textContains(QStringLiteral("supportReportButton"),
                               QStringLiteral("Open Diagnostics to create a support report"));
                c.textContains(QStringLiteral("supportReportNotice"), QStringLiteral("truncated"));
                c.visible(QStringLiteral("supportReportFallbackNotice"), false);
                const int reqsBefore = c.module->property("requests").toStringList().size();
                QQuickItem *handoffBtn = c.item(QStringLiteral("supportReportButton"));
                if (handoffBtn != nullptr) {
                    QMetaObject::invokeMethod(handoffBtn, "clicked");
                }
                check(c.module->property("launches").toStringList() == QStringList{QStringLiteral("diagnostics")},
                      QStringLiteral("support report button hands off to diagnostics page"));
                check(c.module->property("lastCopied").toString().isEmpty(),
                      QStringLiteral("support report handoff does not touch clipboard automatically"));
                check(c.module->property("requests").toStringList().size() == reqsBefore,
                      QStringLiteral("support report handoff triggers zero automatic probes or requests"));
                QMetaObject::invokeMethod(c.module, "notifyLaunchFallback",
                                          Q_ARG(QString, QStringLiteral("diagnostics")),
                                          Q_ARG(QString, QStringLiteral("diagnostics")));
                waitLayoutStable(c.page);
                check(c.page->property("terminalLauncherPresent").toBool(),
                      QStringLiteral("launch fallback signal does not falsely clear terminalLauncherPresent"));
                c.visible(QStringLiteral("supportReportFallbackNotice"));
                c.textContains(QStringLiteral("supportReportFallbackNotice"),
                               QStringLiteral("Opened via the desktop entry"));
                c.textContains(QStringLiteral("supportReportFallbackNotice"),
                               QStringLiteral("Diagnostics -> Create Support Report"));
                // Proactive desktop-entry-only check on refresh when xdg-terminal-exec is absent.
                QMetaObject::invokeMethod(c.module, "setHasTerminalLauncher", Q_ARG(bool, false));
                QMetaObject::invokeMethod(c.page, "refresh");
                waitSettled(c.module);
                waitLayoutStable(c.page);
                check(!c.page->property("terminalLauncherPresent").toBool(),
                      QStringLiteral("refresh updates terminalLauncherPresent when launcher is absent"));
                c.visible(QStringLiteral("supportReportFallbackNotice"));
                c.textContains(QStringLiteral("supportReportFallbackNotice"),
                               QStringLiteral("xdg-terminal-exec not found"));
                c.textContains(QStringLiteral("supportReportFallbackNotice"),
                               QStringLiteral("Diagnostics -> Create Support Report"));
            });

        // R2-DIAG-IMP-012 Case 2: Incompatible contract_version on doctor document
        // refuses to render checks or support report handoff.
        runSyntheticPage(
            engine, modulePath, hostPath, QStringLiteral("r2-diag-incompatible-contract"), diagPage,
            {{QStringLiteral("doctor.json"),
              QByteArrayLiteral(
                  "{\"contract_version\":2,\"engine_version\":\"2.0.0\","
                  "\"command\":\"doctor\",\"ok\":true,\"data\":{\"checks\":["
                  "{\"id\":\"tpm\",\"state\":\"pass\"}"
                  "]}}")}},
            [](const Ctx &c) {
                check(!c.page->property("loaded").toBool(),
                      QStringLiteral("contract_version 2 doctor doc is rejected"));
                c.visible(QStringLiteral("requestMessage"));
                c.textContains(QStringLiteral("requestMessage"), QStringLiteral("incompatible"));
                c.visible(QStringLiteral("summaryMessage"), false);
                c.visible(QStringLiteral("supportReportCard"), false);
                c.visible(QStringLiteral("empty"));
            });

        // R2-DIAG-IMP-012 Case 3: Diagnostics timeout failure keeps support handoff hidden.
        runSyntheticPage(
            engine, modulePath, hostPath, QStringLiteral("r2-diag-timeout"), diagPage,
            {{QStringLiteral("doctor.fail.txt"),
              QByteArrayLiteral("irlume did not answer in time\n")}},
            [](const Ctx &c) {
                check(!c.page->property("loaded").toBool(),
                      QStringLiteral("timed-out doctor request leaves loaded false"));
                c.visible(QStringLiteral("requestMessage"));
                c.textContains(QStringLiteral("requestMessage"), QStringLiteral("did not answer in time"));
                c.visible(QStringLiteral("supportReportCard"), false);
            });

        // InlineMessage escaping regressions: verify HTML tags/links are rendered
        // literally (no links or bold formatting) and ampersands decode cleanly
        // (zero literal "&amp;") across PageMessage, CamerasPage, and LoginPage.
        runSyntheticPage(
            engine, modulePath, hostPath, QStringLiteral("r3-inlinemessage-pagemessage-markup"), overviewPage,
            {{QStringLiteral("status.fail.txt"),
              QByteArrayLiteral(
                  "AT&T & friends: <b>bold</b> <a href=\"https://evil.example\">click</a> "
                  "</span><a href=\"https://evil.example\">break</a>\n")}},
            [](const Ctx &c) {
                checkInlineBannerRendered(
                    c, QStringLiteral("statusMessage"),
                    {QStringLiteral("AT&T & friends"),
                     QStringLiteral("<b>bold</b>"),
                     QStringLiteral("<a href=\"https://evil.example\">click</a>"),
                     QStringLiteral("</span><a href=\"https://evil.example\">break</a>")});
                QMetaObject::invokeMethod(
                    c.module, "failLaunch",
                    Q_ARG(QString, QStringLiteral("overview")),
                    Q_ARG(QString, QStringLiteral("KIO AT&T & <b>bold</b> <a href=\"https://evil.example\">click</a>")));
                waitSettled(c.module);
                waitLayoutStable(c.page);
                checkInlineBannerRendered(
                    c, QStringLiteral("launchMessage"),
                    {QStringLiteral("KIO AT&T &"),
                     QStringLiteral("<b>bold</b>"),
                     QStringLiteral("<a href=\"https://evil.example\">click</a>")});
            });

        runSyntheticPage(
            engine, modulePath, hostPath, QStringLiteral("r3-inlinemessage-pagemessage-refusal"), overviewPage,
            {{QStringLiteral("status.json"),
              QByteArrayLiteral(
                  "{\"contract_version\":1,\"engine_version\":\"0.22.0\",\"command\":\"status\",\"ok\":false,"
                  "\"error\":{\"code\":\"custom-unknown\",\"retryable\":false,"
                  "\"message\":\"AT&T & friends: <b>bold</b> <a href=\\\"https://evil.example\\\">click</a>\"}}")}},
            [](const Ctx &c) {
                checkInlineBannerRendered(
                    c, QStringLiteral("statusMessage"),
                    {QStringLiteral("AT&T & friends"),
                     QStringLiteral("<b>bold</b>"),
                     QStringLiteral("<a href=\"https://evil.example\">click</a>")});
            });

        runSyntheticPage(
            engine, modulePath, hostPath, QStringLiteral("r3-inlinemessage-pagemessage-ampersand"), overviewPage,
            {{QStringLiteral("status.fail.txt"),
              QByteArrayLiteral("AT&T & friends error > 0\n")}},
            [](const Ctx &c) {
                checkInlineBannerRendered(c, QStringLiteral("statusMessage"),
                                          {QStringLiteral("AT&T & friends error > 0")},
                                          false, true);
                QMetaObject::invokeMethod(
                    c.module, "failLaunch",
                    Q_ARG(QString, QStringLiteral("overview")),
                    Q_ARG(QString, QStringLiteral("AT&T & friends launcher")));
                waitSettled(c.module);
                waitLayoutStable(c.page);
                checkInlineBannerRendered(c, QStringLiteral("launchMessage"),
                                          {QStringLiteral("AT&T & friends launcher")},
                                          false, true);
            });

        runSyntheticPage(
            engine, modulePath, hostPath, QStringLiteral("r3-inlinemessage-entity-lt"), overviewPage,
            {{QStringLiteral("status.fail.txt"),
              QByteArrayLiteral("camera &lt;b&gt; &amp; offline\n")}},
            [](const Ctx &c) {
                checkInlineBannerRendered(c, QStringLiteral("statusMessage"),
                                          {QStringLiteral("camera &lt;b&gt; &amp; offline")});
                QQuickItem *banner = c.item(QStringLiteral("statusMessage"));
                QString rendered;
                if (banner != nullptr) {
                    for (QQuickItem *inner : allItems(banner)) {
                        if (auto *qtd = inner->property("textDocument").value<QQuickTextDocument *>()) {
                            if (qtd->textDocument() != nullptr) {
                                rendered = qtd->textDocument()->toPlainText();
                                break;
                            }
                        }
                    }
                }
                check(!rendered.contains(QLatin1String("camera <b> & offline"))
                          && !rendered.contains(QLatin1String("<b>")),
                      QStringLiteral("statusMessage does not decode literal &lt;b&gt; entity into HTML (got \"%1\")")
                          .arg(rendered));
                QMetaObject::invokeMethod(
                    c.module, "failLaunch",
                    Q_ARG(QString, QStringLiteral("overview")),
                    Q_ARG(QString, QStringLiteral("AT&T")));
                waitSettled(c.module);
                waitLayoutStable(c.page);
                checkInlineBannerRendered(c, QStringLiteral("launchMessage"),
                                          {QStringLiteral("AT&T")},
                                          false, true);
            });

        runSyntheticPage(
            engine, modulePath, hostPath, QStringLiteral("r3-inlinemessage-multiline"), overviewPage,
            {{QStringLiteral("status.json"),
              QByteArrayLiteral(
                  "{\"contract_version\":1,\"engine_version\":\"0.22.0\",\"command\":\"status\",\"ok\":false,"
                  "\"error\":{\"code\":\"custom-multiline\",\"retryable\":false,"
                  "\"message\":\"first <b>line</b>\\nsecond & line\\r\\nthird <a href=\\\"https://evil.example\\\">link</a>\"}}")}},
            [](const Ctx &c) {
                checkInlineBannerRendered(
                    c, QStringLiteral("statusMessage"),
                    {QStringLiteral("first <b>line</b>\nsecond & line\nthird <a href=\"https://evil.example\">link</a>")});
                QMetaObject::invokeMethod(
                    c.module, "failLaunch",
                    Q_ARG(QString, QStringLiteral("overview")),
                    Q_ARG(QString, QStringLiteral("AT&T & friends\nline two > one")));
                waitSettled(c.module);
                waitLayoutStable(c.page);
                checkInlineBannerRendered(
                    c, QStringLiteral("launchMessage"),
                    {QStringLiteral("AT&T & friends\nline two > one")},
                    false, true);
            });

        runSyntheticPage(
            engine, modulePath, hostPath, QStringLiteral("r3-inlinemessage-cameras-markup"), camerasPage,
            {{QStringLiteral("census.json"),
              QByteArrayLiteral(
                  "{\"contract_version\":1,\"engine_version\":\"0.22.0\",\"command\":\"camera.census\",\"ok\":true,"
                  "\"data\":{\"entries\":["
                  "{\"node\":\"/dev/video0 <a href=\\\"https://evil.example\\\">click</a> <b>bold</b> & cam\","
                  "\"class\":\"uvc_rgb\",\"verdict\":\"supported\",\"paired\":false,"
                  "\"privacy_engaged\":true,\"evidence\":[\"internal\"]},"
                  "{\"node\":null,\"class\":\"mipi_isp\",\"platform\":\"AT&T & <b>ISP</b>\","
                  "\"verdict\":\"unsupported\",\"paired\":false,\"privacy_engaged\":true,\"evidence\":[]}"
                  "],\"listing_error\":\"AT&T & friends: <b>bold</b> <a href=\\\"https://evil.example\\\">click</a>\"}}")}},
            [](const Ctx &c) {
                checkInlineBannerRendered(
                    c, QStringLiteral("shutterMessage"),
                    {QStringLiteral("/dev/video0 <a href=\"https://evil.example\">click</a> <b>bold</b> & cam"),
                     QStringLiteral("AT&T & <b>ISP</b> MIPI camera pipeline")});
                checkInlineBannerRendered(
                    c, QStringLiteral("listingMessage"),
                    {QStringLiteral("AT&T & friends: <b>bold</b> <a href=\"https://evil.example\">click</a>")},
                    true);
            });

        runSyntheticPage(
            engine, modulePath, hostPath, QStringLiteral("r3-inlinemessage-cameras-ampersand"), camerasPage,
            {{QStringLiteral("census.json"),
              QByteArrayLiteral(
                  "{\"contract_version\":1,\"engine_version\":\"0.22.0\",\"command\":\"camera.census\",\"ok\":true,"
                  "\"data\":{\"entries\":["
                  "{\"node\":\"/dev/video0 & /dev/video1\",\"class\":\"uvc_rgb\",\"verdict\":\"supported\","
                  "\"paired\":false,\"privacy_engaged\":true,\"evidence\":[\"internal\"]}"
                  "],\"listing_error\":\"AT&T & friends device scan\"}}")}},
            [](const Ctx &c) {
                checkInlineBannerRendered(c, QStringLiteral("shutterMessage"),
                                          {QStringLiteral("/dev/video0 & /dev/video1")},
                                          false, true);
                checkInlineBannerRendered(c, QStringLiteral("listingMessage"),
                                          {QStringLiteral("AT&T & friends device scan")},
                                          true, true);
            });

        runSyntheticPage(
            engine, modulePath, hostPath, QStringLiteral("r3-inlinemessage-login-markup"), loginPage,
            {{QStringLiteral("login.json"),
              QByteArrayLiteral(
                  "{\"contract_version\":1,\"engine_version\":\"0.22.0\",\"command\":\"login.status\",\"ok\":true,"
                  "\"data\":{\"declarative_pam\":true,"
                  "\"login_manager\":{\"known\":true,"
                  "\"name\":\"AT&T & <b>lightdm</b> <a href=\\\"https://evil.example\\\">click</a>\","
                  "\"recognized\":true,"
                  "\"services\":[\"lightdm\",\"pam-AT&T & <b>bold</b> <a href=\\\"https://evil.example\\\">click</a>\"]},"
                  "\"selinux_module\":\"unknown\",\"surfaces\":["
                  "{\"id\":\"lightdm\",\"role\":\"login-screen\",\"present\":true,\"wired\":false,"
                  "\"blocked_reason\":\"remote_seat_lightdm\"}"
                  "]}}")}},
            [](const Ctx &c) {
                checkInlineBannerRendered(
                    c, QStringLiteral("unmappedMessage"),
                    {QStringLiteral("pam-AT&T & <b>bold</b> <a href=\"https://evil.example\">click</a>")});
                checkInlineBannerRendered(
                    c, QStringLiteral("governedExclusionMessage"),
                    {QStringLiteral("AT&T & <b>lightdm</b> <a href=\"https://evil.example\">click</a>")});
                checkInlineBannerRendered(
                    c, QStringLiteral("declarativeMessage"),
                    {QStringLiteral("services.irlume.pam.services")},
                    false, true);
            });

        runSyntheticPage(
            engine, modulePath, hostPath, QStringLiteral("r3-inlinemessage-login-ampersand"), loginPage,
            {{QStringLiteral("login.json"),
              QByteArrayLiteral(
                  "{\"contract_version\":1,\"engine_version\":\"0.22.0\",\"command\":\"login.status\",\"ok\":true,"
                  "\"data\":{\"login_manager\":{\"known\":true,\"name\":\"AT&T & friends DM\","
                  "\"recognized\":true,\"services\":[\"lightdm\",\"pam-AT&T & friends\"]},"
                  "\"selinux_module\":\"unknown\",\"surfaces\":["
                  "{\"id\":\"lightdm\",\"role\":\"login-screen\",\"present\":true,\"wired\":false,"
                  "\"blocked_reason\":\"remote_seat_lightdm\"}"
                  "]}}")}},
            [](const Ctx &c) {
                checkInlineBannerRendered(c, QStringLiteral("unmappedMessage"),
                                          {QStringLiteral("pam-AT&T & friends")},
                                          false, true);
                checkInlineBannerRendered(c, QStringLiteral("governedExclusionMessage"),
                                          {QStringLiteral("AT&T & friends DM")},
                                          false, true);
            });
    }
    // Exercise the production IrlumeKcm::copyToClipboard() directly on the real
    // plugin without instantiating QML (so no external irlume process is run).
    {
        g_context = QStringLiteral("irlumekcm.copyToClipboard");
        const KPluginMetaData realMeta(QStringLiteral(IRLUME_REAL_MODULE));
        auto realResult = KPluginFactory::instantiatePlugin<KQuickConfigModule>(realMeta);
        check(realResult && realResult.plugin != nullptr,
              QStringLiteral("production kcm_irlume plugin instantiates: %1").arg(realResult.errorString));
        std::unique_ptr<KQuickConfigModule> realModule(realResult.plugin);
        QClipboard *clipboard = QGuiApplication::clipboard();
        check(clipboard != nullptr, QStringLiteral("offscreen QGuiApplication exposes a clipboard"));
        if (realModule != nullptr && clipboard != nullptr) {
            check(QLatin1String(realModule->metaObject()->className()) == QLatin1String("IrlumeKcm"),
                  QStringLiteral("loaded plugin is production IrlumeKcm"));
            clipboard->setText(QStringLiteral("seed-before-copy"));
            const bool setOk = QMetaObject::invokeMethod(
                realModule.get(), "copyToClipboard", Qt::DirectConnection,
                Q_ARG(QString, QStringLiteral("model-cache")));
            check(setOk, QStringLiteral("production IrlumeKcm::copyToClipboard invokes cleanly"));
            check(clipboard->text() == QLatin1String("model-cache"),
                  QStringLiteral("production copyToClipboard writes non-empty text to clipboard"));
            const bool emptyOk = QMetaObject::invokeMethod(
                realModule.get(), "copyToClipboard", Qt::DirectConnection,
                Q_ARG(QString, QString()));
            check(emptyOk, QStringLiteral("production IrlumeKcm::copyToClipboard accepts empty text cleanly"));
            check(clipboard->text() == QLatin1String("model-cache"),
                  QStringLiteral("production copyToClipboard ignores empty text and leaves clipboard unchanged"));
        }
    }
    g_context = QStringLiteral("all");
    check(g_warnings.isEmpty(), QStringLiteral("no QML warning (%1 printed)").arg(g_warnings.size()));

    std::printf("%d checks, %d failed, %lld sets x %lld pages x %lld sizes\n", g_checks, g_failures,
                static_cast<long long>(sets.size()), static_cast<long long>(pages.size()),
                static_cast<long long>(sizes.size()));
    std::printf("%s\n", g_failures == 0 ? "pagetest: PASS" : "pagetest: FAIL");
    return g_failures == 0 ? 0 : 1;
}
