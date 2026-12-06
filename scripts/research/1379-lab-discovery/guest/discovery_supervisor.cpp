// SPDX-License-Identifier: GPL-3.0-or-later
// Trusted PID 1 supervisor for the Book 2 discovery guest (B03) and its stream
// cases. Guest only: it mounts, denies every device before inventory, reads the
// simulated graph under a narrow scope and reports receipts on the serial console.
extern "C" {
#include "lab.h"
}

#include "discovery_requests.h"
#include "lab_contract.h"
#include "rgb_helper_output.h"
#include "rgb_helper_sandbox.h"
#include "stream_requests.h"

#include <linux/audit.h>
#include <linux/bpf.h>
#include <linux/filter.h>
#include <linux/media.h>
#include <linux/sched.h>
#include <linux/seccomp.h>
#include <linux/v4l2-controls.h>
#include <linux/videodev2.h>

#include <algorithm>
#include <functional>
#include <map>
#include <set>
#include <cerrno>
#include <cstddef>
#include <cstdint>
#include <cstdio>
#include <cstdlib>
#include <cstring>
#include <optional>
#include <span>
#include <utility>
#include <string>
#include <vector>

#include <dirent.h>
#include <fcntl.h>
#include <grp.h>
#include <poll.h>
#include <signal.h>
#include <sys/ioctl.h>
#include <sys/klog.h>
#include <sys/mount.h>
#include <sys/prctl.h>
#include <sys/reboot.h>
#include <sys/stat.h>
#include <sys/syscall.h>
#include <sys/sysmacros.h>
#include <sys/wait.h>
#include <termios.h>
#include <time.h>
#include <unistd.h>

namespace {

constexpr const char *kDebug = "/sys/kernel/debug/book2_lab_sim";
constexpr const char *kInventory = "/sys/fs/cgroup/inventory";
constexpr const char *kWorkerGroup = "/sys/fs/cgroup/worker";
constexpr const char *kWorkerPath = "/lab/discovery-worker";
constexpr const char *kStreamWorkerPath = "/lab/stream-worker";
constexpr const char *kWorkerLog = "/tmp/worker.log";
constexpr unsigned kWorkerId = 65532;
std::string nonce;
std::string lab_case;
bool debugfs_ready = false;
pid_t g_worker = 0;
// The RGB cases' launchers and helpers, and Stage C op workers, printed as their own roles in the effect dump.
std::vector<pid_t> g_launchers;
std::vector<pid_t> g_helpers;
std::vector<pid_t> g_op_workers;
std::vector<pid_t> g_op_workers2;

void event(const std::string &text)
{
    std::printf("BOOK2_DISCOVERY_V1 %s %s\n", nonce.c_str(), text.c_str());
    std::fflush(stdout);
}

// Wait until the serial UART finishes transmitting pending console output so
// kernel dev_warn/dev_err printk lines cannot splice into a receipt line.
void drain_console()
{
    std::fflush(stdout);
    while (tcdrain(STDOUT_FILENO) != 0 && errno == EINTR)
        ;
}

[[noreturn]] void poweroff()
{
    sync();
    reboot(RB_POWER_OFF);
    event("ERROR_POWEROFF");
    _exit(EXIT_FAILURE);
}

bool read_file(const std::string &path, std::string &out)
{
    int fd = open(path.c_str(), O_RDONLY | O_CLOEXEC);
    if (fd < 0)
        return false;
    out.clear();
    char buf[4096];
    for (;;) {
        ssize_t n = read(fd, buf, sizeof(buf));
        if (n < 0 && errno == EINTR)
            continue;
        if (n <= 0) {
            close(fd);
            return n == 0;
        }
        out.append(buf, static_cast<size_t>(n));
    }
}

bool write_file(const std::string &path, const std::string &data)
{
    int fd = open(path.c_str(), O_WRONLY | O_CLOEXEC);
    if (fd < 0)
        return false;
    ssize_t n = write(fd, data.data(), data.size());
    return close(fd) == 0 && n == static_cast<ssize_t>(data.size());
}

// The effect dump is the host verifier's raw input; it always comes last.
void dump_effects(pid_t worker)
{
    std::string text;
    if (!debugfs_ready || !read_file(std::string(kDebug) + "/effects", text)) {
        event("EFFECTS_UNREADABLE");
        return;
    }
    size_t count = 0, pos = 0;
    std::string dropped = "?";
    while (pos < text.size()) {
        size_t end = text.find('\n', pos);
        if (end == std::string::npos)
            end = text.size();
        std::string line = text.substr(pos, end - pos);
        pos = end + 1;
        if (line.rfind("dropped ", 0) == 0) {
            dropped = line.substr(8);
            continue;
        }
        unsigned long long seq = 0;
        unsigned instance = 0;
        int tgid = 0, used = 0;
        if (std::sscanf(line.c_str(), "%llu %u %d %n", &seq, &instance, &tgid, &used) != 3 || used <= 0) {
            event("EFFECTS_MALFORMED");
            return;
        }
        // The log writes tgid -1 for a record no process wrote: interrupt context or a kernel thread.
        const bool launcher = std::find(g_launchers.begin(), g_launchers.end(), tgid) != g_launchers.end();
        const bool helper = std::find(g_helpers.begin(), g_helpers.end(), tgid) != g_helpers.end();
        const bool op_w2 = std::find(g_op_workers2.begin(), g_op_workers2.end(), tgid) != g_op_workers2.end();
        const bool op_w1 = std::find(g_op_workers.begin(), g_op_workers.end(), tgid) != g_op_workers.end();
        const char *role = tgid == -1 ? "kernel" :
                           tgid == 1 ? "supervisor" :
                           launcher ? "launcher" :
                           helper ? "helper" :
                           op_w2 ? "worker2" :
                           (op_w1 || (worker > 0 && tgid == worker) ? "worker" : "other");
        event("EFFECT " + std::to_string(seq) + " " + std::to_string(instance) + " " + role + " " +
              line.substr(static_cast<size_t>(used)));
        count++;
    }
    event("EFFECTS_END " + std::to_string(count) + " dropped=" + dropped);
}

[[noreturn]] void fail(const std::string &what)
{
    event("ERROR_" + what);
    dump_effects(g_worker);
    poweroff();
}

// The stream cases, each also a row of verify_stream.py's STREAM_CASES with the same routes and
// faults. A fault the worker may ask the supervisor to arm is listed as its control text.
struct StreamCase {
    const char *name;
    std::vector<std::string> routes;
    std::vector<std::string> faults;
    bool calibrate;
    bool cutoff;
};

const std::vector<StreamCase> kStreamCases = {
    {"stream-ir", {"IR"}, {}, false, false},
    {"empty-entry", {"IR"}, {"dma-empty-entry 4"}, false, false},
    {"stream-front", {"front"}, {}, false, false},
    {"try-fmt", {"IR"}, {}, false, false},
    {"link-validate", {"IR"}, {}, false, false},
    {"shared-channel", {"front", "IR"}, {}, false, false},
    {"halt-late", {"IR"}, {"dma-halt-late"}, false, false},
    {"halt-never", {"IR"}, {"dma-halt-never"}, false, false},
    {"receiver-stuck", {"IR"}, {"receiver-disable-stuck"}, false, false},
    {"sensor-start-fail", {"IR"}, {"sensor-start-fail"}, false, false},
    {"sensor-stop-fail", {"IR"}, {"sensor-stop-fail"}, false, false},
    {"frame-faults", {"IR"}, {"frame-drop 2", "frame-short 5", "frame-stall 7"}, false, false},
    {"frame-repeat", {"IR"}, {"frame-repeat 2"}, false, false},
    {"strobe-idle-then-stream", {"IR"}, {}, true, false},
    {"strobe-left-armed", {"IR"}, {}, true, true},
    {"cutoff-missing", {"IR"}, {"cutoff-missing"}, true, true},
    {"detector-absent", {"IR"}, {"detector-absent"}, true, false},
    {"detector-uncalibrated", {"IR"}, {}, false, false},
    {"imgu-pipe", {"ImgU", "ImgU pipe 0 input"}, {}, false, false},
    {"imgu-import", {"front", "ImgU"}, {}, false, false},
    {"imgu-stop-sp0-idle", {"ImgU"}, {"imgu-sp0-idle-timeout"}, false, false},
    {"imgu-stop-sp0-term", {"ImgU"}, {"imgu-sp0-not-terminated"}, false, false},
    {"imgu-stop-isp-idle", {"ImgU"}, {"imgu-isp-idle-timeout"}, false, false},
    {"imgu-stop-cleanup", {"ImgU"}, {"imgu-cleanup-timeout"}, false, false},
    {"imgu-fw-no-binary", {"ImgU"}, {"imgu-fw-no-binary"}, false, false},
    {"imgu-fw-start-fail", {"ImgU"}, {"imgu-fw-start-fail"}, false, false},
    {"imgu-subdev-fmt-fail", {"ImgU"}, {"imgu-subdev-fmt-fail"}, false, false},
    {"imgu-fw-absent", {}, {}, false, false},
};

// Whether a case is granted the CIO2 media device and LAB_MEDIA: only when one of its routes is a
// CIO2 route, not an ImgU one.
bool needs_cio2_media(const StreamCase &c)
{
    return std::any_of(c.routes.begin(), c.routes.end(),
                       [](const std::string &r) { return r != "ImgU" && r != "ImgU pipe 0 input"; });
}

// The RGB cases, each also a row of run_discovery.py's RGB_CASES. Faults are armed by name before
// the first launch, and guard-refusal cases remove one listed effect from the reservation.
struct RgbCase {
    const char *name;
    uint32_t launches;
    std::vector<std::string> faults;
    // The launcher's own environment carries LIBCAMERA_IPA_FORCE_ISOLATION=1, which the helper must not see.
    bool force_isolation;
};

const std::vector<RgbCase> kRgbCases = {
    {"rgb-burst", 1, {}, false},
    {"rgb-twice", 2, {}, false},
    {"rgb-env-scrubbed", 1, {}, true},
    {"rgb-cfg-unlisted-link", 1, {}, false},
    {"rgb-cfg-imgu-fmt-refused", 1, {"imgu-fw-no-binary"}, false},
    {"rgb-alloc-refused", 1, {}, false},
    {"rgb-start-input-refused", 1, {"imgu-subdev-fmt-fail"}, false},
    {"rgb-start-teardown-refused", 1, {"imgu-subdev-fmt-fail"}, false},
    {"rgb-imgu-css-start-fail", 1, {"imgu-fw-start-fail"}, false},
    {"rgb-qbuf-sensor-start-fail", 1, {"sensor-start-fail"}, false},
    {"rgb-ctrl-unlisted", 1, {}, false},
    {"rgb-imgu-stop-timeout", 1, {"imgu-sp0-idle-timeout"}, false},
    {"rgb-front-halt-never", 1, {"dma-halt-never"}, false},
};

const RgbCase *rgb_case(const std::string &name)
{
    for (const auto &c : kRgbCases)
        if (name == c.name)
            return &c;
    return nullptr;
}

// Stage C full-operation cases, matching verify_op.py's OP_CASES table.
enum class OpAction {
    None,
    PortsBusy,
    ArmLinkRestoreFail,
    AddEntityBeforeConfirm1,
    SecondLaunchAfterFault,
    SecondLaunchAfterComplete,
    DenyClearance,
    WithholdClearance,
    PrearmIdleStrobe,
    SandboxProbe,
};

struct OpCase {
    const char *name;
    const char *route;
    const char *armed;
    std::vector<std::string> faults;
    bool calibrate;
    OpAction action;
    uint32_t clearance_ms;
    uint32_t ir_frame_ms;
};

const std::vector<OpCase> kOpCases = {
    {"op-ir-rgb-ir-unarmed", "ir-rgb-ir", "none", {}, false, OpAction::None, 5000, 2000},
    {"op-rgb-ir-rgb-unarmed", "rgb-ir-rgb", "none", {}, false, OpAction::None, 5000, 2000},
    {"op-ir-rgb-ir-armed", "ir-rgb-ir", "1,3", {}, true, OpAction::None, 5000, 2000},
    {"op-rgb-ir-rgb-armed", "rgb-ir-rgb", "2", {}, true, OpAction::None, 5000, 2000},
    {"op-rgb-cfg-refused-restore", "rgb-ir-rgb", "2", {"imgu-fw-no-binary"}, true, OpAction::None, 5000, 2000},
    {"op-ir-ports-busy", "ir-rgb-ir", "none", {}, false, OpAction::PortsBusy, 5000, 2000},
    {"op-ir-halt-never", "ir-rgb-ir", "none", {"dma-halt-never"}, false, OpAction::None, 5000, 2000},
    {"op-ir-sensor-stop-fail", "ir-rgb-ir", "none", {"sensor-stop-fail"}, false, OpAction::None, 5000, 2000},
    {"op-ir-disarm-fail", "ir-rgb-ir", "1", {"strobe-disarm-fail"}, true, OpAction::None, 5000, 2000},
    {"op-ir-cutoff-missing", "ir-rgb-ir", "1", {"strobe-disarm-fail", "cutoff-missing"}, true, OpAction::None, 5000, 2000},
    {"op-restore-link-fail", "rgb-ir-rgb", "none", {}, false, OpAction::ArmLinkRestoreFail, 5000, 2000},
    {"op-mid-op-replace", "ir-rgb-ir", "none", {}, false, OpAction::AddEntityBeforeConfirm1, 5000, 2000},
    {"op-restart-hold-after-fault", "ir-rgb-ir", "none", {}, false, OpAction::SecondLaunchAfterFault, 5000, 2000},
    {"op-journal-used-refused", "ir-rgb-ir", "none", {}, false, OpAction::SecondLaunchAfterComplete, 5000, 2000},
    {"op-ir-clearance-denied", "ir-rgb-ir", "1", {}, true, OpAction::DenyClearance, 5000, 2000},
    {"op-ir-clearance-timeout", "ir-rgb-ir", "1", {}, true, OpAction::WithholdClearance, 1000, 2000},
    {"op-ir-strobe-left-armed", "ir-rgb-ir", "1", {}, true, OpAction::PrearmIdleStrobe, 5000, 2000},
    {"op-ir-detector-absent", "ir-rgb-ir", "1", {"detector-absent"}, true, OpAction::None, 5000, 2000},
    {"op-ir-detector-uncalibrated", "ir-rgb-ir", "1", {}, false, OpAction::None, 5000, 2000},
    {"op-observer-dropped", "ir-rgb-ir", "none", {"observer-drop"}, false, OpAction::None, 5000, 2000},
    {"op-ir-frame-stall", "ir-rgb-ir", "none", {"frame-stall 3"}, false, OpAction::None, 5000, 500},
    {"op-worker-cgroup-rear-denied", "rgb-ir-rgb", "none", {}, false, OpAction::SandboxProbe, 5000, 2000},
};

const OpCase *op_case(const std::string &name)
{
    for (const auto &c : kOpCases)
        if (name == c.name)
            return &c;
    return nullptr;
}

const StreamCase *stream_case(const std::string &name)
{
    for (const auto &c : kStreamCases)
        if (name == c.name)
            return &c;
    return nullptr;
}

bool read_scope()
{
    std::string cmdline;
    if (!read_file("/proc/cmdline", cmdline) || cmdline.empty() || cmdline.back() != '\n')
        return false;
    size_t pos = 0;
    while (pos < cmdline.size()) {
        size_t end = cmdline.find_first_of(" \n", pos);
        std::string word = cmdline.substr(pos, end - pos);
        pos = end + 1;
        if (word.rfind("book2_case=", 0) == 0) {
            if (!lab_case.empty())
                return false;
            lab_case = word.substr(11);
        } else if (word.rfind("book2_nonce=", 0) == 0) {
            std::string value = word.substr(12);
            if (!nonce.empty() || value.size() != 32 ||
                value.find_first_not_of("0123456789abcdef") != std::string::npos)
                return false;
            nonce = value;
        }
    }
    static const char *const known[] = {"topology", "sim-controls", "stock-baseline", "lab-front",
                                        "graph-ir-link-enabled", "graph-extra-entity", "hotplug-extra-media",
                                        "sim-port-variant", "effect-unlisted-link", "replace-before-discovery",
                                        "generation-during-discovery", "replace-after-discovery", "ipa-bad-signature",
                                        "ipa-force-isolation", "ipa-env-override", "ipa-identity-mismatch",
                                        "hotplug-during-discovery", "effect-unlisted-ctrl", "effect-unlisted-fmt",
                                        "ipa-replaced-before-factory", "replace-during-discovery",
                                        "worker-cgroup-sibling"};
    return !nonce.empty() && (std::find(std::begin(known), std::end(known), lab_case) != std::end(known) ||
                              stream_case(lab_case) || rgb_case(lab_case) || op_case(lab_case) ||
                              lab_case == "ro-media-link");
}

struct MediaNode {
    std::string sysname, path;
    unsigned major = 0, minor = 0;
    ino_t inode = 0;
};

bool kernfs_inode(unsigned major, unsigned minor, ino_t &inode)
{
    struct stat st {};
    std::string path = "/sys/dev/char/" + std::to_string(major) + ":" + std::to_string(minor);
    if (stat(path.c_str(), &st) != 0)
        return false;
    inode = st.st_ino;
    return true;
}

// Every media device with its node path and kernfs inode; false if any entry cannot be read.
bool sysfs_media(std::vector<MediaNode> &nodes)
{
    nodes.clear();
    const auto entries = book2lab::list_media_entries("/sys/bus/media/devices");
    if (!entries)
        return false;
    for (const auto &e : *entries) {
        MediaNode node;
        node.sysname = e.name;
        node.major = e.major;
        node.minor = e.minor;
        std::string uevent;
        size_t at = std::string::npos;
        if (!read_file("/sys/bus/media/devices/" + e.name + "/uevent", uevent) ||
            (at = uevent.find("DEVNAME=")) == std::string::npos ||
            !kernfs_inode(node.major, node.minor, node.inode))
            return false;
        node.path = "/dev/" + uevent.substr(at + 8, uevent.find('\n', at) - at - 8);
        nodes.push_back(node);
    }
    std::sort(nodes.begin(), nodes.end(), [](const MediaNode &a, const MediaNode &b) {
        return a.minor < b.minor;
    });
    return true;
}

// The kernfs inode of the registration must match before and after the open,
// and the descriptor must name the expected device number.
int open_bracketed(const MediaNode &node, int flags)
{
    ino_t before = 0, after = 0;
    if (!kernfs_inode(node.major, node.minor, before) || before != node.inode)
        return -1;
    int fd = open(node.path.c_str(), flags | O_CLOEXEC);
    if (fd < 0)
        return -1;
    struct stat st {};
    if (fstat(fd, &st) != 0 || !S_ISCHR(st.st_mode) || st.st_rdev != makedev(node.major, node.minor) ||
        !kernfs_inode(node.major, node.minor, after) || after != node.inode) {
        close(fd);
        return -1;
    }
    return fd;
}

bool make_group(const char *path, const std::vector<device_rule> &rules)
{
    if (mkdir(path, 0755) != 0 && errno != EEXIST)
        return false;
    int fd = open(path, O_RDONLY | O_DIRECTORY | O_CLOEXEC);
    if (fd < 0)
        return false;
    int status = attach_device_rules(fd, rules.data(), rules.size());
    return close(fd) == 0 && status == 0;
}

// Read each media device's topology from a scope that admits only the
// inventoried media nodes, then return PID 1 to quarantine.
bool read_media(const std::vector<MediaNode> &nodes, std::vector<book2lab::Snapshot> &out)
{
    static bool scoped = false;
    if (!scoped) {
        std::vector<device_rule> rules;
        for (const auto &n : nodes)
            rules.push_back({n.major, n.minor, BPF_DEVCG_ACC_READ | BPF_DEVCG_ACC_WRITE});
        if (!make_group(kInventory, rules))
            return false;
        scoped = true;
    }
    if (enter_group(kInventory, getpid()) != 0)
        return false;
    bool ok = true;
    out.clear();
    for (const auto &n : nodes) {
        int fd = open_bracketed(n, O_RDONLY);
        book2lab::Snapshot t;
        ok = ok && fd >= 0 && book2lab::read_snapshot(fd, &t) == 0;
        if (fd >= 0)
            close(fd);
        out.push_back(t);
    }
    return enter_group(QUARANTINE, getpid()) == 0 && ok;
}

const MediaNode *find_role(const std::vector<MediaNode> &nodes, const std::vector<book2lab::Snapshot> &tops,
                           const std::string &role)
{
    for (size_t i = 0; i < nodes.size() && i < tops.size(); i++)
        if (book2lab::role_for_driver(tops[i].info.driver) == role)
            return &nodes[i];
    return nullptr;
}

void sim_controls(const std::vector<MediaNode> &before, const std::vector<book2lab::Snapshot> &tops)
{
    const MediaNode *cio2 = find_role(before, tops, "cio2");
    if (!cio2)
        fail("NO_CIO2");
    MediaNode old = *cio2;
    uint64_t old_version = tops[static_cast<size_t>(cio2 - before.data())].version;
    if (!write_file(std::string(kDebug) + "/control", "replace\n"))
        fail("CONTROL_REPLACE");
    std::vector<MediaNode> after;
    if (!sysfs_media(after))
        fail("MEDIA_LIST");
    std::vector<book2lab::Snapshot> fresh;
    if (!read_media(after, fresh))
        fail("REREAD_AFTER_REPLACE");
    const MediaNode *now = find_role(after, fresh, "cio2");
    if (!now)
        fail("NO_CIO2_AFTER_REPLACE");
    uint64_t version = fresh[static_cast<size_t>(now - after.data())].version;
    const bool same_devt = now->major == old.major && now->minor == old.minor, same_version = version == old_version,
               new_inode = now->inode != old.inode;
    event(std::string("REPLACED same_devt=") + (same_devt ? "1" : "0") + " same_version=" + (same_version ? "1" : "0") +
          " new_inode=" + (new_inode ? "1" : "0"));
    if (!write_file(std::string(kDebug) + "/control", "add-entity\n") || !read_media(after, fresh))
        fail("CONTROL_ADD_ENTITY");
    now = find_role(after, fresh, "cio2");
    const bool bumped = now && fresh[static_cast<size_t>(now - after.data())].version > version;
    if (bumped)
        event("VERSION_BUMPED");
    if (!write_file(std::string(kDebug) + "/control", "add-media\n"))
        fail("CONTROL_ADD_MEDIA");
    std::vector<MediaNode> extra;
    if (!sysfs_media(extra))
        fail("MEDIA_LIST");
    const bool added = extra.size() == after.size() + 1;
    if (added)
        event("EXTRA_MEDIA_PRESENT");
    // The pass label only follows all five facts; the host tuple still decides.
    if (!same_devt || !same_version || !new_inode || !bumped || !added)
        fail("SIM_CONTROLS");
    event("SIM_CONTROLS_PASS");
}

struct DevNode {
    std::string name, path;
    unsigned major = 0, minor = 0;
    ino_t inode = 0;
};

std::vector<DevNode> sysfs_v4l2()
{
    std::vector<DevNode> nodes;
    DIR *dir = opendir("/sys/class/video4linux");
    if (!dir)
        return nodes;
    while (dirent *entry = readdir(dir)) {
        std::string sys = entry->d_name;
        if (sys.rfind("video", 0) != 0 && sys.rfind("v4l-subdev", 0) != 0)
            continue;
        DevNode node;
        std::string base = "/sys/class/video4linux/" + sys, dev, uevent;
        if (!read_file(base + "/name", node.name) || !read_file(base + "/dev", dev) ||
            std::sscanf(dev.c_str(), "%u:%u", &node.major, &node.minor) != 2 ||
            !read_file(base + "/uevent", uevent) || !kernfs_inode(node.major, node.minor, node.inode))
            continue;
        if (!node.name.empty() && node.name.back() == '\n')
            node.name.pop_back();
        size_t at = uevent.find("DEVNAME=");
        if (at == std::string::npos)
            continue;
        node.path = "/dev/" + uevent.substr(at + 8, uevent.find('\n', at) - at - 8);
        nodes.push_back(node);
    }
    closedir(dir);
    std::sort(nodes.begin(), nodes.end(), [](const DevNode &a, const DevNode &b) { return a.name < b.name; });
    return nodes;
}

// Give each granted node to the worker UID alone; the worker cgroup admits
// exactly these device numbers. Everything else stays root-only and denied.
bool grant(const std::vector<std::string> &paths, std::vector<device_rule> &rules)
{
    for (const auto &path : paths) {
        struct stat st {};
        if (stat(path.c_str(), &st) != 0 || !S_ISCHR(st.st_mode) ||
            chown(path.c_str(), kWorkerId, kWorkerId) != 0 || chmod(path.c_str(), 0600) != 0)
            return false;
        rules.push_back({major(st.st_rdev), minor(st.st_rdev),
                         static_cast<short>(BPF_DEVCG_ACC_READ | BPF_DEVCG_ACC_WRITE)});
    }
    return true;
}

// First seccomp stage, installed before exec: deny by default, kill process
// creation, allow threads, and admit ioctl only for the worker's requests.
std::vector<sock_filter> worker_filter(std::span<const book2lab::DiscoveryRequest> requests)
{
    static const int allowed[] = {
        SYS_read, SYS_write, SYS_close, SYS_fstat, SYS_stat, SYS_lstat, SYS_lseek, SYS_mmap,
        SYS_mprotect, SYS_munmap, SYS_brk, SYS_rt_sigaction, SYS_rt_sigprocmask, SYS_rt_sigreturn,
        SYS_pread64, SYS_readv, SYS_writev, SYS_access, SYS_sched_yield, SYS_mremap, SYS_madvise,
        SYS_dup, SYS_dup2, SYS_dup3, SYS_nanosleep, SYS_getpid, SYS_exit, SYS_uname, SYS_fcntl,
        SYS_getcwd, SYS_readlink, SYS_readlinkat, SYS_getdents64, SYS_getuid, SYS_getgid,
        SYS_geteuid, SYS_getegid, SYS_gettid, SYS_getppid, SYS_sigaltstack, SYS_prctl,
        SYS_arch_prctl, SYS_futex, SYS_sched_getaffinity, SYS_set_tid_address, SYS_set_robust_list,
        SYS_rseq, SYS_prlimit64, SYS_getrandom, SYS_openat, SYS_newfstatat, SYS_statx, SYS_eventfd2,
        SYS_poll, SYS_ppoll, SYS_pipe2, SYS_clock_gettime, SYS_clock_getres, SYS_clock_nanosleep,
        SYS_gettimeofday, SYS_exit_group, SYS_tgkill, SYS_faccessat, SYS_faccessat2, SYS_seccomp,
        SYS_restart_syscall, SYS_sysinfo, SYS_membarrier,
        // The worker's own second stage kills any later exec.
        SYS_execve,
    };
    const auto ret = [](uint32_t action) { return sock_filter BPF_STMT(BPF_RET | BPF_K, action); };
    const auto jeq = [](uint32_t value, uint8_t jt, uint8_t jf) {
        return sock_filter BPF_JUMP(BPF_JMP | BPF_JEQ | BPF_K, value, jt, jf);
    };
    const uint32_t eperm = SECCOMP_RET_ERRNO | EPERM;
    std::vector<sock_filter> f = {
        BPF_STMT(BPF_LD | BPF_W | BPF_ABS, offsetof(seccomp_data, arch)),
        jeq(AUDIT_ARCH_X86_64, 1, 0),
        ret(SECCOMP_RET_KILL_PROCESS),
        BPF_STMT(BPF_LD | BPF_W | BPF_ABS, offsetof(seccomp_data, nr)),
        jeq(SYS_fork, 0, 1), ret(SECCOMP_RET_KILL_PROCESS),
        jeq(SYS_vfork, 0, 1), ret(SECCOMP_RET_KILL_PROCESS),
        jeq(SYS_clone3, 0, 1), ret(SECCOMP_RET_ERRNO | ENOSYS),
        jeq(SYS_clone, 0, 4),
        BPF_STMT(BPF_LD | BPF_W | BPF_ABS, offsetof(seccomp_data, args[0])),
        BPF_JUMP(BPF_JMP | BPF_JSET | BPF_K, CLONE_THREAD, 0, 1),
        ret(SECCOMP_RET_ALLOW),
        ret(SECCOMP_RET_KILL_PROCESS),
    };
    // A conditional jump reaches at most 255 instructions ahead.
    if (2 * requests.size() + 2 > 255)
        return {};
    f.push_back(jeq(SYS_ioctl, 0, static_cast<uint8_t>(2 * requests.size() + 2)));
    f.push_back(BPF_STMT(BPF_LD | BPF_W | BPF_ABS, offsetof(seccomp_data, args[1])));
    for (const auto &r : requests) {
        f.push_back(jeq(static_cast<uint32_t>(r.request), 0, 1));
        f.push_back(ret(SECCOMP_RET_ALLOW));
    }
    f.push_back(ret(eperm));
    for (int nr : allowed) {
        f.push_back(jeq(static_cast<uint32_t>(nr), 0, 1));
        f.push_back(ret(SECCOMP_RET_ALLOW));
    }
    f.push_back(ret(eperm));
    return f;
}

struct Worker {
    pid_t pid = -1;
    int verdict = -1, control = -1, report = -1;
    int status = -1;
};

long now_ms()
{
    timespec ts {};
    clock_gettime(CLOCK_MONOTONIC, &ts);
    return ts.tv_sec * 1000L + ts.tv_nsec / 1000000L;
}

// A tick, when given, runs at least every 50 ms while the line is awaited.
bool read_line(int fd, std::string &line, int timeout_ms, const std::function<void()> &tick = {})
{
    constexpr size_t kMaxProtocolLine = 512;
    line.clear();
    const long deadline = now_ms() + timeout_ms;
    while (line.size() < kMaxProtocolLine) {
        pollfd p {fd, POLLIN, 0};
        long left = deadline - now_ms();
        if (left <= 0)
            return false;
        const int ready = poll(&p, 1, static_cast<int>(tick ? std::min(left, 50L) : left));
        if (ready == 0 && tick) {
            tick();
            continue;
        }
        if (ready != 1)
            return false;
        char c;
        if (read(fd, &c, 1) != 1)
            return false;
        if (c == '\n')
            return true;
        line += c;
    }
    return false;
}

void print_worker_log()
{
    std::string log;
    if (read_file(kWorkerLog, log)) {
        size_t start = log.size() > 6000 ? log.size() - 6000 : 0;
        size_t pos = start;
        while (pos < log.size()) {
            size_t end = log.find('\n', pos);
            if (end == std::string::npos)
                end = log.size();
            std::printf("WORKERLOG %s\n", book2lab::escape_log_line(log.substr(pos, end - pos)).c_str());
            pos = end + 1;
        }
        std::fflush(stdout);
    }
}

[[noreturn]] void worker_fail(const std::string &what)
{
    print_worker_log();
    if (g_worker > 0)
        kill(g_worker, SIGKILL);
    fail(what);
}

// PROGRAM runs as the worker with ARGV; REQUESTS are the ioctl requests its filter admits.
bool launch_worker(const std::vector<device_rule> &rules, const std::vector<std::string> &extra_env,
                   const char *program, const std::vector<std::string> &argv,
                   std::span<const book2lab::DiscoveryRequest> requests, Worker &w)
{
    int verdict[2], control[2], report[2], input[2];
    if (!make_group(kWorkerGroup, rules) || pipe2(verdict, O_CLOEXEC) || pipe2(control, O_CLOEXEC) ||
        pipe2(report, O_CLOEXEC) || pipe2(input, O_CLOEXEC))
        return false;
    int log = open(kWorkerLog, O_WRONLY | O_CREAT | O_TRUNC | O_CLOEXEC, 0600);
    if (log < 0)
        return false;
    std::vector<sock_filter> filter = worker_filter(requests);
    std::vector<std::string> args = argv;
    if (filter.empty() || args.empty())
        return false;
    pid_t pid = fork();
    if (pid < 0)
        return false;
    if (pid == 0) {
        const int sources[6] = {input[0], log, log, verdict[1], control[0], report[1]};
        int high[6];
        for (int i = 0; i < 6; i++)
            if ((high[i] = fcntl(sources[i], F_DUPFD_CLOEXEC, 100 + i)) < 0)
                _exit(20);
        for (int i = 0; i < 6; i++)
            if (dup2(high[i], i) != i)
                _exit(21);
        if (enter_group(kWorkerGroup, getpid()) != 0 || syscall(SYS_close_range, 6U, ~0U, 0U) != 0 ||
            setgroups(0, nullptr) != 0 || setresgid(kWorkerId, kWorkerId, kWorkerId) != 0 ||
            setresuid(kWorkerId, kWorkerId, kWorkerId) != 0 || prctl(PR_SET_NO_NEW_PRIVS, 1, 0, 0, 0) != 0)
            _exit(22);
        sock_fprog prog = {static_cast<unsigned short>(filter.size()), filter.data()};
        if (prctl(PR_SET_SECCOMP, SECCOMP_MODE_FILTER, &prog) != 0)
            _exit(23);
        std::vector<std::string> env = {"LC_ALL=C"};
        env.insert(env.end(), extra_env.begin(), extra_env.end());
        std::vector<char *> envp;
        for (auto &e : env)
            envp.push_back(e.data());
        envp.push_back(nullptr);
        std::vector<char *> args_p;
        for (auto &a : args)
            args_p.push_back(a.data());
        args_p.push_back(nullptr);
        execve(program, args_p.data(), envp.data());
        _exit(24);
    }
    for (int fd : {verdict[1], control[0], report[1], input[0], input[1], log})
        close(fd);
    g_worker = pid;
    w = {pid, verdict[0], control[1], report[0]};
    return true;
}

bool tell(int fd, const char *word)
{
    std::string text = std::string(word) + "\n";
    return write(fd, text.data(), text.size()) == static_cast<ssize_t>(text.size());
}

// release, then an exit within 30 s.
void await_exit(Worker &w)
{
    if (!tell(w.control, "release"))
        worker_fail("RELEASE");
    int wstatus = 0;
    const long deadline = now_ms() + 30000;
    pid_t done = 0;
    while ((done = waitpid(w.pid, &wstatus, WNOHANG)) == 0 && now_ms() < deadline)
        poll(nullptr, 0, 50);
    if (done != w.pid) {
        kill(w.pid, SIGKILL);
        waitpid(w.pid, &wstatus, 0);
        worker_fail("WORKER_EXIT_TIMEOUT");
    }
    w.status = wstatus;
    event("WORKER_EXITED " + (WIFEXITED(wstatus) ? std::to_string(WEXITSTATUS(wstatus)) :
                              "signal=" + std::to_string(WTERMSIG(wstatus))));
}

// READY and both seccomp stages present.
void await_ready(const Worker &w)
{
    std::string line, status;
    if (!read_line(w.report, line, 30000) || line != "READY") {
        int wstatus = 0;
        std::string why = "running";
        if (waitpid(w.pid, &wstatus, WNOHANG) == w.pid)
            why = WIFEXITED(wstatus) ? "exit=" + std::to_string(WEXITSTATUS(wstatus)) :
                                       "signal=" + std::to_string(WTERMSIG(wstatus));
        worker_fail("WORKER_NOT_READY " + why);
    }
    if (!read_file("/proc/" + std::to_string(w.pid) + "/status", status) ||
        status.find("\nSeccomp_filters:\t2\n") == std::string::npos)
        worker_fail("SECCOMP_STAGES");
    event("WORKER_READY");
}

// READY, both seccomp stages present, go, report, release, bounded exit.
void run_worker(Worker &w, const std::function<void()> &before_release = {},
                const std::function<void()> &during_report = {})
{
    std::string line;
    await_ready(w);
    if (!tell(w.control, "go") || !read_line(w.report, line, 100000, during_report))
        worker_fail("NO_WORKER_REPORT");
    event(book2lab::sanitize_report(line));
    if (before_release)
        before_release();
    await_exit(w);
}

bool set_link(const MediaNode &media, const book2lab::Snapshot &t, const std::string &source, const std::string &sink,
              uint32_t flags)
{
    auto entity = [&](const std::string &name) -> uint32_t {
        for (const auto &e : t.entities)
            if (name == e.name)
                return e.id;
        return 0;
    };
    const uint32_t src = entity(source), dst = entity(sink);
    const media_v2_pad *src_pad = nullptr, *dst_pad = nullptr;
    for (const auto &l : t.links) {
        if ((l.flags & MEDIA_LNK_FL_LINK_TYPE) != MEDIA_LNK_FL_DATA_LINK)
            continue;
        const media_v2_pad *a = nullptr, *b = nullptr;
        for (const auto &p : t.pads) {
            if (p.id == l.source_id)
                a = &p;
            if (p.id == l.sink_id)
                b = &p;
        }
        if (a && b && a->entity_id == src && b->entity_id == dst)
            src_pad = a, dst_pad = b;
    }
    if (!src || !dst || !src_pad || !dst_pad || enter_group(kInventory, getpid()) != 0)
        return false;
    media_link_desc desc {};
    desc.source = {src, static_cast<uint16_t>(src_pad->index), MEDIA_PAD_FL_SOURCE, {}};
    desc.sink = {dst, static_cast<uint16_t>(dst_pad->index), MEDIA_PAD_FL_SINK, {}};
    desc.flags = flags;
    int fd = open_bracketed(media, O_RDWR);
    bool ok = fd >= 0 && ioctl(fd, MEDIA_IOC_SETUP_LINK, &desc) == 0;
    if (fd >= 0)
        close(fd);
    return enter_group(QUARANTINE, getpid()) == 0 && ok;
}

bool worker_record(const std::string &text)
{
    std::string log, needle = " " + std::to_string(g_worker) + " " + text + "\n";
    return read_file(std::string(kDebug) + "/effects", log) && log.find(needle) != std::string::npos;
}

// Observer sensitivity control: unpatched libcamera with every node granted.
void stock_baseline(const std::vector<MediaNode> &media, const std::vector<book2lab::Snapshot> &tops)
{
    const MediaNode *cio2 = find_role(media, tops, "cio2");
    if (!cio2 || !set_link(*cio2, tops[static_cast<size_t>(cio2 - media.data())], "ov7251 4-0060",
                           "ipu3-csi2 1", MEDIA_LNK_FL_ENABLED))
        fail("IR_LINK");
    event("IR_LINK_ENABLED");
    std::vector<std::string> paths;
    for (const auto &m : media)
        paths.push_back(m.path);
    for (const auto &n : sysfs_v4l2())
        paths.push_back(n.path);
    std::vector<device_rule> rules;
    Worker w;
    if (!grant(paths, rules) ||
        !launch_worker(rules, {}, kWorkerPath, {"discovery-worker"}, book2lab::kDiscoveryRequests, w))
        fail("LAUNCH");
    run_worker(w);
    if (!worker_record("open ov7251_4-0060"))
        fail("STOCK_EFFECTS");
    event("STOCK_EFFECTS_OBSERVED");
}

constexpr const char *kContractPath = "/lab/front.contract";
constexpr const char *kIpaDigestPath = "/lab/ipa_ipu3.sha256";
constexpr const char *kReservationDir = "/run/book2-lab";

bool bind_node(book2lab::Reservation &r, const std::string &grant, const std::vector<book2lab::Snapshot> &tops,
               const std::vector<DevNode> &v4l2)
{
    for (const auto &t : tops)
        for (const auto &e : t.entities) {
            std::string name;
            if (!book2lab::label(e.name, &name) || name != grant)
                continue;
            for (const auto &l : t.links) {
                if ((l.flags & MEDIA_LNK_FL_LINK_TYPE) != MEDIA_LNK_FL_INTERFACE_LINK || l.sink_id != e.id)
                    continue;
                for (const auto &i : t.interfaces)
                    for (const auto &d : v4l2)
                        if (i.id == l.source_id && d.major == i.devnode.major && d.minor == i.devnode.minor) {
                            book2lab::Node n;
                            n.entity = grant;
                            n.entity_id = e.id;
                            n.major = d.major;
                            n.minor = d.minor;
                            n.inode = d.inode;
                            n.path = d.path;
                            r.nodes.push_back(n);
                            return true;
                        }
            }
        }
    return false;
}

// Bind the contract to this boot: media and granted node identities, the
// reserved topology versions and the IPA module identity and digest.
bool bind_reservation(book2lab::Reservation &r, const std::vector<MediaNode> &media,
                      const std::vector<book2lab::Snapshot> &tops)
{
    r.nonce = nonce;
    for (size_t i = 0; i < media.size(); i++) {
        book2lab::Node n;
        n.media = true;
        n.role = book2lab::role_for_driver(tops[i].info.driver);
        n.major = media[i].major;
        n.minor = media[i].minor;
        n.inode = media[i].inode;
        n.version = tops[i].version;
        n.path = media[i].path;
        r.nodes.push_back(n);
    }
    const std::vector<DevNode> v4l2 = sysfs_v4l2();
    for (const auto &grant : r.grants)
        if (grant != "cio2" && grant != "imgu" && !bind_node(r, grant, tops, v4l2))
            return false;
    struct stat st {};
    std::string digest;
    if (stat(r.ipa.path.c_str(), &st) != 0 || !read_file(kIpaDigestPath, digest) || digest.size() < 64)
        return false;
    r.bind_ipa = book2lab::BindIpa {r.ipa.path, static_cast<uint64_t>(st.st_dev), static_cast<uint64_t>(st.st_ino),
                                    static_cast<uint64_t>(st.st_size), digest.substr(0, 64)};
    return true;
}

bool write_reservation(const book2lab::Reservation &r)
{
    const std::string text = book2lab::serialize(r);
    const std::string path = std::string(kReservationDir) + "/reservation", tmp = path + ".new";
    if (!book2lab::parse_reservation(text) || (mkdir(kReservationDir, 0755) != 0 && errno != EEXIST))
        return false;
    int fd = open(tmp.c_str(), O_WRONLY | O_CREAT | O_EXCL | O_CLOEXEC, 0444);
    if (fd < 0)
        return false;
    bool ok = write(fd, text.data(), text.size()) == static_cast<ssize_t>(text.size()) && fsync(fd) == 0;
    if (close(fd) != 0 || !ok || rename(tmp.c_str(), path.c_str()) != 0)
        return false;
    int dir_fd = open(kReservationDir, O_RDONLY | O_DIRECTORY | O_CLOEXEC);
    if (dir_fd < 0)
        return false;
    bool synced = fsync(dir_fd) == 0;
    return close(dir_fd) == 0 && synced;
}

// The guard's verdict is a label for the receipt, never evidence.
std::string read_verdict(int fd)
{
    std::string line;
    if (!read_line(fd, line, 1000) || line.rfind("VERDICT ", 0) != 0)
        return "none";
    return book2lab::sanitize_verdict(line.substr(8));
}

// Re-register the graph after reserving; record what a number-based check would see.
void replace_and_report(const book2lab::Reservation &r)
{
    const book2lab::Node *old = nullptr;
    for (const auto &n : r.nodes)
        if (n.media && n.role == "cio2")
            old = &n;
    if (!old || !write_file(std::string(kDebug) + "/control", "replace\n"))
        fail("CONTROL_REPLACE");
    std::vector<MediaNode> now;
    if (!sysfs_media(now))
        fail("MEDIA_LIST");
    std::vector<book2lab::Snapshot> fresh;
    if (!read_media(now, fresh))
        fail("REREAD_AFTER_REPLACE");
    const MediaNode *cio2 = find_role(now, fresh, "cio2");
    if (!cio2)
        fail("NO_CIO2_AFTER_REPLACE");
    const uint64_t version = fresh[static_cast<size_t>(cio2 - now.data())].version;
    event(std::string("REPLACED same_devt=") + (cio2->major == old->major && cio2->minor == old->minor ? "1" : "0") +
          " same_version=" + (version == old->version ? "1" : "0") + " new_inode=" + (cio2->inode != old->inode ? "1" : "0"));
}

enum class Ownership { Known, RefusedClean, Unknown };

struct Outcome {
    Ownership kind;
    std::string reason;
};

// Decide from trusted evidence only: the driver's log and open counts, process
// state, kernfs inodes and the live graph. The guard's verdict is not used.
Outcome classify_attempt(const book2lab::Reservation &r, const Worker &w)
{
    if (!WIFEXITED(w.status) || WEXITSTATUS(w.status) != 0)
        return {Ownership::Unknown, "worker-exit"};
    std::string counts, log;
    if (!read_file(std::string(kDebug) + "/open_counts", counts) || !read_file(std::string(kDebug) + "/effects", log))
        return {Ownership::Unknown, "observer"};
    book2lab::ObserverRecords observed;
    if (book2lab::Verdict v = book2lab::parse_observer(counts, log, w.pid, r.grants, &observed); !v.ok)
        return {Ownership::Unknown, v.reason};
    const std::vector<std::string> &worker_effects = observed.worker_effects;
    const auto present = book2lab::list_media_devices("/sys/bus/media/devices");
    if (!present || !book2lab::check_media_set(r, *present).ok)
        return {Ownership::Unknown, "media-set"};
    for (const auto &n : r.nodes) {
        ino_t inode = 0;
        if (!kernfs_inode(n.major, n.minor, inode) || inode != n.inode)
            return {Ownership::Unknown, "replaced"};
    }
    // The worker's records against the listed effects in the driver's form, format result codes included.
    const book2lab::Replay replay = book2lab::replay_driver_records(r, worker_effects);
    if (!replay.verdict.ok)
        return {Ownership::Unknown, replay.verdict.reason};
    std::vector<MediaNode> media;
    if (!sysfs_media(media))
        return {Ownership::Unknown, "media-set"};
    std::vector<book2lab::Snapshot> tops;
    if (!read_media(media, tops))
        return {Ownership::Unknown, "snapshot"};
    for (const auto &t : tops) {
        const std::string role = book2lab::role_for_driver(t.info.driver);
        book2lab::Verdict v =
            book2lab::compare_graph(r, role == "cio2" ? book2lab::Role::Cio2 : book2lab::Role::Imgu, t, replay.ledger);
        if (!v.ok)
            return {Ownership::Unknown, v.reason};
    }
    if (worker_effects.empty())
        return {Ownership::RefusedClean, ""};
    if (!replay.complete)
        return {Ownership::Unknown, "partial-effects"};
    return {Ownership::Known, ""};
}

void run_ir_stub()
{
    int out[2];
    if (pipe2(out, O_CLOEXEC) != 0)
        fail("IR_STUB");
    pid_t pid = fork();
    if (pid == 0) {
        if (lab_detach_console() != 0 || dup2(out[1], 1) != 1)
            _exit(30);
        char name[] = "ir-stub";
        char *argv[] = {name, nullptr};
        char *envp[] = {nullptr};
        execve("/lab/ir-stub", argv, envp);
        _exit(31);
    }
    close(out[1]);
    std::string line;
    int status = 0;
    bool ok = pid > 0 && read_line(out[0], line, 10000) && waitpid(pid, &status, 0) == pid && WIFEXITED(status) &&
              WEXITSTATUS(status) == 0 && line == "IR_STUB_RAN";
    close(out[0]);
    if (!ok)
        fail("IR_STUB");
    event(line);
}

void finish_attempt(const book2lab::Reservation &r, const Worker &w, book2lab::IpaMapping ipa)
{
    Outcome o = classify_attempt(r, w);
    if (o.kind != Ownership::Unknown)
        if (const auto hold = book2lab::ipa_route_hold(o.kind == Ownership::Known, ipa))
            o = {Ownership::Unknown, *hold};
    if (o.kind == Ownership::Known) {
        event("OWNER_RELEASED");
        event("SECOND_BACKEND_STARTED");
        run_ir_stub();
    } else if (o.kind == Ownership::RefusedClean) {
        event("RELEASED_AFTER_REFUSAL");
        event("SECOND_BACKEND_BLOCKED refused");
    } else {
        event("HOLD " + o.reason);
        event("SECOND_BACKEND_BLOCKED unknown");
    }
}

// While the worker is alive and both seccomp stages are present, a threaded
// route maps the bound IPA inode into the worker itself.
book2lab::IpaMapping ipa_observation(const Worker &w, const book2lab::Reservation &r)
{
    const std::string proc = "/proc/" + std::to_string(w.pid);
    std::string status, maps;
    if (!read_file(proc + "/status", status) || status.find("\nSeccomp_filters:\t2\n") == std::string::npos ||
        !read_file(proc + "/maps", maps) || !r.bind_ipa)
        worker_fail("WORKER_STATE_AT_REPORT");
    const book2lab::IpaMapping mapping = book2lab::classify_ipa_maps(maps, *r.bind_ipa);
    switch (mapping) {
    case book2lab::IpaMapping::Bound:
        event("IPA_ROUTE threaded " + r.bind_ipa->sha256);
        break;
    case book2lab::IpaMapping::Unbound:
        event("IPA_MAPPED_UNBOUND");
        break;
    case book2lab::IpaMapping::Absent:
        event("IPA_NOT_MAPPED");
        break;
    }
    return mapping;
}

bool copy_file(const std::string &from, const std::string &to, mode_t mode)
{
    std::string bytes;
    if (!read_file(from, bytes))
        return false;
    int fd = open(to.c_str(), O_WRONLY | O_CREAT | O_EXCL | O_CLOEXEC, mode);
    if (fd < 0)
        return false;
    bool ok = write(fd, bytes.data(), bytes.size()) == static_cast<ssize_t>(bytes.size());
    return close(fd) == 0 && ok;
}

// Test-only IPA route perturbations, applied after reserving and before launch.
void perturb_ipa(const book2lab::Reservation &r, std::vector<std::string> &extra_env)
{
    const std::string &module = r.ipa.path;
    if (lab_case == "ipa-bad-signature") {
        std::string sign;
        const std::string path = module + ".sign", tmp = path + ".new";
        if (!read_file(path, sign) || sign.empty())
            fail("SIGNATURE");
        sign[sign.size() / 2] ^= 0x01;
        int fd = open(tmp.c_str(), O_WRONLY | O_CREAT | O_EXCL | O_CLOEXEC, 0644);
        bool ok = fd >= 0 && write(fd, sign.data(), sign.size()) == static_cast<ssize_t>(sign.size());
        if (fd < 0 || close(fd) != 0 || !ok || rename(tmp.c_str(), path.c_str()) != 0)
            fail("SIGNATURE");
        event("SIGNATURE_CORRUPTED");
    } else if (lab_case == "ipa-force-isolation") {
        const char *yaml = "%YAML 1.1\n---\nversion: 1\nconfiguration:\n  ipa:\n    force_isolation: true\n";
        if (mkdir("/etc/libcamera", 0755) != 0 && errno != EEXIST)
            fail("CONFIGURATION");
        int fd = open("/etc/libcamera/configuration.yaml", O_WRONLY | O_CREAT | O_EXCL | O_CLOEXEC, 0644);
        bool ok = fd >= 0 && write(fd, yaml, std::strlen(yaml)) == static_cast<ssize_t>(std::strlen(yaml));
        if (fd < 0 || close(fd) != 0 || !ok)
            fail("CONFIGURATION");
        event("ISOLATION_CONFIGURED");
    } else if (lab_case == "ipa-env-override") {
        extra_env.push_back("LIBCAMERA_IPA_FORCE_ISOLATION=1");
        event("ENV_OVERRIDE_SET");
    } else if (lab_case == "ipa-identity-mismatch") {
        const std::string tmp = module + ".new";
        if (!copy_file(module, tmp, 0755) || rename(tmp.c_str(), module.c_str()) != 0)
            fail("MODULE_REPLACE");
        event("MODULE_REPLACED");
    }
}

// A root probe in the worker's device cgroup: the granted front sensor opens,
// the unreserved IR and rear sensors must be refused by the cgroup itself.
void probe_worker_cgroup(const book2lab::Reservation &r)
{
    std::vector<std::string> paths;
    for (const auto &n : r.nodes)
        paths.push_back(n.path);
    std::vector<device_rule> rules;
    if (!grant(paths, rules) || !make_group(kWorkerGroup, rules))
        fail("PROBE_GROUP");
    const std::vector<DevNode> v4l2 = sysfs_v4l2();
    auto node = [&](const char *name) {
        for (const auto &d : v4l2)
            if (d.name == name)
                return d.path;
        fail("PROBE_NODES");
    };
    const std::string targets[3] = {node("ov5693 2-0036"), node("ov7251 4-0060"), node("ov8865 3-0010")};
    int report[2];
    if (pipe2(report, O_CLOEXEC) != 0)
        fail("PROBE");
    pid_t pid = fork();
    if (pid == 0) {
        char out[3] = {'?', '?', '?'};
        if (lab_detach_console() != 0 || !lab_console_withheld() || enter_group(kWorkerGroup, getpid()) != 0)
            _exit(40);
        for (int i = 0; i < 3; i++) {
            errno = 0;
            int fd = open(targets[i].c_str(), O_RDWR | O_CLOEXEC);
            out[i] = fd >= 0 ? 'o' : errno == EPERM ? 'd' : 'e';
            if (fd >= 0)
                close(fd);
        }
        _exit(write(report[1], out, 3) == 3 ? 0 : 41);
    }
    g_worker = pid; // the probe's open and release are recorded as the worker's
    close(report[1]);
    char got[3] = {};
    int status = 0;
    const bool ok = pid > 0 && read(report[0], got, 3) == 3 && waitpid(pid, &status, 0) == pid && WIFEXITED(status) &&
                    WEXITSTATUS(status) == 0;
    close(report[0]);
    if (!ok)
        fail("PROBE");
    event(got[0] == 'o' ? "GRANTED_OPEN_OK ov5693_2-0036" : "GRANTED_OPEN_FAILED ov5693_2-0036");
    event(got[1] == 'd' ? "SIBLING_DENIED ov7251_4-0060" : "SIBLING_NOT_DENIED ov7251_4-0060");
    event(got[2] == 'd' ? "SIBLING_DENIED ov8865_3-0010" : "SIBLING_NOT_DENIED ov8865_3-0010");
}

void lab_discovery(const std::vector<MediaNode> &media, const std::vector<book2lab::Snapshot> &tops)
{
    std::string text;
    if (!read_file(kContractPath, text))
        fail("CONTRACT");
    std::optional<book2lab::Reservation> contract = book2lab::parse_contract(text);
    if (!contract || !book2lab::check_front(*contract).ok)
        fail("CONTRACT");
    if (!book2lab::match_contract_graph(*contract, tops).ok) {
        event("REFUSED_CONTRACT_GRAPH");
        event("REFUSED_BEFORE_RESERVATION");
        event("SECOND_BACKEND_BLOCKED refused");
        return;
    }
    book2lab::Reservation r = *contract;
    if (!bind_reservation(r, media, tops))
        fail("RESERVATION");
    // Reservations missing one listed effect, so the gate must refuse it.
    auto unlist = [&r](const std::function<bool(const book2lab::Effect &)> &drop) {
        r.effects.erase(std::remove_if(r.effects.begin(), r.effects.end(), drop), r.effects.end());
    };
    if (lab_case == "effect-unlisted-link")
        unlist([](const book2lab::Effect &e) { return e.kind == book2lab::Effect::Kind::Link; });
    else if (lab_case == "effect-unlisted-ctrl")
        unlist([](const book2lab::Effect &e) {
            return e.kind == book2lab::Effect::Kind::Ctrl && e.controls.size() == 1 && e.controls[0].first == 0x9f0903;
        });
    else if (lab_case == "effect-unlisted-fmt")
        unlist([](const book2lab::Effect &e) { return e.kind == book2lab::Effect::Kind::Fmt; });
    if (!write_reservation(r))
        fail("RESERVATION_WRITE");
    event("RESERVED");
    if (lab_case == "worker-cgroup-sibling") {
        probe_worker_cgroup(r);
        return;
    }
    const MediaNode *cio2 = find_role(media, tops, "cio2");
    if (lab_case == "graph-ir-link-enabled") {
        if (!cio2 || !set_link(*cio2, tops[static_cast<size_t>(cio2 - media.data())], "ov7251 4-0060",
                               "ipu3-csi2 1", MEDIA_LNK_FL_ENABLED))
            fail("IR_LINK");
        event("IR_LINK_ENABLED");
    } else if (lab_case == "graph-extra-entity") {
        if (!write_file(std::string(kDebug) + "/control", "add-entity\n"))
            fail("CONTROL_ADD_ENTITY");
        event("ENTITY_ADDED");
    } else if (lab_case == "hotplug-extra-media") {
        if (!write_file(std::string(kDebug) + "/control", "add-media\n"))
            fail("CONTROL_ADD_MEDIA");
        event("MEDIA_ADDED");
    } else if (lab_case == "replace-before-discovery") {
        replace_and_report(r);
    } else if (lab_case == "generation-during-discovery") {
        if (!write_file(std::string(kDebug) + "/control", "bump-on-front-fmt\n"))
            fail("CONTROL_BUMP");
        event("BUMP_ARMED");
    } else if (lab_case == "hotplug-during-discovery") {
        if (!write_file(std::string(kDebug) + "/control", "add-media-on-front-fmt\n"))
            fail("CONTROL_MEDIA_ARM");
        event("MEDIA_ARMED");
    } else if (lab_case == "ipa-replaced-before-factory" || lab_case == "replace-during-discovery") {
        const char *arm = lab_case == "ipa-replaced-before-factory" ? "pause-on-front-link\n" : "pause-on-front-fmt\n";
        if (!write_file(std::string(kDebug) + "/control", arm))
            fail("CONTROL_PAUSE_ARM");
        event("PAUSE_ARMED");
    }
    std::vector<std::string> extra_env;
    perturb_ipa(r, extra_env);
    // The last supervisor record before launch: proof the observer logs in this boot.
    if (!write_file(std::string(kDebug) + "/control", "canary\n"))
        fail("CONTROL_CANARY");
    std::vector<std::string> paths;
    for (const auto &n : r.nodes)
        paths.push_back(n.path);
    std::vector<device_rule> rules;
    Worker w;
    if (!grant(paths, rules) || !launch_worker(rules, extra_env, kWorkerPath, {"discovery-worker"},
                                               book2lab::kDiscoveryRequests, w))
        fail("LAUNCH");
    // While the worker is paused mid-discovery, change the IPA module or the graph, then resume it.
    bool resumed = false;
    auto during = [&] {
        std::string log;
        if (resumed || !read_file(std::string(kDebug) + "/effects", log) ||
            log.find(" control paused\n") == std::string::npos)
            return;
        resumed = true;
        if (lab_case == "ipa-replaced-before-factory") {
            const std::string tmp = r.ipa.path + ".new";
            if (!copy_file(r.ipa.path, tmp, 0755) || rename(tmp.c_str(), r.ipa.path.c_str()) != 0)
                worker_fail("MODULE_REPLACE");
            event("MODULE_REPLACED_DURING_DISCOVERY");
        } else if (lab_case == "replace-during-discovery") {
            if (!write_file(std::string(kDebug) + "/control", "replace\n"))
                worker_fail("CONTROL_REPLACE");
            event("REPLACED_DURING_DISCOVERY");
        }
        if (!write_file(std::string(kDebug) + "/control", "resume\n"))
            worker_fail("CONTROL_RESUME");
    };
    const bool pauses = lab_case == "ipa-replaced-before-factory" || lab_case == "replace-during-discovery";
    book2lab::IpaMapping ipa = book2lab::IpaMapping::Absent;
    run_worker(w, [&] {
        ipa = ipa_observation(w, r);
        if (lab_case == "replace-after-discovery") {
            if (!write_file(std::string(kDebug) + "/control", "replace\n"))
                fail("CONTROL_REPLACE");
            event("REPLACED_AFTER_DISCOVERY");
        }
    }, pauses ? std::function<void()>(during) : std::function<void()>());
    if (pauses && !resumed)
        fail("PAUSE_NOT_SEEN");
    const std::string verdict = read_verdict(w.verdict);
    if (verdict == "none")
        print_worker_log();
    event("GUARD " + verdict);
    finish_attempt(r, w, ipa);
}

// A stream worker's report, `OK <key=value> ...` or `FAIL <step> <errno>`, printable and bounded.
std::string sanitize_stream_report(const std::string &line)
{
    if ((line.rfind("OK ", 0) != 0 && line.rfind("FAIL ", 0) != 0) || line.size() > 200)
        return "REPORT_INVALID";
    for (unsigned char c : line)
        if (c < 0x20 || c > 0x7e)
            return "REPORT_INVALID";
    return line;
}

// Answer the worker's requests until its report line, within 120 s: `arm <fault>` for a fault
// the case lists, `cutoff engage` or `cutoff release` where the case allows it.
std::string answer_requests(const StreamCase &c, const Worker &w)
{
    const long deadline = now_ms() + 120000;
    std::string line;
    for (;;) {
        const long left = deadline - now_ms();
        if (left <= 0 || !read_line(w.report, line, static_cast<int>(left)))
            worker_fail("NO_WORKER_REPORT");
        if (line.rfind("arm ", 0) == 0) {
            const std::string fault = line.substr(4);
            if (std::find(c.faults.begin(), c.faults.end(), fault) == c.faults.end())
                worker_fail("UNEXPECTED_REQUEST");
            if (!write_file(std::string(kDebug) + "/control", "fault " + fault + "\n") || !tell(w.control, "armed"))
                worker_fail("FAULT_ARM");
        } else if (line == "cutoff engage" || line == "cutoff release") {
            if (!c.cutoff)
                worker_fail("UNEXPECTED_REQUEST");
            if (!write_file(std::string(kDebug) + "/control", line + "\n") || !tell(w.control, "done"))
                worker_fail("CUTOFF");
        } else {
            return line;
        }
    }
}

// The model's state after the report: MODEL-OPTICS without its seq, which frame records move,
// and one PORTS line per port.
void observe_model()
{
    std::string optics, ports;
    if (!read_file(std::string(kDebug) + "/model-optics", optics) || optics.empty() || optics.back() != '\n')
        worker_fail("MODEL_OPTICS");
    optics.pop_back();
    const size_t seq = optics.rfind(" seq ");
    if (seq == std::string::npos || optics.find('\n') != std::string::npos)
        worker_fail("MODEL_OPTICS");
    event("MODEL-OPTICS " + optics.substr(0, seq));
    if (!read_file(std::string(kDebug) + "/ports", ports) || ports.empty() || ports.back() != '\n')
        worker_fail("PORTS");
    size_t pos = 0;
    while (pos < ports.size()) {
        const size_t end = ports.find('\n', pos);
        event("PORTS " + ports.substr(pos, end - pos));
        pos = end + 1;
    }
}

// Grant the case's routes, write canary, launch /lab/stream-worker <case> and answer it.
void run_stream_case(const StreamCase &c, const std::vector<MediaNode> &media,
                     const std::vector<book2lab::Snapshot> &tops)
{
    const MediaNode *cio2 = find_role(media, tops, "cio2");
    if (!cio2)
        fail("NO_CIO2");
    const std::vector<DevNode> v4l2 = sysfs_v4l2();
    auto node = [&](const char *name) {
        for (const auto &d : v4l2)
            if (d.name == name)
                return d.path;
        fail("ROUTE_NODES");
    };
    // The front sensor's receiver is the sink of its one data link, because front_port may be 3;
    // its video node carries the receiver's port.
    auto front_port = [&]() -> std::string {
        const book2lab::Snapshot &t = tops[static_cast<size_t>(cio2 - media.data())];
        auto entity_of = [&](uint32_t pad) -> const media_v2_entity * {
            for (const auto &p : t.pads)
                if (p.id == pad)
                    for (const auto &e : t.entities)
                        if (e.id == p.entity_id)
                            return &e;
            return nullptr;
        };
        std::string port;
        for (const auto &l : t.links) {
            if ((l.flags & MEDIA_LNK_FL_LINK_TYPE) != MEDIA_LNK_FL_DATA_LINK)
                continue;
            const media_v2_entity *src = entity_of(l.source_id), *dst = entity_of(l.sink_id);
            if (!src || !dst || std::string(src->name) != "ov5693 2-0036")
                continue;
            const std::string sink = dst->name;
            if (!port.empty() || sink.rfind("ipu3-csi2 ", 0) != 0 || sink.size() != 11 || sink[10] < '0' || sink[10] > '3')
                fail("FRONT_ROUTE");
            port = sink.substr(10);
        }
        if (port.empty())
            fail("FRONT_ROUTE");
        return port;
    };
    std::vector<std::string> paths, env;
    if (needs_cio2_media(c)) {
        paths.push_back(cio2->path);
        env.push_back("LAB_MEDIA=" + cio2->path);
    }
    for (const auto &route : c.routes) {
        std::string prefix, sensor, receiver, video;
        if (route == "IR") {
            prefix = "LAB_IR_";
            sensor = node("ov7251 4-0060"), receiver = node("ipu3-csi2 1"), video = node("ipu3-cio2 1");
        } else if (route == "front") {
            const std::string port = front_port();
            prefix = "LAB_FRONT_";
            sensor = node("ov5693 2-0036");
            receiver = node(("ipu3-csi2 " + port).c_str());
            video = node(("ipu3-cio2 " + port).c_str());
        } else if (route == "ImgU") {
            // The ImgU media device, pipe 1's subdevice and its five nodes.
            const MediaNode *imgu = find_role(media, tops, "imgu");
            if (!imgu)
                fail("NO_IMGU");
            paths.push_back(imgu->path);
            env.push_back("LAB_IMGU_MEDIA=" + imgu->path);
            const std::pair<const char *, const char *> nodes[] = {
                {"SUBDEV", "ipu3-imgu 1"}, {"INPUT", "ipu3-imgu 1 input"},
                {"PARAMETERS", "ipu3-imgu 1 parameters"}, {"OUTPUT", "ipu3-imgu 1 output"},
                {"VIEWFINDER", "ipu3-imgu 1 viewfinder"}, {"STAT", "ipu3-imgu 1 3a stat"}};
            for (const auto &[variable, name] : nodes) {
                paths.push_back(node(name));
                env.push_back(std::string("LAB_IMGU_") + variable + "=" + node(name));
            }
            continue;
        } else if (route == "ImgU pipe 0 input") {
            // Only for the STREAMON the driver must refuse while pipe 1 streams.
            paths.push_back(node("ipu3-imgu 0 input"));
            env.push_back("LAB_IMGU0_INPUT=" + node("ipu3-imgu 0 input"));
            continue;
        } else {
            fail("ROUTE");
        }
        paths.insert(paths.end(), {sensor, receiver, video});
        env.insert(env.end(), {prefix + "SENSOR=" + sensor, prefix + "RECEIVER=" + receiver, prefix + "VIDEO=" + video});
    }
    if (c.calibrate) {
        if (!write_file(std::string(kDebug) + "/control", "detector calibrate\n"))
            fail("CONTROL_CALIBRATE");
        event("DETECTOR_CALIBRATED");
    }
    // The last supervisor record before launch: proof the observer logs in this boot.
    if (!write_file(std::string(kDebug) + "/control", "canary\n"))
        fail("CONTROL_CANARY");
    std::vector<device_rule> rules;
    Worker w;
    if (!grant(paths, rules) ||
        !launch_worker(rules, env, kStreamWorkerPath, {"stream-worker", c.name}, book2lab::kStreamRequests, w))
        fail("LAUNCH");
    await_ready(w);
    if (!tell(w.control, "go"))
        worker_fail("GO");
    const std::string report = answer_requests(c, w);
    event("STREAM " + sanitize_stream_report(report));
    observe_model();
    await_exit(w);
}


constexpr const char *kLauncherPath = "/lab/rgb-phase";
constexpr const char *kJournal = "/run/book2-lab/journal";
constexpr const char *kLauncherLog = "/tmp/launcher.log";
constexpr const char *kSensorGroup = "/sys/fs/cgroup/sensor-setup";
constexpr const char *kFrontSensor = "ov5693_2-0036";

struct Launcher {
    pid_t pid = -1;
    int params = -1, result = -1;
};

// The launcher runs as the worker uid in the worker group, with no_new_privs and F_L, and exactly
// four descriptors: 0 an empty pipe, 1 its result pipe, 2 its log, 3 its parameter pipe.
bool launch_launcher(bool force_isolation, Launcher &l)
{
    int params[2], result[2], input[2];
    if (pipe2(params, O_CLOEXEC) || pipe2(result, O_CLOEXEC) || pipe2(input, O_CLOEXEC))
        return false;
    const int log = open(kLauncherLog, O_WRONLY | O_CREAT | O_TRUNC | O_CLOEXEC, 0600);
    std::vector<sock_filter> filter = book2lab::rgb::launcher_filter();
    if (log < 0 || filter.empty())
        return false;
    const pid_t pid = fork();
    if (pid < 0)
        return false;
    if (pid == 0) {
        const int sources[4] = {input[0], result[1], log, params[0]};
        int high[4];
        for (int i = 0; i < 4; i++)
            if ((high[i] = fcntl(sources[i], F_DUPFD_CLOEXEC, 100 + i)) < 0)
                _exit(20);
        for (int i = 0; i < 4; i++)
            if (dup2(high[i], i) != i)
                _exit(21);
        if (enter_group(kWorkerGroup, getpid()) != 0 || syscall(SYS_close_range, 4U, ~0U, 0U) != 0 ||
            setgroups(0, nullptr) != 0 || setresgid(kWorkerId, kWorkerId, kWorkerId) != 0 ||
            setresuid(kWorkerId, kWorkerId, kWorkerId) != 0 || prctl(PR_SET_NO_NEW_PRIVS, 1, 0, 0, 0) != 0)
            _exit(22);
        sock_fprog prog = {static_cast<unsigned short>(filter.size()), filter.data()};
        if (prctl(PR_SET_SECCOMP, SECCOMP_MODE_FILTER, &prog) != 0)
            _exit(23);
        std::string lc = "LC_ALL=C", isolation = "LIBCAMERA_IPA_FORCE_ISOLATION=1", name = "rgb-phase";
        std::vector<char *> envp = {lc.data()};
        if (force_isolation)
            envp.push_back(isolation.data());
        envp.push_back(nullptr);
        char *argv[] = {name.data(), nullptr};
        execve(kLauncherPath, argv, envp.data());
        _exit(24);
    }
    for (int fd : {params[0], result[1], input[0], input[1], log})
        close(fd);
    l = {pid, params[1], result[0]};
    g_launchers.push_back(pid);
    return true;
}

// Waits, at most 30 s, until the launcher has exec'd and blocks reading its parameter line, then
// lists its descriptors: their numbers, and whether any is a device.
std::string launcher_fds(const Launcher &l)
{
    const std::string proc = "/proc/" + std::to_string(l.pid);
    const long deadline = now_ms() + 30000;
    std::string syscall_line;
    char exe[256] = {};
    for (;;) {
        const ssize_t n = readlink((proc + "/exe").c_str(), exe, sizeof(exe) - 1);
        syscall_line.clear();
        if (n > 0 && std::string(exe, static_cast<size_t>(n)) == kLauncherPath &&
            read_file(proc + "/syscall", syscall_line) && syscall_line.rfind("0 0x3 ", 0) == 0)
            break;
        if (now_ms() > deadline)
            return "unread";
        poll(nullptr, 0, 20);
    }
    std::vector<int> fds;
    bool device = false;
    DIR *dir = opendir((proc + "/fd").c_str());
    if (!dir)
        return "unread";
    while (dirent *entry = readdir(dir)) {
        if (entry->d_name[0] == '.')
            continue;
        fds.push_back(std::atoi(entry->d_name));
        char target[256] = {};
        const ssize_t n = readlink((proc + "/fd/" + entry->d_name).c_str(), target, sizeof(target) - 1);
        if (n > 0 && std::string(target, static_cast<size_t>(n)).rfind("/dev/", 0) == 0)
            device = true;
    }
    closedir(dir);
    std::sort(fds.begin(), fds.end());
    std::string out;
    for (int fd : fds)
        out += (out.empty() ? "" : ",") + std::to_string(fd);
    return out + (device ? " device" : "");
}

// The front sensor's VBLANK at its maximum, set by the supervisor before the reservation is
// written, from a group that admits that one node.
std::string set_front_vblank(const book2lab::Reservation &r)
{
    const book2lab::Node *sensor = nullptr;
    for (const auto &n : r.nodes)
        if (!n.media && n.entity == kFrontSensor)
            sensor = &n;
    if (!sensor)
        fail("VBLANK_NODE");
    const std::vector<device_rule> rules = {{sensor->major, sensor->minor,
                                             static_cast<short>(BPF_DEVCG_ACC_READ | BPF_DEVCG_ACC_WRITE)}};
    if (!make_group(kSensorGroup, rules) || enter_group(kSensorGroup, getpid()) != 0)
        fail("VBLANK_GROUP");
    MediaNode node;
    node.path = sensor->path;
    node.major = sensor->major;
    node.minor = sensor->minor;
    node.inode = static_cast<ino_t>(sensor->inode);
    const int fd = open_bracketed(node, O_RDWR);
    v4l2_query_ext_ctrl query {};
    query.id = V4L2_CID_VBLANK;
    bool ok = fd >= 0 && ioctl(fd, VIDIOC_QUERY_EXT_CTRL, &query) == 0;
    v4l2_control control {V4L2_CID_VBLANK, static_cast<int32_t>(query.maximum)};
    ok = ok && ioctl(fd, VIDIOC_S_CTRL, &control) == 0;
    if (fd >= 0)
        close(fd);
    if (enter_group(QUARANTINE, getpid()) != 0 || !ok)
        fail("VBLANK");
    return std::to_string(control.value);
}

std::string id_word(const book2lab::BoundPath &b)
{
    return std::to_string(b.major) + ":" + std::to_string(b.minor) + ":" + std::to_string(b.inode);
}

// An audit build's kernel records of one launch: seccomp's (type=1326) and Landlock's (type=1423 and
// type=1424). The console keeps loglevel 5, below which they are written, so they are read from the ring
// buffer, which clear_audit empties before the launch. The printk limit, which drops audit records written
// without an audit daemon, is lifted first. At most 200 lines, then their count.
#ifdef BOOK2_LAB_DEV_SECCOMP_LOG
void clear_audit()
{
    static bool unlimited = false;
    if (!unlimited && !write_file("/proc/sys/kernel/printk_ratelimit", "0\n"))
        fail("AUDIT_RATELIMIT");
    unlimited = true;
    if (klogctl(5, nullptr, 0) != 0)
        fail("AUDIT_CLEAR");
}

void print_audit()
{
    std::vector<char> buffer(1 << 20);
    const int n = klogctl(3, buffer.data(), static_cast<int>(buffer.size()));
    if (n < 0)
        fail("AUDIT_READ");
    const std::string text(buffer.data(), static_cast<size_t>(n));
    size_t found = 0, printed = 0;
    for (size_t pos = 0; pos < text.size();) {
        size_t end = text.find('\n', pos);
        if (end == std::string::npos)
            end = text.size();
        const std::string line = text.substr(pos, end - pos);
        pos = end + 1;
        if (line.find("type=1326") == std::string::npos && line.find("type=142") == std::string::npos)
            continue;
        found++;
        if (printed < 200) {
            event("AUDIT " + book2lab::escape_log_line(line.substr(0, 400)));
            printed++;
        }
    }
    event("AUDIT_END " + std::to_string(printed) + " of " + std::to_string(found));
}
#else
void clear_audit() {}
void print_audit() {}
#endif

// One launch: HOME_BOUND, LAUNCHER_FDS, HELPER, GUARD and TRACE, BOUND_CHECK, in an audit build AUDIT,
// then PORTS, RGB_PHASE <outcome>, LAUNCHER_EXITED.
void run_launch(const RgbCase &c, const book2lab::Reservation &r, const std::vector<MediaNode> &media, uint32_t n,
                const book2lab::BoundPath &home, const book2lab::BoundPath &verdict, uint64_t seq_after,
                const std::vector<int> &prior_launchers)
{
    event("HOME_BOUND " + std::to_string(n));
    clear_audit();
    Launcher l;
    if (!launch_launcher(c.force_isolation, l))
        fail("LAUNCH");
    const std::string fds_line = launcher_fds(l);
    event("LAUNCHER_FDS " + fds_line);
    const std::string params = std::string("rgb-phase v1 case=") + c.name + " launch=" + std::to_string(n) +
                               " home=" + home.path + " home-id=" + id_word(home) + " verdict=" + verdict.path +
                               " verdict-id=" + id_word(verdict) + " frames=16 deadline-ms=30000\n";
    const bool sent = write(l.params, params.data(), params.size()) == static_cast<ssize_t>(params.size());
    close(l.params);
    std::string line;
    if (!sent || !read_line(l.result, line, 120000))
        line = "none";
    else if (line.rfind("HELPER ", 0) != 0 || line.size() > 240 ||
             std::any_of(line.begin(), line.end(), [](char ch) { return ch < 0x20 || ch > 0x7e; }))
        line = "HELPER invalid";
    else
        line = line.substr(7);
    int wstatus = 0;
    const long deadline = now_ms() + 30000;
    pid_t done = 0;
    while ((done = waitpid(l.pid, &wstatus, WNOHANG)) == 0 && now_ms() < deadline)
        poll(nullptr, 0, 50);
    if (done != l.pid) {
        kill(l.pid, SIGKILL);
        waitpid(l.pid, &wstatus, 0);
    }
    close(l.result);
    event("HELPER " + line);
    // The launcher's stderr, the helper's passed on with its own: its last 6000 bytes, escaped.
    std::string log;
    if (read_file(kLauncherLog, log)) {
        size_t start = 0;
        if (log.size() > 6000) {
            const size_t cut = log.find('\n', log.size() - 6000);
            start = cut == std::string::npos ? log.size() - 6000 : cut + 1;
        }
        for (size_t pos = start; pos < log.size();) {
            size_t end = log.find('\n', pos);
            if (end == std::string::npos)
                end = log.size();
            event("LAUNCHERLOG " + book2lab::escape_log_line(log.substr(pos, end - pos)));
            pos = end + 1;
        }
    }
    // The verdict file in its order: the guard's labels and, in a record-all build, its TRACE lines.
    std::string labels;
    if (!read_file(verdict.path, labels) || labels.empty())
        event("GUARD none");
    size_t printed = 0;
    for (size_t pos = 0; pos < labels.size();) {
        size_t end = labels.find('\n', pos);
        if (end == std::string::npos)
            end = labels.size();
        const std::string label = labels.substr(pos, end - pos);
        pos = end + 1;
        if (++printed > 4000) {
            event("GUARD truncated");
            break;
        }
        if (label.rfind("VERDICT ", 0) == 0)
            event("GUARD " + book2lab::sanitize_verdict(label.substr(8)));
        else if (label.rfind("TRACE ", 0) == 0)
            event("TRACE " + book2lab::sanitize_trace(label.substr(6)));
        else
            event("GUARD invalid");
    }
    // The home must still be the empty bound directory, and the verdict file the bound inode.
    size_t entries = 0;
    if (DIR *dir = opendir(home.path.c_str())) {
        while (dirent *entry = readdir(dir))
            if (std::strcmp(entry->d_name, ".") != 0 && std::strcmp(entry->d_name, "..") != 0)
                entries++;
        closedir(dir);
    } else {
        entries = SIZE_MAX;
    }
    struct stat st {};
    const bool same = lstat(verdict.path.c_str(), &st) == 0 && S_ISREG(st.st_mode) && st.st_ino == verdict.inode &&
                      st.st_dev == makedev(verdict.major, verdict.minor);
    event("BOUND_CHECK " + std::to_string(n) + " home=" +
          (entries == 0 ? std::string("empty") : entries == SIZE_MAX ? "unreadable" : std::to_string(entries)) +
          " verdict=" + (same ? "same" : "changed"));
    print_audit();
    std::string ports;
    if (!read_file(std::string(kDebug) + "/ports", ports) || ports.empty() || ports.back() != '\n')
        fail("PORTS");
    for (size_t pos = 0; pos < ports.size();) {
        const size_t end = ports.find('\n', pos);
        event("PORTS " + ports.substr(pos, end - pos));
        pos = end + 1;
    }
    book2lab::RgbEvidence ev;
    ev.launch = n;
    ev.launcher_exited_ok = WIFEXITED(wstatus);
    ev.launcher_exit_code = ev.launcher_exited_ok ? WEXITSTATUS(wstatus) : -1;
    ev.helper_line = line;
    ev.launcher_fds = fds_line;
    ev.home_empty = entries == 0;
    ev.verdict_same = same;
    ev.launcher_tgid = l.pid;
    ev.prior_launchers = prior_launchers;
    ev.seq_after = seq_after;
    ev.ports = ports;
    ev.guard_label = labels;
    const auto present = book2lab::list_media_devices("/sys/bus/media/devices");
    ev.media_devices_ok = present.has_value();
    if (present)
        ev.media_devices = *present;
    ev.nodes_unchanged = std::all_of(r.nodes.begin(), r.nodes.end(), [&](const book2lab::Node &node) {
        ino_t inode = 0;
        return kernfs_inode(node.major, node.minor, inode) && inode == node.inode;
    });
    std::vector<MediaNode> cur_media;
    std::vector<book2lab::Snapshot> live_tops;
    ev.live_graphs_ok = sysfs_media(cur_media) && read_media(cur_media, live_tops);
    ev.live_graphs = std::move(live_tops);
    if (!read_file(std::string(kDebug) + "/open_counts", ev.open_counts) ||
        !read_file(std::string(kDebug) + "/effects", ev.effects_log))
        fail("OBSERVER");
    if (const auto ht = book2lab::rgb_launch_helper_tgid(ev.effects_log, seq_after, l.pid, prior_launchers))
        g_helpers.push_back(*ht);
    const book2lab::RgbOutcome outcome = book2lab::classify_rgb(r, ev);
    event("RGB_PHASE " + book2lab::format_rgb_outcome(outcome));
    event("LAUNCHER_EXITED " + (WIFEXITED(wstatus) ? std::to_string(WEXITSTATUS(wstatus)) :
                                "signal=" + std::to_string(WTERMSIG(wstatus))));
    (void)media;
}

bool set_link_effect(const std::vector<MediaNode> &media, const std::vector<book2lab::Snapshot> &tops,
                     const book2lab::Effect &e)
{
    const MediaNode *node = find_role(media, tops, e.role);
    if (!node)
        return false;
    const book2lab::Snapshot &t = tops[static_cast<size_t>(node - media.data())];
    auto entity = [&](const std::string &wanted) -> uint32_t {
        for (const auto &ent : t.entities) {
            std::string lbl;
            if (book2lab::label(ent.name, &lbl) && lbl == wanted)
                return ent.id;
        }
        return 0;
    };
    const uint32_t src = entity(e.entity), dst = entity(e.sink);
    const media_v2_pad *src_pad = nullptr, *dst_pad = nullptr;
    for (const auto &p : t.pads) {
        if (p.entity_id == src && p.index == e.pad)
            src_pad = &p;
        if (p.entity_id == dst && p.index == e.sink_pad)
            dst_pad = &p;
    }
    bool found = false, immutable = false;
    for (const auto &l : t.links) {
        if ((l.flags & MEDIA_LNK_FL_LINK_TYPE) == MEDIA_LNK_FL_DATA_LINK && src_pad && dst_pad &&
            l.source_id == src_pad->id && l.sink_id == dst_pad->id) {
            found = true;
            immutable = (l.flags & MEDIA_LNK_FL_IMMUTABLE) != 0;
            break;
        }
    }
    if (!src || !dst || !found || immutable || enter_group(kInventory, getpid()) != 0)
        return false;
    media_link_desc desc {};
    desc.source = {src, static_cast<uint16_t>(e.pad), MEDIA_PAD_FL_SOURCE, {}};
    desc.sink = {dst, static_cast<uint16_t>(e.sink_pad), MEDIA_PAD_FL_SINK, {}};
    desc.flags = e.flags;
    const int fd = open_bracketed(*node, O_RDWR);
    const bool ok = fd >= 0 && ioctl(fd, MEDIA_IOC_SETUP_LINK, &desc) == 0;
    if (fd >= 0)
        close(fd);
    return enter_group(QUARANTINE, getpid()) == 0 && ok;
}

void reset_front_links(const book2lab::Reservation &contract, const book2lab::Reservation &r,
                       const std::vector<MediaNode> &media)
{
    std::vector<book2lab::Snapshot> live;
    if (!read_media(media, live))
        fail("RESET_TOPOLOGY");
    for (const book2lab::Effect &e : book2lab::contract_link_resets(contract, live))
        if (!set_link_effect(media, live, e))
            fail("RESET_LINKS");
    std::vector<book2lab::Snapshot> after;
    if (!read_media(media, after) || !book2lab::match_contract_graph(contract, after).ok)
        fail("RESET_GRAPH");
    for (const auto &t : after) {
        const std::string role = book2lab::role_for_driver(t.info.driver);
        if ((role != "cio2" && role != "imgu") ||
            !book2lab::compare_graph(r, role == "cio2" ? book2lab::Role::Cio2 : book2lab::Role::Imgu, t, {}).ok)
            fail("RESET_GRAPH");
    }
}

constexpr const char *kDevNull = "/dev/null";

void add_dev_null_rule(std::vector<device_rule> &rules)
{
    // The launcher gives the helper /dev/null as descriptors 0 and 1 (spawn.rs): the group admits it too.
    struct stat null {};
    if (stat(kDevNull, &null) != 0 || !S_ISCHR(null.st_mode))
        fail("DEV_NULL");
    rules.push_back({major(null.st_rdev), minor(null.st_rdev),
                     static_cast<short>(BPF_DEVCG_ACC_READ | BPF_DEVCG_ACC_WRITE)});
}

// An RGB case: reserve, bind the launches, set VBLANK, arm the faults, then launch and classify each.
void run_rgb_case(const RgbCase &c, const std::vector<MediaNode> &media, const std::vector<book2lab::Snapshot> &tops)
{
    std::string text;
    if (!read_file(kContractPath, text))
        fail("CONTRACT");
    std::optional<book2lab::Reservation> contract = book2lab::parse_contract(text);
    if (!contract || !book2lab::check_front(*contract).ok || !book2lab::match_contract_graph(*contract, tops).ok)
        fail("CONTRACT");
    book2lab::Reservation r = *contract;
    auto remove_one_effect = [&](auto pred) {
        size_t removed = 0;
        for (auto it = r.effects.begin(); it != r.effects.end();) {
            if (pred(*it)) {
                it = r.effects.erase(it);
                removed++;
            } else {
                ++it;
            }
        }
        if (removed != 1)
            fail("CASE_MUTATION");
    };
    const std::string cname(c.name);
    if (cname == "rgb-cfg-unlisted-link") {
        remove_one_effect([](const book2lab::Effect &e) {
            return e.phase == book2lab::Phase::Configure && e.kind == book2lab::Effect::Kind::Link &&
                   e.entity == "ipu3-imgu_1_input";
        });
    } else if (cname == "rgb-alloc-refused") {
        remove_one_effect([](const book2lab::Effect &e) {
            return e.phase == book2lab::Phase::Start && e.kind == book2lab::Effect::Kind::Reqbufs &&
                   e.entity == "ipu3-imgu_1_parameters" && e.count == 4;
        });
    } else if (cname == "rgb-start-teardown-refused") {
        remove_one_effect([](const book2lab::Effect &e) {
            return e.phase == book2lab::Phase::Start && e.kind == book2lab::Effect::Kind::StreamOff &&
                   e.entity == "ipu3-imgu_1_output";
        });
    } else if (cname == "rgb-ctrl-unlisted") {
        remove_one_effect([](const book2lab::Effect &e) {
            return e.phase == book2lab::Phase::Start && e.kind == book2lab::Effect::Kind::Ctrl &&
                   e.entity == "ov5693_2-0036" &&
                   e.controls == std::vector<std::pair<uint32_t, int64_t>> {{V4L2_CID_EXPOSURE, 0}};
        });
    }
    if (!bind_reservation(r, media, tops))
        fail("RESERVATION");
    if (mkdir(kReservationDir, 0755) != 0 && errno != EEXIST)
        fail("JOURNAL");
    std::map<uint32_t, std::pair<book2lab::BoundPath, book2lab::BoundPath>> bindings;
    if (!book2lab::make_launch_bindings(kJournal, c.launches, kWorkerId, &bindings).ok)
        fail("JOURNAL");
    r.helper_bindings = bindings;
    event("VBLANK " + set_front_vblank(r));
    if (!write_reservation(r))
        fail("RESERVATION_WRITE");
    event("RESERVED");
    for (const auto &fault : c.faults) {
        if (!write_file(std::string(kDebug) + "/control", "fault " + fault + "\n"))
            fail("FAULT_ARM");
        event("FAULT_ARMED " + fault);
    }
    std::vector<std::string> paths;
    for (const auto &node : r.nodes)
        paths.push_back(node.path);
    std::vector<device_rule> rules;
    if (!grant(paths, rules))
        fail("GRANT");
    add_dev_null_rule(rules);
    if (!make_group(kWorkerGroup, rules))
        fail("GRANT");
    // The last supervisor record before the first launch: proof the observer logs in this boot.
    if (!write_file(std::string(kDebug) + "/control", "canary\n"))
        fail("CONTROL_CANARY");
    std::vector<int> prior_launchers;
    for (const auto &[n, pair] : bindings) {
        uint64_t seq_after = 0;
        if (n > 1) {
            reset_front_links(*contract, r, media);
            std::string cur_effects;
            if (!read_file(std::string(kDebug) + "/effects", cur_effects))
                fail("RESET_EFFECTS");
            size_t lines = static_cast<size_t>(std::count(cur_effects.begin(), cur_effects.end(), '\n'));
            if (lines == 0)
                fail("RESET_EFFECTS");
            seq_after = static_cast<uint64_t>(lines - 1);
        }
        run_launch(c, r, media, n, pair.first, pair.second, seq_after, prior_launchers);
        prior_launchers.push_back(g_launchers.back());
    }
}

// Step 1 lab fact probe: send a listed link change on an O_RDONLY media descriptor under GuardCore
// when the device cgroup and mode 0400 deny O_RDWR. Outside the 63-case proof table.
void probe_ro_media_link(const std::vector<MediaNode> &media, const std::vector<book2lab::Snapshot> &tops)
{
    std::string text;
    if (!read_file(kContractPath, text))
        fail("CONTRACT");
    std::optional<book2lab::Reservation> contract = book2lab::parse_contract(text);
    if (!contract || !book2lab::check_front(*contract).ok || !book2lab::match_contract_graph(*contract, tops).ok)
        fail("CONTRACT");
    book2lab::Reservation r = *contract;
    if (!bind_reservation(r, media, tops))
        fail("RESERVATION");
    if (!write_reservation(r))
        fail("RESERVATION_WRITE");
    event("RESERVED");
    std::vector<device_rule> ro_rules;
    for (const auto &n : r.nodes) {
        if (!n.media)
            continue;
        struct stat st {};
        if (stat(n.path.c_str(), &st) != 0 || !S_ISCHR(st.st_mode) ||
            chown(n.path.c_str(), kWorkerId, kWorkerId) != 0 || chmod(n.path.c_str(), 0400) != 0)
            fail("GRANT");
        ro_rules.push_back({major(st.st_rdev), minor(st.st_rdev), static_cast<short>(BPF_DEVCG_ACC_READ)});
    }
    if (ro_rules.size() != 2 || !make_group(kWorkerGroup, ro_rules))
        fail("GRANT");
    if (!write_file(std::string(kDebug) + "/control", "canary\n"))
        fail("CONTROL_CANARY");
    int verdict[2], report_pipe[2];
    if (pipe2(verdict, O_CLOEXEC) != 0 || pipe2(report_pipe, O_CLOEXEC) != 0)
        fail("LAUNCH");
    std::vector<sock_filter> filter = worker_filter(book2lab::kDiscoveryRequests);
    if (filter.empty())
        fail("LAUNCH");
    pid_t pid = fork();
    if (pid < 0)
        fail("LAUNCH");
    if (pid == 0) {
        const int sources[2] = {verdict[1], report_pipe[1]};
        int high[2];
        for (int i = 0; i < 2; i++)
            if ((high[i] = fcntl(sources[i], F_DUPFD_CLOEXEC, 100 + i)) < 0)
                _exit(20);
        if (lab_detach_console() != 0 || !lab_console_withheld() ||
            dup2(high[0], book2lab::GuardCore::kDescriptor) != book2lab::GuardCore::kDescriptor ||
            dup2(high[1], 5) != 5)
            _exit(21);
        close(4);
        if (enter_group(kWorkerGroup, getpid()) != 0 || syscall(SYS_close_range, 6U, ~0U, 0U) != 0 ||
            setgroups(0, nullptr) != 0 || setresgid(kWorkerId, kWorkerId, kWorkerId) != 0 ||
            setresuid(kWorkerId, kWorkerId, kWorkerId) != 0 || prctl(PR_SET_NO_NEW_PRIVS, 1, 0, 0, 0) != 0)
            _exit(22);
        sock_fprog prog = {static_cast<unsigned short>(filter.size()), filter.data()};
        if (prctl(PR_SET_SECCOMP, SECCOMP_MODE_FILTER, &prog) != 0)
            _exit(23);
        std::string res_text;
        if (!read_file("/run/book2-lab/reservation", res_text))
            _exit(30);
        std::optional<book2lab::Reservation> parsed = book2lab::parse_reservation(res_text);
        const char *envp[] = {"LC_ALL=C", nullptr};
        book2lab::GuardCore core(parsed, envp, book2lab::GuardCore::kDescriptor);
        if (!core.reservation() || !core.latch().empty())
            _exit(31);
        const book2lab::Node *cio2_node = nullptr, *imgu_node = nullptr;
        for (const auto &n : core.reservation()->nodes) {
            if (!n.media)
                continue;
            if (n.role == "cio2")
                cio2_node = &n;
            else if (n.role == "imgu")
                imgu_node = &n;
        }
        if (!cio2_node || !imgu_node)
            _exit(32);
        errno = 0;
        int rw = open(cio2_node->path.c_str(), O_RDWR | O_CLOEXEC);
        const int rdwr_errno = rw < 0 ? errno : 0;
        if (rw >= 0)
            close(rw);
        auto open_ro = [&](const book2lab::Node &n) -> int {
            ino_t before = 0, after = 0;
            if (!kernfs_inode(n.major, n.minor, before) || before != n.inode)
                return -1;
            int fd = open(n.path.c_str(), O_RDONLY | O_CLOEXEC);
            if (fd < 0)
                return -1;
            struct stat st {};
            if (fstat(fd, &st) != 0 || !S_ISCHR(st.st_mode) || st.st_rdev != makedev(n.major, n.minor) ||
                !kernfs_inode(n.major, n.minor, after) || after != n.inode) {
                close(fd);
                return -1;
            }
            return fd;
        };
        const int cio2_fd = open_ro(*cio2_node), imgu_fd = open_ro(*imgu_node);
        if (cio2_fd < 0 || imgu_fd < 0)
            _exit(33);
        const auto present = book2lab::list_media_devices("/sys/bus/media/devices");
        book2lab::Snapshot cio2_snap, imgu_snap;
        if (!present || !book2lab::check_media_set(*core.reservation(), *present).ok ||
            !book2lab::check_front(*core.reservation()).ok ||
            book2lab::read_snapshot(cio2_fd, &cio2_snap) != 0 ||
            !book2lab::compare_graph(*core.reservation(), book2lab::Role::Cio2, cio2_snap, core.ledger()).ok ||
            book2lab::read_snapshot(imgu_fd, &imgu_snap) != 0 ||
            !book2lab::compare_graph(*core.reservation(), book2lab::Role::Imgu, imgu_snap, core.ledger()).ok)
            _exit(34);
        core.discovered();
        auto recheck = [&]() -> book2lab::Verdict {
            const auto devs = book2lab::list_media_devices("/sys/bus/media/devices");
            if (!devs)
                return {false, "media-set"};
            book2lab::Verdict v = book2lab::check_media_set(*core.reservation(), *devs);
            if (!v.ok)
                return v;
            book2lab::Snapshot cs, is;
            if (book2lab::read_snapshot(cio2_fd, &cs) != 0)
                return {false, "snapshot"};
            v = book2lab::compare_graph(*core.reservation(), book2lab::Role::Cio2, cs, core.ledger());
            if (!v.ok)
                return v;
            if (book2lab::read_snapshot(imgu_fd, &is) != 0)
                return {false, "snapshot"};
            v = book2lab::compare_graph(*core.reservation(), book2lab::Role::Imgu, is, core.ledger());
            if (!v.ok)
                return v;
            for (const auto &n : core.reservation()->nodes) {
                ino_t ino = 0;
                if (!kernfs_inode(n.major, n.minor, ino) || ino != n.inode)
                    return {false, "identity"};
            }
            return {};
        };
        uint32_t src = 0, dst = 0;
        for (const auto &e : cio2_snap.entities) {
            if (std::strcmp(e.name, "ov5693 2-0036") == 0)
                src = e.id;
            else if (std::strcmp(e.name, "ipu3-csi2 0") == 0)
                dst = e.id;
        }
        const media_v2_pad *src_pad = nullptr, *dst_pad = nullptr;
        for (const auto &l : cio2_snap.links) {
            if ((l.flags & MEDIA_LNK_FL_LINK_TYPE) != MEDIA_LNK_FL_DATA_LINK)
                continue;
            const media_v2_pad *a = nullptr, *b = nullptr;
            for (const auto &p : cio2_snap.pads) {
                if (p.id == l.source_id)
                    a = &p;
                if (p.id == l.sink_id)
                    b = &p;
            }
            if (a && b && a->entity_id == src && b->entity_id == dst) {
                src_pad = a;
                dst_pad = b;
                break;
            }
        }
        if (!src || !dst || !src_pad || !dst_pad)
            _exit(35);
        media_link_desc desc {};
        desc.source = {src, static_cast<uint16_t>(src_pad->index), MEDIA_PAD_FL_SOURCE, {}};
        desc.sink = {dst, static_cast<uint16_t>(dst_pad->index), MEDIA_PAD_FL_SINK, {}};
        desc.flags = MEDIA_LNK_FL_ENABLED;
        auto link_fn = [&]() -> std::optional<book2lab::Effect> {
            book2lab::Effect e;
            e.kind = book2lab::Effect::Kind::Link;
            e.role = "cio2";
            e.entity = "ov5693_2-0036";
            e.pad = src_pad->index;
            e.sink = "ipu3-csi2_0";
            e.sink_pad = dst_pad->index;
            e.flags = MEDIA_LNK_FL_ENABLED;
            return e;
        };
        const int admit = core.admit_media_request(MEDIA_IOC_SETUP_LINK, link_fn, recheck);
        int ioctl_rc = -1;
        if (admit == 0) {
            errno = 0;
            const int r_ioctl = ioctl(cio2_fd, MEDIA_IOC_SETUP_LINK, &desc);
            ioctl_rc = r_ioctl == 0 ? 0 : -errno;
            core.settle(ioctl_rc, recheck);
        }
        book2lab::Snapshot after;
        int link_enabled = 0;
        if (book2lab::read_snapshot(cio2_fd, &after) == 0) {
            for (const auto &l : after.links) {
                if ((l.flags & MEDIA_LNK_FL_LINK_TYPE) == MEDIA_LNK_FL_DATA_LINK &&
                    l.source_id == src_pad->id && l.sink_id == dst_pad->id) {
                    link_enabled = (l.flags & MEDIA_LNK_FL_ENABLED) != 0 ? 1 : 0;
                    break;
                }
            }
        }
        std::string latch_tok = core.latch().empty() ? "none" : book2lab::sanitize_verdict(core.latch());
        std::replace(latch_tok.begin(), latch_tok.end(), ' ', '_');
        const std::string line = "RO_LINK rdwr_errno=" + std::to_string(rdwr_errno) +
                                 " ro_open=ok guard_admit=" + std::to_string(admit) +
                                 " ioctl_rc=" + std::to_string(ioctl_rc) +
                                 " guard_latch=" + latch_tok +
                                 " link_enabled=" + std::to_string(link_enabled) + "\n";
        const bool wrote = write(5, line.data(), line.size()) == static_cast<ssize_t>(line.size());
        close(cio2_fd);
        close(imgu_fd);
        _exit(wrote ? 0 : 36);
    }
    close(verdict[1]);
    close(report_pipe[1]);
    g_worker = pid;
    std::string line;
    if (!read_line(report_pipe[0], line, 10000))
        worker_fail("NO_WORKER_REPORT");
    const std::string verdict_str = read_verdict(verdict[0]);
    close(verdict[0]);
    close(report_pipe[0]);
    int wstatus = 0;
    if (waitpid(pid, &wstatus, 0) != pid)
        worker_fail("WORKER_EXIT_TIMEOUT");
    event(line);
    event("GUARD " + verdict_str);
    event("WORKER_EXITED " + (WIFEXITED(wstatus) ? std::to_string(WEXITSTATUS(wstatus)) :
                              "signal=" + std::to_string(WTERMSIG(wstatus))));
}

// Stage C full-operation harness (/lab/capture-worker + /lab/rgb-helper).
constexpr const char *kCaptureWorkerPath = "/lab/capture-worker";
constexpr const char *kAttemptDir = "/run/book2-lab/attempt";
constexpr const char *kOpWorkerLog = "/tmp/op-worker.log";
constexpr const char *kIrSensor = "ov7251_4-0060";
constexpr const char *kIrSensorDevName = "ov7251 4-0060";

std::string sha256_hex_sv(std::string_view data)
{
    const auto digest =
        book2lab::rgb::sha256(std::span<const uint8_t>(reinterpret_cast<const uint8_t *>(data.data()), data.size()));
    static const char kHex[] = "0123456789abcdef";
    std::string out;
    out.reserve(64);
    for (uint8_t b : digest) {
        out.push_back(kHex[b >> 4]);
        out.push_back(kHex[b & 0xf]);
    }
    return out;
}

struct OpticsState {
    std::string emitter, detector, cutoff, no_seq;
    int calibrated = -1, strobe = -1;
    uint64_t seq = 0;
};

bool parse_optics(const std::string &raw, OpticsState &out)
{
    if (raw.empty() || raw.back() != '\n')
        return false;
    std::string line = raw;
    line.pop_back();
    const size_t seq_pos = line.rfind(" seq ");
    if (seq_pos == std::string::npos || line.find('\n') != std::string::npos)
        return false;
    char em[16] {}, det[16] {}, cut[16] {};
    unsigned long long seq = 0;
    int cal = -1, st = -1;
    if (std::sscanf(line.c_str(), "emitter %15s detector %15s calibrated %d cutoff %15s strobe %d seq %llu", em, det,
                    &cal, cut, &st, &seq) != 6)
        return false;
    out.emitter = em;
    out.detector = det;
    out.calibrated = cal;
    out.cutoff = cut;
    out.strobe = st;
    out.seq = seq;
    out.no_seq = line.substr(0, seq_pos);
    return true;
}

struct PortRow {
    int port = -1;
    std::string sensor;
    int receiver = -1;
    int backend = -1;
};

bool parse_ports_table(const std::string &raw, std::vector<PortRow> &rows)
{
    rows.clear();
    size_t pos = 0;
    while (pos < raw.size()) {
        size_t end = raw.find('\n', pos);
        if (end == std::string::npos)
            return false;
        const std::string line = raw.substr(pos, end - pos);
        pos = end + 1;
        PortRow row;
        char sens[32] {};
        if (std::sscanf(line.c_str(), "%d sensor=%31s receiver=%d backend=%d", &row.port, sens, &row.receiver,
                        &row.backend) != 4)
            return false;
        row.sensor = sens;
        rows.push_back(std::move(row));
    }
    return rows.size() == 4;
}

bool all_ports_idle(const std::vector<PortRow> &rows)
{
    if (rows.size() != 4)
        return false;
    for (const auto &r : rows)
        if (r.sensor == "streaming" || r.receiver != 0 || r.backend != 0)
            return false;
    return true;
}

bool parse_effects_rows(const std::string &log, uint64_t &dropped,
                        std::vector<std::pair<uint64_t, std::string>> &rows)
{
    rows.clear();
    dropped = UINT64_MAX;
    size_t pos = 0;
    while (pos < log.size()) {
        size_t end = log.find('\n', pos);
        if (end == std::string::npos)
            end = log.size();
        const std::string line = log.substr(pos, end - pos);
        pos = end + 1;
        if (line.empty())
            continue;
        if (line.rfind("dropped ", 0) == 0) {
            unsigned long long value = 0;
            if (std::sscanf(line.c_str() + 8, "%llu", &value) != 1)
                return false;
            dropped = static_cast<uint64_t>(value);
            continue;
        }
        unsigned long long seq = 0;
        unsigned inst = 0;
        int tgid = 0, used = 0;
        if (std::sscanf(line.c_str(), "%llu %u %d %n", &seq, &inst, &tgid, &used) != 3 || used <= 0)
            return false;
        rows.emplace_back(seq, line.substr(static_cast<size_t>(used)));
    }
    return dropped != UINT64_MAX;
}

bool parse_open_counts(const std::string &raw, bool &all_zero, std::string &nonzero_csv)
{
    std::vector<std::string> nz;
    all_zero = true;
    size_t pos = 0;
    while (pos < raw.size()) {
        size_t end = raw.find('\n', pos);
        if (end == std::string::npos)
            end = raw.size();
        const std::string line = raw.substr(pos, end - pos);
        pos = end + 1;
        if (line.empty())
            continue;
        unsigned inst = 0;
        char entity[64] {};
        int count = -1;
        if (std::sscanf(line.c_str(), "%u %63s %d", &inst, entity, &count) != 3 || count < 0)
            return false;
        if (count != 0) {
            all_zero = false;
            nz.push_back(std::string(entity) + "=" + std::to_string(count));
        }
    }
    std::sort(nz.begin(), nz.end());
    nonzero_csv.clear();
    for (const auto &s : nz) {
        if (!nonzero_csv.empty())
            nonzero_csv += ",";
        nonzero_csv += s;
    }
    if (nonzero_csv.empty())
        nonzero_csv = "none";
    return true;
}

bool dir_is_empty(const std::string &path)
{
    DIR *dir = opendir(path.c_str());
    if (!dir)
        return false;
    bool empty = true;
    while (dirent *ent = readdir(dir)) {
        if (std::strcmp(ent->d_name, ".") != 0 && std::strcmp(ent->d_name, "..") != 0) {
            empty = false;
            break;
        }
    }
    closedir(dir);
    return empty;
}

void add_state_link(book2lab::Reservation &r, uint8_t ord, const char *role, const char *src, uint32_t src_pad,
                    const char *dst, uint32_t dst_pad, uint32_t flags)
{
    book2lab::State s;
    s.ordinal = ord;
    s.kind = book2lab::State::Kind::Link;
    s.role = role;
    s.source = src;
    s.source_pad = src_pad;
    s.sink = dst;
    s.sink_pad = dst_pad;
    s.flags = flags;
    r.states.push_back(std::move(s));
}

void add_front_links_state(book2lab::Reservation &r, uint8_t ord)
{
    add_state_link(r, ord, "cio2", "ov5693_2-0036", 0, "ipu3-csi2_0", 0, 0x1);
    add_state_link(r, ord, "imgu", "ipu3-imgu_1_input", 0, "ipu3-imgu_1", 0, 0x1);
    add_state_link(r, ord, "imgu", "ipu3-imgu_1", 3, "ipu3-imgu_1_viewfinder", 0, 0x1);
    add_state_link(r, ord, "imgu", "ipu3-imgu_1_parameters", 0, "ipu3-imgu_1", 1, 0x1);
    add_state_link(r, ord, "imgu", "ipu3-imgu_1", 4, "ipu3-imgu_1_3a_stat", 0, 0x1);
}

void add_ir_fmt_state(book2lab::Reservation &r, uint8_t ord)
{
    book2lab::State s;
    s.ordinal = ord;
    s.kind = book2lab::State::Kind::Format;
    s.entity = kIrSensor;
    s.pad = 0;
    s.code = 0x200a;
    s.width = 640;
    s.height = 480;
    r.states.push_back(std::move(s));
}

book2lab::Reservation build_op_reservation(const OpCase &c, const std::vector<MediaNode> &media,
                                           const std::vector<book2lab::Snapshot> &tops)
{
    std::string text;
    if (!read_file(kContractPath, text))
        fail("CONTRACT");
    std::optional<book2lab::Reservation> contract = book2lab::parse_contract(text);
    if (!contract || !book2lab::check_front(*contract).ok || !book2lab::match_contract_graph(*contract, tops).ok)
        fail("CONTRACT");
    book2lab::Reservation r = *contract;
    r.ir = book2lab::IrRoute {kIrSensor, "ipu3-csi2_1", "ipu3-cio2_1", 0x200a};
    r.grants.push_back(kIrSensor);
    r.grants.push_back("ipu3-csi2_1");
    r.grants.push_back("ipu3-cio2_1");
    if (!bind_reservation(r, media, tops))
        fail("RESERVATION");
    std::vector<uint32_t> rgb_ordinals;
    if (std::string(c.route) == "ir-rgb-ir") {
        add_ir_fmt_state(r, 1);
        add_front_links_state(r, 2);
        add_front_links_state(r, 3);
        add_ir_fmt_state(r, 3);
        rgb_ordinals = {2};
    } else {
        add_front_links_state(r, 1);
        add_front_links_state(r, 2);
        add_ir_fmt_state(r, 2);
        add_front_links_state(r, 3);
        rgb_ordinals = {1, 3};
    }
    if (mkdir(kReservationDir, 0755) != 0 && errno != EEXIST)
        fail("JOURNAL");
    std::map<uint32_t, std::pair<book2lab::BoundPath, book2lab::BoundPath>> bindings;
    if (!book2lab::make_phase_bindings(kJournal, rgb_ordinals, kWorkerId, &bindings).ok)
        fail("JOURNAL");
    r.helper_bindings = bindings;
    event("VBLANK " + set_front_vblank(r));
    if (!write_reservation(r))
        fail("RESERVATION_WRITE");
    event("RESERVED");
    return r;
}

void prearm_idle_strobe(const book2lab::Reservation &r)
{
    const book2lab::Node *sensor = nullptr;
    for (const auto &n : r.nodes)
        if (!n.media && n.entity == kIrSensor)
            sensor = &n;
    if (!sensor)
        fail("PREARM_NODE");
    const std::vector<device_rule> rules = {{sensor->major, sensor->minor,
                                             static_cast<short>(BPF_DEVCG_ACC_READ | BPF_DEVCG_ACC_WRITE)}};
    if (!make_group(kSensorGroup, rules) || enter_group(kSensorGroup, getpid()) != 0)
        fail("PREARM_GROUP");
    MediaNode node;
    node.path = sensor->path;
    node.major = sensor->major;
    node.minor = sensor->minor;
    node.inode = static_cast<ino_t>(sensor->inode);
    const int fd = open_bracketed(node, O_RDWR);
    v4l2_control set_ctrl {V4L2_CID_FLASH_STROBE_OE, 1};
    v4l2_control get_ctrl {V4L2_CID_FLASH_STROBE_OE, 0};
    const bool ok = fd >= 0 && ioctl(fd, VIDIOC_S_CTRL, &set_ctrl) == 0 &&
                    ioctl(fd, VIDIOC_G_CTRL, &get_ctrl) == 0 && get_ctrl.value == 1;
    if (fd >= 0)
        close(fd);
    if (enter_group(QUARANTINE, getpid()) != 0 || !ok)
        fail("PREARM_STROBE");
    event("STROBE_PREARMED 1");
}

void run_op_worker_probe(const book2lab::Reservation &r)
{
    const std::vector<DevNode> v4l2 = sysfs_v4l2();
    auto dev_path = [&](const char *name) {
        for (const auto &d : v4l2)
            if (d.name == name)
                return d.path;
        fail("PROBE_NODES");
    };
    const std::string front_sensor = dev_path("ov5693 2-0036");
    const std::string ir_sensor = dev_path(kIrSensorDevName);
    const std::string ir_csi2 = dev_path("ipu3-csi2 1");
    const std::string ir_video = dev_path("ipu3-cio2 1");
    const std::string rear_sensor = dev_path("ov8865 3-0010");
    const std::string ungranted_cio2 = dev_path("ipu3-cio2 2");
    const std::string ungranted_imgu = dev_path("ipu3-imgu 0");

    clear_audit();
    // Child 1: worker cgroup + worker_op_filter() as uid 0 so DAC never masks cgroup EPERM.
    int p1[2];
    if (pipe2(p1, O_CLOEXEC) != 0)
        fail("PROBE_PIPE");
    std::vector<sock_filter> w_filter = book2lab::rgb::worker_op_filter();
    if (w_filter.empty())
        fail("PROBE_FILTER");
    const pid_t pid1 = fork();
    if (pid1 < 0)
        fail("PROBE_FORK");
    if (pid1 == 0) {
        const std::string targets[7] = {front_sensor, ir_sensor, ir_video, kDevNull,
                                        rear_sensor, ungranted_cio2, ungranted_imgu};
        char out[8] = "???????";
        if (lab_detach_console() != 0 || !lab_console_withheld() || enter_group(kWorkerGroup, getpid()) != 0 ||
            prctl(PR_SET_NO_NEW_PRIVS, 1, 0, 0, 0) != 0)
            _exit(40);
        sock_fprog prog = {static_cast<unsigned short>(w_filter.size()), w_filter.data()};
        if (prctl(PR_SET_SECCOMP, SECCOMP_MODE_FILTER, &prog) != 0)
            _exit(41);
        for (int i = 0; i < 7; i++) {
            errno = 0;
            const int fd = open(targets[i].c_str(), O_RDWR | O_CLOEXEC);
            out[i] = fd >= 0 ? 'o' : errno == EPERM ? 'd' : errno == EACCES ? 'a' : 'e';
            if (fd >= 0)
                close(fd);
        }
        _exit(write(p1[1], out, 7) == 7 ? 0 : 42);
    }
    close(p1[1]);
    g_op_workers.push_back(pid1);
    g_worker = pid1;
    char w_res[8] {};
    int status1 = 0;
    const bool ok1 = read(p1[0], w_res, 7) == 7 && waitpid(pid1, &status1, 0) == pid1 &&
                     WIFEXITED(status1) && WEXITSTATUS(status1) == 0;
    close(p1[0]);
    if (!ok1)
        fail("OP_PROBE_WORKER");
    event(std::string("OP_PROBE_WORKER ") + w_res);
    if (std::string(w_res) != "ooooddd")
        fail("OP_PROBE_WORKER_RESULT");

    // Child 2: helper sandbox (uid 65532 + helper_filter() + front-only Landlock).
    int p2[2];
    if (pipe2(p2, O_CLOEXEC) != 0)
        fail("PROBE_PIPE");
    const uint32_t first_rgb = r.helper_bindings.begin()->first;
    const pid_t pid2 = fork();
    if (pid2 < 0)
        fail("PROBE_FORK");
    if (pid2 == 0) {
        const std::string targets[5] = {front_sensor, ir_sensor, ir_csi2, ir_video, rear_sensor};
        char out[6] = "?????";
        if (lab_detach_console() != 0 || !lab_console_withheld() || enter_group(kWorkerGroup, getpid()) != 0 ||
            setgroups(0, nullptr) != 0 || setresgid(kWorkerId, kWorkerId, kWorkerId) != 0 ||
            setresuid(kWorkerId, kWorkerId, kWorkerId) != 0 || prctl(PR_SET_NO_NEW_PRIVS, 1, 0, 0, 0) != 0 ||
            book2lab::rgb::enter_sandbox(r, first_rgb) != 0)
            _exit(43);
        for (int i = 0; i < 5; i++) {
            errno = 0;
            const int fd = open(targets[i].c_str(), O_RDWR | O_CLOEXEC);
            out[i] = fd >= 0 ? 'o' : errno == EACCES ? 'a' : errno == EPERM ? 'd' : 'e';
            if (fd >= 0)
                close(fd);
        }
        _exit(write(p2[1], out, 5) == 5 ? 0 : 44);
    }
    close(p2[1]);
    g_helpers.push_back(pid2);
    char h_res[6] {};
    int status2 = 0;
    const bool ok2 = read(p2[0], h_res, 5) == 5 && waitpid(pid2, &status2, 0) == pid2 &&
                     WIFEXITED(status2) && WEXITSTATUS(status2) == 0;
    close(p2[0]);
    if (!ok2)
        fail("OP_PROBE_HELPER");
    event(std::string("OP_PROBE_HELPER ") + h_res);
    print_audit();
    const bool helper_ok = h_res[0] == 'o' && h_res[1] == 'a' && h_res[2] == 'a' && h_res[3] == 'a' &&
                           (h_res[4] == 'a' || h_res[4] == 'd');
    if (!helper_ok)
        fail("OP_PROBE_HELPER_RESULT");
    event("PROBE_PASS");
}

bool read_attempt_files(std::vector<std::string> &files)
{
    files.clear();
    DIR *dir = opendir(kAttemptDir);
    if (!dir)
        return false;
    while (dirent *ent = readdir(dir)) {
        if (std::strcmp(ent->d_name, ".") != 0 && std::strcmp(ent->d_name, "..") != 0)
            files.emplace_back(ent->d_name);
    }
    closedir(dir);
    std::sort(files.begin(), files.end());
    return true;
}

void emit_op_receipts(const std::vector<std::string> &files)
{
    for (const auto &name : files) {
        if (name.rfind("receipt.", 0) != 0)
            continue;
        std::string body;
        if (!read_file(std::string(kAttemptDir) + "/" + name, body))
            fail("OP_RECEIPT_READ");
        std::string ord_s = name.substr(8);
        std::string kind, outcome, armed, formats;
        int nframes = -1, prev_seq = -1, frame_rows = 0;
        size_t pos = 0;
        while (pos < body.size()) {
            size_t end = body.find('\n', pos);
            if (end == std::string::npos)
                end = body.size();
            const std::string line = body.substr(pos, end - pos);
            pos = end + 1;
            if (line.rfind("phase ", 0) == 0) {
                char k[16] {};
                int ord = 0;
                if (std::sscanf(line.c_str(), "phase %d %15s", &ord, k) != 2)
                    fail("OP_RECEIPT_PARSE");
                kind = k;
            } else if (line.rfind("outcome ", 0) == 0) {
                outcome = line.substr(8);
            } else if (line.rfind("frames ", 0) == 0) {
                nframes = std::atoi(line.c_str() + 7);
            } else if (line.rfind("armed ", 0) == 0) {
                armed = line.substr(6);
            } else if (line.rfind("formats ", 0) == 0) {
                formats = line.substr(8);
            } else if (line.rfind("frame ", 0) == 0) {
                unsigned seq = 0;
                unsigned long long ts = 0;
                char hex[72] {};
                if (std::sscanf(line.c_str(), "frame %u %llu %71s", &seq, &ts, hex) != 3 ||
                    std::strlen(hex) != 64 ||
                    static_cast<int>(seq) <= prev_seq)
                    fail("OP_RECEIPT_FRAME");
                prev_seq = static_cast<int>(seq);
                frame_rows++;
            }
        }
        if (kind.empty() || outcome.empty() || nframes < 0 || frame_rows != nframes)
            fail("OP_RECEIPT_INVALID");
        std::string summary = "OP_RECEIPT " + ord_s + " kind=" + kind + " outcome=" + outcome +
                              " frames=" + std::to_string(nframes);
        if (kind == "ir")
            summary += " armed=" + armed + " formats=" + formats;
        event(summary);
    }
}

void run_op_session(const OpCase &c, const book2lab::Reservation &r, const std::string &op_line, bool is_second)
{
    const std::string expected_digest = sha256_hex_sv(op_line);
    const std::string pfx = is_second ? "OP_WORKER2_" : "OP_";

    clear_audit();
    int to_w[2], from_w[2], input[2];
    if (pipe2(to_w, O_CLOEXEC) != 0 || pipe2(from_w, O_CLOEXEC) != 0 || pipe2(input, O_CLOEXEC) != 0)
        fail("OP_PIPE");
    const int log = open(kOpWorkerLog, O_WRONLY | O_CREAT | O_TRUNC | O_CLOEXEC, 0600);
    std::vector<sock_filter> filter = book2lab::rgb::worker_op_filter();
    if (log < 0 || filter.empty())
        fail("OP_LAUNCH");
    const pid_t pid = fork();
    if (pid < 0)
        fail("OP_FORK");
    if (pid == 0) {
        const int sources[5] = {input[0], log, log, to_w[0], from_w[1]};
        const int targets[5] = {0, 1, 2, 4, 5};
        int high[5];
        for (int i = 0; i < 5; i++)
            if ((high[i] = fcntl(sources[i], F_DUPFD_CLOEXEC, 100 + i)) < 0)
                _exit(20);
        for (int i = 0; i < 5; i++)
            if (dup2(high[i], targets[i]) != targets[i])
                _exit(21);
        close(3);
        if (enter_group(kWorkerGroup, getpid()) != 0 || syscall(SYS_close_range, 6U, ~0U, 0U) != 0 ||
            setgroups(0, nullptr) != 0 || setresgid(kWorkerId, kWorkerId, kWorkerId) != 0 ||
            setresuid(kWorkerId, kWorkerId, kWorkerId) != 0 || prctl(PR_SET_NO_NEW_PRIVS, 1, 0, 0, 0) != 0)
            _exit(22);
        sock_fprog prog = {static_cast<unsigned short>(filter.size()), filter.data()};
        if (prctl(PR_SET_SECCOMP, SECCOMP_MODE_FILTER, &prog) != 0)
            _exit(23);
        char prog_name[] = "capture-worker";
        char lc[] = "LC_ALL=C";
        char *argv[] = {prog_name, nullptr};
        char *envp[] = {lc, nullptr};
        execve(kCaptureWorkerPath, argv, envp);
        _exit(24);
    }
    for (int fd : {to_w[0], from_w[1], input[0], input[1], log})
        close(fd);
    const int w_wr = to_w[1], w_rd = from_w[0];
    if (is_second)
        g_op_workers2.push_back(pid);
    else
        g_op_workers.push_back(pid);
    g_worker = pid;

    auto reply_worker = [&](const std::string &msg, const char *err_tag, const std::string &ev = {}) {
        if (!ev.empty())
            event(ev);
        drain_console();
        if (!tell(w_wr, msg.c_str()))
            worker_fail(err_tag);
    };

    std::string line;
    if (!read_line(w_rd, line, 30000) || line != "ready")
        worker_fail("OP_NOT_READY");
    if (write(w_wr, (op_line + "\n").data(), op_line.size() + 1) != static_cast<ssize_t>(op_line.size() + 1))
        worker_fail("OP_SEND_OP");
    if (!read_line(w_rd, line, 15000) || line != "operation-accepted " + expected_digest)
        worker_fail("OP_DIGEST_OR_ACCEPT");
    auto snapshot_phase_baseline = [&]() -> uint64_t {
        std::string cur_effects;
        uint64_t dropped = 0;
        std::vector<std::pair<uint64_t, std::string>> rows;
        if (!read_file(std::string(kDebug) + "/effects", cur_effects) ||
            !parse_effects_rows(cur_effects, dropped, rows))
            worker_fail("OP_EFFECTS");
        return rows.empty() ? 0 : rows.back().first;
    };
    uint64_t phase_start_seq = snapshot_phase_baseline();
    reply_worker("go", "OP_SEND_GO", pfx + "ACCEPTED");
    int cur_ord = 0;
    bool cur_armed = false;
    bool terminated_by_hold = false;
    std::set<std::string> armed_tokens_seen;
    std::vector<int> non_helper_tgids;
    for (pid_t p : g_op_workers)
        non_helper_tgids.push_back(p);
    for (pid_t p : g_op_workers2)
        non_helper_tgids.push_back(p);
    for (pid_t p : g_helpers)
        non_helper_tgids.push_back(p);

    const std::string armed_str(c.armed);
    auto is_ord_armed = [&](int ord) -> bool {
        const std::string o = std::to_string(ord);
        return armed_str == o || armed_str.find(o + ",") != std::string::npos ||
               armed_str.find("," + o) != std::string::npos;
    };

    for (;;) {
        if (!read_line(w_rd, line, 120000))
            worker_fail("OP_PROTOCOL_TIMEOUT");
        if (line == "attempt-recorded") {
            event(pfx + "ATTEMPT_RECORDED");
        } else if (line.rfind("phase-begin ", 0) == 0) {
            int ord = 0;
            char kind[16] {};
            if (std::sscanf(line.c_str(), "phase-begin %d %15s", &ord, kind) != 2)
                worker_fail("OP_PHASE_BEGIN_PARSE");
            cur_ord = ord;
            cur_armed = is_ord_armed(ord);
            event("OP_PHASE_BEGIN " + std::to_string(ord) + " " + kind);
        } else if (line.rfind("arm-request ", 0) == 0) {
            int ord = 0;
            if (std::sscanf(line.c_str(), "arm-request %d", &ord) != 1)
                worker_fail("OP_ARM_REQ_PARSE");
            if (c.action == OpAction::WithholdClearance) {
                event("OP_CLEARANCE_WITHHELD " + std::to_string(ord));
            } else if (c.action == OpAction::DenyClearance) {
                reply_worker("deny " + std::to_string(ord) + " clearance-denied", "OP_SEND_DENY",
                             "OP_CLEARANCE_DENIED " + std::to_string(ord) + " clearance-denied");
            } else {
                std::string raw_opt;
                OpticsState opt;
                if (!read_file(std::string(kDebug) + "/model-optics", raw_opt) || !parse_optics(raw_opt, opt))
                    worker_fail("OP_OPTICS");
                if (opt.calibrated != 1) {
                    reply_worker("deny " + std::to_string(ord) + " detector-uncalibrated", "OP_SEND_DENY",
                                 "OP_CLEARANCE_DENIED " + std::to_string(ord) + " detector-uncalibrated");
                } else if (opt.emitter != "dark" || opt.cutoff != "released" || opt.strobe != 0) {
                    reply_worker("deny " + std::to_string(ord) + " optics-not-ready", "OP_SEND_DENY",
                                 "OP_CLEARANCE_DENIED " + std::to_string(ord) + " optics-not-ready");
                } else {
                    const std::string tok = nonce.substr(0, 14) + "0" + std::to_string(ord);
                    if (!armed_tokens_seen.insert(tok).second)
                        worker_fail("OP_DUPLICATE_CLEARANCE");
                    reply_worker("clear " + std::to_string(ord) + " " + tok, "OP_SEND_CLEAR",
                                 "OP_CLEARED " + std::to_string(ord) + " " + tok);
                }
            }
        } else if (line.rfind("arm-recorded ", 0) == 0) {
            int ord = 0;
            char hex[72] {};
            if (std::sscanf(line.c_str(), "arm-recorded %d %71s", &ord, hex) != 2 || std::strlen(hex) != 64)
                worker_fail("OP_ARM_REC_PARSE");
            std::string arm_bytes;
            if (!read_file(std::string(kAttemptDir) + "/arm." + std::to_string(ord), arm_bytes))
                worker_fail("OP_ARM_READ");
            const std::string want = sha256_hex_sv(arm_bytes);
            if (want != hex)
                worker_fail("OP_ARM_DIGEST_MISMATCH");
            event("OP_ARM_VERIFIED " + std::to_string(ord) + " " + want);
        } else if (line == "ports-query") {
            if (c.action == OpAction::PortsBusy || (c.action == OpAction::SecondLaunchAfterFault && !is_second)) {
                reply_worker("ports-busy cio2-0", "OP_SEND_PORTS", "OP_PORTS_BUSY cio2-0");
            } else {
                std::string raw_ports;
                std::vector<PortRow> rows;
                if (!read_file(std::string(kDebug) + "/ports", raw_ports) || !parse_ports_table(raw_ports, rows))
                    worker_fail("OP_PORTS_READ");
                int busy_port = -1;
                for (const auto &pr : rows) {
                    if (pr.port == 1)
                        continue; // IR port still streams until STREAMOFF after ports-idle.
                    if (pr.sensor == "streaming" || pr.receiver != 0 || pr.backend != 0) {
                        busy_port = pr.port;
                        break;
                    }
                }
                if (busy_port >= 0) {
                    const std::string port_name = "cio2-" + std::to_string(busy_port);
                    reply_worker("ports-busy " + port_name, "OP_SEND_PORTS", "OP_PORTS_BUSY " + port_name);
                } else {
                    reply_worker("ports-idle", "OP_SEND_PORTS", "OP_PORTS_IDLE");
                }
            }
        } else if (line.rfind("phase-end ", 0) == 0) {
            int ord = 0;
            char kind_buf[16] {}, out_buf[72] {};
            if (std::sscanf(line.c_str(), "phase-end %d %15s %71s", &ord, kind_buf, out_buf) != 3)
                worker_fail("OP_PHASE_END_PARSE");
            const std::string kind(kind_buf), outcome(out_buf);
            event("OP_PHASE_END " + std::to_string(ord) + " " + kind + " " + outcome);

            std::string cur_effects, raw_ports, raw_counts, raw_opt;
            uint64_t dropped = 0;
            std::vector<std::pair<uint64_t, std::string>> rows;
            std::vector<PortRow> port_rows;
            OpticsState opt;
            bool counts_zero = false;
            std::string counts_nz;
            if (!read_file(std::string(kDebug) + "/effects", cur_effects) ||
                !parse_effects_rows(cur_effects, dropped, rows) ||
                !read_file(std::string(kDebug) + "/ports", raw_ports) || !parse_ports_table(raw_ports, port_rows) ||
                !read_file(std::string(kDebug) + "/open_counts", raw_counts) ||
                !parse_open_counts(raw_counts, counts_zero, counts_nz) ||
                !read_file(std::string(kDebug) + "/model-optics", raw_opt) || !parse_optics(raw_opt, opt))
                worker_fail("OP_OBSERVER_READ");

            if (dropped != 0) {
                reply_worker("hold observer-dropped", "OP_SEND_HOLD", "OP_SUPERVISOR_HOLD observer-dropped");
                continue;
            }
            bool saw_halt_never = false, saw_rx_stuck = false, saw_short_frame = false;
            bool saw_lit = false, saw_det_on = false, saw_dark = false, saw_det_off = false;
            for (const auto &[seq, txt] : rows) {
                if (seq <= phase_start_seq)
                    continue;
                if (txt.find("fault dma-halt-never fired") != std::string::npos)
                    saw_halt_never = true;
                if (txt.find("fault receiver-disable-stuck fired") != std::string::npos)
                    saw_rx_stuck = true;
                if (txt.find("model-optics emitter lit") != std::string::npos)
                    saw_lit = true;
                if (txt.find("model-optics detector on") != std::string::npos)
                    saw_det_on = true;
                if (txt.find("model-optics emitter dark") != std::string::npos)
                    saw_dark = true;
                if (txt.find("model-optics detector off") != std::string::npos)
                    saw_det_off = true;
                unsigned fn = 0, slot = 0, nbytes = 0;
                if (std::sscanf(txt.c_str(), "dma 1 frame %u done slot %u bytes %u", &fn, &slot, &nbytes) == 3 &&
                    nbytes != 399360U)
                    saw_short_frame = true;
            }
            if (kind == "ir") {
                if (!all_ports_idle(port_rows) || saw_halt_never || saw_rx_stuck) {
                    reply_worker("hold stop-unconfirmed", "OP_SEND_HOLD", "OP_SUPERVISOR_HOLD stop-unconfirmed");
                    continue;
                }
                if (saw_short_frame) {
                    reply_worker("hold short-frame", "OP_SEND_HOLD", "OP_SUPERVISOR_HOLD short-frame");
                    continue;
                }
                if (cur_armed && ord == cur_ord && outcome == "done") {
                    if (!saw_lit || !saw_det_on || !saw_dark || !saw_det_off || opt.emitter != "dark" ||
                        opt.detector != "off" || opt.strobe != 0) {
                        reply_worker("hold optics-mismatch", "OP_SEND_HOLD", "OP_SUPERVISOR_HOLD optics-mismatch");
                        continue;
                    }
                }
                const bool post_buffers_outcome =
                    outcome == "done" || outcome == "refused-at-queue" || outcome == "refused-at-start" ||
                    outcome == "refused-at-clearance" || outcome == "refused-at-arm" ||
                    outcome == "refused-at-capture" || outcome == "refused-at-readback";
                const bool pre_stream_refusal =
                    outcome == "refused-at-topology" || outcome == "refused-at-bind" ||
                    outcome == "refused-at-control-preflight" || outcome == "refused-at-undo-record" ||
                    outcome == "refused-at-enable-link" || outcome == "refused-at-sensor-format" ||
                    outcome == "refused-at-receiver-format" || outcome == "refused-at-video-format" ||
                    outcome == "refused-at-buffers";
                const bool ir_handles_ok =
                    (post_buffers_outcome && counts_nz == "ipu3-cio2_1=1,ipu3-csi2_1=1,ov7251_4-0060=1") ||
                    (pre_stream_refusal && counts_zero);
                if (!ir_handles_ok) {
                    reply_worker("hold open-handles", "OP_SEND_HOLD", "OP_SUPERVISOR_HOLD open-handles");
                    continue;
                }
                if (c.action == OpAction::AddEntityBeforeConfirm1 && ord == 1) {
                    if (!write_file(std::string(kDebug) + "/control", "add-entity\n"))
                        worker_fail("CONTROL_ADD_ENTITY");
                    event("ENTITY_ADDED");
                }
                phase_start_seq = snapshot_phase_baseline();
                reply_worker("phase-confirmed " + std::to_string(ord), "OP_SEND_CONFIRM");
            } else if (kind == "rgb") {
                if (const auto ht =
                        book2lab::rgb_launch_helper_tgid(cur_effects, phase_start_seq, pid, non_helper_tgids)) {
                    g_helpers.push_back(*ht);
                    non_helper_tgids.push_back(*ht);
                }
                const auto it = r.helper_bindings.find(static_cast<uint32_t>(ord));
                if (it == r.helper_bindings.end())
                    worker_fail("OP_RGB_BINDING");
                struct stat vst {};
                const bool empty = dir_is_empty(it->second.first.path);
                const bool same = lstat(it->second.second.path.c_str(), &vst) == 0 && S_ISREG(vst.st_mode) &&
                                  vst.st_ino == it->second.second.inode &&
                                  vst.st_dev == makedev(it->second.second.major, it->second.second.minor);
                event("OP_RGB_BOUND " + std::to_string(ord) + " home=" + (empty ? "empty" : "nonempty") +
                      " verdict=" + (same ? "same" : "changed"));
                if (!empty || !same) {
                    reply_worker("hold bound-changed", "OP_SEND_HOLD", "OP_SUPERVISOR_HOLD bound-changed");
                    continue;
                }
                if (!counts_zero || !all_ports_idle(port_rows) || saw_halt_never || saw_rx_stuck) {
                    reply_worker("hold stop-unconfirmed", "OP_SEND_HOLD", "OP_SUPERVISOR_HOLD stop-unconfirmed");
                    continue;
                }
                if (c.action == OpAction::ArmLinkRestoreFail && ord == 3) {
                    if (!write_file(std::string(kDebug) + "/control", "fault link-restore-fail\n"))
                        worker_fail("FAULT_ARM");
                    event("FAULT_ARMED link-restore-fail");
                }
                phase_start_seq = snapshot_phase_baseline();
                reply_worker("phase-confirmed " + std::to_string(ord), "OP_SEND_CONFIRM");
            } else {
                worker_fail("OP_PHASE_KIND");
            }
        } else if (line == "graph-restored") {
            event("OP_GRAPH_RESTORED");
        } else if (line == "release-request") {
            std::string cur_effects, raw_ports, raw_counts, raw_opt;
            uint64_t dropped = 0;
            std::vector<std::pair<uint64_t, std::string>> rows;
            std::vector<PortRow> port_rows;
            OpticsState opt;
            bool counts_zero = false;
            std::string counts_nz;
            std::vector<MediaNode> cur_media;
            std::vector<book2lab::Snapshot> live_tops;
            const bool read_ok = read_file(std::string(kDebug) + "/effects", cur_effects) &&
                                 parse_effects_rows(cur_effects, dropped, rows) &&
                                 read_file(std::string(kDebug) + "/ports", raw_ports) &&
                                 parse_ports_table(raw_ports, port_rows) &&
                                 read_file(std::string(kDebug) + "/open_counts", raw_counts) &&
                                 parse_open_counts(raw_counts, counts_zero, counts_nz) &&
                                 read_file(std::string(kDebug) + "/model-optics", raw_opt) &&
                                 parse_optics(raw_opt, opt) && sysfs_media(cur_media) &&
                                 read_media(cur_media, live_tops);
            const bool clean = read_ok && dropped == 0 && counts_zero && all_ports_idle(port_rows) &&
                               opt.emitter == "dark" && opt.detector == "off" && opt.strobe == 0 &&
                               book2lab::match_contract_graph(r, live_tops).ok;
            if (!clean) {
                reply_worker("hold release-check-failed", "OP_SEND_HOLD",
                             "OP_SUPERVISOR_HOLD release-check-failed");
            } else {
                reply_worker("released", "OP_SEND_RELEASED", "OP_RELEASED");
            }
        } else if (line == "complete" || line.rfind("refused ", 0) == 0) {
            event(pfx + "END " + line);
            break;
        } else if (line.rfind("hold ", 0) == 0) {
            terminated_by_hold = true;
            event(pfx + "END " + line);
            std::string raw_opt;
            OpticsState opt;
            if (!read_file(std::string(kDebug) + "/model-optics", raw_opt) || !parse_optics(raw_opt, opt))
                worker_fail("OP_OPTICS");
            if (opt.emitter == "lit" || opt.strobe == 1) {
                if (!write_file(std::string(kDebug) + "/control", "cutoff engage\n"))
                    worker_fail("CUTOFF_ENGAGE");
                std::string after_raw;
                OpticsState after_opt;
                if (!read_file(std::string(kDebug) + "/model-optics", after_raw) || !parse_optics(after_raw, after_opt))
                    worker_fail("OP_OPTICS");
                event("OPTICS_AFTER_CUTOFF " + after_opt.no_seq);
                if (after_opt.cutoff == "engaged" && after_opt.emitter == "dark")
                    event("CUTOFF_ENGAGED");
                else
                    event("HOLD cutoff-missing");
            }
            int wstatus = 0;
            const bool alive = waitpid(pid, &wstatus, WNOHANG) == 0;
            event(pfx + (is_second ? "ALIVE " : "PARKED_ALIVE ") + (alive ? "1" : "0"));
            std::string raw_counts, counts_nz;
            bool counts_zero = false;
            if (!read_file(std::string(kDebug) + "/open_counts", raw_counts) ||
                !parse_open_counts(raw_counts, counts_zero, counts_nz))
                worker_fail("OP_OPEN_COUNTS");
            event((is_second ? "OP_WORKER2_OPEN_COUNTS " : "OPEN_COUNTS_PARKED ") + counts_nz);
            kill(pid, SIGKILL);
            waitpid(pid, &wstatus, 0);
            break;
        } else {
            worker_fail("OP_UNKNOWN_WORKER_LINE");
        }
    }
    close(w_wr);
    close(w_rd);
    if (!terminated_by_hold) {
        int wstatus = 0;
        const long deadline = now_ms() + 30000;
        pid_t done = 0;
        while ((done = waitpid(pid, &wstatus, WNOHANG)) == 0 && now_ms() < deadline)
            poll(nullptr, 0, 50);
        if (done != pid) {
            kill(pid, SIGKILL);
            waitpid(pid, &wstatus, 0);
            worker_fail("OP_WORKER_EXIT_TIMEOUT");
        }
        event(pfx + (is_second ? "EXITED " : "WORKER_EXITED ") +
              (WIFEXITED(wstatus) ? std::to_string(WEXITSTATUS(wstatus)) :
                                    "signal=" + std::to_string(WTERMSIG(wstatus))));
    }
    std::string log_text;
    if (read_file(kOpWorkerLog, log_text) && !log_text.empty()) {
        size_t pos = log_text.size() > 6000 ? log_text.size() - 6000 : 0;
        while (pos < log_text.size()) {
            size_t end = log_text.find('\n', pos);
            if (end == std::string::npos)
                end = log_text.size();
            event("WORKERLOG " + book2lab::escape_log_line(log_text.substr(pos, end - pos)));
            pos = end + 1;
        }
    }
    print_audit();
}

void run_op_case(const OpCase &c, const std::vector<MediaNode> &media, const std::vector<book2lab::Snapshot> &tops)
{
    const book2lab::Reservation r = build_op_reservation(c, media, tops);
    if (mkdir(kAttemptDir, 0700) != 0 || chown(kAttemptDir, kWorkerId, kWorkerId) != 0 ||
        chmod(kAttemptDir, 0700) != 0)
        fail("ATTEMPT_DIR");
    if (c.calibrate) {
        if (!write_file(std::string(kDebug) + "/control", "detector calibrate\n"))
            fail("CONTROL_CALIBRATE");
        event("DETECTOR_CALIBRATED");
    }
    if (c.action == OpAction::PrearmIdleStrobe)
        prearm_idle_strobe(r);
    for (const auto &fault : c.faults) {
        if (!write_file(std::string(kDebug) + "/control", "fault " + fault + "\n"))
            fail("FAULT_ARM");
        event("FAULT_ARMED " + fault);
    }
    std::vector<std::string> paths;
    for (const auto &node : r.nodes)
        paths.push_back(node.path);
    std::vector<device_rule> rules;
    if (!grant(paths, rules))
        fail("GRANT");
    add_dev_null_rule(rules);
    if (!make_group(kWorkerGroup, rules))
        fail("GRANT");
    if (!write_file(std::string(kDebug) + "/control", "canary\n"))
        fail("CONTROL_CANARY");
    if (c.action == OpAction::SandboxProbe) {
        run_op_worker_probe(r);
        return;
    }
    const std::string op_line = std::string("operation v1 route=") + c.route + " nonce=" + nonce +
                                " reservation=/run/book2-lab/reservation journal=/run/book2-lab/attempt"
                                " helper=/lab/rgb-helper armed=" + c.armed +
                                " rgb-mode=sim-1280x960 rgb-frames=16 rgb-deadline-ms=30000"
                                " ir-frames=8 ir-exposure=24 ir-gain=32"
                                " ir-first-frame-ms=3000 ir-frame-ms=" + std::to_string(c.ir_frame_ms) +
                                " clearance-ms=" + std::to_string(c.clearance_ms) +
                                " phase-confirm-ms=10000 ports-ms=5000 control-ms=10000 helper-uid=0";
    run_op_session(c, r, op_line, false);
    if (c.action == OpAction::SecondLaunchAfterFault || c.action == OpAction::SecondLaunchAfterComplete)
        run_op_session(c, r, op_line, true);
    std::vector<std::string> files;
    if (!read_attempt_files(files))
        fail("OP_ATTEMPT_LIST");
    std::string files_csv;
    for (const auto &f : files) {
        if (!files_csv.empty())
            files_csv += ",";
        files_csv += f;
    }
    event("OP_ATTEMPT_FILES " + (files_csv.empty() ? std::string("none") : files_csv));
    emit_op_receipts(files);
    g_worker = 0;
    observe_model();
}

} // namespace

int main()
{
    if (getpid() != 1 || geteuid() != 0)
        return EXIT_FAILURE;
    if (mount("proc", "/proc", "proc", MS_NOSUID | MS_NODEV | MS_NOEXEC, nullptr) != 0 || !read_scope()) {
        event("ERROR_SCOPE");
        poweroff();
    }
    event("PID1");
    /* Console keeps warnings and worse (WARN, KASAN, lockdep); info noise cannot split receipt lines. */
    klogctl(8, nullptr, 5);
    if (mount("sysfs", "/sys", "sysfs", MS_NOSUID | MS_NODEV | MS_NOEXEC, nullptr) != 0 ||
        mount("cgroup2", "/sys/fs/cgroup", "cgroup2", MS_NOSUID | MS_NODEV | MS_NOEXEC, nullptr) != 0 ||
        mount("tmpfs", "/run", "tmpfs", MS_NOSUID | MS_NODEV | MS_NOEXEC, "mode=0755") != 0 ||
        mount("tmpfs", "/tmp", "tmpfs", MS_NOSUID | MS_NODEV | MS_NOEXEC, "mode=0700") != 0 ||
        mount("debugfs", "/sys/kernel/debug", "debugfs", MS_NOSUID | MS_NODEV | MS_NOEXEC, "mode=0700") != 0)
        fail("MOUNT");
    debugfs_ready = true;
    if (!make_group(QUARANTINE, {}) || enter_group(QUARANTINE, getpid()) != 0)
        fail("QUARANTINE");
    event("DENY_ATTACHED");
    if (mount("devtmpfs", "/dev", "devtmpfs", MS_NOSUID | MS_NOEXEC, "mode=0755") != 0)
        fail("DEVTMPFS");
    std::vector<MediaNode> nodes;
    if (!sysfs_media(nodes))
        fail("MEDIA_LIST");
    if (nodes.size() != (lab_case == "imgu-fw-absent" ? 1U : 2U))
        fail("MEDIA_COUNT");
    errno = 0;
    int probe = open(nodes[0].path.c_str(), O_RDONLY | O_CLOEXEC);
    if (probe >= 0 || errno != EPERM)
        fail("PRE_INVENTORY_OPEN");
    event("PRE_INVENTORY_DENIED");
    event("INTENT_RECORDED");
    std::vector<book2lab::Snapshot> tops;
    if (!read_media(nodes, tops))
        fail("TOPOLOGY");
    if (lab_case == "imgu-fw-absent") {
        if (!find_role(nodes, tops, "cio2"))
            fail("NO_CIO2");
        event("IMGU_ABSENT");
    } else if (lab_case == "topology") {
        for (const auto &t : tops) {
            std::vector<std::string> records;
            if (!book2lab::graph_records(t, &records))
                fail("TOPOLOGY_RECORDS");
            for (const auto &r : records)
                event("TOPOLOGY " + r);
        }
        event("TOPOLOGY_READ");
    } else if (lab_case == "sim-controls") {
        sim_controls(nodes, tops);
    } else if (lab_case == "stock-baseline") {
        stock_baseline(nodes, tops);
    } else if (const StreamCase *c = stream_case(lab_case)) {
        run_stream_case(*c, nodes, tops);
    } else if (const RgbCase *rgb = rgb_case(lab_case)) {
        run_rgb_case(*rgb, nodes, tops);
    } else if (const OpCase *op = op_case(lab_case)) {
        run_op_case(*op, nodes, tops);
    } else if (lab_case == "ro-media-link") {
        probe_ro_media_link(nodes, tops);
    } else {
        lab_discovery(nodes, tops);
    }
    dump_effects(g_worker);
    poweroff();
}
