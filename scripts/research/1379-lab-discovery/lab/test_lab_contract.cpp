// SPDX-License-Identifier: GPL-3.0-or-later
// Host tests for the Book 2 lab contract, reservation and graph checks.
#include "lab_contract.h"

#include <algorithm>
#include <cerrno>
#include <cstdio>
#include <cstdlib>
#include <filesystem>
#include <functional>
#include <initializer_list>
#include <map>
#include <memory>
#include <optional>
#include <set>
#include <sstream>
#include <string>
#include <thread>
#include <utility>
#include <vector>

#include <dirent.h>
#include <fcntl.h>
#include <unistd.h>
#include <linux/videodev2.h>
#include <linux/v4l2-subdev.h>
#include <sys/sysmacros.h>
#include <sys/stat.h>

using namespace book2lab;

namespace {

int failures = 0;

#define CHECK(cond)                                                                  \
    do {                                                                             \
        if (!(cond)) {                                                               \
            std::fprintf(stderr, "%s:%d: CHECK failed: %s\n", __FILE__, __LINE__, #cond); \
            failures++;                                                              \
        }                                                                            \
    } while (0)

// A two-sensor CIO2 graph and a one-pipe ImgU graph, enough for every check.
const char *kContract = R"(BOOK2_LAB_CONTRACT_V1
# test graph
media cio2 ipu3-cio2 Intel_IPU3_CIO2
media imgu ipu3-imgu ipu3-imgu
entity cio2 ipu3-csi2_0 0x5002 must-connect-sink source
entity cio2 ipu3-csi2_1 0x5002 must-connect-sink source
entity cio2 ipu3-cio2_0 0x10001 must-connect-sink
entity cio2 ov5693_2-0036 0x20001 source
entity cio2 ov7251_4-0060 0x20001 source
entity imgu ipu3-imgu_0 0x4006 sink
node ipu3-csi2_0 subdev
node ipu3-cio2_0 video
node ov5693_2-0036 subdev
node ipu3-imgu_0 subdev
link cio2 ov5693_2-0036:0 ipu3-csi2_0:0 0x0
link cio2 ov7251_4-0060:0 ipu3-csi2_1:0 0x0
link cio2 ipu3-csi2_0:1 ipu3-cio2_0:0 0x3
front ov5693_2-0036 ipu3-csi2_0 ipu3-cio2_0 ipu3-imgu_0
grant cio2
grant imgu
grant ov5693_2-0036
effect ctrl ov5693_2-0036 0x980914=0,0x980915=0
effect link cio2 ov5693_2-0036:0 ipu3-csi2_0:0 0x1
effect fmt ov5693_2-0036 0 0x0 2592x1944 0x3007
ipa /usr/lib/libcamera/ipa/ipa_ipu3.so ipu3 ipu3 1
)";

const char *kBindings = R"(bind-media cio2 250:0 1001 40 /dev/media0
bind-media imgu 250:1 1002 7 /dev/media1
bind-node ov5693_2-0036 42 81:3 1003 /dev/v4l-subdev2
bind-ipa /usr/lib/libcamera/ipa/ipa_ipu3.so 2 77 4096 0123456789abcdef0123456789abcdef0123456789abcdef0123456789abcdef
)";

std::string reservation_text(const std::string &contract = kContract)
{
    std::string body = contract.substr(contract.find('\n') + 1);
    return "BOOK2_LAB_RESERVATION_V1 0123456789abcdef0123456789abcdef\n" + body + kBindings;
}

struct GraphBuilder {
    Snapshot s;
    uint32_t next = 1;
    uint32_t entity(const char *name, uint32_t function)
    {
        media_v2_entity e {};
        e.id = next++;
        std::snprintf(e.name, sizeof(e.name), "%s", name);
        e.function = function;
        s.entities.push_back(e);
        return e.id;
    }
    uint32_t pad(uint32_t entity, uint32_t index, uint32_t flags)
    {
        media_v2_pad p {};
        p.id = next++;
        p.entity_id = entity;
        p.index = index;
        p.flags = flags;
        s.pads.push_back(p);
        return p.id;
    }
    void link(uint32_t source, uint32_t sink, uint32_t flags)
    {
        media_v2_link l {};
        l.id = next++;
        l.source_id = source;
        l.sink_id = sink;
        l.flags = flags;
        s.links.push_back(l);
    }
    void node(uint32_t entity, uint32_t type, uint32_t major, uint32_t minor)
    {
        media_v2_interface i {};
        i.id = next++;
        i.intf_type = type;
        i.devnode.major = major;
        i.devnode.minor = minor;
        s.interfaces.push_back(i);
        link(i.id, entity, MEDIA_LNK_FL_INTERFACE_LINK | MEDIA_LNK_FL_ENABLED | MEDIA_LNK_FL_IMMUTABLE);
    }
};

Snapshot cio2_graph(uint32_t ir_link_flags = 0, bool extra = false)
{
    GraphBuilder g;
    std::snprintf(g.s.info.driver, sizeof(g.s.info.driver), "ipu3-cio2");
    std::snprintf(g.s.info.model, sizeof(g.s.info.model), "Intel IPU3 CIO2");
    g.s.version = 40;
    uint32_t csi0 = g.entity("ipu3-csi2 0", 0x5002), csi1 = g.entity("ipu3-csi2 1", 0x5002);
    uint32_t front = g.entity("ov5693 2-0036", 0x20001), ir = g.entity("ov7251 4-0060", 0x20001);
    uint32_t video = g.entity("ipu3-cio2 0", 0x10001);
    // The pinned ipu3-cio2 marks its receiver and video sink pads MUST_CONNECT.
    const uint32_t must_sink = MEDIA_PAD_FL_SINK | MEDIA_PAD_FL_MUST_CONNECT;
    uint32_t csi0_sink = g.pad(csi0, 0, must_sink);
    uint32_t csi0_src = g.pad(csi0, 1, MEDIA_PAD_FL_SOURCE);
    uint32_t video_sink = g.pad(video, 0, must_sink);
    uint32_t csi1_sink = g.pad(csi1, 0, must_sink);
    g.pad(csi1, 1, MEDIA_PAD_FL_SOURCE);
    uint32_t front_src = g.pad(front, 0, MEDIA_PAD_FL_SOURCE);
    uint32_t ir_src = g.pad(ir, 0, MEDIA_PAD_FL_SOURCE);
    g.link(front_src, csi0_sink, 0);
    g.link(ir_src, csi1_sink, ir_link_flags);
    g.link(csi0_src, video_sink, MEDIA_LNK_FL_ENABLED | MEDIA_LNK_FL_IMMUTABLE);
    g.node(video, MEDIA_INTF_T_V4L_VIDEO, 81, 0);
    g.node(csi0, MEDIA_INTF_T_V4L_SUBDEV, 81, 1);
    g.node(front, MEDIA_INTF_T_V4L_SUBDEV, 81, 3);
    if (extra)
        g.entity("book2-lab-extra", 0x20000);
    // The binding names entity id 42 for the front sensor.
    for (auto &e : g.s.entities)
        if (std::string(e.name) == "ov5693 2-0036")
            e.id = 42;
    for (auto &p : g.s.pads)
        if (p.entity_id == front)
            p.entity_id = 42;
    for (auto &l : g.s.links)
        if (l.sink_id == front)
            l.sink_id = 42;
    return g.s;
}

Snapshot imgu_graph()
{
    GraphBuilder g;
    g.next = 100;
    std::snprintf(g.s.info.driver, sizeof(g.s.info.driver), "ipu3-imgu");
    std::snprintf(g.s.info.model, sizeof(g.s.info.model), "ipu3-imgu");
    g.s.version = 7;
    uint32_t imgu = g.entity("ipu3-imgu 0", 0x4006);
    g.pad(imgu, 0, MEDIA_PAD_FL_SINK);
    g.node(imgu, MEDIA_INTF_T_V4L_SUBDEV, 81, 9);
    return g.s;
}

Reservation reserved()
{
    auto r = parse_reservation(reservation_text());
    CHECK(r.has_value());
    return r ? *r : Reservation {};
}

void graph_matches_reservation()
{
    Reservation r = reserved();
    EffectLedger ledger;
    CHECK(compare_graph(r, Role::Cio2, cio2_graph(), ledger).ok);
    CHECK(compare_graph(r, Role::Imgu, imgu_graph(), ledger).ok);
}

void link_state_change_without_version_change_refuses()
{
    Reservation r = reserved();
    EffectLedger ledger;
    Verdict v = compare_graph(r, Role::Cio2, cio2_graph(MEDIA_LNK_FL_ENABLED), ledger);
    CHECK(!v.ok);
    CHECK(v.reason == "link-state");
}

void extra_entity_refuses()
{
    Reservation r = reserved();
    EffectLedger ledger;
    Verdict same_version = compare_graph(r, Role::Cio2, cio2_graph(0, true), ledger);
    CHECK(!same_version.ok && same_version.reason == "entity-set");
    Snapshot bumped = cio2_graph(0, true);
    bumped.version = 43;
    Verdict v = compare_graph(r, Role::Cio2, bumped, ledger);
    CHECK(!v.ok && v.reason == "version");
}

void consumed_link_effect_updates_expected_state()
{
    Reservation r = reserved();
    EffectLedger ledger;
    Effect enable;
    enable.kind = Effect::Kind::Link;
    enable.role = "cio2";
    enable.entity = "ov5693_2-0036";
    enable.sink = "ipu3-csi2_0";
    enable.flags = MEDIA_LNK_FL_ENABLED;
    CHECK(match_effect(r, enable, &ledger).ok);
    Snapshot after = cio2_graph();
    for (auto &l : after.links)
        if ((l.flags & MEDIA_LNK_FL_LINK_TYPE) == MEDIA_LNK_FL_DATA_LINK && l.sink_id != 0 &&
            l.source_id == after.pads[5].id)
            l.flags = MEDIA_LNK_FL_ENABLED;
    CHECK(compare_graph(r, Role::Cio2, after, ledger).ok);
    CHECK(!compare_graph(r, Role::Cio2, cio2_graph(), ledger).ok);
}

// Two listed updates of one link: the last one applied sets the expected
// state, whatever order the contract lists them in.
void link_effects_apply_in_application_order()
{
    std::string contract = kContract;
    const std::string enable_line = "effect link cio2 ov5693_2-0036:0 ipu3-csi2_0:0 0x1\n";
    contract.replace(contract.find(enable_line), enable_line.size(),
                     "effect link cio2 ov5693_2-0036:0 ipu3-csi2_0:0 0x0\n" + enable_line);
    auto r = parse_reservation(reservation_text(contract));
    CHECK(r.has_value());
    if (!r)
        return;
    Effect enable;
    enable.kind = Effect::Kind::Link;
    enable.role = "cio2";
    enable.entity = "ov5693_2-0036";
    enable.sink = "ipu3-csi2_0";
    enable.flags = MEDIA_LNK_FL_ENABLED;
    Effect disable = enable;
    disable.flags = 0;
    const Snapshot disabled = cio2_graph();
    Snapshot enabled = cio2_graph();
    for (auto &l : enabled.links)
        if ((l.flags & MEDIA_LNK_FL_LINK_TYPE) == MEDIA_LNK_FL_DATA_LINK && l.source_id == enabled.pads[5].id)
            l.flags = MEDIA_LNK_FL_ENABLED;

    EffectLedger guard;
    CHECK(match_effect(*r, enable, &guard).ok && match_effect(*r, disable, &guard).ok);
    CHECK(compare_graph(*r, Role::Cio2, disabled, guard).ok);
    Verdict stale = compare_graph(*r, Role::Cio2, enabled, guard);
    CHECK(!stale.ok && stale.reason == "link-state");

    Replay observed = replay_driver_records(
        *r, {"link ov5693_2-0036:0 ipu3-csi2_0:0 0x1", "link ov5693_2-0036:0 ipu3-csi2_0:0 0x0"});
    CHECK(observed.verdict.ok);
    CHECK(compare_graph(*r, Role::Cio2, disabled, observed.ledger).ok);
    CHECK(!compare_graph(*r, Role::Cio2, enabled, observed.ledger).ok);

    EffectLedger reverse;
    CHECK(match_effect(*r, disable, &reverse).ok && match_effect(*r, enable, &reverse).ok);
    CHECK(compare_graph(*r, Role::Cio2, enabled, reverse).ok);
    CHECK(!compare_graph(*r, Role::Cio2, disabled, reverse).ok);
}

void front_binding_on_wrong_port_refuses()
{
    std::string contract = kContract;
    std::string from = "front ov5693_2-0036 ipu3-csi2_0 ipu3-cio2_0";
    contract.replace(contract.find(from), from.size(), "front ov5693_2-0036 ipu3-csi2_1 ipu3-cio2_1");
    auto r = parse_reservation(reservation_text(contract));
    CHECK(r.has_value());
    if (r) {
        Verdict v = check_front(*r);
        CHECK(!v.ok && v.reason == "front-binding");
    }
    CHECK(check_front(reserved()).ok);
}

void extra_media_device_refuses()
{
    Reservation r = reserved();
    CHECK(check_media_set(r, {{250, 0}, {250, 1}}).ok);
    Verdict v = check_media_set(r, {{250, 0}, {250, 1}, {250, 2}});
    CHECK(!v.ok && v.reason == "extra-media");
    CHECK(!check_media_set(r, {{250, 0}}).ok);
    // Two entries with one device number are not the one reserved device.
    Verdict twice = check_media_set(r, {{250, 0}, {250, 1}, {250, 1}});
    CHECK(!twice.ok && twice.reason == "extra-media");
}

Effect flips(std::vector<std::pair<uint32_t, int64_t>> controls)
{
    Effect e;
    e.kind = Effect::Kind::Ctrl;
    e.entity = "ov5693_2-0036";
    e.controls = std::move(controls);
    return e;
}

void effect_reused_refuses()
{
    Reservation r = reserved();
    EffectLedger ledger;
    CHECK(match_effect(r, flips({{0x980915, 0}, {0x980914, 0}}), &ledger).ok);
    Verdict v = match_effect(r, flips({{0x980914, 0}, {0x980915, 0}}), &ledger);
    CHECK(!v.ok && v.reason == "effect-reused");
}

void ctrl_set_with_extra_control_refuses()
{
    Reservation r = reserved();
    EffectLedger ledger;
    Verdict v = match_effect(r, flips({{0x980914, 0}, {0x980915, 0}, {0x9f0903, 0}}), &ledger);
    CHECK(!v.ok && v.reason == "unlisted-effect");
    Verdict wrong_value = match_effect(r, flips({{0x980914, 1}, {0x980915, 0}}), &ledger);
    CHECK(!wrong_value.ok && wrong_value.reason == "unlisted-effect");
}

void unknown_or_duplicate_record_refuses()
{
    CHECK(!parse_reservation(reservation_text() + "bogus record\n"));
    CHECK(!parse_reservation(reservation_text() + "front ov5693_2-0036 ipu3-csi2_0 ipu3-cio2_0 ipu3-imgu_0\n"));
    CHECK(!parse_reservation(reservation_text() + "media cio2 ipu3-cio2 Intel_IPU3_CIO2\n"));
    CHECK(!parse_reservation(reservation_text() + "grant cio2\n"));
    CHECK(!parse_reservation(std::string(kContract)));
    CHECK(parse_contract(kContract).has_value());
    std::string missing = reservation_text();
    missing.erase(missing.find("bind-node"), missing.find("bind-ipa") - missing.find("bind-node"));
    CHECK(!parse_reservation(missing));
}

void serialize_roundtrip()
{
    Reservation r = reserved();
    auto again = parse_reservation(serialize(r));
    CHECK(again.has_value());
    if (again) {
        CHECK(again->graph == r.graph);
        CHECK(again->effects == r.effects);
        CHECK(serialize(*again) == serialize(r));
    }
}

void libcamera_environment_or_configuration_refuses()
{
    const char *clean[] = {"LC_ALL=C", nullptr};
    const char *override_env[] = {"LC_ALL=C", "LIBCAMERA_IPA_FORCE_ISOLATION=1", nullptr};
    const char *home[] = {"HOME=/root", nullptr};
    char path[] = "/tmp/book2-lab-config-XXXXXX";
    int fd = mkstemp(path);
    CHECK(fd >= 0);
    CHECK(check_environment(clean, {"/nonexistent/configuration.yaml"}).ok);
    Verdict a = check_environment(override_env, {});
    CHECK(!a.ok && a.reason == "environment");
    Verdict b = check_environment(home, {});
    CHECK(!b.ok && b.reason == "environment");
    Verdict c = check_environment(clean, {path});
    CHECK(!c.ok && c.reason == "configuration");
    close(fd);
    unlink(path);
}

void env_override_variants_refuse()
{
    for (const char *var : {"LIBCAMERA_IPA_CONFIG_PATH=/tmp", "LIBCAMERA_IPA_FORCE_ISOLATION=1",
                            "LIBCAMERA_IPA_MODULE_PATH=/tmp", "LIBCAMERA_IPA_PROXY_PATH=/tmp",
                            "LIBCAMERA_PIPELINES_MATCH_LIST=ipu3", "LIBCAMERA_SOFTISP_MODE=cpu",
                            "LIBCAMERA_IPU3_TUNING_FILE=/tmp/x.yaml"}) {
        const char *envp[] = {"LC_ALL=C", var, nullptr};
        Verdict v = check_environment(envp, {});
        CHECK(!v.ok && v.reason == "environment");
    }
}

void configuration_file_refuses()
{
    const char *clean[] = {"LC_ALL=C", nullptr};
    char path[] = "/tmp/book2-lab-configuration-XXXXXX";
    int fd = mkstemp(path);
    CHECK(fd >= 0);
    for (const std::vector<std::string> &paths : {std::vector<std::string>{path, "/nonexistent/a"},
                                                  std::vector<std::string>{"/nonexistent/a", path}}) {
        Verdict v = check_environment(clean, paths);
        CHECK(!v.ok && v.reason == "configuration");
    }
    close(fd);
    unlink(path);
}

void worker_report_is_whitelisted()
{
    CHECK(sanitize_report("CAMERAS 1") == "CAMERAS 1");
    CHECK(sanitize_report("CAMERAS 0") == "CAMERAS 0");
    CHECK(sanitize_report("START_FAILED -19") == "START_FAILED -19");
    for (const char *bad : {"CAMERAS 1\rBOOK2_DISCOVERY_V1 0123 HOLD forged", "CAMERAS 1\x0b", "CAMERAS", "CAMERAS 01",
                            "CAMERAS 1 2", "CAMERAS 1000", "OWNER_RELEASED", "START_FAILED 0", "START_FAILED -", ""})
        CHECK(sanitize_report(bad) == "REPORT_INVALID");
}

void guard_verdict_is_printable()
{
    const char *link = "refuse unlisted-effect link cio2 ov5693_2-0036:0 ipu3-csi2_0:0 0x1";
    CHECK(sanitize_verdict("admit") == "admit");
    CHECK(sanitize_verdict("hold version") == "hold version");
    CHECK(sanitize_verdict(link) == link);
    for (const char *bad : {"refuse x\rBOOK2_DISCOVERY_V1 0123 HOLD forged", "hold version\x0c", "admit now",
                            "refuse ", "hold", "release", "refuse caf\xc3\xa9", ""})
        CHECK(sanitize_verdict(bad) == "invalid");
}

void phase_labels_and_traces_are_printable()
{
    // A bound verdict file labels each completed phase, then at most one latch.
    for (const char *label : {"discovery admit", "configure admit", "start admit", "stop admit"})
        CHECK(sanitize_verdict(label) == label);
    for (const char *bad : {"release admit", "configure  admit", "configure admit now", "Configure admit", " admit"})
        CHECK(sanitize_verdict(bad) == "invalid");
    // A record-all trace line: a phase, one space, then printable text, 200 bytes in all at most.
    const char *trace = "start listed start reqbufs ipu3-cio2_0 4 4";
    CHECK(sanitize_trace(trace) == trace);
    CHECK(sanitize_trace("discovery unlisted ctrl ipu3-imgu_0 0x981ac0=0") ==
          "discovery unlisted ctrl ipu3-imgu_0 0x981ac0=0");
    const std::string longest = "stop " + std::string(195, 'x');
    CHECK(sanitize_trace(longest) == longest);
    for (const std::string &bad : {longest + "x", std::string("finish counted QBUF x"), std::string("start"),
                                   std::string("start "), std::string("start  x"), std::string("start x\ry"),
                                   std::string("start x\x1b[2J"), std::string("start caf\xc3\xa9"), std::string()})
        CHECK(sanitize_trace(bad) == "invalid");
}

void worker_log_bytes_are_escaped()
{
    CHECK(escape_log_line("plain text: 1/2 [x]") == "plain text: 1/2 [x]");
    CHECK(escape_log_line("a\rb") == "a\\x0db");
    CHECK(escape_log_line(std::string("x\x85\x1c\x7fy")) == "x\\x85\\x1c\\x7fy");
    CHECK(escape_log_line("a\\x0d") == "a\\x5cx0d");
}

// Open counts and a driver log for one attempt: worker tgid 70, two granted nodes.
const char *kCounts = "1 ov5693_2-0036 0\n1 ipu3-csi2_0 0\n";
const std::vector<std::string> kObserverGrants = {"cio2", "imgu", "ov5693_2-0036", "ipu3-csi2_0"};
constexpr int kWorkerTgid = 70;

std::string observer_log(std::initializer_list<const char *> records, const char *header = "dropped 0\n")
{
    std::string text = header;
    unsigned seq = 1;
    for (const char *r : records)
        text += std::to_string(seq++) + " " + r + "\n";
    return text;
}

Verdict observe(const std::string &counts, const std::string &log, ObserverRecords *out = nullptr)
{
    ObserverRecords scratch;
    return parse_observer(counts, log, kWorkerTgid, kObserverGrants, out ? out : &scratch);
}

void observer_accepts_complete_log()
{
    ObserverRecords out;
    Verdict v = observe(kCounts, observer_log({"1 1 control canary", "1 70 open ov5693_2-0036",
                                               "1 70 ctrl ov5693_2-0036 0x980914=0", "1 70 control bump-fired",
                                               "1 70 release ov5693_2-0036"}), &out);
    CHECK(v.ok);
    CHECK(out.worker_effects == std::vector<std::string>{"ctrl ov5693_2-0036 0x980914=0"});
}

void observer_without_header_is_unknown()
{
    for (const std::string &log : {std::string(), observer_log({"1 1 control canary"}, "")}) {
        Verdict v = observe(kCounts, log);
        CHECK(!v.ok && v.reason == "observer");
    }
}

void observer_requires_one_supervisor_canary()
{
    for (const std::string &log : {observer_log({}), observer_log({"1 70 control canary"}),
                                   observer_log({"1 1 control canary", "1 1 control canary"})}) {
        Verdict v = observe(kCounts, log);
        CHECK(!v.ok && v.reason == "observer");
    }
}

void observer_rejects_gap_or_second_header()
{
    const std::string gap = "dropped 0\n1 1 1 control canary\n3 1 70 ctrl ov5693_2-0036 0x980914=0\n";
    const std::string twice = observer_log({"1 1 control canary"}) + "dropped 0\n";
    for (const std::string &log : {gap, twice}) {
        Verdict v = observe(kCounts, log);
        CHECK(!v.ok && v.reason == "observer");
    }
}

void observer_requires_count_for_every_granted_node()
{
    const std::string log = observer_log({"1 1 control canary"});
    for (const char *counts : {"", "1 ov5693_2-0036 0\n", "1 ov5693_2-0036 0\n1 ipu3-csi2_0 0\nmalformed\n"}) {
        Verdict v = observe(counts, log);
        CHECK(!v.ok && v.reason == "observer");
    }
}

void observer_keeps_specific_reasons()
{
    const std::string log = observer_log({"1 1 control canary"});
    CHECK(observe("1 ov5693_2-0036 1\n1 ipu3-csi2_0 0\n", log).reason == "open-handles");
    CHECK(observe(kCounts, observer_log({"1 1 control canary"}, "dropped 2\n")).reason == "dropped");
    CHECK(observe(kCounts, observer_log({"1 1 control canary", "1 99 ctrl x 0x1=0"})).reason == "foreign-process");
    CHECK(observe(kCounts, observer_log({"1 1 control canary", "1 70 open ov7251_4-0060"})).reason == "ungranted-node");
}

// The IR sensor is unbound, so only the duplicate check can notice a second copy.
media_v2_link ir_link_copy(const Snapshot &s)
{
    media_v2_link copy = s.links[1];
    copy.id = 950;
    return copy;
}

void duplicate_live_entity_refuses()
{
    Reservation r = reserved();
    EffectLedger ledger;
    Snapshot s = cio2_graph();
    for (const auto &e : std::vector<media_v2_entity>(s.entities))
        if (std::string(e.name) == "ov7251 4-0060") {
            media_v2_entity dup = e;
            dup.id = 900;
            s.entities.push_back(dup);
            for (const auto &p : std::vector<media_v2_pad>(s.pads))
                if (p.entity_id == e.id) {
                    media_v2_pad pad = p;
                    pad.id = 901;
                    pad.entity_id = 900;
                    s.pads.push_back(pad);
                }
        }
    Verdict v = compare_graph(r, Role::Cio2, s, ledger);
    CHECK(!v.ok && v.reason == "graph-duplicate");
}

void duplicate_live_link_refuses()
{
    Reservation r = reserved();
    EffectLedger ledger;
    Snapshot s = cio2_graph();
    s.links.push_back(ir_link_copy(s));
    Verdict v = compare_graph(r, Role::Cio2, s, ledger);
    CHECK(!v.ok && v.reason == "graph-duplicate");
}

// One entity with a pad of each given flags value, as a one-device snapshot.
Snapshot one_entity_graph(std::initializer_list<uint32_t> flags)
{
    GraphBuilder g;
    std::snprintf(g.s.info.driver, sizeof(g.s.info.driver), "ipu3-cio2");
    std::snprintf(g.s.info.model, sizeof(g.s.info.model), "Intel IPU3 CIO2");
    uint32_t csi = g.entity("ipu3-csi2 0", 0x5002), index = 0;
    for (uint32_t f : flags)
        g.pad(csi, index++, f);
    return g.s;
}

// The pinned ipu3-cio2 marks its sink pads SINK | MUST_CONNECT, and the
// record names such a pad must-connect-sink.
void graph_records_name_must_connect_pads()
{
    std::vector<std::string> records;
    CHECK(graph_records(one_entity_graph({MEDIA_PAD_FL_SINK | MEDIA_PAD_FL_MUST_CONNECT, MEDIA_PAD_FL_SOURCE}),
                        &records));
    CHECK(records == std::vector<std::string>({"media cio2 ipu3-cio2 Intel_IPU3_CIO2",
                                               "entity cio2 ipu3-csi2_0 0x5002 must-connect-sink source"}));
    records.clear();
    CHECK(graph_records(one_entity_graph({MEDIA_PAD_FL_SINK, MEDIA_PAD_FL_SOURCE}), &records));
    CHECK(records.size() == 2 && records[1] == "entity cio2 ipu3-csi2_0 0x5002 sink source");
}

// Only sink, source and sink with MUST_CONNECT have a record form; any other
// pad value makes the graph unrepresentable, so every check refuses it.
void other_pad_flags_still_refuse()
{
    // The pinned media.h defines only SINK, SOURCE and MUST_CONNECT, so a record cannot name this flag.
    constexpr uint32_t kUndefinedPadFlag = 1U << 3;
    std::vector<std::string> records;
    CHECK(!graph_records(one_entity_graph({MEDIA_PAD_FL_SINK | kUndefinedPadFlag}), &records));
    CHECK(!graph_records(one_entity_graph({MEDIA_PAD_FL_SOURCE | MEDIA_PAD_FL_MUST_CONNECT}), &records));
    CHECK(!graph_records(one_entity_graph({MEDIA_PAD_FL_MUST_CONNECT}), &records));

    auto contract = parse_contract(kContract);
    CHECK(contract.has_value());
    if (!contract)
        return;
    Reservation r = reserved();
    std::vector<Snapshot> tops = {cio2_graph(), imgu_graph()};
    CHECK(graph_records(tops[0], &records) && match_contract_graph(*contract, tops).ok);
    for (auto &p : tops[0].pads)
        if (p.flags & MEDIA_PAD_FL_SINK) {
            p.flags |= kUndefinedPadFlag;
            break;
        }
    CHECK(!graph_records(tops[0], &records));
    CHECK(!match_contract_graph(*contract, tops).ok);
    CHECK(!compare_graph(r, Role::Cio2, tops[0], EffectLedger {}).ok);
}

// `text` with every occurrence of `from` replaced by `to`.
std::string contract_with_text(std::string text, const std::string &from, const std::string &to)
{
    for (size_t at = text.find(from); at != std::string::npos; at = text.find(from, at + to.size()))
        text.replace(at, from.size(), to);
    return text;
}

std::string contract_with(const std::string &from, const std::string &to)
{
    return contract_with_text(kContract, from, to);
}

// The graph-kind lines of a contract, in order.
std::vector<std::string> graph_lines(const std::string &text)
{
    std::vector<std::string> out;
    size_t pos = 0;
    while (pos < text.size()) {
        size_t end = text.find('\n', pos);
        std::string line = text.substr(pos, end - pos);
        pos = end == std::string::npos ? text.size() : end + 1;
        std::string kind = line.substr(0, line.find(' '));
        if (kind == "media" || kind == "entity" || kind == "node" || kind == "link")
            out.push_back(line);
    }
    return out;
}

void must_connect_tokens_parse()
{
    std::string text = contract_with("0x5002 sink source", "0x5002 must-connect-sink source");
    text = contract_with_text(text, "0x10001 sink\n", "0x10001 must-connect-sink\n");
    CHECK(text.find("ipu3-csi2_0 0x5002 must-connect-sink source\n") != std::string::npos);
    CHECK(text.find("ipu3-csi2_1 0x5002 must-connect-sink source\n") != std::string::npos);
    CHECK(text.find("ipu3-cio2_0 0x10001 must-connect-sink\n") != std::string::npos);
    auto contract = parse_contract(text);
    CHECK(contract.has_value());
    if (contract)
        CHECK(contract->graph == graph_lines(text));
    auto reservation = parse_reservation(reservation_text(text));
    CHECK(reservation.has_value());
    if (reservation)
        CHECK(reservation->graph == graph_lines(text));
    CHECK(!parse_contract(contract_with_text(text, "must-connect-sink source", "must-connect-source source"))
               .has_value());
    CHECK(!parse_contract(contract_with_text(text, "must-connect-sink source", "must-connect source")).has_value());
}

void plain_sink_still_parses()
{
    std::string text = contract_with("0x5002 must-connect-sink source", "0x5002 sink source");
    text = contract_with_text(text, "0x10001 must-connect-sink\n", "0x10001 sink\n");
    CHECK(text.find("must-connect") == std::string::npos);
    auto contract = parse_contract(text);
    CHECK(contract.has_value());
    if (contract)
        CHECK(contract->graph == graph_lines(text));
    CHECK(parse_reservation(reservation_text(text)).has_value());
}

// cio2_graph()'s receiver and video sink pads carry MUST_CONNECT, so a
// record that names them plain sink parses but does not match them.
void plain_sink_record_refuses_a_must_connect_pad()
{
    std::string text = contract_with("0x5002 must-connect-sink source", "0x5002 sink source");
    text = contract_with_text(text, "0x10001 must-connect-sink\n", "0x10001 sink\n");
    CHECK(text.find("must-connect") == std::string::npos);
    auto r = parse_reservation(reservation_text(text));
    CHECK(r.has_value());
    if (r) {
        EffectLedger ledger;
        Verdict v = compare_graph(*r, Role::Cio2, cio2_graph(), ledger);
        CHECK(!v.ok && v.reason == "pad-set");
        CHECK(compare_graph(*r, Role::Imgu, imgu_graph(), ledger).ok);
    }
    auto contract = parse_contract(text);
    CHECK(contract.has_value());
    if (contract) {
        Verdict v = match_contract_graph(*contract, {cio2_graph(), imgu_graph()});
        CHECK(!v.ok && v.reason == "contract-graph");
    }
}

// A control or format target listed more than once must name one value;
// otherwise the order of the two effects would decide the final state.
void contract_refuses_one_target_with_two_values()
{
    const std::string flips = "effect ctrl ov5693_2-0036 0x980914=0,0x980915=0\n";
    const std::string fmt = "effect fmt ov5693_2-0036 0 0x0 2592x1944 0x3007\n";
    auto with = [&](const std::string &line, const std::string &extra) {
        std::string contract = kContract;
        contract.replace(contract.find(line), line.size(), line + extra);
        return contract;
    };
    CHECK(parse_contract(with(flips, flips)).has_value());
    CHECK(parse_contract(with(fmt, fmt)).has_value());
    CHECK(!parse_contract(with(flips, "effect ctrl ov5693_2-0036 0x980914=1\n")).has_value());
    CHECK(!parse_contract(with(fmt, "effect fmt ov5693_2-0036 0 0x0 1296x972 0x3007\n")).has_value());
    CHECK(!parse_contract(with(fmt, "effect fmt ov5693_2-0036 0 0x0 2592x1944 0x300a\n")).has_value());
    CHECK(!parse_reservation(reservation_text(with(flips, "effect ctrl ov5693_2-0036 0x980915=-1\n"))).has_value());
}

// One admitted effect owes one recheck, and only the thread that admitted
// it can consume that recheck.
void settle_slot_belongs_to_the_admitting_thread()
{
    std::thread other_thread([] {});
    const std::thread::id self = std::this_thread::get_id(), other = other_thread.get_id();
    other_thread.join();
    SettleSlot slot;
    CHECK(!slot.pending() && !slot.settle(self));
    slot.admit(self);
    CHECK(slot.pending());
    CHECK(!slot.settle(other));
    CHECK(slot.pending());
    CHECK(slot.settle(self));
    CHECK(!slot.pending() && !slot.settle(self));
}

void contract_graph_duplicate_refuses()
{
    auto contract = parse_contract(kContract);
    CHECK(contract.has_value());
    if (!contract)
        return;
    std::vector<Snapshot> tops = {cio2_graph(), imgu_graph()};
    Verdict clean = match_contract_graph(*contract, tops);
    CHECK(clean.ok);
    tops[0].links.push_back(ir_link_copy(tops[0]));
    Verdict v = match_contract_graph(*contract, tops);
    CHECK(!v.ok && v.reason == "graph-duplicate");
}

void whitespace_line_refuses()
{
    const std::string contract = std::string(kContract) + "   \n";
    CHECK(!parse_contract(contract).has_value());
    CHECK(!parse_reservation(reservation_text(contract)).has_value());
}

std::string contract_with_fmt(const char *fmt_line)
{
    std::string text = kContract;
    size_t at = text.find("effect fmt ");
    size_t end = text.find('\n', at);
    return text.substr(0, at) + fmt_line + text.substr(end);
}

void fmt_effect_requires_result_code()
{
    CHECK(!parse_contract(contract_with_fmt("effect fmt ov5693_2-0036 0 0x0 2592x1944")).has_value());
    auto r = parse_reservation(reservation_text(contract_with_fmt("effect fmt ov5693_2-0036 0 0x0 2592x1944 0x3007")));
    CHECK(r.has_value());
    if (!r)
        return;
    auto again = parse_reservation(serialize(*r));
    CHECK(again.has_value());
    for (const auto *res : {&*r, again ? &*again : &*r})
        for (const auto &e : res->effects)
            if (e.kind == Effect::Kind::Fmt)
                CHECK(e.result_code == 0x3007);
}

Reservation reserved_with_result_code()
{
    Reservation r = reserved();
    for (auto &e : r.effects)
        if (e.kind == Effect::Kind::Fmt)
            e.result_code = 0x3007;
    return r;
}

void request_matches_without_result_code()
{
    Reservation r = reserved_with_result_code();
    EffectLedger ledger;
    Effect request;
    request.kind = Effect::Kind::Fmt;
    request.entity = "ov5693_2-0036";
    request.width = 2592;
    request.height = 1944;
    CHECK(match_effect(r, request, &ledger).ok);
}

void driver_records_carry_result_code()
{
    const std::vector<std::string> records = driver_records(reserved_with_result_code());
    const std::vector<std::string> want = {"ctrl ov5693_2-0036 0x980914=0", "ctrl ov5693_2-0036 0x980915=0",
                                           "link ov5693_2-0036:0 ipu3-csi2_0:0 0x1",
                                           "fmt ov5693_2-0036 0 active 0x3007 2592x1944"};
    CHECK(records == want);
}

void replay_counts_listed_records()
{
    Reservation r = reserved_with_result_code();
    const std::vector<std::string> all = driver_records(r);
    Replay full = replay_driver_records(r, all);
    CHECK(full.verdict.ok && full.complete);
    Replay part = replay_driver_records(r, {all[0]});
    CHECK(part.verdict.ok && !part.complete);
    Replay twice = replay_driver_records(r, {all[2], all[2]});
    CHECK(!twice.verdict.ok && twice.verdict.reason == "unlisted-effect");
    Replay other = replay_driver_records(r, {"link ov7251_4-0060:0 ipu3-csi2_1:0 0x1"});
    CHECK(!other.verdict.ok && other.verdict.reason == "unlisted-effect");
}

void media_listing_fails_closed()
{
    char dir[] = "/tmp/book2-lab-media-XXXXXX";
    CHECK(mkdtemp(dir) != nullptr);
    const std::string root = dir;
    auto entry = [&](const char *name, const char *dev) {
        const std::string sub = root + "/" + name;
        CHECK(mkdir(sub.c_str(), 0700) == 0);
        if (dev) {
            FILE *f = std::fopen((sub + "/dev").c_str(), "we");
            CHECK(f != nullptr);
            if (f) {
                std::fputs(dev, f);
                std::fclose(f);
            }
        }
    };
    entry("media0", "250:0\n");
    entry("media1", "250:1\n");
    auto two = list_media_devices(root);
    CHECK(two && two->size() == 2);
    auto named = list_media_entries(root);
    CHECK(named && named->size() == 2);
    for (const auto &[name, minor] : {std::pair<std::string, unsigned>{"media0", 0}, {"media1", 1}})
        CHECK(named && std::any_of(named->begin(), named->end(), [&](const MediaEntry &e) {
                  return e.name == name && e.major == 250 && e.minor == minor;
              }));
    // A dev attribute is "major:minor\n" and nothing else.
    for (const char *bad : {"250:2garbage\n", "250:2\n250:3\n", "-1:2\n", " 250:2\n", "250:2", "250:\n", ":2\n"}) {
        entry("media2", bad);
        CHECK(!list_media_entries(root).has_value());
        std::remove((root + "/media2/dev").c_str());
        rmdir((root + "/media2").c_str());
    }
    entry("media2", "garbage\n");
    CHECK(!list_media_devices(root).has_value());
    CHECK(!list_media_entries(root).has_value());
    std::remove((root + "/media2/dev").c_str());
    CHECK(!list_media_devices(root).has_value());
    CHECK(!list_media_devices(root + "/missing").has_value());
    for (const char *name : {"media0/dev", "media1/dev", "media0", "media1", "media2"})
        std::remove((root + "/" + name).c_str());
    rmdir(dir);
}

void ipa_maps_report_unbound_mapping()
{
    const BindIpa bind {"/usr/lib/libcamera/ipa/ipa_ipu3.so", makedev(0, 3), 25, 4096, std::string(64, '0')};
    const std::string bound = "7eff6fb37000-7eff6fb4f000 r--p 00000000 00:03 25"
                              "                         /usr/lib/libcamera/ipa/ipa_ipu3.so\n";
    const std::string unrelated = "7eff6fa00000-7eff6fa10000 r--p 00000000 00:03 30 /usr/lib/libcamera.so.0.8\n";
    const std::string other_inode = "7eff6fc00000-7eff6fc10000 r--p 00000000 00:03 26 /usr/lib/libcamera/ipa/ipa_ipu3.so\n";
    const std::string other_path = "7eff6fd00000-7eff6fd10000 r--p 00000000 00:03 25 /tmp/ipa_ipu3.so\n";
    CHECK(classify_ipa_maps(bound + unrelated, bind) == IpaMapping::Bound);
    CHECK(classify_ipa_maps(unrelated, bind) == IpaMapping::Absent);
    CHECK(classify_ipa_maps(bound + other_inode, bind) == IpaMapping::Unbound);
    CHECK(classify_ipa_maps(other_path, bind) == IpaMapping::Unbound);
}

// A refusal before any worker effect may release whether or not the module
// loaded; a known owner also needs the bound module mapped in its worker.
void ipa_route_hold_needs_the_bound_mapping_for_a_known_owner()
{
    CHECK(!ipa_route_hold(false, IpaMapping::Absent));
    CHECK(!ipa_route_hold(false, IpaMapping::Bound));
    CHECK(ipa_route_hold(false, IpaMapping::Unbound) == "ipa-route");
    CHECK(!ipa_route_hold(true, IpaMapping::Bound));
    CHECK(ipa_route_hold(true, IpaMapping::Unbound) == "ipa-route");
    CHECK(ipa_route_hold(true, IpaMapping::Absent) == "ipa-route");
}

void try_format_and_stale_controls_refuse()
{
    v4l2_subdev_format f {};
    f.which = V4L2_SUBDEV_FORMAT_TRY;
    f.format.width = 2592;
    f.format.height = 1944;
    RequestEffect try_fmt = subdev_request_effect(VIDIOC_SUBDEV_S_FMT, &f, "ov5693_2-0036");
    CHECK(!try_fmt.verdict.ok && try_fmt.verdict.reason == "unlisted-effect" && !try_fmt.effect);
    f.which = V4L2_SUBDEV_FORMAT_ACTIVE;
    RequestEffect active = subdev_request_effect(VIDIOC_SUBDEV_S_FMT, &f, "ov5693_2-0036");
    CHECK(active.verdict.ok && active.effect && active.effect->kind == Effect::Kind::Fmt && active.effect->width == 2592);
    v4l2_ext_control ctrl {};
    ctrl.id = 0x980914;
    v4l2_ext_controls cs {};
    cs.which = V4L2_CTRL_WHICH_DEF_VAL;
    cs.count = 1;
    cs.controls = &ctrl;
    CHECK(!subdev_request_effect(VIDIOC_S_EXT_CTRLS, &cs, "ov5693_2-0036").verdict.ok);
    cs.which = V4L2_CTRL_WHICH_CUR_VAL;
    cs.count = 0;
    CHECK(!subdev_request_effect(VIDIOC_S_EXT_CTRLS, &cs, "ov5693_2-0036").verdict.ok);
    cs.count = 1;
    RequestEffect set = subdev_request_effect(VIDIOC_S_EXT_CTRLS, &cs, "ov5693_2-0036");
    CHECK(set.verdict.ok && set.effect && set.effect->controls.size() == 1);
    v4l2_subdev_selection sel {};
    CHECK(subdev_request_effect(VIDIOC_SUBDEV_S_SELECTION, &sel, "ov5693_2-0036").verdict.reason == "unlisted-request");
}

// The test contract with effects listed for the configure, start and stop phases.
const char *kPhaseEffects = R"(effect configure ctrl ipu3-imgu_0 0x981ac0=0
effect configure fmt ov5693_2-0036 0 0x3007 2592x1944 0x3007
effect configure fmt ipu3-cio2_0 video 0x9 0x30316269 2592x1944
effect configure sel ipu3-imgu_0 0 0x0 0,0,2592x1944
effect configure reqbufs ipu3-imgu_0_viewfinder 4 1
effect configure reqbufs ipu3-imgu_0_viewfinder 0 1
effect start reqbufs ipu3-imgu_0_viewfinder 4 4
effect start reqbufs ipu3-cio2_0 4 4
effect start streamon ipu3-cio2_0
effect start subscribe ipu3-csi2_0 0x4
effect stop unsubscribe ipu3-csi2_0 0x4
effect stop streamoff ipu3-cio2_0
effect stop reqbufs ipu3-cio2_0 0 4
effect stop reqbufs ipu3-imgu_0_viewfinder 0 4
)";

std::string phased_contract(const std::string &more = "")
{
    return std::string(kContract) + kPhaseEffects + more;
}

Reservation phased()
{
    auto r = parse_reservation(reservation_text(phased_contract()));
    CHECK(r.has_value());
    return r ? *r : Reservation {};
}

const char *const kClean[] = {"LC_ALL=C", nullptr};
const GuardCore::Recheck kSteady = [] { return Verdict {}; };

// An environment block from its entries.
struct Env {
    std::vector<std::string> entries;
    std::vector<const char *> pointers;
    Env(std::vector<std::string> list) : entries(std::move(list))
    {
        for (const auto &e : entries)
            pointers.push_back(e.c_str());
        pointers.push_back(nullptr);
    }
    const char *const *get() const { return pointers.data(); }
};

// A pipe whose read end reports what was written so far.
struct Pipe {
    int fds[2] = {-1, -1};
    Pipe() { CHECK(pipe2(fds, O_NONBLOCK | O_CLOEXEC) == 0); }
    ~Pipe()
    {
        close(fds[0]);
        close(fds[1]);
    }
    int sink() const { return fds[1]; }
    std::string text() const
    {
        std::string out;
        char buf[256];
        ssize_t n;
        while ((n = read(fds[0], buf, sizeof(buf))) > 0)
            out.append(buf, static_cast<size_t>(n));
        return out;
    }
};

std::string file_text(const std::string &path)
{
    std::string out;
    FILE *f = std::fopen(path.c_str(), "re");
    if (!f)
        return "<missing>";
    char buf[256];
    size_t n;
    while ((n = std::fread(buf, 1, sizeof(buf), f)) > 0)
        out.append(buf, n);
    std::fclose(f);
    return out;
}

std::vector<std::string> entries_of(const std::string &dir)
{
    std::vector<std::string> out;
    DIR *d = opendir(dir.c_str());
    CHECK(d != nullptr);
    while (d) {
        dirent *e = readdir(d);
        if (!e)
            break;
        if (std::string(e->d_name) != "." && std::string(e->d_name) != "..")
            out.push_back(e->d_name);
    }
    if (d)
        closedir(d);
    return out;
}

// The supervisor's journal directory: one empty home and one empty verdict
// file per launch, each with its record.
struct Journal {
    std::string root;
    std::map<uint32_t, std::pair<BoundPath, BoundPath>> bindings;

    static void identify(BoundPath *b)
    {
        struct stat st {};
        CHECK(lstat(b->path.c_str(), &st) == 0);
        b->major = major(st.st_dev);
        b->minor = minor(st.st_dev);
        b->inode = st.st_ino;
    }
    explicit Journal(std::initializer_list<uint32_t> launches = {1})
    {
        char dir[] = "/tmp/book2-lab-journal-XXXXXX";
        CHECK(mkdtemp(dir) != nullptr);
        root = dir;
        for (uint32_t n : launches) {
            BoundPath home, verdict;
            home.path = root + "/helper-home." + std::to_string(n);
            verdict.path = root + "/guard-verdict." + std::to_string(n);
            CHECK(mkdir(home.path.c_str(), 0700) == 0);
            int fd = open(verdict.path.c_str(), O_WRONLY | O_CREAT | O_EXCL | O_CLOEXEC, 0600);
            CHECK(fd >= 0);
            close(fd);
            identify(&home);
            identify(&verdict);
            home.uid = getuid();
            bindings[n] = {home, verdict};
        }
    }
    ~Journal()
    {
        for (const std::string &name : entries_of(root)) {
            const std::string path = root + "/" + name;
            struct stat st {};
            if (lstat(path.c_str(), &st) == 0 && S_ISDIR(st.st_mode)) {
                for (const std::string &inner : entries_of(path)) {
                    if (unlink((path + "/" + inner).c_str()) != 0)
                        rmdir((path + "/" + inner).c_str());
                }
                rmdir(path.c_str());
            } else {
                unlink(path.c_str());
            }
        }
        rmdir(root.c_str());
    }
    const BoundPath &home(uint32_t n = 1) const { return bindings.at(n).first; }
    const BoundPath &verdict(uint32_t n = 1) const { return bindings.at(n).second; }
    Reservation reservation() const
    {
        Reservation r = phased();
        r.helper_bindings = bindings;
        return r;
    }
    // The launcher's environment for the helper (spawn.rs): the match list and the bound home, twice.
    Env env(uint32_t n = 1) const
    {
        return Env({"LIBCAMERA_PIPELINES_MATCH_LIST=ipu3", "HOME=" + home(n).path, "XDG_CONFIG_HOME=" + home(n).path});
    }
    std::string label(uint32_t n = 1) const { return file_text(verdict(n).path); }
};

int request(GuardCore &g, const char *entity, unsigned long number, const void *arg, int result = 0)
{
    const std::string e = entity;
    const int ret = g.admit_request(&e, number, arg, kSteady);
    if (ret == 0)
        g.settle(result, kSteady);
    return ret;
}

int reqbufs(GuardCore &g, const char *entity, uint32_t count, uint32_t memory, int result = 0)
{
    v4l2_requestbuffers req {};
    req.count = count;
    req.type = V4L2_BUF_TYPE_VIDEO_CAPTURE_MPLANE;
    req.memory = memory;
    return request(g, entity, VIDIOC_REQBUFS, &req, result);
}

int stream(GuardCore &g, const char *entity, bool on, int result = 0)
{
    int type = V4L2_BUF_TYPE_VIDEO_CAPTURE_MPLANE;
    return request(g, entity, on ? VIDIOC_STREAMON : VIDIOC_STREAMOFF, &type, result);
}

// QUERYBUF, QBUF and DQBUF take a v4l2_buffer, EXPBUF a v4l2_exportbuffer; the guard reads neither.
int buffer(GuardCore &g, const char *entity, unsigned long number)
{
    v4l2_buffer buf {};
    v4l2_exportbuffer exp {};
    return request(g, entity, number, number == VIDIOC_EXPBUF ? static_cast<void *>(&exp) : &buf);
}

int controls(GuardCore &g, const char *entity, std::vector<std::pair<uint32_t, int32_t>> values,
             uint32_t which = V4L2_CTRL_WHICH_CUR_VAL)
{
    std::vector<v4l2_ext_control> list(values.size());
    for (size_t i = 0; i < values.size(); i++) {
        list[i].id = values[i].first;
        list[i].value = values[i].second;
    }
    v4l2_ext_controls set {};
    set.which = which;
    set.count = static_cast<uint32_t>(list.size());
    set.controls = list.data();
    return request(g, entity, VIDIOC_S_EXT_CTRLS, &set);
}

// A guard that labels nowhere, entered up to phase.
std::unique_ptr<GuardCore> core_at(Phase phase, Reservation r = phased())
{
    auto g = std::make_unique<GuardCore>(std::move(r), kClean, -1);
    g->discovered();
    for (Phase next : {Phase::Configure, Phase::Start, Phase::Stop}) {
        if (static_cast<int>(next) > static_cast<int>(phase))
            break;
        CHECK(g->admit_phase(next, kSteady) == 0);
    }
    return g;
}

constexpr uint32_t kExposure = 0x980911, kGain = 0x9e0903;
const char *kSensor = "ov5693_2-0036", *kFrontVideo = "ipu3-cio2_0", *kViewfinder = "ipu3-imgu_0_viewfinder";

// A guard in the start phase with the front queue allocated and streaming.
std::unique_ptr<GuardCore> streaming()
{
    auto g = core_at(Phase::Start);
    CHECK(reqbufs(*g, kFrontVideo, 4, V4L2_MEMORY_DMABUF) == 0);
    CHECK(stream(*g, kFrontVideo, true) == 0);
    return g;
}

const std::string kHomeRecord = "helper-home 1 /run/book2-lab/journal/helper-home.1 0:42 100 65532\n";
const std::string kVerdictRecord = "guard-verdict 1 /run/book2-lab/journal/guard-verdict.1 0:42 101\n";

void helper_environment_admits_only_the_bound_home()
{
    // The records: one pair per launch, each path fixed by its ordinal.
    auto bound = parse_reservation(reservation_text() + kHomeRecord + kVerdictRecord);
    CHECK(bound.has_value());
    if (bound) {
        const auto &[home, verdict] = bound->helper_bindings.at(1);
        CHECK(home.path == "/run/book2-lab/journal/helper-home.1" && home.major == 0 && home.minor == 42 &&
              home.inode == 100 && home.uid == 65532);
        CHECK(verdict.path == "/run/book2-lab/journal/guard-verdict.1" && verdict.inode == 101);
        auto again = parse_reservation(serialize(*bound));
        CHECK(again && again->helper_bindings == bound->helper_bindings);
        CHECK(serialize(*bound).find(kHomeRecord + kVerdictRecord) != std::string::npos);
    }
    auto replaced = [](std::string text, const std::string &from, const std::string &to) {
        CHECK(text.find(from) != std::string::npos);
        return text.replace(text.find(from), from.size(), to);
    };
    const std::string second = replaced(replaced(kHomeRecord, " 1 ", " 2 "), "home.1", "home.2") +
                               replaced(replaced(kVerdictRecord, " 1 ", " 2 "), "verdict.1", "verdict.2");
    CHECK(parse_reservation(reservation_text() + kHomeRecord + kVerdictRecord + second).has_value());
    for (const std::string &records : {
             kHomeRecord,                                                          // no verdict file
             kVerdictRecord,                                                       // no home
             kHomeRecord + replaced(replaced(kVerdictRecord, " 1 ", " 2 "), "verdict.1", "verdict.2"),
             kHomeRecord + kVerdictRecord + kVerdictRecord,                        // a launch bound twice
             kHomeRecord + kHomeRecord + kVerdictRecord,
             replaced(kHomeRecord, " 1 ", " 0 ") + replaced(kVerdictRecord, " 1 ", " 0 "),
             replaced(kHomeRecord, "home.1", "home.2") + kVerdictRecord,           // another launch's path
             replaced(kHomeRecord, "/run/book2-lab/journal/", "/tmp/") + kVerdictRecord,
             kHomeRecord + replaced(kVerdictRecord, "/run/book2-lab/journal/", "/run/book2-lab/"),
             replaced(kHomeRecord, " 65532", " 0") + kVerdictRecord,               // not the helper's uid
             replaced(kHomeRecord, " 65532", "") + kVerdictRecord,
             replaced(kHomeRecord, "0:42 100", "0:42:100") + kVerdictRecord,       // identity as one word
             replaced(kHomeRecord, " 100 ", " 0 ") + kVerdictRecord,
             kHomeRecord + replaced(kVerdictRecord, " 101", " 0"),
             kHomeRecord + replaced(kVerdictRecord, " 101", " 101 65532"),
         })
        CHECK(!parse_reservation(reservation_text() + records));
    // Only a reservation carries them.
    CHECK(!parse_contract(std::string(kContract) + kHomeRecord + kVerdictRecord));

    // The environment selects a launch only as the launcher builds it: the home named twice and
    // the one libcamera variable it sets, with the value it sets.
    if (bound) {
        const char *const home = "HOME=/run/book2-lab/journal/helper-home.1";
        const char *const config = "XDG_CONFIG_HOME=/run/book2-lab/journal/helper-home.1";
        const char *const list = "LIBCAMERA_PIPELINES_MATCH_LIST=ipu3";
        const char *const launcher[] = {list, home, config, nullptr};
        const char *const reordered[] = {config, "LC_ALL=C", home, list, nullptr};
        CHECK(helper_home_ordinal(*bound, launcher) == 1U);
        CHECK(helper_home_ordinal(*bound, reordered) == 1U);
        const char *const no_list[] = {home, config, nullptr};
        const char *const no_config[] = {list, home, nullptr};
        const char *const no_home[] = {list, config, nullptr};
        const char *const home_twice[] = {list, home, config, home, nullptr};
        const char *const list_twice[] = {list, home, config, list, nullptr};
        const char *const mismatch[] = {list, home, "XDG_CONFIG_HOME=/run/book2-lab/journal/helper-home.2", nullptr};
        const char *const unbound[] = {list, "HOME=/root", "XDG_CONFIG_HOME=/root", nullptr};
        const char *const module_path[] = {list, home, config, "LIBCAMERA_IPA_MODULE_PATH=/tmp", nullptr};
        const char *const isolation[] = {list, home, config, "LIBCAMERA_IPA_FORCE_ISOLATION=1", nullptr};
        const char *const wider[] = {"LIBCAMERA_PIPELINES_MATCH_LIST=ipu3,simple", home, config, nullptr};
        const char *const other_list[] = {"LIBCAMERA_PIPELINES_MATCH_LIST=simple", home, config, nullptr};
        const char *const empty_list[] = {"LIBCAMERA_PIPELINES_MATCH_LIST=", home, config, nullptr};
        for (const char *const *envp : {no_list, no_config, no_home, home_twice, list_twice, mismatch, unbound,
                                        module_path, isolation, wider, other_list, empty_list, kClean})
            CHECK(!helper_home_ordinal(*bound, envp));
    }

    // With the bound directory in place the environment is admitted, and nothing else is.
    Journal j({1, 2});
    const Reservation r = j.reservation();
    uint32_t n = 0;
    CHECK(check_helper_environment(r, j.env(2).get(), {"/nonexistent/configuration.yaml"}, &n).ok && n == 2);
    CHECK(check_helper_environment(r, j.env(1).get(), {}, &n).ok && n == 1);
    const std::string list = "LIBCAMERA_PIPELINES_MATCH_LIST=ipu3";
    const Env plain({"LC_ALL=C"}), elsewhere({list, "HOME=" + j.root, "XDG_CONFIG_HOME=" + j.root});
    const Env libcamera({list, "HOME=" + j.home().path, "XDG_CONFIG_HOME=" + j.home().path, "LIBCAMERA_SOFTISP_MODE=cpu"});
    const Env listless({"HOME=" + j.home().path, "XDG_CONFIG_HOME=" + j.home().path});
    for (const Env *env : {&plain, &elsewhere, &libcamera, &listless}) {
        Verdict v = check_helper_environment(r, env->get(), {}, &n);
        CHECK(!v.ok && v.reason == "environment");
    }
    Verdict configured = check_helper_environment(r, j.env().get(), {j.verdict().path}, &n);
    CHECK(!configured.ok && configured.reason == "configuration");
    GuardCore g(r, j.env(2).get(), -1);
    CHECK(g.environment(j.env(2).get(), {}).ok);
    // The launch is fixed when the guard is built: a later environment naming another is refused.
    Verdict moved = g.environment(j.env(1).get(), {});
    CHECK(!moved.ok && moved.reason == "environment");
}

void helper_home_identity_must_match()
{
    Journal j;
    const BoundPath home = j.home();
    CHECK(check_helper_home(home).ok);
    auto refused = [](const BoundPath &b) {
        Verdict v = check_helper_home(b);
        return !v.ok && v.reason == "helper-home";
    };
    BoundPath wrong = home;
    wrong.inode++;
    CHECK(refused(wrong));
    wrong = home;
    wrong.major++;
    CHECK(refused(wrong));
    wrong = home;
    wrong.minor++;
    CHECK(refused(wrong));
    wrong = home;
    wrong.uid++;
    CHECK(refused(wrong));
    for (mode_t mode : {0755, 0750, 0500, 01700}) {
        CHECK(chmod(home.path.c_str(), mode) == 0);
        CHECK(refused(home));
    }
    CHECK(chmod(home.path.c_str(), 0700) == 0);
    CHECK(check_helper_home(home).ok);
    // A link to the bound directory is not the bound directory.
    BoundPath link = home;
    link.path = j.root + "/link";
    CHECK(symlink(home.path.c_str(), link.path.c_str()) == 0);
    CHECK(refused(link));
    // Neither is a file, or nothing at all.
    BoundPath file = j.verdict();
    file.uid = getuid();
    CHECK(refused(file));
    BoundPath missing = home;
    missing.path = j.root + "/absent";
    CHECK(refused(missing));
    // The environment check reports it.
    Reservation r = j.reservation();
    uint32_t n = 0;
    CHECK(check_helper_environment(r, j.env().get(), {}, &n).ok);
    r.helper_bindings.at(1).first.inode++;
    Verdict v = check_helper_environment(r, j.env().get(), {}, &n);
    CHECK(!v.ok && v.reason == "helper-home");
}

void b03_environment_rule_is_unchanged()
{
    // Without a helper-home record HOME is refused as before, whatever it names.
    const Reservation r = phased();
    CHECK(r.helper_bindings.empty());
    const Env home({"HOME=/root"}), config({"XDG_CONFIG_HOME=/root"}), libcamera({"LIBCAMERA_SOFTISP_MODE=cpu"});
    const Env journal({"HOME=/run/book2-lab/journal/helper-home.1",
                       "XDG_CONFIG_HOME=/run/book2-lab/journal/helper-home.1"});
    const Env clean({"LC_ALL=C"});
    char path[] = "/tmp/book2-lab-b03-config-XXXXXX";
    int fd = mkstemp(path);
    CHECK(fd >= 0);
    for (const Env *env : {&home, &config, &libcamera, &journal, &clean}) {
        for (const std::vector<std::string> &paths :
             {std::vector<std::string> {}, std::vector<std::string> {path}}) {
            uint32_t n = 7;
            const Verdict want = check_environment(env->get(), paths);
            const Verdict got = check_helper_environment(r, env->get(), paths, &n);
            CHECK(got.ok == want.ok && got.reason == want.reason && n == 7);
            GuardCore g(r, env->get(), -1);
            const Verdict core = g.environment(env->get(), paths);
            CHECK(core.ok == want.ok && core.reason == want.reason);
        }
    }
    close(fd);
    unlink(path);
    Verdict v = check_helper_environment(r, journal.get(), {}, nullptr);
    CHECK(!v.ok && v.reason == "environment");
    CHECK(check_helper_environment(r, clean.get(), {}, nullptr).ok);
}

void verdict_goes_to_descriptor_3_without_a_home_record()
{
    CHECK(GuardCore::kDescriptor == 3);
    {
        // An admitted discovery: B03's one line, and nothing for a phase.
        Pipe out;
        GuardCore g(phased(), kClean, out.sink());
        g.discovered();
        CHECK(out.text().empty());
        CHECK(g.final_check(kSteady).ok);
        CHECK(out.text() == "VERDICT admit\n");
        CHECK(g.final_check(kSteady).ok);
        CHECK(g.admit_phase(Phase::Configure, kSteady) == 0);
        CHECK(g.complete_phase(kSteady) == 0);
        CHECK(out.text().empty());
        // Nor for a latch after the admit: the pipe carries one line.
        CHECK(g.refuse("identity") == -EPERM && g.latch() == "refuse identity");
        CHECK(out.text().empty());
    }
    {
        // A refusal: its line once, and no admit after it.
        Pipe out;
        GuardCore g(phased(), kClean, out.sink());
        CHECK(g.refuse("identity") == -EPERM);
        CHECK(out.text() == "VERDICT refuse identity\n");
        CHECK(g.refuse("snapshot", true) == -EPERM);
        Verdict v = g.final_check(kSteady);
        CHECK(!v.ok && v.reason == "refuse identity");
        CHECK(out.text().empty());
    }
    {
        // A hold found by the final recheck.
        Pipe out;
        GuardCore g(phased(), kClean, out.sink());
        Verdict v = g.final_check([] { return Verdict {false, "link-state"}; });
        CHECK(!v.ok && v.reason == "hold link-state");
        CHECK(out.text() == "VERDICT hold link-state\n");
    }
    {
        // No reservation: latched from the start, reported at the first refusal.
        Pipe out;
        GuardCore g(std::nullopt, kClean, out.sink());
        CHECK(g.latch() == "refuse reservation" && out.text().empty());
        Verdict v = g.final_check(kSteady);
        CHECK(!v.ok && v.reason == "refuse reservation");
        CHECK(out.text() == "VERDICT refuse reservation\n");
    }
}

void verdict_file_is_selected_by_the_home_ordinal()
{
    Journal j({1, 2});
    Pipe b03;
    {
        GuardCore g(j.reservation(), j.env(2).get(), b03.sink());
        g.discovered();
        CHECK(g.final_check(kSteady).ok);
        CHECK(j.label(2) == "VERDICT discovery admit\n");
        CHECK(g.admit_phase(Phase::Configure, kSteady) == 0 && g.complete_phase(kSteady) == 0);
        CHECK(j.label(2) == "VERDICT discovery admit\nVERDICT configure admit\n");
        CHECK(j.label(1).empty());
    }
    {
        GuardCore g(j.reservation(), j.env(1).get(), b03.sink());
        CHECK(g.refuse("identity") == -EPERM);
        CHECK(j.label(1) == "VERDICT refuse identity\n");
        // The second launch's lines are appended to, never truncated or rewritten.
        CHECK(j.label(2) == "VERDICT discovery admit\nVERDICT configure admit\n");
    }
    {
        // An environment that selects no launch gets no label at all.
        GuardCore g(j.reservation(), kClean, b03.sink());
        Verdict v = g.environment(kClean, {});
        CHECK(!v.ok && v.reason == "environment");
        CHECK(g.refuse(v.reason) == -EPERM && g.latch() == "refuse environment");
        CHECK(j.label(1) == "VERDICT refuse identity\n");
    }
    // With a helper-home record nothing ever goes to B03's descriptor.
    CHECK(b03.text().empty());
}

void verdict_file_must_match_its_record_and_not_be_a_symlink()
{
    Journal j;
    Pipe b03;
    auto flags = [](int fd) { return std::pair {fcntl(fd, F_GETFL), fcntl(fd, F_GETFD)}; };
    int fd = open_bound_verdict(j.verdict());
    CHECK(fd >= 0);
    if (fd >= 0) {
        const auto [fl, fdfl] = flags(fd);
        CHECK((fl & O_ACCMODE) == O_WRONLY && (fl & O_APPEND) && (fdfl & FD_CLOEXEC));
        close(fd);
    }
    // Another inode or filesystem in the record: no descriptor, no label, the same decisions.
    for (int field = 0; field < 3; field++) {
        Reservation r = j.reservation();
        BoundPath &record = r.helper_bindings.at(1).second;
        if (field == 0)
            record.inode++;
        else if (field == 1)
            record.major++;
        else
            record.minor++;
        CHECK(open_bound_verdict(record) == -1);
        GuardCore g(r, j.env().get(), b03.sink());
        g.discovered();
        CHECK(g.environment(j.env().get(), {}).ok);
        CHECK(g.final_check(kSteady).ok);
        CHECK(g.admit_phase(Phase::Configure, kSteady) == 0);
        CHECK(g.refuse("identity") == -EPERM && g.latch() == "refuse identity");
        CHECK(j.label().empty());
    }
    // A link in its place is not followed, even to a file the record would match.
    const std::string target = j.root + "/target";
    CHECK(rename(j.verdict().path.c_str(), target.c_str()) == 0);
    CHECK(symlink(target.c_str(), j.verdict().path.c_str()) == 0);
    CHECK(open_bound_verdict(j.verdict()) == -1);
    {
        GuardCore g(j.reservation(), j.env().get(), b03.sink());
        CHECK(g.refuse("identity") == -EPERM);
    }
    CHECK(file_text(target).empty());
    // A missing file is not created.
    CHECK(unlink(j.verdict().path.c_str()) == 0);
    CHECK(open_bound_verdict(j.verdict()) == -1);
    {
        GuardCore g(j.reservation(), j.env().get(), b03.sink());
        CHECK(g.refuse("identity") == -EPERM);
    }
    CHECK(access(j.verdict().path.c_str(), F_OK) != 0 && errno == ENOENT);
    // A directory there is not a verdict file.
    BoundPath dir = j.home();
    CHECK(open_bound_verdict(dir) == -1);
    CHECK(b03.text().empty());
}

void helper_home_stays_empty()
{
    Journal j;
    const Reservation r = j.reservation();
    // A whole run, labels included, leaves nothing in the home.
    {
        GuardCore g(r, j.env().get(), -1);
        g.discovered();
        CHECK(g.environment(j.env().get(), {}).ok);
        CHECK(g.final_check(kSteady).ok);
        for (Phase phase : {Phase::Configure, Phase::Start, Phase::Stop})
            CHECK(g.admit_phase(phase, kSteady) == 0 && g.complete_phase(kSteady) == 0);
        CHECK(g.refuse("identity", true) == -EPERM);
    }
    CHECK(entries_of(j.home().path).empty());
    CHECK(entries_of(j.root) == (std::vector<std::string> {"guard-verdict.1", "helper-home.1"}) ||
          entries_of(j.root) == (std::vector<std::string> {"helper-home.1", "guard-verdict.1"}));
    CHECK(!j.label().empty());
    CHECK(check_helper_home(j.home()).ok);
    // Anything in it, a libcamera configuration directory included, refuses the home.
    const std::string file = j.home().path + "/configuration.yaml", sub = j.home().path + "/.config";
    int fd = open(file.c_str(), O_WRONLY | O_CREAT | O_EXCL | O_CLOEXEC, 0600);
    CHECK(fd >= 0);
    close(fd);
    Verdict v = check_helper_home(j.home());
    CHECK(!v.ok && v.reason == "helper-home");
    uint32_t n = 0;
    v = check_helper_environment(r, j.env().get(), {}, &n);
    CHECK(!v.ok && v.reason == "helper-home");
    CHECK(unlink(file.c_str()) == 0 && check_helper_home(j.home()).ok);
    CHECK(mkdir(sub.c_str(), 0700) == 0);
    CHECK(!check_helper_home(j.home()).ok);
    CHECK(rmdir(sub.c_str()) == 0 && check_helper_home(j.home()).ok);
}

void first_latch_is_never_rewritten()
{
    Journal j;
    {
        GuardCore g(j.reservation(), j.env().get(), -1);
        g.discovered();
        CHECK(g.final_check(kSteady).ok);
        CHECK(g.refuse("identity") == -EPERM);
        CHECK(g.refuse("snapshot") == -EPERM);
        CHECK(g.refuse("link-state", true) == -EPERM);
        CHECK(g.latch() == "refuse identity");
        // Nothing is admitted or labelled after it.
        CHECK(g.admit_phase(Phase::Configure, kSteady) == -EPERM);
        CHECK(g.complete_phase(kSteady) == -EPERM);
        Verdict v = g.final_check([] { return Verdict {false, "version"}; });
        CHECK(!v.ok && v.reason == "refuse identity");
        CHECK(g.latch() == "refuse identity");
    }
    CHECK(j.label() == "VERDICT discovery admit\nVERDICT refuse identity\n");
    // A hold is a latch like a refusal.
    Journal k;
    {
        GuardCore g(k.reservation(), k.env().get(), -1);
        g.discovered();
        CHECK(g.admit_phase(Phase::Configure, kSteady) == 0);
        CHECK(g.complete_phase([] { return Verdict {false, "link-state"}; }) == -EPERM);
        CHECK(g.refuse("identity") == -EPERM);
        CHECK(g.latch() == "hold link-state");
    }
    CHECK(k.label() == "VERDICT hold link-state\n");
}

void phase_admits_are_written_once_each()
{
    Journal j;
    {
        GuardCore g(j.reservation(), j.env().get(), -1);
        g.discovered();
        CHECK(g.final_check(kSteady).ok && g.final_check(kSteady).ok);
        for (Phase phase : {Phase::Configure, Phase::Start, Phase::Stop}) {
            CHECK(g.admit_phase(phase, kSteady) == 0);
            // Entering a phase is not completing it.
            CHECK(j.label().find(std::string("VERDICT ") + phase_name(phase)) == std::string::npos);
            CHECK(g.complete_phase(kSteady) == 0 && g.complete_phase(kSteady) == 0);
            CHECK(g.final_check(kSteady).ok);
        }
        CHECK(g.latch().empty());
    }
    CHECK(j.label() == "VERDICT discovery admit\nVERDICT configure admit\nVERDICT start admit\nVERDICT stop admit\n");
    CHECK(std::string(phase_name(Phase::Discovery)) == "discovery");
}

void effects_match_only_their_phase()
{
    // The grammar: a phase word before the kind, and the capture kinds only under one.
    auto contract = parse_contract(phased_contract());
    CHECK(contract.has_value());
    if (contract) {
        CHECK(contract->effects.size() == 17);
        CHECK(contract->effects[2].phase == Phase::Discovery && contract->effects[3].phase == Phase::Configure &&
              contract->effects[9].phase == Phase::Start && contract->effects[16].phase == Phase::Stop);
        auto again = parse_contract(serialize(*contract).replace(0, std::string("BOOK2_LAB_RESERVATION_V1 ").size(),
                                                                 "BOOK2_LAB_CONTRACT_V1"));
        CHECK(again && again->effects == contract->effects);
    }
    for (const char *line : {
             "effect reqbufs ipu3-cio2_0 4 4",                           // capture kinds need a phase
             "effect streamon ipu3-cio2_0",
             "effect streamoff ipu3-cio2_0",
             "effect subscribe ipu3-csi2_0 0x4",
             "effect unsubscribe ipu3-csi2_0 0x4",
             "effect sel ipu3-imgu_0 0 0x0 0,0,2592x1944",
             "effect fmt ipu3-cio2_0 video 0x9 0x30316269 2592x1944",
             "effect discovery streamon ipu3-cio2_0",                    // discovery lines carry no phase word
             "effect finish streamon ipu3-cio2_0",
             "effect start start streamon ipu3-cio2_0",
             "effect start",
             "effect start streamon",
             "effect start streamon ipu3-cio2_0 extra",
             "effect start reqbufs ipu3-cio2_0 4",
             "effect start reqbufs ipu3-cio2_0 4 2",                     // neither MMAP nor DMABUF
             "effect start reqbufs ipu3-cio2_0 four 4",
             "effect start subscribe ipu3-csi2_0 4",                     // the event type is hex
             "effect configure sel ipu3-imgu_0 0 0x0 0,0,2592",
             "effect configure sel ipu3-imgu_0 0 0x0 0,2592x1944",
             "effect configure sel ipu3-imgu_0 1 0x0 -0,0,2592x1944",          // one spelling of zero
             "effect configure sel ipu3-imgu_0 1 0x0 0,2147483648,2592x1944",
             "effect configure fmt ipu3-cio2_0 video 9 0x30316269 2592x1944",
             "effect configure fmt ipu3-cio2_0 video 0x9 0x30316269",
             "effect configure fmt ov5693_2-0036 0 0x3007 2592x1944",    // a subdevice format keeps its result code
             "effect configure fmt ov5693_2-0036 0 0x3008 2592x1944 0x3008", // one target, two values, one phase
             "effect configure fmt ipu3-cio2_0 video 0x9 0x30316269 1296x972",
             "effect configure sel ipu3-imgu_0 0 0x0 0,0,1296x972",
         })
        CHECK(!parse_contract(phased_contract(std::string(line) + "\n")));
    // A target may take another value in another phase: the phases order them.
    CHECK(parse_contract(phased_contract("effect start fmt ov5693_2-0036 0 0x3008 1296x972 0x3008\n")).has_value());
    CHECK(parse_contract(phased_contract("effect stop ctrl ipu3-imgu_0 0x981ac0=1\n")).has_value());
    CHECK(parse_contract(phased_contract("effect configure sel ipu3-imgu_0 0 0x0 -4,-2,1296x972\n")) == std::nullopt);
    CHECK(parse_contract(phased_contract("effect configure sel ipu3-imgu_0 1 0x0 -4,-2,1296x972\n")).has_value());
    // B03's replay reads the discovery lines alone.
    CHECK(driver_records(phased()) == driver_records(reserved()));

    const std::vector<std::pair<uint32_t, int32_t>> mode = {{0x981ac0, 0}}, flips = {{0x980914, 0}, {0x980915, 0}};
    {
        // Listed for configure: refused during discovery.
        auto g = core_at(Phase::Discovery);
        CHECK(controls(*g, "ipu3-imgu_0", mode) == -EPERM);
        CHECK(g->latch() == "refuse unlisted-effect ctrl ipu3-imgu_0 0x981ac0=0");
    }
    {
        // Admitted in configure, once.
        auto g = core_at(Phase::Configure);
        CHECK(controls(*g, "ipu3-imgu_0", mode) == 0);
        CHECK(controls(*g, "ipu3-imgu_0", mode) == -EPERM);
        CHECK(g->latch() == "refuse effect-reused configure ctrl ipu3-imgu_0 0x981ac0=0");
    }
    {
        // Listed for discovery: admitted there, refused in configure.
        auto g = core_at(Phase::Discovery);
        CHECK(controls(*g, kSensor, flips) == 0);
        auto late = core_at(Phase::Configure);
        CHECK(controls(*late, kSensor, flips) == -EPERM);
        CHECK(late->latch() == "refuse unlisted-effect configure ctrl ov5693_2-0036 0x980914=0,0x980915=0");
    }
    {
        // Listed for start: refused in configure and in stop.
        CHECK(stream(*core_at(Phase::Start), kFrontVideo, true) == 0);
        auto early = core_at(Phase::Configure);
        CHECK(stream(*early, kFrontVideo, true) == -EPERM);
        CHECK(early->latch() == "refuse unlisted-effect configure streamon ipu3-cio2_0");
        auto late = core_at(Phase::Stop);
        CHECK(stream(*late, kFrontVideo, true) == -EPERM);
        CHECK(stream(*streaming(), kFrontVideo, true) == -EPERM); // and once only
    }
    {
        // Phases are entered in order, after discovery, and once each.
        GuardCore g(phased(), kClean, -1);
        CHECK(g.admit_phase(Phase::Configure, kSteady) == -EPERM && g.latch() == "refuse discovery");
        for (Phase skipped : {Phase::Start, Phase::Stop, Phase::Discovery}) {
            auto h = core_at(Phase::Discovery);
            CHECK(h->admit_phase(skipped, kSteady) == -EPERM && h->latch() == "refuse phase-order");
        }
        auto again = core_at(Phase::Configure);
        CHECK(again->admit_phase(Phase::Configure, kSteady) == -EPERM && again->latch() == "refuse phase-order");
        auto back = core_at(Phase::Stop);
        CHECK(back->admit_phase(Phase::Start, kSteady) == -EPERM);
        auto changed = core_at(Phase::Configure);
        CHECK(changed->admit_phase(Phase::Start, [] { return Verdict {false, "version"}; }) == -EPERM);
        CHECK(changed->latch() == "refuse version" && changed->phase() == Phase::Configure);
        auto unfinished = core_at(Phase::Discovery);
        CHECK(unfinished->complete_phase(kSteady) == -EPERM && unfinished->latch() == "refuse phase-order");
    }
}

void buffer_window_opens_at_successful_reqbufs()
{
    {
        // No window before the queue's listed REQBUFS.
        auto g = core_at(Phase::Start);
        CHECK(buffer(*g, kFrontVideo, VIDIOC_QBUF) == -EPERM);
        CHECK(g->latch() == "refuse buffer-window ipu3-cio2_0" && g->counts() == GuardCore::Counts {});
    }
    {
        // Nor between its admission and its return.
        auto g = core_at(Phase::Start);
        v4l2_requestbuffers req {};
        req.count = 4;
        req.memory = V4L2_MEMORY_DMABUF;
        const std::string e = kFrontVideo;
        CHECK(g->admit_request(&e, VIDIOC_REQBUFS, &req, kSteady) == 0);
        CHECK(buffer(*g, kFrontVideo, VIDIOC_QBUF) == -EPERM);
    }
    auto g = core_at(Phase::Start);
    CHECK(reqbufs(*g, kFrontVideo, 4, V4L2_MEMORY_DMABUF) == 0);
    for (unsigned long number : {VIDIOC_QUERYBUF, VIDIOC_QBUF, VIDIOC_QBUF, VIDIOC_DQBUF})
        CHECK(buffer(*g, kFrontVideo, number) == 0);
    CHECK(g->counts().buffer == 4 && g->latch().empty());
    // The window is its queue's alone.
    CHECK(buffer(*core_at(Phase::Start), kViewfinder, VIDIOC_QBUF) == -EPERM);
    {
        auto other = core_at(Phase::Start);
        CHECK(reqbufs(*other, kFrontVideo, 4, V4L2_MEMORY_DMABUF) == 0);
        CHECK(buffer(*other, kViewfinder, VIDIOC_QBUF) == -EPERM);
        CHECK(other->latch() == "refuse buffer-window ipu3-imgu_0_viewfinder");
    }
    // It closes when the listed REQBUFS 0 is admitted, before that call returns.
    CHECK(g->admit_phase(Phase::Stop, kSteady) == 0);
    CHECK(buffer(*g, kFrontVideo, VIDIOC_DQBUF) == 0);
    v4l2_requestbuffers release {};
    release.memory = V4L2_MEMORY_DMABUF;
    const std::string e = kFrontVideo;
    CHECK(g->admit_request(&e, VIDIOC_REQBUFS, &release, kSteady) == 0);
    CHECK(buffer(*g, kFrontVideo, VIDIOC_QBUF) == -EPERM);
    CHECK(g->latch() == "refuse buffer-window ipu3-cio2_0" && g->counts().buffer == 5);
}

void buffer_window_stays_closed_after_failed_reqbufs()
{
    // A failed call opens nothing; the listed effect is spent all the same.
    for (int result : {-ENOMEM, -EPERM, -EINVAL}) {
        auto g = core_at(Phase::Start);
        CHECK(reqbufs(*g, kFrontVideo, 4, V4L2_MEMORY_DMABUF, result) == 0);
        CHECK(g->latch().empty());
        CHECK(buffer(*g, kFrontVideo, VIDIOC_QBUF) == -EPERM);
        CHECK(g->latch() == "refuse buffer-window ipu3-cio2_0");
        auto again = core_at(Phase::Start);
        CHECK(reqbufs(*again, kFrontVideo, 4, V4L2_MEMORY_DMABUF, result) == 0);
        CHECK(reqbufs(*again, kFrontVideo, 4, V4L2_MEMORY_DMABUF) == -EPERM);
        CHECK(again->latch() == "refuse effect-reused start reqbufs ipu3-cio2_0 4 4");
    }
    // A hold found after the call keeps it closed too.
    auto g = core_at(Phase::Start);
    v4l2_requestbuffers req {};
    req.count = 4;
    req.memory = V4L2_MEMORY_DMABUF;
    const std::string e = kFrontVideo;
    CHECK(g->admit_request(&e, VIDIOC_REQBUFS, &req, kSteady) == 0);
    g->settle(0, [] { return Verdict {false, "link-state"}; });
    CHECK(g->latch() == "hold link-state");
    CHECK(buffer(*g, kFrontVideo, VIDIOC_QBUF) == -EPERM && g->counts().buffer == 0);
}

void export_then_import_windows_are_separate()
{
    auto g = core_at(Phase::Configure);
    // The allocator's export: MMAP buffers queried and exported, then freed.
    CHECK(reqbufs(*g, kViewfinder, 4, V4L2_MEMORY_MMAP) == 0);
    for (int i = 0; i < 4; i++)
        CHECK(buffer(*g, kViewfinder, VIDIOC_QUERYBUF) == 0 && buffer(*g, kViewfinder, VIDIOC_EXPBUF) == 0);
    CHECK(reqbufs(*g, kViewfinder, 0, V4L2_MEMORY_MMAP) == 0);
    CHECK(g->counts().buffer == 8);
    {
        // Freed means closed: the export window admits nothing later.
        auto closed = core_at(Phase::Configure);
        CHECK(reqbufs(*closed, kViewfinder, 4, V4L2_MEMORY_MMAP) == 0);
        CHECK(reqbufs(*closed, kViewfinder, 0, V4L2_MEMORY_MMAP) == 0);
        CHECK(buffer(*closed, kViewfinder, VIDIOC_EXPBUF) == -EPERM);
        CHECK(closed->latch() == "refuse buffer-window ipu3-imgu_0_viewfinder");
    }
    // The import window is a new one, and exports nothing.
    CHECK(g->admit_phase(Phase::Start, kSteady) == 0);
    CHECK(buffer(*core_at(Phase::Start), kViewfinder, VIDIOC_QBUF) == -EPERM);
    CHECK(reqbufs(*g, kViewfinder, 4, V4L2_MEMORY_DMABUF) == 0);
    CHECK(buffer(*g, kViewfinder, VIDIOC_QBUF) == 0 && buffer(*g, kViewfinder, VIDIOC_DQBUF) == 0);
    CHECK(g->counts().buffer == 10);
    CHECK(buffer(*g, kViewfinder, VIDIOC_EXPBUF) == -EPERM);
    CHECK(g->latch() == "refuse buffer-window ipu3-imgu_0_viewfinder" && g->counts().buffer == 10);
}

void streaming_controls_admit_only_exposure_and_gain_in_pinned_range()
{
    auto g = streaming();
    const std::vector<std::vector<std::pair<uint32_t, int32_t>>> admitted = {
        {{kExposure, 1}}, {{kExposure, 1976}}, {{kGain, 1}}, {{kGain, 127}},
        {{kExposure, 800}, {kGain, 16}}, {{kGain, 16}, {kExposure, 800}},
    };
    for (const auto &set : admitted)
        CHECK(controls(*g, kSensor, set) == 0);
    CHECK(g->counts().control == 6 && g->latch().empty());
    // They are counted, not listed: no effect is spent and no recheck is owed.
    CHECK(std::count(g->ledger().used.begin(), g->ledger().used.end(), true) == 2);
    CHECK(buffer(*g, kFrontVideo, VIDIOC_QBUF) == 0);

    struct Case {
        const char *entity;
        std::vector<std::pair<uint32_t, int32_t>> set;
        uint32_t which = V4L2_CTRL_WHICH_CUR_VAL;
    };
    const Case refused[] = {
        {kSensor, {{kExposure, 0}}},
        {kSensor, {{kExposure, 1977}}},
        {kSensor, {{kExposure, -1}}},
        {kSensor, {{kGain, 0}}},
        {kSensor, {{kGain, 128}}},
        {kSensor, {{kExposure, 800}, {kGain, 128}}},
        {kSensor, {{0x980914, 0}}},                  // a flip
        {kSensor, {{kExposure, 800}, {0x9e0901, 63591}}}, // exposure with VBLANK
        {kSensor, {{0x9f0903, 0}}},                  // the test pattern
        {"ov7251_4-0060", {{kExposure, 800}}},       // another sensor
        {"ipu3-imgu_0", {{kExposure, 800}}},
        {kSensor, {{kExposure, 800}}, V4L2_CTRL_WHICH_DEF_VAL},
        {kSensor, {}},
    };
    for (const Case &c : refused) {
        auto h = streaming();
        CHECK(controls(*h, c.entity, c.set, c.which) == -EPERM);
        CHECK(h->counts().control == 0 && h->latch().rfind("refuse unlisted-effect", 0) == 0);
    }
    {
        // Only between the front CIO2 STREAMON and STREAMOFF.
        auto before = core_at(Phase::Start);
        CHECK(reqbufs(*before, kFrontVideo, 4, V4L2_MEMORY_DMABUF) == 0);
        CHECK(controls(*before, kSensor, {{kExposure, 800}}) == -EPERM);
        CHECK(before->latch() == "refuse unlisted-effect start ctrl ov5693_2-0036 0x980911=800");
        auto failed = core_at(Phase::Start);
        CHECK(reqbufs(*failed, kFrontVideo, 4, V4L2_MEMORY_DMABUF) == 0);
        CHECK(stream(*failed, kFrontVideo, true, -EIO) == 0);
        CHECK(controls(*failed, kSensor, {{kExposure, 800}}) == -EPERM);
        // Nor between the admission of that STREAMON and its return.
        auto unsettled = core_at(Phase::Start);
        CHECK(reqbufs(*unsettled, kFrontVideo, 4, V4L2_MEMORY_DMABUF) == 0);
        int on = V4L2_BUF_TYPE_VIDEO_CAPTURE_MPLANE;
        const std::string queue = kFrontVideo;
        CHECK(unsettled->admit_request(&queue, VIDIOC_STREAMON, &on, kSteady) == 0);
        CHECK(controls(*unsettled, kSensor, {{kExposure, 800}}) == -EPERM);
        auto after = streaming();
        CHECK(after->admit_phase(Phase::Stop, kSteady) == 0);
        CHECK(controls(*after, kSensor, {{kExposure, 800}}) == 0);
        int type = V4L2_BUF_TYPE_VIDEO_CAPTURE_MPLANE;
        const std::string e = kFrontVideo;
        CHECK(after->admit_request(&e, VIDIOC_STREAMOFF, &type, kSteady) == 0);
        after->settle(0, kSteady);
        CHECK(controls(*after, kSensor, {{kExposure, 800}}) == -EPERM);
        CHECK(after->counts().control == 1);
    }
}

void latched_guard_refuses_every_later_listed_effect()
{
    auto g = core_at(Phase::Configure);
    CHECK(reqbufs(*g, kViewfinder, 4, V4L2_MEMORY_MMAP) == 0);
    const std::vector<bool> used = g->ledger().used;
    CHECK(g->refuse("identity") == -EPERM);
    // Every effect listed for the phase, and the phases after it.
    CHECK(controls(*g, "ipu3-imgu_0", {{0x981ac0, 0}}) == -EPERM);
    v4l2_subdev_format fmt {};
    fmt.which = V4L2_SUBDEV_FORMAT_ACTIVE;
    fmt.format.code = 0x3007;
    fmt.format.width = 2592;
    fmt.format.height = 1944;
    CHECK(request(*g, kSensor, VIDIOC_SUBDEV_S_FMT, &fmt) == -EPERM);
    v4l2_format video {};
    video.type = V4L2_BUF_TYPE_VIDEO_CAPTURE_MPLANE;
    video.fmt.pix_mp.pixelformat = 0x30316269;
    video.fmt.pix_mp.width = 2592;
    video.fmt.pix_mp.height = 1944;
    CHECK(request(*g, kFrontVideo, VIDIOC_S_FMT, &video) == -EPERM);
    v4l2_subdev_selection sel {};
    sel.which = V4L2_SUBDEV_FORMAT_ACTIVE;
    sel.r.width = 2592;
    sel.r.height = 1944;
    CHECK(request(*g, "ipu3-imgu_0", VIDIOC_SUBDEV_S_SELECTION, &sel) == -EPERM);
    CHECK(reqbufs(*g, kViewfinder, 0, V4L2_MEMORY_MMAP) == -EPERM);
    CHECK(g->admit_media_request(MEDIA_IOC_SETUP_LINK, [] { return std::optional<Effect> {Effect {}}; }, kSteady) ==
          -EPERM);
    CHECK(g->admit_phase(Phase::Start, kSteady) == -EPERM);
    CHECK(stream(*g, kFrontVideo, true) == -EPERM);
    v4l2_event_subscription sub {};
    sub.type = V4L2_EVENT_FRAME_SYNC;
    CHECK(request(*g, "ipu3-csi2_0", VIDIOC_SUBSCRIBE_EVENT, &sub) == -EPERM);
    CHECK(request(*g, "ipu3-csi2_0", VIDIOC_UNSUBSCRIBE_EVENT, &sub) == -EPERM);
    CHECK(stream(*g, kFrontVideo, false) == -EPERM);
    // Nothing was spent, entered or relabelled.
    CHECK(g->ledger().used == used && g->phase() == Phase::Configure && g->latch() == "refuse identity");
    // The same calls on a guard that never latched are the listed effects.
    auto h = core_at(Phase::Configure);
    CHECK(controls(*h, "ipu3-imgu_0", {{0x981ac0, 0}}) == 0);
    CHECK(request(*h, kSensor, VIDIOC_SUBDEV_S_FMT, &fmt) == 0);
    CHECK(request(*h, kFrontVideo, VIDIOC_S_FMT, &video) == 0);
    CHECK(request(*h, "ipu3-imgu_0", VIDIOC_SUBDEV_S_SELECTION, &sel) == 0);
    CHECK(reqbufs(*h, kViewfinder, 4, V4L2_MEMORY_MMAP) == 0 && reqbufs(*h, kViewfinder, 0, V4L2_MEMORY_MMAP) == 0);
    CHECK(h->admit_phase(Phase::Start, kSteady) == 0);
    CHECK(reqbufs(*h, kViewfinder, 4, V4L2_MEMORY_DMABUF) == 0 && reqbufs(*h, kFrontVideo, 4, V4L2_MEMORY_DMABUF) == 0);
    CHECK(stream(*h, kFrontVideo, true) == 0);
    CHECK(request(*h, "ipu3-csi2_0", VIDIOC_SUBSCRIBE_EVENT, &sub) == 0);
    CHECK(h->admit_phase(Phase::Stop, kSteady) == 0);
    CHECK(request(*h, "ipu3-csi2_0", VIDIOC_UNSUBSCRIBE_EVENT, &sub) == 0);
    CHECK(stream(*h, kFrontVideo, false) == 0);
    CHECK(reqbufs(*h, kFrontVideo, 0, V4L2_MEMORY_DMABUF) == 0 && reqbufs(*h, kViewfinder, 0, V4L2_MEMORY_DMABUF) == 0);
    CHECK(h->latch().empty());
    // All 14 phase lines were spent, and none of discovery's three.
    CHECK(std::count(h->ledger().used.begin(), h->ledger().used.end(), true) == 14);
    CHECK(!h->ledger().used[0] && !h->ledger().used[1] && !h->ledger().used[2]);
}

void post_latch_counted_calls_return_the_latch()
{
    auto g = streaming();
    CHECK(buffer(*g, kFrontVideo, VIDIOC_QBUF) == 0 && controls(*g, kSensor, {{kExposure, 800}}) == 0);
    const GuardCore::Counts before = g->counts();
    CHECK(before.buffer == 1 && before.control == 1);
    CHECK(g->refuse("link-state", true) == -EPERM);
    // The windows are still open; the latch answers first.
    for (unsigned long number : {VIDIOC_QBUF, VIDIOC_DQBUF, VIDIOC_QUERYBUF, VIDIOC_EXPBUF})
        CHECK(buffer(*g, kFrontVideo, number) == -EPERM);
    CHECK(controls(*g, kSensor, {{kExposure, 800}}) == -EPERM && controls(*g, kSensor, {{kGain, 16}}) == -EPERM);
    CHECK(g->counts() == before && g->latch() == "hold link-state");
}

void post_latch_reads_stay_admitted()
{
    const unsigned long discovery[] = {VIDIOC_QUERYCAP,        VIDIOC_ENUM_FMT,           VIDIOC_G_FMT,
                                       VIDIOC_G_SELECTION,     VIDIOC_QUERY_EXT_CTRL,     VIDIOC_G_EXT_CTRLS,
                                       VIDIOC_SUBDEV_G_FMT,    VIDIOC_SUBDEV_G_SELECTION, VIDIOC_SUBDEV_S_CLIENT_CAP,
                                       VIDIOC_SUBDEV_QUERYCAP, VIDIOC_QUERYMENU};
    for (Phase phase : {Phase::Discovery, Phase::Configure, Phase::Start, Phase::Stop}) {
        auto g = core_at(phase);
        CHECK(g->refuse("identity") == -EPERM);
        for (unsigned long number : discovery)
            CHECK(request(*g, kSensor, number, nullptr) == 0);
        for (unsigned long number : {MEDIA_IOC_DEVICE_INFO, MEDIA_IOC_G_TOPOLOGY, MEDIA_IOC_ENUM_ENTITIES})
            CHECK(g->admit_media_request(number, [] { return std::optional<Effect> {}; }, kSteady) == 0);
        // Reading a frame event changes only the open file, and is known once a phase is entered.
        CHECK(request(*g, "ipu3-csi2_0", VIDIOC_DQEVENT, nullptr) == (phase == Phase::Discovery ? -EPERM : 0));
        CHECK(g->latch() == "refuse identity");
    }
}

void unknown_requests_stay_refused()
{
    // During discovery the capture requests are unknown, as in B03.
    for (unsigned long number : {VIDIOC_REQBUFS, VIDIOC_QUERYBUF, VIDIOC_QBUF, VIDIOC_DQBUF, VIDIOC_EXPBUF,
                                 VIDIOC_STREAMON, VIDIOC_STREAMOFF, VIDIOC_S_FMT, VIDIOC_SUBSCRIBE_EVENT,
                                 VIDIOC_UNSUBSCRIBE_EVENT, VIDIOC_DQEVENT, VIDIOC_SUBDEV_S_SELECTION}) {
        CHECK(guard_class(number, false) == GuardClass::Unknown && guard_class(number, true) != GuardClass::Unknown);
        auto g = core_at(Phase::Discovery);
        CHECK(request(*g, kFrontVideo, number, nullptr) == -EPERM);
        CHECK(g->latch() == "refuse unlisted-request");
    }
    // In every phase a request outside the tables is refused, on a node or a media device.
    for (Phase phase : {Phase::Discovery, Phase::Configure, Phase::Start, Phase::Stop}) {
        for (unsigned long number : {VIDIOC_S_CTRL, VIDIOC_G_CTRL, VIDIOC_TRY_FMT, VIDIOC_S_PARM, VIDIOC_PREPARE_BUF,
                                     VIDIOC_CREATE_BUFS, VIDIOC_S_SELECTION, VIDIOC_SUBDEV_S_ROUTING,
                                     VIDIOC_SUBDEV_S_FRAME_INTERVAL, MEDIA_IOC_REQUEST_ALLOC}) {
            CHECK(guard_class(number, phase != Phase::Discovery) == GuardClass::Unknown);
            auto g = core_at(phase);
            CHECK(request(*g, kFrontVideo, number, nullptr) == -EPERM);
            CHECK(g->latch() == "refuse unlisted-request");
            auto media = core_at(phase);
            CHECK(media->admit_media_request(number, [] { return std::optional<Effect> {}; }, kSteady) == -EPERM);
            CHECK(media->latch() == "refuse unlisted-request");
        }
        // A capture request has no meaning on a media device.
        auto media = core_at(phase);
        CHECK(media->admit_media_request(VIDIOC_QBUF, [] { return std::optional<Effect> {}; }, kSteady) == -EPERM);
        CHECK(media->latch() == "refuse unlisted-request");
        // A descriptor the guard did not open has no entity: even a read is refused.
        auto stray = core_at(phase);
        CHECK(stray->admit_request(nullptr, VIDIOC_QUERYCAP, nullptr, kSteady) == -EPERM);
        CHECK(stray->latch() == "refuse unlisted-request");
        // After a latch they are refused still, and the latch keeps its reason.
        auto latched = core_at(phase);
        CHECK(latched->refuse("identity") == -EPERM);
        CHECK(request(*latched, kFrontVideo, VIDIOC_S_CTRL, nullptr) == -EPERM);
        CHECK(latched->admit_request(nullptr, VIDIOC_QUERYCAP, nullptr, kSteady) == -EPERM);
        CHECK(latched->latch() == "refuse identity");
    }
    // The requests of each class, as the guard files them.
    CHECK(guard_class(VIDIOC_S_EXT_CTRLS, false) == GuardClass::Listed && guard_class(VIDIOC_S_EXT_CTRLS, true) == GuardClass::Listed);
    CHECK(guard_class(VIDIOC_SUBDEV_S_CLIENT_CAP, false) == GuardClass::Read);
    for (unsigned long number : {VIDIOC_QUERYBUF, VIDIOC_EXPBUF, VIDIOC_QBUF, VIDIOC_DQBUF})
        CHECK(guard_class(number, true) == GuardClass::Buffer);
    for (unsigned long number : {VIDIOC_REQBUFS, VIDIOC_STREAMON, VIDIOC_STREAMOFF, VIDIOC_S_FMT, VIDIOC_SUBSCRIBE_EVENT,
                                 VIDIOC_UNSUBSCRIBE_EVENT, VIDIOC_SUBDEV_S_SELECTION})
        CHECK(guard_class(number, true) == GuardClass::Listed);
    CHECK(guard_class(VIDIOC_DQEVENT, true) == GuardClass::Read);
}

#ifdef BOOK2_LAB_DEV_RECORD_ALL
// The development trace: for the bound helper the guard admits what
// enforcement refuses and writes every decision to the verdict file.
void record_all_admits_and_records_what_enforcement_refuses()
{
    Journal j;
    {
        GuardCore g(j.reservation(), j.env().get(), -1);
        g.discovered();
        // An effect listed for another phase, a phase out of order, a request outside the tables.
        CHECK(controls(g, "ipu3-imgu_0", {{0x981ac0, 0}}) == 0);
        CHECK(g.admit_phase(Phase::Start, kSteady) == 0 && g.phase() == Phase::Start);
        CHECK(request(g, kFrontVideo, VIDIOC_S_PARM, nullptr) == 0);
        // A counted call outside its window, then the listed effect that opens it, then inside it.
        CHECK(buffer(g, kFrontVideo, VIDIOC_QBUF) == 0);
        CHECK(reqbufs(g, kFrontVideo, 4, V4L2_MEMORY_DMABUF) == 0);
        CHECK(buffer(g, kFrontVideo, VIDIOC_QBUF) == 0 && buffer(g, kFrontVideo, VIDIOC_EXPBUF) == 0);
        // A streaming control before and after the front queue streams.
        CHECK(controls(g, kSensor, {{kExposure, 800}}) == 0);
        CHECK(stream(g, kFrontVideo, true) == 0);
        CHECK(controls(g, kSensor, {{kExposure, 800}, {kGain, 16}}) == 0);
        // A request the guard cannot read as an effect.
        CHECK(controls(g, kSensor, {{kExposure, 800}}, V4L2_CTRL_WHICH_DEF_VAL) == 0);
        CHECK(g.admit_media_request(VIDIOC_S_PARM, [] { return std::optional<Effect> {}; }, kSteady) == 0);
        CHECK(g.admit_media_request(MEDIA_IOC_SETUP_LINK, [] { return std::optional<Effect> {}; }, kSteady) == 0);
        CHECK(g.latch().empty());
        // Reads are not effects and leave no line.
        CHECK(request(g, kSensor, VIDIOC_G_FMT, nullptr) == 0);
        // A changed graph or identity is still refused and latched.
        int type = V4L2_BUF_TYPE_VIDEO_CAPTURE_MPLANE;
        const std::string e = kFrontVideo;
        CHECK(g.admit_request(&e, VIDIOC_STREAMOFF, &type, [] { return Verdict {false, "version"}; }) == -EPERM);
        CHECK(g.latch() == "refuse version");
        CHECK(buffer(g, kFrontVideo, VIDIOC_QBUF) == -EPERM);
        // So is a descriptor the guard did not open.
        CHECK(g.admit_request(nullptr, VIDIOC_QUERYCAP, nullptr, kSteady) == -EPERM);
    }
    char parm[32], setup[32];
    std::snprintf(parm, sizeof(parm), "0x%lx", static_cast<unsigned long>(VIDIOC_S_PARM));
    std::snprintf(setup, sizeof(setup), "0x%lx", static_cast<unsigned long>(MEDIA_IOC_SETUP_LINK));
    const std::string want = std::string("TRACE discovery unlisted ctrl ipu3-imgu_0 0x981ac0=0\n"
                                         "TRACE discovery phase-order start\n"
                                         "TRACE start request ") + parm + " ipu3-cio2_0\n"
                             "TRACE start unwindowed QBUF ipu3-cio2_0\n"
                             "TRACE start listed start reqbufs ipu3-cio2_0 4 4\n"
                             "TRACE start counted QBUF ipu3-cio2_0\n"
                             "TRACE start unwindowed EXPBUF ipu3-cio2_0\n"
                             "TRACE start unlisted start ctrl ov5693_2-0036 0x980911=800\n"
                             "TRACE start listed start streamon ipu3-cio2_0\n"
                             "TRACE start counted ctrl ov5693_2-0036 0x980911=800,0x9e0903=16\n"
                             "TRACE start unread 0x" + std::string("c0205648") + " ov5693_2-0036\n"
                             "TRACE start request " + parm + " media\n"
                             "TRACE start unread " + setup + " media\n"
                             "VERDICT refuse version\n";
    CHECK(j.label() == want);
    if (j.label() != want)
        std::fprintf(stderr, "trace was:\n%s", j.label().c_str());
    CHECK(VIDIOC_S_EXT_CTRLS == 0xc0205648);
    // Without a bound home there is no trace and no leniency: B03 is enforced as built.
    auto b03 = core_at(Phase::Discovery);
    CHECK(controls(*b03, "ipu3-imgu_0", {{0x981ac0, 0}}) == -EPERM);
    CHECK(b03->latch() == "refuse unlisted-effect ctrl ipu3-imgu_0 0x981ac0=0");
    // Nor for a reservation with bindings whose environment selects no launch.
    GuardCore unbound(j.reservation(), kClean, -1);
    unbound.discovered();
    CHECK(unbound.admit_phase(Phase::Start, kSteady) == -EPERM && unbound.latch() == "refuse phase-order");
}

// The trace admits unlisted link updates, so it follows them: one the kernel
// applied is the expected link state from then on, and the next recheck holds
// only on a change the guard did not admit.
void record_all_follows_applied_links()
{
    Journal j;
    GuardCore g(j.reservation(), j.env().get(), -1);
    g.discovered();
    CHECK(g.admit_phase(Phase::Configure, kSteady) == 0);
    const std::string key = "link imgu ipu3-imgu_1_input:0 ipu3-imgu_1:0";
    uint32_t live = 0;
    const GuardCore::Recheck graph = [&] {
        const auto &flags = g.ledger().link_flags;
        const auto it = flags.find(key);
        return (it == flags.end() ? 0U : it->second) == live ? Verdict {} : Verdict {false, "link-state"};
    };
    auto link = [](uint32_t flags) {
        return [flags] {
            Effect e;
            e.kind = Effect::Kind::Link;
            e.role = "imgu";
            e.entity = "ipu3-imgu_1_input";
            e.sink = "ipu3-imgu_1";
            e.flags = flags;
            return std::optional<Effect> {e};
        };
    };
    // Applied by the kernel: the guard expects the new state.
    CHECK(g.admit_media_request(MEDIA_IOC_SETUP_LINK, link(MEDIA_LNK_FL_ENABLED), graph) == 0);
    live = MEDIA_LNK_FL_ENABLED;
    g.settle(0, graph);
    CHECK(g.latch().empty());
    CHECK(g.ledger().link_flags.count(key) && g.ledger().link_flags.at(key) == MEDIA_LNK_FL_ENABLED);
    // Refused by the kernel: nothing changed, and neither does what the guard expects.
    CHECK(g.admit_media_request(MEDIA_IOC_SETUP_LINK, link(0), graph) == 0);
    g.settle(-EINVAL, graph);
    CHECK(g.latch().empty());
    CHECK(g.ledger().link_flags.count(key) && g.ledger().link_flags.at(key) == MEDIA_LNK_FL_ENABLED);
    // The next step is admitted after its recheck.
    CHECK(g.admit_phase(Phase::Start, graph) == 0 && g.latch().empty());
    // A change the guard did not admit is still refused and latched.
    live = 0;
    CHECK(g.admit_phase(Phase::Stop, graph) == -EPERM && g.latch() == "refuse link-state");
}
#endif

void journal_dir_is_root_0711()
{
    char dir[] = "/tmp/book2-lab-journal-root-XXXXXX";
    CHECK(mkdtemp(dir) != nullptr);
    const std::string journal = std::string(dir) + "/journal";
    std::map<uint32_t, std::pair<BoundPath, BoundPath>> bindings;
    // The caller's own uid stands in for the helper's: only root may give files to 65532.
    const uid_t helper = getuid();
    const gid_t group = getgid();
    const mode_t old = umask(0077);
    const Verdict made = make_launch_bindings(journal, 2, helper, &bindings, group);
    umask(old);
    CHECK(made.ok);
    if (!made.ok) {
        rmdir(journal.c_str());
        rmdir(dir);
        return;
    }
    struct stat st {};
    CHECK(lstat(journal.c_str(), &st) == 0 && S_ISDIR(st.st_mode) && (st.st_mode & 07777) == 0711);
    CHECK(st.st_uid == geteuid());
    // Others may traverse it but not list it: no read bit for group or others.
    CHECK((st.st_mode & 0044) == 0 && (st.st_mode & 0011) == 0011);
    // A journal that already exists is not reused: its contents could be anyone's.
    std::map<uint32_t, std::pair<BoundPath, BoundPath>> again;
    Verdict v = make_launch_bindings(journal, 1, helper, &again, group);
    CHECK(!v.ok && v.reason == "journal" && again.empty());
    for (const auto &[n, pair] : bindings) {
        CHECK(unlink(pair.second.path.c_str()) == 0 && rmdir(pair.first.path.c_str()) == 0);
    }
    CHECK(rmdir(journal.c_str()) == 0 && rmdir(dir) == 0);
}

void home_and_verdict_records_share_an_ordinal()
{
    char dir[] = "/tmp/book2-lab-journal-pair-XXXXXX";
    CHECK(mkdtemp(dir) != nullptr);
    const std::string journal = std::string(dir) + "/journal";
    std::map<uint32_t, std::pair<BoundPath, BoundPath>> bindings;
    const Verdict made = make_launch_bindings(journal, 2, getuid(), &bindings, getgid());
    CHECK(made.ok);
    const bool has_both = bindings.size() == 2 && bindings.count(1) == 1 && bindings.count(2) == 1;
    CHECK(has_both);
    if (!made.ok || !has_both) {
        for (const auto &[n, pair] : bindings) {
            unlink(pair.second.path.c_str());
            rmdir(pair.first.path.c_str());
        }
        rmdir(journal.c_str());
        rmdir(dir);
        return;
    }
    for (const auto &[n, pair] : bindings) {
        const auto &[home, verdict] = pair;
        CHECK(home.path == journal + "/helper-home." + std::to_string(n));
        CHECK(verdict.path == journal + "/guard-verdict." + std::to_string(n));
        CHECK(home.uid == getuid() && verdict.uid == 0);
        // Each record names what is there: the guard's own checks accept both.
        CHECK(check_helper_home(home).ok);
        const int fd = open_bound_verdict(verdict);
        CHECK(fd >= 0);
        if (fd >= 0)
            close(fd);
        struct stat st {};
        CHECK(lstat(verdict.path.c_str(), &st) == 0 && S_ISREG(st.st_mode) && (st.st_mode & 07777) == 0600);
        CHECK(st.st_uid == getuid() && st.st_size == 0);
    }
    CHECK(bindings.at(1).first.inode != bindings.at(2).first.inode);
    // Serialized under the journal's real path, the records parse in a reservation and pair by ordinal.
    Reservation r = phased();
    for (const auto &[n, pair] : bindings) {
        BoundPath home = pair.first, verdict = pair.second;
        home.path = "/run/book2-lab/journal/helper-home." + std::to_string(n);
        home.uid = kHelperUid;
        verdict.path = "/run/book2-lab/journal/guard-verdict." + std::to_string(n);
        r.helper_bindings[n] = {home, verdict};
    }
    auto again = parse_reservation(serialize(r));
    CHECK(again && again->helper_bindings == r.helper_bindings);
    // No launch is no binding, and nothing is made.
    std::map<uint32_t, std::pair<BoundPath, BoundPath>> none;
    const std::string empty = std::string(dir) + "/none";
    Verdict v = make_launch_bindings(empty, 0, getuid(), &none);
    CHECK(!v.ok && none.empty() && access(empty.c_str(), F_OK) != 0);
    for (const auto &[n, pair] : bindings) {
        unlink(pair.second.path.c_str());
        rmdir(pair.first.path.c_str());
    }
    rmdir(journal.c_str());
    rmdir(dir);
}

void contract_link_resets_restores_only_changed_granted_links()
{
    const char *front_contract_text = R"(BOOK2_LAB_CONTRACT_V1
media cio2 ipu3-cio2 Intel_IPU3_CIO2
media imgu ipu3-imgu ipu3-imgu
entity cio2 ipu3-csi2_0 0x5002 must-connect-sink source
entity cio2 ipu3-csi2_1 0x5002 must-connect-sink source
entity cio2 ipu3-cio2_0 0x10001 must-connect-sink
entity cio2 ov5693_2-0036 0x20001 source
entity cio2 ov7251_4-0060 0x20001 source
entity imgu ipu3-imgu_0 0x4006 sink
entity imgu ipu3-imgu_0_input 0x10001 source
entity imgu ipu3-imgu_1 0x4006 sink sink source source source
entity imgu ipu3-imgu_1_input 0x10001 source
entity imgu ipu3-imgu_1_parameters 0x10001 source
entity imgu ipu3-imgu_1_output 0x10001 sink
entity imgu ipu3-imgu_1_viewfinder 0x10001 sink
entity imgu ipu3-imgu_1_3a_stat 0x10001 sink
node ipu3-csi2_0 subdev
node ipu3-cio2_0 video
node ov5693_2-0036 subdev
node ipu3-imgu_1 subdev
node ipu3-imgu_1_input video
node ipu3-imgu_1_parameters video
node ipu3-imgu_1_output video
node ipu3-imgu_1_viewfinder video
node ipu3-imgu_1_3a_stat video
link cio2 ov5693_2-0036:0 ipu3-csi2_0:0 0x0
link cio2 ov7251_4-0060:0 ipu3-csi2_1:0 0x0
link cio2 ipu3-csi2_0:1 ipu3-cio2_0:0 0x3
link imgu ipu3-imgu_0_input:0 ipu3-imgu_0:0 0x0
link imgu ipu3-imgu_1_input:0 ipu3-imgu_1:0 0x0
link imgu ipu3-imgu_1_parameters:0 ipu3-imgu_1:1 0x0
link imgu ipu3-imgu_1:2 ipu3-imgu_1_output:0 0x3
link imgu ipu3-imgu_1:3 ipu3-imgu_1_viewfinder:0 0x0
link imgu ipu3-imgu_1:4 ipu3-imgu_1_3a_stat:0 0x0
front ov5693_2-0036 ipu3-csi2_0 ipu3-cio2_0 ipu3-imgu_1
grant cio2
grant imgu
grant ov5693_2-0036
grant ipu3-csi2_0
grant ipu3-cio2_0
grant ipu3-imgu_1
grant ipu3-imgu_1_input
grant ipu3-imgu_1_parameters
grant ipu3-imgu_1_output
grant ipu3-imgu_1_viewfinder
grant ipu3-imgu_1_3a_stat
ipa /usr/lib/libcamera/ipa/ipa_ipu3.so ipu3 ipu3 1
)";
    auto contract = parse_contract(front_contract_text);
    CHECK(contract.has_value());
    if (!contract)
        return;
    auto build_pair = [](bool front_en, bool ir_en, bool p0_en, bool p1_in, bool p1_par, bool p1_vf, bool p1_stat,
                         uint32_t out_flags = MEDIA_LNK_FL_ENABLED | MEDIA_LNK_FL_IMMUTABLE) {
        GraphBuilder cio2;
        std::snprintf(cio2.s.info.driver, sizeof(cio2.s.info.driver), "ipu3-cio2");
        std::snprintf(cio2.s.info.model, sizeof(cio2.s.info.model), "Intel IPU3 CIO2");
        cio2.s.version = 40;
        const uint32_t must_sink = MEDIA_PAD_FL_SINK | MEDIA_PAD_FL_MUST_CONNECT;
        uint32_t csi0 = cio2.entity("ipu3-csi2 0", 0x5002), csi1 = cio2.entity("ipu3-csi2 1", 0x5002);
        uint32_t vid0 = cio2.entity("ipu3-cio2 0", 0x10001);
        uint32_t front = cio2.entity("ov5693 2-0036", 0x20001), ir = cio2.entity("ov7251 4-0060", 0x20001);
        uint32_t csi0_s = cio2.pad(csi0, 0, must_sink), csi0_p = cio2.pad(csi0, 1, MEDIA_PAD_FL_SOURCE);
        uint32_t csi1_s = cio2.pad(csi1, 0, must_sink);
        cio2.pad(csi1, 1, MEDIA_PAD_FL_SOURCE);
        uint32_t vid0_s = cio2.pad(vid0, 0, must_sink);
        uint32_t front_p = cio2.pad(front, 0, MEDIA_PAD_FL_SOURCE), ir_p = cio2.pad(ir, 0, MEDIA_PAD_FL_SOURCE);
        cio2.link(front_p, csi0_s, front_en ? MEDIA_LNK_FL_ENABLED : 0);
        cio2.link(ir_p, csi1_s, ir_en ? MEDIA_LNK_FL_ENABLED : 0);
        cio2.link(csi0_p, vid0_s, MEDIA_LNK_FL_ENABLED | MEDIA_LNK_FL_IMMUTABLE);

        GraphBuilder imgu;
        imgu.next = 100;
        std::snprintf(imgu.s.info.driver, sizeof(imgu.s.info.driver), "ipu3-imgu");
        std::snprintf(imgu.s.info.model, sizeof(imgu.s.info.model), "ipu3-imgu");
        imgu.s.version = 7;
        uint32_t i0 = imgu.entity("ipu3-imgu 0", 0x4006), i0_in = imgu.entity("ipu3-imgu 0 input", 0x10001);
        uint32_t i1 = imgu.entity("ipu3-imgu 1", 0x4006), i1_in = imgu.entity("ipu3-imgu 1 input", 0x10001);
        uint32_t i1_par = imgu.entity("ipu3-imgu 1 parameters", 0x10001);
        uint32_t i1_out = imgu.entity("ipu3-imgu 1 output", 0x10001);
        uint32_t i1_vf = imgu.entity("ipu3-imgu 1 viewfinder", 0x10001);
        uint32_t i1_st = imgu.entity("ipu3-imgu 1 3a stat", 0x10001);
        uint32_t i0_p0 = imgu.pad(i0, 0, MEDIA_PAD_FL_SINK), i0_in_p = imgu.pad(i0_in, 0, MEDIA_PAD_FL_SOURCE);
        uint32_t i1_p0 = imgu.pad(i1, 0, MEDIA_PAD_FL_SINK), i1_p1 = imgu.pad(i1, 1, MEDIA_PAD_FL_SINK);
        uint32_t i1_p2 = imgu.pad(i1, 2, MEDIA_PAD_FL_SOURCE), i1_p3 = imgu.pad(i1, 3, MEDIA_PAD_FL_SOURCE);
        uint32_t i1_p4 = imgu.pad(i1, 4, MEDIA_PAD_FL_SOURCE);
        uint32_t i1_in_p = imgu.pad(i1_in, 0, MEDIA_PAD_FL_SOURCE), i1_par_p = imgu.pad(i1_par, 0, MEDIA_PAD_FL_SOURCE);
        uint32_t i1_out_p = imgu.pad(i1_out, 0, MEDIA_PAD_FL_SINK), i1_vf_p = imgu.pad(i1_vf, 0, MEDIA_PAD_FL_SINK);
        uint32_t i1_st_p = imgu.pad(i1_st, 0, MEDIA_PAD_FL_SINK);
        imgu.link(i0_in_p, i0_p0, p0_en ? MEDIA_LNK_FL_ENABLED : 0);
        imgu.link(i1_in_p, i1_p0, p1_in ? MEDIA_LNK_FL_ENABLED : 0);
        imgu.link(i1_par_p, i1_p1, p1_par ? MEDIA_LNK_FL_ENABLED : 0);
        imgu.link(i1_p2, i1_out_p, out_flags);
        imgu.link(i1_p3, i1_vf_p, p1_vf ? MEDIA_LNK_FL_ENABLED : 0);
        imgu.link(i1_p4, i1_st_p, p1_stat ? MEDIA_LNK_FL_ENABLED : 0);
        return std::vector<Snapshot> {cio2.s, imgu.s};
    };

    // Unchanged contract snapshots return no reset effects.
    CHECK(contract_link_resets(*contract, build_pair(false, false, false, false, false, false, false)).empty());
    // All five mutable front links enabled -> exact five resets to 0x0, sorted; immutable untouched.
    const auto resets = contract_link_resets(*contract, build_pair(true, false, false, true, true, true, true));
    CHECK(resets.size() == 5);
    if (resets.size() == 5) {
        CHECK(format_effect(resets[0]) == "link cio2 ov5693_2-0036:0 ipu3-csi2_0:0 0x0");
        CHECK(format_effect(resets[1]) == "link imgu ipu3-imgu_1:3 ipu3-imgu_1_viewfinder:0 0x0");
        CHECK(format_effect(resets[2]) == "link imgu ipu3-imgu_1:4 ipu3-imgu_1_3a_stat:0 0x0");
        CHECK(format_effect(resets[3]) == "link imgu ipu3-imgu_1_input:0 ipu3-imgu_1:0 0x0");
        CHECK(format_effect(resets[4]) == "link imgu ipu3-imgu_1_parameters:0 ipu3-imgu_1:1 0x0");
    }
    // Ungranted links (IR sensor, pipe 0) and immutable links are never emitted; partial resets omit matching ones.
    const auto partial = contract_link_resets(*contract, build_pair(false, true, true, true, false, false, false, 0));
    CHECK(partial.size() == 1);
    if (partial.size() == 1)
        CHECK(format_effect(partial[0]) == "link imgu ipu3-imgu_1_input:0 ipu3-imgu_1:0 0x0");
}

struct RgbCaseMeta {
    const char *name;
    RgbOutcomeKind kind;
    const char *reason;
    const char *front_port; // "standby" or "off"
    int exit_code;          // 0 or 3
};

constexpr RgbCaseMeta kRgbCaseMeta[] = {
    {"rgb-burst", RgbOutcomeKind::Released, "", "standby", 0},
    {"rgb-twice", RgbOutcomeKind::Released, "", "standby", 0},
    {"rgb-env-scrubbed", RgbOutcomeKind::Released, "", "standby", 0},
    {"rgb-cfg-unlisted-link", RgbOutcomeKind::Hold, "partial-effects", "off", 3},
    {"rgb-cfg-imgu-fmt-refused", RgbOutcomeKind::RefusedReleased, "", "off", 3},
    {"rgb-alloc-refused", RgbOutcomeKind::Hold, "partial-effects", "off", 3},
    {"rgb-start-input-refused", RgbOutcomeKind::RefusedReleased, "", "off", 3},
    {"rgb-start-teardown-refused", RgbOutcomeKind::Hold, "partial-effects", "off", 3},
    {"rgb-imgu-css-start-fail", RgbOutcomeKind::Hold, "start-cleanup-unverified", "standby", 3},
    {"rgb-qbuf-sensor-start-fail", RgbOutcomeKind::Hold, "sensor-start-unconfirmed", "standby", 0},
    {"rgb-ctrl-unlisted", RgbOutcomeKind::Hold, "partial-effects", "standby", 3},
    {"rgb-imgu-stop-timeout", RgbOutcomeKind::Hold, "stop-unconfirmed", "standby", 0},
    {"rgb-front-halt-never", RgbOutcomeKind::Hold, "stop-unconfirmed", "standby", 0},
};

std::filesystem::path contract_dir()
{
    return std::filesystem::path(__FILE__).parent_path().parent_path() / "contract";
}

Reservation front_reservation_for(const std::string &case_name)
{
    const std::string raw = file_text((contract_dir() / "front.contract").string());
    auto parsed = parse_contract(raw);
    CHECK(parsed.has_value());
    if (!parsed)
        return {};
    Reservation r = *parsed;
    r.nonce = "0123456789abcdef0123456789abcdef";
    r.nodes.clear();
    r.nodes.push_back(Node {true, "cio2", "", 0, 250, 0, 1001, 40, "/dev/media0"});
    r.nodes.push_back(Node {true, "imgu", "", 0, 250, 1, 1002, 7, "/dev/media1"});
    uint32_t next_ent = 10, minor = 10;
    std::vector<std::string> granted(r.grants.begin(), r.grants.end());
    for (const std::string &g : granted) {
        if (g == "cio2" || g == "imgu")
            continue;
        r.nodes.push_back(Node {false, "", g, next_ent++, 81, minor++, 2000ULL + minor, 0, "/dev/video" + std::to_string(minor)});
    }
    r.bind_ipa = BindIpa {"/usr/lib/libcamera/ipa/ipa_ipu3.so", 1, 9001, 4096, std::string(64, 'a')};
    r.helper_bindings[1] = {
        BoundPath {"/run/book2-lab/journal/helper-home.1", 0, 30, 3001, kHelperUid},
        BoundPath {"/run/book2-lab/journal/guard-verdict.1", 0, 30, 3002, 0},
    };
    r.helper_bindings[2] = {
        BoundPath {"/run/book2-lab/journal/helper-home.2", 0, 30, 3003, kHelperUid},
        BoundPath {"/run/book2-lab/journal/guard-verdict.2", 0, 30, 3004, 0},
    };
    auto erase_one = [&](auto pred) {
        size_t removed = 0;
        for (auto it = r.effects.begin(); it != r.effects.end();) {
            if (pred(*it)) {
                it = r.effects.erase(it);
                removed++;
            } else {
                ++it;
            }
        }
        CHECK(removed == 1);
    };
    if (case_name == "rgb-cfg-unlisted-link") {
        erase_one([](const Effect &e) {
            return e.phase == Phase::Configure && e.kind == Effect::Kind::Link && e.entity == "ipu3-imgu_1_input";
        });
    } else if (case_name == "rgb-alloc-refused") {
        erase_one([](const Effect &e) {
            return e.phase == Phase::Start && e.kind == Effect::Kind::Reqbufs && e.entity == "ipu3-imgu_1_parameters" &&
                   e.count == 4;
        });
    } else if (case_name == "rgb-start-teardown-refused") {
        erase_one([](const Effect &e) {
            return e.phase == Phase::Start && e.kind == Effect::Kind::StreamOff && e.entity == "ipu3-imgu_1_output";
        });
    } else if (case_name == "rgb-ctrl-unlisted") {
        erase_one([](const Effect &e) {
            return e.phase == Phase::Start && e.kind == Effect::Kind::Ctrl && e.entity == "ov5693_2-0036" &&
                   e.controls == std::vector<std::pair<uint32_t, int64_t>> {{0x980911, 0}};
        });
    }
    return r;
}

std::string unlabel_name(std::string name)
{
    for (char &ch : name)
        if (ch == '_')
            ch = ' ';
    return name;
}

std::vector<Snapshot> snapshots_from_reservation(const Reservation &r, const std::vector<std::string> &launch_lines)
{
    std::map<std::string, uint32_t> node_id, node_maj, node_min;
    uint32_t next_ent = 500;
    std::map<std::string, uint64_t> versions;
    for (const Node &n : r.nodes) {
        if (n.media) {
            versions[n.role] = n.version;
        } else {
            node_id[n.entity] = n.entity_id;
            node_maj[n.entity] = n.major;
            node_min[n.entity] = n.minor;
        }
    }
    std::map<std::string, std::string> link_override;
    for (const std::string &line : launch_lines) {
        if (line.rfind("helper link ", 0) == 0) {
            std::istringstream iss(line);
            std::string role, kind, src, dst, flags;
            iss >> role >> kind >> src >> dst >> flags;
            link_override[src + " " + dst] = flags;
        }
    }
    GraphBuilder cio2, imgu;
    std::snprintf(cio2.s.info.driver, sizeof(cio2.s.info.driver), "ipu3-cio2");
    std::snprintf(cio2.s.info.model, sizeof(cio2.s.info.model), "Intel IPU3 CIO2");
    cio2.s.version = versions["cio2"];
    std::snprintf(imgu.s.info.driver, sizeof(imgu.s.info.driver), "ipu3-imgu");
    std::snprintf(imgu.s.info.model, sizeof(imgu.s.info.model), "ipu3-imgu");
    imgu.s.version = versions["imgu"];

    struct EntInfo {
        std::string role;
        uint32_t id = 0;
        std::vector<uint32_t> pads;
    };
    std::map<std::string, EntInfo> ents;
    std::map<std::string, std::string> node_kind;
    for (const std::string &g : r.graph) {
        std::istringstream iss(g);
        std::string rec;
        iss >> rec;
        if (rec == "node") {
            std::string name, kind;
            iss >> name >> kind;
            node_kind[name] = kind;
        }
    }
    for (const std::string &g : r.graph) {
        std::istringstream iss(g);
        std::string rec;
        iss >> rec;
        if (rec == "entity") {
            std::string role, name, fn_hex;
            iss >> role >> name >> fn_hex;
            uint32_t fn = static_cast<uint32_t>(std::stoul(fn_hex, nullptr, 16));
            GraphBuilder &gb = role == "cio2" ? cio2 : imgu;
            uint32_t eid = node_id.count(name) ? node_id[name] : next_ent++;
            media_v2_entity e {};
            e.id = eid;
            std::string raw = unlabel_name(name);
            std::snprintf(e.name, sizeof(e.name), "%s", raw.c_str());
            e.function = fn;
            gb.s.entities.push_back(e);
            gb.next = std::max(gb.next, eid + 100);
            EntInfo info {role, eid, {}};
            std::string pad_tok;
            uint32_t pidx = 0;
            while (iss >> pad_tok) {
                uint32_t pflags = 0;
                if (pad_tok == "sink")
                    pflags = MEDIA_PAD_FL_SINK;
                else if (pad_tok == "source")
                    pflags = MEDIA_PAD_FL_SOURCE;
                else if (pad_tok == "must-connect-sink")
                    pflags = MEDIA_PAD_FL_SINK | MEDIA_PAD_FL_MUST_CONNECT;
                else if (pad_tok == "must-connect-source")
                    pflags = MEDIA_PAD_FL_SOURCE | MEDIA_PAD_FL_MUST_CONNECT;
                info.pads.push_back(gb.pad(eid, pidx++, pflags));
            }
            ents[name] = info;
            if (node_kind.count(name)) {
                uint32_t itype = node_kind[name] == "video" ? MEDIA_INTF_T_V4L_VIDEO : MEDIA_INTF_T_V4L_SUBDEV;
                uint32_t maj = node_maj.count(name) ? node_maj[name] : 81;
                uint32_t minv = node_min.count(name) ? node_min[name] : (100 + eid);
                gb.node(eid, itype, maj, minv);
            }
        }
    }
    auto parse_ep = [&](const std::string &ep) -> std::pair<std::string, uint32_t> {
        size_t colon = ep.rfind(':');
        return {ep.substr(0, colon), static_cast<uint32_t>(std::stoul(ep.substr(colon + 1)))};
    };
    for (const std::string &g : r.graph) {
        std::istringstream iss(g);
        std::string rec;
        iss >> rec;
        if (rec == "link") {
            std::string role, src_ep, dst_ep, fl_hex;
            iss >> role >> src_ep >> dst_ep >> fl_hex;
            auto it_ov = link_override.find(src_ep + " " + dst_ep);
            uint32_t fl = static_cast<uint32_t>(std::stoul(it_ov != link_override.end() ? it_ov->second : fl_hex, nullptr, 16));
            auto [s_ent, s_pad] = parse_ep(src_ep);
            auto [d_ent, d_pad] = parse_ep(dst_ep);
            GraphBuilder &gb = role == "cio2" ? cio2 : imgu;
            gb.link(ents[s_ent].pads[s_pad], ents[d_ent].pads[d_pad], fl);
        }
    }
    return {cio2.s, imgu.s};
}

std::vector<std::string> expand_expected_rgb_section(const std::vector<std::string> &raw_lines)
{
    std::vector<std::string> out;
    for (const std::string &line : raw_lines) {
        if (line.rfind("rule ", 0) != 0) {
            out.push_back(line);
            continue;
        }
        if (line.rfind("rule dma port 0 done >=", 0) == 0) {
            int n = line.find(">=4 ") != std::string::npos ? 4 : 6;
            for (int f = 0; f < n; f++) {
                out.push_back("kernel dma 0 frame " + std::to_string(f) + " start");
                out.push_back("kernel dma 0 frame " + std::to_string(f) + " done slot " + std::to_string(f) + " bytes 6469632");
            }
        } else if (line == "rule imgu pipe 1 frames >=4 <=16 vf=dummy") {
            for (int f = 1; f <= 4; f++)
                out.push_back("kernel imgu 1 frame " + std::to_string(f) + " out=" + std::to_string(f) + " vf=dummy stat=" +
                              std::to_string(f));
        } else if (line.rfind("rule streaming ctrl ", 0) == 0) {
            out.push_back("helper ctrl ov5693_2-0036 0x980911=1");
            out.push_back("helper ctrl ov5693_2-0036 0x9e0903=1");
        } else if (line == "rule imgu pipe 1 node-stop-returned output,parameters,3a_stat,input 1..4 viewfinder 0 terminal 0x554000") {
            for (const char *node : {"output", "viewfinder", "parameters", "3a_stat", "input"}) {
                const char *cnt = std::string(node) == "viewfinder" ? "0" : "3";
                out.push_back(std::string("helper imgu 1 returned ") + node + " " + cnt + " error");
                out.push_back(std::string("helper stage imgu 1 1 node-stop ") + node + " returned " + cnt);
                if (std::string(node) == "input")
                    out.push_back("helper stage imgu 1 1 terminal 0x554000");
                out.push_back(std::string("helper imgu 1 streamoff ") + node + " result 0");
            }
        } else if (line == "rule cio2 port 0 gen 1 buffers-returned 0..4 error") {
            out.push_back("helper stage cio2 0 1 buffers-returned 1 error");
        } else if (line == "rule close-stop imgu-terminal 0x550000") {
            out.push_back("helper stage imgu 1 1 device-stop not-reached streaming=0");
            for (const char *node : {"output", "viewfinder", "parameters", "3a_stat"}) {
                out.push_back(std::string("helper imgu 1 returned ") + node + " 0 error");
                out.push_back(std::string("helper stage imgu 1 1 node-stop ") + node + " returned 0");
            }
            out.push_back("helper stage imgu 1 1 terminal 0x550000");
        } else if (line == "rule close-stop imgu-terminal 0x555555 cio2-terminal 0x1555 allow-dma") {
            out.push_back("kernel dma 0 frame 0 start");
            out.push_back("kernel dma 0 frame 0 done slot 0 bytes 6469632");
            out.push_back("helper imgu 1 stop");
            for (const char *st : {"stop-event ok", "sp0-idle ok", "sp0-terminated ok", "isp-idle ok", "hw-cleanup ok", "powerdown", "subdev-stop ok"})
                out.push_back(std::string("helper stage imgu 1 1 ") + st);
            for (const char *node : {"output", "viewfinder", "parameters", "3a_stat", "input"}) {
                out.push_back(std::string("helper imgu 1 returned ") + node + " 0 error");
                out.push_back(std::string("helper stage imgu 1 1 node-stop ") + node + " returned 0");
            }
            out.push_back("helper stage imgu 1 1 terminal 0x555555");
            out.push_back("helper sensor ov5693_2-0036 standby");
            for (const char *st : {"sensor-stop returned", "receiver-disable enter", "receiver-readback ok", "dma-halt ok",
                                   "all-port-abort frf=0x784,0x4,0x4,0x4 fopn=0x1010101", "buffers-returned 3 error",
                                   "pipeline-stop", "terminal 0x1555"})
                out.push_back(std::string("helper stage cio2 0 1 ") + st);
        } else {
            CHECK(false);
        }
    }
    return out;
}

std::map<std::string, std::vector<std::string>> load_expected_rgb_sections()
{
    std::map<std::string, std::vector<std::string>> sections;
    std::string raw = file_text((contract_dir() / "expected-stream.txt").string());
    CHECK(!raw.empty());
    std::istringstream iss(raw);
    std::string line, cur;
    while (std::getline(iss, line)) {
        if (line.empty() || line[0] == '#')
            continue;
        if (line.front() == '[' && line.back() == ']') {
            cur = line.substr(1, line.size() - 2);
            if (cur.rfind("rgb-", 0) == 0)
                sections[cur] = {};
            else
                cur.clear();
        } else if (!cur.empty()) {
            sections[cur].push_back(line);
        }
    }
    return sections;
}

struct RgbFixture {
    std::string case_name;
    uint32_t launch = 1;
    RgbOutcome expected;
    Reservation reservation;
    RgbEvidence evidence;
};

std::string build_open_counts(const Reservation &r)
{
    std::string out;
    uint32_t inst = 1;
    for (const Node &n : r.nodes)
        if (!n.media)
            out += std::to_string(inst++) + " " + n.entity + " 0\n";
    return out;
}

std::string build_ports(const std::string &front_port)
{
    return "0 sensor=" + front_port + " receiver=0 backend=0\n1 sensor=off receiver=0 backend=0\n"
           "2 sensor=off receiver=0 backend=0\n3 sensor=off receiver=0 backend=0\n";
}

std::string format_effects_log(const std::vector<std::pair<int, std::string>> &rows)
{
    std::string out = "dropped 0\n";
    uint64_t seq = 1;
    for (const auto &[tgid, text] : rows)
        out += std::to_string(seq++) + " 1 " + std::to_string(tgid) + " " + text + "\n";
    return out;
}

std::vector<RgbFixture> build_rgb_fixtures()
{
    const auto sections = load_expected_rgb_sections();
    std::vector<RgbFixture> out;
    for (const auto &meta : kRgbCaseMeta) {
        auto it = sections.find(meta.name);
        CHECK(it != sections.end());
        if (it == sections.end())
            continue;
        const std::vector<std::string> lines = expand_expected_rgb_section(it->second);
        Reservation r = front_reservation_for(meta.name);
        if (r.nonce.empty())
            continue;

        // Split rgb-twice on its 9 supervisor reset lines between Launch 1 and Launch 2.
        std::vector<std::vector<std::string>> launches(1);
        std::vector<std::string> reset_lines;
        if (std::string(meta.name) == "rgb-twice") {
            launches.resize(2);
            size_t i = 0;
            while (i < lines.size() && lines[i].rfind("supervisor link ", 0) != 0)
                launches[0].push_back(lines[i++]);
            while (i < lines.size() && lines[i].rfind("supervisor ", 0) == 0)
                reset_lines.push_back(lines[i++]);
            while (i < lines.size())
                launches[1].push_back(lines[i++]);
            CHECK(reset_lines.size() == 9);
        } else {
            launches[0] = lines;
        }

        std::vector<std::pair<int, std::string>> cum_rows;
        std::vector<int> prior_launchers;
        for (size_t li = 0; li < launches.size(); li++) {
            uint64_t seq_after = li == 0 ? 0 : static_cast<uint64_t>(cum_rows.size() + reset_lines.size());
            if (li == 1) {
                for (const std::string &rl : reset_lines)
                    cum_rows.emplace_back(1, rl.substr(rl.find(' ') + 1));
            }
            const int helper_tgid = 200 + static_cast<int>(li);
            const int launcher_tgid = 100 + static_cast<int>(li);
            for (const std::string &l : launches[li]) {
                size_t sp = l.find(' ');
                std::string role = l.substr(0, sp), body = l.substr(sp + 1);
                int tgid = role == "supervisor" ? 1 : role == "kernel" ? -1 : helper_tgid;
                cum_rows.emplace_back(tgid, body);
            }
            RgbFixture fix;
            fix.case_name = meta.name;
            fix.launch = static_cast<uint32_t>(li + 1);
            fix.expected = RgbOutcome {meta.kind, meta.reason};
            fix.reservation = r;
            RgbEvidence &ev = fix.evidence;
            ev.launch = fix.launch;
            ev.launcher_exited_ok = true;
            ev.launcher_exit_code = meta.exit_code;
            ev.helper_line = meta.exit_code == 0
                                 ? "launch=" + std::to_string(fix.launch) + " exited 0 stages=1,2,3,4,5,6,7,8,9,10 stop=0 frames=4 seq=0,1,2,3 digest=" + std::string(64, 'b')
                                 : "launch=" + std::to_string(fix.launch) + " exited 3 stages=1,2,3,4 stop=none frames=0 seq=- digest=-";
            ev.launcher_fds = "0,1,2,3";
            ev.home_empty = true;
            ev.verdict_same = true;
            ev.launcher_tgid = launcher_tgid;
            ev.prior_launchers = prior_launchers;
            ev.seq_after = seq_after;
            ev.open_counts = build_open_counts(r);
            ev.effects_log = format_effects_log(cum_rows);
            ev.ports = build_ports(meta.front_port);
            for (const Node &n : r.nodes)
                if (n.media)
                    ev.media_devices.emplace_back(n.major, n.minor);
            ev.media_devices_ok = true;
            ev.nodes_unchanged = true;
            ev.live_graphs = snapshots_from_reservation(r, launches[li]);
            ev.live_graphs_ok = true;
            ev.guard_label = "admit\n";
            out.push_back(std::move(fix));
            prior_launchers.push_back(launcher_tgid);
        }
    }
    return out;
}

void fixtures_come_from_expected_stream()
{
    const auto sections = load_expected_rgb_sections();
    CHECK(sections.size() == 13);
    const auto fixtures = build_rgb_fixtures();
    CHECK(fixtures.size() == 14);
    for (const RgbFixture &f : fixtures) {
        CHECK(sections.count(f.case_name) == 1);
        const RgbOutcome got = classify_rgb(f.reservation, f.evidence);
        CHECK(got == f.expected);
    }
}

void fixtures_are_nonempty()
{
    const auto fixtures = build_rgb_fixtures();
    int released = 0, refused = 0, partial = 0;
    for (const RgbFixture &f : fixtures) {
        if (f.expected.kind == RgbOutcomeKind::Released)
            released++;
        else if (f.expected.kind == RgbOutcomeKind::RefusedReleased)
            refused++;
        else if (f.expected.kind == RgbOutcomeKind::Hold && f.expected.reason == "partial-effects")
            partial++;
    }
    CHECK(released >= 2);
    CHECK(refused >= 2);
    CHECK(partial >= 4);
}

void classify_holds_on_mismatched_helper_launch_ordinal()
{
    const auto fixtures = build_rgb_fixtures();
    const RgbFixture *burst1 = nullptr, *twice2 = nullptr;
    for (const RgbFixture &f : fixtures) {
        if (f.case_name == "rgb-burst" && f.launch == 1)
            burst1 = &f;
        else if (f.case_name == "rgb-twice" && f.launch == 2)
            twice2 = &f;
    }
    CHECK(burst1 != nullptr);
    CHECK(twice2 != nullptr);

    {
        RgbEvidence ev = burst1->evidence;
        CHECK(ev.helper_line.rfind("launch=1 ", 0) == 0);
        ev.helper_line = "launch=2 " + ev.helper_line.substr(9);
        CHECK(classify_rgb(burst1->reservation, ev) == (RgbOutcome {RgbOutcomeKind::Hold, "evidence"}));
    }
    {
        RgbEvidence ev = twice2->evidence;
        CHECK(ev.helper_line.rfind("launch=2 ", 0) == 0);
        ev.helper_line = "launch=1 " + ev.helper_line.substr(9);
        CHECK(classify_rgb(twice2->reservation, ev) == (RgbOutcome {RgbOutcomeKind::Hold, "evidence"}));
    }
    {
        RgbEvidence ev = burst1->evidence;
        ev.launch = 99;
        ev.helper_line = "launch=99 " + ev.helper_line.substr(9);
        CHECK(classify_rgb(burst1->reservation, ev) == (RgbOutcome {RgbOutcomeKind::Hold, "evidence"}));
    }
    {
        RgbEvidence ev = burst1->evidence;
        ev.launch = 0;
        ev.helper_line = "launch=0 " + ev.helper_line.substr(9);
        CHECK(classify_rgb(burst1->reservation, ev) == (RgbOutcome {RgbOutcomeKind::Hold, "evidence"}));
    }
}

void failed_listed_link_does_not_commit_flags()
{
    const std::string key = "link cio2 ov5693_2-0036:0 ipu3-csi2_0:0";
    Effect enable;
    enable.kind = Effect::Kind::Link;
    enable.role = "cio2";
    enable.entity = "ov5693_2-0036";
    enable.sink = "ipu3-csi2_0";
    enable.flags = MEDIA_LNK_FL_ENABLED;
    auto make_link = [enable] { return std::optional<Effect> {enable}; };
    {
        uint32_t live = 0;
        GuardCore g(phased(), kClean, -1);
        g.discovered();
        const GuardCore::Recheck graph = [&] {
            const auto &flags = g.ledger().link_flags;
            const auto it = flags.find(key);
            return (it == flags.end() ? 0U : it->second) == live ? Verdict {} : Verdict {false, "link-state"};
        };
        CHECK(g.admit_media_request(MEDIA_IOC_SETUP_LINK, make_link, graph) == 0);
        // Before settle or on failure, expected flags stay uncommitted.
        g.settle(-EINVAL, graph);
        CHECK(g.latch().empty());
        CHECK(g.ledger().link_flags.count(key) == 0);
        // The admitted listed effect remains consumed so retrying refuses effect-reused.
        CHECK(g.admit_media_request(MEDIA_IOC_SETUP_LINK, make_link, graph) == -EPERM);
        CHECK(g.latch() == "refuse effect-reused " + format_effect(enable));
    }
    {
        uint32_t live = 0;
        GuardCore g(phased(), kClean, -1);
        g.discovered();
        const GuardCore::Recheck graph = [&] {
            const auto &flags = g.ledger().link_flags;
            const auto it = flags.find(key);
            return (it == flags.end() ? 0U : it->second) == live ? Verdict {} : Verdict {false, "link-state"};
        };
        CHECK(g.admit_media_request(MEDIA_IOC_SETUP_LINK, make_link, graph) == 0);
        live = MEDIA_LNK_FL_ENABLED;
        g.settle(0, graph);
        CHECK(g.latch().empty());
        CHECK(g.ledger().link_flags.count(key) == 1 && g.ledger().link_flags.at(key) == MEDIA_LNK_FL_ENABLED);
    }
#ifdef BOOK2_LAB_DEV_RECORD_ALL
    {
        uint32_t live = 0;
        Journal j;
        GuardCore g(j.reservation(), j.env().get(), -1);
        g.discovered();
        const GuardCore::Recheck graph = [&] {
            const auto &flags = g.ledger().link_flags;
            const auto it = flags.find(key);
            return (it == flags.end() ? 0U : it->second) == live ? Verdict {} : Verdict {false, "link-state"};
        };
        CHECK(g.admit_media_request(MEDIA_IOC_SETUP_LINK, make_link, graph) == 0);
        g.settle(-EINVAL, graph);
        CHECK(g.latch().empty());
        CHECK(g.ledger().link_flags.count(key) == 0);
    }
#endif
}

void classify_holds_on_zero_effects_with_successful_exit()
{
    const auto fixtures = build_rgb_fixtures();
    const RgbFixture *refused = nullptr;
    for (const RgbFixture &f : fixtures) {
        if (f.case_name == "rgb-cfg-unlisted-link")
            refused = &f;
    }
    CHECK(refused != nullptr);
    Reservation empty_res = refused->reservation;
    // Empty launch-1 evidence: only supervisor VBLANK + canary, idle ports, matching empty-ledger graphs.
    std::vector<std::pair<int, std::string>> rows = {
        {1, "open " + empty_res.front.sensor},
        {1, "ctrl " + empty_res.front.sensor + " 0x9e0901=63591"},
        {1, "release " + empty_res.front.sensor},
        {1, "control canary"},
    };
    RgbEvidence ev;
    ev.launch = 1;
    ev.launcher_exited_ok = true;
    ev.launcher_exit_code = 0;
    ev.helper_line = "launch=1 exited 0 stages=1,2,3,4,5,6,7,8,9,10 stop=0 frames=4 seq=0,1,2,3 digest=" + std::string(64, 'b');
    ev.launcher_fds = "0,1,2,3";
    ev.home_empty = true;
    ev.verdict_same = true;
    ev.launcher_tgid = 100;
    ev.seq_after = 0;
    ev.open_counts = build_open_counts(empty_res);
    ev.effects_log = format_effects_log(rows);
    ev.ports = build_ports("off");
    for (const Node &n : empty_res.nodes)
        if (n.media)
            ev.media_devices.emplace_back(n.major, n.minor);
    ev.media_devices_ok = true;
    ev.nodes_unchanged = true;
    ev.live_graphs = snapshots_from_reservation(empty_res, {});
    ev.live_graphs_ok = true;

    CHECK(classify_rgb(empty_res, ev) == (RgbOutcome {RgbOutcomeKind::Hold, "evidence"}));

    // Genuine pre-effect refusal (exit 3, frames=0) still yields RefusedReleased.
    ev.launcher_exit_code = 3;
    ev.helper_line = "launch=1 exited 3 stages=1,2,3 stop=none frames=0 seq=- digest=-";
    CHECK(classify_rgb(empty_res, ev) == (RgbOutcome {RgbOutcomeKind::RefusedReleased, ""}));
}

void classify_holds_on_single_dma_frame_with_four_imgu_frames()
{
    const auto fixtures = build_rgb_fixtures();
    const RgbFixture *burst1 = nullptr;
    for (const RgbFixture &f : fixtures) {
        if (f.case_name == "rgb-burst")
            burst1 = &f;
    }
    CHECK(burst1 != nullptr);
    RgbEvidence ev = burst1->evidence;
    std::istringstream iss(ev.effects_log);
    std::string hdr, line;
    std::getline(iss, hdr);
    std::string rebuilt = hdr + "\n";
    uint64_t new_seq = 1;
    bool kept_one_dma = false;
    while (std::getline(iss, line)) {
        if (line.find(" -1 dma 0 frame ") != std::string::npos) {
            if (line.find(" -1 dma 0 frame 0 ") != std::string::npos)
                kept_one_dma = true;
            else
                continue;
        }
        size_t sp = line.find(' ');
        rebuilt += std::to_string(new_seq++) + line.substr(sp) + "\n";
    }
    CHECK(kept_one_dma);
    ev.effects_log = rebuilt;
    CHECK(classify_rgb(burst1->reservation, ev) == (RgbOutcome {RgbOutcomeKind::Hold, "evidence"}));
}

void classify_holds_on_each_single_missing_record()
{
    const auto fixtures = build_rgb_fixtures();
    for (const RgbFixture &f : fixtures) {
        if (f.expected.kind != RgbOutcomeKind::Released && f.expected.kind != RgbOutcomeKind::RefusedReleased)
            continue;
        std::vector<std::string> lines;
        std::istringstream iss(f.evidence.effects_log);
        std::string hdr, l;
        std::getline(iss, hdr);
        while (std::getline(iss, l))
            lines.push_back(l);
        size_t tested = 0;
        for (size_t drop = 0; drop < lines.size(); drop++) {
            uint64_t seq = static_cast<uint64_t>(std::stoull(lines[drop]));
            if (seq <= f.evidence.seq_after)
                continue;
            RgbEvidence mod = f.evidence;
            std::string rebuilt = hdr + "\n";
            uint64_t new_seq = 1;
            for (size_t i = 0; i < lines.size(); i++) {
                if (i == drop)
                    continue;
                size_t sp = lines[i].find(' ');
                rebuilt += std::to_string(new_seq++) + lines[i].substr(sp) + "\n";
            }
            mod.effects_log = rebuilt;
            if (f.expected.kind == RgbOutcomeKind::RefusedReleased ||
                (f.expected.kind == RgbOutcomeKind::Released && f.case_name == "rgb-burst")) {
                const RgbOutcome o = classify_rgb(f.reservation, mod);
                CHECK(o.kind == RgbOutcomeKind::Hold);
                tested++;
            }
        }
        if (f.case_name == "rgb-burst" || f.expected.kind == RgbOutcomeKind::RefusedReleased)
            CHECK(tested > 20);
    }
}

void classify_holds_on_any_guard_latch()
{
    const auto fixtures = build_rgb_fixtures();
    int partials = 0;
    for (const RgbFixture &f : fixtures) {
        if (f.case_name == "rgb-cfg-unlisted-link" || f.case_name == "rgb-alloc-refused" ||
            f.case_name == "rgb-start-teardown-refused" || f.case_name == "rgb-ctrl-unlisted") {
            partials++;
            CHECK(classify_rgb(f.reservation, f.evidence) == (RgbOutcome {RgbOutcomeKind::Hold, "partial-effects"}));
        }
        if (f.case_name == "rgb-burst") {
            // Valid in-range streaming controls after sensor-start ok and before imgu stop release.
            RgbEvidence good = f.evidence;
            size_t at = good.effects_log.find("imgu 1 stop");
            std::string hdr = good.effects_log.substr(0, good.effects_log.find('\n') + 1);
            std::vector<std::string> rows;
            std::istringstream iss(good.effects_log.substr(hdr.size()));
            std::string rline;
            while (std::getline(iss, rline))
                rows.push_back(rline);
            (void)at;
            size_t ins = 0;
            while (ins < rows.size() && rows[ins].find("imgu 1 stop") == std::string::npos)
                ins++;
            auto with_extra = [&](const std::string &ctrl_body) {
                RgbEvidence e2 = f.evidence;
                std::string rebuilt = hdr;
                uint64_t seq = 1;
                for (size_t i = 0; i < rows.size(); i++) {
                    if (i == ins)
                        rebuilt += std::to_string(seq++) + " 1 200 " + ctrl_body + "\n";
                    rebuilt += std::to_string(seq++) + rows[i].substr(rows[i].find(' ')) + "\n";
                }
                e2.effects_log = rebuilt;
                return classify_rgb(f.reservation, e2);
            };
            CHECK(with_extra("ctrl ov5693_2-0036 0x980911=1976") == (RgbOutcome {RgbOutcomeKind::Released, ""}));
            CHECK(with_extra("ctrl ov5693_2-0036 0x9e0903=16") == (RgbOutcome {RgbOutcomeKind::Released, ""}));
            CHECK(with_extra("ctrl ov5693_2-0036 0x980911=1977") == (RgbOutcome {RgbOutcomeKind::Hold, "partial-effects"}));
            CHECK(with_extra("ctrl ov5693_2-0036 0x9e0903=128") == (RgbOutcome {RgbOutcomeKind::Hold, "partial-effects"}));
            CHECK(with_extra("ctrl ov5693_2-0036 0x9f0903=1") == (RgbOutcome {RgbOutcomeKind::Hold, "partial-effects"}));
        }
    }
    CHECK(partials == 4);
}

void classify_holds_on_failed_cio2_start_without_standby()
{
    for (const RgbFixture &f : build_rgb_fixtures()) {
        if (f.case_name == "rgb-qbuf-sensor-start-fail")
            CHECK(classify_rgb(f.reservation, f.evidence) == (RgbOutcome {RgbOutcomeKind::Hold, "sensor-start-unconfirmed"}));
    }
}

void classify_holds_on_imgu_start_fail()
{
    for (const RgbFixture &f : build_rgb_fixtures()) {
        if (f.case_name == "rgb-imgu-css-start-fail")
            CHECK(classify_rgb(f.reservation, f.evidence) == (RgbOutcome {RgbOutcomeKind::Hold, "start-cleanup-unverified"}));
    }
}

void classify_holds_on_a_launcher_device_record()
{
    for (const RgbFixture &f : build_rgb_fixtures()) {
        if (f.case_name != "rgb-burst")
            continue;
        RgbEvidence bad_fd = f.evidence;
        bad_fd.launcher_fds = "0,1,2,3,4 device";
        CHECK(classify_rgb(f.reservation, bad_fd) == (RgbOutcome {RgbOutcomeKind::Hold, "foreign-process"}));

        RgbEvidence launcher_rec = f.evidence;
        size_t pos = launcher_rec.effects_log.find(" 200 open ov5693_2-0036");
        CHECK(pos != std::string::npos);
        launcher_rec.effects_log.replace(pos, 4, " " + std::to_string(launcher_rec.launcher_tgid));
        CHECK(classify_rgb(f.reservation, launcher_rec) == (RgbOutcome {RgbOutcomeKind::Hold, "foreign-process"}));

        RgbEvidence second_proc = f.evidence;
        pos = second_proc.effects_log.find(" 200 ctrl ipu3-imgu_1");
        CHECK(pos != std::string::npos);
        second_proc.effects_log.replace(pos, 4, " 299");
        CHECK(classify_rgb(f.reservation, second_proc) == (RgbOutcome {RgbOutcomeKind::Hold, "foreign-process"}));
        break;
    }
}

void classify_holds_above_4096_records()
{
    for (const RgbFixture &f : build_rgb_fixtures()) {
        if (f.case_name != "rgb-burst")
            continue;
        RgbEvidence big = f.evidence;
        size_t ins = big.effects_log.find("imgu 1 stop");
        size_t line_start = big.effects_log.rfind('\n', ins) + 1;
        std::string head = big.effects_log.substr(0, line_start);
        std::string tail = big.effects_log.substr(line_start);
        std::vector<std::string> hrows, trows;
        {
            std::istringstream hi(head);
            std::string l;
            std::getline(hi, l); // dropped 0
            while (std::getline(hi, l))
                hrows.push_back(l);
        }
        {
            std::istringstream ti(tail);
            std::string l;
            while (std::getline(ti, l))
                trows.push_back(l);
        }
        int extra = 4097 - static_cast<int>(hrows.size() + trows.size());
        std::string rebuilt = "dropped 0\n";
        uint64_t seq = 1;
        for (const auto &r : hrows)
            rebuilt += std::to_string(seq++) + r.substr(r.find(' ')) + "\n";
        for (int i = 0; i < extra; i++)
            rebuilt += std::to_string(seq++) + " 1 200 ctrl ov5693_2-0036 0x980911=100\n";
        for (const auto &r : trows)
            rebuilt += std::to_string(seq++) + r.substr(r.find(' ')) + "\n";
        CHECK(seq == 4098);
        big.effects_log = rebuilt;
        CHECK(classify_rgb(f.reservation, big) == (RgbOutcome {RgbOutcomeKind::Hold, "evidence"}));
        break;
    }
}

void guard_label_never_releases()
{
    for (const RgbFixture &f : build_rgb_fixtures()) {
        if (f.expected.kind != RgbOutcomeKind::Hold)
            continue;
        for (const char *lbl : {"admit\n", "discovery admit\nconfigure admit\nstart admit\nstop admit\n"}) {
            RgbEvidence ev = f.evidence;
            ev.guard_label = lbl;
            CHECK(classify_rgb(f.reservation, ev) == f.expected);
        }
    }
}

void guard_label_never_holds()
{
    for (const RgbFixture &f : build_rgb_fixtures()) {
        if (f.expected.kind == RgbOutcomeKind::Hold)
            continue;
        for (const char *lbl : {"refuse unlisted-effect\n", "hold link-state\n", "invalid\n"}) {
            RgbEvidence ev = f.evidence;
            ev.guard_label = lbl;
            CHECK(classify_rgb(f.reservation, ev) == f.expected);
        }
    }
}

void missing_label_changes_nothing()
{
    for (const RgbFixture &f : build_rgb_fixtures()) {
        RgbEvidence ev = f.evidence;
        ev.guard_label.clear();
        CHECK(classify_rgb(f.reservation, ev) == f.expected);
    }
}

void replay_judges_only_recorded_kinds()
{
    Reservation r = front_reservation_for("rgb-burst");
    const auto disc = rgb_phase_driver_records(r, Phase::Discovery);
    const auto cfg = rgb_phase_driver_records(r, Phase::Configure);
    const auto st = rgb_phase_driver_records(r, Phase::Start);
    const auto sp = rgb_phase_driver_records(r, Phase::Stop);
    CHECK(disc.size() == 10);
    CHECK(cfg.size() == 26); // 4 mutable link (+4 enable) + ctrls/fmts/sels/video + 2 imgu reqbufs; immutable link 0x3 excluded
    CHECK(st.size() == 21);  // 5 reqbufs 4 + 5 streamon + D4 2 ctrls + 4 streamoff + 5 reqbufs 0; CIO2 & subscribe/unsubscribe excluded
    CHECK(sp.size() == 10);  // 5 imgu streamoff + 5 imgu reqbufs 0; CIO2 & unsubscribe excluded
    auto contains = [](const std::vector<std::string> &v, const std::string &needle) {
        return std::any_of(v.begin(), v.end(), [&](const std::string &s) { return s.find(needle) != std::string::npos; });
    };
    CHECK(!contains(cfg, "ipu3-imgu_1_output:0 0x3"));
    CHECK(!contains(st, "subscribe"));
    CHECK(!contains(st, "unsubscribe"));
    CHECK(!contains(st, "ipu3-cio2_0"));
    CHECK(!contains(sp, "unsubscribe"));
    CHECK(!contains(sp, "ipu3-cio2_0"));
}

void cio2_queue_effects_are_judged_by_end_state()
{
    for (const RgbFixture &f : build_rgb_fixtures()) {
        if (f.case_name == "rgb-start-input-refused") {
            RgbEvidence bad_port = f.evidence;
            bad_port.ports = build_ports("standby");
            CHECK(classify_rgb(f.reservation, bad_port).kind == RgbOutcomeKind::Hold);

            RgbEvidence bad_rx = f.evidence;
            bad_rx.ports = "0 sensor=off receiver=1 backend=0\n1 sensor=off receiver=0 backend=0\n"
                           "2 sensor=off receiver=0 backend=0\n3 sensor=off receiver=0 backend=0\n";
            CHECK(classify_rgb(f.reservation, bad_rx).kind == RgbOutcomeKind::Hold);

            RgbEvidence open_nz = f.evidence;
            size_t at = open_nz.open_counts.find(" 0\n");
            CHECK(at != std::string::npos);
            open_nz.open_counts.replace(at, 3, " 1\n");
            CHECK(classify_rgb(f.reservation, open_nz).kind == RgbOutcomeKind::Hold);

            RgbEvidence cio2_st = f.evidence;
            size_t ins = cio2_st.effects_log.find(" 200 release ");
            std::string prefix = cio2_st.effects_log.substr(0, ins);
            cio2_st.effects_log.insert(ins, "200 stage cio2 0 1 sensor-start ok\n999 ");
            // Use format_effects_log order cleanly via renumbering:
            RgbEvidence cio2_stage = f.evidence;
            std::vector<std::string> lines;
            std::istringstream iss(f.evidence.effects_log);
            std::string hdr, l;
            std::getline(iss, hdr);
            while (std::getline(iss, l))
                lines.push_back(l);
            std::string rebuilt = hdr + "\n";
            uint64_t seq = 1;
            for (const auto &row : lines) {
                if (row.find("release ") != std::string::npos && row.find("ipu3-cio2_0") != std::string::npos)
                    rebuilt += std::to_string(seq++) + " 1 200 stage cio2 0 1 sensor-start ok\n";
                rebuilt += std::to_string(seq++) + row.substr(row.find(' ')) + "\n";
            }
            cio2_stage.effects_log = rebuilt;
            CHECK(classify_rgb(f.reservation, cio2_stage).kind == RgbOutcomeKind::Hold);
            (void)prefix;
            break;
        }
    }
}

void dma_halted_and_launch_helper_tgid()
{
    int checked = 0;
    for (const RgbFixture &f : build_rgb_fixtures()) {
        if (f.case_name == "rgb-burst") {
            const auto tgid = rgb_launch_helper_tgid(f.evidence.effects_log, f.evidence.seq_after,
                                                     f.evidence.launcher_tgid, f.evidence.prior_launchers);
            CHECK(tgid.has_value() && *tgid == 200);
            // Inserting a kernel DMA halt into an otherwise normal burst never releases.
            RgbEvidence halted = f.evidence;
            std::vector<std::string> lines;
            std::istringstream iss(f.evidence.effects_log);
            std::string hdr, l;
            std::getline(iss, hdr);
            while (std::getline(iss, l))
                lines.push_back(l);
            std::string rebuilt = hdr + "\n";
            uint64_t seq = 1;
            for (const auto &row : lines) {
                if (row.find(" imgu 1 stop") != std::string::npos)
                    rebuilt += std::to_string(seq++) + " 1 -1 dma 0 halted empty-entry\n";
                rebuilt += std::to_string(seq++) + row.substr(row.find(' ')) + "\n";
            }
            halted.effects_log = rebuilt;
            CHECK(classify_rgb(f.reservation, halted) == (RgbOutcome {RgbOutcomeKind::Hold, "evidence"}));
            checked++;
        } else if (f.case_name == "rgb-twice") {
            const auto tgid = rgb_launch_helper_tgid(f.evidence.effects_log, f.evidence.seq_after,
                                                     f.evidence.launcher_tgid, f.evidence.prior_launchers);
            const int want = f.evidence.seq_after == 0 ? 200 : 201;
            CHECK(tgid.has_value() && *tgid == want);
            checked++;
        } else if (f.case_name == "rgb-ctrl-unlisted") {
            RgbEvidence halted = f.evidence;
            std::vector<std::string> lines;
            std::istringstream iss(f.evidence.effects_log);
            std::string hdr, l;
            std::getline(iss, hdr);
            while (std::getline(iss, l))
                lines.push_back(l);
            std::string rebuilt = hdr + "\n";
            uint64_t seq = 1;
            for (const auto &row : lines) {
                if (row.find(" release ") != std::string::npos && seq > 5 &&
                    rebuilt.find("dma 0 halted") == std::string::npos)
                    rebuilt += std::to_string(seq++) + " 1 -1 dma 0 halted empty-entry\n";
                rebuilt += std::to_string(seq++) + row.substr(row.find(' ')) + "\n";
            }
            halted.effects_log = rebuilt;
            CHECK(classify_rgb(f.reservation, halted) == (RgbOutcome {RgbOutcomeKind::Hold, "partial-effects"}));
            checked++;
        }
    }
    CHECK(checked == 4);
}

void classify_holds_on_non_instance_one_effect()
{
    int checked = 0;
    for (const RgbFixture &f : build_rgb_fixtures()) {
        if (f.case_name != "rgb-burst")
            continue;
        auto replace_first_instance = [&](const std::string &log, const char *inst) {
            std::istringstream iss(log);
            std::string hdr, row, out;
            std::getline(iss, hdr);
            out = hdr + "\n";
            bool replaced = false;
            while (std::getline(iss, row)) {
                if (!replaced && row.find(" 1 200 ") != std::string::npos) {
                    const size_t sp = row.find(" 1 200 ");
                    row.replace(sp, 7, std::string(" ") + inst + " 200 ");
                    replaced = true;
                }
                out += row + "\n";
            }
            CHECK(replaced);
            return out;
        };
        for (const char *inst : {"2", "0"}) {
            RgbEvidence bad = f.evidence;
            bad.effects_log = replace_first_instance(f.evidence.effects_log, inst);
            CHECK(classify_rgb(f.reservation, bad) == (RgbOutcome {RgbOutcomeKind::Hold, "evidence"}));
            CHECK(!rgb_launch_helper_tgid(bad.effects_log, bad.seq_after, bad.launcher_tgid, bad.prior_launchers)
                       .has_value());
        }
        checked++;
    }
    CHECK(checked == 1);
}

void classify_holds_on_exit_zero_without_stop_report()
{
    int checked_burst = 0, checked_refused = 0;
    for (const RgbFixture &f : build_rgb_fixtures()) {
        if (f.case_name == "rgb-burst") {
            RgbEvidence bad = f.evidence;
            const size_t pos = bad.helper_line.find(" stop=0 ");
            CHECK(pos != std::string::npos);
            if (pos != std::string::npos)
                bad.helper_line.replace(pos, 8, " stop=none ");
            CHECK(classify_rgb(f.reservation, bad) == (RgbOutcome {RgbOutcomeKind::Hold, "evidence"}));
            checked_burst++;
        } else if (f.case_name == "rgb-cfg-imgu-fmt-refused") {
            CHECK(f.evidence.helper_line.find(" stop=none ") != std::string::npos);
            CHECK(classify_rgb(f.reservation, f.evidence) == (RgbOutcome {RgbOutcomeKind::RefusedReleased, ""}));
            checked_refused++;
        }
    }
    CHECK(checked_burst == 1 && checked_refused == 1);
}

void classify_holds_on_non_front_sensor_active()
{
    int checked_burst = 0, checked_refused = 0;
    for (const RgbFixture &f : build_rgb_fixtures()) {
        if (f.case_name == "rgb-burst") {
            for (const char *state : {"streaming", "standby"}) {
                RgbEvidence bad = f.evidence;
                const size_t pos = bad.ports.find("1 sensor=off ");
                CHECK(pos != std::string::npos);
                if (pos != std::string::npos)
                    bad.ports.replace(pos, 13, std::string("1 sensor=") + state + " ");
                CHECK(classify_rgb(f.reservation, bad) == (RgbOutcome {RgbOutcomeKind::Hold, "stop-unconfirmed"}));
            }
            checked_burst++;
        } else if (f.case_name == "rgb-cfg-imgu-fmt-refused") {
            RgbEvidence bad = f.evidence;
            const size_t pos = bad.ports.find("2 sensor=off ");
            CHECK(pos != std::string::npos);
            if (pos != std::string::npos)
                bad.ports.replace(pos, 13, "2 sensor=streaming ");
            CHECK(classify_rgb(f.reservation, bad) == (RgbOutcome {RgbOutcomeKind::Hold, "evidence"}));
            checked_refused++;
        }
    }
    CHECK(checked_burst == 1 && checked_refused == 1);
}

void classify_holds_on_refusal_with_nonzero_frames()
{
    int checked = 0;
    for (const RgbFixture &f : build_rgb_fixtures()) {
        if (f.case_name != "rgb-cfg-imgu-fmt-refused" && f.case_name != "rgb-start-input-refused")
            continue;
        CHECK(classify_rgb(f.reservation, f.evidence) == (RgbOutcome {RgbOutcomeKind::RefusedReleased, ""}));
        RgbEvidence bad = f.evidence;
        const size_t pos = bad.helper_line.find(" frames=0 ");
        CHECK(pos != std::string::npos);
        if (pos != std::string::npos)
            bad.helper_line.replace(pos, 10, " frames=1 ");
        CHECK(classify_rgb(f.reservation, bad) == (RgbOutcome {RgbOutcomeKind::Hold, "evidence"}));
        checked++;
    }
    CHECK(checked == 2);
}

std::string dual_route_reservation_text()
{
    return R"(BOOK2_LAB_RESERVATION_V1 0123456789abcdef0123456789abcdef
media cio2 ipu3-cio2 Intel_IPU3_CIO2
media imgu ipu3-imgu ipu3-imgu
entity cio2 ipu3-csi2_0 0x5002 must-connect-sink source
entity cio2 ipu3-csi2_1 0x5002 must-connect-sink source
entity cio2 ipu3-cio2_0 0x10001 must-connect-sink
entity cio2 ipu3-cio2_1 0x10001 must-connect-sink
entity cio2 ov5693_2-0036 0x20001 source
entity cio2 ov7251_4-0060 0x20001 source
entity imgu ipu3-imgu_0 0x4006 sink
entity imgu ipu3-imgu_0_output 0x10001 source
node ipu3-csi2_0 subdev
node ipu3-csi2_1 subdev
node ipu3-cio2_0 video
node ipu3-cio2_1 video
node ov5693_2-0036 subdev
node ov7251_4-0060 subdev
node ipu3-imgu_0 subdev
node ipu3-imgu_0_output video
link cio2 ov5693_2-0036:0 ipu3-csi2_0:0 0x0
link cio2 ipu3-csi2_0:1 ipu3-cio2_0:0 0x3
link cio2 ov7251_4-0060:0 ipu3-csi2_1:0 0x0
link cio2 ipu3-csi2_1:1 ipu3-cio2_1:0 0x3
front ov5693_2-0036 ipu3-csi2_0 ipu3-cio2_0 ipu3-imgu_0
ir ov7251_4-0060 ipu3-csi2_1 ipu3-cio2_1 0x200a
grant cio2
grant imgu
grant ov5693_2-0036
grant ipu3-csi2_0
grant ipu3-cio2_0
grant ov7251_4-0060
grant ipu3-csi2_1
grant ipu3-cio2_1
effect ctrl ov5693_2-0036 0x980914=0,0x980915=0
ipa /usr/lib/libcamera/ipa/ipa_ipu3.so ipu3 ipu3 1
state 1 cio2 ov5693_2-0036:0 ipu3-csi2_0:0 0x1
state 1 fmt ov7251_4-0060 0 0x200a 640x480
bind-media cio2 250:0 1001 40 /dev/media0
bind-media imgu 250:1 1002 7 /dev/media1
bind-node ov5693_2-0036 42 81:3 1003 /dev/v4l-subdev2
bind-node ipu3-csi2_0 1 81:4 1004 /dev/v4l-subdev0
bind-node ipu3-cio2_0 3 81:0 1000 /dev/video0
bind-node ipu3-imgu_0 20 81:8 1008 /dev/v4l-subdev8
bind-node ipu3-imgu_0_output 21 81:22 1022 /dev/video12
bind-node ov7251_4-0060 44 81:5 1005 /dev/v4l-subdev5
bind-node ipu3-csi2_1 7 81:6 1006 /dev/v4l-subdev1
bind-node ipu3-cio2_1 9 81:1 1001 /dev/video1
bind-ipa /usr/lib/libcamera/ipa/ipa_ipu3.so 2 77 4096 0123456789abcdef0123456789abcdef0123456789abcdef0123456789abcdef
)";
}

void ir_and_state_records_parse_and_roundtrip()
{
    const std::string text = dual_route_reservation_text();
    const auto parsed = parse_reservation(text);
    CHECK(parsed.has_value());
    if (!parsed)
        return;
    CHECK(parsed->ir == (IrRoute {"ov7251_4-0060", "ipu3-csi2_1", "ipu3-cio2_1", 0x200a}));
    CHECK(parsed->states.size() == 2);
    if (parsed->states.size() == 2) {
        CHECK(parsed->states[0].kind == State::Kind::Link && parsed->states[0].ordinal == 1 &&
              parsed->states[0].role == "cio2" && parsed->states[0].source == "ov5693_2-0036" &&
              parsed->states[0].flags == 0x1);
        CHECK(parsed->states[1].kind == State::Kind::Format && parsed->states[1].ordinal == 1 &&
              parsed->states[1].entity == "ov7251_4-0060" && parsed->states[1].code == 0x200a &&
              parsed->states[1].width == 640 && parsed->states[1].height == 480);
    }
    const std::string again_text = serialize(*parsed);
    const auto again = parse_reservation(again_text);
    CHECK(again.has_value());
    if (again) {
        CHECK(again->ir == parsed->ir);
        CHECK(again->states == parsed->states);
        CHECK(serialize(*again) == again_text);
    }
}

void ir_and_state_validation_refuses()
{
    const std::string base = dual_route_reservation_text();
    // Duplicate ir
    CHECK(!parse_reservation(base + "ir ov7251_4-0060 ipu3-csi2_1 ipu3-cio2_1 0x200a\n"));
    // Non-cio2 entity in ir (like ir-route.txt)
    {
        std::string bad = base;
        const size_t pos = bad.find("ir ov7251_4-0060 ipu3-csi2_1 ipu3-cio2_1 0x200a");
        CHECK(pos != std::string::npos);
        bad.replace(pos, 45, "ir ov7251_4-0060 ipu3-csi2_1 ipu3-imgu_0_output 0x200a");
        CHECK(!parse_reservation(bad));
    }
    // Ungranted IR node
    {
        std::string bad = base;
        const size_t pos = bad.find("grant ipu3-cio2_1\n");
        CHECK(pos != std::string::npos);
        bad.erase(pos, 18);
        CHECK(!parse_reservation(bad));
    }
    // Unbound IR node (like ir-unbound.txt)
    {
        std::string bad = base;
        const size_t pos = bad.find("bind-node ipu3-cio2_1 9 81:1 1001 /dev/video1\n");
        CHECK(pos != std::string::npos);
        bad.erase(pos, 46);
        CHECK(!parse_reservation(bad));
    }
    // Bad state ordinals, duplicate keys, unknown link, unknown entity
    CHECK(!parse_reservation(base + "state 0 cio2 ov5693_2-0036:0 ipu3-csi2_0:0 0x1\n"));
    CHECK(!parse_reservation(base + "state 4 cio2 ov5693_2-0036:0 ipu3-csi2_0:0 0x1\n"));
    CHECK(!parse_reservation(base + "state 1 cio2 ov5693_2-0036:0 ipu3-csi2_0:0 0x0\n"));
    CHECK(!parse_reservation(base + "state 1 fmt ov7251_4-0060 0 0x200a 640x480\n"));
    CHECK(!parse_reservation(base + "state 2 cio2 ov5693_2-0036:0 ov7251_4-0060:0 0x0\n"));
    CHECK(!parse_reservation(base + "state 2 fmt nonexistent 0 0x200a 640x480\n"));
}

void phase_bindings_and_is_front_node()
{
    const auto r = parse_reservation(dual_route_reservation_text());
    CHECK(r.has_value());
    if (r) {
        for (const Node &n : r->nodes) {
            const bool want = n.media || (n.entity != "ov7251_4-0060" && n.entity != "ipu3-csi2_1" &&
                                          n.entity != "ipu3-cio2_1");
            CHECK(is_front_node(*r, n) == want);
        }
    }
    char dir[] = "/tmp/book2-lab-phase-bind-XXXXXX";
    CHECK(mkdtemp(dir) != nullptr);
    const std::string j13 = std::string(dir) + "/j13";
    std::map<uint32_t, std::pair<BoundPath, BoundPath>> b13;
    CHECK(make_phase_bindings(j13, {1, 3}, getuid(), &b13, getgid()).ok);
    CHECK(b13.size() == 2 && b13.count(1) == 1 && b13.count(3) == 1 && b13.count(2) == 0);
    for (uint32_t ord : {1U, 3U}) {
        unlink(b13.at(ord).second.path.c_str());
        rmdir(b13.at(ord).first.path.c_str());
    }
    rmdir(j13.c_str());

    const std::string j2 = std::string(dir) + "/j2";
    std::map<uint32_t, std::pair<BoundPath, BoundPath>> b2;
    CHECK(make_phase_bindings(j2, {2}, getuid(), &b2, getgid()).ok);
    CHECK(b2.size() == 1 && b2.count(2) == 1);
    unlink(b2.at(2).second.path.c_str());
    rmdir(b2.at(2).first.path.c_str());
    rmdir(j2.c_str());

    std::map<uint32_t, std::pair<BoundPath, BoundPath>> bad;
    CHECK(!make_phase_bindings(std::string(dir) + "/empty", {}, getuid(), &bad).ok);
    CHECK(!make_phase_bindings(std::string(dir) + "/zero", {0}, getuid(), &bad).ok);
    CHECK(!make_phase_bindings(std::string(dir) + "/dup", {1, 1}, getuid(), &bad).ok);
    rmdir(dir);
}

void ancillary_links_parse_render_and_compare()
{
    std::string contract_text = kContract;
    const size_t pos = contract_text.find("entity cio2 ov7251_4-0060 0x20001 source\n");
    CHECK(pos != std::string::npos);
    contract_text.insert(pos, "entity cio2 dw9719_6-000c 0x20003\n");
    const size_t node_pos = contract_text.find("node ov5693_2-0036 subdev\n");
    CHECK(node_pos != std::string::npos);
    contract_text.insert(node_pos, "node dw9719_6-000c subdev\n");
    const std::string with_anc = contract_text + "ancillary cio2 ov5693_2-0036 dw9719_6-000c 0x20000003\n";
    const auto parsed = parse_contract(with_anc);
    CHECK(parsed.has_value());
    const auto parsed_res = parse_reservation(reservation_text(with_anc));
    CHECK(parsed_res.has_value());
    if (parsed_res) {
        const auto roundtrip = parse_reservation(serialize(*parsed_res));
        CHECK(roundtrip.has_value() && roundtrip->graph == parsed_res->graph);
    }

    // Invalid ancillary flags (0x4 is MEDIA_LNK_FL_DYNAMIC), self-link, pad suffix, wrong role,
    // undeclared entity, and duplicate pair with same or different flags all fail closed.
    for (const char *bad : {
             "ancillary cio2 ov5693_2-0036 dw9719_6-000c 0x0\n",
             "ancillary cio2 ov5693_2-0036 dw9719_6-000c 0x3\n",
             "ancillary cio2 ov5693_2-0036 dw9719_6-000c 0x4\n",
             "ancillary cio2 ov5693_2-0036 dw9719_6-000c 0x10000003\n",
             "ancillary cio2 ov5693_2-0036 ov5693_2-0036 0x20000003\n",
             "ancillary cio2 ov5693_2-0036:0 dw9719_6-000c 0x20000003\n",
             "ancillary imgu ov5693_2-0036 dw9719_6-000c 0x20000003\n",
             "ancillary cio2 ov5693_2-0036 missing_lens 0x20000003\n",
         }) {
        CHECK(!parse_contract(contract_text + bad).has_value());
        CHECK(!parse_reservation(reservation_text(contract_text + bad)).has_value());
    }
    CHECK(!parse_contract(with_anc + "ancillary cio2 ov5693_2-0036 dw9719_6-000c 0x20000003\n").has_value());
    CHECK(!parse_contract(with_anc + "ancillary cio2 ov5693_2-0036 dw9719_6-000c 0x20000001\n").has_value());

    // Live snapshot comparison: matching ancillary link passes, missing or unexpected fails with
    // link-set, wrong flags fails with link-state, and unknown link type bits fail graph_records.
    Snapshot base = cio2_graph();
    auto add_lens = [&](Snapshot s, uint32_t anc_flags, bool add_link) {
        media_v2_entity lens {};
        lens.id = 900;
        std::snprintf(lens.name, sizeof(lens.name), "dw9719 6-000c");
        lens.function = MEDIA_ENT_F_LENS;
        s.entities.push_back(lens);
        media_v2_interface intf {};
        intf.id = 901;
        intf.intf_type = MEDIA_INTF_T_V4L_SUBDEV;
        intf.devnode.major = 81;
        intf.devnode.minor = 9;
        s.interfaces.push_back(intf);
        media_v2_link ilink {};
        ilink.id = 902;
        ilink.source_id = intf.id;
        ilink.sink_id = lens.id;
        ilink.flags = MEDIA_LNK_FL_INTERFACE_LINK | MEDIA_LNK_FL_ENABLED | MEDIA_LNK_FL_IMMUTABLE;
        s.links.push_back(ilink);
        if (add_link) {
            media_v2_link alink {};
            alink.id = 903;
            alink.source_id = 42;
            alink.sink_id = lens.id;
            alink.flags = anc_flags;
            s.links.push_back(alink);
        }
        return s;
    };

    if (parsed_res) {
        const EffectLedger empty;
        const Snapshot ok_snap = add_lens(base, MEDIA_LNK_FL_ANCILLARY_LINK | MEDIA_LNK_FL_IMMUTABLE | MEDIA_LNK_FL_ENABLED, true);
        std::vector<std::string> recs;
        CHECK(graph_records(ok_snap, &recs));
        CHECK(std::find(recs.begin(), recs.end(), "ancillary cio2 ov5693_2-0036 dw9719_6-000c 0x20000003") != recs.end());
        CHECK(compare_graph(*parsed_res, Role::Cio2, ok_snap, empty).ok);

        const Snapshot missing_anc = add_lens(base, 0, false);
        const Verdict v_missing = compare_graph(*parsed_res, Role::Cio2, missing_anc, empty);
        CHECK(!v_missing.ok && v_missing.reason == "link-set");

        const Snapshot wrong_flags = add_lens(base, MEDIA_LNK_FL_ANCILLARY_LINK | MEDIA_LNK_FL_ENABLED, true);
        const Verdict v_flags = compare_graph(*parsed_res, Role::Cio2, wrong_flags, empty);
        CHECK(!v_flags.ok && v_flags.reason == "link-state");

        // Unexpected ancillary link against a contract without one still fails with link-set.
        const auto no_anc_res = parse_reservation(reservation_text(contract_text));
        CHECK(no_anc_res.has_value());
        if (no_anc_res) {
            const Verdict v_extra = compare_graph(*no_anc_res, Role::Cio2, ok_snap, empty);
            CHECK(!v_extra.ok && v_extra.reason == "link-set");
        }

        // Unknown link type bits (3 << 28) fail closed in graph_records.
        const Snapshot unknown_type = add_lens(base, (3U << 28) | MEDIA_LNK_FL_ENABLED, true);
        std::vector<std::string> bad_recs;
        CHECK(!graph_records(unknown_type, &bad_recs));
    }
}

} // namespace

int main()
{
    const std::vector<std::pair<const char *, std::function<void()>>> tests = {
        {"graph_matches_reservation", graph_matches_reservation},
        {"link_state_change_without_version_change_refuses", link_state_change_without_version_change_refuses},
        {"extra_entity_refuses", extra_entity_refuses},
        {"consumed_link_effect_updates_expected_state", consumed_link_effect_updates_expected_state},
        {"link_effects_apply_in_application_order", link_effects_apply_in_application_order},
        {"front_binding_on_wrong_port_refuses", front_binding_on_wrong_port_refuses},
        {"extra_media_device_refuses", extra_media_device_refuses},
        {"effect_reused_refuses", effect_reused_refuses},
        {"ctrl_set_with_extra_control_refuses", ctrl_set_with_extra_control_refuses},
        {"unknown_or_duplicate_record_refuses", unknown_or_duplicate_record_refuses},
        {"serialize_roundtrip", serialize_roundtrip},
        {"libcamera_environment_or_configuration_refuses", libcamera_environment_or_configuration_refuses},
        {"env_override_variants_refuse", env_override_variants_refuse},
        {"configuration_file_refuses", configuration_file_refuses},
        {"worker_report_is_whitelisted", worker_report_is_whitelisted},
        {"guard_verdict_is_printable", guard_verdict_is_printable},
        {"phase_labels_and_traces_are_printable", phase_labels_and_traces_are_printable},
        {"worker_log_bytes_are_escaped", worker_log_bytes_are_escaped},
        {"observer_accepts_complete_log", observer_accepts_complete_log},
        {"observer_without_header_is_unknown", observer_without_header_is_unknown},
        {"observer_requires_one_supervisor_canary", observer_requires_one_supervisor_canary},
        {"observer_rejects_gap_or_second_header", observer_rejects_gap_or_second_header},
        {"observer_requires_count_for_every_granted_node", observer_requires_count_for_every_granted_node},
        {"observer_keeps_specific_reasons", observer_keeps_specific_reasons},
        {"duplicate_live_entity_refuses", duplicate_live_entity_refuses},
        {"duplicate_live_link_refuses", duplicate_live_link_refuses},
        {"contract_graph_duplicate_refuses", contract_graph_duplicate_refuses},
        {"graph_records_name_must_connect_pads", graph_records_name_must_connect_pads},
        {"other_pad_flags_still_refuse", other_pad_flags_still_refuse},
        {"must_connect_tokens_parse", must_connect_tokens_parse},
        {"plain_sink_still_parses", plain_sink_still_parses},
        {"plain_sink_record_refuses_a_must_connect_pad", plain_sink_record_refuses_a_must_connect_pad},
        {"contract_refuses_one_target_with_two_values", contract_refuses_one_target_with_two_values},
        {"settle_slot_belongs_to_the_admitting_thread", settle_slot_belongs_to_the_admitting_thread},
        {"fmt_effect_requires_result_code", fmt_effect_requires_result_code},
        {"request_matches_without_result_code", request_matches_without_result_code},
        {"driver_records_carry_result_code", driver_records_carry_result_code},
        {"replay_counts_listed_records", replay_counts_listed_records},
        {"media_listing_fails_closed", media_listing_fails_closed},
        {"ipa_maps_report_unbound_mapping", ipa_maps_report_unbound_mapping},
        {"ipa_route_hold_needs_the_bound_mapping_for_a_known_owner", ipa_route_hold_needs_the_bound_mapping_for_a_known_owner},
        {"try_format_and_stale_controls_refuse", try_format_and_stale_controls_refuse},
        {"whitespace_line_refuses", whitespace_line_refuses},
        {"helper_environment_admits_only_the_bound_home", helper_environment_admits_only_the_bound_home},
        {"helper_home_identity_must_match", helper_home_identity_must_match},
        {"b03_environment_rule_is_unchanged", b03_environment_rule_is_unchanged},
        {"verdict_goes_to_descriptor_3_without_a_home_record", verdict_goes_to_descriptor_3_without_a_home_record},
        {"verdict_file_is_selected_by_the_home_ordinal", verdict_file_is_selected_by_the_home_ordinal},
        {"verdict_file_must_match_its_record_and_not_be_a_symlink", verdict_file_must_match_its_record_and_not_be_a_symlink},
        {"helper_home_stays_empty", helper_home_stays_empty},
        {"first_latch_is_never_rewritten", first_latch_is_never_rewritten},
        {"phase_admits_are_written_once_each", phase_admits_are_written_once_each},
        {"effects_match_only_their_phase", effects_match_only_their_phase},
        {"buffer_window_opens_at_successful_reqbufs", buffer_window_opens_at_successful_reqbufs},
        {"buffer_window_stays_closed_after_failed_reqbufs", buffer_window_stays_closed_after_failed_reqbufs},
        {"export_then_import_windows_are_separate", export_then_import_windows_are_separate},
        {"streaming_controls_admit_only_exposure_and_gain_in_pinned_range", streaming_controls_admit_only_exposure_and_gain_in_pinned_range},
        {"latched_guard_refuses_every_later_listed_effect", latched_guard_refuses_every_later_listed_effect},
        {"post_latch_counted_calls_return_the_latch", post_latch_counted_calls_return_the_latch},
        {"post_latch_reads_stay_admitted", post_latch_reads_stay_admitted},
        {"unknown_requests_stay_refused", unknown_requests_stay_refused},
        {"journal_dir_is_root_0711", journal_dir_is_root_0711},
        {"home_and_verdict_records_share_an_ordinal", home_and_verdict_records_share_an_ordinal},
        {"contract_link_resets_restores_only_changed_granted_links",
         contract_link_resets_restores_only_changed_granted_links},
        {"fixtures_come_from_expected_stream", fixtures_come_from_expected_stream},
        {"fixtures_are_nonempty", fixtures_are_nonempty},
        {"classify_holds_on_each_single_missing_record", classify_holds_on_each_single_missing_record},
        {"classify_holds_on_any_guard_latch", classify_holds_on_any_guard_latch},
        {"classify_holds_on_failed_cio2_start_without_standby", classify_holds_on_failed_cio2_start_without_standby},
        {"classify_holds_on_imgu_start_fail", classify_holds_on_imgu_start_fail},
        {"classify_holds_on_a_launcher_device_record", classify_holds_on_a_launcher_device_record},
        {"classify_holds_above_4096_records", classify_holds_above_4096_records},
        {"guard_label_never_releases", guard_label_never_releases},
        {"guard_label_never_holds", guard_label_never_holds},
        {"missing_label_changes_nothing", missing_label_changes_nothing},
        {"replay_judges_only_recorded_kinds", replay_judges_only_recorded_kinds},
        {"cio2_queue_effects_are_judged_by_end_state", cio2_queue_effects_are_judged_by_end_state},
        {"dma_halted_and_launch_helper_tgid", dma_halted_and_launch_helper_tgid},
        {"classify_holds_on_mismatched_helper_launch_ordinal",
         classify_holds_on_mismatched_helper_launch_ordinal},
        {"failed_listed_link_does_not_commit_flags", failed_listed_link_does_not_commit_flags},
        {"classify_holds_on_zero_effects_with_successful_exit", classify_holds_on_zero_effects_with_successful_exit},
        {"classify_holds_on_single_dma_frame_with_four_imgu_frames",
         classify_holds_on_single_dma_frame_with_four_imgu_frames},
        {"classify_holds_on_non_instance_one_effect", classify_holds_on_non_instance_one_effect},
        {"classify_holds_on_exit_zero_without_stop_report", classify_holds_on_exit_zero_without_stop_report},
        {"classify_holds_on_non_front_sensor_active", classify_holds_on_non_front_sensor_active},
        {"classify_holds_on_refusal_with_nonzero_frames", classify_holds_on_refusal_with_nonzero_frames},
        {"ir_and_state_records_parse_and_roundtrip", ir_and_state_records_parse_and_roundtrip},
        {"ir_and_state_validation_refuses", ir_and_state_validation_refuses},
        {"phase_bindings_and_is_front_node", phase_bindings_and_is_front_node},
        {"ancillary_links_parse_render_and_compare", ancillary_links_parse_render_and_compare},
#ifdef BOOK2_LAB_DEV_RECORD_ALL
        {"record_all_admits_and_records_what_enforcement_refuses",
         record_all_admits_and_records_what_enforcement_refuses},
        {"record_all_follows_applied_links", record_all_follows_applied_links},
#endif
    };
    for (const auto &[name, test] : tests) {
        int before = failures;
        test();
        std::printf("%s %s\n", failures == before ? "ok  " : "FAIL", name);
    }
    std::printf("%zu tests, %d failed checks\n", tests.size(), failures);
    return failures ? EXIT_FAILURE : EXIT_SUCCESS;
}
