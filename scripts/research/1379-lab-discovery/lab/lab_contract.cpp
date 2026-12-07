// SPDX-License-Identifier: LGPL-2.1-or-later
#include "lab_contract.h"

#include <algorithm>
#include <cerrno>
#include <charconv>
#include <cstdio>
#include <cstring>
#include <map>
#include <set>
#include <system_error>
#include <tuple>

#include <dirent.h>
#include <fcntl.h>
#include <sys/ioctl.h>
#include <sys/stat.h>
#include <sys/sysmacros.h>
#include <unistd.h>

#include <linux/v4l2-subdev.h>
#include <linux/videodev2.h>

#include "discovery_requests.h"

namespace book2lab {

namespace {

constexpr const char *kContractHeader = "BOOK2_LAB_CONTRACT_V1";
constexpr const char *kReservationHeader = "BOOK2_LAB_RESERVATION_V1";

std::vector<std::string> split(std::string_view line)
{
    std::vector<std::string> out;
    size_t pos = 0;
    while (pos < line.size()) {
        size_t start = line.find_first_not_of(' ', pos);
        if (start == std::string_view::npos)
            break;
        size_t end = line.find(' ', start);
        out.emplace_back(line.substr(start, end == std::string_view::npos ? end : end - start));
        pos = end == std::string_view::npos ? line.size() : end;
    }
    return out;
}

std::string join(const std::vector<std::string> &tokens, size_t from = 0)
{
    std::string out;
    for (size_t i = from; i < tokens.size(); i++)
        out += (out.empty() ? "" : " ") + tokens[i];
    return out;
}

bool parse_number(const std::string &s, uint64_t *out, bool hex)
{
    if (hex ? s.size() < 3 || s.compare(0, 2, "0x") != 0 : s.empty())
        return false;
    const std::string digits = hex ? s.substr(2) : s;
    if (digits.find_first_not_of(hex ? "0123456789abcdef" : "0123456789") != std::string::npos ||
        digits.size() > 16)
        return false;
    errno = 0;
    char *end = nullptr;
    unsigned long long v = std::strtoull(digits.c_str(), &end, hex ? 16 : 10);
    if (errno || *end)
        return false;
    *out = v;
    return true;
}

bool parse_u32(const std::string &s, uint32_t *out, bool hex)
{
    uint64_t v = 0;
    if (!parse_number(s, &v, hex) || v > UINT32_MAX)
        return false;
    *out = static_cast<uint32_t>(v);
    return true;
}

bool parse_endpoint(const std::string &s, std::string *name, uint32_t *pad)
{
    size_t colon = s.rfind(':');
    if (colon == std::string::npos || colon == 0)
        return false;
    *name = s.substr(0, colon);
    return parse_u32(s.substr(colon + 1), pad, false);
}

bool parse_devt(const std::string &s, unsigned *major, unsigned *minor)
{
    size_t colon = s.find(':');
    uint32_t a = 0, b = 0;
    if (colon == std::string::npos || !parse_u32(s.substr(0, colon), &a, false) ||
        !parse_u32(s.substr(colon + 1), &b, false))
        return false;
    *major = a;
    *minor = b;
    return true;
}

bool is_role(const std::string &s)
{
    return s == "cio2" || s == "imgu";
}

bool is_name(const std::string &s)
{
    return !s.empty() && std::all_of(s.begin(), s.end(), [](char c) { return c > 0x20 && c < 0x7f; });
}

std::string hex(uint64_t value)
{
    char buf[24];
    std::snprintf(buf, sizeof(buf), "0x%llx", static_cast<unsigned long long>(value));
    return buf;
}

void normalize(Effect *e)
{
    std::sort(e->controls.begin(), e->controls.end());
}

bool parse_phase(const std::string &s, Phase *out)
{
    for (Phase phase : {Phase::Configure, Phase::Start, Phase::Stop}) {
        if (s == phase_name(phase)) {
            *out = phase;
            return true;
        }
    }
    return false;
}

bool parse_size(const std::string &s, uint32_t *width, uint32_t *height)
{
    size_t x = s.find('x');
    return x != std::string::npos && parse_u32(s.substr(0, x), width, false) &&
           parse_u32(s.substr(x + 1), height, false);
}

// Decimal, with '-' before a negative value and never before zero.
bool parse_i32(const std::string &s, int32_t *out)
{
    const bool negative = !s.empty() && s[0] == '-';
    uint64_t v = 0;
    if (!parse_number(negative ? s.substr(1) : s, &v, false) || v > INT32_MAX || (negative && !v))
        return false;
    *out = negative ? -static_cast<int32_t>(v) : static_cast<int32_t>(v);
    return true;
}

// <left>,<top>,<width>x<height>
bool parse_rect(const std::string &s, Effect *e)
{
    const size_t a = s.find(','), b = a == std::string::npos ? a : s.find(',', a + 1);
    return b != std::string::npos && parse_i32(s.substr(0, a), &e->left) &&
           parse_i32(s.substr(a + 1, b - a - 1), &e->top) && parse_size(s.substr(b + 1), &e->width, &e->height);
}

// effect [<phase>] <kind> <fields>. Without a phase word the line is a
// discovery effect in B03's grammar; the capture kinds exist only under one.
bool parse_effect(const std::vector<std::string> &t, Effect *e)
{
    const size_t k = t.size() > 2 && parse_phase(t[1], &e->phase) ? 2 : 1;
    const size_t n = t.size() - k; // the kind and its fields
    if (!n)
        return false;
    const std::string &kind = t[k];
    if (n == 5 && kind == "link") {
        e->kind = Effect::Kind::Link;
        e->role = t[k + 1];
        return is_role(t[k + 1]) && parse_endpoint(t[k + 2], &e->entity, &e->pad) &&
               parse_endpoint(t[k + 3], &e->sink, &e->sink_pad) && parse_u32(t[k + 4], &e->flags, true);
    }
    if (n == 3 && kind == "ctrl") {
        e->kind = Effect::Kind::Ctrl;
        e->entity = t[k + 1];
        const std::string &list = t[k + 2];
        size_t pos = 0;
        while (pos <= list.size()) {
            size_t comma = list.find(',', pos);
            std::string item = list.substr(pos, comma == std::string::npos ? std::string::npos : comma - pos);
            size_t eq = item.find('=');
            uint32_t id = 0;
            if (eq == std::string::npos || !parse_u32(item.substr(0, eq), &id, true))
                return false;
            std::string value = item.substr(eq + 1);
            bool negative = !value.empty() && value[0] == '-';
            uint64_t v = 0;
            if (!parse_number(negative ? value.substr(1) : value, &v, false))
                return false;
            e->controls.emplace_back(id, negative ? -static_cast<int64_t>(v) : static_cast<int64_t>(v));
            if (comma == std::string::npos)
                break;
            pos = comma + 1;
        }
        normalize(e);
        return is_name(e->entity) && !e->controls.empty();
    }
    const bool phased = k == 2;
    e->entity = n > 1 ? t[k + 1] : "";
    if (!is_name(e->entity))
        return false;
    // A video node's format: its buffer type, fourcc and size. A metadata node's size is 0x0.
    if (phased && n == 6 && kind == "fmt" && t[k + 2] == "video") {
        e->kind = Effect::Kind::VideoFmt;
        return parse_u32(t[k + 3], &e->type, true) && parse_u32(t[k + 4], &e->code, true) &&
               parse_size(t[k + 5], &e->width, &e->height);
    }
    if (n == 6 && kind == "fmt") {
        e->kind = Effect::Kind::Fmt;
        return parse_u32(t[k + 2], &e->pad, false) && parse_u32(t[k + 3], &e->code, true) &&
               parse_size(t[k + 4], &e->width, &e->height) && parse_u32(t[k + 5], &e->result_code, true);
    }
    if (!phased)
        return false;
    if (n == 5 && kind == "sel") {
        e->kind = Effect::Kind::Sel;
        return parse_u32(t[k + 2], &e->pad, false) && parse_u32(t[k + 3], &e->type, true) && parse_rect(t[k + 4], e);
    }
    if (n == 4 && kind == "reqbufs") {
        e->kind = Effect::Kind::Reqbufs;
        return parse_u32(t[k + 2], &e->count, false) && parse_u32(t[k + 3], &e->memory, false) &&
               (e->memory == V4L2_MEMORY_MMAP || e->memory == V4L2_MEMORY_DMABUF);
    }
    if (n == 2 && (kind == "streamon" || kind == "streamoff")) {
        e->kind = kind == "streamon" ? Effect::Kind::StreamOn : Effect::Kind::StreamOff;
        return true;
    }
    if (n == 3 && (kind == "subscribe" || kind == "unsubscribe")) {
        e->kind = kind == "subscribe" ? Effect::Kind::Subscribe : Effect::Kind::Unsubscribe;
        return parse_u32(t[k + 2], &e->type, true);
    }
    return false;
}

// A control, format or selection target listed more than once in a phase
// must name one value, so the order of that phase's effects cannot decide
// the final state; the phases themselves are ordered. Link updates may
// differ: the expected link state follows the last one applied.
bool consistent_targets(const std::vector<Effect> &effects)
{
    using Target = std::tuple<Phase, std::string, uint32_t, uint32_t>;
    std::map<Target, int64_t> controls;
    std::map<Target, std::tuple<uint32_t, uint32_t, uint32_t, uint32_t>> formats, video;
    std::map<Target, std::tuple<int32_t, int32_t, uint32_t, uint32_t>> selections;
    for (const Effect &e : effects) {
        if (e.kind == Effect::Kind::Ctrl) {
            for (const auto &[id, value] : e.controls) {
                const auto [it, added] = controls.try_emplace({e.phase, e.entity, id, 0}, value);
                if (!added && it->second != value)
                    return false;
            }
        } else if (e.kind == Effect::Kind::Fmt || e.kind == Effect::Kind::VideoFmt) {
            const bool subdev = e.kind == Effect::Kind::Fmt;
            const auto want = std::make_tuple(e.code, e.width, e.height, subdev ? e.result_code : e.type);
            const auto [it, added] = (subdev ? formats : video).try_emplace({e.phase, e.entity, e.pad, 0}, want);
            if (!added && it->second != want)
                return false;
        } else if (e.kind == Effect::Kind::Sel) {
            const auto want = std::make_tuple(e.left, e.top, e.width, e.height);
            const auto [it, added] = selections.try_emplace({e.phase, e.entity, e.pad, e.type}, want);
            if (!added && it->second != want)
                return false;
        }
    }
    return true;
}

// Entity label to role, from the contract's entity records.
std::map<std::string, std::string> entity_roles(const Reservation &r)
{
    std::map<std::string, std::string> roles;
    for (const auto &g : r.graph) {
        auto t = split(g);
        if (t[0] == "entity")
            roles[t[2]] = t[1];
    }
    return roles;
}

bool parse_state(const std::vector<std::string> &t, State *out)
{
    uint32_t ordinal = 0;
    if (t.size() < 2 || !parse_u32(t[1], &ordinal, false) || ordinal < 1 || ordinal > 3)
        return false;
    State s;
    s.ordinal = static_cast<uint8_t>(ordinal);
    if (t.size() == 7 && t[2] == "fmt") {
        s.kind = State::Kind::Format;
        s.entity = t[3];
        if (!is_name(s.entity) || !parse_u32(t[4], &s.pad, false) || !parse_u32(t[5], &s.code, true) ||
            !parse_size(t[6], &s.width, &s.height))
            return false;
        *out = std::move(s);
        return true;
    }
    if (t.size() == 6 && is_role(t[2])) {
        s.kind = State::Kind::Link;
        s.role = t[2];
        if (!parse_endpoint(t[3], &s.source, &s.source_pad) || !parse_endpoint(t[4], &s.sink, &s.sink_pad) ||
            !parse_u32(t[5], &s.flags, true))
            return false;
        *out = std::move(s);
        return true;
    }
    return false;
}

std::string state_key(const State &s)
{
    if (s.kind == State::Kind::Format)
        return std::to_string(s.ordinal) + " fmt " + s.entity + " " + std::to_string(s.pad);
    return std::to_string(s.ordinal) + " " + s.role + " " + s.source + ":" + std::to_string(s.source_pad) + " " +
           s.sink + ":" + std::to_string(s.sink_pad);
}

bool names_link(const std::string &g, const State &s)
{
    auto t = split(g);
    std::string src, sink;
    uint32_t src_pad = 0, sink_pad = 0;
    return t.size() == 5 && t[0] == "link" && t[1] == s.role && parse_endpoint(t[2], &src, &src_pad) &&
           parse_endpoint(t[3], &sink, &sink_pad) && src == s.source && src_pad == s.source_pad &&
           sink == s.sink && sink_pad == s.sink_pad;
}

std::optional<Reservation> parse(std::string_view text, bool reservation)
{
    Reservation r;
    std::map<uint32_t, BoundPath> helper_homes, guard_verdicts;
    std::set<std::string> graph_seen, ancillary_seen, grants_seen, media_roles, bound_media, bound_nodes, states_seen;
    bool header = false, front = false, ipa = false, has_ir = false;
    size_t pos = 0;
    while (pos < text.size()) {
        size_t end = text.find('\n', pos);
        std::string line(text.substr(pos, end == std::string_view::npos ? std::string_view::npos : end - pos));
        pos = end == std::string_view::npos ? text.size() : end + 1;
        if (line.empty() || line[0] == '#')
            continue;
        auto t = split(line);
        if (t.empty())
            return std::nullopt;
        if (!header) {
            if (reservation ? t.size() != 2 || t[0] != kReservationHeader || t[1].size() != 32 ||
                                  t[1].find_first_not_of("0123456789abcdef") != std::string::npos
                            : t.size() != 1 || t[0] != kContractHeader)
                return std::nullopt;
            if (reservation)
                r.nonce = t[1];
            header = true;
            continue;
        }
        const std::string &kind = t[0];
        if (kind == "media" || kind == "entity" || kind == "node" || kind == "link" || kind == "ancillary") {
            uint32_t value = 0;
            std::string name;
            bool ok = false;
            if (kind == "media")
                ok = t.size() == 4 && is_role(t[1]) && media_roles.insert(t[1]).second;
            else if (kind == "entity")
                ok = t.size() >= 4 && is_role(t[1]) && is_name(t[2]) && parse_u32(t[3], &value, true) &&
                     std::all_of(t.begin() + 4, t.end(), [](const std::string &p) {
                         return p == "sink" || p == "source" || p == "must-connect-sink";
                     });
            else if (kind == "node")
                ok = t.size() == 3 && is_name(t[1]) && (t[2] == "video" || t[2] == "subdev");
            else if (kind == "ancillary")
                ok = t.size() == 5 && is_role(t[1]) && is_name(t[2]) && is_name(t[3]) && t[2] != t[3] &&
                     t[2].find(':') == std::string::npos && t[3].find(':') == std::string::npos &&
                     parse_u32(t[4], &value, true) &&
                     (value & MEDIA_LNK_FL_LINK_TYPE) == MEDIA_LNK_FL_ANCILLARY_LINK &&
                     ancillary_seen.insert(t[1] + " " + t[2] + " " + t[3]).second;
            else
                ok = t.size() == 5 && is_role(t[1]) && parse_endpoint(t[2], &name, &value) &&
                     parse_endpoint(t[3], &name, &value) && parse_u32(t[4], &value, true);
            std::string normalized = join(t);
            if (!ok || !graph_seen.insert(normalized).second)
                return std::nullopt;
            r.graph.push_back(normalized);
        } else if (kind == "front") {
            if (front || t.size() != 5)
                return std::nullopt;
            r.front = {t[1], t[2], t[3], t[4]};
            front = true;
        } else if (reservation && kind == "ir") {
            uint32_t code = 0;
            if (has_ir || t.size() != 5 || !is_name(t[1]) || !is_name(t[2]) || !is_name(t[3]) ||
                !parse_u32(t[4], &code, true))
                return std::nullopt;
            r.ir = {t[1], t[2], t[3], code};
            has_ir = true;
        } else if (reservation && kind == "state") {
            State s;
            if (!parse_state(t, &s) || !states_seen.insert(state_key(s)).second)
                return std::nullopt;
            r.states.push_back(std::move(s));
        } else if (kind == "grant") {
            if (t.size() != 2 || !grants_seen.insert(t[1]).second)
                return std::nullopt;
            r.grants.push_back(t[1]);
        } else if (kind == "effect") {
            Effect e;
            if (!parse_effect(t, &e))
                return std::nullopt;
            r.effects.push_back(e);
        } else if (kind == "ipa") {
            if (ipa || t.size() != 5 || !parse_u32(t[4], &r.ipa.version, false))
                return std::nullopt;
            r.ipa = {t[1], t[2], t[3], r.ipa.version};
            ipa = true;
        } else if (reservation && kind == "bind-media") {
            Node n;
            n.media = true;
            n.role = t.size() == 6 ? t[1] : "";
            if (t.size() != 6 || !is_role(t[1]) || !parse_devt(t[2], &n.major, &n.minor) ||
                !parse_number(t[3], &n.inode, false) || !parse_number(t[4], &n.version, false) ||
                !bound_media.insert(t[1]).second)
                return std::nullopt;
            n.path = t[5];
            r.nodes.push_back(n);
        } else if (reservation && kind == "bind-node") {
            Node n;
            if (t.size() != 6 || !is_name(t[1]) || !parse_u32(t[2], &n.entity_id, false) ||
                !parse_devt(t[3], &n.major, &n.minor) || !parse_number(t[4], &n.inode, false) ||
                !bound_nodes.insert(t[1]).second)
                return std::nullopt;
            n.entity = t[1];
            n.path = t[5];
            r.nodes.push_back(n);
        } else if (reservation && (kind == "helper-home" || kind == "guard-verdict")) {
            // helper-home <n> <path> <maj>:<min> <ino> <uid>, guard-verdict <n> <path> <maj>:<min> <ino>
            const bool home = kind == "helper-home";
            uint32_t ordinal = 0;
            BoundPath binding;
            if (t.size() != (home ? 6U : 5U) || !parse_u32(t[1], &ordinal, false) || !ordinal ||
                t[2] != "/run/book2-lab/journal/" + kind + "." + std::to_string(ordinal) ||
                !parse_devt(t[3], &binding.major, &binding.minor) || !parse_number(t[4], &binding.inode, false) ||
                !binding.inode || (home && (!parse_u32(t[5], &binding.uid, false) || binding.uid != kHelperUid)))
                return std::nullopt;
            binding.path = t[2];
            auto &bindings = home ? helper_homes : guard_verdicts;
            if (!bindings.emplace(ordinal, std::move(binding)).second)
                return std::nullopt;
        } else if (reservation && kind == "bind-ipa") {
            BindIpa b;
            if (r.bind_ipa || t.size() != 6 || !parse_number(t[2], &b.dev, false) ||
                !parse_number(t[3], &b.inode, false) || !parse_number(t[4], &b.size, false) ||
                t[5].size() != 64 || t[5].find_first_not_of("0123456789abcdef") != std::string::npos)
                return std::nullopt;
            b.path = t[1];
            b.sha256 = t[5];
            r.bind_ipa = b;
        } else {
            return std::nullopt;
        }
    }
    if (!header || !front || !ipa || media_roles.size() != 2 || !consistent_targets(r.effects))
        return std::nullopt;
    auto roles = entity_roles(r);
    for (const auto &g : r.graph) {
        auto t = split(g);
        if (t[0] == "ancillary") {
            const auto primary = roles.find(t[2]);
            const auto secondary = roles.find(t[3]);
            if (primary == roles.end() || primary->second != t[1] ||
                secondary == roles.end() || secondary->second != t[1])
                return std::nullopt;
        }
    }
    for (const auto &g : r.grants)
        if (!is_role(g) && !roles.count(g))
            return std::nullopt;
    if (reservation) {
        if (has_ir) {
            for (const std::string *name : {&r.ir.sensor, &r.ir.csi2, &r.ir.video}) {
                const auto it = roles.find(*name);
                if (it == roles.end() || it->second != "cio2" || !grants_seen.count(*name) ||
                    !bound_nodes.count(*name))
                    return std::nullopt;
            }
        }
        for (const State &s : r.states) {
            if (s.kind == State::Kind::Link) {
                const bool found = std::any_of(r.graph.begin(), r.graph.end(),
                                               [&](const std::string &g) { return names_link(g, s); });
                if (!found)
                    return std::nullopt;
            } else if (!roles.count(s.entity)) {
                return std::nullopt;
            }
        }
        if (helper_homes.size() != guard_verdicts.size())
            return std::nullopt;
        for (auto &[ordinal, home] : helper_homes) {
            auto verdict = guard_verdicts.find(ordinal);
            if (verdict == guard_verdicts.end())
                return std::nullopt;
            r.helper_bindings.emplace(ordinal, std::pair{std::move(home), std::move(verdict->second)});
        }
        if (bound_media.size() != 2 || !r.bind_ipa || r.bind_ipa->path != r.ipa.path)
            return std::nullopt;
        for (const auto &g : r.grants)
            if (!is_role(g) && !bound_nodes.count(g))
                return std::nullopt;
    }
    return r;
}

// The graph record of a link without its flags.
std::string link_key(const Effect &e)
{
    return "link " + e.role + " " + e.entity + ":" + std::to_string(e.pad) + " " + e.sink + ":" +
           std::to_string(e.sink_pad);
}

// Marks listed effect i as applied. Callers apply in observed order, so a
// link's expected flags are those of its last applied update.
void consume(const Reservation &r, size_t i, EffectLedger *ledger)
{
    ledger->used[i] = true;
    const Effect &e = r.effects[i];
    if (e.kind == Effect::Kind::Link)
        ledger->link_flags[link_key(e)] = e.flags;
}

} // namespace

const char *role_name(Role role)
{
    return role == Role::Cio2 ? "cio2" : "imgu";
}

const char *phase_name(Phase phase)
{
    switch (phase) {
    case Phase::Discovery:
        return "discovery";
    case Phase::Configure:
        return "configure";
    case Phase::Start:
        return "start";
    case Phase::Stop:
        return "stop";
    }
    return "";
}

std::string role_for_driver(std::string_view driver)
{
    return driver == "ipu3-cio2" ? "cio2" : driver == "ipu3-imgu" ? "imgu" : "other";
}

bool label(const char *name, std::string *out)
{
    *out = name;
    if (out->empty())
        return false;
    for (char &c : *out) {
        if (c == '_' || c < 0x20 || c > 0x7e)
            return false;
        if (c == ' ')
            c = '_';
    }
    return true;
}

int read_snapshot(int fd, Snapshot *t)
{
    if (ioctl(fd, MEDIA_IOC_DEVICE_INFO, &t->info) != 0)
        return -errno;
    for (int attempt = 0; attempt < 4; attempt++) {
        media_v2_topology topo {};
        if (ioctl(fd, MEDIA_IOC_G_TOPOLOGY, &topo) != 0)
            return -errno;
        uint64_t version = topo.topology_version;
        t->entities.assign(topo.num_entities, {});
        t->interfaces.assign(topo.num_interfaces, {});
        t->pads.assign(topo.num_pads, {});
        t->links.assign(topo.num_links, {});
        topo.ptr_entities = reinterpret_cast<uintptr_t>(t->entities.data());
        topo.ptr_interfaces = reinterpret_cast<uintptr_t>(t->interfaces.data());
        topo.ptr_pads = reinterpret_cast<uintptr_t>(t->pads.data());
        topo.ptr_links = reinterpret_cast<uintptr_t>(t->links.data());
        if (ioctl(fd, MEDIA_IOC_G_TOPOLOGY, &topo) != 0)
            return -errno;
        if (topo.topology_version == version && topo.num_entities == t->entities.size() &&
            topo.num_interfaces == t->interfaces.size() && topo.num_pads == t->pads.size() &&
            topo.num_links == t->links.size()) {
            t->version = version;
            return 0;
        }
    }
    return -EAGAIN;
}

bool graph_records(const Snapshot &t, std::vector<std::string> *out)
{
    std::string role = role_for_driver(t.info.driver), model, name;
    if (!label(t.info.model, &model))
        return false;
    out->push_back("media " + role + " " + t.info.driver + " " + model);
    auto entity_name = [&](uint32_t id, std::string *result) {
        for (const auto &e : t.entities)
            if (e.id == id)
                return label(e.name, result);
        return false;
    };
    auto pad = [&](uint32_t id) -> const media_v2_pad * {
        for (const auto &p : t.pads)
            if (p.id == id)
                return &p;
        return nullptr;
    };
    for (const auto &e : t.entities) {
        if (!label(e.name, &name))
            return false;
        std::vector<const media_v2_pad *> pads;
        for (const auto &p : t.pads)
            if (p.entity_id == e.id)
                pads.push_back(&p);
        std::sort(pads.begin(), pads.end(), [](auto a, auto b) { return a->index < b->index; });
        std::string line = "entity " + role + " " + name + " " + hex(e.function);
        for (size_t i = 0; i < pads.size(); i++) {
            if (pads[i]->index != i)
                return false;
            // The record names a pad sink, source or must-connect-sink (the
            // pinned ipu3-cio2's sink pads) only, so any other flag cannot be compared.
            switch (pads[i]->flags) {
            case MEDIA_PAD_FL_SINK:
                line += " sink";
                break;
            case MEDIA_PAD_FL_SOURCE:
                line += " source";
                break;
            case MEDIA_PAD_FL_SINK | MEDIA_PAD_FL_MUST_CONNECT:
                line += " must-connect-sink";
                break;
            default:
                return false;
            }
        }
        out->push_back(line);
    }
    for (const auto &l : t.links) {
        uint32_t type = l.flags & MEDIA_LNK_FL_LINK_TYPE;
        if (type == MEDIA_LNK_FL_INTERFACE_LINK) {
            const media_v2_interface *intf = nullptr;
            for (const auto &i : t.interfaces)
                if (i.id == l.source_id)
                    intf = &i;
            if (!intf || !entity_name(l.sink_id, &name))
                return false;
            std::string kind = intf->intf_type == MEDIA_INTF_T_V4L_VIDEO ? "video" :
                               intf->intf_type == MEDIA_INTF_T_V4L_SUBDEV ? "subdev" : hex(intf->intf_type);
            out->push_back("node " + name + " " + kind);
        } else if (type == MEDIA_LNK_FL_DATA_LINK) {
            const media_v2_pad *src = pad(l.source_id), *sink = pad(l.sink_id);
            std::string a, b;
            if (!src || !sink || !entity_name(src->entity_id, &a) || !entity_name(sink->entity_id, &b))
                return false;
            out->push_back("link " + role + " " + a + ":" + std::to_string(src->index) + " " + b + ":" +
                           std::to_string(sink->index) + " " + hex(l.flags));
        } else if (type == MEDIA_LNK_FL_ANCILLARY_LINK) {
            std::string a, b;
            if (!entity_name(l.source_id, &a) || !entity_name(l.sink_id, &b))
                return false;
            out->push_back("ancillary " + role + " " + a + " " + b + " " + hex(l.flags));
        } else {
            return false;
        }
    }
    return true;
}

// A discovery effect as B03 wrote it; any other with its phase word first.
std::string format_effect(const Effect &e)
{
    const std::string phase = e.phase == Phase::Discovery ? "" : std::string(phase_name(e.phase)) + " ";
    const std::string size = std::to_string(e.width) + "x" + std::to_string(e.height);
    switch (e.kind) {
    case Effect::Kind::Link:
        return phase + "link " + e.role + " " + e.entity + ":" + std::to_string(e.pad) + " " + e.sink + ":" +
               std::to_string(e.sink_pad) + " " + hex(e.flags);
    case Effect::Kind::Ctrl: {
        std::string out = phase + "ctrl " + e.entity + " ";
        for (size_t i = 0; i < e.controls.size(); i++)
            out += (i ? "," : "") + hex(e.controls[i].first) + "=" + std::to_string(e.controls[i].second);
        return out;
    }
    case Effect::Kind::Fmt:
        return phase + "fmt " + e.entity + " " + std::to_string(e.pad) + " " + hex(e.code) + " " + size;
    case Effect::Kind::VideoFmt:
        return phase + "fmt " + e.entity + " video " + hex(e.type) + " " + hex(e.code) + " " + size;
    case Effect::Kind::Sel:
        return phase + "sel " + e.entity + " " + std::to_string(e.pad) + " " + hex(e.type) + " " +
               std::to_string(e.left) + "," + std::to_string(e.top) + "," + size;
    case Effect::Kind::Reqbufs:
        return phase + "reqbufs " + e.entity + " " + std::to_string(e.count) + " " + std::to_string(e.memory);
    case Effect::Kind::StreamOn:
        return phase + "streamon " + e.entity;
    case Effect::Kind::StreamOff:
        return phase + "streamoff " + e.entity;
    case Effect::Kind::Subscribe:
        return phase + "subscribe " + e.entity + " " + hex(e.type);
    case Effect::Kind::Unsubscribe:
        return phase + "unsubscribe " + e.entity + " " + hex(e.type);
    }
    return "";
}

std::optional<Reservation> parse_contract(std::string_view text)
{
    return parse(text, false);
}

std::optional<Reservation> parse_reservation(std::string_view text)
{
    return parse(text, true);
}

std::string serialize(const Reservation &r)
{
    std::string out = std::string(kReservationHeader) + " " + r.nonce + "\n";
    for (const auto &g : r.graph)
        out += g + "\n";
    out += "front " + r.front.sensor + " " + r.front.csi2 + " " + r.front.video + " " + r.front.imgu + "\n";
    if (!r.ir.sensor.empty())
        out += "ir " + r.ir.sensor + " " + r.ir.csi2 + " " + r.ir.video + " " + hex(r.ir.code) + "\n";
    for (const auto &g : r.grants)
        out += "grant " + g + "\n";
    for (const auto &e : r.effects)
        out += "effect " + format_effect(e) + (e.kind == Effect::Kind::Fmt ? " " + hex(e.result_code) : "") + "\n";
    out += "ipa " + r.ipa.path + " " + r.ipa.pipeline + " " + r.ipa.name + " " + std::to_string(r.ipa.version) + "\n";
    for (const State &s : r.states) {
        if (s.kind == State::Kind::Link) {
            out += "state " + std::to_string(s.ordinal) + " " + s.role + " " + s.source + ":" +
                   std::to_string(s.source_pad) + " " + s.sink + ":" + std::to_string(s.sink_pad) + " " +
                   hex(s.flags) + "\n";
        } else {
            out += "state " + std::to_string(s.ordinal) + " fmt " + s.entity + " " + std::to_string(s.pad) + " " +
                   hex(s.code) + " " + std::to_string(s.width) + "x" + std::to_string(s.height) + "\n";
        }
    }
    for (const auto &n : r.nodes) {
        std::string devt = std::to_string(n.major) + ":" + std::to_string(n.minor);
        if (n.media)
            out += "bind-media " + n.role + " " + devt + " " + std::to_string(n.inode) + " " +
                   std::to_string(n.version) + " " + n.path + "\n";
        else
            out += "bind-node " + n.entity + " " + std::to_string(n.entity_id) + " " + devt + " " +
                   std::to_string(n.inode) + " " + n.path + "\n";
    }
    if (r.bind_ipa)
        out += "bind-ipa " + r.bind_ipa->path + " " + std::to_string(r.bind_ipa->dev) + " " +
               std::to_string(r.bind_ipa->inode) + " " + std::to_string(r.bind_ipa->size) + " " +
               r.bind_ipa->sha256 + "\n";
    for (const auto &[ordinal, bindings] : r.helper_bindings) {
        auto record = [&](const BoundPath &binding) {
            return std::to_string(ordinal) + " " + binding.path + " " + std::to_string(binding.major) + ":" +
                   std::to_string(binding.minor) + " " + std::to_string(binding.inode);
        };
        out += "helper-home " + record(bindings.first) + " " + std::to_string(bindings.first.uid) + "\n";
        out += "guard-verdict " + record(bindings.second) + "\n";
    }
    return out;
}

Verdict compare_graph(const Reservation &r, Role role, const Snapshot &s, const EffectLedger &ledger)
{
    const std::string want_role = role_name(role);
    std::vector<std::string> actual;
    if (!graph_records(s, &actual))
        return {false, "entity-set"};
    auto roles = entity_roles(r);
    // Expected link flags: the contract's, then the last applied update of each link.
    std::map<std::string, std::string> link_flags;
    for (const auto &g : r.graph) {
        auto t = split(g);
        if (t[0] == "link" && t[1] == want_role)
            link_flags["link " + t[1] + " " + t[2] + " " + t[3]] = t[4];
    }
    for (const auto &[key, flags] : ledger.link_flags)
        if (link_flags.count(key))
            link_flags[key] = hex(flags);
    std::set<std::string> want[4], have[4], want_names, have_names, want_links, have_links;
    auto bucket = [](const std::string &kind) {
        return kind == "media" ? 0 : kind == "entity" ? 1 : kind == "node" ? 2 : 3;
    };
    for (const auto &g : r.graph) {
        auto t = split(g);
        bool mine = t[0] == "node" ? roles.count(t[1]) && roles[t[1]] == want_role : t[1] == want_role;
        if (!mine)
            continue;
        if (t[0] == "link") {
            std::string key = "link " + t[1] + " " + t[2] + " " + t[3];
            want[3].insert(key + " " + link_flags[key]);
            want_links.insert(key);
        } else if (t[0] == "ancillary") {
            std::string key = "ancillary " + t[1] + " " + t[2] + " " + t[3];
            want[3].insert(g);
            want_links.insert(key);
        } else {
            want[bucket(t[0])].insert(g);
            if (t[0] == "entity")
                want_names.insert(t[2]);
        }
    }
    for (const auto &g : actual) {
        auto t = split(g);
        if (!have[bucket(t[0])].insert(g).second)
            return {false, "graph-duplicate"};
        if (t[0] == "entity")
            have_names.insert(t[2]);
        if (t[0] == "link" || t[0] == "ancillary")
            have_links.insert(t[0] + " " + t[1] + " " + t[2] + " " + t[3]);
    }
    if (want[0] != have[0])
        return {false, "device-info"};
    for (const auto &n : r.nodes)
        if (n.media && n.role == want_role && n.version != s.version)
            return {false, "version"};
    if (want_names != have_names)
        return {false, "entity-set"};
    if (want[1] != have[1])
        return {false, "pad-set"};
    for (const auto &n : r.nodes) {
        if (n.media || !roles.count(n.entity) || roles[n.entity] != want_role)
            continue;
        const media_v2_entity *entity = nullptr;
        std::string name;
        for (const auto &e : s.entities)
            if (label(e.name, &name) && name == n.entity)
                entity = &e;
        if (!entity || entity->id != n.entity_id)
            return {false, "entity-set"};
        bool devnode = false;
        for (const auto &l : s.links)
            if ((l.flags & MEDIA_LNK_FL_LINK_TYPE) == MEDIA_LNK_FL_INTERFACE_LINK && l.sink_id == entity->id)
                for (const auto &i : s.interfaces)
                    if (i.id == l.source_id && i.devnode.major == n.major && i.devnode.minor == n.minor)
                        devnode = true;
        if (!devnode)
            return {false, "interface"};
    }
    if (want[2] != have[2])
        return {false, "interface"};
    if (want_links != have_links)
        return {false, "link-set"};
    if (want[3] != have[3])
        return {false, "link-state"};
    return {};
}

Verdict check_front(const Reservation &r)
{
    const Front &f = r.front;
    std::map<std::string, std::pair<std::string, std::string>> entities; // name -> role, function
    std::vector<std::vector<std::string>> links;
    for (const auto &g : r.graph) {
        auto t = split(g);
        if (t[0] == "entity")
            entities[t[2]] = {t[1], t[3]};
        else if (t[0] == "link")
            links.push_back(t);
    }
    auto is = [&](const std::string &name, const char *role, const char *function) {
        auto it = entities.find(name);
        return it != entities.end() && it->second.first == role && it->second.second == function;
    };
    const std::string csi2 = "ipu3-csi2_", video = "ipu3-cio2_", imgu = "ipu3-imgu_";
    bool ok = is(f.sensor, "cio2", "0x20001") && is(f.csi2, "cio2", "0x5002") &&
              is(f.video, "cio2", "0x10001") && is(f.imgu, "imgu", "0x4006") &&
              f.csi2.compare(0, csi2.size(), csi2) == 0 && f.video.compare(0, video.size(), video) == 0 &&
              f.imgu.compare(0, imgu.size(), imgu) == 0 && f.csi2.substr(csi2.size()) == f.video.substr(video.size());
    int into_sink = 0;
    bool from_sensor = false, to_video = false;
    for (const auto &t : links) {
        if (t[1] == "cio2" && t[3] == f.csi2 + ":0") {
            into_sink++;
            from_sensor = t[2] == f.sensor + ":0";
        }
        if (t[1] == "cio2" && t[2] == f.csi2 + ":1" && t[3] == f.video + ":0")
            to_video = true;
    }
    if (!ok || into_sink != 1 || !from_sensor || !to_video)
        return {false, "front-binding"};
    return {};
}

namespace {

// Each listed discovery effect in the form the simulated driver logs it,
// with the index of the effect it comes from. B03's replay judges a
// discovery attempt, which reaches no later phase.
std::vector<std::pair<std::string, size_t>> indexed_driver_records(const Reservation &r)
{
    std::vector<std::pair<std::string, size_t>> out;
    for (size_t i = 0; i < r.effects.size(); i++) {
        const Effect &e = r.effects[i];
        if (e.phase != Phase::Discovery)
            continue;
        char buf[160];
        if (e.kind == Effect::Kind::Ctrl) {
            for (const auto &[id, value] : e.controls) {
                std::snprintf(buf, sizeof(buf), "ctrl %s 0x%x=%lld", e.entity.c_str(), id, static_cast<long long>(value));
                out.emplace_back(buf, i);
            }
        } else if (e.kind == Effect::Kind::Link) {
            std::snprintf(buf, sizeof(buf), "link %s:%u %s:%u 0x%x", e.entity.c_str(), e.pad, e.sink.c_str(), e.sink_pad,
                          e.flags);
            out.emplace_back(buf, i);
        } else {
            std::snprintf(buf, sizeof(buf), "fmt %s %u active 0x%x %ux%u", e.entity.c_str(), e.pad, e.result_code,
                          e.width, e.height);
            out.emplace_back(buf, i);
        }
    }
    return out;
}

} // namespace

std::vector<std::string> driver_records(const Reservation &r)
{
    std::vector<std::string> out;
    for (auto &record : indexed_driver_records(r))
        out.push_back(std::move(record.first));
    return out;
}

Replay replay_driver_records(const Reservation &r, const std::vector<std::string> &records)
{
    Replay out;
    out.ledger.used.assign(r.effects.size(), false);
    const auto listed = indexed_driver_records(r);
    std::vector<bool> seen(listed.size(), false);
    for (const std::string &record : records) {
        size_t k = 0;
        while (k < listed.size() && (seen[k] || listed[k].first != record))
            k++;
        if (k == listed.size()) {
            out.verdict = {false, "unlisted-effect"};
            return out;
        }
        seen[k] = true;
        if (r.effects[listed[k].second].kind == Effect::Kind::Link)
            consume(r, listed[k].second, &out.ledger);
    }
    out.complete = std::find(seen.begin(), seen.end(), false) == seen.end();
    return out;
}

namespace {

// A sysfs dev attribute: "major:minor\n" in decimal and nothing else.
bool parse_dev_attribute(std::string_view text, unsigned *major, unsigned *minor)
{
    if (text.empty() || text.back() != '\n')
        return false;
    text.remove_suffix(1);
    const size_t colon = text.find(':');
    if (colon == std::string_view::npos)
        return false;
    const std::string_view parts[2] = {text.substr(0, colon), text.substr(colon + 1)};
    unsigned *const out[2] = {major, minor};
    for (int i = 0; i < 2; i++) {
        const std::string_view p = parts[i];
        if (p.empty() || p.find_first_not_of("0123456789") != std::string_view::npos)
            return false;
        const auto [end, ec] = std::from_chars(p.data(), p.data() + p.size(), *out[i]);
        if (ec != std::errc() || end != p.data() + p.size())
            return false;
    }
    return true;
}

} // namespace

std::optional<std::vector<MediaEntry>> list_media_entries(const std::string &bus_dir)
{
    std::vector<MediaEntry> entries;
    DIR *dir = opendir(bus_dir.c_str());
    if (!dir)
        return std::nullopt;
    bool complete = true;
    while (dirent *entry = readdir(dir)) {
        MediaEntry e;
        e.name = entry->d_name;
        if (e.name.rfind("media", 0) != 0)
            continue;
        char buf[32];
        FILE *f = std::fopen((bus_dir + "/" + e.name + "/dev").c_str(), "re");
        const size_t n = f ? std::fread(buf, 1, sizeof(buf), f) : 0;
        const bool ok = f && !std::ferror(f) && n < sizeof(buf) &&
                        parse_dev_attribute(std::string_view(buf, n), &e.major, &e.minor);
        if (f)
            std::fclose(f);
        if (ok)
            entries.push_back(e);
        else
            complete = false;
    }
    closedir(dir);
    if (!complete)
        return std::nullopt;
    return entries;
}

std::optional<std::vector<std::pair<unsigned, unsigned>>> list_media_devices(const std::string &bus_dir)
{
    const auto entries = list_media_entries(bus_dir);
    if (!entries)
        return std::nullopt;
    std::vector<std::pair<unsigned, unsigned>> devices;
    for (const auto &e : *entries)
        devices.emplace_back(e.major, e.minor);
    return devices;
}

IpaMapping classify_ipa_maps(std::string_view maps, const BindIpa &bind)
{
    // The bound file under its path is Bound; its identity or its path alone is a second module.
    bool bound = false, unbound = false;
    for (size_t pos = 0; pos < maps.size();) {
        size_t end = maps.find('\n', pos);
        const std::vector<std::string> f = split(maps.substr(pos, end == std::string_view::npos ? end : end - pos));
        pos = end == std::string_view::npos ? maps.size() : end + 1;
        unsigned major = 0, minor = 0;
        if (f.size() < 6 || std::sscanf(f[3].c_str(), "%x:%x", &major, &minor) != 2)
            continue;
        const bool identity = makedev(major, minor) == bind.dev && f[4] == std::to_string(bind.inode);
        const bool path = f[5] == bind.path;
        if (identity && path)
            bound = true;
        else if (identity || path)
            unbound = true;
    }
    return unbound ? IpaMapping::Unbound : bound ? IpaMapping::Bound : IpaMapping::Absent;
}

bool SettleSlot::settle(std::thread::id thread)
{
    // Another thread's ioctl must not consume this effect's recheck.
    if (!owner_ || *owner_ != thread)
        return false;
    owner_.reset();
    return true;
}

std::optional<std::string> ipa_route_hold(bool known_owner, IpaMapping mapping)
{
    // A module mapped beside or instead of the bound one leaves the owner
    // unknown, and a known owner's worker must have run the bound module.
    if (mapping == IpaMapping::Unbound || (known_owner && mapping != IpaMapping::Bound))
        return "ipa-route";
    return std::nullopt;
}

RequestEffect subdev_request_effect(unsigned long request, const void *arg, const std::string &entity)
{
    Effect e;
    e.entity = entity;
    if (request == VIDIOC_S_EXT_CTRLS) {
        const auto *c = static_cast<const v4l2_ext_controls *>(arg);
        if (c->which != V4L2_CTRL_WHICH_CUR_VAL || !c->count)
            return {{false, "unlisted-effect"}, std::nullopt};
        e.kind = Effect::Kind::Ctrl;
        for (unsigned int i = 0; i < c->count; i++) {
            // v4l2_ext_control is packed: copy fields, never bind references.
            const uint32_t id = c->controls[i].id;
            const int64_t value = c->controls[i].value;
            e.controls.emplace_back(id, value);
        }
        return {{}, e};
    }
    if (request == VIDIOC_SUBDEV_S_FMT) {
        const auto *f = static_cast<const v4l2_subdev_format *>(arg);
        if (f->which != V4L2_SUBDEV_FORMAT_ACTIVE)
            return {{false, "unlisted-effect"}, std::nullopt};
        e.kind = Effect::Kind::Fmt;
        e.pad = f->pad;
        e.code = f->format.code;
        e.width = f->format.width;
        e.height = f->format.height;
        return {{}, e};
    }
    return {{false, "unlisted-request"}, std::nullopt};
}

// Both live graphs together equal the contract's graph records.
Verdict match_contract_graph(const Reservation &contract, const std::vector<Snapshot> &tops)
{
    std::set<std::string> want(contract.graph.begin(), contract.graph.end()), have;
    for (const auto &t : tops) {
        std::vector<std::string> records;
        if (!graph_records(t, &records))
            return {false, "graph-records"};
        for (const auto &record : records)
            if (!have.insert(record).second)
                return {false, "graph-duplicate"};
    }
    if (want != have)
        return {false, "contract-graph"};
    return {};
}

std::vector<Effect> contract_link_resets(const Reservation &contract, const std::vector<Snapshot> &tops)
{
    using LinkKey = std::tuple<std::string, std::string, uint32_t, std::string, uint32_t>;
    std::map<LinkKey, uint32_t> want_flags;
    for (const std::string &g : contract.graph) {
        const auto t = split(g);
        if (t.size() != 5 || t[0] != "link")
            continue;
        std::string src, dst;
        uint32_t src_pad = 0, dst_pad = 0, flags = 0;
        if (parse_endpoint(t[2], &src, &src_pad) && parse_endpoint(t[3], &dst, &dst_pad) &&
            parse_u32(t[4], &flags, true))
            want_flags[{t[1], src, src_pad, dst, dst_pad}] = flags;
    }
    std::set<std::string> granted;
    for (const std::string &g : contract.grants)
        if (!is_role(g))
            granted.insert(g);

    std::vector<Effect> resets;
    for (const Snapshot &t : tops) {
        const std::string role = role_for_driver(t.info.driver);
        std::map<uint32_t, std::string> entities;
        for (const auto &e : t.entities) {
            std::string name;
            if (label(e.name, &name))
                entities[e.id] = std::move(name);
        }
        std::map<uint32_t, std::pair<std::string, uint32_t>> pads;
        for (const auto &p : t.pads) {
            const auto it = entities.find(p.entity_id);
            if (it != entities.end())
                pads[p.id] = {it->second, p.index};
        }
        for (const auto &l : t.links) {
            if ((l.flags & MEDIA_LNK_FL_LINK_TYPE) != MEDIA_LNK_FL_DATA_LINK)
                continue;
            const auto src_it = pads.find(l.source_id), dst_it = pads.find(l.sink_id);
            if (src_it == pads.end() || dst_it == pads.end())
                continue;
            const LinkKey key {role, src_it->second.first, src_it->second.second,
                               dst_it->second.first, dst_it->second.second};
            const auto want_it = want_flags.find(key);
            if (want_it == want_flags.end())
                continue;
            if ((l.flags & MEDIA_LNK_FL_IMMUTABLE) || (want_it->second & MEDIA_LNK_FL_IMMUTABLE))
                continue;
            if (l.flags == want_it->second)
                continue;
            if (!granted.count(src_it->second.first) || !granted.count(dst_it->second.first))
                continue;
            Effect e;
            e.kind = Effect::Kind::Link;
            e.phase = Phase::Discovery;
            e.role = role;
            e.entity = src_it->second.first;
            e.pad = src_it->second.second;
            e.sink = dst_it->second.first;
            e.sink_pad = dst_it->second.second;
            e.flags = want_it->second;
            resets.push_back(std::move(e));
        }
    }
    std::sort(resets.begin(), resets.end(), [](const Effect &a, const Effect &b) {
        return std::tie(a.role, a.entity, a.pad, a.sink, a.sink_pad) <
               std::tie(b.role, b.entity, b.pad, b.sink, b.sink_pad);
    });
    return resets;
}

Verdict check_media_set(const Reservation &r, const std::vector<std::pair<unsigned, unsigned>> &present)
{
    std::set<std::pair<unsigned, unsigned>> want, have(present.begin(), present.end());
    for (const auto &n : r.nodes)
        if (n.media)
            want.insert({n.major, n.minor});
    // A repeated device number is a second media entry, not the reserved one.
    if (have.size() != present.size())
        return {false, "extra-media"};
    for (const auto &p : have)
        if (!want.count(p))
            return {false, "extra-media"};
    if (want != have)
        return {false, "media-set"};
    return {};
}

Verdict match_effect(const Reservation &r, const Effect &e, EffectLedger *ledger)
{
    Effect want = e;
    normalize(&want);
    ledger->used.resize(r.effects.size(), false);
    bool reused = false;
    for (size_t i = 0; i < r.effects.size(); i++) {
        // A request cannot carry the code the driver will report.
        Effect listed = r.effects[i];
        listed.result_code = want.result_code;
        if (!(listed == want))
            continue;
        if (!ledger->used[i]) {
            consume(r, i, ledger);
            return {};
        }
        reused = true;
    }
    return {false, reused ? "effect-reused" : "unlisted-effect"};
}

std::optional<uint32_t> helper_home_ordinal(const Reservation &r, const char *const *envp)
{
    std::optional<std::string_view> home, config;
    bool match_list = false;
    for (const char *const *e = envp; e && *e; ++e) {
        std::string_view entry(*e);
        if (entry.starts_with("HOME=")) {
            if (home)
                return std::nullopt;
            home = entry.substr(5);
        } else if (entry.starts_with("XDG_CONFIG_HOME=")) {
            if (config)
                return std::nullopt;
            config = entry.substr(16);
        } else if (entry.starts_with("LIBCAMERA_")) {
            // The one libcamera variable the launcher sets, with its value (spawn.rs); no other.
            if (entry != "LIBCAMERA_PIPELINES_MATCH_LIST=ipu3" || match_list)
                return std::nullopt;
            match_list = true;
        }
    }
    if (!home || home != config || !match_list)
        return std::nullopt;
    for (const auto &[ordinal, bindings] : r.helper_bindings)
        if (*home == bindings.first.path)
            return ordinal;
    return std::nullopt;
}

namespace {

// libcamera's system configuration files must not exist.
Verdict check_configuration(const std::vector<std::string> &config_paths)
{
    for (const auto &path : config_paths) {
        struct stat st {};
        if (stat(path.c_str(), &st) == 0 || errno != ENOENT)
            return {false, "configuration"};
    }
    return {};
}

} // namespace

Verdict check_environment(const char *const *envp, const std::vector<std::string> &config_paths)
{
    for (const char *const *e = envp; e && *e; e++) {
        std::string_view entry(*e);
        if (entry.rfind("LIBCAMERA_", 0) == 0 || entry.rfind("HOME=", 0) == 0 ||
            entry.rfind("XDG_CONFIG_HOME=", 0) == 0)
            return {false, "environment"};
    }
    return check_configuration(config_paths);
}

Verdict check_helper_home(const BoundPath &home)
{
    const Verdict refused {false, "helper-home"};
    // The descriptor, not the path, is checked and listed: nothing can be swapped in between.
    const int fd = open(home.path.c_str(), O_RDONLY | O_DIRECTORY | O_NOFOLLOW | O_CLOEXEC);
    if (fd < 0)
        return refused;
    struct stat st {};
    DIR *dir = nullptr;
    if (fstat(fd, &st) != 0 || !S_ISDIR(st.st_mode) || st.st_dev != makedev(home.major, home.minor) ||
        st.st_ino != home.inode || st.st_uid != home.uid || (st.st_mode & 07777) != 0700 ||
        !(dir = fdopendir(fd))) {
        close(fd);
        return refused;
    }
    bool empty = true;
    errno = 0;
    while (dirent *entry = readdir(dir)) {
        if (std::strcmp(entry->d_name, ".") != 0 && std::strcmp(entry->d_name, "..") != 0)
            empty = false;
    }
    const bool complete = errno == 0;
    closedir(dir);
    return empty && complete ? Verdict {} : refused;
}

Verdict check_helper_environment(const Reservation &r, const char *const *envp,
                                 const std::vector<std::string> &config_paths, uint32_t *ordinal)
{
    if (r.helper_bindings.empty())
        return check_environment(envp, config_paths);
    const std::optional<uint32_t> launch = helper_home_ordinal(r, envp);
    if (!launch)
        return {false, "environment"};
    Verdict v = check_helper_home(r.helper_bindings.at(*launch).first);
    if (v.ok)
        v = check_configuration(config_paths);
    if (v.ok && ordinal)
        *ordinal = *launch;
    return v;
}

namespace {

// The identity of a path, not followed: its filesystem's device numbers and its inode.
bool identify(const std::string &path, BoundPath *out)
{
    struct stat st {};
    if (lstat(path.c_str(), &st) != 0)
        return false;
    out->path = path;
    out->major = major(st.st_dev);
    out->minor = minor(st.st_dev);
    out->inode = st.st_ino;
    return true;
}

} // namespace

bool is_front_node(const Reservation &r, const Node &n)
{
    if (n.media || r.ir.sensor.empty())
        return true;
    return n.entity != r.ir.sensor && n.entity != r.ir.csi2 && n.entity != r.ir.video;
}

Verdict make_phase_bindings(const std::string &journal, const std::vector<uint32_t> &ordinals, uint32_t uid,
                            std::map<uint32_t, std::pair<BoundPath, BoundPath>> *out,
                            std::optional<uint32_t> gid)
{
    const uint32_t group = gid.value_or(uid);
    const Verdict refused {false, "journal"};
    if (ordinals.empty())
        return refused;
    std::set<uint32_t> seen;
    for (uint32_t n : ordinals) {
        if (!n || !seen.insert(n).second)
            return refused;
    }
    // mkdir fails on an existing path, so nothing already there is reused; chmod undoes the umask.
    if (mkdir(journal.c_str(), 0711) != 0 || chmod(journal.c_str(), 0711) != 0)
        return refused;
    std::map<uint32_t, std::pair<BoundPath, BoundPath>> made;
    for (uint32_t n : ordinals) {
        BoundPath home, verdict;
        const std::string home_path = journal + "/helper-home." + std::to_string(n);
        const std::string verdict_path = journal + "/guard-verdict." + std::to_string(n);
        if (mkdir(home_path.c_str(), 0700) != 0 || chown(home_path.c_str(), uid, group) != 0 ||
            chmod(home_path.c_str(), 0700) != 0)
            return {false, "helper-home"};
        const int fd = open(verdict_path.c_str(), O_WRONLY | O_CREAT | O_EXCL | O_NOFOLLOW | O_CLOEXEC, 0600);
        if (fd < 0)
            return {false, "guard-verdict"};
        const bool owned = fchown(fd, uid, group) == 0 && fchmod(fd, 0600) == 0;
        if (close(fd) != 0 || !owned)
            return {false, "guard-verdict"};
        if (!identify(home_path, &home) || !identify(verdict_path, &verdict))
            return refused;
        home.uid = uid;
        made[n] = {home, verdict};
    }
    *out = std::move(made);
    return {};
}

Verdict make_launch_bindings(const std::string &journal, uint32_t launches, uint32_t uid,
                             std::map<uint32_t, std::pair<BoundPath, BoundPath>> *out,
                             std::optional<uint32_t> gid)
{
    std::vector<uint32_t> ordinals;
    ordinals.reserve(launches);
    for (uint32_t n = 1; n <= launches; n++)
        ordinals.push_back(n);
    return make_phase_bindings(journal, ordinals, uid, out, gid);
}

int open_bound_verdict(const BoundPath &verdict)
{
    const int fd = open(verdict.path.c_str(), O_WRONLY | O_APPEND | O_NOFOLLOW | O_CLOEXEC);
    if (fd < 0)
        return -1;
    struct stat st {};
    if (fstat(fd, &st) != 0 || !S_ISREG(st.st_mode) || st.st_dev != makedev(verdict.major, verdict.minor) ||
        st.st_ino != verdict.inode) {
        close(fd);
        return -1;
    }
    return fd;
}

RequestEffect request_effect(unsigned long request, const void *arg, const std::string &entity)
{
    const RequestEffect unlisted {{false, "unlisted-effect"}, std::nullopt};
    Effect e;
    e.entity = entity;
    switch (request) {
    case VIDIOC_S_FMT: {
        const auto *f = static_cast<const v4l2_format *>(arg);
        e.kind = Effect::Kind::VideoFmt;
        e.type = f->type;
        if (f->type == V4L2_BUF_TYPE_VIDEO_CAPTURE_MPLANE || f->type == V4L2_BUF_TYPE_VIDEO_OUTPUT_MPLANE) {
            e.code = f->fmt.pix_mp.pixelformat;
            e.width = f->fmt.pix_mp.width;
            e.height = f->fmt.pix_mp.height;
        } else if (f->type == V4L2_BUF_TYPE_META_CAPTURE || f->type == V4L2_BUF_TYPE_META_OUTPUT) {
            e.code = f->fmt.meta.dataformat;
        } else {
            return unlisted;
        }
        return {{}, e};
    }
    case VIDIOC_SUBDEV_S_SELECTION: {
        const auto *sel = static_cast<const v4l2_subdev_selection *>(arg);
        if (sel->which != V4L2_SUBDEV_FORMAT_ACTIVE)
            return unlisted;
        e.kind = Effect::Kind::Sel;
        e.pad = sel->pad;
        e.type = sel->target;
        e.left = sel->r.left;
        e.top = sel->r.top;
        e.width = sel->r.width;
        e.height = sel->r.height;
        return {{}, e};
    }
    case VIDIOC_REQBUFS: {
        const auto *req = static_cast<const v4l2_requestbuffers *>(arg);
        e.kind = Effect::Kind::Reqbufs;
        e.count = req->count;
        e.memory = req->memory;
        return {{}, e};
    }
    case VIDIOC_STREAMON:
    case VIDIOC_STREAMOFF:
        e.kind = request == VIDIOC_STREAMON ? Effect::Kind::StreamOn : Effect::Kind::StreamOff;
        return {{}, e};
    case VIDIOC_SUBSCRIBE_EVENT:
    case VIDIOC_UNSUBSCRIBE_EVENT: {
        // The listed effect names the event type alone, so nothing else may be set.
        const auto *sub = static_cast<const v4l2_event_subscription *>(arg);
        if (sub->id || sub->flags)
            return unlisted;
        e.kind = request == VIDIOC_SUBSCRIBE_EVENT ? Effect::Kind::Subscribe : Effect::Kind::Unsubscribe;
        e.type = sub->type;
        return {{}, e};
    }
    default:
        return subdev_request_effect(request, arg, entity);
    }
}

namespace {

// The capture requests the guard knows once a phase after discovery is entered.
struct PhaseRequest {
    unsigned long request;
    GuardClass cls;
};
constexpr PhaseRequest kPhaseRequests[] = {
    {VIDIOC_S_FMT, GuardClass::Listed},
    {VIDIOC_REQBUFS, GuardClass::Listed},
    {VIDIOC_STREAMON, GuardClass::Listed},
    {VIDIOC_STREAMOFF, GuardClass::Listed},
    {VIDIOC_SUBSCRIBE_EVENT, GuardClass::Listed},
    {VIDIOC_UNSUBSCRIBE_EVENT, GuardClass::Listed},
    {VIDIOC_SUBDEV_S_SELECTION, GuardClass::Listed},
    {VIDIOC_QUERYBUF, GuardClass::Buffer},
    {VIDIOC_EXPBUF, GuardClass::Buffer},
    {VIDIOC_QBUF, GuardClass::Buffer},
    {VIDIOC_DQBUF, GuardClass::Buffer},
    // Takes one event off the open file's own queue; the subscription is the listed effect.
    {VIDIOC_DQEVENT, GuardClass::Read},
};

} // namespace

GuardClass guard_class(unsigned long request, bool phased)
{
    for (const auto &r : kDiscoveryRequests) {
        if (r.request == request)
            return r.cls == RequestClass::ListedEffect ? GuardClass::Listed : GuardClass::Read;
    }
    if (!phased)
        return GuardClass::Unknown;
    for (const PhaseRequest &r : kPhaseRequests) {
        if (r.request == request)
            return r.cls;
    }
    return GuardClass::Unknown;
}

std::vector<unsigned long> guard_requests()
{
    std::vector<unsigned long> out;
    for (const auto &r : kDiscoveryRequests)
        out.push_back(r.request);
    for (const PhaseRequest &r : kPhaseRequests)
        out.push_back(r.request);
    return out;
}

GuardCore::GuardCore(std::optional<Reservation> reservation, const char *const *envp, int descriptor)
    : reservation_(std::move(reservation))
{
    if (!reservation_)
        latched_ = "refuse reservation";
    helper_ = reservation_ && !reservation_->helper_bindings.empty();
    if (!helper_) {
        sink_ = descriptor;
        return;
    }
    launch_ = helper_home_ordinal(*reservation_, envp);
    if (launch_) {
        sink_ = open_bound_verdict(reservation_->helper_bindings.at(*launch_).second);
        owned_ = sink_ >= 0;
    }
}

GuardCore::~GuardCore()
{
    if (owned_)
        close(sink_);
}

#ifdef BOOK2_LAB_DEV_RECORD_ALL
void book2lab_dev_trace(int fd, Phase phase, const std::string &text)
{
    const std::string line = std::string("TRACE ") + phase_name(phase) + " " + text + "\n";
    [[maybe_unused]] ssize_t n = write(fd, line.data(), line.size());
}
#endif

void GuardCore::trace([[maybe_unused]] const std::string &text) const
{
#ifdef BOOK2_LAB_DEV_RECORD_ALL
    book2lab_dev_trace(sink_, phase_, text);
#endif
}

void GuardCore::label(const std::string &text)
{
    if (sink_ < 0)
        return;
    const std::string line = "VERDICT " + text + "\n";
    [[maybe_unused]] ssize_t n = write(sink_, line.data(), line.size());
}

// B03's descriptor takes one line in all: its admit, unless a latch came
// first. A bound file takes one admit per completed phase.
void GuardCore::admit_label(Phase phase)
{
    const unsigned bit = 1U << static_cast<unsigned>(phase);
    if (helper_ ? (admits_labelled_ & bit) != 0 : phase != Phase::Discovery || latch_labelled_ || admits_labelled_)
        return;
    label(helper_ ? std::string(phase_name(phase)) + " admit" : "admit");
    admits_labelled_ |= bit;
}

int GuardCore::refuse(const std::string &reason, bool hold)
{
    if (latched_.empty())
        latched_ = std::string(hold ? "hold " : "refuse ") + reason;
    if (!latch_labelled_ && (helper_ || !admits_labelled_)) {
        label(latched_);
        latch_labelled_ = true;
    }
    return -EPERM;
}

Verdict GuardCore::environment(const char *const *envp, const std::vector<std::string> &config_paths) const
{
    if (!helper_)
        return check_environment(envp, config_paths);
    uint32_t launch = 0;
    const Verdict v = check_helper_environment(*reservation_, envp, config_paths, &launch);
    // The verdict file was bound to the launch selected when the guard was built.
    if (v.ok && launch_ != launch)
        return {false, "environment"};
    return v;
}

int GuardCore::admit_request(const std::string *entity, unsigned long request, const void *arg,
                             const Recheck &recheck)
{
    const GuardClass cls = entity ? guard_class(request, phase_ != Phase::Discovery) : GuardClass::Unknown;
    if (cls == GuardClass::Unknown) {
        if (entity && latched_.empty() && tracing()) {
            trace("request " + hex(request) + " " + *entity);
            return 0;
        }
        return refuse("unlisted-request");
    }
    if (cls == GuardClass::Read)
        return 0;
    // A latched guard answers every listed and counted call with the latch.
    if (!latched_.empty())
        return refuse(latched_);
    if (cls == GuardClass::Buffer)
        return admit_buffer(*entity, request);
    if (request == VIDIOC_S_EXT_CTRLS && streaming_control(*entity, arg)) {
        counts_.control++;
        if (tracing())
            trace("counted " + format_effect(*request_effect(request, arg, *entity).effect));
        return 0;
    }
    // TRY formats and stale or empty control sets are refused like any unlisted effect.
    const RequestEffect requested = request_effect(request, arg, *entity);
    if (!requested.verdict.ok) {
        if (!tracing())
            return refuse(requested.verdict.reason);
        trace("unread " + hex(request) + " " + *entity);
        return 0;
    }
    return admit_effect(*requested.effect, recheck);
}

int GuardCore::admit_media_request(unsigned long request, const std::function<std::optional<Effect>()> &link,
                                   const Recheck &recheck)
{
    const GuardClass cls = guard_class(request, phase_ != Phase::Discovery);
    if (cls == GuardClass::Unknown || cls == GuardClass::Buffer) {
        if (latched_.empty() && tracing()) {
            trace("request " + hex(request) + " media");
            return 0;
        }
        return refuse("unlisted-request");
    }
    if (cls == GuardClass::Read)
        return 0;
    if (!latched_.empty())
        return refuse(latched_);
    const std::optional<Effect> effect = link();
    if (!effect) {
        if (!tracing())
            return refuse("unlisted-effect");
        trace("unread " + hex(request) + " media");
        return 0;
    }
    return admit_effect(*effect, recheck);
}

// A change before the effect refuses it; settle() turns a change after it into a hold.
int GuardCore::admit_effect(Effect effect, const Recheck &recheck)
{
    // No effect before both graphs have been checked and their descriptors kept.
    if (!discovered_)
        return refuse("discovery");
    // One effect at a time: each admitted effect gets its own recheck before the next.
    if (settle_.pending())
        return refuse("overlapping-effect");
    Verdict v = recheck();
    if (!v.ok)
        return refuse(v.reason);
    effect.phase = phase_;
    // Listed link flags take effect in settle() only once the kernel call succeeds.
    std::optional<std::pair<std::string, std::optional<uint32_t>>> saved_link;
    if (effect.kind == Effect::Kind::Link) {
        const std::string key = link_key(effect);
        const auto it = ledger_.link_flags.find(key);
        saved_link = {key, it == ledger_.link_flags.end() ? std::nullopt : std::optional<uint32_t>(it->second)};
    }
    v = match_effect(*reservation_, effect, &ledger_);
    if (saved_link) {
        if (saved_link->second)
            ledger_.link_flags[saved_link->first] = *saved_link->second;
        else
            ledger_.link_flags.erase(saved_link->first);
    }
    if (!v.ok && !tracing())
        return refuse(v.reason + " " + format_effect(effect));
    if (tracing())
        trace((v.ok ? "listed " : v.reason == "effect-reused" ? "reused " : "unlisted ") + format_effect(effect));
    settle_.admit(std::this_thread::get_id());
    // A window closes when its closing call is admitted, not when that call returns.
    if (effect.kind == Effect::Kind::Reqbufs && !effect.count)
        windows_.erase(effect.entity);
    if (effect.kind == Effect::Kind::StreamOff && effect.entity == reservation_->front.video)
        streaming_ = false;
    pending_ = std::move(effect);
    return 0;
}

void GuardCore::settle(int result, const Recheck &recheck)
{
    if (!settle_.settle(std::this_thread::get_id()))
        return;
    const std::optional<Effect> effect = std::exchange(pending_, std::nullopt);
    // Commit link flags only once the kernel call returned 0.
    if (effect && effect->kind == Effect::Kind::Link && result == 0)
        ledger_.link_flags[link_key(*effect)] = effect->flags;
    const Verdict v = recheck();
    if (!v.ok) {
        refuse(v.reason, true);
        return;
    }
    // A window opens only when its opening call succeeded.
    if (!effect || result != 0)
        return;
    if (effect->kind == Effect::Kind::Reqbufs && effect->count)
        windows_[effect->entity] = effect->memory;
    if (effect->kind == Effect::Kind::StreamOn && effect->entity == reservation_->front.video)
        streaming_ = true;
}

int GuardCore::admit_buffer(const std::string &entity, unsigned long request)
{
    const std::string call = std::string(request == VIDIOC_QUERYBUF ? "QUERYBUF" : request == VIDIOC_EXPBUF ? "EXPBUF" :
                                         request == VIDIOC_QBUF ? "QBUF" : "DQBUF") + " " + entity;
    const auto window = windows_.find(entity);
    // Only an MMAP window has buffers of its own to export.
    if (window == windows_.end() || (request == VIDIOC_EXPBUF && window->second != V4L2_MEMORY_MMAP)) {
        if (!tracing())
            return refuse("buffer-window " + entity);
        trace("unwindowed " + call);
        return 0;
    }
    counts_.buffer++;
    if (tracing())
        trace("counted " + call);
    return 0;
}

// The DelayedControls set of the pinned handler (ipu3.cpp:1084-1087), in the
// simulated sensor's ranges (book2_lab_sim.c:196-199), while the front CIO2 queue streams.
bool GuardCore::streaming_control(const std::string &entity, const void *arg) const
{
    static_assert(V4L2_CID_EXPOSURE == 0x980911 && V4L2_CID_ANALOGUE_GAIN == 0x9e0903);
    if (!streaming_ || entity != reservation_->front.sensor)
        return false;
    const auto *c = static_cast<const v4l2_ext_controls *>(arg);
    if (c->which != V4L2_CTRL_WHICH_CUR_VAL || !c->count)
        return false;
    for (unsigned int i = 0; i < c->count; i++) {
        // v4l2_ext_control is packed: copy fields, never bind references.
        const uint32_t id = c->controls[i].id;
        const int32_t value = c->controls[i].value;
        const int32_t max = id == V4L2_CID_EXPOSURE ? 1976 : id == V4L2_CID_ANALOGUE_GAIN ? 127 : 0;
        if (value < 1 || value > max)
            return false;
    }
    return true;
}

int GuardCore::admit_phase(Phase next, const Recheck &recheck)
{
    if (!latched_.empty())
        return refuse(latched_);
    if (!discovered_)
        return refuse("discovery");
    if (static_cast<int>(next) != static_cast<int>(phase_) + 1) {
        if (!tracing())
            return refuse("phase-order");
        trace(std::string("phase-order ") + phase_name(next));
    }
    if (settle_.pending())
        return refuse("overlapping-effect");
    const Verdict v = recheck();
    if (!v.ok)
        return refuse(v.reason);
    phase_ = next;
    return 0;
}

int GuardCore::complete_phase(const Recheck &recheck)
{
    if (!latched_.empty())
        return refuse(latched_);
    if (phase_ == Phase::Discovery)
        return refuse("phase-order");
    const Verdict v = recheck();
    if (!v.ok)
        return refuse(v.reason, true);
    admit_label(phase_);
    return 0;
}

Verdict GuardCore::final_check(const Recheck &recheck)
{
    if (!latched_.empty()) {
        refuse(latched_);
        return {false, latched_};
    }
    const Verdict v = recheck();
    if (!v.ok) {
        refuse(v.reason, true);
        return {false, latched_};
    }
    admit_label(Phase::Discovery);
    return {};
}

namespace {

bool printable(std::string_view s)
{
    return std::all_of(s.begin(), s.end(), [](char c) { return c >= 0x20 && c <= 0x7e; });
}

bool digits(std::string_view s, size_t max)
{
    return !s.empty() && s.size() <= max && s.find_first_not_of("0123456789") == std::string_view::npos &&
           (s == "0" || s[0] != '0');
}

// Lines of a text that ends with '\n'; nullopt when the last line is cut off.
std::optional<std::vector<std::string_view>> complete_lines(std::string_view text)
{
    if (!text.empty() && text.back() != '\n')
        return std::nullopt;
    std::vector<std::string_view> out;
    for (size_t pos = 0; pos < text.size();) {
        size_t end = text.find('\n', pos);
        out.push_back(text.substr(pos, end - pos));
        pos = end + 1;
    }
    return out;
}

} // namespace

// The worker's report becomes one of two fixed forms or REPORT_INVALID, so it
// can never carry a second receipt line.
std::string sanitize_report(std::string_view line)
{
    if (line.rfind("CAMERAS ", 0) == 0 && digits(line.substr(8), 3))
        return std::string(line);
    if (line.rfind("START_FAILED -", 0) == 0 && digits(line.substr(14), 4) && line.substr(14) != "0")
        return std::string(line);
    return "REPORT_INVALID";
}

std::string sanitize_verdict(std::string_view line)
{
    if (line == "admit")
        return "admit";
    // A bound verdict file labels each completed phase.
    for (Phase phase : {Phase::Discovery, Phase::Configure, Phase::Start, Phase::Stop})
        if (line == std::string(phase_name(phase)) + " admit")
            return std::string(line);
    for (std::string_view kind : {std::string_view("refuse "), std::string_view("hold ")})
        if (line.rfind(kind, 0) == 0 && line.size() > kind.size() && line.size() <= 200 && line[kind.size()] != ' ' &&
            printable(line))
            return std::string(line);
    return "invalid";
}

std::string sanitize_trace(std::string_view line)
{
    for (Phase phase : {Phase::Discovery, Phase::Configure, Phase::Start, Phase::Stop}) {
        const std::string word = std::string(phase_name(phase)) + " ";
        if (line.rfind(word, 0) == 0 && line.size() > word.size() && line.size() <= 200 && line[word.size()] != ' ' &&
            printable(line))
            return std::string(line);
    }
    return "invalid";
}

std::string escape_log_line(std::string_view line)
{
    static const char hex[] = "0123456789abcdef";
    std::string out;
    for (unsigned char c : line) {
        if (c >= 0x20 && c <= 0x7e && c != '\\') {
            out += static_cast<char>(c);
        } else {
            out += "\\x";
            out += hex[c >> 4];
            out += hex[c & 15];
        }
    }
    return out;
}

/*
 * Missing proof is unknown: the log must start with exactly one "dropped 0"
 * header, number its records from 1 without gaps and hold exactly one
 * supervisor canary, and the open counts must list every granted driver node.
 */
Verdict parse_observer(std::string_view open_counts, std::string_view log, int worker_tgid,
                       const std::vector<std::string> &grants, ObserverRecords *out)
{
    out->worker_effects.clear();
    const auto records = complete_lines(log);
    if (!records || records->empty() || (*records)[0].rfind("dropped ", 0) != 0)
        return {false, "observer"};
    if ((*records)[0] != "dropped 0")
        return {false, "dropped"};
    const std::set<std::string> granted(grants.begin(), grants.end());
    unsigned canaries = 0;
    unsigned long long next = 1;
    for (size_t i = 1; i < records->size(); i++) {
        const std::string line((*records)[i]);
        unsigned long long seq = 0;
        unsigned instance = 0;
        int tgid = 0, used = 0;
        if (std::sscanf(line.c_str(), "%llu %u %d %n", &seq, &instance, &tgid, &used) != 3 || used <= 0 ||
            seq != next++)
            return {false, "observer"};
        if (tgid != 1 && tgid != worker_tgid)
            return {false, "foreign-process"};
        const std::string text = line.substr(static_cast<size_t>(used));
        if (tgid == 1) {
            canaries += text == "control canary";
            continue;
        }
        const std::string kind = text.substr(0, text.find(' '));
        if (kind == "control")
            continue;
        if (kind == "open" || kind == "release") {
            if (!granted.count(text.substr(text.find(' ') + 1)))
                return {false, "ungranted-node"};
            continue;
        }
        out->worker_effects.push_back(text);
    }
    if (canaries != 1)
        return {false, "observer"};
    const auto counts = complete_lines(open_counts);
    if (!counts)
        return {false, "observer"};
    std::set<std::string> listed;
    for (std::string_view line : *counts) {
        const std::vector<std::string> t = split(line);
        const bool negative = t.size() == 3 && t[2].size() > 1 && t[2][0] == '-';
        if (t.size() != 3 || !digits(t[0], 10) || !digits(negative ? std::string_view(t[2]).substr(1) : t[2], 10))
            return {false, "observer"};
        if (t[2] != "0")
            return {false, "open-handles"};
        listed.insert(t[1]);
    }
    for (const std::string &g : grants)
        if (g != "cio2" && g != "imgu" && !listed.count(g))
            return {false, "observer"};
    return {};
}

namespace {

bool imgu_node_of(std::string_view entity, int *pipe_out, std::string *node_out)
{
    constexpr std::string_view prefix = "ipu3-imgu_";
    if (entity.rfind(prefix, 0) != 0 || entity.size() <= prefix.size() + 2)
        return false;
    char pipe_ch = entity[prefix.size()];
    if (pipe_ch < '0' || pipe_ch > '9' || entity[prefix.size() + 1] != '_')
        return false;
    std::string_view node = entity.substr(prefix.size() + 2);
    if (node != "input" && node != "parameters" && node != "output" && node != "viewfinder" && node != "3a_stat")
        return false;
    if (pipe_out)
        *pipe_out = pipe_ch - '0';
    if (node_out)
        *node_out = std::string(node);
    return true;
}

std::vector<std::string> effect_records_for(const Effect &e, std::string_view front_sensor)
{
    std::vector<std::string> out;
    switch (e.kind) {
    case Effect::Kind::Link: {
        // Immutable link updates leave no driver record (D5, mc-entity.c:1328).
        if (e.flags & MEDIA_LNK_FL_IMMUTABLE)
            return {};
        int pipe = 0;
        std::string node;
        if (e.role == "imgu" &&
            (imgu_node_of(e.entity, &pipe, &node) || imgu_node_of(e.sink, &pipe, &node)))
            out.push_back("imgu " + std::to_string(pipe) + " enable " + node + " " +
                          std::to_string(e.flags & MEDIA_LNK_FL_ENABLED));
        out.push_back("link " + e.entity + ":" + std::to_string(e.pad) + " " + e.sink + ":" +
                      std::to_string(e.sink_pad) + " " + hex(e.flags));
        return out;
    }
    case Effect::Kind::Ctrl:
        for (const auto &[id, raw_val] : e.controls) {
            int64_t val = raw_val;
            // D4: initial start zero writes clamp to 1 in the simulated front sensor.
            if (e.phase == Phase::Start && e.entity == front_sensor &&
                (id == V4L2_CID_EXPOSURE || id == V4L2_CID_ANALOGUE_GAIN) && val == 0)
                val = 1;
            out.push_back("ctrl " + e.entity + " " + hex(id) + "=" + std::to_string(val));
        }
        return out;
    case Effect::Kind::Fmt:
        out.push_back("fmt " + e.entity + " " + std::to_string(e.pad) + " active " + hex(e.result_code) + " " +
                      std::to_string(e.width) + "x" + std::to_string(e.height));
        return out;
    case Effect::Kind::VideoFmt:
        out.push_back("fmt " + e.entity + " video " + hex(e.code) + " " + std::to_string(e.width) + "x" +
                      std::to_string(e.height));
        return out;
    case Effect::Kind::Sel:
        out.push_back("sel " + e.entity + " " + std::to_string(e.pad) + " " + hex(e.type) + " " +
                      std::to_string(e.left) + "," + std::to_string(e.top) + "," + std::to_string(e.width) + "x" +
                      std::to_string(e.height));
        return out;
    case Effect::Kind::Reqbufs: {
        int pipe = 0;
        std::string node;
        if (!imgu_node_of(e.entity, &pipe, &node))
            return {};
        out.push_back("imgu " + std::to_string(pipe) + " reqbufs " + node + " " + std::to_string(e.count) + " " +
                      std::to_string(e.memory) + " 0");
        return out;
    }
    case Effect::Kind::StreamOn: {
        int pipe = 0;
        std::string node;
        if (!imgu_node_of(e.entity, &pipe, &node))
            return {};
        out.push_back("imgu " + std::to_string(pipe) + " streamon " + node + " result 0");
        return out;
    }
    case Effect::Kind::StreamOff: {
        int pipe = 0;
        std::string node;
        if (!imgu_node_of(e.entity, &pipe, &node))
            return {};
        out.push_back("imgu " + std::to_string(pipe) + " streamoff " + node + " result 0");
        return out;
    }
    case Effect::Kind::Subscribe:
    case Effect::Kind::Unsubscribe:
        return {};
    }
    return {};
}

struct ParsedLogRow {
    uint64_t seq = 0;
    int tgid = 0;
    std::string text;
};

bool parse_full_effects_log(std::string_view log, std::vector<ParsedLogRow> *rows)
{
    rows->clear();
    const auto lines = complete_lines(log);
    if (!lines || lines->empty() || (*lines)[0] != "dropped 0")
        return false;
    uint64_t next_seq = 1;
    for (size_t i = 1; i < lines->size(); i++) {
        const std::string line((*lines)[i]);
        unsigned long long seq = 0;
        unsigned instance = 0;
        int tgid = 0, used = 0;
        if (std::sscanf(line.c_str(), "%llu %u %d %n", &seq, &instance, &tgid, &used) != 3 || used <= 0 ||
            instance != 1 || seq != next_seq++)
            return false;
        rows->push_back(ParsedLogRow {seq, tgid, line.substr(static_cast<size_t>(used))});
    }
    return !rows->empty() && rows->size() <= 4096;
}

bool parse_u64(std::string_view s, uint64_t *out)
{
    if (!digits(s, 20))
        return false;
    uint64_t val = 0;
    const auto [end, ec] = std::from_chars(s.data(), s.data() + s.size(), val);
    if (ec != std::errc() || end != s.data() + s.size())
        return false;
    *out = val;
    return true;
}

bool parse_helper_exit(std::string_view line, uint32_t *launch_out, int *exit_code_out, unsigned long long *frames_out,
                       bool *stop_ok_out = nullptr)
{
    const auto t = split(line);
    if (t.size() != 8 || t[1] != "exited" || t[0].rfind("launch=", 0) != 0 || t[3].rfind("stages=", 0) != 0 ||
        t[4].rfind("stop=", 0) != 0 || t[5].rfind("frames=", 0) != 0 || t[6].rfind("seq=", 0) != 0 ||
        t[7].rfind("digest=", 0) != 0)
        return false;
    uint32_t lnum = 0;
    int code = -1;
    uint64_t frames = 0;
    if (!parse_u32(t[0].substr(7), &lnum, false) || !lnum)
        return false;
    if (t[2] == "0")
        code = 0;
    else if (t[2] == "3")
        code = 3;
    else
        return false;
    if (!parse_u64(t[5].substr(7), &frames))
        return false;
    const bool stop_ok = (t[4] == "stop=0");
    if (!stop_ok && t[4] != "stop=none")
        return false;
    if (launch_out)
        *launch_out = lnum;
    if (exit_code_out)
        *exit_code_out = code;
    if (frames_out)
        *frames_out = frames;
    if (stop_ok_out)
        *stop_ok_out = stop_ok;
    return true;
}

bool parse_open_counts_zero(std::string_view open_counts, const std::vector<std::string> &grants)
{
    const auto counts = complete_lines(open_counts);
    if (!counts)
        return false;
    std::set<std::string> listed;
    for (std::string_view line : *counts) {
        const auto t = split(line);
        const bool negative = t.size() == 3 && t[2].size() > 1 && t[2][0] == '-';
        if (t.size() != 3 || !digits(t[0], 10) || !digits(negative ? std::string_view(t[2]).substr(1) : t[2], 10) ||
            t[2] != "0")
            return false;
        listed.insert(t[1]);
    }
    for (const std::string &g : grants)
        if (g != "cio2" && g != "imgu" && !listed.count(g))
            return false;
    return true;
}

struct PortsSummary {
    bool format_ok = false;
    bool idle = false;
    std::string front_sensor;
};

PortsSummary parse_ports(std::string_view ports_text)
{
    PortsSummary ps;
    const auto lines = complete_lines(ports_text);
    if (!lines || lines->size() != 4)
        return ps;
    bool all_zero_rb = true;
    bool non_front_off = true;
    for (size_t idx = 0; idx < 4; idx++) {
        const auto t = split((*lines)[idx]);
        if (t.size() != 4 || t[0] != std::to_string(idx) || t[1].rfind("sensor=", 0) != 0 ||
            t[2].rfind("receiver=", 0) != 0 || t[3].rfind("backend=", 0) != 0)
            return ps;
        if (idx == 0)
            ps.front_sensor = t[1].substr(7);
        else if (t[1] != "sensor=off")
            non_front_off = false;
        if (t[2] != "receiver=0" || t[3] != "backend=0")
            all_zero_rb = false;
    }
    ps.format_ok = true;
    ps.idle = all_zero_rb && non_front_off && (ps.front_sensor == "off" || ps.front_sensor == "standby");
    return ps;
}

bool graphs_match(const Reservation &r, const std::vector<Snapshot> &live_graphs, const EffectLedger &ledger)
{
    std::set<Role> seen_roles;
    for (const Snapshot &s : live_graphs) {
        const std::string role_str = role_for_driver(s.info.driver);
        if (role_str != "cio2" && role_str != "imgu")
            return false;
        Role role = role_str == "cio2" ? Role::Cio2 : Role::Imgu;
        if (!seen_roles.insert(role).second)
            return false;
        if (!compare_graph(r, role, s, ledger).ok)
            return false;
    }
    return seen_roles.size() == 2;
}

struct LaunchEvent {
    bool is_kernel = false;
    std::string text;
};

bool consume_video_fmt(const std::string &actual, const std::string &prefix)
{
    if (actual.rfind(prefix + " ", 0) != 0)
        return false;
    const auto tail = split(actual.substr(prefix.size() + 1));
    return tail.size() == 2 && digits(tail[0], 10) && tail[0] != "0" && digits(tail[1], 12) && tail[1] != "0";
}

// Consumes the expected records for one listed Effect `e` (along with paired
// ImgU waiting/start lines for StreamOn) starting at `events[*pos]`.
bool consume_listed(const Reservation &r, size_t r_idx, const std::vector<LaunchEvent> &events, size_t *pos,
                    EffectLedger *ledger)
{
    const Effect &e = r.effects[r_idx];
    auto at = [&](size_t idx) -> const LaunchEvent * {
        return idx < events.size() && !events[idx].is_kernel ? &events[idx] : nullptr;
    };
    if (e.kind == Effect::Kind::Link) {
        if (e.flags & MEDIA_LNK_FL_IMMUTABLE)
            return true;
        const auto want = effect_records_for(e, r.front.sensor);
        for (const std::string &w : want) {
            const LaunchEvent *ev = at(*pos);
            if (!ev || ev->text != w)
                return false;
            (*pos)++;
        }
        consume(r, r_idx, ledger);
        return true;
    }
    if (e.kind == Effect::Kind::Ctrl) {
        auto want = effect_records_for(e, r.front.sensor);
        if (*pos + want.size() > events.size())
            return false;
        std::vector<std::string> got;
        for (size_t k = 0; k < want.size(); k++) {
            const LaunchEvent *ev = at(*pos + k);
            if (!ev)
                return false;
            got.push_back(ev->text);
        }
        std::sort(want.begin(), want.end());
        std::sort(got.begin(), got.end());
        if (want != got)
            return false;
        *pos += want.size();
        return true;
    }
    if (e.kind == Effect::Kind::VideoFmt) {
        const auto want = effect_records_for(e, r.front.sensor);
        const LaunchEvent *ev = at(*pos);
        if (!ev || !consume_video_fmt(ev->text, want[0]))
            return false;
        (*pos)++;
        return true;
    }
    if (e.kind == Effect::Kind::StreamOn) {
        int pipe = 0;
        std::string node;
        if (!imgu_node_of(e.entity, &pipe, &node))
            return true;
        const std::string pfx = "imgu " + std::to_string(pipe) + " streamon " + node + " waiting ";
        const LaunchEvent *w = at(*pos);
        if (!w || w->text.rfind(pfx, 0) != 0 || !digits(w->text.substr(pfx.size()), 2))
            return false;
        (*pos)++;
        if (node == "input") {
            const LaunchEvent *st = at(*pos);
            if (!st || st->text != "imgu " + std::to_string(pipe) + " start")
                return false;
            (*pos)++;
        }
        const LaunchEvent *res = at(*pos);
        if (!res || res->text != "imgu " + std::to_string(pipe) + " streamon " + node + " result 0")
            return false;
        (*pos)++;
        return true;
    }
    const auto want = effect_records_for(e, r.front.sensor);
    for (const std::string &w : want) {
        const LaunchEvent *ev = at(*pos);
        if (!ev || ev->text != w)
            return false;
        (*pos)++;
    }
    return true;
}

bool match_cio2_stop_stages(const std::vector<LaunchEvent> &events, size_t *pos, int gen,
                            const std::string &front_sensor, bool *halt_ok)
{
    auto need = [&](const std::string &want) -> bool {
        if (*pos >= events.size() || events[*pos].is_kernel || events[*pos].text != want)
            return false;
        (*pos)++;
        return true;
    };
    const std::string spfx = "stage cio2 0 " + std::to_string(gen) + " ";
    if (!need("sensor " + front_sensor + " standby") || !need(spfx + "sensor-stop returned") ||
        !need(spfx + "receiver-disable enter") || !need(spfx + "receiver-readback ok"))
        return false;
    if (*pos < events.size() && !events[*pos].is_kernel && events[*pos].text == "fault dma-halt-never fired") {
        *halt_ok = false;
        (*pos)++;
    }
    if (*pos >= events.size() || events[*pos].is_kernel)
        return false;
    if (events[*pos].text == spfx + "dma-halt ok") {
        (*pos)++;
    } else if (events[*pos].text == spfx + "dma-halt timeout") {
        *halt_ok = false;
        (*pos)++;
    } else {
        return false;
    }
    if (!need(spfx + "all-port-abort frf=0x784,0x4,0x4,0x4 fopn=0x1010101"))
        return false;
    if (*pos >= events.size() || events[*pos].is_kernel)
        return false;
    const std::string bpfx = spfx + "buffers-returned ";
    if (events[*pos].text.rfind(bpfx, 0) != 0)
        return false;
    const std::string tail = events[*pos].text.substr(bpfx.size());
    size_t sp = tail.find(' ');
    if (sp == std::string::npos || !digits(tail.substr(0, sp), 3) || tail.substr(sp + 1) != "error")
        return false;
    (*pos)++;
    if (!need(spfx + "pipeline-stop"))
        return false;
    if (*pos >= events.size() || events[*pos].is_kernel || events[*pos].text.rfind(spfx + "terminal ", 0) != 0)
        return false;
    if (events[*pos].text != spfx + "terminal 0x1555")
        *halt_ok = false;
    (*pos)++;
    return true;
}

bool match_imgu_stop_stages(const std::vector<LaunchEvent> &events, size_t *pos, const Reservation &r,
                            const std::vector<size_t> &stop_streamoffs, bool *stages_ok)
{
    auto at = [&](size_t idx) -> const LaunchEvent * {
        return idx < events.size() && !events[idx].is_kernel ? &events[idx] : nullptr;
    };
    const LaunchEvent *stop_ev = at(*pos);
    if (!stop_ev || stop_ev->text != "imgu 1 stop")
        return false;
    (*pos)++;
    auto expect_stage = [&](const std::string &ok_name, const std::string &alt_name) -> int {
        const LaunchEvent *ev = at(*pos);
        if (!ev)
            return -1;
        const std::string pfx = "stage imgu 1 ";
        if (ev->text.rfind(pfx, 0) != 0)
            return -1;
        size_t sp = ev->text.find(' ', pfx.size());
        if (sp == std::string::npos || !digits(ev->text.substr(pfx.size(), sp - pfx.size()), 4))
            return -1;
        const int gen = std::stoi(ev->text.substr(pfx.size(), sp - pfx.size()));
        const std::string rest = ev->text.substr(sp + 1);
        if (rest != ok_name && (alt_name.empty() || rest != alt_name))
            return -1;
        if (rest != ok_name)
            *stages_ok = false;
        (*pos)++;
        return gen;
    };
    const int gen = expect_stage("stop-event ok", "stop-event failed");
    if (gen <= 0)
        return false;
    auto same_gen = [&](const std::string &ok_name, const std::string &alt_name) -> bool {
        const LaunchEvent *ev = at(*pos);
        const std::string pfx = "stage imgu 1 " + std::to_string(gen) + " ";
        if (!ev || ev->text.rfind(pfx, 0) != 0)
            return false;
        const std::string rest = ev->text.substr(pfx.size());
        if (rest != ok_name && (alt_name.empty() || rest != alt_name))
            return false;
        if (rest != ok_name)
            *stages_ok = false;
        (*pos)++;
        return true;
    };
    if (!same_gen("sp0-idle ok", "sp0-idle timeout") ||
        !same_gen("sp0-terminated ok", "sp0-terminated not-terminated") ||
        !same_gen("isp-idle ok", "isp-idle timeout") ||
        !same_gen("hw-cleanup ok", "hw-cleanup timeout") ||
        !same_gen("powerdown", "") ||
        !same_gen("subdev-stop ok", "subdev-stop failed"))
        return false;
    const char *nodes[] = {"output", "viewfinder", "parameters", "3a_stat", "input"};
    if (stop_streamoffs.size() != 5)
        return false;
    for (size_t ni = 0; ni < 5; ni++) {
        const std::string node = nodes[ni];
        if (r.effects[stop_streamoffs[ni]].entity != "ipu3-imgu_1_" + node)
            return false;
        const LaunchEvent *ret = at(*pos);
        if (!ret || ret->text != "imgu 1 returned " + node + " 0 error")
            return false;
        (*pos)++;
        if (!same_gen("node-stop " + node + " returned 0", ""))
            return false;
        if (node == "input") {
            const LaunchEvent *term = at(*pos);
            const std::string pfx = "stage imgu 1 " + std::to_string(gen) + " terminal ";
            if (!term || term->text.rfind(pfx, 0) != 0)
                return false;
            if (term->text != pfx + "0x555555")
                *stages_ok = false;
            (*pos)++;
        }
        const LaunchEvent *soff = at(*pos);
        if (!soff || soff->text != "imgu 1 streamoff " + node + " result 0")
            return false;
        (*pos)++;
    }
    return true;
}

} // namespace

std::string format_rgb_outcome(const RgbOutcome &o)
{
    switch (o.kind) {
    case RgbOutcomeKind::Released:
        return "released";
    case RgbOutcomeKind::RefusedReleased:
        return "refused-released";
    case RgbOutcomeKind::Hold:
        return "hold " + o.reason;
    }
    return "hold evidence";
}

std::vector<std::string> rgb_phase_driver_records(const Reservation &r, Phase phase)
{
    std::vector<std::string> out;
    for (const Effect &e : r.effects) {
        if (e.phase != phase)
            continue;
        auto recs = effect_records_for(e, r.front.sensor);
        out.insert(out.end(), recs.begin(), recs.end());
    }
    return out;
}

std::optional<int> rgb_launch_helper_tgid(std::string_view effects_log, uint64_t seq_after, int launcher_tgid,
                                          const std::vector<int> &prior_launchers)
{
    std::vector<ParsedLogRow> rows;
    if (!parse_full_effects_log(effects_log, &rows))
        return std::nullopt;
    std::optional<int> found;
    for (const ParsedLogRow &row : rows) {
        if (row.seq <= seq_after || row.tgid <= 1 || row.tgid == launcher_tgid)
            continue;
        if (std::find(prior_launchers.begin(), prior_launchers.end(), row.tgid) != prior_launchers.end())
            continue;
        if (!found)
            found = row.tgid;
        else if (*found != row.tgid)
            return std::nullopt;
    }
    return found;
}

RgbOutcome classify_rgb(const Reservation &r, const RgbEvidence &e)
{
    // Note: e.guard_label is advisory only and intentionally never inspected.
    if (e.launcher_fds != "0,1,2,3")
        return {RgbOutcomeKind::Hold, "foreign-process"};

    std::vector<ParsedLogRow> rows;
    if (!parse_full_effects_log(e.effects_log, &rows))
        return {RgbOutcomeKind::Hold, "evidence"};

    unsigned canaries = 0;
    uint64_t canary_seq = 0;
    for (const ParsedLogRow &row : rows) {
        if (row.tgid == e.launcher_tgid ||
            std::find(e.prior_launchers.begin(), e.prior_launchers.end(), row.tgid) != e.prior_launchers.end())
            return {RgbOutcomeKind::Hold, "foreign-process"};
        if (row.tgid == 1 && row.text == "control canary") {
            canaries++;
            canary_seq = row.seq;
        }
    }
    if (canaries != 1)
        return {RgbOutcomeKind::Hold, "evidence"};

    // Verify supervisor VBLANK write preceded the canary.
    {
        bool seen_open = false, seen_vblank = false, seen_rel = false;
        for (const ParsedLogRow &row : rows) {
            if (row.seq >= canary_seq)
                break;
            if (row.tgid != 1)
                continue;
            if (row.text == "open " + r.front.sensor)
                seen_open = true;
            else if (seen_open && row.text == "ctrl " + r.front.sensor + " 0x9e0901=63591")
                seen_vblank = true;
            else if (seen_vblank && row.text == "release " + r.front.sensor)
                seen_rel = true;
        }
        if (!seen_open || !seen_vblank || !seen_rel)
            return {RgbOutcomeKind::Hold, "evidence"};
    }

    if (!e.home_empty || !e.verdict_same || !e.media_devices_ok || !e.nodes_unchanged || !e.live_graphs_ok ||
        !check_media_set(r, e.media_devices).ok || !parse_open_counts_zero(e.open_counts, r.grants))
        return {RgbOutcomeKind::Hold, "evidence"};

    const PortsSummary ports = parse_ports(e.ports);
    if (!ports.format_ok)
        return {RgbOutcomeKind::Hold, "evidence"};

    uint32_t h_launch = 0;
    int helper_exit = -1;
    unsigned long long helper_frames = 0;
    bool helper_stop_ok = false;
    if (!e.launcher_exited_ok || (e.launcher_exit_code != 0 && e.launcher_exit_code != 3) ||
        !parse_helper_exit(e.helper_line, &h_launch, &helper_exit, &helper_frames, &helper_stop_ok) ||
        e.launch == 0 || h_launch != e.launch || r.helper_bindings.count(e.launch) != 1)
        return {RgbOutcomeKind::Hold, "evidence"};

    // Extract this launch's helper/kernel records after seq_after.
    std::vector<LaunchEvent> events;
    std::set<std::string> open_nodes, granted_nodes;
    for (const std::string &g : r.grants)
        if (g != "cio2" && g != "imgu")
            granted_nodes.insert(g);

    std::optional<int> helper_tgid;
    bool seen_non_supervisor = false;
    bool seen_after = false;
    for (const ParsedLogRow &row : rows) {
        if (row.seq <= e.seq_after)
            continue;
        seen_after = true;
        if (row.tgid == 1) {
            if (e.seq_after > 0 || seen_non_supervisor)
                return {RgbOutcomeKind::Hold, "evidence"};
            continue;
        }
        seen_non_supervisor = true;
        if (row.tgid > 1) {
            if (!helper_tgid)
                helper_tgid = row.tgid;
            else if (*helper_tgid != row.tgid)
                return {RgbOutcomeKind::Hold, "foreign-process"};
        } else if (row.tgid != -1) {
            return {RgbOutcomeKind::Hold, "foreign-process"};
        }

        if (row.tgid != -1) {
            if (row.text.rfind("open ", 0) == 0) {
                const std::string ent = row.text.substr(5);
                if (!granted_nodes.count(ent) || !open_nodes.insert(ent).second)
                    return {RgbOutcomeKind::Hold, "evidence"};
                continue;
            }
            if (row.text.rfind("release ", 0) == 0) {
                const std::string ent = row.text.substr(8);
                if (!open_nodes.erase(ent))
                    return {RgbOutcomeKind::Hold, "evidence"};
                continue;
            }
        }
        events.push_back(LaunchEvent {row.tgid == -1, row.text});
    }
    if (!seen_after || !open_nodes.empty())
        return {RgbOutcomeKind::Hold, "evidence"};

    if (events.empty()) {
        EffectLedger empty_ledger;
        empty_ledger.used.assign(r.effects.size(), false);
        if (e.launcher_exit_code == 3 && helper_exit != 0 && helper_frames == 0 &&
            ports.idle && ports.front_sensor == "off" && graphs_match(r, e.live_graphs, empty_ledger))
            return {RgbOutcomeKind::RefusedReleased, ""};
        return {RgbOutcomeKind::Hold, "evidence"};
    }

    // Partition r.effects by phase while preserving exact indices for ledger tracking.
    std::vector<size_t> disc_idx, cfg_idx, start_setup_idx, start_ctrl_idx, start_soff_idx, start_req0_idx,
        stop_soff_idx, stop_req0_idx;
    bool in_start_rollback = false;
    for (size_t i = 0; i < r.effects.size(); i++) {
        const Effect &ef = r.effects[i];
        if (ef.phase == Phase::Discovery) {
            disc_idx.push_back(i);
        } else if (ef.phase == Phase::Configure) {
            cfg_idx.push_back(i);
        } else if (ef.phase == Phase::Start) {
            if (ef.kind == Effect::Kind::StreamOff) {
                in_start_rollback = true;
                if (imgu_node_of(ef.entity, nullptr, nullptr))
                    start_soff_idx.push_back(i);
            } else if (in_start_rollback && ef.kind == Effect::Kind::Reqbufs && ef.count == 0) {
                start_req0_idx.push_back(i);
            } else if (ef.kind == Effect::Kind::Ctrl) {
                start_ctrl_idx.push_back(i);
            } else {
                start_setup_idx.push_back(i);
            }
        } else if (ef.phase == Phase::Stop) {
            if (ef.kind == Effect::Kind::StreamOff && imgu_node_of(ef.entity, nullptr, nullptr))
                stop_soff_idx.push_back(i);
            else if (ef.kind == Effect::Kind::Reqbufs && ef.count == 0)
                stop_req0_idx.push_back(i);
        }
    }

    EffectLedger ledger;
    ledger.used.assign(r.effects.size(), false);
    size_t pos = 0;

    // 1. Configure ImgU input format refusal.
    const bool has_fmt_refused = std::any_of(events.begin(), events.end(), [](const LaunchEvent &ev) {
        return !ev.is_kernel && ev.text == "imgu 1 fmt input refused";
    });
    if (has_fmt_refused) {
        for (size_t idx : disc_idx)
            if (!consume_listed(r, idx, events, &pos, &ledger))
                return {RgbOutcomeKind::Hold, "partial-effects"};
        for (size_t idx : cfg_idx) {
            const Effect &ef = r.effects[idx];
            if (ef.kind == Effect::Kind::VideoFmt && ef.entity == r.front.imgu + "_input")
                break;
            if (!consume_listed(r, idx, events, &pos, &ledger))
                return {RgbOutcomeKind::Hold, "partial-effects"};
        }
        if (pos >= events.size() || events[pos].is_kernel || events[pos].text != "imgu 1 fmt input refused")
            return {RgbOutcomeKind::Hold, "partial-effects"};
        pos++;
        if (pos != events.size())
            return {RgbOutcomeKind::Hold, "partial-effects"};
        if (helper_exit != 3 || e.launcher_exit_code != 3 || helper_frames != 0 || !ports.idle ||
            ports.front_sensor != "off" || !graphs_match(r, e.live_graphs, ledger))
            return {RgbOutcomeKind::Hold, "evidence"};
        return {RgbOutcomeKind::RefusedReleased, ""};
    }

    // 2. Start input node refusal + exact rollback.
    const bool has_input_start_fail = std::any_of(events.begin(), events.end(), [](const LaunchEvent &ev) {
        return !ev.is_kernel && ev.text.rfind("stage imgu 1 ", 0) == 0 &&
               ev.text.find(" node-start-failed input -22") != std::string::npos;
    });
    if (has_input_start_fail) {
        for (const LaunchEvent &ev : events)
            if (ev.is_kernel || (!ev.is_kernel && ev.text.rfind("stage cio2 0 ", 0) == 0))
                return {RgbOutcomeKind::Hold, "evidence"};
        for (size_t idx : disc_idx)
            if (!consume_listed(r, idx, events, &pos, &ledger))
                return {RgbOutcomeKind::Hold, "partial-effects"};
        for (size_t idx : cfg_idx)
            if (!consume_listed(r, idx, events, &pos, &ledger))
                return {RgbOutcomeKind::Hold, "partial-effects"};
        for (size_t idx : start_setup_idx) {
            const Effect &ef = r.effects[idx];
            if (ef.kind == Effect::Kind::StreamOn && ef.entity == r.front.imgu + "_input")
                break;
            if (!consume_listed(r, idx, events, &pos, &ledger))
                return {RgbOutcomeKind::Hold, "partial-effects"};
        }
        auto need_helper = [&](const std::string &want) {
            if (pos >= events.size() || events[pos].is_kernel || events[pos].text != want)
                return false;
            pos++;
            return true;
        };
        if (!need_helper("imgu 1 streamon input waiting 0") ||
            !need_helper("stage imgu 1 1 node-start-failed input -22") ||
            !need_helper("imgu 1 streamon input result -22") ||
            !need_helper("stage imgu 1 1 device-stop not-reached streaming=0"))
            return {RgbOutcomeKind::Hold, "partial-effects"};
        const char *started_nodes[] = {"output", "viewfinder", "parameters", "3a_stat"};
        if (start_soff_idx.size() != 4)
            return {RgbOutcomeKind::Hold, "partial-effects"};
        for (size_t ni = 0; ni < 4; ni++) {
            const std::string node = started_nodes[ni];
            if (r.effects[start_soff_idx[ni]].entity != "ipu3-imgu_1_" + node)
                return {RgbOutcomeKind::Hold, "partial-effects"};
            if (!need_helper("imgu 1 returned " + node + " 0 error") ||
                !need_helper("stage imgu 1 1 node-stop " + node + " returned 0"))
                return {RgbOutcomeKind::Hold, "partial-effects"};
            if (node == "3a_stat" && !need_helper("stage imgu 1 1 terminal 0x550000"))
                return {RgbOutcomeKind::Hold, "partial-effects"};
            if (!need_helper("imgu 1 streamoff " + node + " result 0"))
                return {RgbOutcomeKind::Hold, "partial-effects"};
        }
        for (size_t idx : start_req0_idx)
            if (!consume_listed(r, idx, events, &pos, &ledger))
                return {RgbOutcomeKind::Hold, "partial-effects"};
        if (pos != events.size())
            return {RgbOutcomeKind::Hold, "partial-effects"};
        if (helper_exit != 3 || e.launcher_exit_code != 3 || helper_frames != 0 || !ports.idle ||
            ports.front_sensor != "off" || !graphs_match(r, e.live_graphs, ledger))
            return {RgbOutcomeKind::Hold, "evidence"};
        return {RgbOutcomeKind::RefusedReleased, ""};
    }

    // Early deterministic hardware/model failure markers across events:
    for (const LaunchEvent &ev : events) {
        if (!ev.is_kernel && ev.text.rfind("stage imgu 1 ", 0) == 0 &&
            ev.text.find(" start-fail ") != std::string::npos)
            return {RgbOutcomeKind::Hold, "start-cleanup-unverified"};
    }
    {
        bool pending_sensor_err = false;
        for (const LaunchEvent &ev : events) {
            if (ev.is_kernel)
                continue;
            if (ev.text.rfind("stage cio2 0 ", 0) == 0 && ev.text.find(" sensor-start error ") != std::string::npos) {
                pending_sensor_err = true;
            } else if (ev.text == "sensor " + r.front.sensor + " standby") {
                pending_sensor_err = false;
            } else if (ev.text.rfind("stage cio2 0 ", 0) == 0 &&
                       ev.text.find(" sensor-start ok") != std::string::npos && pending_sensor_err) {
                return {RgbOutcomeKind::Hold, "sensor-start-unconfirmed"};
            }
        }
        if (pending_sensor_err)
            return {RgbOutcomeKind::Hold, "sensor-start-unconfirmed"};
    }

    // 3. Full capture + normal stop.
    for (size_t idx : disc_idx)
        if (!consume_listed(r, idx, events, &pos, &ledger))
            return {RgbOutcomeKind::Hold, "partial-effects"};
    for (size_t idx : cfg_idx)
        if (!consume_listed(r, idx, events, &pos, &ledger))
            return {RgbOutcomeKind::Hold, "partial-effects"};
    for (size_t idx : start_setup_idx)
        if (!consume_listed(r, idx, events, &pos, &ledger))
            return {RgbOutcomeKind::Hold, "partial-effects"};

    if (pos >= events.size() || events[pos].is_kernel || events[pos].text != "sensor " + r.front.sensor + " stream-on")
        return {RgbOutcomeKind::Hold, "partial-effects"};
    pos++;
    const std::string cio2_spfx = "stage cio2 0 ";
    if (pos >= events.size() || events[pos].is_kernel || events[pos].text.rfind(cio2_spfx, 0) != 0)
        return {RgbOutcomeKind::Hold, "partial-effects"};
    int cio2_gen = 0;
    {
        size_t sp = events[pos].text.find(' ', cio2_spfx.size());
        if (sp == std::string::npos || !digits(events[pos].text.substr(cio2_spfx.size(), sp - cio2_spfx.size()), 4) ||
            events[pos].text.substr(sp + 1) != "sensor-start ok")
            return {RgbOutcomeKind::Hold, "partial-effects"};
        cio2_gen = std::stoi(events[pos].text.substr(cio2_spfx.size(), sp - cio2_spfx.size()));
        pos++;
    }

    // Build expected clamped D4 start controls multiset.
    std::vector<std::string> pending_start_ctrls;
    for (size_t idx : start_ctrl_idx) {
        auto recs = effect_records_for(r.effects[idx], r.front.sensor);
        pending_start_ctrls.insert(pending_start_ctrls.end(), recs.begin(), recs.end());
    }

    // Streaming window up to imgu 1 stop.
    uint64_t next_dma = 0, dma_started = 0, dma_done = 0, imgu_frames = 0;
    bool dma_halted = false;
    while (pos < events.size()) {
        const LaunchEvent &ev = events[pos];
        if (!ev.is_kernel && ev.text == "imgu 1 stop")
            break;
        if (ev.is_kernel) {
            if (ev.text.rfind("dma 0 frame ", 0) == 0) {
                const auto t = split(ev.text);
                uint64_t fn = 0;
                if (t.size() == 5 && t[4] == "start" && parse_u64(t[3], &fn) && fn == next_dma && dma_started == dma_done) {
                    dma_started++;
                } else if (t.size() == 9 && t[4] == "done" && t[5] == "slot" && t[7] == "bytes" && t[8] == "6469632" &&
                           parse_u64(t[3], &fn) && fn == next_dma && dma_started == dma_done + 1 && digits(t[6], 3)) {
                    dma_done++;
                    next_dma++;
                } else {
                    return {RgbOutcomeKind::Hold, "evidence"};
                }
            } else if (ev.text.rfind("imgu 1 frame ", 0) == 0) {
                const auto t = split(ev.text);
                uint64_t fn = 0;
                if (t.size() != 7 || !parse_u64(t[3], &fn) || fn != imgu_frames + 1 ||
                    t[4] != "out=" + std::to_string(fn) || t[5] != "vf=dummy" ||
                    t[6] != "stat=" + std::to_string(fn))
                    return {RgbOutcomeKind::Hold, "evidence"};
                imgu_frames++;
            } else if (ev.text.rfind("dma 0 halted ", 0) == 0) {
                dma_halted = true;
            } else {
                return {RgbOutcomeKind::Hold, "evidence"};
            }
            pos++;
            continue;
        }
        if (ev.text.rfind("ctrl " + r.front.sensor + " ", 0) == 0) {
            auto it_listed = std::find(pending_start_ctrls.begin(), pending_start_ctrls.end(), ev.text);
            if (it_listed != pending_start_ctrls.end()) {
                pending_start_ctrls.erase(it_listed);
                pos++;
                continue;
            }
            const std::string kv = ev.text.substr(("ctrl " + r.front.sensor + " ").size());
            size_t eq = kv.find('=');
            if (eq == std::string::npos)
                return {RgbOutcomeKind::Hold, "partial-effects"};
            uint32_t cid = 0;
            const std::string id_s = kv.substr(0, eq), val_s = kv.substr(eq + 1);
            if (!parse_u32(id_s, &cid, true) || !digits(val_s, 10))
                return {RgbOutcomeKind::Hold, "partial-effects"};
            int64_t val = std::stoll(val_s);
            const int64_t max_val = cid == V4L2_CID_EXPOSURE ? 1976 : cid == V4L2_CID_ANALOGUE_GAIN ? 127 : 0;
            if (val < 1 || val > max_val)
                return {RgbOutcomeKind::Hold, "partial-effects"};
            pos++;
            continue;
        }
        return {RgbOutcomeKind::Hold, "partial-effects"};
    }
    if (!pending_start_ctrls.empty())
        return {RgbOutcomeKind::Hold, "partial-effects"};

    // Distinguish close-stop missing Stop listed effects from clean/faulted normal stop.
    if (pos >= events.size())
        return {RgbOutcomeKind::Hold, "partial-effects"};
    {
        bool saw_streamoff = false;
        for (size_t k = pos; k < events.size(); k++)
            if (!events[k].is_kernel && events[k].text.rfind("imgu 1 streamoff ", 0) == 0)
                saw_streamoff = true;
        if (!saw_streamoff)
            return {RgbOutcomeKind::Hold, "partial-effects"};
    }

    bool imgu_stop_ok = true;
    if (!match_imgu_stop_stages(events, &pos, r, stop_soff_idx, &imgu_stop_ok))
        return {RgbOutcomeKind::Hold, "stop-unconfirmed"};
    bool cio2_stop_ok = true;
    if (!match_cio2_stop_stages(events, &pos, cio2_gen, r.front.sensor, &cio2_stop_ok))
        return {RgbOutcomeKind::Hold, "stop-unconfirmed"};
    for (size_t idx : stop_req0_idx)
        if (!consume_listed(r, idx, events, &pos, &ledger))
            return {RgbOutcomeKind::Hold, "partial-effects"};

    if (!imgu_stop_ok || !cio2_stop_ok || !ports.idle || ports.front_sensor != "standby")
        return {RgbOutcomeKind::Hold, "stop-unconfirmed"};
    if (dma_halted || pos != events.size() || dma_done < 4 || dma_done < imgu_frames || dma_started != dma_done ||
        imgu_frames < 4 || imgu_frames != helper_frames || !helper_stop_ok || helper_exit != 0 ||
        e.launcher_exit_code != 0 || !graphs_match(r, e.live_graphs, ledger))
        return {RgbOutcomeKind::Hold, "evidence"};
    return {RgbOutcomeKind::Released, ""};
}

} // namespace book2lab
