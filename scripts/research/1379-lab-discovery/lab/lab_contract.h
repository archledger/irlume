// SPDX-License-Identifier: LGPL-2.1-or-later
// Book 2 lab contract and reservation format, media topology snapshots and
// the graph and effect checks shared by the guest supervisor and the lab
// build of libcamera. Names write spaces as '_'; a real underscore in a
// kernel name is refused because it would make the encoding ambiguous.
#ifndef BOOK2_LAB_CONTRACT_H
#define BOOK2_LAB_CONTRACT_H

// A build is evidence or development, never both. An evidence build defines
// BOOK2_LAB_EVIDENCE; each development switch refuses to compile beside it.
#if defined(BOOK2_LAB_EVIDENCE) && defined(BOOK2_LAB_DEV_RECORD_ALL)
#error "BOOK2_LAB_DEV_RECORD_ALL is a development switch: an evidence build must not define it"
#endif
#if defined(BOOK2_LAB_EVIDENCE) && defined(BOOK2_LAB_DEV_SECCOMP_LOG)
#error "BOOK2_LAB_DEV_SECCOMP_LOG is a development switch: an evidence build must not define it"
#endif

#include <cstdint>
#include <functional>
#include <map>
#include <optional>
#include <string>
#include <string_view>
#include <thread>
#include <utility>
#include <vector>

#include <linux/media.h>

namespace book2lab {

enum class Role { Cio2, Imgu };

const char *role_name(Role role);
std::string role_for_driver(std::string_view driver); // cio2, imgu or other

struct Verdict {
    bool ok = true;
    std::string reason;
};

struct Snapshot {
    media_device_info info {};
    uint64_t version = 0;
    std::vector<media_v2_entity> entities;
    std::vector<media_v2_interface> interfaces;
    std::vector<media_v2_pad> pads;
    std::vector<media_v2_link> links;
};

struct Front {
    std::string sensor, csi2, video, imgu;
};

struct IrRoute {
    std::string sensor, csi2, video;
    uint32_t code = 0;
    bool operator==(const IrRoute &) const = default;
};

struct State {
    enum class Kind { Link, Format };
    uint8_t ordinal = 0;
    Kind kind = Kind::Link;
    std::string role, source, sink, entity;
    uint32_t source_pad = 0, sink_pad = 0, flags = 0;
    uint32_t pad = 0, code = 0, width = 0, height = 0;
    bool operator==(const State &) const = default;
};

// Discovery is B03's: its effect lines carry no phase word. The others are
// the lab handler's configure, start and stop, entered in that order.
enum class Phase { Discovery, Configure, Start, Stop };

const char *phase_name(Phase phase);

struct Effect {
    // VideoFmt to Unsubscribe are listed only under a phase.
    enum class Kind { Link, Ctrl, Fmt, VideoFmt, Sel, Reqbufs, StreamOn, StreamOff, Subscribe, Unsubscribe };
    Kind kind = Kind::Link;
    Phase phase = Phase::Discovery; // the phase whose lines list it
    std::string role;   // link: cio2 or imgu
    std::string entity; // link: source entity; ctrl and fmt: target entity
    uint32_t pad = 0;   // link: source pad; fmt: pad
    std::string sink;   // link: sink entity
    uint32_t sink_pad = 0;
    uint32_t flags = 0;
    std::vector<std::pair<uint32_t, int64_t>> controls; // ctrl, kept sorted by id
    uint32_t code = 0, width = 0, height = 0;           // fmt request; video fmt: fourcc and size; sel: size
    uint32_t result_code = 0;                           // fmt: code the driver must report
    uint32_t type = 0;              // video fmt: buffer type; sel: target; subscribe, unsubscribe: event type
    int32_t left = 0, top = 0;      // sel
    uint32_t count = 0, memory = 0; // reqbufs
    bool operator==(const Effect &) const = default;
};

// A parsed bind-media (media == true) or bind-node record.
struct Node {
    bool media = false;
    std::string role;   // media only
    std::string entity; // node only
    uint32_t entity_id = 0;
    unsigned major = 0, minor = 0;
    uint64_t inode = 0;
    uint64_t version = 0; // media only: reserved topology version
    std::string path;
};

struct Ipa {
    std::string path, pipeline, name;
    uint32_t version = 0;
};

struct BindIpa {
    std::string path;
    uint64_t dev = 0, inode = 0, size = 0;
    std::string sha256;
};

// The uid the lab's RGB helper runs as, and the only owner a helper-home record may name.
inline constexpr uint32_t kHelperUid = 65532;

// A helper-home or guard-verdict record: a supervisor-owned path and its identity.
struct BoundPath {
    std::string path;
    unsigned major = 0, minor = 0; // of the filesystem that holds it
    uint64_t inode = 0;
    uint32_t uid = 0; // helper-home only: the directory's owner
    bool operator==(const BoundPath &) const = default;
};

struct Reservation {
    std::string nonce;               // empty for a bare contract
    std::vector<std::string> graph;  // media, entity, node and link records
    Front front;
    IrRoute ir;
    std::vector<std::string> grants; // entity labels or media roles
    std::vector<Effect> effects;     // a multiset: each entry is used once
    Ipa ipa;
    std::vector<Node> nodes;
    std::vector<State> states;
    std::optional<BindIpa> bind_ipa;
    // Launch ordinal to its helper-home and guard-verdict records.
    std::map<uint32_t, std::pair<BoundPath, BoundPath>> helper_bindings;
};

struct EffectLedger {
    std::vector<bool> used;
    // Flags of each link's last applied update, keyed by its graph record without flags.
    std::map<std::string, uint32_t> link_flags;
};

bool label(const char *name, std::string *out);
int read_snapshot(int media_fd, Snapshot *out);
bool graph_records(const Snapshot &s, std::vector<std::string> *out);
std::string format_effect(const Effect &e);

std::optional<Reservation> parse_contract(std::string_view text);
std::optional<Reservation> parse_reservation(std::string_view text);
std::string serialize(const Reservation &r);

Verdict compare_graph(const Reservation &r, Role role, const Snapshot &s, const EffectLedger &ledger);
Verdict check_front(const Reservation &r);
Verdict match_contract_graph(const Reservation &contract, const std::vector<Snapshot> &tops);
// Link updates needed to restore every mutable, granted link whose live flags
// differ from the contract's. Ungranted, immutable and already-matching links
// are never returned. Sorted deterministically.
std::vector<Effect> contract_link_resets(const Reservation &contract, const std::vector<Snapshot> &tops);
// Each listed effect in the form the simulated driver logs it.
std::vector<std::string> driver_records(const Reservation &r);

// The worker's driver records, in log order, matched against the listed effects.
struct Replay {
    Verdict verdict;       // unlisted-effect: a record not listed, or listed fewer times
    EffectLedger ledger;   // the applied link updates, for compare_graph
    bool complete = false; // every listed record was seen
};
Replay replay_driver_records(const Reservation &r, const std::vector<std::string> &records);

// A media device under a sysfs bus directory: its entry name and device number.
struct MediaEntry {
    std::string name;
    unsigned major = 0, minor = 0;
};

// Media devices under a sysfs bus directory; nothing when any entry is unreadable.
std::optional<std::vector<MediaEntry>> list_media_entries(const std::string &bus_dir);
std::optional<std::vector<std::pair<unsigned, unsigned>>> list_media_devices(const std::string &bus_dir);

// How a process maps the bound IPA module, from its /proc/<pid>/maps text.
enum class IpaMapping { Bound, Unbound, Absent };
IpaMapping classify_ipa_maps(std::string_view maps, const BindIpa &bind);

// The post-effect recheck owed for an admitted effect.
class SettleSlot {
public:
    bool pending() const { return owner_.has_value(); }
    void admit(std::thread::id thread) { owner_ = thread; }
    // Whether thread's call owes the recheck now; consumes it.
    bool settle(std::thread::id thread);

private:
    std::optional<std::thread::id> owner_;
};

// The hold the worker's IPA mapping adds to an attempt that would otherwise
// end in a release, known_owner telling a known owner from a refusal before
// any worker effect; nothing when the mapping allows the release.
std::optional<std::string> ipa_route_hold(bool known_owner, IpaMapping mapping);

// The effect a state-changing subdevice request would cause, or why it is refused.
struct RequestEffect {
    Verdict verdict;
    std::optional<Effect> effect;
};
RequestEffect subdev_request_effect(unsigned long request, const void *arg, const std::string &entity);
Verdict check_media_set(const Reservation &r, const std::vector<std::pair<unsigned, unsigned>> &present);
Verdict match_effect(const Reservation &r, const Effect &e, EffectLedger *ledger);
Verdict check_environment(const char *const *envp, const std::vector<std::string> &config_paths);

// The effect a state-changing request of any phase would cause, or why it is refused.
RequestEffect request_effect(unsigned long request, const void *arg, const std::string &entity);

// The launch whose bound home both HOME and XDG_CONFIG_HOME name, in the
// environment the launcher builds: each set once, with
// LIBCAMERA_PIPELINES_MATCH_LIST=ipu3 set once and no other LIBCAMERA_
// variable. Nothing for any other environment.
std::optional<uint32_t> helper_home_ordinal(const Reservation &r, const char *const *envp);
// The path is the recorded directory itself: same filesystem, inode and
// owner, mode 0700, no entry inside. A symbolic link is not followed.
Verdict check_helper_home(const BoundPath &home);
// Without helper bindings, check_environment. With them, the environment
// must select one whose home passes check_helper_home; *ordinal names it.
Verdict check_helper_environment(const Reservation &r, const char *const *envp,
                                 const std::vector<std::string> &config_paths, uint32_t *ordinal);
// Whether node `n` belongs to the RGB front route (true for all media devices
// and every non-IR bound node; excludes IR sensor/csi2/video when `r.ir` is set).
bool is_front_node(const Reservation &r, const Node &n);

// Creates the journal directory (0711) and one helper-home.<n> (0700) +
// guard-verdict.<n> (0600) pair for each distinct non-zero ordinal in `ordinals`.
Verdict make_phase_bindings(const std::string &journal, const std::vector<uint32_t> &ordinals, uint32_t uid,
                            std::map<uint32_t, std::pair<BoundPath, BoundPath>> *out,
                            std::optional<uint32_t> gid = std::nullopt);

// Makes the journal directory, mode 0711, owned by the caller, and for each
// launch 1 to `launches` an empty home (0700) and an empty verdict file
// (0600), owned by `uid` and `gid` (defaulting to `uid`), with their
// records: helper-home.<n> and guard-verdict.<n>, the home's record naming
// `uid`. Refuses a journal that already exists, and no launch at all; *out
// is filled only on success.
Verdict make_launch_bindings(const std::string &journal, uint32_t launches, uint32_t uid,
                             std::map<uint32_t, std::pair<BoundPath, BoundPath>> *out,
                             std::optional<uint32_t> gid = std::nullopt);
// The recorded verdict file opened for appending, never through a symbolic
// link and never created; -1 unless the descriptor is the recorded inode.
int open_bound_verdict(const BoundPath &verdict);

#ifdef BOOK2_LAB_DEV_RECORD_ALL
// Development only: one "TRACE <phase> <text>" line of the guard's record-all
// trace. An evidence object has no symbol of this name.
void book2lab_dev_trace(int fd, Phase phase, const std::string &text);
#endif

// How the guard treats one request. Capture requests are known only once a
// phase after discovery has been admitted.
enum class GuardClass {
    Unknown, // refused
    Read,    // no device state changes, or only the open file's: admitted, latched or not
    Listed,  // must match an unused effect listed for the current phase
    Buffer,  // counted inside its queue's buffer window
};
GuardClass guard_class(unsigned long request, bool phased);
// Every request the guard knows in some phase: the most a confined client may be let to send.
std::vector<unsigned long> guard_requests();

// The lab guard's decisions that need no libcamera type: the latch, the
// advisory label, the phase, the listed effects and the counted classes.
// Not thread-safe: the guard calls it under its own lock.
//
// Built with BOOK2_LAB_DEV_RECORD_ALL, a guard bound to a verdict file
// records instead of enforcing: an unlisted or reused effect, a request
// outside the tables or one it cannot read, a counted call outside its
// window and a phase out of order are written to that file as TRACE lines
// and admitted, and so is every listed effect and counted call. A changed
// graph or identity, a latch and an unbound descriptor are refused as ever,
// and a guard without a bound verdict file enforces as built for evidence.
class GuardCore {
public:
    // The graph, media set and identity recheck around each effect.
    using Recheck = std::function<Verdict()>;
    struct Counts {
        uint64_t buffer = 0;  // QUERYBUF, EXPBUF, QBUF and DQBUF inside a buffer window
        uint64_t control = 0; // streaming exposure and gain writes
        bool operator==(const Counts &) const = default;
    };
    static constexpr int kDescriptor = 3; // B03's verdict pipe

    // A reservation without helper bindings labels on descriptor, as B03.
    // With them the environment selects the bound verdict file; a file that
    // is missing, a link or not the recorded inode leaves the run unlabelled.
    GuardCore(std::optional<Reservation> reservation, const char *const *envp, int descriptor = kDescriptor);
    ~GuardCore();
    GuardCore(const GuardCore &) = delete;
    GuardCore &operator=(const GuardCore &) = delete;

    const std::optional<Reservation> &reservation() const { return reservation_; }
    const std::string &latch() const { return latched_; }
    Phase phase() const { return phase_; }
    const EffectLedger &ledger() const { return ledger_; }
    const Counts &counts() const { return counts_; }

    // Latches the first refusal or hold and labels it once; always -EPERM.
    int refuse(const std::string &reason, bool hold = false);
    Verdict environment(const char *const *envp, const std::vector<std::string> &config_paths) const;
    // Both graphs have been checked and kept: effects may follow.
    void discovered() { discovered_ = true; }
    // A request on a bound node; entity is null for a descriptor the guard did not open.
    int admit_request(const std::string *entity, unsigned long request, const void *arg, const Recheck &recheck);
    // A request on a media device; link builds the effect of a link setup.
    int admit_media_request(unsigned long request, const std::function<std::optional<Effect>()> &link,
                            const Recheck &recheck);
    // After the admitted call returned result (0 or a negative errno): the
    // recheck owed, and the windows a successful call opens.
    void settle(int result, const Recheck &recheck);
    // Enters the next phase; any other order is refused.
    int admit_phase(Phase next, const Recheck &recheck);
    // Labels the current phase once it has returned without a latch.
    int complete_phase(const Recheck &recheck);
    Verdict final_check(const Recheck &recheck);

private:
    int admit_effect(Effect effect, const Recheck &recheck);
    int admit_buffer(const std::string &entity, unsigned long request);
    bool streaming_control(const std::string &entity, const void *arg) const;
    void label(const std::string &text);
    void admit_label(Phase phase);
    // Whether this guard records instead of enforcing: never in an evidence build.
    bool tracing() const
    {
#ifdef BOOK2_LAB_DEV_RECORD_ALL
        return owned_;
#else
        return false;
#endif
    }
    void trace(const std::string &text) const;

    std::optional<Reservation> reservation_;
    EffectLedger ledger_;
    SettleSlot settle_;
    std::optional<Effect> pending_;
    std::string latched_;
    Phase phase_ = Phase::Discovery;
    bool discovered_ = false;
    bool helper_ = false;           // the reservation carries helper bindings
    std::optional<uint32_t> launch_; // the bound launch the environment selected
    int sink_ = -1;                 // where labels go; -1 writes none
    bool owned_ = false;            // sink_ is the bound verdict file, closed at the end
    bool latch_labelled_ = false;
    unsigned admits_labelled_ = 0;  // one bit per phase
    std::map<std::string, uint32_t> windows_; // queue entity to the memory of its open buffer window
    bool streaming_ = false;        // between the front CIO2 STREAMON and STREAMOFF
    Counts counts_;
};

// Worker-controlled text that the supervisor writes to the serial receipt.
std::string sanitize_report(std::string_view line);
std::string sanitize_verdict(std::string_view line);
// A record-all TRACE line without its word: `<phase> <text>`, printable, at most 200 bytes.
std::string sanitize_trace(std::string_view line);
std::string escape_log_line(std::string_view line);

// The simulated driver's effect log and open counts after one worker attempt.
struct ObserverRecords {
    std::vector<std::string> worker_effects; // worker records other than open, release and control
};
Verdict parse_observer(std::string_view open_counts, std::string_view log, int worker_tgid,
                       const std::vector<std::string> &grants, ObserverRecords *out);

enum class RgbOutcomeKind { Released, RefusedReleased, Hold };

struct RgbOutcome {
    RgbOutcomeKind kind = RgbOutcomeKind::Hold;
    std::string reason;
    bool operator==(const RgbOutcome &) const = default;
};

std::string format_rgb_outcome(const RgbOutcome &o);

// Trusted supervisor observations for one RGB launch plus the advisory guard label.
struct RgbEvidence {
    uint32_t launch = 1;
    bool launcher_exited_ok = false;
    int launcher_exit_code = -1;
    std::string helper_line;  // text after "HELPER "
    std::string launcher_fds; // text after "LAUNCHER_FDS "
    bool home_empty = false;
    bool verdict_same = false;
    int launcher_tgid = -1;
    std::vector<int> prior_launchers;
    uint64_t seq_after = 0; // 0 for launch 1; last reset sequence before launch 2
    std::string open_counts;
    std::string effects_log;
    std::string ports;
    std::vector<std::pair<unsigned, unsigned>> media_devices;
    bool media_devices_ok = false;
    bool nodes_unchanged = false;
    std::vector<Snapshot> live_graphs;
    bool live_graphs_ok = false;
    std::string guard_label; // advisory label for the receipt; never read by classify_rgb
};

// Expected simulated-driver and ImgU-model records for the listed effects of `phase`.
// Subscribe, Unsubscribe, CIO2 Reqbufs/StreamOn/StreamOff and immutable links have no record.
std::vector<std::string> rgb_phase_driver_records(const Reservation &r, Phase phase);

// The single non-supervisor, non-kernel, non-launcher tgid observed after seq_after, if unique.
std::optional<int> rgb_launch_helper_tgid(std::string_view effects_log, uint64_t seq_after, int launcher_tgid,
                                          const std::vector<int> &prior_launchers);

// Classify one RGB launch from trusted kernel/model/supervisor records alone.
RgbOutcome classify_rgb(const Reservation &r, const RgbEvidence &e);

} // namespace book2lab

#endif
