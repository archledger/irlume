// SPDX-License-Identifier: GPL-3.0-or-later
// Guest-only capture client of the Book 2 lab's stream cases, run as
// `/lab/stream-worker <case>`. The trusted supervisor starts it with fd 4
// (control pipe) and fd 5 (report pipe) and grants it the case's routes,
// whose nodes it names in the environment. It writes READY, waits for go,
// may ask the supervisor to arm a fault, and reports one line: `OK
// <key=value> ...` or `FAIL <step> <errno>`. The report is an event the host
// compares exactly; every stop is judged from the driver's records. It reads
// two words of each synthetic frame and reports no pixel bytes.
#include <linux/audit.h>
#include <linux/filter.h>
#include <linux/media.h>
#include <linux/seccomp.h>
#include <linux/v4l2-subdev.h>
#include <linux/videodev2.h>

#include <cerrno>
#include <cstddef>
#include <cstdint>
#include <cstdlib>
#include <cstring>
#include <set>
#include <string>
#include <vector>

#include <fcntl.h>
#include <poll.h>
#include <sys/ioctl.h>
#include <sys/mman.h>
#include <sys/prctl.h>
#include <sys/syscall.h>
#include <time.h>
#include <unistd.h>

namespace {

constexpr int kControlFd = 4;
constexpr int kReportFd = 5;
constexpr unsigned kWidth = 640, kHeight = 480, kBytesPerLine = 832, kSizeImage = 399360;
constexpr int kVblank = 3000;
constexpr unsigned kBuffers = 4;
constexpr long kDequeueMs = 10000;
constexpr uint64_t kLow = 0xffffffffffULL;

struct Failure {
    std::string step;
    int err;
};

[[noreturn]] void failed(const std::string &step, int err)
{
    throw Failure {step, err};
}

bool report(const std::string &line)
{
    std::string text = line + "\n";
    return write(kReportFd, text.data(), text.size()) == static_cast<ssize_t>(text.size());
}

bool wait_for(const std::string &word)
{
    std::string line;
    char c;
    while (line.size() < 32) {
        ssize_t n = read(kControlFd, &c, 1);
        if (n != 1)
            return false;
        if (c == '\n')
            return line == word;
        line += c;
    }
    return false;
}

// A request to the supervisor, answered by one word.
void ask(const std::string &request, const std::string &answer)
{
    if (!report(request) || !wait_for(answer))
        failed("request", EPROTO);
}

// Second seccomp stage: any exec kills the worker. The first stage, installed
// by the supervisor before exec, already kills process creation and admits
// only the stream requests.
int forbid_exec()
{
    sock_filter filter[] = {
        BPF_STMT(BPF_LD | BPF_W | BPF_ABS, offsetof(seccomp_data, arch)),
        BPF_JUMP(BPF_JMP | BPF_JEQ | BPF_K, AUDIT_ARCH_X86_64, 1, 0),
        BPF_STMT(BPF_RET | BPF_K, SECCOMP_RET_KILL_PROCESS),
        BPF_STMT(BPF_LD | BPF_W | BPF_ABS, offsetof(seccomp_data, nr)),
        BPF_JUMP(BPF_JMP | BPF_JEQ | BPF_K, __NR_execve, 2, 0),
        BPF_JUMP(BPF_JMP | BPF_JEQ | BPF_K, __NR_execveat, 1, 0),
        BPF_STMT(BPF_RET | BPF_K, SECCOMP_RET_ALLOW),
        BPF_STMT(BPF_RET | BPF_K, SECCOMP_RET_KILL_PROCESS),
    };
    sock_fprog prog = {static_cast<unsigned short>(sizeof(filter) / sizeof(filter[0])), filter};
    return prctl(PR_SET_SECCOMP, SECCOMP_MODE_FILTER, &prog);
}

long now_ms()
{
    timespec ts {};
    clock_gettime(CLOCK_MONOTONIC, &ts);
    return ts.tv_sec * 1000L + ts.tv_nsec / 1000000L;
}

int xioctl(int fd, unsigned long request, void *arg)
{
    int r;
    do
        r = ioctl(fd, request, arg);
    while (r < 0 && errno == EINTR);
    return r;
}

void must(int fd, unsigned long request, void *arg, const char *step)
{
    if (xioctl(fd, request, arg) < 0)
        failed(step, errno);
}

int open_node(const char *variable, int flags = 0)
{
    const char *path = std::getenv(variable);
    if (!path)
        failed("route", ENOENT);
    int fd = open(path, O_RDWR | O_CLOEXEC | flags);
    if (fd < 0)
        failed("open", errno);
    return fd;
}

// The IR route: the CIO2 media device, ov7251 4-0060, ipu3-csi2 1 and ipu3-cio2 1.
struct Route {
    int media = -1, sensor = -1, receiver = -1, video = -1;
    std::vector<const uint8_t *> maps;
    std::vector<size_t> lengths;
};

Route open_ir()
{
    Route r;
    r.media = open_node("LAB_MEDIA");
    r.sensor = open_node("LAB_IR_SENSOR");
    // Non-blocking: DQEVENT returns ENOENT when no event is pending, and the worker waits only in poll.
    r.receiver = open_node("LAB_IR_RECEIVER", O_NONBLOCK);
    r.video = open_node("LAB_IR_VIDEO", O_NONBLOCK);
    return r;
}

void reqbufs(const Route &r, unsigned count)
{
    v4l2_requestbuffers rb {};
    rb.count = count;
    rb.type = V4L2_BUF_TYPE_VIDEO_CAPTURE_MPLANE;
    rb.memory = V4L2_MEMORY_MMAP;
    must(r.video, VIDIOC_REQBUFS, &rb, "reqbufs");
    if (rb.count != count)
        failed("reqbufs", ENOMEM);
}

// Enables the one data link from SOURCE to SINK.
void enable_link(const Route &r, const char *source, const char *sink)
{
    media_v2_topology t {};
    must(r.media, MEDIA_IOC_G_TOPOLOGY, &t, "topology");
    std::vector<media_v2_entity> entities(t.num_entities);
    std::vector<media_v2_pad> pads(t.num_pads);
    std::vector<media_v2_link> links(t.num_links);
    t.ptr_entities = reinterpret_cast<uintptr_t>(entities.data());
    t.ptr_pads = reinterpret_cast<uintptr_t>(pads.data());
    t.ptr_links = reinterpret_cast<uintptr_t>(links.data());
    t.ptr_interfaces = 0;
    must(r.media, MEDIA_IOC_G_TOPOLOGY, &t, "topology");
    auto entity = [&](const char *name) -> uint32_t {
        for (const auto &e : entities)
            if (!std::strncmp(e.name, name, sizeof(e.name)))
                return e.id;
        failed("topology", ENOENT);
    };
    auto pad = [&](uint32_t id) -> const media_v2_pad * {
        for (const auto &p : pads)
            if (p.id == id)
                return &p;
        return nullptr;
    };
    const uint32_t src = entity(source), dst = entity(sink);
    for (const auto &l : links) {
        const media_v2_pad *a = pad(l.source_id), *b = pad(l.sink_id);
        if ((l.flags & MEDIA_LNK_FL_LINK_TYPE) != MEDIA_LNK_FL_DATA_LINK || !a || !b || a->entity_id != src ||
            b->entity_id != dst)
            continue;
        media_link_desc desc {};
        desc.source.entity = src;
        desc.source.index = static_cast<uint16_t>(a->index);
        desc.source.flags = MEDIA_PAD_FL_SOURCE;
        desc.sink.entity = dst;
        desc.sink.index = static_cast<uint16_t>(b->index);
        desc.sink.flags = MEDIA_PAD_FL_SINK;
        desc.flags = MEDIA_LNK_FL_ENABLED;
        must(r.media, MEDIA_IOC_SETUP_LINK, &desc, "link");
        return;
    }
    failed("link", ENOENT);
}

// The IR setup: REQBUFS 0; enable the link; sensor format Y10_1X10 640x480 and the receiver's sink
// format; VBLANK 3000; video format IPU3_Y10; REQBUFS 4; four buffers queued; FRAME_SYNC subscribed
// on the receiver; then STREAMON.
void ir_setup(Route &r)
{
    reqbufs(r, 0);
    enable_link(r, "ov7251 4-0060", "ipu3-csi2 1");
    v4l2_subdev_format f {};
    f.which = V4L2_SUBDEV_FORMAT_ACTIVE;
    f.pad = 0;
    f.format.code = MEDIA_BUS_FMT_Y10_1X10;
    f.format.width = kWidth;
    f.format.height = kHeight;
    f.format.field = V4L2_FIELD_NONE;
    must(r.sensor, VIDIOC_SUBDEV_S_FMT, &f, "sensor-fmt");
    if (f.format.code != MEDIA_BUS_FMT_Y10_1X10 || f.format.width != kWidth || f.format.height != kHeight)
        failed("sensor-fmt", EINVAL);
    v4l2_subdev_format sink = f;
    sink.pad = 0;
    must(r.receiver, VIDIOC_SUBDEV_S_FMT, &sink, "receiver-fmt");
    // The sensor's active format reset VBLANK to its default, so the period is set after it.
    v4l2_control vblank {V4L2_CID_VBLANK, kVblank};
    must(r.sensor, VIDIOC_S_CTRL, &vblank, "vblank");
    v4l2_format vf {};
    vf.type = V4L2_BUF_TYPE_VIDEO_CAPTURE_MPLANE;
    vf.fmt.pix_mp.width = kWidth;
    vf.fmt.pix_mp.height = kHeight;
    vf.fmt.pix_mp.pixelformat = V4L2_PIX_FMT_IPU3_Y10;
    vf.fmt.pix_mp.field = V4L2_FIELD_NONE;
    vf.fmt.pix_mp.num_planes = 1;
    must(r.video, VIDIOC_S_FMT, &vf, "video-fmt");
    if (vf.fmt.pix_mp.plane_fmt[0].bytesperline != kBytesPerLine || vf.fmt.pix_mp.plane_fmt[0].sizeimage != kSizeImage)
        failed("video-fmt", EINVAL);
    reqbufs(r, kBuffers);
    for (unsigned i = 0; i < kBuffers; i++) {
        v4l2_plane plane {};
        v4l2_buffer b {};
        b.type = V4L2_BUF_TYPE_VIDEO_CAPTURE_MPLANE;
        b.memory = V4L2_MEMORY_MMAP;
        b.index = i;
        b.m.planes = &plane;
        b.length = 1;
        must(r.video, VIDIOC_QUERYBUF, &b, "querybuf");
        void *map = mmap(nullptr, plane.length, PROT_READ, MAP_SHARED, r.video, plane.m.mem_offset);
        if (map == MAP_FAILED)
            failed("mmap", errno);
        r.maps.push_back(static_cast<const uint8_t *>(map));
        r.lengths.push_back(plane.length);
        must(r.video, VIDIOC_QBUF, &b, "qbuf");
    }
    v4l2_event_subscription sub {};
    sub.type = V4L2_EVENT_FRAME_SYNC;
    sub.id = 0;
    must(r.receiver, VIDIOC_SUBSCRIBE_EVENT, &sub, "subscribe");
    int type = V4L2_BUF_TYPE_VIDEO_CAPTURE_MPLANE;
    must(r.video, VIDIOC_STREAMON, &type, "streamon");
}

// What the frames and events showed: sequences, sizes, words and FRAME_SYNC sequences up to LAST,
// the case's last frame; a later event, which a delayed worker may read, is ignored.
struct Capture {
    explicit Capture(unsigned last_sync) : last(last_sync) {}
    unsigned last;
    std::vector<unsigned> seq;
    std::set<unsigned> sync, bytes;
    bool words = true;
};

uint64_t word(const uint8_t *frame, size_t offset)
{
    uint64_t w = 0;
    for (unsigned i = 0; i < 8; i++)
        w |= static_cast<uint64_t>(frame[offset + i]) << (8 * i);
    return w;
}

// Each event is dequeued as it arrives: FRAME_SYNC keeps one event per subscriber.
void drain_events(const Route &r, Capture &c)
{
    for (;;) {
        v4l2_event ev {};
        if (xioctl(r.receiver, VIDIOC_DQEVENT, &ev) < 0) {
            if (errno == ENOENT)
                return;
            failed("dqevent", errno);
        }
        if (ev.type == V4L2_EVENT_FRAME_SYNC && ev.u.frame_sync.frame_sequence <= c.last)
            c.sync.insert(ev.u.frame_sync.frame_sequence);
    }
}

// Polls the video node with the receiver for up to 10 s and checks the frame it dequeues:
// its sequence, size, ERROR flag and its first and last words, which name the frame number.
// Returns 0, or ETIMEDOUT when no frame came.
int dequeue(const Route &r, Capture &c)
{
    const long deadline = now_ms() + kDequeueMs;
    for (;;) {
        const long left = deadline - now_ms();
        if (left <= 0)
            return ETIMEDOUT;
        pollfd fds[2] = {{r.video, POLLIN, 0}, {r.receiver, POLLPRI, 0}};
        const int ready = poll(fds, 2, static_cast<int>(left));
        if (ready < 0 && errno == EINTR)
            continue;
        if (ready < 0)
            failed("poll", errno);
        if (ready == 0)
            return ETIMEDOUT;
        if (fds[1].revents & POLLPRI)
            drain_events(r, c);
        if (fds[0].revents & POLLERR)
            failed("poll", EIO);
        if (!(fds[0].revents & POLLIN))
            continue;
        v4l2_plane plane {};
        v4l2_buffer b {};
        b.type = V4L2_BUF_TYPE_VIDEO_CAPTURE_MPLANE;
        b.memory = V4L2_MEMORY_MMAP;
        b.m.planes = &plane;
        b.length = 1;
        if (xioctl(r.video, VIDIOC_DQBUF, &b) < 0) {
            if (errno == EAGAIN)
                continue;
            failed("dqbuf", errno);
        }
        if (b.index >= r.maps.size())
            failed("dqbuf", EINVAL);
        c.seq.push_back(b.sequence);
        c.bytes.insert(plane.bytesused);
        const uint8_t *frame = r.maps[b.index];
        const size_t used = plane.bytesused;
        if ((b.flags & V4L2_BUF_FLAG_ERROR) || used < 8 || used > r.lengths[b.index] || used % 8) {
            c.words = false;
        } else {
            const uint64_t s = word(frame, 0) >> 40, last = (used - 8) / 8;
            c.words = c.words && s == b.sequence && (word(frame, 0) & kLow) == 0 &&
                      word(frame, used - 8) == (s << 40 | ((last * 0x9e3779b97f4a7c15ULL) & kLow));
        }
        drain_events(r, c);
        return 0;
    }
}

int streamoff(const Route &r)
{
    int type = V4L2_BUF_TYPE_VIDEO_CAPTURE_MPLANE;
    return xioctl(r.video, VIDIOC_STREAMOFF, &type) == 0 ? 0 : errno;
}

std::string join(const std::vector<unsigned> &values)
{
    std::string out;
    for (unsigned v : values)
        out += (out.empty() ? "" : ",") + std::to_string(v);
    return out.empty() ? "none" : out;
}

// "0-<n>" when an event was read for every sequence 0 to n; later and duplicate events are ignored.
std::string sync_range(const std::set<unsigned> &sync)
{
    unsigned n = 0;
    while (sync.count(n))
        n++;
    return n ? "0-" + std::to_string(n - 1) : "none";
}

std::string summary(const Capture &c)
{
    const std::string bytes = c.bytes.size() == 1 ? std::to_string(*c.bytes.begin()) : c.bytes.empty() ? "none" : "mixed";
    return "OK frames=" + std::to_string(c.seq.size()) + " seq=" + join(c.seq) + " sync=" + sync_range(c.sync) +
           " bytes=" + bytes + " words=" + (c.words && !c.seq.empty() ? "ok" : "bad");
}

// The IR setup; four dequeues with poll; every FRAME_SYNC event read; STREAMOFF.
std::string stream_ir()
{
    Route r = open_ir();
    ir_setup(r);
    Capture c(5);
    for (unsigned i = 0; i < kBuffers; i++)
        if (int e = dequeue(r, c))
            failed("dqbuf", e);
    drain_events(r, c);
    return summary(c) + " streamoff=" + std::to_string(streamoff(r));
}

// dma-empty-entry 4, then the IR setup; two dequeues; the third times out.
std::string empty_entry()
{
    ask("arm dma-empty-entry 4", "armed");
    Route r = open_ir();
    ir_setup(r);
    Capture c(4);
    for (unsigned i = 0; i < 2; i++)
        if (int e = dequeue(r, c))
            failed("dqbuf", e);
    const int third = dequeue(r, c);
    drain_events(r, c);
    return summary(c) + " dqbuf=" + std::to_string(third) + " streamoff=" + std::to_string(streamoff(r));
}

} // namespace

int main(int argc, char **argv)
{
    if (forbid_exec() != 0)
        return 2;
    if (argc != 2 || !report("READY") || !wait_for("go"))
        return 3;
    const std::string name = argv[1];
    std::string line;
    try {
        if (name == "stream-ir")
            line = stream_ir();
        else if (name == "empty-entry")
            line = empty_entry();
        else
            failed("case", EINVAL);
    } catch (const Failure &f) {
        line = "FAIL " + f.step + " " + std::to_string(f.err);
    }
    if (!report(line))
        return 4;
    return wait_for("release") ? 0 : 5;
}
