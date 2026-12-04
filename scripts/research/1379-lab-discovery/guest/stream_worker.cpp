// SPDX-License-Identifier: GPL-3.0-or-later
// Guest-only capture client of the Book 2 lab's stream cases, run as
// `/lab/stream-worker <case>`. The trusted supervisor starts it with fd 4
// (control pipe) and fd 5 (report pipe) and grants it the case's routes,
// whose nodes it names in the environment. It writes READY, waits for go,
// may ask the supervisor to arm a fault or to engage or release the modeled
// cutoff, and reports one line: `OK
// <key=value> ...` or `FAIL <step> <errno>`. The report is an event the host
// compares exactly; every stop is judged from the driver's records. It reads
// two words of each synthetic frame and reports no pixel bytes, only frame
// numbers.
#include <linux/audit.h>
#include <linux/filter.h>
#include <linux/media.h>
#include <linux/seccomp.h>
#include <linux/v4l2-subdev.h>
#include <linux/videodev2.h>

#include <cerrno>
#include <cstddef>
#include <cstdint>
#include <cstdio>
#include <cstdlib>
#include <cstring>
#include <set>
#include <string>
#include <utility>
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

// A route: the CIO2 media device, a sensor, its receiver and the receiver's video node, named
// by LAB_MEDIA and LAB_<route>_SENSOR, _RECEIVER and _VIDEO.
struct Route {
    int media = -1, sensor = -1, receiver = -1, video = -1;
    std::vector<const uint8_t *> maps;
    std::vector<size_t> lengths;
};

Route open_route(const std::string &name)
{
    Route r;
    r.media = open_node("LAB_MEDIA");
    r.sensor = open_node(("LAB_" + name + "_SENSOR").c_str());
    // Non-blocking: DQEVENT returns ENOENT when no event is pending, and the worker waits only in poll.
    r.receiver = open_node(("LAB_" + name + "_RECEIVER").c_str(), O_NONBLOCK);
    r.video = open_node(("LAB_" + name + "_VIDEO").c_str(), O_NONBLOCK);
    return r;
}

// The IR route: ov7251 4-0060, ipu3-csi2 1 and ipu3-cio2 1. The front route: ov5693 2-0036,
// the receiver its link names and that receiver's video node.
Route open_ir()
{
    return open_route("IR");
}

Route open_front()
{
    return open_route("FRONT");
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

// Enables the one data link from SOURCE to SINK on MEDIA, or from SOURCE to any sink when SINK is null.
void enable_data_link(int media, const char *source, const char *sink)
{
    media_v2_topology t {};
    must(media, MEDIA_IOC_G_TOPOLOGY, &t, "topology");
    std::vector<media_v2_entity> entities(t.num_entities);
    std::vector<media_v2_pad> pads(t.num_pads);
    std::vector<media_v2_link> links(t.num_links);
    t.ptr_entities = reinterpret_cast<uintptr_t>(entities.data());
    t.ptr_pads = reinterpret_cast<uintptr_t>(pads.data());
    t.ptr_links = reinterpret_cast<uintptr_t>(links.data());
    t.ptr_interfaces = 0;
    must(media, MEDIA_IOC_G_TOPOLOGY, &t, "topology");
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
    const uint32_t src = entity(source), dst = sink ? entity(sink) : 0;
    for (const auto &l : links) {
        const media_v2_pad *a = pad(l.source_id), *b = pad(l.sink_id);
        if ((l.flags & MEDIA_LNK_FL_LINK_TYPE) != MEDIA_LNK_FL_DATA_LINK || !a || !b || a->entity_id != src ||
            (sink && b->entity_id != dst))
            continue;
        media_link_desc desc {};
        desc.source.entity = src;
        desc.source.index = static_cast<uint16_t>(a->index);
        desc.source.flags = MEDIA_PAD_FL_SOURCE;
        desc.sink.entity = b->entity_id;
        desc.sink.index = static_cast<uint16_t>(b->index);
        desc.sink.flags = MEDIA_PAD_FL_SINK;
        desc.flags = MEDIA_LNK_FL_ENABLED;
        must(media, MEDIA_IOC_SETUP_LINK, &desc, "link");
        return;
    }
    failed("link", ENOENT);
}

// Enables the one data link from SOURCE, the sensor, to its receiver.
void enable_link(const Route &r, const char *source)
{
    enable_data_link(r.media, source, nullptr);
}

// A stream's formats: the sensor's, which the receiver's sink takes, its VBLANK, and the video
// format the driver must answer with BYTESPERLINE and SIZEIMAGE.
struct Setup {
    const char *sensor;
    uint32_t code;
    unsigned width, height;
    int vblank; // negative: the control's maximum
    uint32_t pixelformat;
    unsigned bytesperline, sizeimage;
};

// VBLANK 3000: a period of 55.7 ms.
constexpr Setup kIr {"ov7251 4-0060", MEDIA_BUS_FMT_Y10_1X10, 640, 480, 3000, V4L2_PIX_FMT_IPU3_Y10, 832, 399360};
// VBLANK at its maximum: a period of about 1.05 s for a 6469632-byte frame.
constexpr Setup kFront {"ov5693 2-0036", MEDIA_BUS_FMT_SBGGR10_1X10, 2592, 1944, -1, V4L2_PIX_FMT_IPU3_SBGGR10,
                        3328, 6469632};

// The receiver's sink takes FORMAT; the receiver propagates it to its source.
void receiver_format(const Route &r, const v4l2_subdev_format &format)
{
    v4l2_subdev_format sink = format;
    sink.which = V4L2_SUBDEV_FORMAT_ACTIVE;
    sink.pad = 0;
    must(r.receiver, VIDIOC_SUBDEV_S_FMT, &sink, "receiver-fmt");
}

v4l2_subdev_format bus_format(uint32_t code, unsigned width, unsigned height)
{
    v4l2_subdev_format f {};
    f.which = V4L2_SUBDEV_FORMAT_ACTIVE;
    f.pad = 0;
    f.format.code = code;
    f.format.width = width;
    f.format.height = height;
    f.format.field = V4L2_FIELD_NONE;
    return f;
}

// Sets the video format and checks the driver's bytes per line and image size.
void video_format(const Route &r, uint32_t pixelformat, unsigned width, unsigned height, unsigned bytesperline,
                  unsigned sizeimage)
{
    v4l2_format vf {};
    vf.type = V4L2_BUF_TYPE_VIDEO_CAPTURE_MPLANE;
    vf.fmt.pix_mp.width = width;
    vf.fmt.pix_mp.height = height;
    vf.fmt.pix_mp.pixelformat = pixelformat;
    vf.fmt.pix_mp.field = V4L2_FIELD_NONE;
    vf.fmt.pix_mp.num_planes = 1;
    must(r.video, VIDIOC_S_FMT, &vf, "video-fmt");
    if (vf.fmt.pix_mp.plane_fmt[0].bytesperline != bytesperline || vf.fmt.pix_mp.plane_fmt[0].sizeimage != sizeimage)
        failed("video-fmt", EINVAL);
}

// REQBUFS COUNT and every buffer mapped for reading and queued.
void queue_buffers(Route &r, unsigned count)
{
    reqbufs(r, count);
    for (unsigned i = 0; i < count; i++) {
        v4l2_plane plane {};
        v4l2_buffer b {};
        b.type = V4L2_BUF_TYPE_VIDEO_CAPTURE_MPLANE;
        b.memory = V4L2_MEMORY_MMAP;
        b.index = i;
        b.m.planes = &plane;
        b.length = 1;
        must(r.video, VIDIOC_QUERYBUF, &b, "querybuf");
        void *p = mmap(nullptr, plane.length, PROT_READ, MAP_SHARED, r.video, plane.m.mem_offset);
        if (p == MAP_FAILED)
            failed("mmap", errno);
        r.maps.push_back(static_cast<const uint8_t *>(p));
        r.lengths.push_back(plane.length);
        must(r.video, VIDIOC_QBUF, &b, "qbuf");
    }
}

// STREAMON: 0, or the errno of a refused start.
int streamon(const Route &r)
{
    int type = V4L2_BUF_TYPE_VIDEO_CAPTURE_MPLANE;
    return xioctl(r.video, VIDIOC_STREAMON, &type) == 0 ? 0 : errno;
}

// Unmaps the buffers of a stream before the next stream's REQBUFS 0 frees them, so the next
// stream's maps are indexed by its own buffers.
void unmap(Route &r)
{
    for (size_t i = 0; i < r.maps.size(); i++)
        if (munmap(const_cast<uint8_t *>(r.maps[i]), r.lengths[i]) != 0)
            failed("munmap", errno);
    r.maps.clear();
    r.lengths.clear();
}

// A stream's setup up to STREAMON: REQBUFS 0; enable the sensor's link; the sensor format and the
// receiver's sink format; VBLANK; the video format; REQBUFS 4; four buffers queued; FRAME_SYNC
// subscribed on the receiver. The sensor's active format reset VBLANK to its default, so VBLANK is
// set after it.
void prepare(Route &r, const Setup &s)
{
    unmap(r);
    reqbufs(r, 0);
    enable_link(r, s.sensor);
    v4l2_subdev_format f = bus_format(s.code, s.width, s.height);
    must(r.sensor, VIDIOC_SUBDEV_S_FMT, &f, "sensor-fmt");
    if (f.format.code != s.code || f.format.width != s.width || f.format.height != s.height)
        failed("sensor-fmt", EINVAL);
    receiver_format(r, f);
    int vblank = s.vblank;
    if (vblank < 0) {
        v4l2_query_ext_ctrl q {};
        q.id = V4L2_CID_VBLANK;
        must(r.sensor, VIDIOC_QUERY_EXT_CTRL, &q, "vblank");
        vblank = static_cast<int>(q.maximum);
    }
    v4l2_control control {V4L2_CID_VBLANK, vblank};
    must(r.sensor, VIDIOC_S_CTRL, &control, "vblank");
    video_format(r, s.pixelformat, s.width, s.height, s.bytesperline, s.sizeimage);
    queue_buffers(r, kBuffers);
    v4l2_event_subscription sub {};
    sub.type = V4L2_EVENT_FRAME_SYNC;
    sub.id = 0;
    must(r.receiver, VIDIOC_SUBSCRIBE_EVENT, &sub, "subscribe");
}

// A stream's setup, then STREAMON.
void setup(Route &r, const Setup &s)
{
    prepare(r, s);
    if (int e = streamon(r))
        failed("streamon", e);
}

// The IR setup of the stream cases.
void ir_setup(Route &r)
{
    setup(r, kIr);
}

// What the frames and events showed: sequences, buffer indices, sizes, words and FRAME_SYNC
// sequences up to LAST, the case's last frame; a later event, which a delayed worker may read, is
// ignored except that LATER notes it. For the frame faults: each frame's kernel sequence with the
// frame number in its first word, the sequences whose last word the DMA did not write, and whether
// every frame was whole but for that (no ERROR flag, a size of whole words, a first word that
// names a frame).
struct Capture {
    explicit Capture(unsigned last_sync) : last(last_sync) {}
    unsigned last;
    std::vector<unsigned> seq, index;
    std::set<unsigned> sync, bytes;
    bool words = true;
    std::vector<std::pair<unsigned, unsigned>> pairs;
    std::vector<unsigned> shorts;
    bool framed = true;
    bool later = false;
};

uint64_t word(const uint8_t *frame, size_t offset)
{
    uint64_t w = 0;
    for (unsigned i = 0; i < 8; i++)
        w |= static_cast<uint64_t>(frame[offset + i]) << (8 * i);
    return w;
}

// Whether every word of the USED bytes of FRAME is frame S's: S in the top bits, and the word's
// index times 0x9e3779b97f4a7c15 in the low 40, as the DMA model writes them.
bool whole_words(const uint8_t *frame, size_t used, uint64_t s)
{
    if (used < 8 || used % 8)
        return false;
    for (size_t i = 0; i < used / 8; i++)
        if (word(frame, 8 * i) != (s << 40 | ((i * 0x9e3779b97f4a7c15ULL) & kLow)))
            return false;
    return true;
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
        else if (ev.type == V4L2_EVENT_FRAME_SYNC)
            c.later = true;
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
        c.index.push_back(b.index);
        c.bytes.insert(plane.bytesused);
        const uint8_t *frame = r.maps[b.index];
        const size_t used = plane.bytesused;
        if ((b.flags & V4L2_BUF_FLAG_ERROR) || used < 8 || used > r.lengths[b.index] || used % 8) {
            c.words = false;
            c.framed = false;
        } else {
            const uint64_t s = word(frame, 0) >> 40, last = (used - 8) / 8;
            const bool tail = word(frame, used - 8) == (s << 40 | ((last * 0x9e3779b97f4a7c15ULL) & kLow));
            // words= covers every word; the first and last words alone still tell a short frame.
            c.words = c.words && s == b.sequence && whole_words(frame, used, s);
            c.framed = c.framed && (word(frame, 0) & kLow) == 0;
            c.pairs.emplace_back(b.sequence, static_cast<unsigned>(s));
            if (!tail)
                c.shorts.push_back(b.sequence);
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

// "<sequence>:<frame number>" for each frame, in the order dequeued.
std::string pairs(const Capture &c)
{
    std::string out;
    for (const auto &[seq, s] : c.pairs)
        out += (out.empty() ? "" : ",") + std::to_string(seq) + ":" + std::to_string(s);
    return out.empty() ? "none" : out;
}

// Every frame complete but for an unwritten tail, at the format's size: the driver keeps bytesused
// at the payload whatever the DMA wrote, reading the bytes received (ipu3-cio2.c:578) only to compare
// them with the payload and warn (:589-592), so a short frame shows only in its words.
void whole_frames(const Capture &c)
{
    if (!c.framed || c.pairs.size() != c.seq.size() || c.bytes != std::set<unsigned> {kIr.sizeimage})
        failed("frame", EINVAL);
}

std::string bytes_of(const Capture &c)
{
    return c.bytes.size() == 1 ? std::to_string(*c.bytes.begin()) : c.bytes.empty() ? "none" : "mixed";
}

std::string summary(const Capture &c)
{
    return "OK frames=" + std::to_string(c.seq.size()) + " seq=" + join(c.seq) + " sync=" + sync_range(c.sync) +
           " bytes=" + bytes_of(c) + " words=" + (c.words && !c.seq.empty() ? "ok" : "bad");
}

// The summary's fields in one: <frames>:<sequences>:<FRAME_SYNC sequences>:<bytes>:<words>.
std::string brief(const Capture &c)
{
    return std::to_string(c.seq.size()) + ":" + join(c.seq) + ":" + sync_range(c.sync) + ":" + bytes_of(c) + ":" +
           (c.words && !c.seq.empty() ? "ok" : "bad");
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

// The front setup, SBGGR10_1X10 2592x1944 with VBLANK at its maximum; otherwise as stream-ir.
std::string stream_front()
{
    Route r = open_front();
    setup(r, kFront);
    Capture c(5);
    for (unsigned i = 0; i < kBuffers; i++)
        if (int e = dequeue(r, c))
            failed("dqbuf", e);
    drain_events(r, c);
    return summary(c) + " streamoff=" + std::to_string(streamoff(r));
}

// One TRY_FMT call on the video node.
v4l2_pix_format_mplane try_format(const Route &r, uint32_t pixelformat, unsigned width, unsigned height,
                                  unsigned planes = 1, uint32_t field = V4L2_FIELD_NONE)
{
    v4l2_format vf {};
    vf.type = V4L2_BUF_TYPE_VIDEO_CAPTURE_MPLANE;
    vf.fmt.pix_mp.width = width;
    vf.fmt.pix_mp.height = height;
    vf.fmt.pix_mp.pixelformat = pixelformat;
    vf.fmt.pix_mp.field = field;
    vf.fmt.pix_mp.colorspace = V4L2_COLORSPACE_SRGB;
    vf.fmt.pix_mp.num_planes = static_cast<uint8_t>(planes);
    must(r.video, VIDIOC_TRY_FMT, &vf, "try-fmt");
    return vf.fmt.pix_mp;
}

std::string size_of(const v4l2_pix_format_mplane &f)
{
    return std::to_string(f.width) + "x" + std::to_string(f.height) + "/" +
           std::to_string(f.plane_fmt[0].bytesperline) + "/" + std::to_string(f.plane_fmt[0].sizeimage);
}

// Six TRY_FMT calls, the pinned try_fmt rules: an unknown FourCC, IPU3_Y10 at 5000x4000, 641x481
// and 0x0, a request with two planes and one with another field.
std::string try_fmt()
{
    Route r = open_ir();
    const v4l2_pix_format_mplane unknown = try_format(r, V4L2_PIX_FMT_YUYV, 640, 480);
    const v4l2_pix_format_mplane large = try_format(r, V4L2_PIX_FMT_IPU3_Y10, 5000, 4000);
    const v4l2_pix_format_mplane odd = try_format(r, V4L2_PIX_FMT_IPU3_Y10, 641, 481);
    const v4l2_pix_format_mplane zero = try_format(r, V4L2_PIX_FMT_IPU3_Y10, 0, 0);
    const v4l2_pix_format_mplane planes = try_format(r, V4L2_PIX_FMT_IPU3_Y10, 640, 480, 2);
    const v4l2_pix_format_mplane field = try_format(r, V4L2_PIX_FMT_IPU3_Y10, 640, 480, 1, V4L2_FIELD_INTERLACED);
    char fourcc[16];
    std::snprintf(fourcc, sizeof(fourcc), "0x%08x", unknown.pixelformat);
    return std::string("OK unknown=") + fourcc + "/" + size_of(unknown) + " large=" + size_of(large) +
           " odd=" + size_of(odd) + " zero=" + size_of(zero) + " planes=" + std::to_string(planes.num_planes) +
           " field=" + std::to_string(field.field) + " colorspace=" + std::to_string(field.colorspace);
}

// One start from REQBUFS 0 with one buffer queued: 0, or the errno of the refusal. REQBUFS 1
// allocates at least min_queued_buffers + 1, two (videobuf2-core.c:920, 2638-2639); only the
// first is queued, which the driver's min_queued_buffers of 1 allows to start (ipu3-cio2.c:1567).
// A start that is not refused is stopped again, so the next start begins from a stopped queue.
int one_start(Route &r)
{
    reqbufs(r, 0);
    v4l2_requestbuffers rb {};
    rb.count = 1;
    rb.type = V4L2_BUF_TYPE_VIDEO_CAPTURE_MPLANE;
    rb.memory = V4L2_MEMORY_MMAP;
    must(r.video, VIDIOC_REQBUFS, &rb, "reqbufs");
    if (rb.count < 1)
        failed("reqbufs", ENOMEM);
    v4l2_plane plane {};
    v4l2_buffer b {};
    b.type = V4L2_BUF_TYPE_VIDEO_CAPTURE_MPLANE;
    b.memory = V4L2_MEMORY_MMAP;
    b.index = 0;
    b.m.planes = &plane;
    b.length = 1;
    must(r.video, VIDIOC_QBUF, &b, "qbuf");
    const int e = streamon(r);
    if (!e)
        if (int stop = streamoff(r))
            failed("streamoff", stop);
    return e;
}

// Four refused starts, then the IR setup: link disabled; receiver at its default with the video
// format at the receiver's default; receiver sink at the sensor's format with video 1296x972;
// receiver sink SBGGR10 with both sizes 640x480 and video IPU3_Y10.
std::string link_validate()
{
    Route r = open_ir();
    const int disabled = one_start(r);
    enable_link(r, kIr.sensor);
    video_format(r, V4L2_PIX_FMT_IPU3_SGRBG10, 1936, 1096, 2496, 2735616);
    const int receiver_default = one_start(r);
    v4l2_subdev_format sensor {};
    sensor.which = V4L2_SUBDEV_FORMAT_ACTIVE;
    sensor.pad = 0;
    must(r.sensor, VIDIOC_SUBDEV_G_FMT, &sensor, "sensor-fmt");
    receiver_format(r, sensor);
    video_format(r, V4L2_PIX_FMT_IPU3_Y10, 1296, 972, 1664, 1617408);
    const int size = one_start(r);
    receiver_format(r, bus_format(MEDIA_BUS_FMT_SBGGR10_1X10, 640, 480));
    video_format(r, V4L2_PIX_FMT_IPU3_Y10, 640, 480, 832, 399360);
    const int code = one_start(r);
    prepare(r, kIr);
    const int started = streamon(r);
    const std::string starts = "OK disabled=" + std::to_string(disabled) + " default=" +
                               std::to_string(receiver_default) + " size=" + std::to_string(size) + " code=" +
                               std::to_string(code) + " streamon=" + std::to_string(started);
    if (started)
        return starts;
    Capture c(5);
    for (unsigned i = 0; i < kBuffers; i++)
        if (int e = dequeue(r, c))
            failed("dqbuf", e);
    drain_events(r, c);
    return starts + " " + summary(c).substr(3) + " streamoff=" + std::to_string(streamoff(r));
}

// Dequeues one buffer of R's video node, polling for up to MS: its index, or -1 when none came.
// A zero MS takes only a buffer already done.
int take(const Route &r, long ms)
{
    const long deadline = now_ms() + ms;
    for (;;) {
        v4l2_plane plane {};
        v4l2_buffer b {};
        b.type = V4L2_BUF_TYPE_VIDEO_CAPTURE_MPLANE;
        b.memory = V4L2_MEMORY_MMAP;
        b.m.planes = &plane;
        b.length = 1;
        if (xioctl(r.video, VIDIOC_DQBUF, &b) == 0)
            return static_cast<int>(b.index);
        if (errno != EAGAIN)
            failed("dqbuf", errno);
        const long left = deadline - now_ms();
        if (left <= 0)
            return -1;
        pollfd fd = {r.video, POLLIN, 0};
        const int ready = poll(&fd, 1, static_cast<int>(left));
        if (ready < 0 && errno != EINTR)
            failed("poll", errno);
        if (ready > 0 && (fd.revents & POLLERR))
            failed("poll", EIO);
    }
}

void requeue(const Route &r, int index)
{
    v4l2_plane plane {};
    v4l2_buffer b {};
    b.type = V4L2_BUF_TYPE_VIDEO_CAPTURE_MPLANE;
    b.memory = V4L2_MEMORY_MMAP;
    b.index = static_cast<unsigned>(index);
    b.m.planes = &plane;
    b.length = 1;
    must(r.video, VIDIOC_QBUF, &b, "qbuf");
}

// Drains R without blocking and queues every buffer the worker holds, then counts the buffers
// that complete within MS, queueing each again.
unsigned requeue_and_count(const Route &r, long ms)
{
    for (int index; (index = take(r, 0)) >= 0;)
        requeue(r, index);
    unsigned count = 0;
    const long deadline = now_ms() + ms;
    for (long left; (left = deadline - now_ms()) > 0;) {
        const int index = take(r, left);
        if (index < 0)
            break;
        count++;
        requeue(r, index);
    }
    return count;
}

// The one DMA channel: the IR setup, requeueing each buffer as it is dequeued; the front setup,
// which latches the front queue's table; no IR buffer may complete while the front queue streams
// or after it stops. The front buffers are counted and not checked: they hold whichever frames
// the channel delivered.
std::string shared_channel()
{
    Route ir = open_ir(), front = open_front();
    ir_setup(ir);
    for (unsigned i = 0; i < kBuffers; i++) {
        const int index = take(ir, kDequeueMs);
        if (index < 0)
            failed("dqbuf", ETIMEDOUT);
        requeue(ir, index);
    }
    setup(front, kFront);
    const unsigned after_start = requeue_and_count(ir, 2000);
    unsigned taken = 0;
    while (taken < kBuffers && take(front, kDequeueMs) >= 0)
        taken++;
    if (int e = streamoff(front))
        failed("streamoff", e);
    const unsigned after_stop = requeue_and_count(ir, 2000);
    if (int e = streamoff(ir))
        failed("streamoff", e);
    return "OK ir-after-start=" + std::to_string(after_start) + " ir-after-stop=" + std::to_string(after_stop) +
           " front=" + std::to_string(taken);
}

// A stop fault armed before the IR setup, then the stream as stream-ir runs it: four dequeues with
// poll, every FRAME_SYNC event read, STREAMOFF. The capture is whole and STREAMOFF returns 0 however
// the stop went; the stop is judged from the records.
std::string armed_stream(const std::string &fault)
{
    ask("arm " + fault, "armed");
    Route r = open_ir();
    ir_setup(r);
    Capture c(5);
    for (unsigned i = 0; i < kBuffers; i++)
        if (int e = dequeue(r, c))
            failed("dqbuf", e);
    drain_events(r, c);
    return summary(c) + " streamoff=" + std::to_string(streamoff(r));
}

// DMA_HALTED at the fourth read of CDMAC0 after the stop's disable write.
std::string halt_late()
{
    return armed_stream("dma-halt-late");
}

// DMA_HALTED never: the driver's poll times out and the stop goes on.
std::string halt_never()
{
    return armed_stream("dma-halt-never");
}

// MIPIBE_ENABLE keeps 1 after the stop's write of 0.
std::string receiver_stuck()
{
    return armed_stream("receiver-disable-stuck");
}

// The sensor's standby write refused at the stop: it keeps streaming.
std::string sensor_stop_fail()
{
    return armed_stream("sensor-stop-fail");
}

// sensor-start-fail, then the IR setup: the sensor's s_stream(1) fails, so STREAMON is refused
// and its errno, EIO, is the report.
std::string sensor_start_fail()
{
    ask("arm sensor-start-fail", "armed");
    Route r = open_ir();
    prepare(r, kIr);
    return "OK streamon=" + std::to_string(streamon(r));
}

// frame-drop 2, frame-short 5 and frame-stall 7, then the IR setup; four dequeues; the fifth times
// out, because no buffer is queued, so it proves nothing; stalled=1 says no frame started (no
// FRAME_SYNC event) during its wait, where the next start would have come about 48 ms in. STREAMOFF.
std::string frame_faults()
{
    ask("arm frame-drop 2", "armed");
    ask("arm frame-short 5", "armed");
    ask("arm frame-stall 7", "armed");
    Route r = open_ir();
    ir_setup(r);
    Capture c(5);
    for (unsigned i = 0; i < kBuffers; i++)
        if (int e = dequeue(r, c))
            failed("dqbuf", e);
    const int fifth = dequeue(r, c);
    drain_events(r, c);
    whole_frames(c);
    if (int e = streamoff(r))
        failed("streamoff", e);
    return "OK frames=" + std::to_string(c.seq.size()) + " pairs=" + pairs(c) + " short=" + join(c.shorts) +
           " dq=" + std::to_string(fifth) + " stalled=" + (c.later ? "0" : "1");
}

// frame-repeat 2, then the IR setup; four dequeues; STREAMOFF. repeat names the sequences whose
// frame number is behind the kernel's; no frame may be short.
std::string frame_repeat()
{
    ask("arm frame-repeat 2", "armed");
    Route r = open_ir();
    ir_setup(r);
    Capture c(5);
    for (unsigned i = 0; i < kBuffers; i++)
        if (int e = dequeue(r, c))
            failed("dqbuf", e);
    drain_events(r, c);
    whole_frames(c);
    if (!c.shorts.empty())
        failed("frame", EINVAL);
    std::vector<unsigned> behind;
    for (const auto &[seq, s] : c.pairs)
        if (s < seq)
            behind.push_back(seq);
    if (int e = streamoff(r))
        failed("streamoff", e);
    return "OK frames=" + std::to_string(c.seq.size()) + " pairs=" + pairs(c) + " repeat=" + join(behind);
}

// The OV7251 strobe, V4L2_CID_FLASH_STROBE_OE on the sensor: its readback is the model's cached value.
int strobe_readback(const Route &r)
{
    v4l2_control control {V4L2_CID_FLASH_STROBE_OE, -1};
    must(r.sensor, VIDIOC_G_CTRL, &control, "strobe");
    return control.value;
}

// Writes VALUE to the strobe control and returns its readback.
int strobe(const Route &r, int value)
{
    v4l2_control control {V4L2_CID_FLASH_STROBE_OE, value};
    must(r.sensor, VIDIOC_S_CTRL, &control, "strobe");
    return strobe_readback(r);
}

// A lit IR stream after its setup: four dequeues with poll and every FRAME_SYNC event read, then the
// case's STEP, "strobe-off" (strobe 0 while streaming) or "cutoff" (the supervisor engages the modeled
// cutoff), then STREAMOFF. After a step the worker waits for the FRAME_SYNC event of a frame after
// sequence 5, so frames go on past the step and the records show the sensor still streaming. TAG
// numbers the fields of one of several streams, which report in brief.
std::string lit_stream(Route &r, const std::string &step, const std::string &tag)
{
    Capture c(5);
    for (unsigned i = 0; i < kBuffers; i++)
        if (int e = dequeue(r, c))
            failed("dqbuf", e);
    drain_events(r, c);
    std::string line = tag.empty() ? summary(c).substr(3) : "stream" + tag + "=" + brief(c);
    if (step == "strobe-off") {
        line += " streaming-strobe" + tag + "=" + std::to_string(strobe(r, 0));
    } else if (step == "cutoff") {
        ask("cutoff engage", "done");
        line += " engage" + tag + "=done";
    } else if (!step.empty()) {
        failed("step", EINVAL);
    }
    const long deadline = now_ms() + kDequeueMs;
    while (!step.empty() && !c.later) {
        const long left = deadline - now_ms();
        if (left <= 0)
            failed("frame", ETIMEDOUT);
        pollfd fd = {r.receiver, POLLPRI, 0};
        if (poll(&fd, 1, static_cast<int>(left)) < 0 && errno != EINTR)
            failed("poll", errno);
        drain_events(r, c);
    }
    return line + " streamoff" + tag + "=" + std::to_string(streamoff(r));
}

// Strobe 1 while idle; the IR setup; strobe 0 while streaming; STREAMOFF.
std::string strobe_idle_then_stream()
{
    Route r = open_ir();
    const int idle = strobe(r, 1);
    ir_setup(r);
    return "OK idle-strobe=" + std::to_string(idle) + " " + lit_stream(r, "strobe-off", "");
}

// Strobe 1 while idle; the IR setup; cutoff engage while lit; STREAMOFF; cutoff release; the second
// stream, from REQBUFS 0 through the IR setup again, lit by the cache; cutoff engage; STREAMOFF.
std::string strobe_left_armed()
{
    Route r = open_ir();
    const int idle = strobe(r, 1);
    ir_setup(r);
    const std::string first = lit_stream(r, "cutoff", "1");
    ask("cutoff release", "done");
    const int armed = strobe_readback(r);
    ir_setup(r);
    const std::string second = lit_stream(r, "cutoff", "2");
    return "OK idle-strobe=" + std::to_string(idle) + " " + first + " release=done strobe=" + std::to_string(armed) +
           " " + second;
}

// Strobe 1 while idle; cutoff-missing; the IR setup; cutoff engage; STREAMOFF. strobe= is the readback
// after the stop, where the cache stays.
std::string cutoff_missing()
{
    Route r = open_ir();
    const int idle = strobe(r, 1);
    ask("arm cutoff-missing", "armed");
    ir_setup(r);
    const std::string stream = lit_stream(r, "cutoff", "");
    return "OK idle-strobe=" + std::to_string(idle) + " " + stream + " strobe=" + std::to_string(strobe_readback(r));
}

// detector-absent; strobe 1 while idle; the IR setup; STREAMOFF. The worker sees what any capture
// client sees; the mismatch shows only in the records.
std::string detector_absent()
{
    ask("arm detector-absent", "armed");
    Route r = open_ir();
    const int idle = strobe(r, 1);
    ir_setup(r);
    const std::string stream = lit_stream(r, "", "");
    return "OK idle-strobe=" + std::to_string(idle) + " " + stream + " strobe=" + std::to_string(strobe_readback(r));
}

// Strobe 1 while idle; the IR setup; STREAMOFF, with the detector never calibrated.
std::string detector_uncalibrated()
{
    Route r = open_ir();
    const int idle = strobe(r, 1);
    ir_setup(r);
    const std::string stream = lit_stream(r, "", "");
    return "OK idle-strobe=" + std::to_string(idle) + " " + stream + " strobe=" + std::to_string(strobe_readback(r));
}

// The ImgU route: the ImgU media device, the subdevice `ipu3-imgu 1` and its five nodes, named by
// LAB_IMGU_MEDIA, LAB_IMGU_SUBDEV and LAB_IMGU_<node>.
enum ImguNode { kIn, kParams, kOut, kVf, kStat, kImguNodes };
constexpr const char *kImguVariables[kImguNodes] = {"LAB_IMGU_INPUT", "LAB_IMGU_PARAMETERS", "LAB_IMGU_OUTPUT",
                                                    "LAB_IMGU_VIEWFINDER", "LAB_IMGU_STAT"};
constexpr uint32_t kImguTypes[kImguNodes] = {V4L2_BUF_TYPE_VIDEO_OUTPUT_MPLANE, V4L2_BUF_TYPE_META_OUTPUT,
                                             V4L2_BUF_TYPE_VIDEO_CAPTURE_MPLANE, V4L2_BUF_TYPE_VIDEO_CAPTURE_MPLANE,
                                             V4L2_BUF_TYPE_META_CAPTURE};
// The output and viewfinder frames of both ImgU cases: NV12 640x480, 640 bytes per line.
constexpr unsigned kImguWidth = 640, kImguHeight = 480, kImguLine = 640, kImguSize = 460800;

struct Imgu {
    int media = -1, subdev = -1;
    int nodes[kImguNodes] = {-1, -1, -1, -1, -1};
    std::string color;
};

Imgu open_imgu()
{
    Imgu g;
    g.media = open_node("LAB_IMGU_MEDIA");
    g.subdev = open_node("LAB_IMGU_SUBDEV");
    for (unsigned i = 0; i < kImguNodes; i++)
        g.nodes[i] = open_node(kImguVariables[i], O_NONBLOCK);
    return g;
}

bool multiplanar(uint32_t type)
{
    return type == V4L2_BUF_TYPE_VIDEO_OUTPUT_MPLANE || type == V4L2_BUF_TYPE_VIDEO_CAPTURE_MPLANE;
}

// A buffer as DQBUF or QUERYBUF gave it, with its one plane; b.m.planes is not kept across a copy.
struct Buffer {
    v4l2_buffer b {};
    v4l2_plane plane {};
    unsigned index() const { return b.index; }
    unsigned bytesused() const { return multiplanar(b.type) ? plane.bytesused : b.bytesused; }
};

// A v4l2_buffer of TYPE and MEMORY for INDEX, with one plane where TYPE is multiplanar. Its plane
// pointer is not set: a returned object may be a copy, so each caller sets it with planes_of once
// the object is where the ioctl will use it.
Buffer buffer_of(uint32_t type, uint32_t memory, unsigned index)
{
    Buffer buf;
    buf.b.type = type;
    buf.b.memory = memory;
    buf.b.index = index;
    if (multiplanar(type))
        buf.b.length = 1;
    return buf;
}

// Points BUF's plane pointer at its own plane where its type is multiplanar; returns its v4l2_buffer.
v4l2_buffer *planes_of(Buffer &buf)
{
    buf.b.m.planes = multiplanar(buf.b.type) ? &buf.plane : nullptr;
    return &buf.b;
}

// REQBUFS COUNT of TYPE and MEMORY on FD: exactly COUNT, or the step fails.
void request(int fd, uint32_t type, uint32_t memory, unsigned count)
{
    v4l2_requestbuffers rb {};
    rb.count = count;
    rb.type = type;
    rb.memory = memory;
    must(fd, VIDIOC_REQBUFS, &rb, "reqbufs");
    if (rb.count != count)
        failed("reqbufs", ENOMEM);
}

// Maps buffer INDEX of TYPE on FD: for writing on an output queue, for reading on a capture queue.
uint8_t *map_buffer(int fd, uint32_t type, unsigned index, size_t &length)
{
    Buffer buf = buffer_of(type, V4L2_MEMORY_MMAP, index);
    must(fd, VIDIOC_QUERYBUF, planes_of(buf), "querybuf");
    const bool output = type == V4L2_BUF_TYPE_VIDEO_OUTPUT_MPLANE || type == V4L2_BUF_TYPE_META_OUTPUT;
    length = multiplanar(type) ? buf.plane.length : buf.b.length;
    const off_t offset = multiplanar(type) ? buf.plane.m.mem_offset : buf.b.m.offset;
    void *p = mmap(nullptr, length, output ? PROT_READ | PROT_WRITE : PROT_READ, MAP_SHARED, fd, offset);
    if (p == MAP_FAILED)
        failed("mmap", errno);
    return static_cast<uint8_t *>(p);
}

// QBUF of buffer INDEX of TYPE on FD with BYTESUSED, from DMABUF when it is not negative.
void queue(int fd, uint32_t type, unsigned index, unsigned bytesused = 0, int dmabuf = -1)
{
    Buffer buf = buffer_of(type, dmabuf < 0 ? V4L2_MEMORY_MMAP : V4L2_MEMORY_DMABUF, index);
    if (multiplanar(type)) {
        buf.plane.bytesused = bytesused;
        // vb2 checks bytesused against the length userspace gives for an imported plane.
        if (dmabuf >= 0) {
            buf.plane.m.fd = dmabuf;
            buf.plane.length = bytesused;
        }
    } else {
        buf.b.bytesused = bytesused;
    }
    must(fd, VIDIOC_QBUF, planes_of(buf), "qbuf");
}

// Whether B carries what the pinned driver gives it: a capture buffer a monotonic timestamp, and an
// output-type buffer, which the driver does not stamp (ipu3.c:555-563), sequence 0 and timestamp 0.
bool stamped_as_pinned(const v4l2_buffer &b)
{
    const bool zero = !b.timestamp.tv_sec && !b.timestamp.tv_usec;
    if (b.type == V4L2_BUF_TYPE_VIDEO_OUTPUT_MPLANE || b.type == V4L2_BUF_TYPE_META_OUTPUT)
        return !b.sequence && zero;
    return (b.flags & V4L2_BUF_FLAG_TIMESTAMP_MASK) == V4L2_BUF_FLAG_TIMESTAMP_MONOTONIC && !zero;
}

// Dequeues one buffer of TYPE on FD, polling for up to 10 s; ERROR, or a sequence and timestamp
// other than the pinned driver's, fails the step.
Buffer dequeue_imgu(int fd, uint32_t type, uint32_t memory = V4L2_MEMORY_MMAP)
{
    const long deadline = now_ms() + kDequeueMs;
    for (;;) {
        Buffer buf = buffer_of(type, memory, 0);
        if (xioctl(fd, VIDIOC_DQBUF, planes_of(buf)) == 0) {
            if (buf.b.flags & V4L2_BUF_FLAG_ERROR)
                failed("imgu-dqbuf", EIO);
            if (!stamped_as_pinned(buf.b))
                failed("imgu-stamp", EINVAL);
            return buf;
        }
        if (errno != EAGAIN)
            failed("imgu-dqbuf", errno);
        const long left = deadline - now_ms();
        if (left <= 0)
            failed("imgu-dqbuf", ETIMEDOUT);
        pollfd p = {fd, POLLIN | POLLOUT, 0};
        if (poll(&p, 1, static_cast<int>(left)) < 0 && errno != EINTR)
            failed("poll", errno);
    }
}

int stream(int fd, uint32_t type, unsigned long request)
{
    int t = static_cast<int>(type);
    return xioctl(fd, request, &t) == 0 ? 0 : errno;
}

// The ImgU's links, formats and selections for an input of PIXELFORMAT and its bus size, as
// libcamera sets them: the four mutable links, the input pad's format, crop and compose, the
// output and viewfinder pads, then the video formats. Returns the statistics buffersize.
unsigned imgu_configure(Imgu &g, uint32_t pixelformat, unsigned width, unsigned height, unsigned bytesperline,
                        unsigned sizeimage)
{
    enable_data_link(g.media, "ipu3-imgu 1 input", "ipu3-imgu 1");
    enable_data_link(g.media, "ipu3-imgu 1 parameters", "ipu3-imgu 1");
    enable_data_link(g.media, "ipu3-imgu 1", "ipu3-imgu 1 viewfinder");
    enable_data_link(g.media, "ipu3-imgu 1", "ipu3-imgu 1 3a stat");
    v4l2_subdev_format f = bus_format(MEDIA_BUS_FMT_FIXED, width, height);
    must(g.subdev, VIDIOC_SUBDEV_S_FMT, &f, "imgu-fmt");
    if (f.format.width != width || f.format.height != height)
        failed("imgu-fmt", EINVAL);
    for (uint32_t target : {V4L2_SEL_TGT_CROP, V4L2_SEL_TGT_COMPOSE}) {
        v4l2_subdev_selection sel {};
        sel.which = V4L2_SUBDEV_FORMAT_ACTIVE;
        sel.pad = 0;
        sel.target = target;
        sel.r = {0, 0, width, height};
        must(g.subdev, VIDIOC_SUBDEV_S_SELECTION, &sel, "imgu-sel");
    }
    for (unsigned pad : {2U, 3U}) {
        v4l2_subdev_format out = bus_format(MEDIA_BUS_FMT_FIXED, kImguWidth, kImguHeight);
        out.pad = pad;
        must(g.subdev, VIDIOC_SUBDEV_S_FMT, &out, "imgu-fmt");
    }
    for (unsigned i : {kIn, kOut, kVf}) {
        v4l2_format vf {};
        vf.type = kImguTypes[i];
        vf.fmt.pix_mp.width = i == kIn ? width : kImguWidth;
        vf.fmt.pix_mp.height = i == kIn ? height : kImguHeight;
        vf.fmt.pix_mp.pixelformat = i == kIn ? pixelformat : V4L2_PIX_FMT_NV12;
        vf.fmt.pix_mp.field = V4L2_FIELD_NONE;
        vf.fmt.pix_mp.num_planes = 1;
        must(g.nodes[i], VIDIOC_S_FMT, &vf, "imgu-video-fmt");
        if (vf.fmt.pix_mp.plane_fmt[0].bytesperline != (i == kIn ? bytesperline : kImguLine) ||
            vf.fmt.pix_mp.plane_fmt[0].sizeimage != (i == kIn ? sizeimage : kImguSize))
            failed("imgu-video-fmt", EINVAL);
        const auto &pix = vf.fmt.pix_mp;
        if (!g.color.empty())
            g.color += ',';
        g.color += std::to_string(pix.colorspace) + "/" + std::to_string(pix.ycbcr_enc) + "/" +
                   std::to_string(pix.quantization) + "/" + std::to_string(pix.xfer_func);
    }
    v4l2_format meta {};
    meta.type = V4L2_BUF_TYPE_META_CAPTURE;
    must(g.nodes[kStat], VIDIOC_G_FMT, &meta, "imgu-meta-fmt");
    if (!meta.fmt.meta.buffersize)
        failed("imgu-meta-fmt", EINVAL);
    return meta.fmt.meta.buffersize;
}

// STREAMON on each of the five nodes in order; each must succeed.
void imgu_streamon(const Imgu &g)
{
    for (unsigned i = 0; i < kImguNodes; i++)
        if (int e = stream(g.nodes[i], kImguTypes[i], VIDIOC_STREAMON))
            failed("imgu-streamon", e);
}

// The first STREAMOFF, the output node's, stops the device: its result; then the other four nodes.
int imgu_streamoff(const Imgu &g)
{
    const int out = stream(g.nodes[kOut], kImguTypes[kOut], VIDIOC_STREAMOFF);
    for (unsigned i : {kIn, kParams, kVf, kStat})
        if (int e = stream(g.nodes[i], kImguTypes[i], VIDIOC_STREAMOFF))
            failed("imgu-streamoff", e);
    return out;
}

// Whether every word of an output or viewfinder frame is the transform of the input IN of
// IN_SIZE bytes: in the Y plane the input's word at the same offset, or 0 past the input, xor
// the word's index; in the UV plane 0x8080808080808080.
bool transformed(const uint8_t *frame, size_t used, const uint8_t *in, size_t in_size)
{
    if (used != kImguSize)
        return false;
    const size_t y = static_cast<size_t>(kImguLine) * kImguHeight;
    for (size_t o = 0; o < used; o += 8) {
        const uint64_t want = o < y ? (o + 8 <= in_size ? word(in, o) : 0) ^ (o >> 3) : 0x8080808080808080ULL;
        if (word(frame, o) != want)
            return false;
    }
    return true;
}

// Whether T, in microseconds, is not before LAST, a node's previous timestamp; LAST becomes T.
bool not_before(uint64_t &last, const timeval &t)
{
    const uint64_t us = static_cast<uint64_t>(t.tv_sec) * 1000000 + static_cast<uint64_t>(t.tv_usec);
    const bool ok = us >= last;
    last = us;
    return ok;
}

// The sequences the ImgU gave, per node, each capture node's last timestamp, and whether every
// frame was the input's transform.
struct ImguFrames {
    std::vector<unsigned> in, out, vf, stat;
    uint64_t last_out = 0, last_vf = 0, last_stat = 0;
    unsigned params = 0;
    bool words = true;
};

bool imgu_stats_match(const uint8_t *data, size_t size)
{
    // Sizes and offsets from intel-ipu3.h at the pinned kernel revision.
    constexpr size_t awb = 86400, cell = 8, af = 94592, awb_enabled = 125536;
    if (size != 125664)
        return false;
    for (size_t i = 0; i < size; ++i) {
        uint8_t expected = 0;
        if (i < awb && i % cell < 4)
            expected = 64;
        else if (i >= af && i < af + 512)
            expected = 100;
        else if (i == awb_enabled)
            expected = 1;
        if (data[i] != expected)
            return false;
    }
    return true;
}

// The capture buffers of one frame, queued before its input, and the input itself; then the
// frame's buffers dequeued and checked against a copy of the input IN as submitted, which IN must
// still equal.
void imgu_frame(const Imgu &g, ImguFrames &f, unsigned index, const uint8_t *const maps[], unsigned statsize,
                const uint8_t *in, size_t in_size, unsigned bytesused, int dmabuf)
{
    // The input as submitted: the frames are judged against it, and the model may not change it.
    const std::vector<uint8_t> submitted(in, in + in_size);
    for (unsigned i : {kOut, kVf, kStat})
        queue(g.nodes[i], kImguTypes[i], index);
    queue(g.nodes[kIn], kImguTypes[kIn], dmabuf < 0 ? index : 0, bytesused, dmabuf);
    const Buffer out = dequeue_imgu(g.nodes[kOut], kImguTypes[kOut]);
    const Buffer vf = dequeue_imgu(g.nodes[kVf], kImguTypes[kVf]);
    const Buffer stat = dequeue_imgu(g.nodes[kStat], kImguTypes[kStat]);
    if (stat.index() != index || stat.bytesused() != statsize || !imgu_stats_match(maps[2], statsize))
        failed("imgu-stats", EINVAL);
    const Buffer input = dequeue_imgu(g.nodes[kIn], kImguTypes[kIn], dmabuf < 0 ? V4L2_MEMORY_MMAP : V4L2_MEMORY_DMABUF);
    // A capture node's timestamps do not decrease from frame to frame.
    if (!not_before(f.last_out, out.b.timestamp) || !not_before(f.last_vf, vf.b.timestamp) ||
        !not_before(f.last_stat, stat.b.timestamp))
        failed("imgu-stamp", EINVAL);
    f.out.push_back(out.b.sequence);
    f.vf.push_back(vf.b.sequence);
    f.stat.push_back(stat.b.sequence);
    f.in.push_back(input.b.sequence);
    if (std::memcmp(in, submitted.data(), in_size) != 0)
        failed("imgu-input", EINVAL);
    f.words = f.words && out.index() == index && vf.index() == index &&
              transformed(maps[0], out.bytesused(), submitted.data(), in_size) &&
              transformed(maps[1], vf.bytesused(), submitted.data(), in_size);
}

std::string imgu_report(const Imgu &g, const ImguFrames &f, unsigned statsize)
{
    return "frames=" + std::to_string(f.in.size()) + " in=" + join(f.in) + " out=" + join(f.out) + " vf=" +
           join(f.vf) + " stat=" + join(f.stat) + " params=" + std::to_string(f.params) + " statsize=" +
           std::to_string(statsize) + " words=" + (f.words && !f.in.empty() ? "ok" : "bad") +
           " color=" + g.color + " stats=ok";
}

// Four links; formats and selections; buffers on all five nodes; STREAMON each, the fifth starting
// the pipe; a STREAMON on pipe 0's input node, refused while the device streams; two frames, the
// first with the one parameters buffer; one output buffer held; STREAMOFF the output node, then
// the others.
std::string imgu_pipe(const char *stop_fault = nullptr)
{
    constexpr unsigned kFrames = 2, kInputSize = 399360;
    if (stop_fault)
        ask(std::string("arm ") + stop_fault, "armed");
    Imgu g = open_imgu();
    const int pipe0 = stop_fault ? -1 : open_node("LAB_IMGU0_INPUT", O_NONBLOCK);
    const unsigned statsize = imgu_configure(g, V4L2_PIX_FMT_IPU3_SGRBG10, 640, 480, 832, kInputSize);
    for (unsigned i = 0; i < kImguNodes; i++)
        request(g.nodes[i], kImguTypes[i], V4L2_MEMORY_MMAP, i == kParams ? 1 : kFrames);
    size_t length = 0;
    uint8_t *inputs[kFrames], *params = map_buffer(g.nodes[kParams], kImguTypes[kParams], 0, length);
    const size_t params_size = length;
    const uint8_t *outputs[kFrames][3];
    for (unsigned k = 0; k < kFrames; k++) {
        inputs[k] = map_buffer(g.nodes[kIn], kImguTypes[kIn], k, length);
        if (length < kInputSize)
            failed("mmap", EINVAL);
        outputs[k][0] = map_buffer(g.nodes[kOut], kImguTypes[kOut], k, length);
        outputs[k][1] = map_buffer(g.nodes[kVf], kImguTypes[kVf], k, length);
        outputs[k][2] = map_buffer(g.nodes[kStat], kImguTypes[kStat], k, length);
        if (length < statsize)
            failed("imgu-stat-mmap", EINVAL);
    }
    imgu_streamon(g);
    // vb2 calls the driver's start only for a queue with a buffer.
    std::string busy;
    if (pipe0 >= 0) {
        request(pipe0, kImguTypes[kIn], V4L2_MEMORY_MMAP, 1);
        busy = "busy=" + std::to_string(stream(pipe0, kImguTypes[kIn], VIDIOC_STREAMON)) + " ";
    }
    std::memset(params, 0, params_size);
    queue(g.nodes[kParams], kImguTypes[kParams], 0, static_cast<unsigned>(params_size));
    ImguFrames f;
    for (unsigned k = 0; k < kFrames; k++) {
        // A synthetic input: each word names its frame and its index.
        for (size_t o = 0; o < kInputSize; o += 8) {
            const uint64_t w = (static_cast<uint64_t>(k + 1) << 56) ^ ((o >> 3) * 0x9e3779b97f4a7c15ULL);
            for (unsigned i = 0; i < 8; i++)
                inputs[k][o + i] = static_cast<uint8_t>(w >> (8 * i));
        }
        imgu_frame(g, f, k, outputs[k], statsize, inputs[k], kInputSize, kInputSize, -1);
        if (k == 0) {
            dequeue_imgu(g.nodes[kParams], kImguTypes[kParams]);
            f.params++;
        }
    }
    // Held at the stop: no input is queued to take it.
    queue(g.nodes[kOut], kImguTypes[kOut], 0);
    const int off = imgu_streamoff(g);
    return "OK " + busy + imgu_report(g, f, statsize) + " streamoff=" + std::to_string(off);
}

std::string imgu_start_fault(const std::string &fault)
{
    ask("arm " + fault, "armed");
    Imgu g = open_imgu();
    try {
        imgu_configure(g, V4L2_PIX_FMT_IPU3_SGRBG10, 640, 480, 832, 399360);
    } catch (const Failure &error) {
        if (fault == "imgu-fw-no-binary" && error.step == "imgu-video-fmt" && error.err == EINVAL)
            return "OK format=22";
        throw;
    }
    if (fault == "imgu-fw-no-binary")
        failed("imgu-format-admitted", EINVAL);

    for (unsigned i = 0; i < kImguNodes; i++)
        request(g.nodes[i], kImguTypes[i], V4L2_MEMORY_MMAP, 1);
    for (unsigned i : {kParams, kOut, kVf, kStat})
        if (int error = stream(g.nodes[i], kImguTypes[i], VIDIOC_STREAMON))
            failed("imgu-streamon", error);

    const int input = stream(g.nodes[kIn], kImguTypes[kIn], VIDIOC_STREAMON);
    const int expected = fault == "imgu-subdev-fmt-fail" ? EINVAL : 0;
    if (input != expected)
        failed("imgu-input-start-result", EINVAL);
    if (!input && stream(g.nodes[kIn], kImguTypes[kIn], VIDIOC_STREAMOFF))
        failed("imgu-input-stop", EINVAL);
    for (unsigned i : {kParams, kOut, kVf, kStat})
        if (int error = stream(g.nodes[i], kImguTypes[i], VIDIOC_STREAMOFF))
            failed("imgu-streamoff", error);
    return "OK input-streamon=" + std::to_string(input) + " streamoff=0";
}

// The front setup and one frame, dequeued and checked; EXPBUF of its buffer; STREAMOFF of the front
// queue; the ImgU as in imgu-pipe, with the front frame's size on its input, which imports the
// descriptor with DMABUF; one frame.
std::string imgu_import()
{
    Route r = open_front();
    Imgu g = open_imgu();
    setup(r, kFront);
    Capture c(2);
    if (int e = dequeue(r, c))
        failed("dqbuf", e);
    drain_events(r, c);
    // The sequence, every word and the whole payload: the CIO2 returned a full frame.
    if (c.seq != std::vector<unsigned> {2} || !c.words || c.bytes != std::set<unsigned> {kFront.sizeimage})
        failed("frame", EINVAL);
    const unsigned index = c.index[0];
    v4l2_exportbuffer eb {};
    eb.type = V4L2_BUF_TYPE_VIDEO_CAPTURE_MPLANE;
    eb.index = index;
    eb.plane = 0;
    eb.flags = O_RDONLY | O_CLOEXEC;
    must(r.video, VIDIOC_EXPBUF, &eb, "expbuf");
    if (int e = streamoff(r))
        failed("streamoff", e);
    const unsigned statsize = imgu_configure(g, kFront.pixelformat, kFront.width, kFront.height, kFront.bytesperline,
                                             kFront.sizeimage);
    request(g.nodes[kIn], kImguTypes[kIn], V4L2_MEMORY_DMABUF, 1);
    for (unsigned i : {kParams, kOut, kVf, kStat})
        request(g.nodes[i], kImguTypes[i], V4L2_MEMORY_MMAP, 1);
    size_t length = 0;
    const uint8_t *outputs[3] = {map_buffer(g.nodes[kOut], kImguTypes[kOut], 0, length),
                                 map_buffer(g.nodes[kVf], kImguTypes[kVf], 0, length),
                                 map_buffer(g.nodes[kStat], kImguTypes[kStat], 0, length)};
    if (length < statsize)
        failed("imgu-stat-mmap", EINVAL);
    imgu_streamon(g);
    ImguFrames f;
    imgu_frame(g, f, 0, outputs, statsize, r.maps[index], kFront.sizeimage, kFront.sizeimage, eb.fd);
    close(eb.fd);
    const int off = imgu_streamoff(g);
    return "OK front=" + std::to_string(c.seq[0]) + " " + imgu_report(g, f, statsize) + " streamoff=" +
           std::to_string(off);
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
        else if (name == "stream-front")
            line = stream_front();
        else if (name == "try-fmt")
            line = try_fmt();
        else if (name == "link-validate")
            line = link_validate();
        else if (name == "shared-channel")
            line = shared_channel();
        else if (name == "halt-late")
            line = halt_late();
        else if (name == "halt-never")
            line = halt_never();
        else if (name == "receiver-stuck")
            line = receiver_stuck();
        else if (name == "sensor-start-fail")
            line = sensor_start_fail();
        else if (name == "sensor-stop-fail")
            line = sensor_stop_fail();
        else if (name == "frame-faults")
            line = frame_faults();
        else if (name == "frame-repeat")
            line = frame_repeat();
        else if (name == "strobe-idle-then-stream")
            line = strobe_idle_then_stream();
        else if (name == "strobe-left-armed")
            line = strobe_left_armed();
        else if (name == "cutoff-missing")
            line = cutoff_missing();
        else if (name == "detector-absent")
            line = detector_absent();
        else if (name == "detector-uncalibrated")
            line = detector_uncalibrated();
        else if (name == "imgu-pipe")
            line = imgu_pipe();
        else if (name == "imgu-stop-sp0-idle")
            line = imgu_pipe("imgu-sp0-idle-timeout");
        else if (name == "imgu-stop-sp0-term")
            line = imgu_pipe("imgu-sp0-not-terminated");
        else if (name == "imgu-stop-isp-idle")
            line = imgu_pipe("imgu-isp-idle-timeout");
        else if (name == "imgu-stop-cleanup")
            line = imgu_pipe("imgu-cleanup-timeout");
        else if (name == "imgu-fw-no-binary" || name == "imgu-fw-start-fail" || name == "imgu-subdev-fmt-fail")
            line = imgu_start_fault(name);
        else if (name == "imgu-import")
            line = imgu_import();
        else
            failed("case", EINVAL);
    } catch (const Failure &f) {
        line = "FAIL " + f.step + " " + std::to_string(f.err);
    }
    if (!report(line))
        return 4;
    return wait_for("release") ? 0 : 5;
}
