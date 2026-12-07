// SPDX-License-Identifier: GPL-3.0-or-later
// Host tests for the Book 2 lab's RGB helper: its arguments, control
// messages and frame image, and the bounds of its sandbox. No camera, no
// libcamera: built and run like lab/test_lab_contract.cpp. The one argument
// is the golden digest file, 1379-lab-capture/fixtures/rgb-memfd-golden.sha256.
#include "rgb_helper_output.h"
#include "rgb_helper_sandbox.h"

#include <algorithm>
#include <cerrno>
#include <cstdio>
#include <cstdlib>
#include <csignal>
#include <cstring>
#include <functional>
#include <limits>
#include <string>
#include <utility>
#include <vector>

#include <asm/termbits.h>
#include <fcntl.h>
#include <linux/audit.h>
#include <linux/capability.h>
#include <linux/landlock.h>
#include <linux/seccomp.h>
#include <linux/videodev2.h>
#include <netinet/in.h>
#include <sched.h>
#include <sys/ioctl.h>
#include <sys/mman.h>
#include <sys/prctl.h>
#include <sys/socket.h>
#include <sys/stat.h>
#include <sys/syscall.h>
#include <sys/wait.h>
#include <unistd.h>

using namespace book2lab::rgb;

namespace {

int failures = 0;
const char *golden_path = nullptr;

#define CHECK(cond)                                                                  \
    do {                                                                             \
        if (!(cond)) {                                                               \
            std::fprintf(stderr, "%s:%d: CHECK failed: %s\n", __FILE__, __LINE__, #cond); \
            failures++;                                                              \
        }                                                                            \
    } while (0)

std::string hex(std::span<const uint8_t> bytes)
{
    static const char digits[] = "0123456789abcdef";
    std::string out;
    for (uint8_t b : bytes) {
        out += digits[b >> 4];
        out += digits[b & 15];
    }
    return out;
}

std::string sha256_hex(const std::string &text)
{
    return hex(sha256({reinterpret_cast<const uint8_t *>(text.data()), text.size()}));
}

uint32_t u32_at(const std::vector<uint8_t> &bytes, size_t at)
{
    return bytes[at] | bytes[at + 1] << 8 | bytes[at + 2] << 16 | static_cast<uint32_t>(bytes[at + 3]) << 24;
}

uint64_t u64_at(const std::vector<uint8_t> &bytes, size_t at)
{
    return u32_at(bytes, at) | static_cast<uint64_t>(u32_at(bytes, at + 4)) << 32;
}

// The launcher's memfd: the whole budget's size, sealed against resizing.
int output_memfd(const Contract &contract)
{
    const int fd = memfd_create("book2-lab-rgb-test", MFD_CLOEXEC | MFD_ALLOW_SEALING);
    CHECK(fd >= 0);
    CHECK(ftruncate(fd, static_cast<off_t>(contract.total_bytes())) == 0);
    CHECK(fcntl(fd, F_ADD_SEALS, F_SEAL_GROW | F_SEAL_SHRINK) == 0);
    return fd;
}

std::vector<uint8_t> contents(int fd, const Contract &contract)
{
    std::vector<uint8_t> bytes(contract.total_bytes());
    size_t done = 0;
    while (done < bytes.size()) {
        const ssize_t n = pread(fd, bytes.data() + done, bytes.size() - done, static_cast<off_t>(done));
        CHECK(n > 0);
        if (n <= 0)
            break;
        done += static_cast<size_t>(n);
    }
    return bytes;
}

Contract contract_of(uint32_t frames, Mode mode = Mode::Sim1280x960)
{
    Contract c;
    c.id = kContractId;
    c.mode = mode;
    c.frames = frames;
    c.deadline_ms = 10000;
    return c;
}

// The golden pattern, which the crate's rgb_phase test builds too: frame k has
// Y(x, y) = (x + y + k) mod 256 and UV(x, y) = (x xor y xor k) mod 256, rows
// `stride` apart with 0xee in the bytes past the width.
struct Planes {
    std::vector<uint8_t> y, uv;
};
Planes pattern(const Geometry &g, uint32_t k, size_t stride)
{
    Planes p {std::vector<uint8_t>(stride * g.height, 0xee), std::vector<uint8_t>(stride * (g.height / 2), 0xee)};
    for (uint32_t row = 0; row < g.height; row++) {
        for (uint32_t x = 0; x < g.width; x++)
            p.y[row * stride + x] = static_cast<uint8_t>(x + row + k);
    }
    for (uint32_t row = 0; row < g.height / 2; row++) {
        for (uint32_t x = 0; x < g.width; x++)
            p.uv[row * stride + x] = static_cast<uint8_t>(x ^ row ^ k);
    }
    return p;
}

bool append_pattern(OutputImage &image, const Geometry &g, uint32_t k, uint32_t sequence, size_t stride)
{
    const Planes p = pattern(g, k, stride);
    return image.append(sequence, 1'000'000'000ULL + k * 33'333'333ULL, p.y, stride, p.uv, stride);
}

void strict_parameters()
{
    const char *const good[] = {"/lab/rgb-helper", "--contract", "4769958798508050225", "--mode", "sim-1280x960",
                                "--frames", "16", "--deadline-ms", "10000"};
    CHECK(kContractId == 4769958798508050225ULL);
    const auto c = parse_arguments(9, good);
    CHECK(c.has_value());
    if (c) {
        CHECK(c->id == kContractId && c->mode == Mode::Sim1280x960 && c->frames == 16 && c->deadline_ms == 10000);
        CHECK(c->total_bytes() == 64 + 16ULL * (64 + 1843200));
    }
    auto with = [&](int at, const char *word) {
        std::vector<const char *> argv(good, good + 9);
        argv[static_cast<size_t>(at)] = word;
        return parse_arguments(9, argv.data());
    };
    for (const char *mode : {"unit-1280x960", "unit-640x480"})
        CHECK(with(4, mode).has_value());
    const auto small = with(4, "unit-640x480");
    CHECK(small && small->total_bytes() == 64 + 16ULL * (64 + 460800));
    CHECK(with(6, "1").has_value() && with(6, "64").has_value() && with(8, "1").has_value());
    CHECK(with(8, "4294967295").has_value());
    // Each word is the launcher's, in its place.
    const std::pair<int, const char *> refused[] = {
        {1, "--Contract"}, {1, "--mode"}, {3, "--frames"}, {5, "--deadline-ms"}, {7, "--frames"},
        {2, "4769958798508050226"}, {2, "0x42324c4142524731"}, {2, ""}, {2, "04769958798508050225"},
        {2, "+4769958798508050225"}, {2, "99999999999999999999999"},
        {4, "sim"}, {4, "SIM-1280x960"}, {4, "sim-1280x960 "}, {4, ""},
        {6, "0"}, {6, "65"}, {6, "-1"}, {6, "016"}, {6, "16 "}, {6, "1e1"}, {6, ""},
        {8, "0"}, {8, "4294967296"}, {8, "10000ms"}, {8, "-5"}, {8, ""},
    };
    for (const auto &[at, word] : refused)
        CHECK(!with(at, word).has_value());
    // Nothing before, between or after them.
    std::vector<const char *> more(good, good + 9);
    more.push_back("--extra");
    CHECK(!parse_arguments(10, more.data()));
    CHECK(!parse_arguments(8, good));
    CHECK(!parse_arguments(1, good));
    CHECK(!parse_arguments(0, nullptr));
    std::vector<const char *> hole(good, good + 9);
    hole[6] = nullptr;
    CHECK(!parse_arguments(9, hole.data()));
}

void reports_are_32_bytes()
{
    CHECK(kMessageLen == 32 && kControlFd == 3 && kOutputFd == 4);
    // magic 0x424C4D53, version 1, kind, code, arg, then 16 zero bytes, little-endian (protocol.rs).
    const auto stage = encode_message(Kind::Stage, 0, static_cast<uint64_t>(Stage::Start));
    const uint8_t want[32] = {0x53, 0x4d, 0x4c, 0x42, 1, 0, 1, 0, 7, 0, 0, 0, 0, 0, 0, 0};
    CHECK(std::memcmp(stage.data(), want, 32) == 0);
    const auto stop = encode_message(Kind::StopReport, 1, 0x0102030405060708ULL);
    const uint8_t want_stop[32] = {0x53, 0x4d, 0x4c, 0x42, 1, 0, 4, 1, 8, 7, 6, 5, 4, 3, 2, 1};
    CHECK(std::memcmp(stop.data(), want_stop, 32) == 0);
    CHECK(static_cast<int>(Kind::Stage) == 1 && static_cast<int>(Kind::Frames) == 2 &&
          static_cast<int>(Kind::Refused) == 3 && static_cast<int>(Kind::StopReport) == 4);
    // The stage numbers, in the order the helper reaches them.
    const Stage order[] = {Stage::Sandbox, Stage::Discovery, Stage::Acquire, Stage::Validate, Stage::Configure,
                           Stage::Allocate, Stage::Start, Stage::Capture, Stage::Stop, Stage::Release};
    for (size_t i = 0; i < 10; i++)
        CHECK(static_cast<size_t>(order[i]) == i + 1);
    CHECK(kExitDone == 0 && kExitRefused == 2 && kExitFailed == 3);
    // One message is one datagram of 32 bytes.
    int pair[2];
    CHECK(socketpair(AF_UNIX, SOCK_SEQPACKET | SOCK_CLOEXEC, 0, pair) == 0);
    CHECK(send_message(pair[1], Kind::Frames, 0, 16));
    CHECK(send_message(pair[1], Kind::Refused, 5, 22));
    uint8_t got[64];
    CHECK(recv(pair[0], got, sizeof(got), 0) == 32);
    CHECK(std::memcmp(got, encode_message(Kind::Frames, 0, 16).data(), 32) == 0);
    CHECK(recv(pair[0], got, sizeof(got), 0) == 32);
    CHECK(got[6] == 3 && got[7] == 5 && got[8] == 22);
    // A closed peer is a failed send.
    close(pair[0]);
    CHECK(!send_message(pair[1], Kind::Stage, 0, 1));
    close(pair[1]);
    CHECK(!send_message(-1, Kind::Stage, 0, 1));
}

void sha256_matches_known_vectors()
{
    CHECK(sha256_hex("") == "e3b0c44298fc1c149afbf4c8996fb92427ae41e4649b934ca495991b7852b855");
    CHECK(sha256_hex("abc") == "ba7816bf8f01cfea414140de5dae2223b00361a396177a9cb410ff61f20015ad");
    CHECK(sha256_hex("abcdbcdecdefdefgefghfghighijhijkijkljklmklmnlmnomnopnopq") ==
          "248d6a61d20638b8e5c026930c3e6039a33ce45964ff2167f6ecedd419db06c1");
    // Around the padding boundaries: 55, 56, 63, 64 and 65 bytes, and a million.
    CHECK(sha256_hex(std::string(55, 'a')) == "9f4390f8d30c2dd92ec9f095b65e2b9ae9b0a925a5258e241c9f1e910f734318");
    CHECK(sha256_hex(std::string(56, 'a')) == "b35439a4ac6f0948b6d6f9e3c6af0f5f590ce20f1bde7090ef7970686ec6738a");
    CHECK(sha256_hex(std::string(63, 'a')) == "7d3e74a05d7db15bce4ad9ec0658ea98e3f06eeecf16b4c6fff2da457ddc2f34");
    CHECK(sha256_hex(std::string(64, 'a')) == "ffe054fe7ae0cb6dc65c3af9b61d5209f439851db43d0ba5997337df154668eb");
    CHECK(sha256_hex(std::string(65, 'a')) == "635361c48bb9eab14198e76ea8ab7f1a41685d6ad62aa9146d301d4f17eb0ae0");
    CHECK(sha256_hex(std::string(1000000, 'a')) == "cdc76e5c9914fb9281a1c7e284d73e67f1809a48a497200e046d39ccc7112cd0");
}

void memfd_writer_matches_the_golden_digest()
{
    const Contract contract = contract_of(2);
    const Geometry g = geometry(contract.mode);
    CHECK(g.width == 1280 && g.height == 960 && g.y_stride == 1280 && g.uv_stride == 1280);
    CHECK(g.bytes_per_frame() == 1843200);
    const int fd = output_memfd(contract);
    {
        OutputImage image(fd, contract);
        CHECK(append_pattern(image, g, 0, 10, 1280));
        // Without the header the image is no claim yet.
        CHECK(contents(fd, contract)[0] == 0);
        CHECK(append_pattern(image, g, 1, 13, 1280));
        CHECK(image.written() == 2);
        CHECK(image.finish());
    }
    const std::vector<uint8_t> bytes = contents(fd, contract);
    close(fd);
    CHECK(bytes.size() == 64 + 2 * (64 + 1843200));
    // The header and each record, field by field, as memfd.rs reads them.
    CHECK(std::memcmp(bytes.data(), "B2LABRG1", 8) == 0);
    CHECK(u32_at(bytes, 8) == 1 && u32_at(bytes, 12) == 64 && u64_at(bytes, 16) == kContractId);
    CHECK(u32_at(bytes, 24) == 2 && u32_at(bytes, 28) == 1280 && u32_at(bytes, 32) == 960);
    CHECK(u32_at(bytes, 36) == 1280 && u32_at(bytes, 40) == 1280 && u32_at(bytes, 44) == 1843200);
    CHECK(std::all_of(bytes.begin() + 48, bytes.begin() + 64, [](uint8_t b) { return b == 0; }));
    for (uint32_t k = 0; k < 2; k++) {
        const size_t at = 64 + k * (64 + 1843200ULL);
        CHECK(u32_at(bytes, at) == 10 + 3 * k && u32_at(bytes, at + 4) == 0);
        CHECK(u64_at(bytes, at + 8) == 1'000'000'000ULL + k * 33'333'333ULL);
        CHECK(std::all_of(bytes.begin() + at + 16, bytes.begin() + at + 32, [](uint8_t b) { return b == 0; }));
        const std::span<const uint8_t> frame(bytes.data() + at + 64, 1843200);
        const auto digest = sha256(frame);
        CHECK(std::equal(digest.begin(), digest.end(), bytes.begin() + at + 32));
        CHECK(frame[0] == k && frame[1281] == static_cast<uint8_t>(2 + k) && frame[1280 * 960] == k);
    }
    // The whole image against the committed digest.
    std::string want;
    if (FILE *f = golden_path ? std::fopen(golden_path, "re") : nullptr) {
        char line[128] = {};
        if (std::fgets(line, sizeof(line), f))
            want.assign(line, std::strcspn(line, " \n"));
        std::fclose(f);
    }
    CHECK(want.size() == 64);
    CHECK(hex(sha256(bytes)) == want);
}

void sequences_must_increase()
{
    const Contract contract = contract_of(3, Mode::Unit640x480);
    const Geometry g = geometry(contract.mode);
    CHECK(g.width == 640 && g.height == 480 && g.bytes_per_frame() == 460800);
    const int fd = output_memfd(contract);
    OutputImage image(fd, contract);
    // No header without a frame.
    CHECK(!image.finish());
    CHECK(append_pattern(image, g, 0, 5, 640));
    // Not the same sequence again, and not a lower one; the frame is not stored.
    CHECK(!append_pattern(image, g, 1, 5, 640) && !append_pattern(image, g, 1, 4, 640) && image.written() == 1);
    // A gap is a dropped frame, not a fault.
    CHECK(append_pattern(image, g, 1, 9, 640) && append_pattern(image, g, 2, 4000000000U, 640));
    // The budget is the image's size: no fourth frame.
    CHECK(!append_pattern(image, g, 3, 4000000001U, 640) && image.written() == 3);
    CHECK(image.finish());
    const std::vector<uint8_t> bytes = contents(fd, contract);
    CHECK(u32_at(bytes, 24) == 3);
    const size_t step = 64 + 460800;
    CHECK(u32_at(bytes, 64) == 5 && u32_at(bytes, 64 + step) == 9 && u32_at(bytes, 64 + 2 * step) == 4000000000U);
    close(fd);
    // The header names the frames written, not the budget; the unused slot stays as the launcher made it.
    const Contract roomy = contract_of(3, Mode::Unit640x480);
    const int partial = output_memfd(roomy);
    OutputImage two(partial, roomy);
    CHECK(append_pattern(two, g, 0, 1, 640) && append_pattern(two, g, 1, 2, 640) && two.finish());
    const std::vector<uint8_t> part = contents(partial, roomy);
    CHECK(u32_at(part, 24) == 2);
    CHECK(std::all_of(part.begin() + 64 + 2 * step, part.end(), [](uint8_t b) { return b == 0; }));
    close(partial);
    // A sequence of zero is a valid first frame.
    const Contract one = contract_of(1, Mode::Unit640x480);
    const int first = output_memfd(one);
    OutputImage zero(first, one);
    CHECK(append_pattern(zero, g, 0, 0, 640) && zero.finish());
    close(first);
}

void rows_are_packed_from_wider_strides()
{
    const Contract contract = contract_of(1, Mode::Unit640x480);
    const Geometry g = geometry(contract.mode);
    const int packed = output_memfd(contract), wide = output_memfd(contract);
    OutputImage a(packed, contract), b(wide, contract);
    CHECK(append_pattern(a, g, 7, 1, 640) && a.finish());
    // The same picture at a 704-byte stride: the image holds the 640 bytes of each row.
    CHECK(append_pattern(b, g, 7, 1, 704) && b.finish());
    CHECK(contents(packed, contract) == contents(wide, contract));
    // A stride narrower than the frame, or a missing plane, is refused.
    const Planes p = pattern(g, 0, 640);
    OutputImage c(packed, contract);
    CHECK(!c.append(1, 0, p.y, 639, p.uv, 640));
    CHECK(!c.append(1, 0, p.y, 640, p.uv, 639));
    CHECK(!c.append(1, 0, {}, 640, p.uv, 640) && !c.append(1, 0, p.y, 640, {}, 640));
    CHECK(c.written() == 0);
    close(packed);
    close(wide);
}

void short_planes_are_refused()
{
    const Contract contract = contract_of(1, Mode::Unit640x480);
    const Geometry g = geometry(contract.mode);
    const Planes p640 = pattern(g, 0, 640);
    const Planes p704 = pattern(g, 0, 704);
    const int fd = output_memfd(contract);
    OutputImage image(fd, contract);
    // Keep full backing allocations behind short spans so RED assertions run safely without OOB reads.
    CHECK(!image.append(1, 0, std::span<const uint8_t>(p640.y.data(), p640.y.size() - 1), 640, p640.uv, 640));
    CHECK(!image.append(2, 0, p640.y, 640, std::span<const uint8_t>(p640.uv.data(), p640.uv.size() - 1), 640));
    CHECK(!image.append(3, 0, std::span<const uint8_t>(p704.y.data(), p704.y.size() - 1), 704, p704.uv, 704));
    CHECK(!image.append(4, 0, p704.y, 704, std::span<const uint8_t>(p704.uv.data(), p704.uv.size() - 1), 704));
    CHECK(!planes_fit(g, p640.y.size(), std::numeric_limits<size_t>::max(), p640.uv.size(), 640));
    CHECK(!planes_fit(g, p640.y.size(), 640, p640.uv.size(), std::numeric_limits<size_t>::max()));
    CHECK(image.written() == 0);
    CHECK(image.append(5, 0, p640.y, 640, p640.uv, 640) && image.written() == 1);
    close(fd);
}

void short_or_oversized_payloads_are_refused()
{
    const Geometry g = geometry(Mode::Unit640x480);
    const size_t y640 = 640U * 480U;
    const size_t uv640 = 640U * 240U;
    const size_t y704 = 704U * 480U;
    const size_t uv704 = 704U * 240U;
    CHECK(payload_fits(g, y640, y640, 640, uv640, uv640, 640));
    CHECK(payload_fits(g, y640, y640 + 4096, 640, uv640, uv640 + 4096, 640));
    CHECK(!payload_fits(g, y640 - 1, y640, 640, uv640, uv640, 640));
    CHECK(!payload_fits(g, y640, y640, 640, uv640 - 1, uv640, 640));
    CHECK(!payload_fits(g, 0, y640, 640, uv640, uv640, 640));
    CHECK(!payload_fits(g, y640, y640, 640, 0, uv640, 640));
    CHECK(!payload_fits(g, y640 + 1, y640, 640, uv640, uv640, 640));
    CHECK(!payload_fits(g, y640, y640, 640, uv640 + 1, uv640, 640));
    CHECK(payload_fits(g, y704, y704, 704, uv704, uv704, 704));
    CHECK(!payload_fits(g, y704 - 1, y704, 704, uv704, uv704, 704));
    CHECK(!payload_fits(g, y704, y704, 704, uv704 - 1, uv704, 704));
    CHECK(!payload_fits(g, y704 + 1, y704, 704, uv704, uv704, 704));
    CHECK(!payload_fits(g, y640, y640, std::numeric_limits<size_t>::max(), uv640, uv640, 640));
}

void failed_writes_are_final()
{
    const Contract contract = contract_of(2, Mode::Unit640x480);
    const Geometry g = geometry(contract.mode);
    // A descriptor that cannot be written: nothing is claimed, then or later.
    const int fd = output_memfd(contract);
    const int readonly = open(("/proc/self/fd/" + std::to_string(fd)).c_str(), O_RDONLY | O_CLOEXEC);
    CHECK(readonly >= 0);
    OutputImage image(readonly, contract);
    CHECK(!append_pattern(image, g, 0, 1, 640) && image.written() == 0);
    CHECK(!append_pattern(image, g, 0, 2, 640) && !image.finish());
    const std::vector<uint8_t> bytes = contents(fd, contract);
    CHECK(std::all_of(bytes.begin(), bytes.end(), [](uint8_t b) { return b == 0; }));
    close(readonly);
    close(fd);
    // An image smaller than the contract (a launcher that sized it wrongly) fails at the frame that does not fit.
    const int small = memfd_create("book2-lab-rgb-small", MFD_CLOEXEC | MFD_ALLOW_SEALING);
    CHECK(ftruncate(small, 64 + 64 + 460800) == 0 && fcntl(small, F_ADD_SEALS, F_SEAL_GROW | F_SEAL_SHRINK) == 0);
    OutputImage tight(small, contract);
    CHECK(append_pattern(tight, g, 0, 1, 640));
    CHECK(!append_pattern(tight, g, 1, 2, 640) && tight.written() == 1 && !tight.finish());
    close(small);
}

// A reservation with the front role's nodes and two bound launches.
book2lab::Reservation bound_reservation()
{
    using book2lab::Node;
    book2lab::Reservation r;
    auto media = [&](const char *role, const char *path) {
        Node n;
        n.media = true;
        n.role = role;
        n.path = path;
        r.nodes.push_back(n);
    };
    auto node = [&](const char *entity, const char *path) {
        Node n;
        n.entity = entity;
        n.path = path;
        r.nodes.push_back(n);
    };
    media("cio2", "/dev/media0");
    media("imgu", "/dev/media1");
    node("ov5693_2-0036", "/dev/v4l-subdev3");
    node("ipu3-csi2_0", "/dev/v4l-subdev0");
    node("ipu3-cio2_0", "/dev/video0");
    node("ipu3-imgu_1", "/dev/v4l-subdev8");
    node("ipu3-imgu_1_viewfinder", "/dev/video13");
    for (uint32_t n : {1U, 2U}) {
        book2lab::BoundPath home, verdict;
        home.path = "/run/book2-lab/journal/helper-home." + std::to_string(n);
        verdict.path = "/run/book2-lab/journal/guard-verdict." + std::to_string(n);
        r.helper_bindings[n] = {home, verdict};
    }
    return r;
}

// What one system call gets from a classic BPF program.
uint32_t run_filter(const std::vector<sock_filter> &f, uint32_t arch, int nr, uint64_t arg0 = 0, uint64_t arg1 = 0,
                    uint64_t arg2 = 0)
{
    seccomp_data data {};
    data.arch = arch;
    data.nr = nr;
    data.args[0] = arg0;
    data.args[1] = arg1;
    data.args[2] = arg2;
    uint32_t a = 0;
    for (size_t pc = 0; pc < f.size(); pc++) {
        const sock_filter &i = f[pc];
        switch (i.code) {
        case BPF_LD | BPF_W | BPF_ABS:
            std::memcpy(&a, reinterpret_cast<const uint8_t *>(&data) + i.k, 4);
            break;
        case BPF_JMP | BPF_JEQ | BPF_K:
            pc += a == i.k ? i.jt : i.jf;
            break;
        case BPF_JMP | BPF_JSET | BPF_K:
            pc += (a & i.k) ? i.jt : i.jf;
            break;
        case BPF_RET | BPF_K:
            return i.k;
        default:
            CHECK(!"an instruction the test cannot run");
            return 0xdeadbeef;
        }
    }
    CHECK(!"the filter ran off its end");
    return 0xdeadbeef;
}

void helper_rights_are_within_the_design()
{
    // The Landlock rules: the reserved front role, the launch's own pair, the image and nothing else.
    const book2lab::Reservation r = bound_reservation();
    const std::vector<PathRule> rules = landlock_rules(r, 2);
    const uint64_t node = LANDLOCK_ACCESS_FS_READ_FILE | LANDLOCK_ACCESS_FS_WRITE_FILE | LANDLOCK_ACCESS_FS_IOCTL_DEV;
    const uint64_t read = LANDLOCK_ACCESS_FS_READ_FILE, list = LANDLOCK_ACCESS_FS_READ_DIR;
    const std::vector<PathRule> want = {
        {"/dev/media0", node}, {"/dev/media1", node}, {"/dev/v4l-subdev3", node}, {"/dev/v4l-subdev0", node},
        {"/dev/video0", node}, {"/dev/v4l-subdev8", node}, {"/dev/video13", node},
        {"/run/book2-lab/reservation", read},
        {"/sys/bus/media/devices", list},
        {"/sys/devices", read},
        {"/usr/lib", read | LANDLOCK_ACCESS_FS_EXECUTE},
        {"/usr/lib/libcamera/ipa", list},
        {"/usr/share/libcamera", read},
        {"/run/book2-lab/journal/helper-home.2", list},
        {"/run/book2-lab/journal/guard-verdict.2", LANDLOCK_ACCESS_FS_WRITE_FILE},
    };
    CHECK(rules == want);
    // The other launch's pair is not reachable, and an unbound launch has no rules at all.
    for (const PathRule &rule : rules)
        CHECK(rule.path.find(".1") == std::string::npos);
    CHECK(landlock_rules(r, 1) != rules && landlock_rules(r, 1).size() == rules.size());
    CHECK(landlock_rules(r, 3).empty() && landlock_rules(r, 0).empty());
    CHECK(landlock_rules(book2lab::Reservation {}, 1).empty());
    // Every right is handled, so denied without a rule, and no rule makes, removes, relinks or truncates.
    const uint64_t handled = handled_access();
    for (uint64_t right : {LANDLOCK_ACCESS_FS_EXECUTE, LANDLOCK_ACCESS_FS_WRITE_FILE, LANDLOCK_ACCESS_FS_READ_FILE,
                           LANDLOCK_ACCESS_FS_READ_DIR, LANDLOCK_ACCESS_FS_REMOVE_DIR, LANDLOCK_ACCESS_FS_REMOVE_FILE,
                           LANDLOCK_ACCESS_FS_MAKE_CHAR, LANDLOCK_ACCESS_FS_MAKE_DIR, LANDLOCK_ACCESS_FS_MAKE_REG,
                           LANDLOCK_ACCESS_FS_MAKE_SOCK, LANDLOCK_ACCESS_FS_MAKE_FIFO, LANDLOCK_ACCESS_FS_MAKE_BLOCK,
                           LANDLOCK_ACCESS_FS_MAKE_SYM, LANDLOCK_ACCESS_FS_REFER, LANDLOCK_ACCESS_FS_TRUNCATE,
                           LANDLOCK_ACCESS_FS_IOCTL_DEV})
        CHECK((handled & right) == right);
    const uint64_t grantable = LANDLOCK_ACCESS_FS_EXECUTE | LANDLOCK_ACCESS_FS_WRITE_FILE | LANDLOCK_ACCESS_FS_READ_FILE |
                               LANDLOCK_ACCESS_FS_READ_DIR | LANDLOCK_ACCESS_FS_IOCTL_DEV;
    CHECK(grantable_access() == grantable);
    for (const PathRule &rule : rules)
        CHECK(rule.access && (rule.access & ~grantable) == 0);
    // Only the device nodes may be written or driven, and only the verdict file besides.
    for (const PathRule &rule : rules) {
        const bool device = rule.path.rfind("/dev/", 0) == 0;
        CHECK(((rule.access & LANDLOCK_ACCESS_FS_IOCTL_DEV) != 0) == device);
        CHECK(((rule.access & LANDLOCK_ACCESS_FS_WRITE_FILE) != 0) ==
              (device || rule.path == "/run/book2-lab/journal/guard-verdict.2"));
    }

    // F_H: no process creation, exec, ptrace or socket in the allowed list, in any build.
    const auto allowed = helper_syscalls();
    const auto killed = helper_killed_syscalls();
    for (int nr : {SYS_fork, SYS_vfork, SYS_clone, SYS_clone3, SYS_execve, SYS_execveat, SYS_ptrace, SYS_socket,
                   SYS_socketpair, SYS_connect, SYS_bind, SYS_listen, SYS_accept, SYS_accept4, SYS_seccomp,
                   SYS_landlock_create_ruleset, SYS_landlock_add_rule, SYS_landlock_restrict_self, SYS_open,
                   SYS_creat, SYS_unlink, SYS_unlinkat, SYS_rename, SYS_renameat, SYS_renameat2, SYS_mkdir,
                   SYS_mkdirat, SYS_link, SYS_linkat, SYS_symlink, SYS_symlinkat, SYS_chmod, SYS_fchmod, SYS_chown,
                   SYS_truncate, SYS_ftruncate, SYS_memfd_create, SYS_mount, SYS_unshare, SYS_setns, SYS_setuid,
                   SYS_setresuid, SYS_capset, SYS_kill, SYS_bpf, SYS_io_uring_setup, SYS_process_vm_readv,
                   SYS_process_vm_writev, SYS_perf_event_open, SYS_init_module, SYS_finit_module, SYS_kexec_load})
        CHECK(std::find(allowed.begin(), allowed.end(), nr) == allowed.end());
    for (int nr : {SYS_fork, SYS_vfork, SYS_execve, SYS_execveat, SYS_ptrace, SYS_socket, SYS_socketpair, SYS_connect,
                   SYS_bind, SYS_listen, SYS_accept, SYS_accept4})
        CHECK(std::find(killed.begin(), killed.end(), nr) != killed.end());
    for (int nr : killed)
        CHECK(std::find(allowed.begin(), allowed.end(), nr) == allowed.end());
    // What a burst needs beyond discovery.
    for (int nr : {SYS_pwrite64, SYS_sendto, SYS_ioctl, SYS_mmap, SYS_munmap, SYS_futex, SYS_poll, SYS_exit_group})
        CHECK(nr == SYS_ioctl || std::find(allowed.begin(), allowed.end(), nr) != allowed.end());

    // The program itself, on the calls that matter.
    const std::vector<sock_filter> f = helper_filter();
    CHECK(!f.empty() && f.size() <= BPF_MAXINSNS);
    const uint32_t x86 = AUDIT_ARCH_X86_64, kill = SECCOMP_RET_KILL_PROCESS, allow = SECCOMP_RET_ALLOW;
    const uint32_t other = helper_filter_logs() ? SECCOMP_RET_LOG : kill;
    for (int nr : killed)
        CHECK(run_filter(f, x86, nr) == kill);
    for (int nr : allowed)
        CHECK(run_filter(f, x86, nr) == allow);
    // A thread is admitted, a process is not, and clone3 cannot be read: glibc falls back to clone.
    CHECK(run_filter(f, x86, SYS_clone, CLONE_VM | CLONE_THREAD | CLONE_SIGHAND) == allow);
    CHECK(run_filter(f, x86, SYS_clone, CLONE_VM | CLONE_SIGHAND) == kill);
    CHECK(run_filter(f, x86, SYS_clone, 0) == kill);
    CHECK(run_filter(f, x86, SYS_clone3) == (SECCOMP_RET_ERRNO | ENOSYS));
    // Another architecture's numbering is never read.
    CHECK(run_filter(f, AUDIT_ARCH_I386, SYS_read) == kill);
    // A device request passes only when the guard knows it, whole 64 bits compared.
    // TCGETS2 / TCGETS (glibc isatty on stderr) get ENOTTY instead of entering ioctl dispatch.
    const std::vector<unsigned long> ioctls = helper_ioctls();
    CHECK(std::find(ioctls.begin(), ioctls.end(), static_cast<unsigned long>(TCGETS2)) == ioctls.end());
    CHECK(std::find(ioctls.begin(), ioctls.end(), static_cast<unsigned long>(TCGETS)) == ioctls.end());
    CHECK(run_filter(f, x86, SYS_ioctl, 2, TCGETS2) == (SECCOMP_RET_ERRNO | ENOTTY));
    CHECK(run_filter(f, x86, SYS_ioctl, 2, static_cast<uint64_t>(TCGETS2) | (1ULL << 32)) == other);
    CHECK(run_filter(f, x86, SYS_ioctl, 2, TCGETS) == (SECCOMP_RET_ERRNO | ENOTTY));
    CHECK(run_filter(f, x86, SYS_ioctl, 2, static_cast<uint64_t>(TCGETS) | (1ULL << 32)) == other);
    for (unsigned long request : {VIDIOC_QUERYCAP, VIDIOC_REQBUFS, VIDIOC_QBUF, VIDIOC_DQBUF, VIDIOC_STREAMON,
                                  VIDIOC_STREAMOFF, VIDIOC_S_FMT, VIDIOC_S_EXT_CTRLS, VIDIOC_SUBSCRIBE_EVENT,
                                  VIDIOC_UNSUBSCRIBE_EVENT, VIDIOC_DQEVENT, VIDIOC_EXPBUF, VIDIOC_QUERYBUF,
                                  MEDIA_IOC_SETUP_LINK, MEDIA_IOC_G_TOPOLOGY})
        CHECK(std::find(ioctls.begin(), ioctls.end(), request) != ioctls.end());
    for (unsigned long request : ioctls) {
        CHECK(book2lab::guard_class(request, true) != book2lab::GuardClass::Unknown);
        CHECK(run_filter(f, x86, SYS_ioctl, 5, request) == allow);
        CHECK(run_filter(f, x86, SYS_ioctl, 5, request | (1ULL << 32)) == other);
    }
    for (unsigned long request : {VIDIOC_S_CTRL, VIDIOC_S_PARM, VIDIOC_TRY_FMT, static_cast<unsigned long>(TIOCSTI),
                                  static_cast<unsigned long>(FIONREAD)}) {
        CHECK(std::find(ioctls.begin(), ioctls.end(), request) == ioctls.end());
        CHECK(run_filter(f, x86, SYS_ioctl, 5, request) == other);
    }
    // Anything unnamed takes the build's default: killed for evidence, logged for the enumeration.
    for (int nr : {SYS_open, SYS_unlink, SYS_mount, SYS_setuid, SYS_kill, SYS_bpf, SYS_seccomp, 100000})
        CHECK(run_filter(f, x86, nr) == other);
#ifdef BOOK2_LAB_DEV_SECCOMP_LOG
    CHECK(helper_filter_logs());
#else
    CHECK(!helper_filter_logs());
#endif
}

// Runs `body` in a child, which by default cannot gain privileges; returns its wait status.
int in_child(const std::function<int()> &body, bool no_new_privs = true)
{
    std::fflush(nullptr);
    const pid_t pid = fork();
    CHECK(pid >= 0);
    if (pid == 0) {
        if (no_new_privs && prctl(PR_SET_NO_NEW_PRIVS, 1, 0, 0, 0) != 0)
            _exit(100);
        _exit(body());
    }
    int status = 0;
    CHECK(waitpid(pid, &status, 0) == pid);
    return status;
}

bool exited_with(int status, int code)
{
    return WIFEXITED(status) && WEXITSTATUS(status) == code;
}

bool killed_by_filter(int status)
{
    return WIFSIGNALED(status) && WTERMSIG(status) == SIGSYS;
}

void sandbox_holds_in_a_child()
{
    // Without no_new_privs the helper is refused, whatever it holds.
    CHECK(require_unprivileged() == -EPERM);
    // With it, the effective, permitted and inheritable sets must all be empty. A desktop session may
    // hand its processes an inheritable bit (CAP_WAKE_ALARM here); lowering that set needs no privilege.
    auto capabilities = [](__user_cap_data_struct *data) {
        __user_cap_header_struct header {};
        header.version = _LINUX_CAPABILITY_VERSION_3;
        return syscall(SYS_capget, &header, data) == 0;
    };
    __user_cap_data_struct held[_LINUX_CAPABILITY_U32S_3] {};
    CHECK(capabilities(held));
    CHECK(!held[0].effective && !held[1].effective && !held[0].permitted && !held[1].permitted);
    if (held[0].inheritable || held[1].inheritable)
        CHECK(exited_with(in_child([] { return require_unprivileged() == -EPERM ? 0 : 1; }), 0));
    const auto with_empty_sets = [](int want) {
        return [want] {
            __user_cap_header_struct header {};
            header.version = _LINUX_CAPABILITY_VERSION_3;
            __user_cap_data_struct none[_LINUX_CAPABILITY_U32S_3] {};
            if (syscall(SYS_capset, &header, none) != 0)
                return 2;
            return require_unprivileged() == want ? 0 : 1;
        };
    };
    CHECK(exited_with(in_child(with_empty_sets(0)), 0));
    // Empty sets are not enough: a process that may still gain privileges is refused.
    CHECK(exited_with(in_child(with_empty_sets(-EPERM), false), 0));

    // Landlock: a granted file opens as granted, everything else is denied, and a missing path refuses it all.
    char dir[] = "/tmp/book2-lab-helper-XXXXXX";
    CHECK(mkdtemp(dir) != nullptr);
    const std::string root = dir, granted = root + "/granted", writable = root + "/verdict", denied = root + "/denied";
    for (const std::string &path : {granted, writable, denied}) {
        const int fd = open(path.c_str(), O_WRONLY | O_CREAT | O_EXCL | O_CLOEXEC, 0600);
        CHECK(fd >= 0);
        close(fd);
    }
    const std::string home = root + "/home";
    CHECK(mkdir(home.c_str(), 0700) == 0);
    const std::vector<PathRule> rules = {
        {granted, LANDLOCK_ACCESS_FS_READ_FILE},
        {writable, LANDLOCK_ACCESS_FS_WRITE_FILE},
        {home, LANDLOCK_ACCESS_FS_READ_DIR},
    };
    const int status = in_child([&] {
        if (install_landlock(rules) != 0)
            return 10;
        auto opens = [](const std::string &path, int flags) {
            const int fd = open(path.c_str(), flags | O_CLOEXEC);
            if (fd >= 0)
                close(fd);
            return fd >= 0 ? 0 : errno;
        };
        if (opens(granted, O_RDONLY) != 0 || opens(granted, O_WRONLY) != EACCES)
            return 11;
        if (opens(writable, O_WRONLY | O_APPEND) != 0 || opens(writable, O_RDONLY) != EACCES ||
            opens(writable, O_WRONLY | O_TRUNC) != EACCES)
            return 12;
        if (opens(denied, O_RDONLY) != EACCES || opens("/etc/passwd", O_RDONLY) != EACCES)
            return 13;
        if (opens(home, O_RDONLY | O_DIRECTORY) != 0 || opens(root, O_RDONLY | O_DIRECTORY) != EACCES)
            return 14;
        // Nothing can be made or removed, in the listed home or anywhere.
        if (open((home + "/new").c_str(), O_WRONLY | O_CREAT | O_CLOEXEC, 0600) >= 0 || errno != EACCES)
            return 15;
        if (unlink(denied.c_str()) == 0 || errno != EACCES || mkdir((root + "/d").c_str(), 0700) == 0)
            return 16;
        return 0;
    });
    CHECK(exited_with(status, 0));
    if (!exited_with(status, 0))
        std::fprintf(stderr, "landlock child status %d (exit %d)\n", status, WIFEXITED(status) ? WEXITSTATUS(status) : -1);
    CHECK(exited_with(in_child([&] {
        std::vector<PathRule> missing = rules;
        missing.push_back({root + "/absent", LANDLOCK_ACCESS_FS_READ_FILE});
        // Refused as a whole: the granted file is still readable only because nothing was restricted.
        return install_landlock(missing) == -ENOENT ? 0 : 1;
    }), 0));
    CHECK(exited_with(in_child([&] {
        // A right outside the grantable set is not a rule this helper may write, though the kernel
        // would take it on a directory: refused, and nothing restricted.
        const std::vector<PathRule> making = {{home, LANDLOCK_ACCESS_FS_READ_DIR | LANDLOCK_ACCESS_FS_MAKE_REG}};
        const std::vector<PathRule> empty = {{granted, 0}};
        if (install_landlock(making) != -EINVAL || install_landlock(empty) != -EINVAL)
            return 1;
        const int fd = open(denied.c_str(), O_RDONLY | O_CLOEXEC);
        return fd >= 0 ? 0 : 2;
    }), 0));
    for (const std::string &path : {granted, writable, denied})
        unlink(path.c_str());
    rmdir(home.c_str());
    rmdir(root.c_str());

    // F_H in a real process: threads and device-free work go on, the forbidden calls kill.
    if (helper_filter_logs()) {
        std::printf("     (log-mode build: the kill probes of unnamed calls are skipped)\n");
    }
    CHECK(exited_with(in_child([] {
        if (install_filter() != 0)
            return 20;
        if (isatty(STDERR_FILENO) != 0 || errno != ENOTTY)
            return 19;
        char byte = 0;
        const int fd = open("/dev/null", O_WRONLY | O_CLOEXEC);
        if (fd < 0 || write(fd, &byte, 1) != 1 || close(fd) != 0)
            return 21;
        return getpid() > 0 ? 0 : 22;
    }), 0));
    CHECK(killed_by_filter(in_child([] { return install_filter() != 0 ? 30 : (fork(), 31); })));
    CHECK(killed_by_filter(in_child([] {
        return install_filter() != 0 ? 30 : (socket(AF_INET, SOCK_STREAM, 0), 31);
    })));
    CHECK(killed_by_filter(in_child([] {
        return install_filter() != 0 ? 30 : (socket(AF_UNIX, SOCK_SEQPACKET, 0), 31);
    })));
    CHECK(killed_by_filter(in_child([] {
        if (install_filter() != 0)
            return 30;
        char *const argv[] = {const_cast<char *>("/bin/true"), nullptr};
        execve("/bin/true", argv, nullptr);
        return 31;
    })));
    CHECK(killed_by_filter(in_child([] {
        return install_filter() != 0 ? 30 : (static_cast<void>(syscall(SYS_ptrace, 0, 0, 0, 0)), 31);
    })));
    if (!helper_filter_logs()) {
        CHECK(killed_by_filter(in_child([] {
            if (install_filter() != 0)
                return 30;
            int unused = 0;
            ioctl(0, FIONREAD, &unused);
            return 31;
        })));
        CHECK(killed_by_filter(in_child([] {
            return install_filter() != 0 ? 30 : (static_cast<void>(syscall(SYS_getpriority, 0, 0)), 31);
        })));
    }
}

void launcher_rights_are_a_superset_of_helper()
{
    const std::vector<sock_filter> fh = helper_filter();
    const std::vector<sock_filter> fl = launcher_filter();
    CHECK(!fl.empty() && fl.size() <= BPF_MAXINSNS);
    CHECK(launcher_filter_logs() == helper_filter_logs());

    const uint32_t x86 = AUDIT_ARCH_X86_64, kill = SECCOMP_RET_KILL_PROCESS, allow = SECCOMP_RET_ALLOW;
    const uint32_t other = launcher_filter_logs() ? SECCOMP_RET_LOG : kill;

    // Every call or ioctl F_H admits is admitted identically by F_L (F_H <= F_L).
    for (int nr : helper_syscalls()) {
        CHECK(run_filter(fh, x86, nr) == allow);
        CHECK(run_filter(fl, x86, nr) == allow);
    }
    CHECK(run_filter(fh, x86, SYS_clone, CLONE_VM | CLONE_THREAD | CLONE_SIGHAND) == allow);
    CHECK(run_filter(fl, x86, SYS_clone, CLONE_VM | CLONE_THREAD | CLONE_SIGHAND) == allow);
    CHECK(run_filter(fh, x86, SYS_clone3) == (SECCOMP_RET_ERRNO | ENOSYS));
    CHECK(run_filter(fl, x86, SYS_clone3) == (SECCOMP_RET_ERRNO | ENOSYS));
    for (unsigned long request : helper_ioctls()) {
        CHECK(run_filter(fh, x86, SYS_ioctl, 5, request) == allow);
        CHECK(run_filter(fl, x86, SYS_ioctl, 5, request) == allow);
        CHECK(run_filter(fh, x86, SYS_ioctl, 5, request | (1ULL << 32)) == other);
        CHECK(run_filter(fl, x86, SYS_ioctl, 5, request | (1ULL << 32)) == other);
    }
    CHECK(run_filter(fh, x86, SYS_ioctl, 2, TCGETS2) == (SECCOMP_RET_ERRNO | ENOTTY));
    CHECK(run_filter(fl, x86, SYS_ioctl, 2, TCGETS2) == (SECCOMP_RET_ERRNO | ENOTTY));
    CHECK(run_filter(fl, x86, SYS_ioctl, 2, static_cast<uint64_t>(TCGETS2) | (1ULL << 32)) == other);
    CHECK(run_filter(fh, x86, SYS_ioctl, 2, TCGETS) == (SECCOMP_RET_ERRNO | ENOTTY));
    CHECK(run_filter(fl, x86, SYS_ioctl, 2, TCGETS) == (SECCOMP_RET_ERRNO | ENOTTY));
    CHECK(run_filter(fl, x86, SYS_ioctl, 2, static_cast<uint64_t>(TCGETS) | (1ULL << 32)) == other);

    // Exact launcher contract: killed calls, domain-bounded socketpair, option-bounded setsockopt,
    // spawn/memfd/wait/Landlock syscalls, and fail-closed default.
    CHECK(run_filter(fl, AUDIT_ARCH_I386, SYS_read) == kill);
    const auto l_allowed = launcher_syscalls();
    const auto l_killed = launcher_killed_syscalls();
    for (int nr : {SYS_ptrace, SYS_process_vm_readv, SYS_process_vm_writev, SYS_kexec_load, SYS_kexec_file_load,
                   SYS_init_module, SYS_finit_module, SYS_delete_module, SYS_bpf, SYS_mount, SYS_umount2,
                   SYS_pivot_root, SYS_unshare, SYS_setns, SYS_reboot, SYS_swapon, SYS_swapoff,
                   SYS_perf_event_open, SYS_fork, SYS_vfork, SYS_execveat, SYS_socket, SYS_connect,
                   SYS_bind, SYS_listen, SYS_accept, SYS_accept4})
        CHECK(std::find(l_killed.begin(), l_killed.end(), nr) != l_killed.end());
    for (int nr : l_killed) {
        CHECK(std::find(l_allowed.begin(), l_allowed.end(), nr) == l_allowed.end());
        CHECK(run_filter(fl, x86, nr) == kill);
    }
    for (int nr : {SYS_ftruncate, SYS_execve, SYS_clone, SYS_memfd_create, SYS_pidfd_open, SYS_pidfd_send_signal,
                   SYS_close_range, SYS_wait4, SYS_waitid, SYS_recvfrom, SYS_recvmsg, SYS_getsockopt, SYS_capget,
                   SYS_landlock_create_ruleset, SYS_landlock_add_rule, SYS_landlock_restrict_self}) {
        CHECK(std::find(l_allowed.begin(), l_allowed.end(), nr) != l_allowed.end());
        CHECK(run_filter(fl, x86, nr) == allow);
    }
    CHECK(run_filter(fl, x86, SYS_clone, 0) == allow);
    CHECK(run_filter(fl, x86, SYS_socketpair, AF_UNIX) == allow);
    CHECK(run_filter(fl, x86, SYS_socketpair, AF_INET) == kill);
    CHECK(run_filter(fl, x86, SYS_socketpair, AF_INET6) == kill);
    CHECK(run_filter(fl, x86, SYS_socketpair, static_cast<uint64_t>(AF_UNIX) | (1ULL << 32)) == kill);
    CHECK(run_filter(fl, x86, SYS_setsockopt, 3, SOL_SOCKET, SO_PASSCRED) == allow);
    CHECK(run_filter(fl, x86, SYS_setsockopt, 3, SOL_SOCKET, SO_REUSEADDR) == other);
    CHECK(run_filter(fl, x86, SYS_setsockopt, 3, IPPROTO_TCP, SO_PASSCRED) == other);
    CHECK(run_filter(fl, x86, SYS_setsockopt, 3, static_cast<uint64_t>(SOL_SOCKET) | (1ULL << 32), SO_PASSCRED) == other);
    CHECK(run_filter(fl, x86, SYS_setsockopt, 3, SOL_SOCKET, static_cast<uint64_t>(SO_PASSCRED) | (1ULL << 32)) == other);
    for (int nr : {SYS_seccomp, SYS_open, SYS_unlink, SYS_setuid, SYS_getpriority, 100000}) {
        CHECK(std::find(l_allowed.begin(), l_allowed.end(), nr) == l_allowed.end());
        CHECK(run_filter(fl, x86, nr) == other);
    }

    auto install_fl = [] {
        std::vector<sock_filter> filter = launcher_filter();
        if (filter.empty())
            return -E2BIG;
        sock_fprog prog = {static_cast<unsigned short>(filter.size()), filter.data()};
        return prctl(PR_SET_SECCOMP, SECCOMP_MODE_FILTER, &prog) == 0 ? 0 : -errno;
    };
    CHECK(exited_with(in_child([&] {
        if (install_fl() != 0)
            return 20;
        int pair[2] = {-1, -1};
        if (socketpair(AF_UNIX, SOCK_SEQPACKET | SOCK_CLOEXEC, 0, pair) != 0)
            return 21;
        int on = 1;
        if (setsockopt(pair[0], SOL_SOCKET, SO_PASSCRED, &on, sizeof(on)) != 0)
            return 22;
        close(pair[0]);
        close(pair[1]);
        const int memfd = memfd_create("book2-lab-fl-test", MFD_CLOEXEC | MFD_ALLOW_SEALING);
        if (memfd < 0 || ftruncate(memfd, 4096) != 0)
            return 23;
        close(memfd);
        if (isatty(STDERR_FILENO) != 0 || errno != ENOTTY)
            return 24;
        return 0;
    }), 0));
    CHECK(killed_by_filter(in_child([&] {
        return install_fl() != 0 ? 30 : (socket(AF_INET, SOCK_STREAM, 0), 31);
    })));
    CHECK(killed_by_filter(in_child([&] {
        int pair[2] = {-1, -1};
        return install_fl() != 0 ? 30 : (socketpair(AF_INET, SOCK_STREAM, 0, pair), 31);
    })));
    CHECK(killed_by_filter(in_child([&] {
        return install_fl() != 0 ? 30 : (static_cast<void>(syscall(SYS_ptrace, 0, 0, 0, 0)), 31);
    })));
    if (!launcher_filter_logs()) {
        CHECK(killed_by_filter(in_child([&] {
            if (install_fl() != 0)
                return 30;
            int pair[2] = {-1, -1};
            if (socketpair(AF_UNIX, SOCK_SEQPACKET | SOCK_CLOEXEC, 0, pair) != 0)
                return 31;
            int on = 1;
            setsockopt(pair[0], SOL_SOCKET, SO_REUSEADDR, &on, sizeof(on));
            return 32;
        })));
        CHECK(killed_by_filter(in_child([&] {
            if (install_fl() != 0)
                return 30;
            int unused = 0;
            ioctl(0, FIONREAD, &unused);
            return 31;
        })));
        CHECK(killed_by_filter(in_child([&] {
            return install_fl() != 0 ? 30 : (static_cast<void>(syscall(SYS_getpriority, 0, 0)), 31);
        })));
    }
}

void helper_isolates_ir_nodes_and_worker_filter_extends_launcher()
{
    book2lab::Reservation dual = bound_reservation();
    dual.ir = {"ov7251_4-0060", "ipu3-csi2_1", "ipu3-cio2_1", 0x200a};
    auto add_node = [&](const char *entity, const char *path) {
        book2lab::Node n;
        n.entity = entity;
        n.path = path;
        dual.nodes.push_back(n);
    };
    add_node("ov7251_4-0060", "/dev/v4l-subdev5");
    add_node("ipu3-csi2_1", "/dev/v4l-subdev1");
    add_node("ipu3-cio2_1", "/dev/video1");

    const std::vector<PathRule> rules = landlock_rules(dual, 1);
    CHECK(!rules.empty());
    for (const char *excluded : {"/dev/v4l-subdev5", "/dev/v4l-subdev1", "/dev/video1"}) {
        const bool present = std::any_of(rules.begin(), rules.end(),
                                         [&](const PathRule &rule) { return rule.path == excluded; });
        CHECK(!present);
    }
    const bool has_media = std::any_of(rules.begin(), rules.end(),
                                       [](const PathRule &rule) { return rule.path == "/dev/media0"; });
    const bool has_front = std::any_of(rules.begin(), rules.end(),
                                       [](const PathRule &rule) { return rule.path == "/dev/v4l-subdev3"; });
    CHECK(has_media && has_front);

    const std::vector<sock_filter> fw = worker_op_filter();
    CHECK(!fw.empty() && fw.size() <= BPF_MAXINSNS);
    CHECK(worker_op_filter_logs() == launcher_filter_logs());

    const uint32_t x86 = AUDIT_ARCH_X86_64, kill = SECCOMP_RET_KILL_PROCESS, allow = SECCOMP_RET_ALLOW;
    const uint32_t other = worker_op_filter_logs() ? SECCOMP_RET_LOG : kill;
    const auto w_allowed = worker_op_syscalls();
    const auto w_killed = worker_op_killed_syscalls();
    const auto w_ioctls = worker_op_ioctls();

    CHECK(run_filter(fw, AUDIT_ARCH_I386, SYS_read) == kill);
    for (int nr : launcher_syscalls()) {
        CHECK(std::find(w_allowed.begin(), w_allowed.end(), nr) != w_allowed.end());
        CHECK(run_filter(fw, x86, nr) == allow);
    }
    for (int nr : helper_syscalls())
        CHECK(run_filter(fw, x86, nr) == allow);
    for (int nr : {SYS_fsync, SYS_fdatasync, SYS_renameat, SYS_renameat2, SYS_unlinkat, SYS_mkdirat,
                   SYS_fchmod, SYS_fchmodat, SYS_chmod, SYS_fstatfs, SYS_pause, SYS_rt_sigsuspend,
                   SYS_prlimit64}) {
        CHECK(std::find(w_allowed.begin(), w_allowed.end(), nr) != w_allowed.end());
        CHECK(run_filter(fw, x86, nr) == allow);
    }
    for (int nr : w_killed) {
        CHECK(std::find(w_allowed.begin(), w_allowed.end(), nr) == w_allowed.end());
        CHECK(run_filter(fw, x86, nr) == kill);
    }
    for (int nr : {SYS_fork, SYS_vfork, SYS_ptrace, SYS_mount, SYS_socket}) {
        CHECK(std::find(w_killed.begin(), w_killed.end(), nr) != w_killed.end());
        CHECK(run_filter(fw, x86, nr) == kill);
    }
    for (unsigned long req : helper_ioctls())
        CHECK(std::find(w_ioctls.begin(), w_ioctls.end(), req) != w_ioctls.end());
    for (unsigned long req : {static_cast<unsigned long>(VIDIOC_G_CTRL), static_cast<unsigned long>(VIDIOC_S_CTRL),
                              static_cast<unsigned long>(VIDIOC_QUERYCTRL), static_cast<unsigned long>(VIDIOC_TRY_FMT),
                              static_cast<unsigned long>(MEDIA_IOC_SETUP_LINK)}) {
        CHECK(std::find(w_ioctls.begin(), w_ioctls.end(), req) != w_ioctls.end());
        CHECK(run_filter(fw, x86, SYS_ioctl, 5, req) == allow);
        CHECK(run_filter(fw, x86, SYS_ioctl, 5, req | (1ULL << 32)) == other);
    }
    CHECK(run_filter(fw, x86, SYS_ioctl, 2, TCGETS2) == (SECCOMP_RET_ERRNO | ENOTTY));
    CHECK(run_filter(fw, x86, SYS_ioctl, 2, TCGETS) == (SECCOMP_RET_ERRNO | ENOTTY));
    CHECK(run_filter(fw, x86, SYS_ioctl, 2, static_cast<uint64_t>(TCGETS) | (1ULL << 32)) == other);
    CHECK(run_filter(fw, x86, SYS_clone3) == (SECCOMP_RET_ERRNO | ENOSYS));
    CHECK(run_filter(fw, x86, SYS_socketpair, AF_UNIX) == allow);
    CHECK(run_filter(fw, x86, SYS_socketpair, AF_INET) == kill);
    CHECK(run_filter(fw, x86, SYS_setsockopt, 3, SOL_SOCKET, SO_PASSCRED) == allow);
    CHECK(run_filter(fw, x86, SYS_setsockopt, 3, SOL_SOCKET, SO_REUSEADDR) == other);
    CHECK(run_filter(fw, x86, SYS_getpriority) == other);
}

void camera_id_argument_and_exact_match()
{
    const char *const base[] = {"/lab/rgb-helper", "--contract", "4769958798508050225", "--mode", "sim-1280x960",
                                "--frames", "16", "--deadline-ms", "10000"};
    const auto unconstrained = parse_arguments(9, base);
    CHECK(unconstrained.has_value());
    if (unconstrained) {
        CHECK(!unconstrained->camera_id.has_value());
        CHECK(camera_id_matches(*unconstrained, "\\_SB_.PCI0.I2C2.CAM0"));
        CHECK(camera_id_matches(*unconstrained, "any-other-id"));
    }

    const char *const pinned[] = {"/lab/rgb-helper", "--contract", "4769958798508050225", "--mode", "sim-1280x960",
                                  "--frames", "16", "--deadline-ms", "10000", "--camera-id", "\\_SB_.PCI0.I2C2.CAM0"};
    const auto c = parse_arguments(11, pinned);
    CHECK(c.has_value());
    if (c) {
        CHECK(c->camera_id.has_value() && *c->camera_id == "\\_SB_.PCI0.I2C2.CAM0");
        CHECK(camera_id_matches(*c, "\\_SB_.PCI0.I2C2.CAM0"));
        CHECK(!camera_id_matches(*c, "\\_SB_.PCI0.I2C2.CAM1"));
        CHECK(!camera_id_matches(*c, ""));
    }

    // Wrong flag name, missing value, empty value, whitespace, control byte, oversized value, or extra args refuse.
    const std::string too_long(257, 'a');
    for (const auto &[flag, value] : std::vector<std::pair<const char *, const char *>> {
             {"--camera", "cam0"},
             {"--camera-id", ""},
             {"--camera-id", "cam 0"},
             {"--camera-id", "cam\n0"},
             {"--camera-id", too_long.c_str()},
         }) {
        const char *const bad[] = {"/lab/rgb-helper", "--contract", "4769958798508050225", "--mode", "sim-1280x960",
                                   "--frames", "16", "--deadline-ms", "10000", flag, value};
        CHECK(!parse_arguments(11, bad).has_value());
    }
    CHECK(!parse_arguments(10, pinned).has_value());
    const char *const extra[] = {"/lab/rgb-helper", "--contract", "4769958798508050225", "--mode", "sim-1280x960",
                                 "--frames", "16", "--deadline-ms", "10000", "--camera-id", "cam0", "--more"};
    CHECK(!parse_arguments(12, extra).has_value());
}

void sandbox_rejects_symlinks_drops_caps_and_locks_dumpable()
{
    char dir[] = "/tmp/book2-lab-r14-XXXXXX";
    CHECK(mkdtemp(dir) != nullptr);
    const std::string root = dir;
    const std::string subdir = root + "/sub";
    const std::string dir_link = root + "/dirlink";
    const std::string real_file = root + "/real";
    const std::string nested_file = subdir + "/nested";
    const std::string denied = root + "/denied";
    const std::string link_path = root + "/symlink";
    CHECK(mkdir(subdir.c_str(), 0700) == 0);
    for (const std::string &path : {real_file, nested_file, denied}) {
        const int fd = open(path.c_str(), O_WRONLY | O_CREAT | O_EXCL | O_CLOEXEC, 0600);
        CHECK(fd >= 0);
        close(fd);
    }
    CHECK(symlink(real_file.c_str(), link_path.c_str()) == 0);
    CHECK(symlink(subdir.c_str(), dir_link.c_str()) == 0);

    // install_landlock must refuse final symlinks, intermediate symlinks (-ELOOP), and
    // relative / ".." paths (-EINVAL) while leaving the process unrestricted.
    CHECK(exited_with(in_child([&] {
        if (install_landlock({{link_path, LANDLOCK_ACCESS_FS_READ_FILE}}) != -ELOOP)
            return 1;
        if (install_landlock({{dir_link + "/nested", LANDLOCK_ACCESS_FS_READ_FILE}}) != -ELOOP)
            return 2;
        if (install_landlock({{"relative/path", LANDLOCK_ACCESS_FS_READ_FILE}}) != -EINVAL)
            return 3;
        if (install_landlock({{subdir + "/../real", LANDLOCK_ACCESS_FS_READ_FILE}}) != -EINVAL)
            return 4;
        const int fd = open(denied.c_str(), O_RDONLY | O_CLOEXEC);
        if (fd < 0)
            return 5;
        close(fd);
        return 0;
    }), 0));

    // Confirm SYS_capset is not permitted by F_L, and that drop_capabilities + enter_sandbox
    // never die with SIGSYS under F_L (returning 0 when empty, clean -EPERM when non-empty).
    const std::vector<sock_filter> fl_check = launcher_filter();
    CHECK(run_filter(fl_check, AUDIT_ARCH_X86_64, SYS_capset) != SECCOMP_RET_ALLOW);

    CHECK(exited_with(in_child([] {
        if (drop_capabilities() != 0)
            return 1;
        if (require_unprivileged() != 0)
            return 2;
        if (prctl(PR_SET_DUMPABLE, 0, 0, 0, 0) != 0)
            return 3;
        if (prctl(PR_GET_DUMPABLE, 0, 0, 0, 0) != 0)
            return 4;
        std::vector<sock_filter> fl = launcher_filter();
        if (fl.empty())
            return 5;
        sock_fprog prog = {static_cast<unsigned short>(fl.size()), fl.data()};
        if (prctl(PR_SET_SECCOMP, SECCOMP_MODE_FILTER, &prog) != 0)
            return 6;
        // Under F_L with empty sets, drop_capabilities must succeed without calling SYS_capset.
        if (drop_capabilities() != 0)
            return 7;
        return require_unprivileged() == 0 ? 0 : 8;
    }), 0));

    // Non-empty capability sets under F_L must return clean -EPERM (never SIGSYS from SYS_capset).
    const book2lab::Reservation res = bound_reservation();
    CHECK(exited_with(in_child([&] {
        bool have_nonzero = false;
        __user_cap_header_struct hdr {};
        hdr.version = _LINUX_CAPABILITY_VERSION_3;
        __user_cap_data_struct caps[_LINUX_CAPABILITY_U32S_3] {};
        if (syscall(SYS_capget, &hdr, caps) == 0 &&
            (caps[0].effective || caps[0].permitted || caps[0].inheritable ||
             caps[1].effective || caps[1].permitted || caps[1].inheritable)) {
            have_nonzero = true;
        }
        if (!have_nonzero && unshare(CLONE_NEWUSER) == 0) {
            hdr = {};
            hdr.version = _LINUX_CAPABILITY_VERSION_3;
            __user_cap_data_struct ns_caps[_LINUX_CAPABILITY_U32S_3] {};
            if (syscall(SYS_capget, &hdr, ns_caps) == 0 &&
                (ns_caps[0].effective || ns_caps[0].permitted || ns_caps[0].inheritable ||
                 ns_caps[1].effective || ns_caps[1].permitted || ns_caps[1].inheritable)) {
                have_nonzero = true;
            }
        }
        if (!have_nonzero)
            return 0;
        if (prctl(PR_SET_NO_NEW_PRIVS, 1, 0, 0, 0) != 0)
            return 10;
        std::vector<sock_filter> fl = launcher_filter();
        if (fl.empty())
            return 11;
        sock_fprog prog = {static_cast<unsigned short>(fl.size()), fl.data()};
        if (prctl(PR_SET_SECCOMP, SECCOMP_MODE_FILTER, &prog) != 0)
            return 12;
        if (drop_capabilities() != -EPERM)
            return 13;
        if (enter_sandbox(res, 1) != -EPERM)
            return 14;
        return 0;
    }, false), 0));

    unlink(link_path.c_str());
    unlink(dir_link.c_str());
    unlink(nested_file.c_str());
    unlink(real_file.c_str());
    unlink(denied.c_str());
    rmdir(subdir.c_str());
    rmdir(root.c_str());
}

} // namespace

int main(int argc, char **argv)
{
    golden_path = argc > 1 ? argv[1] : nullptr;
    const std::vector<std::pair<const char *, std::function<void()>>> tests = {
        {"strict_parameters", strict_parameters},
        {"reports_are_32_bytes", reports_are_32_bytes},
        {"sha256_matches_known_vectors", sha256_matches_known_vectors},
        {"memfd_writer_matches_the_golden_digest", memfd_writer_matches_the_golden_digest},
        {"sequences_must_increase", sequences_must_increase},
        {"rows_are_packed_from_wider_strides", rows_are_packed_from_wider_strides},
        {"short_planes_are_refused", short_planes_are_refused},
        {"short_or_oversized_payloads_are_refused", short_or_oversized_payloads_are_refused},
        {"failed_writes_are_final", failed_writes_are_final},
        {"helper_rights_are_within_the_design", helper_rights_are_within_the_design},
        {"sandbox_holds_in_a_child", sandbox_holds_in_a_child},
        {"launcher_rights_are_a_superset_of_helper", launcher_rights_are_a_superset_of_helper},
        {"helper_isolates_ir_nodes_and_worker_filter_extends_launcher",
         helper_isolates_ir_nodes_and_worker_filter_extends_launcher},
        {"camera_id_argument_and_exact_match", camera_id_argument_and_exact_match},
        {"sandbox_rejects_symlinks_drops_caps_and_locks_dumpable",
         sandbox_rejects_symlinks_drops_caps_and_locks_dumpable},
    };
    for (const auto &[name, test] : tests) {
        int before = failures;
        test();
        std::printf("%s %s\n", failures == before ? "ok  " : "FAIL", name);
    }
    std::printf("%zu tests, %d failed checks\n", tests.size(), failures);
    return failures ? EXIT_FAILURE : EXIT_SUCCESS;
}
