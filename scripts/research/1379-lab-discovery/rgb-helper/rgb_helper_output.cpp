// SPDX-License-Identifier: GPL-3.0-or-later
#include "rgb_helper_output.h"

#include <cerrno>
#include <cstring>
#include <limits>
#include <string_view>

#include <sys/socket.h>
#include <unistd.h>

namespace book2lab::rgb {

namespace {

void put_u32(uint8_t *at, uint32_t value)
{
    for (int i = 0; i < 4; i++)
        at[i] = static_cast<uint8_t>(value >> (8 * i));
}

void put_u64(uint8_t *at, uint64_t value)
{
    for (int i = 0; i < 8; i++)
        at[i] = static_cast<uint8_t>(value >> (8 * i));
}

// Plain decimal: digits only, no sign, no leading zero, at most 20 digits.
bool parse_decimal(std::string_view s, uint64_t *out)
{
    if (s.empty() || s.size() > 20 || (s.size() > 1 && s[0] == '0'))
        return false;
    uint64_t value = 0;
    for (char c : s) {
        if (c < '0' || c > '9')
            return false;
        const uint64_t digit = static_cast<uint64_t>(c - '0');
        if (value > (UINT64_MAX - digit) / 10)
            return false;
        value = value * 10 + digit;
    }
    *out = value;
    return true;
}

constexpr uint32_t kMessageMagic = 0x424C4D53;
constexpr uint16_t kMessageVersion = 1;
constexpr uint8_t kImageMagic[8] = {'B', '2', 'L', 'A', 'B', 'R', 'G', '1'};
constexpr uint32_t kImageVersion = 1;

constexpr size_t kMaxCameraIdLen = 256;

bool valid_camera_id(std::string_view s)
{
    if (s.empty() || s.size() > kMaxCameraIdLen)
        return false;
    for (unsigned char c : s) {
        if (c < 0x21 || c > 0x7e)
            return false;
    }
    return true;
}

} // namespace

Geometry geometry(Mode mode)
{
    switch (mode) {
    case Mode::Sim1280x960:
    case Mode::Unit1280x960:
        return {1280, 960, 1280, 1280};
    case Mode::Unit640x480:
        return {640, 480, 640, 640};
    }
    return {};
}

uint64_t Contract::total_bytes() const
{
    return kHeaderLen + static_cast<uint64_t>(frames) * (kRecordLen + geometry(mode).bytes_per_frame());
}

std::optional<Contract> parse_arguments(int argc, const char *const *argv)
{
    static constexpr std::string_view kNames[] = {"--contract", "--mode", "--frames", "--deadline-ms"};
    if ((argc != 9 && argc != 11) || !argv)
        return std::nullopt;
    for (int i = 0; i < argc; i++) {
        if (!argv[i])
            return std::nullopt;
    }
    for (int i = 0; i < 4; i++) {
        if (kNames[i] != argv[1 + 2 * i])
            return std::nullopt;
    }
    Contract contract;
    uint64_t frames = 0, deadline = 0;
    if (!parse_decimal(argv[2], &contract.id) || contract.id != kContractId)
        return std::nullopt;
    const std::string_view mode = argv[4];
    if (mode == "sim-1280x960")
        contract.mode = Mode::Sim1280x960;
    else if (mode == "unit-1280x960")
        contract.mode = Mode::Unit1280x960;
    else if (mode == "unit-640x480")
        contract.mode = Mode::Unit640x480;
    else
        return std::nullopt;
    if (!parse_decimal(argv[6], &frames) || frames < 1 || frames > kMaxFrames)
        return std::nullopt;
    if (!parse_decimal(argv[8], &deadline) || deadline < 1 || deadline > UINT32_MAX)
        return std::nullopt;
    if (argc == 11) {
        if (std::string_view(argv[9]) != "--camera-id" || !valid_camera_id(argv[10]))
            return std::nullopt;
        contract.camera_id = std::string(argv[10]);
    }
    contract.frames = static_cast<uint32_t>(frames);
    contract.deadline_ms = static_cast<uint32_t>(deadline);
    return contract;
}

bool camera_id_matches(const Contract &contract, std::string_view observed_id)
{
    return !contract.camera_id || observed_id == *contract.camera_id;
}

std::array<uint8_t, kMessageLen> encode_message(Kind kind, uint8_t code, uint64_t arg)
{
    std::array<uint8_t, kMessageLen> bytes {};
    put_u32(bytes.data(), kMessageMagic);
    bytes[4] = static_cast<uint8_t>(kMessageVersion);
    bytes[5] = static_cast<uint8_t>(kMessageVersion >> 8);
    bytes[6] = static_cast<uint8_t>(kind);
    bytes[7] = code;
    put_u64(bytes.data() + 8, arg);
    return bytes;
}

bool send_message(int fd, Kind kind, uint8_t code, uint64_t arg)
{
    const auto bytes = encode_message(kind, code, arg);
    ssize_t sent;
    do {
        sent = send(fd, bytes.data(), bytes.size(), MSG_NOSIGNAL);
    } while (sent < 0 && errno == EINTR);
    return sent == static_cast<ssize_t>(bytes.size());
}

// FIPS 180-4, section 6.2.
std::array<uint8_t, 32> sha256(std::span<const uint8_t> data)
{
    static constexpr uint32_t k[64] = {
        0x428a2f98, 0x71374491, 0xb5c0fbcf, 0xe9b5dba5, 0x3956c25b, 0x59f111f1, 0x923f82a4, 0xab1c5ed5,
        0xd807aa98, 0x12835b01, 0x243185be, 0x550c7dc3, 0x72be5d74, 0x80deb1fe, 0x9bdc06a7, 0xc19bf174,
        0xe49b69c1, 0xefbe4786, 0x0fc19dc6, 0x240ca1cc, 0x2de92c6f, 0x4a7484aa, 0x5cb0a9dc, 0x76f988da,
        0x983e5152, 0xa831c66d, 0xb00327c8, 0xbf597fc7, 0xc6e00bf3, 0xd5a79147, 0x06ca6351, 0x14292967,
        0x27b70a85, 0x2e1b2138, 0x4d2c6dfc, 0x53380d13, 0x650a7354, 0x766a0abb, 0x81c2c92e, 0x92722c85,
        0xa2bfe8a1, 0xa81a664b, 0xc24b8b70, 0xc76c51a3, 0xd192e819, 0xd6990624, 0xf40e3585, 0x106aa070,
        0x19a4c116, 0x1e376c08, 0x2748774c, 0x34b0bcb5, 0x391c0cb3, 0x4ed8aa4a, 0x5b9cca4f, 0x682e6ff3,
        0x748f82ee, 0x78a5636f, 0x84c87814, 0x8cc70208, 0x90befffa, 0xa4506ceb, 0xbef9a3f7, 0xc67178f2,
    };
    uint32_t h[8] = {0x6a09e667, 0xbb67ae85, 0x3c6ef372, 0xa54ff53a, 0x510e527f, 0x9b05688c, 0x1f83d9ab, 0x5be0cd19};
    auto rotr = [](uint32_t x, int n) { return (x >> n) | (x << (32 - n)); };
    auto block = [&](const uint8_t *p) {
        uint32_t w[64];
        for (int i = 0; i < 16; i++)
            w[i] = static_cast<uint32_t>(p[4 * i]) << 24 | static_cast<uint32_t>(p[4 * i + 1]) << 16 |
                   static_cast<uint32_t>(p[4 * i + 2]) << 8 | p[4 * i + 3];
        for (int i = 16; i < 64; i++) {
            const uint32_t s0 = rotr(w[i - 15], 7) ^ rotr(w[i - 15], 18) ^ (w[i - 15] >> 3);
            const uint32_t s1 = rotr(w[i - 2], 17) ^ rotr(w[i - 2], 19) ^ (w[i - 2] >> 10);
            w[i] = w[i - 16] + s0 + w[i - 7] + s1;
        }
        uint32_t v[8];
        std::memcpy(v, h, sizeof(v));
        for (int i = 0; i < 64; i++) {
            const uint32_t s1 = rotr(v[4], 6) ^ rotr(v[4], 11) ^ rotr(v[4], 25);
            const uint32_t ch = (v[4] & v[5]) ^ (~v[4] & v[6]);
            const uint32_t t1 = v[7] + s1 + ch + k[i] + w[i];
            const uint32_t s0 = rotr(v[0], 2) ^ rotr(v[0], 13) ^ rotr(v[0], 22);
            const uint32_t maj = (v[0] & v[1]) ^ (v[0] & v[2]) ^ (v[1] & v[2]);
            const uint32_t t2 = s0 + maj;
            v[7] = v[6];
            v[6] = v[5];
            v[5] = v[4];
            v[4] = v[3] + t1;
            v[3] = v[2];
            v[2] = v[1];
            v[1] = v[0];
            v[0] = t1 + t2;
        }
        for (int i = 0; i < 8; i++)
            h[i] += v[i];
    };
    size_t at = 0;
    for (; at + 64 <= data.size(); at += 64)
        block(data.data() + at);
    // The tail, the 0x80 byte, zeros, then the bit length, big-endian.
    uint8_t tail[128] = {};
    const size_t rest = data.size() - at;
    if (rest)
        std::memcpy(tail, data.data() + at, rest);
    tail[rest] = 0x80;
    const size_t padded = rest + 9 <= 64 ? 64 : 128;
    const uint64_t bits = static_cast<uint64_t>(data.size()) * 8;
    for (int i = 0; i < 8; i++)
        tail[padded - 1 - i] = static_cast<uint8_t>(bits >> (8 * i));
    block(tail);
    if (padded == 128)
        block(tail + 64);
    std::array<uint8_t, 32> out {};
    for (int i = 0; i < 8; i++) {
        for (int j = 0; j < 4; j++)
            out[4 * i + j] = static_cast<uint8_t>(h[i] >> (24 - 8 * j));
    }
    return out;
}

bool planes_fit(const Geometry &g, size_t y_len, size_t y_stride, size_t uv_len, size_t uv_stride)
{
    if (!g.width || !g.height || (g.height % 2) != 0)
        return false;
    const size_t uv_rows = g.height / 2;
    if (y_stride < g.width || uv_stride < g.width)
        return false;
    if (y_stride > std::numeric_limits<size_t>::max() / g.height ||
        uv_stride > std::numeric_limits<size_t>::max() / uv_rows)
        return false;
    return y_len >= y_stride * g.height && uv_len >= uv_stride * uv_rows;
}

bool payload_fits(const Geometry &g, size_t y_used, size_t y_mapped, size_t y_stride,
                  size_t uv_used, size_t uv_mapped, size_t uv_stride)
{
    return y_used <= y_mapped && uv_used <= uv_mapped &&
           planes_fit(g, y_used, y_stride, uv_used, uv_stride);
}

OutputImage::OutputImage(int fd, const Contract &contract)
    : fd_(fd), contract_(contract), geometry_(geometry(contract.mode)), frame_(geometry_.bytes_per_frame())
{
}

bool OutputImage::write_at(uint64_t offset, std::span<const uint8_t> bytes)
{
    size_t done = 0;
    while (done < bytes.size()) {
        const ssize_t n = pwrite(fd_, bytes.data() + done, bytes.size() - done, static_cast<off_t>(offset + done));
        if (n < 0 && errno == EINTR)
            continue;
        if (n <= 0) {
            failed_ = true;
            return false;
        }
        done += static_cast<size_t>(n);
    }
    return true;
}

bool OutputImage::append(uint32_t sequence, uint64_t timestamp_ns, std::span<const uint8_t> y, size_t y_stride,
                         std::span<const uint8_t> uv, size_t uv_stride)
{
    const Geometry &g = geometry_;
    if (failed_ || written_ >= contract_.frames || !y.data() || !uv.data() ||
        !planes_fit(g, y.size(), y_stride, uv.size(), uv_stride) ||
        (written_ && sequence <= last_sequence_))
        return false;
    uint8_t *out = frame_.data();
    for (uint32_t row = 0; row < g.height; row++, out += g.y_stride)
        std::memcpy(out, y.data() + static_cast<size_t>(row) * y_stride, g.width);
    for (uint32_t row = 0; row < g.height / 2; row++, out += g.uv_stride)
        std::memcpy(out, uv.data() + static_cast<size_t>(row) * uv_stride, g.width);
    std::array<uint8_t, kRecordLen> record {};
    put_u32(record.data(), sequence);
    put_u64(record.data() + 8, timestamp_ns);
    const auto digest = sha256(frame_);
    std::memcpy(record.data() + 32, digest.data(), digest.size());
    const uint64_t at = kHeaderLen + static_cast<uint64_t>(written_) * (kRecordLen + frame_.size());
    if (!write_at(at + kRecordLen, frame_) || !write_at(at, record))
        return false;
    last_sequence_ = sequence;
    written_++;
    return true;
}

bool OutputImage::finish()
{
    if (failed_ || !written_)
        return false;
    std::array<uint8_t, kHeaderLen> header {};
    std::memcpy(header.data(), kImageMagic, sizeof(kImageMagic));
    put_u32(header.data() + 8, kImageVersion);
    put_u32(header.data() + 12, static_cast<uint32_t>(kHeaderLen));
    put_u64(header.data() + 16, contract_.id);
    put_u32(header.data() + 24, written_);
    put_u32(header.data() + 28, geometry_.width);
    put_u32(header.data() + 32, geometry_.height);
    put_u32(header.data() + 36, geometry_.y_stride);
    put_u32(header.data() + 40, geometry_.uv_stride);
    put_u32(header.data() + 44, geometry_.bytes_per_frame());
    return write_at(0, header);
}

} // namespace book2lab::rgb
