// SPDX-License-Identifier: GPL-3.0-or-later
// What the Book 2 lab's RGB helper says and writes, as the lab capture
// crate's launcher reads it (1379-lab-capture/src/helper): the four contract
// arguments, the 32-byte control messages on descriptor 3 and the frame
// image in the memfd on descriptor 4. Nothing here touches a camera.
#ifndef BOOK2_LAB_RGB_HELPER_OUTPUT_H
#define BOOK2_LAB_RGB_HELPER_OUTPUT_H

#include <array>
#include <cstddef>
#include <cstdint>
#include <optional>
#include <span>
#include <string>
#include <string_view>
#include <vector>

namespace book2lab::rgb {

// The descriptors the launcher leaves open (spawn.rs).
inline constexpr int kControlFd = 3;
inline constexpr int kOutputFd = 4;

// The helper's exit status is a claim: the launcher judges the records.
inline constexpr int kExitDone = 0;    // the burst was written and the camera torn down
inline constexpr int kExitRefused = 2; // refused before any device call of the helper
inline constexpr int kExitFailed = 3;  // failed at or after its first device call

inline constexpr uint64_t kContractId = 0x42324C4142524731;
inline constexpr uint32_t kMaxFrames = 64;

enum class Mode { Sim1280x960, Unit1280x960, Unit640x480 };

// One mode's NV12 frame as the image stores it: rows of width bytes.
struct Geometry {
    uint32_t width = 0, height = 0, y_stride = 0, uv_stride = 0;
    uint32_t bytes_per_frame() const { return y_stride * height + uv_stride * height / 2; }
};
Geometry geometry(Mode mode);
bool planes_fit(const Geometry &g, size_t y_len, size_t y_stride, size_t uv_len, size_t uv_stride);
bool payload_fits(const Geometry &g, size_t y_used, size_t y_mapped, size_t y_stride,
                  size_t uv_used, size_t uv_mapped, size_t uv_stride);

struct Contract {
    uint64_t id = 0;
    Mode mode = Mode::Sim1280x960;
    uint32_t frames = 0;      // the frame budget, 1 to kMaxFrames
    uint32_t deadline_ms = 0; // the launcher's deadline for the whole run
    std::optional<std::string> camera_id; // optional exact libcamera Camera::id() constraint
    // The image's size: the header and a record and frame for the whole budget.
    uint64_t total_bytes() const;
};

// `--contract <id> --mode <token> --frames <n> --deadline-ms <ms>` followed
// optionally by `--camera-id <id>`, in that exact order and nothing else.
// Numbers are plain decimal without sign or leading zero.
std::optional<Contract> parse_arguments(int argc, const char *const *argv);
// True when no camera_id constraint was given, or when observed_id matches exactly.
bool camera_id_matches(const Contract &contract, std::string_view observed_id);

// A stage message's number, sent once the stage has succeeded, in the order
// the helper reaches them. A refusal names the stage that refused.
enum class Stage : uint8_t {
    Sandbox = 1,   // unprivileged, undumpable, Landlock and seccomp installed
    Discovery = 2, // the manager started and registered the one reserved camera
    Acquire = 3,
    Validate = 4,  // the fixed mode validated as Valid
    Configure = 5,
    Allocate = 6,  // the viewfinder's four buffers exported
    Start = 7,
    Capture = 8,   // the burst ended with at least one frame in the image
    Stop = 9,
    Release = 10,  // camera released, every reference dropped, manager stopped
};

enum class Kind : uint8_t { Stage = 1, Frames = 2, Refused = 3, StopReport = 4 };

inline constexpr size_t kMessageLen = 32;
// One control message: magic, version 1, kind, code, arg, 16 zero bytes, little-endian.
std::array<uint8_t, kMessageLen> encode_message(Kind kind, uint8_t code, uint64_t arg);
// Sends it as one datagram; false unless the whole message went.
bool send_message(int fd, Kind kind, uint8_t code, uint64_t arg);

std::array<uint8_t, 32> sha256(std::span<const uint8_t> data);

inline constexpr size_t kHeaderLen = 64;
inline constexpr size_t kRecordLen = 64;

// The frame image in the launcher's memfd. Frames go in as they complete;
// the header is written last, so an image without it holds no claim.
class OutputImage {
public:
    OutputImage(int fd, const Contract &contract);

    // Stores one frame and its record. Each plane is read at its own stride,
    // width bytes a row. False, with nothing written, when the budget is
    // full, the sequence does not exceed the last one, a stride is narrower
    // than the frame or a plane is shorter than its stride times its rows;
    // false after a failed write.
    bool append(uint32_t sequence, uint64_t timestamp_ns, std::span<const uint8_t> y, size_t y_stride,
                std::span<const uint8_t> uv, size_t uv_stride);
    // Writes the header. False without a frame or after a failed write.
    bool finish();
    uint32_t written() const { return written_; }

private:
    bool write_at(uint64_t offset, std::span<const uint8_t> bytes);

    int fd_;
    Contract contract_;
    Geometry geometry_;
    uint32_t written_ = 0;
    uint32_t last_sequence_ = 0;
    bool failed_ = false;
    std::vector<uint8_t> frame_;
};

} // namespace book2lab::rgb

#endif
