// SPDX-License-Identifier: GPL-3.0-or-later
// Guest-only RGB helper of the Book 2 lab: one burst per process from the
// one camera the lab libcamera registers, written into the launcher's memfd.
// It is started by the lab capture crate's launcher (run_helper, spawn.rs)
// with the four contract arguments, the control socket on descriptor 3 and
// the output memfd on descriptor 4. Every message and its exit status are
// claims: the supervisor judges the simulated driver's records.
#include <libcamera/camera.h>
#include <libcamera/camera_manager.h>
#include <libcamera/control_ids.h>
#include <libcamera/formats.h>
#include <libcamera/framebuffer_allocator.h>
#include <libcamera/property_ids.h>
#include <libcamera/request.h>
#include <libcamera/stream.h>

#include <cerrno>
#include <chrono>
#include <condition_variable>
#include <cstdio>
#include <cstring>
#include <deque>
#include <limits>
#include <memory>
#include <mutex>
#include <string>
#include <vector>

#include <fcntl.h>
#include <sys/mman.h>
#include <sys/socket.h>
#include <sys/stat.h>
#include <unistd.h>

#include "rgb_helper_output.h"
#include "rgb_helper_sandbox.h"

extern char **environ;

namespace {

using namespace book2lab::rgb;

constexpr const char *kReservationPath = "/run/book2-lab/reservation";
// The reserved camera of the lab's contract: the front sensor.
constexpr const char *kModel = "ov5693";
constexpr unsigned int kBuffers = 4;
// The pinned CIO2 driver places the first buffer queued after STREAMON two entries past
// the read pointer (ipu3-cio2.c:932-945), so frame 0 lands on frame 2 (~3.2 s at VBLANK
// 63591), past a 3 s wait; subsequent frames arrive every ~1.05 s.
constexpr std::chrono::seconds kFirstFrameDeadline(6);
constexpr std::chrono::seconds kNextFrameDeadline(3);
// The helper decides convergence itself: the IPA reports no AeState. The
// burst ends early once this many frames in a row carry one exposure and gain.
constexpr unsigned int kStableFrames = 3;
constexpr unsigned int kMinimumFrames = 4;

bool stage_done(Stage stage)
{
    return send_message(kControlFd, Kind::Stage, 0, static_cast<uint64_t>(stage));
}

// A refusal names its stage and carries an errno or a count.
void refused(Stage stage, int detail)
{
    send_message(kControlFd, Kind::Refused, static_cast<uint8_t>(stage), static_cast<uint64_t>(detail < 0 ? -detail : detail));
    std::fprintf(stderr, "rgb-helper: refused at stage %u (%d)\n", static_cast<unsigned int>(stage), detail);
}

bool read_all(const char *path, std::string *out)
{
    const int fd = open(path, O_RDONLY | O_CLOEXEC);
    if (fd < 0)
        return false;
    char buf[4096];
    ssize_t n;
    while ((n = read(fd, buf, sizeof(buf))) > 0)
        out->append(buf, static_cast<size_t>(n));
    close(fd);
    return n == 0;
}

// The launcher's descriptors: a SOCK_SEQPACKET socket and a regular file of the contract's size.
bool descriptors_match(const Contract &contract)
{
    int type = 0;
    socklen_t length = sizeof(type);
    if (getsockopt(kControlFd, SOL_SOCKET, SO_TYPE, &type, &length) != 0 || type != SOCK_SEQPACKET)
        return false;
    struct stat st {};
    return fstat(kOutputFd, &st) == 0 && S_ISREG(st.st_mode) &&
           static_cast<uint64_t>(st.st_size) == contract.total_bytes();
}

// One buffer's two NV12 planes, mapped read-only for the copy into the image.
struct MappedPlanes {
    void *base[2] = {MAP_FAILED, MAP_FAILED};
    size_t size[2] = {0, 0};
    size_t length[2] = {0, 0};
    const uint8_t *plane[2] = {nullptr, nullptr};

    bool map(const libcamera::FrameBuffer &buffer, unsigned int stride, const Geometry &g)
    {
        const auto planes = buffer.planes();
        if (planes.size() != 2 || !planes_fit(g, planes[0].length, stride, planes[1].length, stride))
            return false;
        for (size_t i = 0; i < 2; i++) {
            // The offset need not be page-aligned, so each plane is mapped from the start of its file.
            if (static_cast<size_t>(planes[i].offset) > std::numeric_limits<size_t>::max() - planes[i].length)
                return false;
            size[i] = static_cast<size_t>(planes[i].offset) + planes[i].length;
            base[i] = mmap(nullptr, size[i], PROT_READ, MAP_SHARED, planes[i].fd.get(), 0);
            if (base[i] == MAP_FAILED)
                return false;
            length[i] = planes[i].length;
            plane[i] = static_cast<const uint8_t *>(base[i]) + planes[i].offset;
        }
        return true;
    }
    void unmap()
    {
        for (size_t i = 0; i < 2; i++) {
            if (base[i] != MAP_FAILED)
                munmap(base[i], size[i]);
            base[i] = MAP_FAILED;
            size[i] = 0;
            length[i] = 0;
            plane[i] = nullptr;
        }
    }
};

// Completed requests, handed from the camera manager's thread to main.
struct Completions {
    std::mutex mutex;
    std::condition_variable changed;
    std::deque<libcamera::Request *> done;

    void completed(libcamera::Request *request)
    {
        {
            std::lock_guard<std::mutex> lock(mutex);
            done.push_back(request);
        }
        changed.notify_one();
    }
    // The next completed request, or nothing once the deadline has passed.
    libcamera::Request *next(std::chrono::seconds deadline)
    {
        std::unique_lock<std::mutex> lock(mutex);
        if (!changed.wait_for(lock, deadline, [this] { return !done.empty(); }))
            return nullptr;
        libcamera::Request *request = done.front();
        done.pop_front();
        return request;
    }
};

// The burst, once the camera is configured: start, queue, capture, stop. Returns the exit status.
int burst(const Contract &contract, libcamera::Camera &camera, libcamera::Stream *stream, unsigned int stride,
          const std::vector<std::unique_ptr<libcamera::FrameBuffer>> &buffers)
{
    const Geometry g = geometry(contract.mode);
    std::vector<MappedPlanes> mapped(kBuffers);
    std::vector<std::unique_ptr<libcamera::Request>> requests;
    for (unsigned int i = 0; i < kBuffers; i++) {
        std::unique_ptr<libcamera::Request> request = camera.createRequest(i);
        if (!mapped[i].map(*buffers[i], stride, g) || !request || request->addBuffer(stream, buffers[i].get()) != 0) {
            refused(Stage::Allocate, EIO);
            for (MappedPlanes &m : mapped)
                m.unmap();
            return kExitFailed;
        }
        requests.push_back(std::move(request));
    }
    stage_done(Stage::Allocate);

    Completions completions;
    camera.requestCompleted.connect(&completions, &Completions::completed);
    int ret = camera.start();
    if (ret) {
        // The handler rolled its own start back, or the guard refused the rollback: either way a claim.
        camera.requestCompleted.disconnect(&completions);
        refused(Stage::Start, ret);
        for (MappedPlanes &m : mapped)
            m.unmap();
        return kExitFailed;
    }
    stage_done(Stage::Start);

    // All four requests go in at once: the lab class sets no initial control, and the first
    // request is where one would go, since the handler ignores controls given to start().
    OutputImage image(kOutputFd, contract);
    unsigned int queued = 0, stable = 0;
    int capture_error = 0;
    for (auto &request : requests) {
        ret = camera.queueRequest(request.get());
        if (ret) {
            capture_error = ret;
            break;
        }
        queued++;
    }
    std::optional<std::pair<int32_t, float>> last;
    while (!capture_error && queued && image.written() < contract.frames) {
        libcamera::Request *request =
            completions.next(image.written() == 0 ? kFirstFrameDeadline : kNextFrameDeadline);
        if (!request) {
            capture_error = -ETIMEDOUT;
            break;
        }
        queued--;
        libcamera::FrameBuffer *buffer = request->findBuffer(stream);
        if (request->status() != libcamera::Request::RequestComplete || !buffer ||
            buffer->metadata().status != libcamera::FrameMetadata::FrameSuccess) {
            capture_error = -EIO;
            break;
        }
        if (request->cookie() >= mapped.size()) {
            capture_error = -EIO;
            break;
        }
        const MappedPlanes &m = mapped[request->cookie()];
        const libcamera::FrameMetadata &metadata = buffer->metadata();
        const auto meta_planes = metadata.planes();
        if (meta_planes.size() != 2 ||
            !payload_fits(g, meta_planes[0].bytesused, m.length[0], stride,
                          meta_planes[1].bytesused, m.length[1], stride) ||
            !image.append(metadata.sequence, metadata.timestamp,
                          {m.plane[0], meta_planes[0].bytesused}, stride,
                          {m.plane[1], meta_planes[1].bytesused}, stride)) {
            capture_error = -EIO;
            break;
        }
        const auto exposure = request->metadata().get(libcamera::controls::ExposureTime);
        const auto gain = request->metadata().get(libcamera::controls::AnalogueGain);
        if (exposure && gain) {
            const std::pair<int32_t, float> now(*exposure, *gain);
            stable = last && *last == now ? stable + 1 : 1;
            last = now;
        } else {
            stable = 0;
        }
        if (stable >= kStableFrames && image.written() >= kMinimumFrames)
            break;
        if (image.written() + queued < contract.frames) {
            request->reuse(libcamera::Request::ReuseBuffers);
            ret = camera.queueRequest(request);
            if (ret) {
                capture_error = ret;
                break;
            }
            queued++;
        }
    }
    const bool captured = !capture_error && image.finish();
    if (captured) {
        send_message(kControlFd, Kind::Frames, 0, image.written());
        stage_done(Stage::Capture);
    } else {
        refused(Stage::Capture, capture_error ? capture_error : EIO);
    }

    // The stop is run in every case. Its result is a claim: stopDevice() returns nothing.
    ret = camera.stop();
    camera.requestCompleted.disconnect(&completions);
    send_message(kControlFd, Kind::StopReport, ret ? 1 : 0, 0);
    if (!ret)
        stage_done(Stage::Stop);
    requests.clear();
    for (MappedPlanes &m : mapped)
        m.unmap();
    return captured && !ret ? kExitDone : kExitFailed;
}

// From the started manager to its stop. Returns the exit status.
int capture(const Contract &contract, libcamera::CameraManager &manager)
{
    const auto cameras = manager.cameras();
    if (cameras.size() != 1) {
        refused(Stage::Discovery, static_cast<int>(cameras.size()));
        return kExitFailed;
    }
    std::shared_ptr<libcamera::Camera> camera = cameras[0];
    const auto model = camera->properties().get(libcamera::properties::Model);
    const auto location = camera->properties().get(libcamera::properties::Location);
    std::fprintf(stderr, "rgb-helper: camera id %s\n", camera->id().c_str());
    if (!model || *model != kModel || !location || *location != libcamera::properties::LocationFront ||
        !camera_id_matches(contract, camera->id())) {
        refused(Stage::Discovery, EINVAL);
        return kExitFailed;
    }
    stage_done(Stage::Discovery);

    int ret = camera->acquire();
    if (ret) {
        refused(Stage::Acquire, ret);
        return kExitFailed;
    }
    stage_done(Stage::Acquire);

    int status = kExitFailed;
    {
        const Geometry g = geometry(contract.mode);
        const libcamera::Size size(g.width, g.height);
        std::unique_ptr<libcamera::CameraConfiguration> config =
            camera->generateConfiguration({libcamera::StreamRole::Viewfinder});
        bool valid = config && config->size() == 1;
        if (valid) {
            libcamera::StreamConfiguration &cfg = config->at(0);
            cfg.pixelFormat = libcamera::formats::NV12;
            cfg.size = size;
            cfg.bufferCount = kBuffers;
            // Only the class's fixed mode as asked: an adjusted configuration is another mode.
            valid = config->validate() == libcamera::CameraConfiguration::Valid &&
                    cfg.pixelFormat == libcamera::formats::NV12 && cfg.size == size && cfg.stride >= g.width &&
                    cfg.bufferCount == kBuffers;
        }
        if (!valid) {
            refused(Stage::Validate, EINVAL);
        } else {
            stage_done(Stage::Validate);
            ret = camera->configure(config.get());
            if (ret) {
                refused(Stage::Configure, ret);
            } else {
                stage_done(Stage::Configure);
                libcamera::Stream *stream = config->at(0).stream();
                libcamera::FrameBufferAllocator allocator(camera);
                ret = allocator.allocate(stream);
                if (ret < 0 || allocator.buffers(stream).size() != kBuffers) {
                    refused(Stage::Allocate, ret < 0 ? ret : EINVAL);
                } else {
                    status = burst(contract, *camera, stream, config->at(0).stride, allocator.buffers(stream));
                }
                if (ret >= 0)
                    allocator.free(stream);
            }
        }
    }
    ret = camera->release();
    camera.reset();
    return ret ? kExitFailed : status;
}

} // namespace

int main(int argc, char **argv)
{
    const std::optional<Contract> contract = parse_arguments(argc, argv);
    if (!contract || !descriptors_match(*contract))
        return kExitRefused;
    std::string text;
    std::optional<book2lab::Reservation> reservation;
    if (read_all(kReservationPath, &text))
        reservation = book2lab::parse_reservation(text);
    const std::optional<uint32_t> launch =
        reservation ? book2lab::helper_home_ordinal(*reservation, environ) : std::nullopt;
    if (!launch) {
        refused(Stage::Sandbox, EINVAL);
        return kExitRefused;
    }
    // Before any use of libcamera. Its static initializers ran when the loader mapped it.
    const int sandbox = enter_sandbox(*reservation, *launch);
    if (sandbox) {
        refused(Stage::Sandbox, sandbox);
        return kExitRefused;
    }
    stage_done(Stage::Sandbox);

    int status;
    {
        // A fresh manager for every burst; it is gone before the helper reports its release.
        libcamera::CameraManager manager;
        const int ret = manager.start();
        if (ret) {
            refused(Stage::Discovery, ret);
            return kExitFailed;
        }
        status = capture(*contract, manager);
        manager.stop();
    }
    if (status == kExitDone)
        stage_done(Stage::Release);
    return status;
}
