// SPDX-License-Identifier: GPL-3.0-or-later
// Capture requests the stream worker's seccomp filter admits: the discovery
// requests plus what a V4L2 capture client needs to set formats, allocate,
// queue and dequeue buffers, stream, read frame events and set controls.
// Anything else fails with EPERM before reaching a driver.
#ifndef BOOK2_LAB_STREAM_REQUESTS_H
#define BOOK2_LAB_STREAM_REQUESTS_H

#include "discovery_requests.h"

#include <array>
#include <cstddef>

namespace book2lab {

inline constexpr DiscoveryRequest kCaptureRequests[] = {
    {VIDIOC_S_FMT, RequestClass::ListedEffect, "VIDIOC_S_FMT"},
    {VIDIOC_TRY_FMT, RequestClass::ReadOnly, "VIDIOC_TRY_FMT"},
    {VIDIOC_REQBUFS, RequestClass::ListedEffect, "VIDIOC_REQBUFS"},
    {VIDIOC_QUERYBUF, RequestClass::ReadOnly, "VIDIOC_QUERYBUF"},
    {VIDIOC_QBUF, RequestClass::ListedEffect, "VIDIOC_QBUF"},
    {VIDIOC_DQBUF, RequestClass::ListedEffect, "VIDIOC_DQBUF"},
    {VIDIOC_STREAMON, RequestClass::ListedEffect, "VIDIOC_STREAMON"},
    {VIDIOC_STREAMOFF, RequestClass::ListedEffect, "VIDIOC_STREAMOFF"},
    {VIDIOC_EXPBUF, RequestClass::PerFile, "VIDIOC_EXPBUF"},
    {VIDIOC_SUBSCRIBE_EVENT, RequestClass::PerFile, "VIDIOC_SUBSCRIBE_EVENT"},
    {VIDIOC_UNSUBSCRIBE_EVENT, RequestClass::PerFile, "VIDIOC_UNSUBSCRIBE_EVENT"},
    {VIDIOC_DQEVENT, RequestClass::PerFile, "VIDIOC_DQEVENT"},
    {VIDIOC_S_CTRL, RequestClass::ListedEffect, "VIDIOC_S_CTRL"},
    {VIDIOC_G_CTRL, RequestClass::ReadOnly, "VIDIOC_G_CTRL"},
    {VIDIOC_S_EXT_CTRLS, RequestClass::ListedEffect, "VIDIOC_S_EXT_CTRLS"},
    {VIDIOC_SUBDEV_S_SELECTION, RequestClass::ListedEffect, "VIDIOC_SUBDEV_S_SELECTION"},
};

// kDiscoveryRequests then kCaptureRequests. VIDIOC_S_EXT_CTRLS is in both lists; the
// filter matches the first and never reaches the second.
inline constexpr auto kStreamRequests = [] {
    std::array<DiscoveryRequest, std::size(kDiscoveryRequests) + std::size(kCaptureRequests)> all {};
    std::size_t n = 0;
    for (const auto &r : kDiscoveryRequests)
        all[n++] = r;
    for (const auto &r : kCaptureRequests)
        all[n++] = r;
    return all;
}();

} // namespace book2lab

#endif
