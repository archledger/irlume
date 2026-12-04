// SPDX-License-Identifier: GPL-3.0-or-later
// The Book 2 lab RGB helper's own confinement, entered before it uses
// libcamera: it must already be unprivileged, then it makes itself
// undumpable, restricts itself with Landlock to the paths of its launch and
// installs its seccomp filter F_H last. The launcher's filter F_L already
// applies; filters stack, so the helper's effective set is F_H.
#ifndef BOOK2_LAB_RGB_HELPER_SANDBOX_H
#define BOOK2_LAB_RGB_HELPER_SANDBOX_H

#include <cstdint>
#include <span>
#include <string>
#include <vector>

#include <linux/filter.h>

#include "lab_contract.h"

namespace book2lab::rgb {

// One Landlock rule: a path and the rights the helper keeps beneath it.
struct PathRule {
    std::string path;
    uint64_t access = 0;
    bool operator==(const PathRule &) const = default;
};

// Every filesystem right the helper's ruleset handles, so each is denied
// unless a rule grants it.
uint64_t handled_access();
// The rights a rule may carry: read, write, execute, list and device ioctl.
// Nothing here makes, removes, renames, links or truncates a file.
uint64_t grantable_access();

// The rules of launch `launch` of reservation `r`, or nothing when the
// reservation does not bind that launch:
//  - read, write and device ioctl on each bound media device and node;
//  - read on the reservation, and on what the guard's recheck and the pinned
//    sysfs enumerator read (device_enumerator_sysfs.cpp:39-56, :131-145);
//  - read and execute on the image's library directory, which holds its
//    NEEDED closure and the IPA module, list on the IPA module directory
//    (ipa_manager.cpp:181-185) and read on the IPA's data directory
//    (ipa_proxy.cpp:84);
//  - list on the launch's home, which must stay empty;
//  - write on the launch's verdict file.
std::vector<PathRule> landlock_rules(const Reservation &r, uint32_t launch);

// F_H's allowed system calls. Until the enumeration of the sandbox task this
// is the discovery worker's list without exec and seccomp, with what a burst
// adds: writing the image and sending control messages.
std::span<const int> helper_syscalls();
// The system calls that kill the helper in every build: process creation,
// exec, ptrace and making or connecting any socket.
std::span<const int> helper_killed_syscalls();
// The ioctl requests F_H admits: the ones the lab guard knows in any phase.
std::vector<unsigned long> helper_ioctls();
// F_H. Anything it does not name kills the helper; a build with
// BOOK2_LAB_DEV_SECCOMP_LOG logs and allows it instead, for the enumeration.
std::vector<sock_filter> helper_filter();
// Whether this build's F_H only logs what it does not name.
bool helper_filter_logs();

// 0 when no_new_privs is set and the effective, permitted and inheritable
// capability sets are empty; a negative errno otherwise.
int require_unprivileged();
// Creates the ruleset, adds each rule and restricts this process. A path
// that cannot be opened refuses the whole sandbox. 0 or a negative errno.
int install_landlock(const std::vector<PathRule> &rules);
// Installs F_H. 0 or a negative errno.
int install_filter();
// All of the above in order, with PR_SET_DUMPABLE 0 after the first check.
int enter_sandbox(const Reservation &r, uint32_t launch);

} // namespace book2lab::rgb

#endif
