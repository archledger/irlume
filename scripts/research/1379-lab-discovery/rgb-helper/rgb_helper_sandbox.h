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

// F_H's exact plain allowed system calls (threads and TCGETS2/TCGETS/clone3/guard ioctls
// are checked apart).
std::span<const int> helper_syscalls();
// The system calls that kill the helper in every build: process creation,
// exec, ptrace and making or connecting any socket.
std::span<const int> helper_killed_syscalls();
// The ioctl requests F_H and F_L admit: the ones the lab guard knows in any phase.
// TCGETS2 and TCGETS (glibc isatty) return ENOTTY instead.
std::vector<unsigned long> helper_ioctls();
// F_H. Anything it does not name kills the helper; a build with
// BOOK2_LAB_DEV_SECCOMP_LOG logs and allows unnamed calls and ioctls instead.
std::vector<sock_filter> helper_filter();
// Whether this build's F_H only logs what it does not name.
bool helper_filter_logs();

// F_L's exact plain allowed system calls (F_H's calls plus the launcher's spawn,
// memfd, wait and Landlock calls; AF_UNIX socketpair, SOL_SOCKET/SO_PASSCRED
// setsockopt, TCGETS2/TCGETS->ENOTTY, clone3->ENOSYS and guard ioctls are checked apart).
std::vector<int> launcher_syscalls();
// The system calls that kill the launcher in every build: ptrace, kernel-changing
// calls, fork/vfork/execveat and general socket/connect/bind/listen/accept calls.
std::span<const int> launcher_killed_syscalls();
// F_L, installed by the supervisor before execve of /lab/rgb-phase. Shares kOther
// with helper_filter(): SECCOMP_RET_KILL_PROCESS in evidence builds, SECCOMP_RET_LOG
// under BOOK2_LAB_DEV_SECCOMP_LOG.
std::vector<sock_filter> launcher_filter();
// Whether this build's F_L only logs what it does not name.
bool launcher_filter_logs();

// F_W's exact plain allowed system calls for /lab/capture-worker: F_L's calls
// plus journal atomic file/dir operations, fstatfs, and hold pause/sigsuspend.
std::vector<int> worker_op_syscalls();
// The system calls that kill /lab/capture-worker in every build.
std::span<const int> worker_op_killed_syscalls();
// The ioctl requests F_W admits: guard_requests() plus IR control/format ioctls.
std::vector<unsigned long> worker_op_ioctls();
// F_W, installed before execve of /lab/capture-worker.
std::vector<sock_filter> worker_op_filter();
// Whether this build's F_W only logs what it does not name.
bool worker_op_filter_logs();

// Clears ambient capabilities and, when not already under a seccomp filter,
// drops any non-empty effective, permitted or inheritable capability sets.
// When all three sets are already zero, SYS_capset is not called; when sets
// are non-empty under an active seccomp filter (such as F_L, where SYS_capset
// is disallowed), returns -EPERM cleanly without calling SYS_capset.
int drop_capabilities();
// 0 when no_new_privs is set and the effective, permitted and inheritable
// capability sets are empty; a negative errno otherwise.
int require_unprivileged();
// Creates the ruleset, walks every component of each absolute rule path from
// "/" with O_PATH|O_CLOEXEC|O_NOFOLLOW + fstat !S_ISLNK (refusing any
// intermediate or final symlink with -ELOOP and relative/"."/".." paths with
// -EINVAL), adds each rule, and restricts this process. 0 or a negative errno.
int install_landlock(const std::vector<PathRule> &rules);
// Installs F_H. 0 or a negative errno.
int install_filter();
// Clears ambient capabilities, requires no_new_privs and empty capability sets
// (returning -EPERM cleanly under F_L without calling SYS_capset), locks
// PR_SET_DUMPABLE=0 (verified via PR_GET_DUMPABLE==0), installs Landlock, and
// installs F_H.
int enter_sandbox(const Reservation &r, uint32_t launch);

} // namespace book2lab::rgb

#endif
