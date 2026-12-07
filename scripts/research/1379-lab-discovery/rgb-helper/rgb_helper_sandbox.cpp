// SPDX-License-Identifier: GPL-3.0-or-later
#include "rgb_helper_sandbox.h"

#include <cerrno>
#include <cstddef>

#include <asm/termbits.h>
#include <fcntl.h>
#include <linux/audit.h>
#include <linux/capability.h>
#include <linux/landlock.h>
#include <linux/seccomp.h>
#include <linux/videodev2.h>
#include <sched.h>
#include <sys/ioctl.h>
#include <sys/prctl.h>
#include <sys/socket.h>
#include <sys/stat.h>
#include <sys/syscall.h>
#include <unistd.h>

namespace book2lab::rgb {

namespace {

static_assert(TCGETS2 == 0x802c542aUL);
static_assert(TCGETS == 0x5401UL);

constexpr uint64_t kNode = LANDLOCK_ACCESS_FS_READ_FILE | LANDLOCK_ACCESS_FS_WRITE_FILE | LANDLOCK_ACCESS_FS_IOCTL_DEV;
constexpr uint64_t kRead = LANDLOCK_ACCESS_FS_READ_FILE;
constexpr uint64_t kList = LANDLOCK_ACCESS_FS_READ_DIR;

// F_H's plain allowed system calls: the discovery worker's list (discovery_supervisor.cpp,
// worker_filter) without execve and seccomp, plus pwrite64 for the image and sendto for the
// control messages. Thread clone, clone3->ENOSYS, TCGETS2/TCGETS->ENOTTY and guard ioctls follow apart.
constexpr int kAllowed[] = {
    SYS_read, SYS_write, SYS_close, SYS_fstat, SYS_stat, SYS_lstat, SYS_lseek, SYS_mmap,
    SYS_mprotect, SYS_munmap, SYS_brk, SYS_rt_sigaction, SYS_rt_sigprocmask, SYS_rt_sigreturn,
    SYS_pread64, SYS_readv, SYS_writev, SYS_access, SYS_sched_yield, SYS_mremap, SYS_madvise,
    SYS_dup, SYS_dup2, SYS_dup3, SYS_nanosleep, SYS_getpid, SYS_exit, SYS_uname, SYS_fcntl,
    SYS_getcwd, SYS_readlink, SYS_readlinkat, SYS_getdents64, SYS_getuid, SYS_getgid,
    SYS_geteuid, SYS_getegid, SYS_gettid, SYS_getppid, SYS_sigaltstack, SYS_prctl,
    SYS_arch_prctl, SYS_futex, SYS_sched_getaffinity, SYS_set_tid_address, SYS_set_robust_list,
    SYS_rseq, SYS_prlimit64, SYS_getrandom, SYS_openat, SYS_newfstatat, SYS_statx, SYS_eventfd2,
    SYS_poll, SYS_ppoll, SYS_pipe2, SYS_clock_gettime, SYS_clock_getres, SYS_clock_nanosleep,
    SYS_gettimeofday, SYS_exit_group, SYS_tgkill, SYS_faccessat, SYS_faccessat2,
    SYS_restart_syscall, SYS_sysinfo, SYS_membarrier,
    SYS_pwrite64, SYS_sendto,
};

constexpr int kKilled[] = {
    SYS_fork, SYS_vfork, SYS_execve, SYS_execveat, SYS_ptrace, SYS_socket, SYS_socketpair,
    SYS_connect, SYS_bind, SYS_listen, SYS_accept, SYS_accept4,
};

// Extra plain system calls F_L admits beyond F_H: spawning and waiting for the helper,
// sizing/creating its sealed memfd and allowing the helper's own capability and Landlock setup.
// SYS_socketpair (AF_UNIX) and SYS_setsockopt (SOL_SOCKET / SO_PASSCRED) have argument filters.
constexpr int kLauncherExtra[] = {
    SYS_clone, SYS_execve, SYS_wait4, SYS_waitid, SYS_pidfd_open, SYS_pidfd_send_signal,
    SYS_memfd_create, SYS_ftruncate, SYS_close_range, SYS_kill, SYS_recvfrom, SYS_recvmsg,
    SYS_getsockopt, SYS_capget, SYS_landlock_create_ruleset, SYS_landlock_add_rule,
    SYS_landlock_restrict_self,
};

constexpr int kLauncherKilled[] = {
    SYS_ptrace, SYS_process_vm_readv, SYS_process_vm_writev, SYS_kexec_load, SYS_kexec_file_load,
    SYS_init_module, SYS_finit_module, SYS_delete_module, SYS_bpf, SYS_mount, SYS_umount2,
    SYS_pivot_root, SYS_unshare, SYS_setns, SYS_reboot, SYS_swapon, SYS_swapoff,
    SYS_perf_event_open, SYS_fork, SYS_vfork, SYS_execveat, SYS_socket, SYS_connect, SYS_bind,
    SYS_listen, SYS_accept, SYS_accept4,
};

// Extra plain system calls F_W admits beyond F_L for /lab/capture-worker:
// durable journal updates (fsync, renameat2, mkdirat, chmod/fchmodat, unlinkat,
// fstatfs) and waiting indefinitely under Exit::Hold (pause, rt_sigsuspend).
constexpr int kWorkerOpExtra[] = {
    SYS_fsync,
    SYS_fdatasync,
    SYS_renameat,
    SYS_renameat2,
    SYS_unlinkat,
    SYS_mkdirat,
    SYS_fchmod,
    SYS_fchmodat,
#ifdef SYS_fchmodat2
    SYS_fchmodat2,
#endif
    SYS_chmod,
    SYS_fstatfs,
    SYS_pause,
    SYS_rt_sigsuspend,
};

#ifdef BOOK2_LAB_DEV_SECCOMP_LOG
constexpr uint32_t kOther = SECCOMP_RET_LOG;
#else
constexpr uint32_t kOther = SECCOMP_RET_KILL_PROCESS;
#endif

void append_ioctl_rules(std::vector<sock_filter> &f, const std::vector<unsigned long> &requests)
{
    const auto ret = [](uint32_t action) { return sock_filter BPF_STMT(BPF_RET | BPF_K, action); };
    const auto jeq = [](uint32_t value, uint8_t jt, uint8_t jf) {
        return sock_filter BPF_JUMP(BPF_JMP | BPF_JEQ | BPF_K, value, jt, jf);
    };
    const auto load = [](size_t offset) {
        return sock_filter BPF_STMT(BPF_LD | BPF_W | BPF_ABS, static_cast<uint32_t>(offset));
    };
    // ioctl: upper 32 bits must be zero; TCGETS2 and TCGETS (glibc isatty on stderr)
    // get ENOTTY without entering kernel ioctl dispatch; guard requests are allowed;
    // anything else takes kOther.
    f.push_back(jeq(SYS_ioctl, 0, static_cast<uint8_t>(2 * requests.size() + 9)));
    f.push_back(load(offsetof(seccomp_data, args[1]) + 4));
    f.push_back(jeq(0, 1, 0));
    f.push_back(ret(kOther));
    f.push_back(load(offsetof(seccomp_data, args[1])));
    f.push_back(jeq(static_cast<uint32_t>(TCGETS2), 0, 1));
    f.push_back(ret(SECCOMP_RET_ERRNO | ENOTTY));
    f.push_back(jeq(static_cast<uint32_t>(TCGETS), 0, 1));
    f.push_back(ret(SECCOMP_RET_ERRNO | ENOTTY));
    for (unsigned long request : requests) {
        f.push_back(jeq(static_cast<uint32_t>(request), 0, 1));
        f.push_back(ret(SECCOMP_RET_ALLOW));
    }
    f.push_back(ret(kOther));
}

// Walk every path component from "/" using only openat(O_PATH|O_CLOEXEC|O_NOFOLLOW),
// fstat, and close (all allowed under F_L/F_W/F_H; avoids SYS_openat2). Rejects
// relative paths, empty components, ".", and ".." with -EINVAL, any intermediate
// or final symlink with -ELOOP, and non-directory intermediate components with -ENOTDIR.
int open_path_nofollow_all(const std::string &path)
{
    if (path.empty() || path[0] != '/')
        return -EINVAL;
    int dirfd = openat(AT_FDCWD, "/", O_PATH | O_CLOEXEC | O_DIRECTORY);
    if (dirfd < 0)
        return -errno;
    if (path.size() == 1)
        return dirfd;

    size_t pos = 1;
    while (pos < path.size()) {
        const size_t slash = path.find('/', pos);
        const bool is_last = (slash == std::string::npos);
        const std::string comp = is_last ? path.substr(pos) : path.substr(pos, slash - pos);
        if (comp.empty() || comp == "." || comp == "..") {
            close(dirfd);
            return -EINVAL;
        }
        const int next_fd = openat(dirfd, comp.c_str(), O_PATH | O_CLOEXEC | O_NOFOLLOW);
        if (next_fd < 0) {
            const int err = -errno;
            close(dirfd);
            return err;
        }
        struct stat st {};
        if (fstat(next_fd, &st) != 0) {
            const int err = -errno;
            close(next_fd);
            close(dirfd);
            return err;
        }
        if (S_ISLNK(st.st_mode)) {
            close(next_fd);
            close(dirfd);
            return -ELOOP;
        }
        if (!is_last && !S_ISDIR(st.st_mode)) {
            close(next_fd);
            close(dirfd);
            return -ENOTDIR;
        }
        close(dirfd);
        dirfd = next_fd;
        if (is_last)
            return dirfd;
        pos = slash + 1;
        if (pos == path.size()) {
            // Trailing slash on a non-root path is malformed for Landlock rule paths.
            close(dirfd);
            return -EINVAL;
        }
    }
    return dirfd;
}

} // namespace

uint64_t handled_access()
{
    return LANDLOCK_ACCESS_FS_EXECUTE | LANDLOCK_ACCESS_FS_WRITE_FILE | LANDLOCK_ACCESS_FS_READ_FILE |
           LANDLOCK_ACCESS_FS_READ_DIR | LANDLOCK_ACCESS_FS_REMOVE_DIR | LANDLOCK_ACCESS_FS_REMOVE_FILE |
           LANDLOCK_ACCESS_FS_MAKE_CHAR | LANDLOCK_ACCESS_FS_MAKE_DIR | LANDLOCK_ACCESS_FS_MAKE_REG |
           LANDLOCK_ACCESS_FS_MAKE_SOCK | LANDLOCK_ACCESS_FS_MAKE_FIFO | LANDLOCK_ACCESS_FS_MAKE_BLOCK |
           LANDLOCK_ACCESS_FS_MAKE_SYM | LANDLOCK_ACCESS_FS_REFER | LANDLOCK_ACCESS_FS_TRUNCATE |
           LANDLOCK_ACCESS_FS_IOCTL_DEV;
}

uint64_t grantable_access()
{
    return LANDLOCK_ACCESS_FS_EXECUTE | LANDLOCK_ACCESS_FS_WRITE_FILE | LANDLOCK_ACCESS_FS_READ_FILE |
           LANDLOCK_ACCESS_FS_READ_DIR | LANDLOCK_ACCESS_FS_IOCTL_DEV;
}

std::vector<PathRule> landlock_rules(const Reservation &r, uint32_t launch)
{
    const auto bound = r.helper_bindings.find(launch);
    if (bound == r.helper_bindings.end())
        return {};
    std::vector<PathRule> rules;
    for (const Node &node : r.nodes) {
        if (is_front_node(r, node))
            rules.push_back({node.path, kNode});
    }
    rules.push_back({"/run/book2-lab/reservation", kRead});
    rules.push_back({"/sys/bus/media/devices", kList});
    rules.push_back({"/sys/devices", kRead});
    rules.push_back({"/usr/lib", kRead | LANDLOCK_ACCESS_FS_EXECUTE});
    rules.push_back({"/usr/lib/libcamera/ipa", kList});
    rules.push_back({"/usr/share/libcamera", kRead});
    rules.push_back({bound->second.first.path, kList});
    rules.push_back({bound->second.second.path, LANDLOCK_ACCESS_FS_WRITE_FILE});
    return rules;
}

std::span<const int> helper_syscalls()
{
    return kAllowed;
}

std::span<const int> helper_killed_syscalls()
{
    return kKilled;
}

std::vector<unsigned long> helper_ioctls()
{
    return guard_requests();
}

bool helper_filter_logs()
{
    return kOther == SECCOMP_RET_LOG;
}

std::vector<sock_filter> helper_filter()
{
    const auto ret = [](uint32_t action) { return sock_filter BPF_STMT(BPF_RET | BPF_K, action); };
    const auto jeq = [](uint32_t value, uint8_t jt, uint8_t jf) {
        return sock_filter BPF_JUMP(BPF_JMP | BPF_JEQ | BPF_K, value, jt, jf);
    };
    const auto load = [](size_t offset) {
        return sock_filter BPF_STMT(BPF_LD | BPF_W | BPF_ABS, static_cast<uint32_t>(offset));
    };
    const std::vector<unsigned long> requests = helper_ioctls();
    // The request list is jumped over in one conditional jump, which reaches 255 instructions.
    if (2 * requests.size() + 9 > 255)
        return {};
    std::vector<sock_filter> f = {
        load(offsetof(seccomp_data, arch)),
        jeq(AUDIT_ARCH_X86_64, 1, 0),
        ret(SECCOMP_RET_KILL_PROCESS),
        load(offsetof(seccomp_data, nr)),
    };
    for (int nr : kKilled) {
        f.push_back(jeq(static_cast<uint32_t>(nr), 0, 1));
        f.push_back(ret(SECCOMP_RET_KILL_PROCESS));
    }
    // clone3 takes its flags in memory, which a filter cannot read: glibc falls back to clone.
    f.push_back(jeq(SYS_clone3, 0, 1));
    f.push_back(ret(SECCOMP_RET_ERRNO | ENOSYS));
    f.push_back(jeq(SYS_clone, 0, 4));
    f.push_back(load(offsetof(seccomp_data, args[0])));
    f.push_back(sock_filter BPF_JUMP(BPF_JMP | BPF_JSET | BPF_K, CLONE_THREAD, 0, 1));
    f.push_back(ret(SECCOMP_RET_ALLOW));
    f.push_back(ret(SECCOMP_RET_KILL_PROCESS));
    append_ioctl_rules(f, requests);
    for (int nr : kAllowed) {
        f.push_back(jeq(static_cast<uint32_t>(nr), 0, 1));
        f.push_back(ret(SECCOMP_RET_ALLOW));
    }
    f.push_back(ret(kOther));
    return f;
}

std::vector<int> launcher_syscalls()
{
    std::vector<int> all(std::begin(kAllowed), std::end(kAllowed));
    all.insert(all.end(), std::begin(kLauncherExtra), std::end(kLauncherExtra));
    return all;
}

std::span<const int> launcher_killed_syscalls()
{
    return kLauncherKilled;
}

bool launcher_filter_logs()
{
    return kOther == SECCOMP_RET_LOG;
}

std::vector<sock_filter> build_process_filter(const std::vector<int> &allowed, std::span<const int> killed,
                                              const std::vector<unsigned long> &requests)
{
    const auto ret = [](uint32_t action) { return sock_filter BPF_STMT(BPF_RET | BPF_K, action); };
    const auto jeq = [](uint32_t value, uint8_t jt, uint8_t jf) {
        return sock_filter BPF_JUMP(BPF_JMP | BPF_JEQ | BPF_K, value, jt, jf);
    };
    const auto load = [](size_t offset) {
        return sock_filter BPF_STMT(BPF_LD | BPF_W | BPF_ABS, static_cast<uint32_t>(offset));
    };
    if (2 * requests.size() + 9 > 255)
        return {};
    std::vector<sock_filter> f = {
        load(offsetof(seccomp_data, arch)),
        jeq(AUDIT_ARCH_X86_64, 1, 0),
        ret(SECCOMP_RET_KILL_PROCESS),
        load(offsetof(seccomp_data, nr)),
    };
    for (int nr : killed) {
        f.push_back(jeq(static_cast<uint32_t>(nr), 0, 1));
        f.push_back(ret(SECCOMP_RET_KILL_PROCESS));
    }
    f.push_back(jeq(SYS_clone3, 0, 1));
    f.push_back(ret(SECCOMP_RET_ERRNO | ENOSYS));
    // socketpair: only AF_UNIX (control socket), anything else kills immediately.
    f.push_back(jeq(SYS_socketpair, 0, 6));
    f.push_back(load(offsetof(seccomp_data, args[0]) + 4));
    f.push_back(jeq(0, 0, 2));
    f.push_back(load(offsetof(seccomp_data, args[0])));
    f.push_back(jeq(AF_UNIX, 1, 0));
    f.push_back(ret(SECCOMP_RET_KILL_PROCESS));
    f.push_back(ret(SECCOMP_RET_ALLOW));
    // setsockopt: only SOL_SOCKET / SO_PASSCRED (seqpacket_pair).
    f.push_back(jeq(SYS_setsockopt, 0, 10));
    f.push_back(load(offsetof(seccomp_data, args[1]) + 4));
    f.push_back(jeq(0, 0, 6));
    f.push_back(load(offsetof(seccomp_data, args[1])));
    f.push_back(jeq(SOL_SOCKET, 0, 4));
    f.push_back(load(offsetof(seccomp_data, args[2]) + 4));
    f.push_back(jeq(0, 0, 2));
    f.push_back(load(offsetof(seccomp_data, args[2])));
    f.push_back(jeq(SO_PASSCRED, 1, 0));
    f.push_back(ret(kOther));
    f.push_back(ret(SECCOMP_RET_ALLOW));
    append_ioctl_rules(f, requests);
    for (int nr : allowed) {
        f.push_back(jeq(static_cast<uint32_t>(nr), 0, 1));
        f.push_back(ret(SECCOMP_RET_ALLOW));
    }
    f.push_back(ret(kOther));
    return f;
}

std::vector<sock_filter> launcher_filter()
{
    return build_process_filter(launcher_syscalls(), kLauncherKilled, helper_ioctls());
}

std::vector<int> worker_op_syscalls()
{
    std::vector<int> all = launcher_syscalls();
    all.insert(all.end(), std::begin(kWorkerOpExtra), std::end(kWorkerOpExtra));
    return all;
}

std::span<const int> worker_op_killed_syscalls()
{
    return kLauncherKilled;
}

std::vector<unsigned long> worker_op_ioctls()
{
    std::vector<unsigned long> out = guard_requests();
    for (unsigned long req : {static_cast<unsigned long>(VIDIOC_G_CTRL), static_cast<unsigned long>(VIDIOC_S_CTRL),
                              static_cast<unsigned long>(VIDIOC_QUERYCTRL), static_cast<unsigned long>(VIDIOC_TRY_FMT)})
        out.push_back(req);
    return out;
}

bool worker_op_filter_logs()
{
    return kOther == SECCOMP_RET_LOG;
}

std::vector<sock_filter> worker_op_filter()
{
    return build_process_filter(worker_op_syscalls(), kLauncherKilled, worker_op_ioctls());
}

int drop_capabilities()
{
    if (prctl(PR_CAP_AMBIENT, PR_CAP_AMBIENT_CLEAR_ALL, 0, 0, 0) != 0 && errno != EINVAL)
        return -errno;
    __user_cap_header_struct header {};
    header.version = _LINUX_CAPABILITY_VERSION_3;
    __user_cap_data_struct data[_LINUX_CAPABILITY_U32S_3] {};
    if (syscall(SYS_capget, &header, data) != 0)
        return -errno;
    bool any = false;
    for (const __user_cap_data_struct &set : data) {
        if (set.effective || set.permitted || set.inheritable)
            any = true;
    }
    if (!any)
        return 0;
    // Under an active seccomp filter (such as F_L, which forbids SYS_capset), return a
    // clean -EPERM refusal instead of letting SYS_capset kill the process with SIGSYS.
    const int seccomp_mode = prctl(PR_GET_SECCOMP, 0, 0, 0, 0);
    if (seccomp_mode != 0)
        return -EPERM;
    __user_cap_data_struct none[_LINUX_CAPABILITY_U32S_3] {};
    header.version = _LINUX_CAPABILITY_VERSION_3;
    header.pid = 0;
    if (syscall(SYS_capset, &header, none) != 0)
        return -errno;
    return 0;
}

int require_unprivileged()
{
    if (prctl(PR_GET_NO_NEW_PRIVS, 0, 0, 0, 0) != 1)
        return -EPERM;
    __user_cap_header_struct header {};
    header.version = _LINUX_CAPABILITY_VERSION_3;
    __user_cap_data_struct data[_LINUX_CAPABILITY_U32S_3] {};
    if (syscall(SYS_capget, &header, data) != 0)
        return -errno;
    for (const __user_cap_data_struct &set : data) {
        if (set.effective || set.permitted || set.inheritable)
            return -EPERM;
    }
    return 0;
}

int install_landlock(const std::vector<PathRule> &rules)
{
    for (const PathRule &rule : rules) {
        if (!rule.access || (rule.access & ~grantable_access()))
            return -EINVAL;
    }
    // Device ioctls are a Landlock right from ABI 5 on; an older kernel cannot hold them to the nodes.
    const long abi = syscall(SYS_landlock_create_ruleset, nullptr, 0, LANDLOCK_CREATE_RULESET_VERSION);
    if (abi < 0)
        return -errno;
    if (abi < 5)
        return -ENOSYS;
    landlock_ruleset_attr attr {};
    attr.handled_access_fs = handled_access();
    const int ruleset = static_cast<int>(syscall(SYS_landlock_create_ruleset, &attr, sizeof(attr), 0));
    if (ruleset < 0)
        return -errno;
    int result = 0;
    for (const PathRule &rule : rules) {
        landlock_path_beneath_attr beneath {};
        beneath.allowed_access = rule.access;
        const int fd = open_path_nofollow_all(rule.path);
        if (fd < 0) {
            result = fd;
            break;
        }
        beneath.parent_fd = fd;
        if (syscall(SYS_landlock_add_rule, ruleset, LANDLOCK_RULE_PATH_BENEATH, &beneath, 0) != 0)
            result = -errno;
        close(beneath.parent_fd);
        if (result)
            break;
    }
    if (!result && syscall(SYS_landlock_restrict_self, ruleset, 0) != 0)
        result = -errno;
    close(ruleset);
    return result;
}

int install_filter()
{
    std::vector<sock_filter> filter = helper_filter();
    if (filter.empty())
        return -E2BIG;
    sock_fprog program = {static_cast<unsigned short>(filter.size()), filter.data()};
    return prctl(PR_SET_SECCOMP, SECCOMP_MODE_FILTER, &program) == 0 ? 0 : -errno;
}

int enter_sandbox(const Reservation &r, uint32_t launch)
{
    if (prctl(PR_CAP_AMBIENT, PR_CAP_AMBIENT_CLEAR_ALL, 0, 0, 0) != 0 && errno != EINVAL)
        return -errno;
    int ret = require_unprivileged();
    if (ret)
        return ret;
    if (prctl(PR_SET_DUMPABLE, 0, 0, 0, 0) != 0)
        return -errno;
    if (prctl(PR_GET_DUMPABLE, 0, 0, 0, 0) != 0)
        return -EPERM;
    const std::vector<PathRule> rules = landlock_rules(r, launch);
    if (rules.empty())
        return -EINVAL;
    ret = install_landlock(rules);
    if (ret)
        return ret;
    return install_filter();
}

} // namespace book2lab::rgb
