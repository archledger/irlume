/* SPDX-License-Identifier: LGPL-2.1-or-later */
#include "lab_guard.h"

#include <cerrno>
#include <cstdio>
#include <optional>
#include <string>
#include <utility>
#include <vector>

#include <dirent.h>
#include <fcntl.h>
#include <sys/stat.h>
#include <sys/sysmacros.h>
#include <unistd.h>

#include <linux/media.h>
#include <linux/v4l2-subdev.h>
#include <linux/videodev2.h>

#include <gnutls/crypto.h>

#include "libcamera/internal/media_device.h"

extern char **environ;

namespace libcamera {

namespace book2lab {

namespace {

constexpr const char *kReservationPath = "/run/book2-lab/reservation";

/* The system files libcamera's global configuration reads, from its own config.h. */
const std::vector<std::string> kConfigFiles = {
	LIBCAMERA_SYSCONF_DIR "/configuration.yaml",
	LIBCAMERA_DATA_DIR "/configuration.yaml",
};

bool readAll(const char *path, std::string *out)
{
	int fd = ::open(path, O_RDONLY | O_CLOEXEC);
	if (fd < 0)
		return false;
	char buf[4096];
	ssize_t n;
	while ((n = ::read(fd, buf, sizeof(buf))) > 0)
		out->append(buf, static_cast<size_t>(n));
	::close(fd);
	return n == 0;
}

std::optional<::book2lab::Reservation> loadReservation()
{
	std::string text;
	if (!readAll(kReservationPath, &text))
		return std::nullopt;
	return ::book2lab::parse_reservation(text);
}

/* Every registered media device; false if any media entry cannot be read. */
bool sysfsMedia(std::vector<std::pair<unsigned, unsigned>> *devices)
{
	auto listed = ::book2lab::list_media_devices("/sys/bus/media/devices");
	if (!listed)
		return false;
	*devices = std::move(*listed);
	return true;
}

unsigned int suffix(const std::string &name)
{
	size_t at = name.rfind('_');
	return at == std::string::npos ? 0 : static_cast<unsigned int>(std::stoul(name.substr(at + 1)));
}

bool kernfsInode(unsigned major, unsigned minor, uint64_t *inode)
{
	struct stat st {};
	const std::string path = "/sys/dev/char/" + std::to_string(major) + ":" + std::to_string(minor);
	if (stat(path.c_str(), &st) != 0)
		return false;
	*inode = st.st_ino;
	return true;
}

const char *entityLabel(const ::book2lab::Snapshot &s, uint32_t id, std::string *out)
{
	for (const auto &e : s.entities)
		if (e.id == id && ::book2lab::label(e.name, out))
			return out->c_str();
	return nullptr;
}

} /* namespace */

/* Without a reservation the core starts latched; with helper bindings the environment selects the verdict file. */
Guard::Guard()
	: core_(loadReservation(), environ)
{
}

::book2lab::GuardCore::Recheck Guard::recheck()
{
	return [this] { return recheckLocked(); };
}

/* Reread the media set, both topologies and every bound kernfs inode. */
Verdict Guard::recheckLocked()
{
	const ::book2lab::Reservation &reservation = *core_.reservation();
	std::vector<std::pair<unsigned, unsigned>> present;
	if (!sysfsMedia(&present))
		return { false, "media-set" };
	Verdict v = ::book2lab::check_media_set(reservation, present);
	if (!v.ok)
		return v;
	for (const auto &[role, fd] : mediaFds_) {
		::book2lab::Snapshot s;
		if (::book2lab::read_snapshot(fd, &s) != 0)
			return { false, "snapshot" };
		v = ::book2lab::compare_graph(reservation, role == "cio2" ? ::book2lab::Role::Cio2 : ::book2lab::Role::Imgu,
					      s, core_.ledger());
		if (!v.ok)
			return v;
	}
	for (const Node &n : reservation.nodes) {
		uint64_t inode = 0;
		if (!kernfsInode(n.major, n.minor, &inode) || inode != n.inode)
			return { false, "identity" };
	}
	return {};
}

void Guard::settle()
{
	std::lock_guard<std::mutex> lock(mutex_);
	core_.settle(std::nullopt, recheck());
}

void Guard::settle(int result)
{
	std::lock_guard<std::mutex> lock(mutex_);
	core_.settle(result, recheck());
}

int Guard::admitPhase(::book2lab::Phase phase)
{
	std::lock_guard<std::mutex> lock(mutex_);
	return core_.admit_phase(phase, recheck());
}

int Guard::completePhase()
{
	std::lock_guard<std::mutex> lock(mutex_);
	return core_.complete_phase(recheck());
}

Verdict Guard::admitDiscovery(MediaDevice &cio2, MediaDevice &imgu)
{
	std::lock_guard<std::mutex> lock(mutex_);
	auto fail = [this](const std::string &reason) {
		core_.refuse(reason);
		return Verdict{ false, core_.latch() };
	};
	if (!core_.latch().empty())
		return fail(core_.latch());
	const ::book2lab::Reservation &reservation = *core_.reservation();
	Verdict v = core_.environment(environ, kConfigFiles);
	std::vector<std::pair<unsigned, unsigned>> present;
	if (v.ok && !sysfsMedia(&present))
		v = { false, "media-set" };
	if (v.ok)
		v = ::book2lab::check_media_set(reservation, present);
	if (v.ok)
		v = ::book2lab::check_front(reservation);
	if (!v.ok)
		return fail(v.reason);
	const std::pair<::book2lab::Role, MediaDevice *> media[] = {
		{ ::book2lab::Role::Cio2, &cio2 },
		{ ::book2lab::Role::Imgu, &imgu },
	};
	for (const auto &[role, device] : media) {
		::book2lab::Snapshot s;
		if (::book2lab::read_snapshot(device->labFd(), &s) != 0)
			return fail("snapshot");
		v = ::book2lab::compare_graph(reservation, role, s, core_.ledger());
		if (!v.ok)
			return fail(v.reason);
		if (device->topologyVersion() != s.version)
			return fail("version");
		snapshots_[::book2lab::role_name(role)] = std::move(s);
		mediaFds_[::book2lab::role_name(role)] = device->labFd();
	}
	/* Both graphs are checked and their descriptors kept: effects may follow. */
	core_.discovered();
	return {};
}

int Guard::admitOpen(const std::string &path, int flags, const Node **node)
{
	std::lock_guard<std::mutex> lock(mutex_);
	*node = nullptr;
	if (!core_.latch().empty())
		return core_.refuse(core_.latch());
	const Node *match = nullptr;
	for (const Node &n : core_.reservation()->nodes)
		if (n.path == path)
			match = &n;
	if (!match)
		return core_.refuse("unreserved-open");
	/*
	 * Bracket the open with the registration's kernfs inode, unique within
	 * a boot: equal before and after means the descriptor names the
	 * reserved object, even if a replacement reused the device number.
	 */
	uint64_t before = 0, after = 0;
	if (!kernfsInode(match->major, match->minor, &before) || before != match->inode)
		return core_.refuse("identity");
	int fd = ::open(path.c_str(), flags | O_CLOEXEC);
	if (fd < 0)
		return -errno;
	struct stat st {};
	if (fstat(fd, &st) != 0 || !S_ISCHR(st.st_mode) || st.st_rdev != makedev(match->major, match->minor) ||
	    !kernfsInode(match->major, match->minor, &after) || after != match->inode) {
		::close(fd);
		return core_.refuse("identity");
	}
	*node = match;
	return fd;
}

int Guard::admitIoctl(const Node *node, unsigned long request, void *arg)
{
	std::lock_guard<std::mutex> lock(mutex_);
	return core_.admit_request(node ? &node->entity : nullptr, request, arg, recheck());
}

int Guard::admitMediaIoctl(const MediaDevice &media, unsigned long request, void *arg)
{
	std::lock_guard<std::mutex> lock(mutex_);
	/* The one media effect is a link setup between two entities of the checked graph. */
	auto link = [&]() -> std::optional<::book2lab::Effect> {
		const std::string role = ::book2lab::role_for_driver(media.driver());
		auto it = snapshots_.find(role);
		const auto *d = static_cast<const media_link_desc *>(arg);
		std::string source, sink;
		if (request != MEDIA_IOC_SETUP_LINK || it == snapshots_.end() ||
		    !entityLabel(it->second, d->source.entity, &source) || !entityLabel(it->second, d->sink.entity, &sink))
			return std::nullopt;
		::book2lab::Effect e;
		e.kind = ::book2lab::Effect::Kind::Link;
		e.role = role;
		e.entity = source;
		e.pad = d->source.index;
		e.sink = sink;
		e.sink_pad = d->sink.index;
		e.flags = d->flags;
		return e;
	};
	return core_.admit_media_request(request, link, recheck());
}

/*
 * The threaded route only: signature valid, contract identity, the bound
 * file identity and the SHA-256 of the module bytes. Decided before any proxy.
 */
int Guard::admitIpaRoute(const std::string &path, const char *requested, const char *name,
			 uint32_t pipelineVersion, bool signatureValid)
{
	std::lock_guard<std::mutex> lock(mutex_);
	if (!core_.latch().empty())
		return core_.refuse(core_.latch());
	Verdict v = core_.environment(environ, kConfigFiles);
	if (!v.ok)
		return core_.refuse(v.reason);
	if (!signatureValid)
		return core_.refuse("ipa-signature");
	const ::book2lab::Ipa &ipa = core_.reservation()->ipa;
	const ::book2lab::BindIpa &bind = *core_.reservation()->bind_ipa;
	if (path != ipa.path || path != bind.path || ipa.pipeline != requested || ipa.name != name ||
	    ipa.version != pipelineVersion)
		return core_.refuse("ipa-identity");
	struct stat st {};
	std::string bytes;
	unsigned char digest[32];
	if (stat(path.c_str(), &st) != 0 || static_cast<uint64_t>(st.st_dev) != bind.dev ||
	    static_cast<uint64_t>(st.st_ino) != bind.inode || static_cast<uint64_t>(st.st_size) != bind.size ||
	    !readAll(path.c_str(), &bytes) ||
	    gnutls_hash_fast(GNUTLS_DIG_SHA256, bytes.data(), bytes.size(), digest) != 0)
		return core_.refuse("ipa-identity");
	static const char hexdigits[] = "0123456789abcdef";
	std::string hex;
	for (unsigned char b : digest) {
		hex += hexdigits[b >> 4];
		hex += hexdigits[b & 15];
	}
	if (hex != bind.sha256)
		return core_.refuse("ipa-identity");
	return 0;
}

int Guard::refuseFor(const std::string &reason)
{
	std::lock_guard<std::mutex> lock(mutex_);
	return core_.refuse(reason);
}

Verdict Guard::finalCheck()
{
	std::lock_guard<std::mutex> lock(mutex_);
	return core_.final_check(recheck());
}

unsigned int Guard::frontPort() const
{
	return core_.reservation() ? suffix(core_.reservation()->front.csi2) : 0;
}

unsigned int Guard::frontImgu() const
{
	return core_.reservation() ? suffix(core_.reservation()->front.imgu) : 0;
}

Guard &guard()
{
	static Guard instance;
	return instance;
}

} /* namespace book2lab */

} /* namespace libcamera */
