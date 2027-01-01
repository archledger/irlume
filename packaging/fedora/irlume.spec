%global tflite_ver v2.19.0
%global ort_ver 1.32.0
%global repo_url https://github.com/archledger/irlume

Name:           irlume
Version:        0.22.0
Release:        1%{?dist}
Summary:        Face authentication for Linux
ExclusiveArch:  x86_64

# Main RPM bundles irlume (GPL-3.0-or-later), statically linked Rust crates
# (Apache-2.0, BSD-3-Clause, ISC, MIT, Zlib), ONNX Runtime and TFLite C
# runtimes (Apache-2.0, BSD-2-Clause, BSD-3-Clause, BSL-1.0, MIT, MPL-2.0,
# plus Ooura fft2d mapped to LicenseRef-Fedora-UltraPermissive per Fedora
# Allowed Licenses with full notice in THIRD-PARTY-NOTICES), and models
# (Apache-2.0, MIT).
License:        GPL-3.0-or-later AND Apache-2.0 AND BSD-2-Clause AND BSD-3-Clause AND BSL-1.0 AND ISC AND LicenseRef-Fedora-UltraPermissive AND MIT AND MPL-2.0 AND Zlib
URL:            https://irlume.org/
# Packit fills VCS source from the signed tag.
Source0:        %{repo_url}/archive/v%{version}/%{name}-%{version}.tar.gz
# Model weights: release assets on the version-independent models-v2 release,
# kept OUT of Git LFS so builds do not consume the account's LFS bandwidth
# quota. Packit/Copr fetch remote sources (net-on); verified by sha256 in %prep.
Source2:        %{repo_url}/releases/download/models-v2/glintr100.onnx
Source3:        %{repo_url}/releases/download/models-v2/face_detection_yunet_2023mar.onnx
Source4:        %{repo_url}/releases/download/models-v2/face_landmark.onnx
Source5:        %{repo_url}/releases/download/models-v2/blaze_face_short_range.onnx
Source7:        %{repo_url}/releases/download/models-v2/face_landmarks_detector.tflite
Source8:        %{repo_url}/releases/download/models-v2/liveness_vit.onnx
Source9:        %{repo_url}/releases/download/models-v2/flir.onnx
# Bundled onnxruntime runtime (MIT, with Eigen under MPL-2.0 compiled in).
# irlume needs the api-24 ABI (>=1.24); Fedora's own onnxruntime is below
# that in every release we build for (verified 2026-07-16: f43 1.20.1,
# f44 1.22.2; rawhide's 1.26 is the first to clear the floor). Source1 is
# irlume's build from the unmodified upstream source with the telemetry
# provider left out, as PROVENANCE beside it says. Revisit unbundling when
# the floor is met across our chroots. Packit/Copr fetch remote sources
# (net-on) from the dependency mirror.
Source1:        https://github.com/archledger/irlume-ci-assets/releases/download/onnxruntime-%{ort_ver}-linux-x64/onnxruntime-linux-x64-%{ort_ver}.tgz
# Bundled TFLite C runtime (Apache-2.0), for native .tflite models (#295).
# Google publishes no prebuilt Linux C-API artifact at stable URLs, so irlume
# builds its own from the pinned tensorflow tag (scripts/build-tflite-runtime.sh)
# and publishes it on the tflite-runtime-* release; the daemon dlopens it from
# %%{_datadir}/%%{name}/tflite (the first path its resolver probes), so no env
# drop-in is needed. Update the digest together with tflite_ver.
Source6:        %{repo_url}/releases/download/tflite-runtime-%{tflite_ver}/libtensorflowlite_c-%{tflite_ver}-linux-x64.tar.gz

BuildRequires:  cargo
BuildRequires:  rust
BuildRequires:  gcc
# Plasma System Settings module (subpackage irlume-kcm): CMake + KF6/Qt6.
BuildRequires:  cmake
BuildRequires:  extra-cmake-modules
BuildRequires:  cmake(Qt6Core)
BuildRequires:  cmake(Qt6Gui)
BuildRequires:  cmake(Qt6Quick)
BuildRequires:  cmake(KF6CoreAddons)
BuildRequires:  cmake(KF6KCMUtils)
BuildRequires:  cmake(KF6KIO)
BuildRequires:  pam-devel
BuildRequires:  dbus-devel
BuildRequires:  tpm2-tss-devel
BuildRequires:  systemd-devel
BuildRequires:  systemd-rpm-macros
BuildRequires:  desktop-file-utils
# v4l2-sys-mit generates bindings at build time: bindgen dlopens libclang
# and parses the kernel's videodev2.h; tss-esapi locates tss2 via pkg-config.
BuildRequires:  clang-devel
BuildRequires:  kernel-headers
BuildRequires:  pkgconf-pkg-config
# Compiles packaging/selinux/irlume.te → irlume.pp in %%build.
BuildRequires:  selinux-policy-devel

# Runtime: onnxruntime is bundled (see Source1); the PAM stack + TPM + fprintd
# companion remain normal deps.
Requires:       polkit
Requires:       pam
Requires:       tpm2-tss
Requires:       hicolor-icon-theme
Recommends:     fprintd
# Fedora enforces SELinux by default and the greeter can't reach the daemon
# without the policy module; pull the subpackage in by default (weak dep, so
# SELinux-disabled installs can still skip it).
Recommends:     %{name}-selinux = %{version}-%{release}
%{?systemd_requires}

%description
irlume authenticates you to Linux by your face with whatever camera the
machine has: an infrared (Windows Hello) camera enables the secure tier
(login, sudo, and TPM-sealed keyring unlock with algorithmic IR liveness)
while a regular RGB webcam enables convenient screen unlock, and a
fingerprint reader can join as a companion factor. A thin PAM module talks
to a privileged daemon that owns the camera and runs a clean-license model
stack. Privileged face authentication requests require typed confirmation by
default; the machine owner can explicitly waive it. Face authentication has a persistent retry
limit, while password login remains available. The TUI provides setup,
configuration, recovery controls, and current daemon observations.

%package selinux
Summary:        SELinux policy module for irlume
License:        GPL-3.0-or-later
Requires:       %{name} = %{version}-%{release}
Requires(post): policycoreutils
BuildArch:      noarch
%description selinux
SELinux module letting the confined display-manager greeter reach the irlume
daemon socket. Only needed on SELinux-enforcing systems (Fedora default).

%package kcm
Summary:        Plasma System Settings module for %{name}
License:        GPL-3.0-or-later
Requires:       %{name}%{?_isa} = %{version}-%{release}
Requires:       kf6-kcmutils%{?_isa}
Requires:       kf6-kio%{?_isa}
Requires:       kf6-kirigami%{?_isa}
Requires:       qt6-qtdeclarative%{?_isa}

%description kcm
Read-only status and health for %{name} inside Plasma's System Settings,
plus launch buttons into the %{name} TUI. The module renders machine-API
documents over the same versioned contract as external integrations; it
holds no policy and performs no privileged action. Requires a Plasma 6
session.

%package bitwarden-polkit
Summary:        Bitwarden biometric-unlock polkit action for irlume
License:        GPL-3.0-or-later
Requires:       polkit
BuildArch:      noarch

%description bitwarden-polkit
Optional polkit action definition (com.bitwarden.Bitwarden.unlock) enabling
Bitwarden's "Unlock with system authentication" prompt on immutable or
read-only Fedora systems (such as Fedora Atomic Desktops and Universal Blue)
where /usr/share/polkit-1/actions cannot be written at runtime.

%prep
%autosetup -n %{name}-%{version}
# Verify the bundled onnxruntime (Source1) before unpacking: the .so runs in
# the privileged daemon, and Copr fetches remote sources without the Fedora
# lookaside's own integrity check. Update the digest together with ort_ver.
echo '44eacf0bc5636d1568a0b158d9e0e0807efc562df5caccd87fa9912bd9fd0b73  %{SOURCE1}' | sha256sum -c -
# Unpack the bundled onnxruntime (Source1) next to the source tree; installed
# below into %{_datadir}/%{name}/onnxruntime.
tar -xzf %{SOURCE1}
bash scripts/check-ort-runtime.sh onnxruntime-linux-x64-%{ort_ver}
# Same verify-then-unpack for the bundled TFLite C runtime (Source6).
echo 'dd3abcdbc0f35a9466a682358955ac3826a9a81590cd6b8abcf98548e17bd311  %{SOURCE6}' | sha256sum -c -
tar -xzf %{SOURCE6}
# Verify the release-hosted model weights (Source2-5, Source7-9) the same way: they load in
# the privileged daemon, and Copr fetches remote sources without a lookaside
# checksum. Keep these in sync with models/SHA256SUMS.
echo 'a7933ea5330113b01c9b60351d8f4c33003f145d8470ac5f0e52ee2effe25c60  %{SOURCE2}' | sha256sum -c -
echo '8f2383e4dd3cfbb4553ea8718107fc0423210dc964f9f4280604804ed2552fa4  %{SOURCE3}' | sha256sum -c -
echo '821683be088447839638f79d64268bd501bdb72e5d9e262ec981c7e252956caf  %{SOURCE4}' | sha256sum -c -
echo 'c5453678015f6289c1d77bda88a8ba9c87574f01de1a05ba1909b9a7e08b237b  %{SOURCE5}' | sha256sum -c -
echo 'c7d54204ce0448474c7f3fa9af494787c0965cbdd6f20fc72867e43046bd43d5  %{SOURCE7}' | sha256sum -c -
echo 'bd97ec01fc990f22b825f51005c883a5f073cdd6c78bcd2a688b3493cf261cbd  %{SOURCE8}' | sha256sum -c -
echo 'df80cea7228b92562692e56aac965d35766c77399159798c552fb3c77b410c72  %{SOURCE9}' | sha256sum -c -

%build
cargo_target="x86_64-unknown-linux-gnu"
if [ -n "${CARGO_BUILD_TARGET:-}" ] && [ "$CARGO_BUILD_TARGET" != "$cargo_target" ]; then
    echo "ERROR: unsupported CARGO_BUILD_TARGET=$CARGO_BUILD_TARGET (expected $cargo_target)" >&2
    exit 1
fi
# Bind Cargo's output directory and target triple explicitly so neither an
# inherited CARGO_TARGET_DIR nor CARGO_BUILD_TARGET / build.target can
# redirect compilation while %%install collects stale flat binaries.
CARGO_TARGET_DIR="$PWD/target" cargo build --release --locked --target "$cargo_target"
# Compile the SELinux policy module from source (the .pp is a build artifact,
# not committed to git).
make -f %{_datadir}/selinux/devel/Makefile -C packaging/selinux irlume.pp
# Plasma System Settings module. Plain cmake, deliberately not the %%cmake
# macros: this project builds from a subdirectory with its own build dir, and
# %%cmake_build would build %%{_vpath_builddir} instead.
cmake -S kcm -B kcm-build
cmake --build kcm-build --parallel

%install
DESTDIR=%{buildroot} %__cmake --install kcm-build
install -Dm0644 packaging/polkit/org.irlume.enroll.policy %{buildroot}%{_datadir}/polkit-1/actions/org.irlume.enroll.policy
install -Dm0644 packaging/polkit/org.irlume.recovery-manage.policy %{buildroot}%{_datadir}/polkit-1/actions/org.irlume.recovery-manage.policy
install -Dm0644 crates/irlume-cli/resources/com.bitwarden.Bitwarden.policy %{buildroot}%{_datadir}/polkit-1/actions/com.bitwarden.Bitwarden.policy
install -Dm0755 target/x86_64-unknown-linux-gnu/release/irlumed %{buildroot}%{_bindir}/irlumed
install -Dm0755 target/x86_64-unknown-linux-gnu/release/irlume  %{buildroot}%{_bindir}/irlume
install -Dm0644 packaging/desktop/io.github.archledger.Irlume.desktop %{buildroot}%{_datadir}/applications/io.github.archledger.Irlume.desktop
install -Dm0644 packaging/desktop/io.github.archledger.Irlume.svg %{buildroot}%{_datadir}/icons/hicolor/scalable/apps/io.github.archledger.Irlume.svg
desktop-file-validate %{buildroot}%{_datadir}/applications/io.github.archledger.Irlume.desktop
install -Dm0644 target/x86_64-unknown-linux-gnu/release/libpam_irlume.so %{buildroot}%{_libdir}/security/pam_irlume.so
install -Dm0644 target/x86_64-unknown-linux-gnu/release/libpam_irlume_view.so %{buildroot}%{_libdir}/security/pam_irlume_view.so
# The KDE wallet handoff helper. libexec, not bindir: it is not a command a
# user runs, it takes a secret on stdin, and it is only meaningful inside a
# PAM transaction.
install -Dm0755 target/x86_64-unknown-linux-gnu/release/irlume-kwallet-init %{buildroot}%{_libexecdir}/%{name}/irlume-kwallet-init
install -Dm0755 target/x86_64-unknown-linux-gnu/release/irlume-gkr-unlock %{buildroot}%{_libexecdir}/%{name}/irlume-gkr-unlock
install -Dm0755 target/x86_64-unknown-linux-gnu/release/irlume-password-verify %{buildroot}%{_libexecdir}/irlume-password-verify
install -Dm0644 packaging/pam/irlume-retry-reset %{buildroot}%{_sysconfdir}/pam.d/irlume-retry-reset
# Bundled models (release assets, verified in %prep) → /usr/share/irlume/models
install -Dm0644 %{SOURCE2} %{buildroot}%{_datadir}/%{name}/models/glintr100.onnx
install -Dm0644 %{SOURCE3} %{buildroot}%{_datadir}/%{name}/models/face_detection_yunet_2023mar.onnx
install -Dm0644 %{SOURCE4} %{buildroot}%{_datadir}/%{name}/models/face_landmark.onnx
install -Dm0644 %{SOURCE5} %{buildroot}%{_datadir}/%{name}/models/blaze_face_short_range.onnx
install -Dm0644 %{SOURCE7} %{buildroot}%{_datadir}/%{name}/models/face_landmarks_detector.tflite
install -Dm0644 %{SOURCE8} %{buildroot}%{_datadir}/%{name}/models/liveness_vit.onnx
install -Dm0644 %{SOURCE9} %{buildroot}%{_datadir}/%{name}/models/flir.onnx
# Shipped per-camera profiles (ADR-0023): 0755 directory plus any regular
# cameras.d/*.toml files at 0644 (never README.md).
install -d -m0755 %{buildroot}%{_datadir}/%{name}/cameras.d
for profile in cameras.d/*.toml; do
    [ -e "$profile" ] || [ -L "$profile" ] || continue
    if [ -L "$profile" ] || [ ! -f "$profile" ]; then
        echo "refusing non-regular cameras.d profile: $profile" >&2
        exit 1
    fi
    install -m0644 "$profile" %{buildroot}%{_datadir}/%{name}/cameras.d/
done
install -Dm0644 packaging/systemd/irlumed.service %{buildroot}%{_unitdir}/irlumed.service
install -Dm0644 packaging/systemd/irlumed.socket %{buildroot}%{_unitdir}/irlumed.socket
# Self-heal wiring watcher: re-applies irlume's greeter PAM lines if a distro
# update strips them (no-op unless `login enable` was run and the lines went
# missing). Enabled by preset; harmless when login was never wired.
install -Dm0644 packaging/systemd/irlume-reconcile.path %{buildroot}%{_unitdir}/irlume-reconcile.path
install -Dm0644 packaging/systemd/irlume-reconcile.service %{buildroot}%{_unitdir}/irlume-reconcile.service
install -Dm0644 packaging/systemd/irlume-reconcile.timer %{buildroot}%{_unitdir}/irlume-reconcile.timer
install -Dm0644 packaging/systemd/irlume-lightdm-prepare.service %{buildroot}%{_unitdir}/irlume-lightdm-prepare.service
install -Dm0644 packaging/systemd/irlume-lightdm-refresh.service %{buildroot}%{_unitdir}/irlume-lightdm-refresh.service
install -Dm0644 packaging/systemd/irlume-lightdm-refresh.path %{buildroot}%{_unitdir}/irlume-lightdm-refresh.path
install -Dm0644 packaging/systemd/irlume-lightdm-refresh.timer %{buildroot}%{_unitdir}/irlume-lightdm-refresh.timer
install -Dm0644 packaging/lightdm/50-irlume-pam.conf %{buildroot}%{_unitdir}/lightdm.service.d/50-irlume-pam.conf
# Bundled onnxruntime runtime + a drop-in pointing ORT_DYLIB_PATH at it (cp -a
# to preserve the .so version symlinks).
install -d %{buildroot}%{_datadir}/%{name}/onnxruntime/lib
# The providers bridge (libonnxruntime_providers_shared.so) is left out on
# purpose: nothing in irlume loads it.
cp -a onnxruntime-linux-x64-%{ort_ver}/lib/libonnxruntime.so* %{buildroot}%{_datadir}/%{name}/onnxruntime/lib/
install -m0644 onnxruntime-linux-x64-%{ort_ver}/LICENSE %{buildroot}%{_datadir}/%{name}/onnxruntime/LICENSE
install -m0644 onnxruntime-linux-x64-%{ort_ver}/ThirdPartyNotices.txt %{buildroot}%{_datadir}/%{name}/onnxruntime/ThirdPartyNotices.txt
install -m0644 onnxruntime-linux-x64-%{ort_ver}/PROVENANCE %{buildroot}%{_datadir}/%{name}/onnxruntime/PROVENANCE
# Bundled TFLite C runtime; the daemon's resolver probes this path first, so
# unlike onnxruntime it needs no environment drop-in.
install -d %{buildroot}%{_datadir}/%{name}/tflite
install -m0755 libtensorflowlite_c-%{tflite_ver}-linux-x64/lib/libtensorflowlite_c.so %{buildroot}%{_datadir}/%{name}/tflite/libtensorflowlite_c.so
install -m0644 libtensorflowlite_c-%{tflite_ver}-linux-x64/LICENSE.tensorflow %{buildroot}%{_datadir}/%{name}/tflite/LICENSE.tensorflow
install -m0644 libtensorflowlite_c-%{tflite_ver}-linux-x64/PROVENANCE %{buildroot}%{_datadir}/%{name}/tflite/PROVENANCE
# Not all of libtensorflowlite_c.so is Apache-2.0: it statically links Eigen
# (MPL-2.0), XNNPACK, ruy and others. Name them beside the library.
install -m0644 packaging/licenses/THIRD-PARTY-NOTICES.tflite %{buildroot}%{_datadir}/%{name}/tflite/THIRD-PARTY-NOTICES
install -Dm0644 packaging/fedora/10-ort.conf %{buildroot}%{_unitdir}/irlumed.service.d/10-ort.conf
# tmpfiles.d: the setgid root:video lock directory for the IR-emitter
# exclusion locks (#542). The daemon's bounding set has no CAP_CHOWN, so the
# group must be inherited at creation, not corrected in-process.
install -Dm0644 packaging/tmpfiles.d/irlume.conf %{buildroot}%{_tmpfilesdir}/irlume.conf
# udev: the descriptor-attested YUYV IR cameras without illumination records
# lose the seat-user uaccess tag, so no unprivileged program can reach the
# emitter control between the burst reads (#1069, ADR-0031 section 4). Applies
# at the next plug or boot; the daemon reads the node's real state, so every
# intermediate state keeps today's confinement.
install -Dm0644 packaging/udev/72-irlume-ir-nodes.rules %{buildroot}%{_udevrulesdir}/72-irlume-ir-nodes.rules
install -Dm0644 packaging/selinux/irlume.pp %{buildroot}%{_datadir}/selinux/packages/irlume.pp
# Preset: the daemon is enabled on install (see %%post); it only serves a local
# socket and auth stays opt-in, so "installed" should mean "works".
install -Dm0644 packaging/fedora/90-irlume.preset %{buildroot}%{_presetdir}/90-irlume.preset
# The machine-API contract: the schema a consumer validates our JSON against,
# shipped with the engine that implements it so the two cannot be a version
# apart on a user's machine.
install -Dm0644 schemas/machine-api-v1.schema.json %{buildroot}%{_datadir}/%{name}/schemas/machine-api-v1.schema.json

%post
# Create the setgid lock directory (#542) BEFORE the daemon starts below: on
# a fresh install there has been no boot to apply the tmpfiles.d rule yet,
# and the first lock the daemon creates sets the group it will keep.
systemd-tmpfiles --create irlume.conf || :
# %%systemd_post honours our shipped preset → enables irlumed + the PAM-wiring
# self-heal path unit on first install.
%systemd_post irlumed.socket irlumed.service irlume-reconcile.path irlume-reconcile.timer irlume-reconcile.service
# Also start it now so `irlume tui` works immediately after `dnf install`
# (no-op in chroots/containers where systemd isn't running).
if [ $1 -eq 1 ]; then
    systemctl start irlumed.service &>/dev/null || :
fi
# Start the PAM-file watcher now (else it only becomes active at the next boot),
# and run one reconcile: on an upgrade this adopts an already-wired install into
# the self-heal marker, and re-applies wiring a same-transaction strip removed.
# Both self-gate and no-op on a fresh/un-wired box. Each starts only while it is
# enabled (the preset enables them on first install): `systemctl start` also
# runs a disabled unit, which would undo an administrator's disable.
for unit in irlume-reconcile.path irlume-reconcile.timer; do
    if systemctl is-enabled --quiet "$unit" &>/dev/null; then
        systemctl start "$unit" &>/dev/null || :
    fi
done
# The pre-0.7.0 timer migration lives in %%triggerun below because $1 here
# only counts installed instances and cannot tell which version is being replaced.
if systemctl is-enabled --quiet irlume-reconcile.service &>/dev/null; then
    systemctl start irlume-reconcile.service &>/dev/null || :
fi
# PAM wiring is opt-in (irlume login enable); never auto-wire auth on install.
# The pre-0.2.0 re-enroll notice lives in %%triggerpostun below, because $1 here
# counts installed packages and cannot tell which version is being replaced.

%preun
if [ "$1" -eq 0 ] && [ -d /run/systemd/system ]; then
    # These are pulled in by LightDM, not enabled independently. Stop the
    # triggers before their worker, but never stop the preparation unit:
    # LightDM Requires it, so stopping it would take the greeter down too.
    systemctl stop irlume-lightdm-refresh.path irlume-lightdm-refresh.timer &>/dev/null || :
    systemctl stop irlume-lightdm-refresh.service &>/dev/null || :
fi
%systemd_preun irlumed.socket irlumed.service irlume-reconcile.path irlume-reconcile.timer irlume-reconcile.service

%postun
%systemd_postun_with_restart irlumed.service
%systemd_postun irlume-reconcile.path irlume-reconcile.timer irlume-reconcile.service
if [ "$1" -eq 0 ] && [ -d /var/cache/irlume ]; then
    rm -rf /var/cache/irlume 2>/dev/null || :
fi

# The timer is NEW in 0.7.0 and %%systemd_post only applies presets on a FRESH
# install, so an upgrader from before 0.7.0 would never get the backstop. This
# has to be a versioned trigger: in %%post, $1 counts installed packages and
# cannot tell whether the replaced package predates 0.7.0, so checking the
# marker there undid an administrator's disable on modern upgrades whenever
# /var/lib/irlume/.reconcile-timer-armed was absent.
# Use %%triggerun (rpm-scriptlets(7) Example 4; the new package's timer unit is
# already unpacked and %%post has already run) rather than a second
# %%triggerpostun on `irlume`: RPM breaks after the first matching trigger per
# (sense, source, target), so two %%triggerpostun hooks on `irlume` would
# suppress the < 0.2.0 re-enroll notice below on 0.1.x upgrades.
# Only record the marker when enablement succeeds. rpm-ostree runs scriptlets
# in a bwrap sandbox with /var read-only, and any scriptlet failure aborts
# `rpm-ostree install` (verified on Silverblue 44, 0.11.1). Keep `touch`
# (never `: > marker`, whose redirection failure on the POSIX special builtin
# aborts /bin/sh even with `|| :`).
%triggerun -- irlume < 0.7.0
if [ ! -e /var/lib/irlume/.reconcile-timer-armed ]; then
    if systemctl enable --now irlume-reconcile.timer &>/dev/null; then
        # /var/lib is system-owned and already exists; only the leaf is ours.
        mkdir -p -m 0700 /var/lib/irlume 2>/dev/null || :
        touch /var/lib/irlume/.reconcile-timer-armed 2>/dev/null || :
    fi
fi

# 0.2.0 removed the IR adapter, so IR templates enrolled under 0.1.x no longer
# match; those users need `irlume enroll` for dark/dim login (RGB login and the
# password are unaffected). This has to be a trigger: in %%post, $1 is the count
# of installed packages, so `[ $1 -gt 1 ]` means "some upgrade" and never "an
# upgrade from before 0.2.0". Gated that way it printed on EVERY Fedora upgrade
# including 0.6.1 to 0.7.0, telling users an adapter had just been removed that
# had in fact been gone for five releases. The Arch scriptlet already compares
# the old version with vercmp and the PPA carries it in debian/NEWS; this makes
# Fedora agree with them.
%triggerpostun -- irlume < 0.2.0
echo "irlume: 0.2.0 removed the IR adapter. Because you upgraded from an older" >&2
echo "irlume: version, dark/dim face login needs a re-enroll: run 'irlume enroll'." >&2
echo "irlume: bright-light login keeps working; your password is unaffected." >&2

%post selinux
semodule -i %{_datadir}/selinux/packages/irlume.pp 2>/dev/null || :
# The daemon (started by the main package's %%post, same transaction) bound its
# socket before the policy existed; restart so the socket gets its label and
# the confined greeter can actually connect. The restorecon is the backstop:
# with rpm's SELinux plugin the policy commit can land after the restarted
# daemon's bind, leaving the socket var_run_t (observed live on fc44); the
# irlume.fc entry lets restorecon settle it regardless of timing.
systemctl try-restart irlumed.service &>/dev/null || :
restorecon /run/irlume.sock 2>/dev/null || :

%postun selinux
[ $1 -eq 0 ] && semodule -r irlume 2>/dev/null || :

%files
%{_datadir}/polkit-1/actions/org.irlume.enroll.policy
%{_datadir}/polkit-1/actions/org.irlume.recovery-manage.policy
%license LICENSE
%doc README.md docs/security/SECURITY_AT_REST.md docs/reference/MACHINE-API.md docs/reference/INTEGRATION.md
%{_bindir}/irlumed
%{_bindir}/irlume
%{_datadir}/applications/io.github.archledger.Irlume.desktop
%{_datadir}/icons/hicolor/scalable/apps/io.github.archledger.Irlume.svg
%{_libdir}/security/pam_irlume.so
%{_libdir}/security/pam_irlume_view.so
%dir %{_libexecdir}/%{name}
%{_libexecdir}/%{name}/irlume-kwallet-init
%{_libexecdir}/%{name}/irlume-gkr-unlock
%{_libexecdir}/irlume-password-verify
%config(noreplace) %{_sysconfdir}/pam.d/irlume-retry-reset
# Own the directories the globs populate (rpmlint: "directory not owned by a
# package"; also leaves them behind on erase otherwise).
%dir %{_datadir}/%{name}
%dir %{_datadir}/%{name}/models
# Own cameras.d and any shipped *.toml profiles placed there by %%install
# (handles both the initially empty directory and populated builds).
%{_datadir}/%{name}/cameras.d
%dir %{_datadir}/%{name}/onnxruntime
%dir %{_datadir}/%{name}/onnxruntime/lib
%dir %{_datadir}/%{name}/tflite
%{_datadir}/%{name}/tflite/libtensorflowlite_c.so
%license %{_datadir}/%{name}/tflite/LICENSE.tensorflow
%license %{_datadir}/%{name}/tflite/THIRD-PARTY-NOTICES
%{_datadir}/%{name}/tflite/PROVENANCE
%dir %{_datadir}/%{name}/schemas
%{_datadir}/%{name}/schemas/*.json
%{_datadir}/%{name}/models/*.onnx
%{_datadir}/%{name}/models/*.tflite
%{_datadir}/%{name}/onnxruntime/lib/*
%license %{_datadir}/%{name}/onnxruntime/LICENSE
%license %{_datadir}/%{name}/onnxruntime/ThirdPartyNotices.txt
%{_datadir}/%{name}/onnxruntime/PROVENANCE
%{_unitdir}/irlumed.service
%{_unitdir}/irlumed.socket
%{_unitdir}/irlumed.service.d/10-ort.conf
%{_unitdir}/irlume-reconcile.path
%{_unitdir}/irlume-reconcile.service
%{_unitdir}/irlume-reconcile.timer
%{_unitdir}/irlume-lightdm-prepare.service
%{_unitdir}/irlume-lightdm-refresh.service
%{_unitdir}/irlume-lightdm-refresh.path
%{_unitdir}/irlume-lightdm-refresh.timer
%{_unitdir}/lightdm.service.d/50-irlume-pam.conf
%{_presetdir}/90-irlume.preset
%{_tmpfilesdir}/irlume.conf
%{_udevrulesdir}/72-irlume-ir-nodes.rules

%files selinux
%{_datadir}/selinux/packages/irlume.pp

%files kcm
%{_qt6_plugindir}/plasma/kcms/systemsettings/kcm_irlume.so
%{_datadir}/applications/kcm_irlume.desktop

%files bitwarden-polkit
%license LICENSE
%{_datadir}/polkit-1/actions/com.bitwarden.Bitwarden.policy


%changelog
* Fri Jan 01 2027 Wisbendji Fimerlus <archledger236@gmail.com> - 0.22.0-1
- Add immutable and atomic Linux host detection and lifecycle support (rpm-ostree/bootc, NixOS, SteamOS, openSUSE transactional-update, Vanilla OS abroot, and read-only /usr), /usr/etc/pam.d vendor lookup, the optional irlume-bitwarden-polkit noarch subpackage, bootc Containerfile, and experimental systemd-sysext builder
- Activate constant-time Q15/Q30 face matching and SO(512) cross-spectral IR-to-RGB isometric calibration (ir_calibs_v2, ADR-0049), deny-only near-field 3D-mesh NIR photometry (ADR-0050), and algebraic 3-of-5 early-spoof ViT short-circuiting (ADR-0051); add bounded low-light coaching, non-denying Phase 4 shadow diagnostics (ADR-0052), and default-off opt-in V4L2 manual capture lock controls (ADR-0053)
- Harden TPM 2.0 sealing, PCRlock pre-checks, EK anchor verification, keyring reseal/unseal flows, greeter PAM inspection and NixOS chains, camera/emitter/ROI locking, V4L2 lifecycle guards, retry-lock contention reporting, TUI/CLI diagnostic parity, and KDE KCM markup escaping
- Parallelize hosted CI and coverage lanes while preserving all required check names, test floors, and coverage gates

* Sun Dec 27 2026 Wisbendji Fimerlus <archledger236@gmail.com> - 0.21.0-1
- Add the typed /etc/irlume/settings.conf registry, live SettingsStatus IPC, and irlume config CLI (list/get/set/reset with Machine API Contract 1 --json)
- Add RGB backlight-compensation policy controls (rgb_blc, rgb_blc_policy, profile_rgb_blc), cameras.d schema v3 preferred_rgb_blc with closed-loop settle, proactive Round-1 native-IR Face-AE ROI (ADR-0048), passive split-pair setup, MIPI/ISP census detection, vendor IR emitter safety denylist and fallbacks, and Realtek/SunplusIT IR framing support
- Upgrade irlume tui with Camera Controls, unified Preferences, master-detail Inspectors, tactile ActionBars, status cards, visual pipelines, 2x Half-Block/Braille viewfinder, fuzzy Command Palette, in-TUI sheets, and WCAG AA adaptive theming
- Harden daemon, CLI, PAM, unlock helpers, vision DSO loading, installers, AppArmor, systemd socket verification (NETLINK_SOCK_DIAG + RestartPreventExitStatus=75), and packaging parity (SPDX conjunction, %license tags, ExclusiveArch x86_64)

* Thu Dec 24 2026 Wisbendji Fimerlus <archledger236@gmail.com> - 0.20.0-1
- Pin immutable models-v2 release with selective post-GELU-exempt quantized ViT PAD (85.81 MiB, -73.8% model size, 1.39-1.78x faster CPU inference; ADR-0013 amendment 2026-12-23) and guard MatMulNBits prepacked cache builds on ORT >= 1.32.0 with cold self-test (ADR-0047 amendment 2026-12-23)
- Defer grouped sequential final IrSession release past authentication decision delivery (ADR-0027 amendment 2026-12-24), removing 1.3-1.6 s of USB STREAMOFF teardown from sequential-only unlock paths
- Skip the 5-frame warm IR startup flush after empirically settled cold 30-delta fills (ADR-0021 amendment 2026-12-24, IRLUME_ADAPTIVE_IR_FLUSH=0 opt-out) and preserve settled post-ROI RGB and paired IR probe frames during concurrent rate startup
- Stabilize paired camera and CLI test fixtures

* Wed Dec 23 2026 Wisbendji Fimerlus <archledger236@gmail.com> - 0.19.1-1
- Issue IR-first VIDIOC_STREAMON on Logitech BRIO (046d:085e) paired rate startup (ADR-0021 amendment 2026-12-23) and credit clean Pass 1 discards toward Pass 2 startup flush
- Overlap TPM enrollment unseal and pipeline per-sample RGB detection and ViT PAD during grouped RGB-only capture
- Record rate-evidence amortization after adaptive and recheck IR windows (NexiGo N930W 3443:c803) and tolerate steady-scene IR jitter in burst plateau early exit
- Pin offline Debian builds to the verified 0.19.0 donor bundling ONNX Runtime 1.32.0

* Tue Dec 22 2026 Wisbendji Fimerlus <archledger236@gmail.com> - 0.19.0-1
- Accelerate concurrent RGB+IR authentication with 2x tracked-ROI YuNet detection (Votes 2-4), overlapped TPM template-key unseal, Vote-4 speculative identity, parallel pair startup, inter-vote drain retention, and persistent logind monitoring with RAM-gated ONNX prefetch
- Fix Logitech BRIO (046d:085e) concurrent reliability with EOH=0/mid-frame PTS UVC metadata parsing, per-USB EP0 open serialization, cooldown-gated IR reopen AE warmup, and Vote-5 speculative join stream draining
- Add washout-only native-IR UVC 1.50 Face-AE ROI recovery (ADR-0048), stale RGB/IR camera control recovery, sensor mount orientation handling, USB 2.0 NV12 bandwidth preference, and 5s first-frame startup watchdog
- Add generational primary profile scan refresh (--refresh), 6-bin frontal pose coverage histograms, multi-pair IoU consensus IR-to-RGB calibration, opt-in advisory brightness boost IPC, and orthogonal operational error taxonomy
- Migrate pam_irlume to archledger/pamlume 0.1.0 with DF_1_NODELETE linking (ADR-0012 amendment)

* Thu Dec 17 2026 Wisbendji Fimerlus <archledger236@gmail.com> - 0.18.0-1
- Add zero-TOCTOU host-local prepacked ONNX model cache under /var/cache/irlume (ADR-0047) and glibc heap trimming
- Add bounded pure-Rust RGB MJPEG decoding (ADR-0045), GREY+MJPG IR classification, and ghost-IR UVC census detection
- Add retained post-flush probe bursts, batched ONNX identity inference, closed-lid docking selection, and cameras.d schema v2
- Add tier-aware Request::VerifyTest with detailed coaching (ADR-0046), Simple/Advanced TUI mode, and Plasma 6 KCM visual refresh
- Add share-safe irlume trace summary, format-comparing camera diagnostics, and systemd RefUnit pinning during uninstall

* Fri Dec 11 2026 Wisbendji Fimerlus <archledger236@gmail.com> - 0.17.1-1
- Bundle ONNX Runtime 1.32.0 built without Microsoft telemetry and disable telemetry across loaders (ADR-0044)
- Enable concurrent RGB+IR YUYV 800x600 on USB 3 Logitech BRIO 4K and coordinate standalone irlume identify pairs
- Skip redundant RGB AE warm-up frames and exit parked paired preparation early (ADR-0021 amendment 2026-12-11)
- Omit CARGO_MANIFEST_DIR from release SELinux policy lookup and harden release packaging

* Tue Dec 08 2026 Wisbendji Fimerlus <archledger236@gmail.com> - 0.17.0-1
- Add irlume auth backend status and preflight for the machine-wide inference backend
- Name known software TPMs in irlume doctor and the journal
- Add irlume profiles delete --all and irlume trace explain
- Bound irlumed's wait for ordinary requests and harden scripts/install.sh

* Wed Nov 11 2026 Wisbendji Fimerlus <archledger236@gmail.com> - 0.16.0-1
- Seal under a second TPM storage key that the TPM lockout does not apply to
- Add TPM and Secure Boot checks to irlume doctor
- Add built-in IR emitter controls for two more cameras
- Include keyring, recovery, PAM wiring and LightDM corrections

* Mon Sep 28 2026 Wisbendji Fimerlus <archledger236@gmail.com> - 0.15.0-1
- Prepare the 0.15.0 candidate with PAM wiring and keyring updates
- Refresh TUI account views, diagnostics and capture tracing
- Include account-state, authorization and packaging corrections

* Sat Sep 19 2026 Wisbendji Fimerlus <archledger236@gmail.com> - 0.14.0-1
- Encrypt secondary camera stores under the account template key
- Add the optional irlume-kcm Plasma System Settings module
- TUI page deep links and single-instance navigation
- Safely evict the owned TPM storage root key after a complete data wipe
- Remove the rsa dependency and ship release SBOMs and VEX

* Thu Sep 17 2026 Wisbendji Fimerlus <archledger236@gmail.com> - 0.13.0-1
- Multi-camera enrollment (ADR-0024): secondary camera groups, per-group
  stores and management surfaces; grouped RGB-only convenience capture
- Latency workstream: plateau exit, enrollment inactivity budget,
  concurrent amortization, probe escalation, IR flush reduction
- Uninstall coverage (every state root, database-less lane files),
  doctor pam_faillock check, camera-profile evidence layer (ADR-0023)

* Mon Sep 14 2026 Wisbendji Fimerlus <archledger236@gmail.com> - 0.12.1-1
- Update the audited native TFLite binding to 0.10.1; reject offset-stored
  model buffers after SHA verification and before runtime loading

* Fri Sep 11 2026 Wisbendji Fimerlus <archledger236@gmail.com> - 0.12.0-1
- Head-gesture consent gestures removed; typed yes confirmation for
  privileged prompts with the documented owner opt-out
- TUI: desktop launcher, Sections chooser (F3), keyboard page controls (F6),
  current observations (F4), bounded activity history, 80x24 minimum size
- Durable 50-request face failure limit with password-verified self-service
  and administrative retry reset; experimental IR-only sensor policy
  (`irlume auth sensor ir-only --yes`); grouped sequential and managed
  concurrent PAD evidence collection

* Sat Aug 29 2026 Wisbendji Fimerlus <archledger236@gmail.com> - 0.11.3-1
- AppArmor: emitter-journal ancestor-fsync reads and the qualification-store
  file lock are granted in both profiles (set-cameras persist, camera-tune and
  ir-setup work on enforcing hosts) (#573/#582/#590)
- Omarchy: fingerprint wiring honors upstream's contract; face unlock on the
  stock lock screen (#583/#584); Cinnamon lock screen face (#585)
- camera-tune reports the persisted verdict and names the continuity fact that
  failed (#588/#591/#592); TUI shows capture qualification state
- proactive concurrent degradation and background auto-requalification after a
  camera-context change (#594)
- security audit batch: atomic mode-preserving PAM edits, atomic method-file
  writes, sanitized journal service strings (#597); CodeQL noise fix (#595)
- forbid_external_cameras policy for high-security deployments (#577-era)
- docs: census/machine diagnostics grounding, far-range dark-path sweep,
  XFCE-lock unsupported note, calibration campaign foundations (#578/#579/#581/
  #593/#596)

* Tue Aug 25 2026 Wisbendji Fimerlus <archledger236@gmail.com> - 0.11.2-1
- rpm-ostree: %post survives the scriptlet sandbox (touch instead of `: >`,
  guarded mkdir); layering was impossible on Silverblue/Kinoite before this
- docs: one page for turning irlume off (docs/DISABLE.md)

* Mon Aug 24 2026 Wisbendji Fimerlus <archledger236@gmail.com> - 0.11.1-1
- IR emitter lock: shared with non-root camera tools under the sandboxed daemon (#542)
- IR emitter lock: setgid /run/lock/irlume via tmpfiles.d, group-strip hardening
- Emitter journal: an unexaminable store reports "could not check", not a phantom record

* Sun Aug 23 2026 Wisbendji Fimerlus <archledger236@gmail.com> - 0.11.0-1
- SecureDark: scene gate + 0.635 dark threshold (ADR-0016)
- Capture-path: role-aware flush (-3.3s/auth), schedule-aware pairing (ADR-0014)
- IR emitter lock: clean installs keep IR auth under confinement
- AppArmor: template-key locks + media-controller reads
- TUI: Diagnostics fixes issues in-app; visible support report; exit chip
- install.sh: verified channel fallbacks for Copr/PPA outages
- uninstall: socket, units, AppArmor profile, user XDG state swept

* Wed Aug 12 2026 Wisbendji Fimerlus <archledger236@gmail.com> - 0.10.0-1
- Per-service consent gestures with a head-shake decline; elevation and polkit prompts require a nod by default
- The keyring-release gesture default changed from ON to OFF; opt back in with irlume credential-release-challenge credential_release on
- The landmark mesh is now the published .tflite on a bundled TFLite runtime; a runtime that fails to load degrades to nod-only instead of stopping the daemon
- The polkit PAM stanza migrates to the abort=die control on upgrade so the shake decline works
- login enable refuses to act on an unestablished camera reading, closing a path that could unwire face auth from every greeter
- Camera fixes: session recovery keeps the emitter lit, scanning opens fewer nodes, capture verifies the negotiated format, backlight compensation is restored after sessions
- Repair and doctor report the TFLite runtime, a starting daemon, and per-service gesture state accurately
* Wed Aug 05 2026 Wisbendji Fimerlus <archledger236@gmail.com> - 0.9.0-1
- A sandboxed run could delete live template keys and recovery envelopes, because those paths ignored IRLUME_STATE_DIR; all state paths now honor the override
- recovery setup accepted an empty passphrase when stdin was a pipe; the 12-character floor now applies to both paths
- The AppArmor profile blocked every Tier 2 TPM unseal by omitting /var/lib/systemd/pcrlock.json, so the keyring stopped opening at login
- The TUI and CLI reported "off"/"none" for state they could not read; an unanswered question now renders as unknown
- The TUI no longer opens camera nodes while the daemon streams them, which failed enrollment on strict UVC modules (#187)
- A profile can hold templates for more than one recognizer; profiles add-scan and profiles forget-model manage that state (#288)
- The recognition stage opens to measured third-party models, starting with buffalo_l (#276)
- Every catalog entry names its pipeline stage; detection and landmarks stay closed
- A native TFLite runtime ships at /usr/share/irlume/tflite/ behind a stage gate that stays closed
- Dark login was unreachable since 0.8.0 and works again (#284)
- Garbage landmark geometry abstains instead of scoring confident wrong numbers
- enroll --scans and camera-tune --rounds with a non-numeric value are usage errors, not a capture at the default count
- The CLI no longer opens video nodes while the daemon streams them, completing the #187 fix that #300 started in the TUI
- A scan budget an older daemon did not report reads as unknown rather than zero, which had silently under-enrolled during the upgrade window
- Packit could not build an SRPM at all since the TFLite runtime tag was published; .packit.yaml now filters to release tags
- CI validates the AppArmor profiles, which nothing checked before
* Tue Aug 04 2026 Wisbendji Fimerlus <archledger236@gmail.com> - 0.8.1-1
- A printed photograph of an enrolled face passes the built-in liveness gate; the cue cannot be repaired by tuning it, and the mitigation is `irlume models enable flir` (advisory, #235)
- A blown infrared frame is refused rather than judged, so clipping no longer silences the PAD cue (#237)
- Burst selection prefers a lit frame that is not clipped, which is how ordinary captures reached that regime (#221)
- The sealed envelope no longer holds the login password: the KWallet key on KDE, a random re-keyed token on GNOME (#250)
- A fingerprint login after a reboot no longer meets a keyring prompt; systemd owns the socket and the per-boot sweep is gone (#244, #249)
- Keyring unseal latency drops from 10.88s to 2.71s on a discrete TPM; the policy digests are computed in software (#246, #248)
- A retryable TPM PCR-counter race no longer surfaces as a keyring prompt on a fast login
- irlume no longer names itself as the application holding its own camera, and enrolment stops opening one camera twice (#187)
- A status read can no longer make a login wait (#212)

* Sun Aug 02 2026 Wisbendji Fimerlus <archledger236@gmail.com> - 0.8.0-1
- Emitter write honours the Windows exclusive-control model; consumer scan reports its blind spot (#169, #207)
- fingerprint enable and status print per-surface coverage; the fingerprint-only gate parses PAM rule fields (#155)
- Keyring hand-off check for KWallet and GNOME Keyring; openSUSE and renamed-substack wiring fixes
- gdm-fingerprint gains the keyring release pair so a fingerprint login opens the wallet
- camera-tune is reachable from the TUI with an upfront cost explanation (#170)
- mean_step consent discriminator recorded with the evidence, strobe-aware (#101)
- TUI: all machine probes moved off the UI thread; slow-TPM machines get a responsive TUI and a visible profile list
- pamwire split into submodules; origin_tests flake fixed structurally (#194)

* Thu Jul 30 2026 Wisbendji Fimerlus <archledger236@gmail.com> - 0.7.2-1
- IRLUME_IR_EMITTER is checked against the camera's descriptor before any write
- Login transactions in the machine API: plan, apply, verify, rollback
- IR frames are classified by the camera's illumination flag, not by brightness

* Wed Jul 29 2026 Wisbendji Fimerlus <archledger236@gmail.com> - 0.7.1-1
- Security: irlume no longer searches for an IR-emitter control by writing
  guessed values to UVC extension units. That search destroyed a reporter's
  camera (#159) and ran unattended: from 0.1.0 on enrolment, from 0.3.0 on every
  daemon start. Discovery now reads the camera's USB descriptor, addresses only
  Microsoft's documented camera-control unit and only selectors it advertises,
  builds the value from the camera's own answers, and runs only when asked.
- Configurations written by the old search are refused on upgrade.

* Tue Jul 28 2026 Wisbendji Fimerlus <archledger236@gmail.com> - 0.7.0-1
- Camera arbitration: an authentication is no longer queued behind preview work
- Versioned read-only JSON machine API for desktop integrations
- Consent gesture: measured thresholds, discoverable prompts, diagnosable refusals
- Daemon hardening: per-uid refusal throttle and a wedged-capture watchdog
- ly display manager support
- Fix: the control socket is reachable again from a user-context PAM stack

* Fri Jul 24 2026 Wisbendji Fimerlus <archledger236@gmail.com> - 0.6.1-1
- Update resilience: login self-heal survives an inactive watcher and a
  pre-marker upgrade; doctor warns on an unrecognized display manager; a pinned
  camera pair re-anchors by device identity after a udev renumber.
- Pre-release audit hardening (bitwarden setup, doctor install-hygiene, TUI
  Ctrl-C, recovery passphrase floor) and liveness fail-closed on a missing
  challenge model.
- Model weights are fetched from the models-v1 release (Source2-5), off Git LFS.

* Thu Jul 23 2026 Wisbendji Fimerlus <archledger236@gmail.com> - 0.6.0-1
- Face-approve app prompts via polkit (Bitwarden biometric unlock, pkexec) with
  a deliberate consent gesture (head nod, or eye closure after calibrate-closure);
  fingerprint coexistence (face OR fingerprint); distro-update PAM self-heal
  (login reconcile + irlume-reconcile.path); doctor login-keyring probe.
- Security: pam_irlume ignores IRLUME_SOCKET in setuid contexts (local root fix).

* Tue Jul 21 2026 Wisbendji Fimerlus <archledger236@gmail.com> - 0.5.0-1
- Field-hardening release: Tier-1 signed-PCR sealing fix with automatic
  tier upgrade, fingerprint robustness batch, IR format negotiation
  (Y16/NV12/YUYV), PAM panic firewall, hardware-validated in CI

* Tue Jul 21 2026 Wisbendji Fimerlus <archledger236@gmail.com> - 0.4.0-1
- New: RGB pixel-format negotiation (NV12 alongside YUYV); MJPEG-only cameras
  get a clear error and an `irlume doctor` diagnosis instead of failing at
  capture. Doctor now recognizes Intel IPU6/IPU7 cameras and warns when a user
  is enrolled but no greeter is wired.
- New: consecutive-failure throttle (`IRLUME_RATE_LIMIT`,
  `IRLUME_RATE_COOLDOWN_SECS`) on the login/sudo and keyring paths, and an
  informed opt-in for the anti-spoof blink challenge at enrollment (default
  off), toggleable in the TUI Settings screen with `[c]`.
- Security: a remote (SSH) session no longer fires the local camera; stage-2
  fusion weighs RGB by real brightness again; the dark path enforces the
  per-user depth floor; sealed key/recovery files are created at mode 0600
  atomically. The daemon unit is sandboxed and stops within 10s.
- Fixed: malformed `pcrlock.json` hex, a non-finite detector score, and a
  truncated IR frame no longer panic the daemon.
* Sun Jul 19 2026 Wisbendji Fimerlus <archledger236@gmail.com> - 0.3.0-1
- New: `irlume uninstall` (CLI and TUI) removes irlume the way it was installed,
  un-wiring PAM and stopping the daemon first so a box is never left locked out,
  then removing the package (dnf/apt/pacman/source) and cleaning residual repo
  and drop-in files. The TUI asks for a typed-word confirmation.
- New: opt-in third-party liveness models via `irlume models`, fetched from the
  publisher on the operator's machine, SHA-256 pinned, never shipped or warranted;
  wired deny-only. See ADR-0001 criterion 4 and docs/pad-results.
- New: NixOS module (`nixosModules.irlume`) with per-greeter PAM wiring.
- Merge-aware enrollment reaches the TUI: enrolling a face already known adds the
  scans to that profile instead of creating a duplicate; one face is one profile.
- Fixed: on Arch the IR emitter self-heals at daemon startup, and the PAM
  include-layout wiring is corrected.
- Fixed: the PCR-signature parser rejects non-ASCII hex instead of panicking
  (root-daemon hardening, found by fuzzing).
- A batch of TUI fixes from a full micro-audit: deliberate y/n confirmations,
  correct merge-prompt rendering, a static footer with a scrollable activity
  panel, and scroll-handling fixes.

* Thu Jul 16 2026 Wisbendji Fimerlus <archledger236@gmail.com> - 0.2.1-1
- irlume enroll now merges into the profile the captured face already matches,
  adding the scans instead of refusing with "this face is already enrolled".
  This makes plain `irlume enroll` the working upgrade remedy the 0.2.0 notes
  promised for restoring dark/dim login.
- The enroll capture is sized to the matched profile's free scan slots: a
  profile with 5 slots left gets a 5-scan top-up instead of a 10-scan session
  that discards half, and a full profile is refused after one probe scan.

* Wed Jul 15 2026 Wisbendji Fimerlus <archledger236@gmail.com> - 0.2.0-1
- BREAKING: re-enroll needed for dark/dim (IR) login. The IR adapter was
  removed (its training data was research-only), so IR templates enrolled under
  0.1.x no longer match. Bright-light (RGB) login keeps working and the password
  is unaffected; run `irlume enroll` to restore dark/dim login.
- Removed the research-only-trained ir_adapter.onnx; the default IR path is raw
  AuraFace plus per-enrollment on-device calibration (no bundled weights).
- Detection cascade: BlazeFace short-range rescue on a YuNet miss (saturated
  outdoor frames), FaceMesh upgraded to the 478-point FaceLandmarker mesh.
- Presence grace window after the consent gesture (15s login/lock, 5s sudo/su),
  retrying only presence-class failures.
- cargo-deny license gate enabled; dead ndarray dependency dropped.
* Sun Jul 12 2026 Wisbendji Fimerlus <archledger236@gmail.com> - 0.1.5-1
- Tier 2 TPM sealing via systemd-pcrlock: on a pcrlock-provisioned machine new
  seals bind to the pcrlock NV index, so a firmware/Secure Boot update needs one
  `make-policy` re-run instead of a re-arm. Sealing tries signed, then pcrlock,
  then the literal PCR-7 policy, round-trip-verifying each; existing envelopes
  are untouched until the next arm/reseal.
- `status`, `diag`, and the TUI name the seal tier and warn on PCR drift.
- TUI fix: Activity history scroll (PgUp/PgDn) now works mid-operation and
  mid-enrollment; the Welcome [i] identify key works in the default view.
- tss-esapi builds from the archledger fork (7.7.0 + PolicyAuthorizeNV wrapper +
  upstream PR #530 session-leak fix), pinned to an exact commit.
- Opt-in IR ambient subtraction gate reworked against a real sunlight dataset.

* Tue Jul 07 2026 Wisbendji Fimerlus <archledger236@gmail.com> - 0.1.4-1
- Distribution/maintenance release (face auth unchanged): `irlume update` now
  adapts to distro, install channel, and CPU arch, and reports the real
  installed package version; universal .deb for Ubuntu derivatives; Arch makepkg
  git-lfs fix; deterministic PPA orig; declared MSRV raised to Rust 1.88.

* Tue Jul 07 2026 Wisbendji Fimerlus <archledger236@gmail.com> - 0.1.3-1
- Every major login manager profiled for on-demand face auth (GDM/SDDM/LightDM/
  greetd/COSMIC/Plasma Login); `irlume logs` + IRLUME_LOG=debug diagnostics.
- Directional, per-user auto-calibrated enrollment guidance; 5 scans; frontal
  framing enforced at capture. TUI hint bar.
- Security: peer-authenticated 1:N identify; redacted journal deny lines.

* Sun Jul 05 2026 Wisbendji Fimerlus <archledger236@gmail.com> - 0.1.2-1
- First-run: daemon enabled+started at install (systemd preset + %%post);
  irlume-selinux pulled in by default (Recommends) and the daemon restarts
  after policy load so the greeter can reach the freshly labeled socket.
- TUI: essential-view wizard, enroll auto-starts a stopped daemon and
  resumes, [w] wires login from the Done tab, version subcommand.
- login disable --apply now always unwires /etc/pam.d/sudo.

* Sat Jul 04 2026 Wisbendji Fimerlus <archledger236@gmail.com> - 0.1.1-1
- Copr pipeline fixes: enable_net for cargo, committed Cargo.lock,
  bindgen/pkg-config BuildRequires, SELinux policy built from source.

* Thu Jul 02 2026 Wisbendji Fimerlus <archledger236@gmail.com> - 0.1.0-1
- Initial package: daemon + CLI + PAM module, bundled models, SELinux subpackage.
