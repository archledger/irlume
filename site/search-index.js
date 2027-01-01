// SPDX-License-Identifier: GPL-3.0-or-later
// Copyright the irlume contributors.
// Static zero-telemetry search index for https://irlume.org/docs/.
// Every entry maps to an indexable canonical page on irlume.org.
window.IRLUME_SEARCH_INDEX = [
  {
    url: "/",
    title: "irlume home and quickstart",
    category: "Guides",
    summary: "Overview, hardware capability matrix, local pipeline, distro install tabs, Simple Mode TUI 4-step walkthrough, and quick FAQ.",
    keywords: "home install quickstart windows hello linux face unlock rust simple mode tui overview"
  },
  {
    url: "/docs/",
    title: "Documentation hub and search",
    category: "Reference",
    summary: "Central index of on-site setup guides, CLI and configuration reference, troubleshooting playbooks, security audit docs, and research.",
    keywords: "docs documentation hub search index manual guides reference"
  },
  {
    url: "/reference/",
    title: "CLI commands, configuration files, and environment variables",
    category: "Reference",
    summary: "Complete reference for irlume CLI subcommands (including config and split setup), TUI shortcuts (Ctrl+K Command Palette, F2 More actions, camera-controls page 0, --high-contrast), all 23 /etc/irlume/settings.conf keys, cameras.d drop-in profiles, IRLUME_* systemd overrides, and polkit actions.",
    keywords: "cli commands flags reference configuration config settings.conf 23 settings cameras.conf cameras.d tui.toml camera-controls ctrl+k command palette high-contrast env environment variables rgb_blc rgb_blc_policy profile_rgb_format profile_rgb_blc ir_face_roi_proactive doctor enroll profiles login disable uninstall keyring reseal recovery retry diag logs trace support-report camera-tune camera-mode census mipi_isp amd isp4 qualcomm camss usbio ljca ipu8 diagnostics split setup ir-setup bitwarden fingerprint selinux biopolicy auth backend consent sensor"
  },
  {
    url: "/troubleshooting/",
    title: "Troubleshooting Linux face unlock, cameras, PAM, and keyrings",
    category: "Reference",
    summary: "30-second health check, camera capture blocked, login not triggering, keyring stayed locked, retry cooldown reset, AppArmor polkit denials, RGB PAD liveness_vit dim-room and rgb_blc_policy tuning, Lenovo SMBIOS privacy shutter hints, MIPI/ISP census notes, uvcvideo quirks, fprintd suspend fix, and bug reports.",
    keywords: "troubleshooting debugging broken fix error camera light stays on capture blocked no face trigger keyring locked kwallet tpm unseal failed too many recent face attempts retry reset apparmor polkit dbus denied rgb pad liveness_vit false spoof dim room rgb_blc rgb_blc_policy profile_rgb_blc rgb_fixed_framerate uvcvideo quirk probe_minmax fix_bandwidth force_y8 privacy shutter lenovo smbios 11-0/raw mipi_isp ipu8 tgl-h usbio ljca amd isp4 qualcomm camss fprintd suspend support-report trace summary"
  },
  {
    url: "/faq/",
    title: "Frequently asked questions",
    category: "Reference",
    summary: "Direct answers on Windows Hello parity, Howdy differences, adaptive enrollment (ADR-0017), RGB-only webcams, AI-assisted engineering, Cinnamon fingerprint order, glasses, password changes, and unlock speed.",
    keywords: "faq questions windows hello howdy adaptive learning ir camera rgb webcam ai generated cinnamon mint fingerprint glasses beard sunlight wayland changed password keyring unlock speed confirmation yes"
  },
  {
    url: "/compare/",
    title: "Compare 9 Linux face authentication tools",
    category: "Guides",
    summary: "Factual matrix comparing irlume, Howdy, Gaze, Facelock, Ward, Visage, Biopass, Winky, and authFace across runtime, default-on PAD anti-spoofing, TPM keyring unlock, IR emitters, package size, and honest trade-offs.",
    keywords: "compare comparison howdy gaze facelock ward visage biopass winky authface alternative python dlib rust pad anti-spoofing package size"
  },
  {
    url: "/hardware/",
    title: "Validated Linux IR cameras and built-in emitters",
    category: "Reference",
    summary: "Measured laptops and USB Windows Hello IR cameras (Logitech BRIO 046d:085e, ASUS Zenbook 3277:0059, NexiGo N930W 3443:c803 and 3443:930d, ThinkPad T480 5986:1141, ThinkPad X13 04f2:b7bf), MIPI/ISP passive census detection, Lenovo SMBIOS shutter notes, and read-only checks.",
    keywords: "hardware cameras usb vid pid brio 046d:085e zenbook 3277:0059 nexigo 3443:c803 3443:930d thinkpad t480 5986:1141 x13 04f2:b7bf emitter split pair rgb-only census mipi_isp mipi_ipu ipu8 tgl-h usbio ljca amd isp4 qualcomm camss lenovo smbios privacy shutter"
  },
  {
    url: "/guides/fedora/",
    title: "Face unlock on Fedora Linux",
    category: "Guides",
    summary: "Install via Copr on Fedora 44, 45, and Rawhide with SELinux enforcing, KDE Plasma 6 KCM, GDM, Fedora 45 oo7 keyring note, Silverblue limits, and sudo irlume uninstall.",
    keywords: "fedora copr dnf selinux plasma kcm gdm oo7 silverblue kinoite atomic rpm-ostree uninstall"
  },
  {
    url: "/guides/arch/",
    title: "Face unlock on Arch Linux and Omarchy",
    category: "Guides",
    summary: "Install irlume and irlume-kcm from AUR or verified .pkg.tar.zst, pick onnxruntime-cpu, verify GPG release tags, configure PAM self-heal and AppArmor, and remove cleanly.",
    keywords: "arch linux omarchy aur yay pkgbuild onnxruntime-cpu gpg signature apparmor pacman uninstall"
  },
  {
    url: "/guides/ubuntu/",
    title: "Face unlock on Ubuntu, Debian, Linux Mint, and Pop!_OS",
    category: "Guides",
    summary: "Ubuntu 26.04 LTS PPA, universal .deb for Debian 12+ and Ubuntu 22.04/24.04/Mint/Pop!_OS, AppArmor confinement, GDM and Cinnamon notes, and sudo irlume uninstall.",
    keywords: "ubuntu debian mint pop_os ppa deb apt apparmor gdm cinnamon uninstall"
  },
  {
    url: "/guides/nixos/",
    title: "Face unlock on NixOS (flake module)",
    category: "Guides",
    summary: "Declarative services.irlume flake module, PAM service wiring (sddm, kde, gdm-password, sudo, greetd), greetd keyring wrapper, and login-password-only TPM keyring rules.",
    keywords: "nixos nix flake module declarative services.irlume pam greetd sddm gdm keyring"
  },
  {
    url: "/guides/desktops/",
    title: "Desktop environments, login managers, lockers, and Bitwarden",
    category: "Guides",
    summary: "Behavior across KDE Plasma 6 (plasmalogin, SDDM, KCM), GNOME/GDM, Cinnamon, LightDM, greetd, ly, COSMIC, Swaylock, Hyprlock, Bitwarden polkit unlock, and xfce4-screensaver limits.",
    keywords: "desktop wayland x11 kde plasma plasmalogin sddm kcm gnome gdm cinnamon lightdm greetd tuigreet ly cosmic swaylock hyprlock gtklock waylock omarchy bitwarden polkit xfce"
  },
  {
    url: "/guides/tpm-keyring/",
    title: "Unlock GNOME Keyring and KDE KWallet via TPM 2.0",
    category: "Guides",
    summary: "Eliminate the second password popup after face or fingerprint login on KWallet, classic GNOME Keyring, and Fedora 45 oo7, plus BIOS/firmware PCR resealing and recovery passphrases.",
    keywords: "tpm keyring kwallet gnome-keyring oo7 wallet arm reseal pcr pcrlock password popup recovery passphrase"
  },
  {
    url: "/guides/howdy-migration/",
    title: "Migrating from Howdy and linux-enable-ir-emitter",
    category: "Guides",
    summary: "Remove pam_howdy.so and external IR emitter scripts cleanly so nothing competes for your camera or emitter state before enabling irlume.",
    keywords: "howdy migrate migration pam_howdy linux-enable-ir-emitter switch replace"
  },
  {
    url: "/security/",
    title: "Security model, 30-minute audit guide, and release verification",
    category: "Security",
    summary: "Component risk tiers, production LOC and unsafe inventory, 5-step 30-minute critical-path code audit tour, threat model summary, GPG and SLSA verification, and vulnerability disclosure.",
    keywords: "security audit threat model unsafe pam daemon tpm aes-256-gcm verify gpg signature slsa provenance attestation sbom openvex cve vulnerability disclosure security.txt"
  },
  {
    url: "/privacy/",
    title: "Privacy and zero-telemetry architecture",
    category: "Security",
    summary: "Zero photos stored (512-D embeddings only), four at-rest protection layers, ADR-0044 telemetry-free ONNX Runtime, share-safe diagnostics, and zero-cookie website privacy policy.",
    keywords: "privacy telemetry zero photos embeddings aes-256-gcm tpm 0600 core dump swap cookies analytics csp onnxruntime"
  },
  {
    url: "/releases/",
    title: "Releases and changelog",
    category: "Reference",
    summary: "Tagged release highlights from v0.22.0 back to v0.16.0, Atom feed subscription, release verification steps, and links to GitHub Releases and full CHANGELOG.md.",
    keywords: "releases changelog versions v0.22.0 v0.21.0 v0.20.0 v0.19.1 v0.19.0 v0.18.0 v0.17.1 v0.17.0 v0.16.0 updates atom rss feed"
  },
  {
    url: "/research/",
    title: "Security and systems engineering research",
    category: "Research",
    summary: "Index of hardware-measured engineering studies covering 2D IR photo spoofing, telemetry-free ONNX Runtime builds, safe UVC MS-XU IR emitter control, and TPM 2.0 sealing latency.",
    keywords: "research engineering studies benchmarks adrs measurements pad onnxruntime uvc emitter tpm"
  },
  {
    url: "/research/ir-photo-spoofing/",
    title: "Why 69 of 70 glossy prints bypassed IR-only Linux face unlock",
    category: "Research",
    summary: "ISO/IEC 30107-3 self-test data on a 2D Windows Hello IR camera showing 0/20 screen and matte prints, 69/70 glossy vinyl bypasses without PAD, and default-on ViT RGB + FLIR IR PAD defense.",
    keywords: "ir photo spoofing glossy vinyl print pad iso 30107-3 apcer bpcer vit flir liveness anti-spoofing adr-0013"
  },
  {
    url: "/research/telemetry-free-onnxruntime/",
    title: "Building a telemetry-free ONNX Runtime for Linux authentication",
    category: "Research",
    summary: "Why official Linux ONNX Runtime binaries enable 1DS telemetry since 1.29, irlume's two-layer suppression, and ELF symbol gates proving zero socket imports in bundled ONNX Runtime 1.32.0.",
    keywords: "onnx runtime onnxruntime telemetry 1ds ort_disable_telemetry no_telemetry socket elf symbol gate adr-0044"
  },
  {
    url: "/research/uvc-ir-emitters/",
    title: "Safe UVC MS-XU infrared emitter control on Linux without bricking cameras",
    category: "Research",
    summary: "How MS-XU selector 0x06 drives 850 nm emitters, why blind probing bricked hardware (#159), compile-time DFU and SPI-flash denylists, journaled undo recovery, and built-in known_control modules.",
    keywords: "uvc ms-xu ir emitter led 850nm ir-setup bricking 159 denylist dfu spi flash journal undo sunplusit realtek known_control"
  },
  {
    url: "/research/tpm-sealing-and-fde/",
    title: "TPM 2.0 biometric template sealing, raw /dev/tpm0 latency, and the FDE boundary",
    category: "Research",
    summary: "Cross-machine TPM disk-theft test, why TPM binds the boot chain rather than an unencrypted rootfs, PCR 4 and FDE requirements, and cutting TPM unseal latency from 1,470 ms to 82 ms.",
    keywords: "tpm 2.0 sealing fde dm-crypt pcrlock pcr 4 pcr 7 tpm0 tpmrm0 latency unseal adr-0025 adr-0026 disk theft windows hello ess"
  }
];
