// SPDX-License-Identifier: GPL-3.0-or-later
// Copyright the irlume contributors.
(function () {
  // Shared WAI-ARIA tablist helper (roving tabindex + Arrow/Home/End keys)
  function wireTablist(tablistEl, onActivate) {
    if (!tablistEl) return null;
    const tabs = Array.from(tablistEl.querySelectorAll('[role="tab"]'));
    if (!tabs.length) return null;
    const vertical = tablistEl.getAttribute("aria-orientation") === "vertical";

    function activate(tab, moveFocus) {
      tabs.forEach((t) => {
        const active = t === tab;
        t.setAttribute("aria-selected", String(active));
        t.setAttribute("tabindex", active ? "0" : "-1");
      });
      if (moveFocus) tab.focus();
      onActivate(tab, tabs.indexOf(tab));
    }

    tabs.forEach((tab, idx) => {
      tab.addEventListener("click", () => activate(tab, false));
      tab.addEventListener("keydown", (e) => {
        let next = null;
        if ((!vertical && e.key === "ArrowRight") || (vertical && e.key === "ArrowDown")) {
          next = (idx + 1) % tabs.length;
        } else if ((!vertical && e.key === "ArrowLeft") || (vertical && e.key === "ArrowUp")) {
          next = (idx - 1 + tabs.length) % tabs.length;
        } else if (e.key === "Home") {
          next = 0;
        } else if (e.key === "End") {
          next = tabs.length - 1;
        }
        if (next !== null) {
          e.preventDefault();
          activate(tabs[next], true);
        }
      });
    });

    return { activate, tabs };
  }

  // 1. Theme toggle (Night IR dark mode default; Optical Paper light mode opt-in)
  const root = document.documentElement;
  const themeBtn = document.getElementById("theme-toggle");
  const themeIcon = document.getElementById("theme-icon");
  const themeLabel = document.getElementById("theme-label");
  const themeColorMeta = document.querySelector('meta[name="theme-color"]');

  function syncThemeUI() {
    const isDark = root.getAttribute("data-theme") !== "light";
    if (themeBtn) {
      themeBtn.setAttribute("aria-pressed", String(isDark));
      themeBtn.setAttribute("aria-label", isDark ? "Switch to Optical Paper light theme" : "Switch to Night IR dark theme");
    }
    if (themeIcon) themeIcon.textContent = isDark ? "\u2600" : "\u263E";
    if (themeLabel) themeLabel.textContent = isDark ? "Optical Paper" : "Night IR";
    if (themeColorMeta) themeColorMeta.setAttribute("content", isDark ? "#0e1116" : "#f6f7f9");
  }
  syncThemeUI();

  if (themeBtn) {
    themeBtn.addEventListener("click", () => {
      const next = root.getAttribute("data-theme") === "light" ? "dark" : "light";
      root.setAttribute("data-theme", next);
      try { localStorage.setItem("irlume-theme", next); } catch (_) {}
      syncThemeUI();
    });
  }

  // 2. Mobile drawer (with Escape key close & focus restore)
  const menuBtn = document.getElementById("menu-toggle");
  const mobileNav = document.getElementById("mobile-nav");
  if (menuBtn && mobileNav) {
    function closeMenu(restoreFocus) {
      if (!mobileNav.classList.contains("open")) return;
      mobileNav.classList.remove("open");
      menuBtn.setAttribute("aria-expanded", "false");
      if (restoreFocus) menuBtn.focus();
    }
    menuBtn.addEventListener("click", () => {
      const open = mobileNav.classList.toggle("open");
      menuBtn.setAttribute("aria-expanded", String(open));
    });
    mobileNav.querySelectorAll("a").forEach((a) => {
      a.addEventListener("click", () => closeMenu(false));
    });
    document.addEventListener("keydown", (e) => {
      if (e.key === "Escape") closeMenu(true);
    });
  }

  // 3. Hero TUI switcher (Walkthrough GIF + Advanced Mode < / > carousel)
  const tourImg = document.getElementById("tour-img");
  const tourRmSource = document.getElementById("tour-rm-source");
  const heroStage = document.getElementById("hero-stage");
  const gifPauseBtn = document.getElementById("gif-pause");
  const advControls = document.getElementById("adv-controls");
  const advCounter = document.getElementById("adv-counter");
  const advPrev = document.getElementById("adv-prev");
  const advNext = document.getElementById("adv-next");
  const tourCaption = document.getElementById("tour-caption");

  if (tourImg && heroStage && gifPauseBtn && advControls && advCounter && advPrev && advNext && tourCaption) {
    const DEMO_SHOT = {
      src: "assets/irlume-demo.gif",
      still: "assets/tui-step-overview.png",
      alt: "irlume TUI animated walkthrough: Simple Mode Overview, Faces, 2x half-block framing viewfinder, Login and Apps PAM matrix with TPM Password Wallet, Advanced Mode Diagnostics, Cameras, Camera Controls, and Ctrl+K Command Palette",
      caption: "Real capture of irlume tui (mouse + keyboard): Simple Mode for quick setup, plus a 9-page Advanced Mode cockpit with Camera Controls, master-detail Inspectors, and Ctrl+K Command Palette."
    };

    const ADV_SLIDES = [
      {
        label: "Diagnostics",
        src: "assets/tui-adv-diagnostics.png",
        alt: "irlume TUI Advanced Mode Diagnostics (6): 9-page sidebar, proportional segmented health bar, category filter pills, inline one-key repair, and right-hand Inspector",
        caption: "Advanced Mode Diagnostics (6): 9-page cockpit with segmented health bar, category filter pills, live daemon, camera, PAD, and TPM PCR checks, plus inline one-key repair and Inspector details."
      },
      {
        label: "Cameras",
        src: "assets/tui-adv-cameras.png",
        alt: "irlume TUI Advanced Mode Cameras (7): paired Logitech BRIO RGB and IR topology card, qualified capture schedule, capture latency sparkline Inspector, and IR emitter controls",
        caption: "Advanced Mode Cameras (7): RGB + IR pair topology cards, qualified capture schedule, capture latency sparkline Inspector, emitter controls, and Tune Capture."
      },
      {
        label: "Camera Controls",
        src: "assets/tui-adv-camera-controls.png",
        alt: "irlume TUI Advanced Mode Camera Controls (0): RGB lighting, IR washout, and hardware policy toggles with inline segmented switches, provenance Inspector, and on-demand V4L2 inspect",
        caption: "Advanced Mode Camera Controls (0): tune RGB lighting, IR washout, and hardware policy with inline switches, live provenance Inspector, and on-demand V4L2 inspect."
      },
      {
        label: "Preferences",
        src: "assets/tui-adv-preferences.png",
        alt: "irlume TUI Advanced Mode Preferences (8): unified security switches for face sensor policy, privileged confirmation, biopolicy, and inference backend with live Inspector",
        caption: "Advanced Mode Preferences (8): clickable inline switches for sensor policy, privileged confirmation, biopolicy, and inference backend status alongside live Inspector guidance."
      },
      {
        label: "Password Wallet",
        src: "assets/tui-adv-wallet.png",
        alt: "irlume TUI Advanced Mode Password Wallet (3): live 3-node TPM 2.0 unlock pipeline, Tier 2 pcrlock policy, keyring and KWallet arm controls, and Inspector guide",
        caption: "Advanced Mode Password Wallet (3): live 3-node TPM 2.0 unlock pipeline, Tier 2 pcrlock status, GNOME Keyring and KWallet auto-unseal, and re-seal controls."
      },
      {
        label: "Recovery",
        src: "assets/tui-adv-recovery.png",
        alt: "irlume TUI Advanced Mode Recovery (4): 3-slot Recovery Vault card and offline template key recovery passphrase guide after TPM clear or firmware update",
        caption: "Advanced Mode Recovery (4): 3-slot Recovery Vault and offline 12+ character passphrase guide to restore encrypted templates after a TPM clear or BIOS update."
      },
      {
        label: "Command Palette",
        src: "assets/tui-adv-palette.png",
        alt: "irlume TUI fuzzy Command Palette (Ctrl+K): live subsequence search with highlighted match spans across sheets, screens, Camera Controls, and all 23 settings",
        caption: "Command Palette (Ctrl+K): instant fuzzy search across in-TUI sheets, screens, Camera Controls, and all 23 settings with highlighted match spans and right-aligned badges."
      },
      {
        label: "More actions",
        src: "assets/tui-adv-more.png",
        alt: "irlume TUI More actions (F2) launcher: searchable CLI task menu for auth testing, capture tuning, diagnostic traces, and support reports",
        caption: "More actions (F2): searchable CLI task launcher for auth tests, custom scan counts, capture tuning, diagnostic traces, and share-safe support reports."
      }
    ];

    const reducedMotionQuery = window.matchMedia
      ? window.matchMedia("(prefers-reduced-motion: reduce)")
      : null;
    let gifPaused = reducedMotionQuery ? reducedMotionQuery.matches : false;
    let activeShot = "demo";
    let advIdx = 0;

    // Hand reduced-motion image control from static <picture><source> to JS toggle
    if (tourRmSource) tourRmSource.remove();

    function renderHeroView() {
      if (activeShot === "demo") {
        heroStage.setAttribute("aria-labelledby", "hero-tab-demo");
        gifPauseBtn.classList.remove("hidden");
        advControls.classList.add("hidden");
        const nextSrc = gifPaused ? DEMO_SHOT.still : DEMO_SHOT.src;
        if (tourImg.getAttribute("src") !== nextSrc) tourImg.setAttribute("src", nextSrc);
        tourImg.alt = DEMO_SHOT.alt;
        gifPauseBtn.textContent = gifPaused ? "Play GIF" : "Pause GIF";
        tourCaption.textContent = DEMO_SHOT.caption;
      } else {
        heroStage.setAttribute("aria-labelledby", "hero-tab-adv");
        gifPauseBtn.classList.add("hidden");
        advControls.classList.remove("hidden");
        const slide = ADV_SLIDES[advIdx];
        if (tourImg.getAttribute("src") !== slide.src) tourImg.setAttribute("src", slide.src);
        tourImg.alt = slide.alt;
        advCounter.textContent = `${slide.label} \u00B7 ${advIdx + 1}/${ADV_SLIDES.length}`;
        tourCaption.textContent = slide.caption;
      }
    }

    wireTablist(document.querySelector(".dock-tabs"), (tab) => {
      activeShot = tab.dataset.shot;
      renderHeroView();
    });

    gifPauseBtn.addEventListener("click", () => {
      gifPaused = !gifPaused;
      renderHeroView();
    });

    if (reducedMotionQuery) {
      const onReducedMotionChange = (e) => {
        gifPaused = e.matches;
        renderHeroView();
      };
      if (typeof reducedMotionQuery.addEventListener === "function") {
        reducedMotionQuery.addEventListener("change", onReducedMotionChange);
      } else if (typeof reducedMotionQuery.addListener === "function") {
        reducedMotionQuery.addListener(onReducedMotionChange);
      }
    }

    function stepAdv(delta) {
      advIdx = (advIdx + delta + ADV_SLIDES.length) % ADV_SLIDES.length;
      renderHeroView();
    }
    advPrev.addEventListener("click", () => stepAdv(-1));
    advNext.addEventListener("click", () => stepAdv(1));
    advControls.addEventListener("keydown", (e) => {
      if (e.key === "ArrowLeft") { e.preventDefault(); stepAdv(-1); }
      if (e.key === "ArrowRight") { e.preventDefault(); stepAdv(1); }
    });
    renderHeroView();
  }

  // 4. Interactive Simple-Mode 4-Step Visual TUI Setup
  const setupImg = document.getElementById("setup-img");
  const setupStage = document.getElementById("setup-stage");
  const setupDockMeta = document.getElementById("setup-dock-meta");
  const setupCaption = document.getElementById("setup-caption");
  const setupPrev = document.getElementById("setup-prev");
  const setupNext = document.getElementById("setup-next");

  if (setupImg && setupStage && setupDockMeta && setupCaption && setupPrev && setupNext) {
    const SETUP_STEPS = [
      {
        src: "assets/tui-step-enroll.png",
        meta: "Step 1/4 \u00B7 Simple Mode: 2 Faces",
        alt: "irlume tui Simple Mode step 1: 2x half-block framing viewfinder and qualitative gauges capturing 6 of 10 encrypted face embeddings locally with no photos saved",
        caption: "Step 1 of 4: camera frames stay inside irlumed; first enrollment measures your camera pair's capture schedule once and saves encrypted embeddings."
      },
      {
        src: "assets/tui-step-pam.png",
        meta: "Step 2/4 \u00B7 Simple Mode: 5 Login & Apps",
        alt: "irlume tui Simple Mode step 2: Login and Apps PAM integration matrix for greeter, lock screen, sudo, and polkit, plus one-key un-wire recovery",
        caption: "Step 2 of 4: wire login and lock screen (w), plus optional face-sudo (u) and Polkit app prompts (p). Press x to un-wire everything (blocked while a GNOME token-backed wallet is armed to protect keyring access)."
      },
      {
        src: "assets/tui-step-wallet.png",
        meta: "Step 3/4 \u00B7 Simple Mode: Wallet & recovery",
        alt: "irlume tui Simple Mode step 3: Login and Apps scrolled to Wallet and recovery showing TPM Password Wallet armed and Recovery backup passphrase set",
        caption: "Step 3 of 4: arm Password Wallet (IR + TPM) so face login unlocks GNOME Keyring / KWallet automatically, and set a recovery passphrase for TPM clears or BIOS updates."
      },
      {
        src: "assets/tui-step-overview.png",
        meta: "Step 4/4 \u00B7 Simple Mode: 1 Overview",
        alt: "irlume tui Simple Mode step 4: Overview Hero readiness card showing Face unlock is ready alongside clickable subsystem tiles and Test Recognition shortcut",
        caption: "Step 4 of 4: press i from any screen (or run irlume identify) to confirm live unlock (~1 to 2.5 s on integrated IR; longer on some external USB cams) before locking your screen."
      }
    ];

    let activeStep = 0;

    const setupTablist = wireTablist(document.querySelector(".step-list"), (tab, idx) => {
      activeStep = idx;
      const st = SETUP_STEPS[activeStep];
      setupStage.setAttribute("aria-labelledby", tab.id);
      if (setupImg.getAttribute("src") !== st.src) setupImg.setAttribute("src", st.src);
      setupImg.alt = st.alt;
      setupDockMeta.textContent = st.meta;
      setupCaption.textContent = st.caption;
      setupPrev.disabled = activeStep === 0;
      setupNext.disabled = activeStep === SETUP_STEPS.length - 1;
    });

    if (setupTablist) {
      setupPrev.addEventListener("click", () => {
        if (activeStep > 0) setupTablist.activate(setupTablist.tabs[activeStep - 1], false);
      });
      setupNext.addEventListener("click", () => {
        if (activeStep < SETUP_STEPS.length - 1) setupTablist.activate(setupTablist.tabs[activeStep + 1], false);
      });
    }
  }

  // 5. Hardware compatibility matrix (safe DOM creation + pre-rendered default)
  const compatPanel = document.getElementById("compat-panel");
  const compatTiles = document.getElementById("compat-tiles");
  const compatBadge = document.getElementById("compat-badge");
  const compatNote = document.getElementById("compat-note");

  if (compatPanel && compatTiles && compatBadge && compatNote) {
    const COMPAT = {
      dual: {
        badge: "RGB + IR anti-spoof active",
        ok: true,
        note: "Full Windows Hello class unlock on Wayland & X11: GNOME (GDM), KDE Plasma 6 (plasmalogin / SDDM + irlume-kcm), Cinnamon, and Omarchy. On TPM 2.0 hosts, embeddings stay sealed and GNOME Keyring / KWallet unseals automatically.",
        tiles: [
          ["Cold login", "Unlocked", true],
          ["Lock screen", "Unlocked", true],
          ["sudo", "Unlocked", true],
          ["App prompts (Polkit)", "Unlocked", true],
          ["Keyring / KWallet", "Unlocked", true],
          ["Pitch dark", "Unlocked", true]
        ]
      },
      rgb: {
        badge: "RGB anti-spoof (convenience)",
        ok: false,
        note: "Standard webcams without an IR sensor stay locked to convenience unlock on dedicated lock screens (KDE, Cinnamon, Swaylock) in lit rooms. GDM screen unlock, COSMIC lock, cold login, sudo, and Polkit stay password-only.",
        tiles: [
          ["Cold login", "Password", false],
          ["Lock screen", "Dedicated lockers*", true],
          ["sudo", "Password", false],
          ["App prompts (Polkit)", "Password", false],
          ["Keyring / KWallet", "Password", false],
          ["Pitch dark", "Needs light", false]
        ]
      },
      fp: {
        badge: "fprintd companion factor",
        ok: true,
        note: "Works alongside libfprint / fprintd readers so face and fingerprint coexist cleanly on GNOME, KDE, sudo, and Polkit with automatic TPM keyring unseal.",
        tiles: [
          ["Cold login", "Face or finger", true],
          ["Lock screen", "Face or finger", true],
          ["sudo", "Face or finger", true],
          ["App prompts (Polkit)", "Face or finger", true],
          ["Keyring / KWallet", "TPM unseal", true],
          ["Pitch dark", "Always ready", true]
        ]
      }
    };

    function renderCompat(kind, tabId) {
      const c = COMPAT[kind];
      compatPanel.setAttribute("aria-labelledby", tabId);
      compatBadge.textContent = c.badge;
      compatBadge.className = "pill-status " + (c.ok ? "pill-ok" : "pill-warn");
      compatNote.textContent = c.note;
      compatTiles.replaceChildren(...c.tiles.map(([label, state, ok]) => {
        const tile = document.createElement("div");
        tile.className = "surface-tile " + (ok ? "is-ok" : "is-warn");
        const lbl = document.createElement("div");
        lbl.className = "surface-label";
        lbl.textContent = label;
        const st = document.createElement("div");
        st.className = "surface-state " + (ok ? "is-ok" : "is-warn");
        st.textContent = state;
        tile.append(lbl, st);
        return tile;
      }));
    }

    wireTablist(document.querySelector(".sensor-grid"), (tab) => {
      renderCompat(tab.dataset.sensor, tab.id);
    });
  }

  // 6. Distro install switcher (exact v0.21.0 commands) + clipboard copy
  const distroPanel = document.getElementById("distro-panel");
  const distroTitle = document.getElementById("distro-title");
  const distroCmd = document.getElementById("distro-cmd");
  const distroNote = document.getElementById("distro-note");
  const copyBtn = document.getElementById("copy-cmd");

  if (distroPanel && distroTitle && distroCmd && distroNote && copyBtn) {
    const DISTROS = {
      fedora: {
        title: "Fedora (Copr)",
        cmd: "sudo dnf copr enable archledger/irlume && sudo dnf install irlume",
        note: "Native RPM packages via Copr (Fedora 44, 45, Rawhide). Package installation never touches /etc/pam.d. See the ",
        link: {
          text: "Fedora setup guide",
          href: "guides/fedora/"
        },
        noteSuffix: "."
      },
      ubuntu26: {
        title: "Ubuntu 26.04 LTS (PPA)",
        cmd: "sudo add-apt-repository ppa:archledger/irlume && sudo apt install irlume",
        note: "Signed native .deb packages for Ubuntu 26.04 LTS. See the ",
        link: {
          text: "Ubuntu & Debian guide",
          href: "guides/ubuntu/"
        },
        noteSuffix: "."
      },
      debian: {
        title: "Debian 12+ / Ubuntu 22.04, 24.04 / Mint / Pop!_OS (.deb)",
        cmd: "curl -LO https://github.com/archledger/irlume/releases/download/v0.21.0/irlume_0.21.0_amd64.deb\nsudo apt install ./irlume_0.21.0_amd64.deb",
        note: "Verify SHA256SUMS.asc GPG signatures and SLSA provenance via ",
        link: {
          text: "docs/security/VERIFY.md",
          href: "https://github.com/archledger/irlume/blob/main/docs/security/VERIFY.md"
        },
        noteSuffix: " before installing."
      },
      arch: {
        title: "Arch Linux & Omarchy (AUR)",
        cmd: "yay -S irlume",
        note: "Builds the signed release tag from AUR (with optional irlume-kcm split package for KDE Plasma 6); verified .pkg.tar.zst packages are also on GitHub Releases. See the ",
        link: {
          text: "Arch Linux guide",
          href: "guides/arch/"
        },
        noteSuffix: "."
      },
      nixos: {
        title: "NixOS (Flake module)",
        cmd: "# flake.nix: modules = [ irlume.nixosModules.irlume ./configuration.nix ];\n# configuration.nix:\nservices.irlume = {\n  enable = true;\n  pam.services = { sddm = {}; kde = {}; }; # or gdm-password\n};",
        note: "PAM wiring on NixOS is declarative: edit services.irlume.pam.services and rebuild (irlume login enable/disable refuse on NixOS). See the ",
        link: {
          text: "NixOS guide",
          href: "guides/nixos/"
        },
        noteSuffix: "."
      },
      script: {
        title: "One-step distro & verified release installer",
        cmd: "curl -fsSL https://raw.githubusercontent.com/archledger/irlume/v0.21.0/scripts/install.sh -o install.sh\nless install.sh && sh install.sh",
        note: "Inspect first, then run as your normal user (never pipe into sudo sh). Routes to Copr, PPA, AUR, or GPG-verified .deb without editing /etc/pam.d."
      }
    };

    let currentDistro = "fedora";
    let copyResetTimer = null;
    let copyRequestSeq = 0;

    function renderDistroNote(d) {
      if (!d.link) {
        distroNote.textContent = d.note;
        return;
      }
      const a = document.createElement("a");
      a.className = "inline-link";
      a.href = d.link.href;
      if (d.link.href.startsWith("https://")) {
        a.target = "_blank";
        a.rel = "noopener noreferrer";
      }
      a.textContent = d.link.text;
      distroNote.replaceChildren(
        document.createTextNode(d.note),
        a,
        document.createTextNode(d.noteSuffix || "")
      );
    }

    wireTablist(document.querySelector('#install [role="tablist"]'), (tab) => {
      currentDistro = tab.dataset.distro;
      copyRequestSeq += 1;
      distroPanel.setAttribute("aria-labelledby", tab.id);
      const d = DISTROS[currentDistro];
      distroTitle.textContent = d.title;
      distroCmd.textContent = d.cmd;
      renderDistroNote(d);
      if (copyResetTimer) { clearTimeout(copyResetTimer); copyResetTimer = null; }
      copyBtn.textContent = "Copy command";
    });

    copyBtn.addEventListener("click", async () => {
      const distroAtClick = currentDistro;
      const seq = ++copyRequestSeq;
      const text = DISTROS[distroAtClick].cmd;
      let label = "Copied";
      try {
        await navigator.clipboard.writeText(text);
      } catch (_) {
        label = "Select & copy";
      }
      if (seq !== copyRequestSeq || currentDistro !== distroAtClick) return;
      copyBtn.textContent = label;
      if (copyResetTimer) clearTimeout(copyResetTimer);
      copyResetTimer = setTimeout(() => {
        if (seq === copyRequestSeq && currentDistro === distroAtClick) {
          copyBtn.textContent = "Copy command";
        }
        copyResetTimer = null;
      }, 1800);
    });
  }

  // 7. Proof tabs (landing page) + safe DOM camera search (landing + /hardware/)
  wireTablist(document.querySelector('#proof [role="tablist"]'), (tab) => {
    const target = tab.dataset.proof;
    document.querySelectorAll(".proof-panel").forEach((p) => {
      p.classList.toggle("hidden", p.id !== "proof-" + target);
    });
  });

  const camTbody = document.getElementById("cam-tbody");
  const camFilter = document.getElementById("cam-filter");
  const camCount = document.getElementById("cam-count");

  if (camTbody && camFilter && camCount) {
    const CAMERAS = [
      { name: "Logitech BRIO 4K", host: "Arch desktop (USB 3.x required for IR emitter strobe)", id: "046d:085e", stream: "YUYV 640x480 + GREY 340x340", tier: "Full RGB+IR", ok: true },
      { name: "ASUS Zenbook S 14 (Shinetech FHD + IR)", host: "UX5406S / Fedora (watch firmware privacy shutter)", id: "3277:0059", stream: "MJPG 1280x720 + GREY 640x400", tier: "Full RGB+IR", ok: true },
      { name: "NexiGo HelloCam N930W", host: "Minihost N100", id: "3443:c803", stream: "MJPG 1280x720 + GREY 640x360", tier: "Full RGB+IR", ok: true },
      { name: "NexiGo HelloCam N930W 60fps", host: "Community report (CachyOS; some 3443:930d units are RGB-only)", id: "3443:930d", stream: "GREY 640x360 (MS-XU emitter checked; live auth untested)", tier: "Emitter only", ok: false },
      { name: "ThinkPad T480 Bison IR + RGB", host: "Community report (Ubuntu 26.04; split USB pair)", id: "5986:1141 / 5986:2113", stream: "Split YUYV 340x340 luma IR", tier: "Split IR*", ok: false },
      { name: "ThinkPad X13 Yoga Gen 4 (Chicony)", host: "RGB-only laptop (dedicated lockers only)", id: "04f2:b7bf", stream: "MJPG 1080p/720p (no IR)", tier: "RGB lock only", ok: false }
    ];

    function renderCameras(q) {
      const needle = (q || "").trim().toLowerCase();
      const rows = CAMERAS.filter((c) =>
        !needle ||
        c.name.toLowerCase().includes(needle) ||
        c.host.toLowerCase().includes(needle) ||
        c.id.toLowerCase().includes(needle) ||
        c.stream.toLowerCase().includes(needle) ||
        c.tier.toLowerCase().includes(needle)
      );
      camCount.textContent = `${rows.length} of ${CAMERAS.length} measured hosts (fleet-evidence.json)`;
      if (!rows.length) {
        const tr = document.createElement("tr");
        const td = document.createElement("td");
        td.colSpan = 4;
        td.className = "td-muted cam-empty";
        td.append(
          document.createTextNode(`No validated camera matches "${q}". Run `),
          Object.assign(document.createElement("code"), { className: "inline-code", textContent: "irlume doctor" }),
          document.createTextNode(" to test any UVC camera.")
        );
        tr.append(td);
        camTbody.replaceChildren(tr);
        return;
      }
      camTbody.replaceChildren(...rows.map((c) => {
        const tr = document.createElement("tr");
        const tdName = document.createElement("td");
        const dTitle = document.createElement("div");
        dTitle.className = "td-strong";
        dTitle.textContent = c.name;
        const dHost = document.createElement("div");
        dHost.className = "td-muted cam-host";
        dHost.textContent = c.host;
        tdName.append(dTitle, dHost);

        const tdId = document.createElement("td");
        tdId.className = "mono tabular";
        tdId.textContent = c.id;

        const tdStream = document.createElement("td");
        tdStream.className = "td-muted";
        tdStream.textContent = c.stream;

        const tdTier = document.createElement("td");
        const badge = document.createElement("span");
        badge.className = "tier-badge " + (c.ok ? "is-ok" : "is-warn");
        badge.textContent = c.tier;
        tdTier.append(badge);

        tr.append(tdName, tdId, tdStream, tdTier);
        return tr;
      }));
    }

    camFilter.addEventListener("input", (e) => renderCameras(e.target.value));
  }
})();
