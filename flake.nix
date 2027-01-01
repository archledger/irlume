{
  # irlume development environment, pinned and reproducible with Nix.
  #
  #   nix develop            # drop into a shell with the whole toolchain
  #   cargo build --release  # build everything, no distro packages required
  #
  # Every input below is version-locked by flake.lock, so every contributor
  # and CI get byte-identical tooling regardless of which distro they run.
  # See docs/architecture/DEVELOPMENT.md for the walkthrough (and the non-Nix path).
  description = "irlume: reproducible Rust dev environment (face auth for Linux)";

  inputs = {
    # The package set. flake.lock pins it to an exact commit on first use;
    # `nix flake update` bumps it deliberately.
    nixpkgs.url = "github:NixOS/nixpkgs/nixos-unstable";
    # Lets us request an exact Rust toolchain version (irlume's MSRV).
    rust-overlay = {
      url = "github:oxalica/rust-overlay";
      inputs.nixpkgs.follows = "nixpkgs";
    };
    # Generates the outputs for each CPU/OS (x86_64-linux, aarch64-linux, …)
    # so we don't hand-write per-system boilerplate.
    flake-utils.url = "github:numtide/flake-utils";
  };

  outputs = { self, nixpkgs, rust-overlay, flake-utils }:
    # System-independent outputs (the NixOS module) merged with the per-system
    # ones (dev shell, package) below.
    {
      # nixosModules.irlume: the daemon, camera access, and the empirically
      # derived per-greeter PAM wiring. See nix/module.nix and docs/user/NIXOS.md.
      nixosModules.irlume = import ./nix/module.nix;
      nixosModules.default = self.nixosModules.irlume;
    }
    // flake-utils.lib.eachDefaultSystem (system:
      let
        pkgs = import nixpkgs {
          inherit system;
          overlays = [ (import rust-overlay) ];
        };

        # Pin Rust to irlume's declared MSRV (Cargo.toml `rust-version`).
        # `.default` also brings cargo, rustfmt and clippy. Bump this string
        # in lockstep with Cargo.toml when the floor moves.
        rustToolchain = pkgs.rust-bin.stable."1.88.0".default;

        # Pinned ONNX Runtime build, shared with nix/module.nix via nix/onnxruntime.nix.
        onnxruntime-bin = pkgs.callPackage ./nix/onnxruntime.nix { };
      in {
        # `nix build` / `nix run .#irlume`: build irlume from source. The model
        # weights are fetched by hash inside nix/package.nix (from the models-v2
        # release, not Git LFS) and install into the result; the NixOS module
        # points the daemon at them. `src = self` uses the flake's own tree.
        packages.default = pkgs.callPackage ./nix/package.nix { src = self; };
        packages.irlume = self.packages.${system}.default;
        # Plasma System Settings module (optional; see docs/user/KCM.md). Not part
        # of packages.default: loading on NixOS needs the nixpkgs#296999
        # caveat verified on a real host first.
        packages.irlume-kcm = pkgs.callPackage ./nix/package-kcm.nix { src = self; };
        # Exposed so CI can realize this fixed-output fetch and catch a stale
        # hash; nix/module.nix calls the same nix/onnxruntime.nix derivation.
        packages.onnxruntime-bin = onnxruntime-bin;

        # `nix flake check` runs these. The module's per-greeter PAM control
        # flags are its whole reason to exist, so instantiate it in a throwaway
        # nixosSystem and assert the decision table. The asserts fire at eval
        # time, so this guards against a regression even under `--no-build`
        # (what CI runs); the derivation itself is trivial to build.
        checks.irlume-module =
          let
            lib = nixpkgs.lib;
            sys = nixpkgs.lib.nixosSystem {
              inherit system;
              modules = [
                ./nix/module.nix
                {
                  # A minimal config so the module system evaluates; none of it
                  # is booted, it only has to type-check.
                  boot.loader.grub.enable = false;
                  fileSystems."/" = {
                    device = "/dev/sda1";
                    fsType = "ext4";
                  };
                  system.stateVersion = "25.11";
                  services.irlume = {
                    enable = true;
                    pam.services = {
                      sddm = { }; # graphical login
                      "gdm-password" = { }; # GNOME login
                      greetd = { }; # text-mode login
                      ly = { }; # text-mode login
                      kde = { }; # lock screen
                      kscreensaver = { }; # lock screen
                      xscreensaver = { }; # lock screen
                      "gnome-screensaver" = { }; # lock screen
                      swaylock = { }; # lock screen
                      i3lock = { }; # lock screen
                      hyprlock = { }; # lock screen
                      gtklock = { }; # lock screen
                      waylock = { }; # lock screen
                      "cinnamon-screensaver" = { }; # lock screen
                    };
                  };
                }
              ];
            };
            pam = sys.config.security.pam.services;
            authCtl = svc: pam.${svc}.rules.auth.irlume.control;
            authArgs = svc: pam.${svc}.rules.auth.irlume.args;
            substackLogin = "[success=1 default=ignore]";
            # Current nixpkgs renders SDDM's PAM as a `substack login` line
            # (order 10100) instead of a flat module chain, so the module must
            # place its unseal line before that substack and a pam_permit
            # landing after it. Assert the rendered text on a system that
            # actually enables SDDM; the minimal system above has no DM.
            sysSddm = nixpkgs.lib.nixosSystem {
              inherit system;
              modules = [
                ./nix/module.nix
                {
                  boot.loader.grub.enable = false;
                  fileSystems."/" = {
                    device = "/dev/sda1";
                    fsType = "ext4";
                  };
                  system.stateVersion = "25.11";
                  services.displayManager.sddm.enable = true;
                  # Give the flat `login` chain a keyring rule so the
                  # placement assertions exercise the real anchor shape.
                  security.pam.services.login.kwallet.enable = true;
                  # A real (harmless) policy stack for the integration
                  # fixture below to delegate through: without nixpkgs'
                  # default rule set (its required pam_deny terminator above
                  # the anchor would make the empty-Enter arm dead), so a
                  # single optional env rule stands in for site policy.
                  security.pam.services.company-policy = {
                    useDefaultRules = false;
                    rules.auth.policy-env = {
                      control = "optional";
                      modulePath = "/lib/security/pam_env.so";
                      order = 10100;
                    };
                  };
                  security.pam.services.irlume-policy-then-login.rules.auth = {
                    company-policy = {
                      control = "include";
                      modulePath = "company-policy";
                      order = 10000;
                    };
                    login = {
                      control = "substack";
                      modulePath = "login";
                      order = 10100;
                    };
                  };
                  services.irlume = {
                    enable = true;
                    pam.services = {
                      sddm = { }; # substack architecture
                      login = { }; # flat tty chain
                      "irlume-policy-then-login" = { };
                    };
                  };
                }
              ];
            };
            lineIndexOf = text: needle:
              let
                # builtins.split interleaves null separators; drop them so
                # indices count rendered lines and adjacency means +1.
                lines = lib.filter builtins.isString (builtins.split "\n" text);
                found = lib.lists.findFirstIndex
                  (l: lib.strings.hasInfix needle l)
                  (-1)
                  lines;
              in found;
            sddmText = sysSddm.config.security.pam.services.sddm.text;
            loginText = sysSddm.config.security.pam.services.login.text;
            policyThenLoginText = sysSddm.config.security.pam.services.irlume-policy-then-login.text;
            kdeText = sys.config.security.pam.services.kde.text;
            # Real nixpkgs greetd/ly delegate to `login` with
            # `useDefaultRules = false`. When `login.kwallet.enable = true`,
            # the module must propagate `kwallet.forceRun = true` onto `login`
            # so `force_run` appears in the rendered `login` PAM text.
            sysGreetdKwallet = nixpkgs.lib.nixosSystem {
              inherit system;
              modules = [
                ./nix/module.nix
                {
                  boot.loader.grub.enable = false;
                  fileSystems."/" = {
                    device = "/dev/sda1";
                    fsType = "ext4";
                  };
                  system.stateVersion = "25.11";
                  services.greetd = {
                    enable = true;
                    settings.default_session.command = "agreety";
                  };
                  security.pam.services.login.kwallet.enable = true;
                  services.irlume = {
                    enable = true;
                    pam.services.greetd = { };
                  };
                }
              ];
            };
            sysLyKwallet = nixpkgs.lib.nixosSystem {
              inherit system;
              modules = [
                ./nix/module.nix
                {
                  boot.loader.grub.enable = false;
                  fileSystems."/" = {
                    device = "/dev/sda1";
                    fsType = "ext4";
                  };
                  system.stateVersion = "25.11";
                  services.displayManager.ly.enable = true;
                  security.pam.services.login.kwallet.enable = true;
                  services.irlume = {
                    enable = true;
                    pam.services.ly = { };
                  };
                }
              ];
            };
            # Real rendered PAM stacks for:
            # 1. `fprintAuth` + `oo7` inside `substack login` (SDDM),
            # 2. a lock screen with a rule occupying order 11000 (`pam_ussh`),
            # 3. a `useDefaultRules = false` lock screen delegating
            #    `substack login` at order 10100.
            sysLockAndModules = nixpkgs.lib.nixosSystem {
              inherit system;
              modules = [
                ./nix/module.nix
                {
                  boot.loader.grub.enable = false;
                  fileSystems."/" = {
                    device = "/dev/sda1";
                    fsType = "ext4";
                  };
                  system.stateVersion = "25.11";
                  services.displayManager.sddm.enable = true;
                  security.pam.services.login.fprintAuth = true;
                  security.pam.services.login.oo7.enable = true;
                  security.pam.services.kde = {
                    fprintAuth = true;
                    rules.auth.ussh-slot = {
                      control = "sufficient";
                      modulePath = "/lib/security/pam_ussh.so";
                      order = 11000;
                    };
                  };
                  security.pam.services.swaylock = {
                    useDefaultRules = false;
                    rules.auth.login = {
                      control = "substack";
                      modulePath = "login";
                      order = 10100;
                    };
                  };
                  services.irlume = {
                    enable = true;
                    pam.services = {
                      sddm = { };
                      kde = { };
                      swaylock = { };
                    };
                  };
                }
              ];
            };
            greetdLoginText = sysGreetdKwallet.config.security.pam.services.login.text;
            greetdText = sysGreetdKwallet.config.security.pam.services.greetd.text;
            lyLoginText = sysLyKwallet.config.security.pam.services.login.text;
            lyText = sysLyKwallet.config.security.pam.services.ly.text;
            sddmFprintOo7Text = sysLockAndModules.config.security.pam.services.sddm.text;
            kdeUsshText = sysLockAndModules.config.security.pam.services.kde.text;
            swaylockSubText = sysLockAndModules.config.security.pam.services.swaylock.text;
            # Pure placement unit tests: every rejection returns ok = false
            # instead of throwing, so no tryEval is needed.
            placement = import ./nix/lib.nix { inherit lib; };
            # The accept-shape inner stack mirrors nixpkgs' login chain,
            # whose required pam_deny makes a wrong password fatal.
            defaultInner = sn: [
              (plain "unix-early" "optional" "/lib/security/pam_unix.so" 11700)
              (plain "kwallet" "optional" "/lib/security/pam_kwallet5.so" 12100)
              (plain "unix" "sufficient" "/lib/security/pam_unix.so" 12900)
              (plain "deny" "required" "/lib/security/pam_deny.so" 13700)
            ];
            r =
              n: o: placement.computePlacement { profile = n; others = o; innerOf = defaultInner; };
            sub = name: order: { inherit name order; control = "substack"; modulePath = name; enable = true; };
            plain = name: control: modulePath: order: { inherit name control modulePath order; enable = true; };
            sddmShape = [ (sub "login" 10100) ];
            negativeOrderSub = [ (sub "login" (-100)) ];
            policyFirst = [
              (sub "company-policy" 10000)
              (sub "login" 10100)
            ];
            # The policy delegation above the anchor is optional-only; a
            # password-shaped inner would now be refused by fatalAbove.
            policyEnvInner = sn:
              if sn == "company-policy" then
                [ (plain "policy-env" "optional" "/lib/security/pam_env.so" 10000) ]
              else
                defaultInner sn;
            flatShape = [
              (plain "unix-early" "optional" "/lib/security/pam_unix.so" 11700)
              (plain "kwallet" "optional" "/lib/security/pam_kwallet5.so" 12100)
              (plain "unix" "sufficient" "/lib/security/pam_unix.so" 12900)
              (plain "deny" "required" "/lib/security/pam_deny.so" 13700)
            ];
            ambiguous = [
              (sub "foo-policy" 10000)
              (sub "bar-auth" 10100)
            ];
            jumpBreaker = [
              (plain "gate" "[success=1 default=ignore]" "/lib/security/pam_succeed_if.so" 10000)
              (plain "unix" "sufficient" "/lib/security/pam_unix.so" 11000)
            ];
            occupied = [
              (plain "rootok" "sufficient" "/lib/security/pam_rootok.so" 10099)
              (sub "login" 10100)
            ];
            tie = [
              (plain "other" "optional" "/lib/security/pam_env.so" 10100)
              (sub "login" 10100)
            ];
            loneUnknownSub = [
              (sub "company-policy" 10100)
              (plain "unix" "sufficient" "/lib/security/pam_unix.so" 11000)
            ];
            jumpLanding = [
              (plain "gate" "[success=1 default=ignore]" "/lib/security/pam_succeed_if.so" 10000)
              (plain "filler" "optional" "/lib/security/pam_env.so" 10100)
              (plain "unix" "sufficient" "/lib/security/pam_unix.so" 11000)
            ];
            gatedInner = sn: [
              (plain "nologin" "required" "/lib/security/pam_nologin.so" 10000)
              (plain "unix" "sufficient" "/lib/security/pam_unix.so" 11000)
            ];
            delegatingInner = sn:
              if sn == "login" then
                [ (plain "via" "include" "common-auth" 11000) ]
              else
                [
                  (plain "nologin" "required" "/lib/security/pam_nologin.so" 10000)
                  (plain "unix" "sufficient" "/lib/security/pam_unix.so" 11000)
                ];
            bracketedGateInner = sn: [
              (plain "allow" "[success=done default=die]" "/lib/security/pam_succeed_if.so" 10000)
              (plain "unix" "sufficient" "/lib/security/pam_unix.so" 11000)
              (plain "deny" "required" "/lib/security/pam_deny.so" 12000)
            ];
            noFatalInner = sn: [
              (plain "unix" "sufficient" "/lib/security/pam_unix.so" 11000)
              (plain "kwallet" "optional" "/lib/security/pam_kwallet5.so" 12000)
            ];
            jumpSpaced = [
              (plain "gate" "[success = 1 default=ignore]" "/lib/security/pam_succeed_if.so" 10000)
              (plain "filler" "optional" "/lib/security/pam_env.so" 10100)
              (plain "unix" "sufficient" "/lib/security/pam_unix.so" 11000)
            ];
            jumpOnDefault = [
              (plain "gate" "[success=ok default=1]" "/lib/security/pam_succeed_if.so" 10000)
              (plain "filler" "optional" "/lib/security/pam_env.so" 10100)
              (plain "unix" "sufficient" "/lib/security/pam_unix.so" 11000)
            ];
            inc = name: order: { inherit name order; control = "include"; modulePath = name; enable = true; };
            includeLogin = [ (inc "login" 10100) ];
            loneUnknownInc = [ (inc "company-policy" 10100) ];
            loneUnknownIncUnix = [
              (inc "company-policy" 10100)
              (plain "unix" "sufficient" "/lib/security/pam_unix.so" 11000)
            ];
            noAnchor = [
              (plain "env" "optional" "/lib/security/pam_env.so" 10000)
            ];
            jumpEqRight = [
              (plain "gate" "[success =1 default=ignore]" "/lib/security/pam_succeed_if.so" 10000)
              (plain "unix" "sufficient" "/lib/security/pam_unix.so" 11000)
            ];
            jumpEqLeft = [
              (plain "gate" "[success= 1 default=ignore]" "/lib/security/pam_succeed_if.so" 10000)
              (plain "unix" "sufficient" "/lib/security/pam_unix.so" 11000)
            ];
            subUpper = [
              { name = "login"; order = 10100; control = "Substack"; modulePath = "login"; enable = true; }
            ];
            sawRequiredInner = sn:
              if sn == "login" then
                [
                  (plain "unix" "sufficient" "/lib/security/pam_unix.so" 11000)
                  (plain "deny" "required" "/lib/security/pam_deny.so" 12000)
                  (plain "sess" "include" "common-session" 13000)
                ]
              else
                [ (plain "kwallet" "optional" "/lib/security/pam_kwallet5.so" 10000) ];
            gateCaseInner = sn: [
              (plain "nologin" "Required" "/lib/security/pam_nologin.so" 10000)
              (plain "unix" "sufficient" "/lib/security/pam_unix.so" 11000)
              (plain "deny" "required" "/lib/security/pam_deny.so" 12000)
            ];
            includeJumpPair = [
              (inc "site-policy" 10000)
              (inc "login" 10100)
            ];
            sitePolicyJump = sn:
              if sn == "site-policy" then
                [ (plain "fp" "[success=1 default=ignore]" "/lib/security/pam_fprintd.so" 10000) ]
              else
                defaultInner sn;
            # pam_deny before any password verifier: the password path
            # denies every login, and a face grant would skip that denial.
            denyFirstInner = sn: [
              (plain "deny" "required" "/lib/security/pam_deny.so" 10000)
              (plain "unix" "sufficient" "/lib/security/pam_unix.so" 11000)
            ];
            denyOnlyInner = sn: [
              (plain "deny" "required" "/lib/security/pam_deny.so" 11000)
            ];
            # A substack is atomic for jump counting: rules inserted outside
            # cannot move its internal jumps.
            commonAuthJumpInner = sn:
              if sn == "common-auth" then
                [
                  (plain "gate" "[success=1 default=ignore]" "/lib/security/pam_succeed_if.so" 10000)
                  (plain "filler" "optional" "/lib/security/pam_env.so" 10100)
                  (plain "unix" "sufficient" "/lib/security/pam_unix.so" 11000)
                ]
              else
                defaultInner sn;
            fatalBeforeSub = [
              (plain "unixreq" "required" "/lib/security/pam_unix.so" 9500)
              (sub "login" 10100)
            ];
            fatalBeforeInc = [
              (plain "unixreq" "requisite" "/lib/security/pam_unix.so" 9500)
              (inc "login" 10100)
            ];
            lockSubStack = [
              (sub "company-policy" 10000)
              (plain "unix" "sufficient" "/lib/security/pam_unix.so" 11700)
              (plain "deny" "required" "/lib/security/pam_deny.so" 12500)
            ];
            lockTrailingJumpSubStack = [ (sub "common-auth" 11000) ];
            lockTrailingDefaultSub = [ (sub "login" 11700) ];
            lockWithFprintd = [
              (plain "fprintd" "sufficient" "/lib/security/pam_fprintd.so" 11400)
              (plain "unix" "sufficient" "/lib/security/pam_unix.so" 11700)
              (plain "deny" "required" "/lib/security/pam_deny.so" 12500)
            ];
            lockWithOo7 = [
              (plain "unix-early" "optional" "/lib/security/pam_unix.so" 11700)
              (plain "oo7" "optional" "/lib/security/pam_oo7.so" 12300)
              (plain "unix" "sufficient" "/lib/security/pam_unix.so" 13100)
              (plain "deny" "required" "/lib/security/pam_deny.so" 13900)
            ];
            lockWithRequiredFprintd = [
              (plain "unix" "sufficient" "/lib/security/pam_unix.so" 11700)
              (plain "fprintd" "required" "/lib/security/pam_fprintd.so" 12000)
              (plain "deny" "required" "/lib/security/pam_deny.so" 12500)
            ];
            lockTrailingU2f = [
              (plain "unix" "sufficient" "/lib/security/pam_unix.so" 11700)
              (plain "u2f" "required" "/lib/security/pam_u2f.so" 12000)
              (plain "deny" "required" "/lib/security/pam_deny.so" 12500)
            ];
            lockAtSlotRequisiteU2f = [
              (plain "unix" "sufficient" "/lib/security/pam_unix.so" 11700)
              (plain "u2f" "requisite" "/lib/security/pam_u2f.so" 11800)
              (plain "deny" "required" "/lib/security/pam_deny.so" 12500)
            ];
            lockAtSlotCollision = [
              (plain "faillock" "required" "/lib/security/pam_faillock.so" 11399)
              (plain "fprintd" "sufficient" "/lib/security/pam_fprintd.so" 11400)
              (plain "unix" "sufficient" "/lib/security/pam_unix.so" 11700)
              (plain "deny" "required" "/lib/security/pam_deny.so" 12500)
            ];
            lockTrailingFaillock = [
              (plain "unix" "sufficient" "/lib/security/pam_unix.so" 11700)
              (plain "faillock" "required" "/lib/security/pam_faillock.so" 12000)
              (plain "deny" "required" "/lib/security/pam_deny.so" 12500)
            ];
            lockTrailingSucceedIf = [
              (plain "unix" "sufficient" "/lib/security/pam_unix.so" 11700)
              (plain "allow" "required" "/lib/security/pam_succeed_if.so" 12000)
              (plain "deny" "required" "/lib/security/pam_deny.so" 12500)
            ];
            lockTrailingSufficientAllowlist = [
              (plain "unix" "sufficient" "/lib/security/pam_unix.so" 11700)
              (plain "allow" "sufficient" "/lib/security/pam_succeed_if.so" 12000)
              (plain "deny" "required" "/lib/security/pam_deny.so" 12500)
            ];
            lockTrailingNologin = [
              (plain "unix" "sufficient" "/lib/security/pam_unix.so" 11700)
              (plain "nologin" "required" "/lib/security/pam_nologin.so" 12000)
              (plain "deny" "required" "/lib/security/pam_deny.so" 12500)
            ];
            lockGatesAboveSlot = [
              (plain "faillock" "required" "/lib/security/pam_faillock.so" 10300)
              (plain "u2f" "required" "/lib/security/pam_u2f.so" 10800)
              (plain "unix" "sufficient" "/lib/security/pam_unix.so" 11700)
              (plain "deny" "required" "/lib/security/pam_deny.so" 12500)
            ];
            lockTrailingDelegatedGate = [ (inc "login" 11700) ];
            lockTrailingDenyFirst = [
              (plain "deny" "required" "/lib/security/pam_deny.so" 11200)
              (plain "unix" "sufficient" "/lib/security/pam_unix.so" 11700)
            ];
            policySubJumpInner = sn:
               if sn == "company-policy" then
                 [ (plain "gate" "[success=1 default=ignore]" "/lib/security/pam_succeed_if.so" 10000) ]
               else
                 defaultInner sn;
            # A sufficient allowlist plus a deny terminator: the password
            # path denies outsiders, but a face grant that skips the stack
            # wholesale would bypass the allowlist.
            allowlistInner = sn: [
              (plain "allow" "sufficient" "/lib/security/pam_succeed_if.so" 10000)
              (plain "deny" "required" "/lib/security/pam_deny.so" 11000)
            ];
            fatalPolicyInner = sn:
              if sn == "company-policy" then
                [ (plain "unixreq" "required" "/lib/security/pam_unix.so" 10000) ]
              else
                defaultInner sn;
            # A required pam_unix does not short-circuit. The later deny
            # still makes every password login fail.
            requiredUnixInner = sn: [
              (plain "unix" "required" "/lib/security/pam_unix.so" 11000)
              (plain "deny" "required" "/lib/security/pam_deny.so" 12000)
            ];
            optionalDenyInner = sn: [
              (plain "unix" "required" "/lib/security/pam_unix.so" 11000)
              (plain "deny" "optional" "/lib/security/pam_deny.so" 12000)
            ];
            substackVerifierThenParentDeny = sn:
              if sn == "login" then
                [
                  (sub "common-auth" 11000)
                  (plain "deny" "required" "/lib/security/pam_deny.so" 12000)
                ]
              else
                [ (plain "unix" "sufficient" "/lib/security/pam_unix.so" 11000) ];
            substackVerifierAndDeny = sn:
              if sn == "login" then
                [ (sub "common-auth" 11000) ]
              else
                [
                  (plain "unix" "sufficient" "/lib/security/pam_unix.so" 11000)
                  (plain "deny" "required" "/lib/security/pam_deny.so" 12000)
                ];
            includeVerifierThenParentDeny = sn:
              if sn == "login" then
                [
                  (inc "common-auth" 11000)
                  (plain "deny" "required" "/lib/security/pam_deny.so" 12000)
                ]
              else
                [ (plain "unix" "sufficient" "/lib/security/pam_unix.so" 11000) ];
            trailingSlashUnixInner = sn: [
              (plain "unix" "sufficient" "/lib/security/pam_unix.so/" 11000)
              (plain "deny" "required" "/lib/security/pam_deny.so" 12000)
            ];
            spoofedDenyInner = sn: [
              (plain "unix" "sufficient" "/lib/security/pam_unix.so" 11000)
              (plain "site-deny" "required" "/lib/security/company_pam_deny.so" 11500)
              (plain "deny" "required" "/lib/security/pam_deny.so" 12000)
            ];
            spoofedKeyringInner = sn: [
              (plain "unix" "sufficient" "/lib/security/pam_unix.so" 11000)
              (plain "site-keyring" "optional" "/lib/security/company_pam_kwallet.so" 11500)
              (plain "deny" "required" "/lib/security/pam_deny.so" 12000)
            ];
            spoofedUnixInner = sn: [
              (plain "site-unix" "sufficient" "/lib/security/company_pam_unix.so" 11000)
              (plain "deny" "required" "/lib/security/pam_deny.so" 12000)
            ];
            spoofedFlatUnix = [
              (plain "site-unix" "sufficient" "/lib/security/company_pam_unix.so" 11000)
            ];
            trailingSlashFlatUnix = [
              (plain "site-unix" "sufficient" "/lib/security/pam_unix.so/" 11000)
            ];
            # A denial terminator above the anchor records its failure on
            # the empty Enter before the face line can arm.
            denyPolicyInner = sn:
              if sn == "company-policy" then
                [ (plain "deny" "required" "/lib/security/pam_deny.so" 10000) ]
              else
                defaultInner sn;
            includeThenGate = [
              (inc "login" 10100)
              (plain "nologin" "required" "/lib/security/pam_nologin.so" 10200)
            ];
            subThenGate = [
              (sub "login" 10100)
              (plain "nologin" "required" "/lib/security/pam_nologin.so" 10200)
            ];
            # A bracketed fatal control after an include anchor is bypassed
            # by the sufficient form like a required gate is.
            includeThenBracketed = [
              (inc "login" 10100)
              (plain "gate" "[success=ok default=die]" "/lib/security/pam_succeed_if.so" 10200)
            ];
            includeThenDelegatedGate = [
              (inc "login" 10100)
              (inc "site-policy" 10200)
            ];
            sitePolicyGateInner = sn:
              if sn == "site-policy" then
                [ (plain "nologin" "required" "/lib/security/pam_nologin.so" 10000) ]
              else
                defaultInner sn;
            # An all-sufficient password include: a wrong password yields no
            # success, and with no permit landing there is nothing to abuse,
            # so the required-rule requirement must not apply.
            sufficientOnlyInner = sn: [
              (plain "unix" "sufficient" "/lib/security/pam_unix.so" 11000)
            ];
            flatSingleUnix = [
              (plain "unix" "sufficient" "/lib/security/pam_unix.so" 11700)
              (plain "deny" "required" "/lib/security/pam_deny.so" 12500)
            ];
            fatalBeforeFlat = [
              (plain "deny-early" "required" "/lib/security/pam_deny.so" 10000)
              (plain "unix" "sufficient" "/lib/security/pam_unix.so" 11700)
            ];
            flatThenGate = [
              (plain "unix" "sufficient" "/lib/security/pam_unix.so" 11700)
              (plain "nologin" "required" "/lib/security/pam_nologin.so" 12000)
              (plain "deny" "required" "/lib/security/pam_deny.so" 12500)
            ];
            flatThenBracketed = [
              (plain "unix" "sufficient" "/lib/security/pam_unix.so" 11700)
              (plain "gate" "[success=ok default=die]" "/lib/security/pam_succeed_if.so" 12000)
            ];
            flatThenAllowlist = [
              (plain "unix" "sufficient" "/lib/security/pam_unix.so" 11700)
              (plain "allow" "sufficient" "/lib/security/pam_succeed_if.so" 12000)
              (plain "deny" "required" "/lib/security/pam_deny.so" 12500)
            ];
            flatDenyFirst = [
              (plain "unix" "required" "/lib/security/pam_unix.so" 11700)
              (plain "deny" "required" "/lib/security/pam_deny.so" 12500)
            ];
            fprintdInner = sn: [
              (plain "fprintd" "sufficient" "/lib/security/pam_fprintd.so" 11400)
              (plain "unix" "sufficient" "/lib/security/pam_unix.so" 12900)
              (plain "deny" "required" "/lib/security/pam_deny.so" 13700)
            ];
            oo7Inner = sn: [
              (plain "unix-early" "optional" "/lib/security/pam_unix.so" 11700)
              (plain "oo7" "optional" "/lib/security/pam_oo7.so" 12300)
              (plain "unix" "sufficient" "/lib/security/pam_unix.so" 12900)
              (plain "deny" "required" "/lib/security/pam_deny.so" 13700)
            ];
            requiredFprintdInner = sn: [
              (plain "fprintd" "required" "/lib/security/pam_fprintd.so" 11400)
              (plain "unix" "sufficient" "/lib/security/pam_unix.so" 12900)
              (plain "deny" "required" "/lib/security/pam_deny.so" 13700)
            ];
            requiredOo7Inner = sn: [
              (plain "oo7" "required" "/lib/security/pam_oo7.so" 12300)
              (plain "unix" "sufficient" "/lib/security/pam_unix.so" 12900)
              (plain "deny" "required" "/lib/security/pam_deny.so" 13700)
            ];
            lockWithUssh = [
              (plain "ussh" "sufficient" "/lib/security/pam_ussh.so" 11000)
            ] ++ flatShape;
            lockWithFprint = [
              (plain "fprintd" "sufficient" "/lib/security/pam_fprintd.so" 11400)
            ] ++ flatShape;
            lockWithUsshAndFprint = [
              (plain "ussh" "sufficient" "/lib/security/pam_ussh.so" 11000)
              (plain "fprintd" "sufficient" "/lib/security/pam_fprintd.so" 11400)
            ] ++ flatShape;
            lockWithRequiredFprint = [
              (plain "fprintd" "required" "/lib/security/pam_fprintd.so" 11400)
            ] ++ flatShape;
            lockDelegatedBeforeUnix = [
              (sub "lock-auth" 12000)
              (plain "unix" "sufficient" "/lib/security/pam_unix.so" 12900)
            ];
            lockFatalInner = sn:
              if sn == "lock-auth" then
                [ (plain "unix" "required" "/lib/security/pam_unix.so" 11000) ]
              else
                defaultInner sn;
            lockSafeInner = sn:
              if sn == "lock-auth" then
                [ (plain "policy-env" "optional" "/lib/security/pam_env.so" 10000) ]
              else
                defaultInner sn;
            genText = ''
              # Authentication management.
              auth optional /lib/security/pam_env.so # policy-env (order 10100)
              auth sufficient /lib/security/pam_unix.so # unix (order 11000)
            '';
            genRules = [
              (plain "policy-env" "optional" "/lib/security/pam_env.so" 10100)
              (plain "unix" "sufficient" "/lib/security/pam_unix.so" 11000)
            ];
          in
          # Flat-chain login greeters use `sufficient` with `kr` (so cold face
          # login succeeds without a sealed login password and still continues
          # into pam_unix + keyring when one is armed); substack greeters keep
          # `[success=1 default=ignore]` + pam_permit; lock screens grant
          # outright without `kr`; text-mode greeters force pam_kwallet to run.
          assert authCtl "sddm" == "sufficient" && lib.elem "kr" (authArgs "sddm");
          assert authCtl "gdm-password" == "sufficient" && lib.elem "kr" (authArgs "gdm-password");
          assert authCtl "greetd" == "sufficient" && lib.elem "kr" (authArgs "greetd");
          assert authCtl "ly" == "sufficient" && lib.elem "kr" (authArgs "ly");
          assert sysSddm.config.security.pam.services.sddm.rules.auth.irlume.control == substackLogin;
          assert sysSddm.config.security.pam.services.login.rules.auth.irlume.control == "sufficient";
          assert pam.greetd.kwallet.forceRun;
          assert pam.ly.kwallet.forceRun;
          assert !sysSddm.config.security.pam.services.login.kwallet.forceRun;
          assert !(lib.strings.hasInfix "force_run" loginText);
          # Delegating TUI greeters (`greetd`, `ly`) with `login.kwallet.enable`
          # propagate `kwallet.forceRun = true` onto `login` and render
          # `force_run` in `security.pam.services.login.text`.
          assert sysGreetdKwallet.config.security.pam.services.login.kwallet.forceRun;
          assert lib.strings.hasInfix "force_run" greetdLoginText;
          assert (lineIndexOf greetdText "pam_irlume.so unseal") + 1 == (lineIndexOf greetdText "substack login");
          assert (lineIndexOf greetdText "substack login") + 1 == (lineIndexOf greetdText "pam_permit.so");
          assert sysLyKwallet.config.security.pam.services.login.kwallet.forceRun;
          assert lib.strings.hasInfix "force_run" lyLoginText;
          assert (lineIndexOf lyText "pam_irlume.so unseal") + 1 == (lineIndexOf lyText "substack login");
          assert (lineIndexOf lyText "substack login") + 1 == (lineIndexOf lyText "pam_permit.so");
          # All known lock screens default to `"lock"` (`sufficient`, no `kr`,
          # no permit landing).
          assert lib.all (
            svc:
            sys.config.services.irlume.pam.services.${svc}.profile == "lock"
            && authCtl svc == "sufficient"
            && !(lib.elem "kr" (authArgs svc))
            && !pam.${svc}.rules.auth.irlume-landing.enable
          ) [
            "kde"
            "kscreensaver"
            "xscreensaver"
            "gnome-screensaver"
            "swaylock"
            "i3lock"
            "hyprlock"
            "gtklock"
            "waylock"
            "cinnamon-screensaver"
          ];
          # Real rendered PAM checks: `fprintAuth` + `oo7` inside `substack login`,
          # lock screen avoiding order-11000 collision (`pam_ussh`), and
          # `useDefaultRules = false` lock screen placing `pam_irlume.so` before
          # `substack login` at order 10100.
          assert (lineIndexOf sddmFprintOo7Text "pam_irlume.so unseal") + 1 == (lineIndexOf sddmFprintOo7Text "substack login");
          assert (lineIndexOf sddmFprintOo7Text "substack login") + 1 == (lineIndexOf sddmFprintOo7Text "pam_permit.so");
          assert (lineIndexOf kdeUsshText "pam_ussh.so") != -1;
          assert (lineIndexOf kdeUsshText "pam_irlume.so unseal") != -1;
          assert (lineIndexOf kdeUsshText "pam_fprintd.so") != -1;
          assert (lineIndexOf kdeUsshText "pam_unix.so likeauth") != -1;
          assert (lineIndexOf kdeUsshText "pam_ussh.so") < (lineIndexOf kdeUsshText "pam_irlume.so unseal");
          assert (lineIndexOf kdeUsshText "pam_irlume.so unseal") + 1 == (lineIndexOf kdeUsshText "pam_fprintd.so");
          assert (lineIndexOf kdeUsshText "pam_fprintd.so") < (lineIndexOf kdeUsshText "pam_unix.so likeauth");
          assert sysLockAndModules.config.security.pam.services.kde.rules.auth.irlume.order != 11000;
          assert (lineIndexOf swaylockSubText "pam_irlume.so unseal") != -1;
          assert (lineIndexOf swaylockSubText "pam_irlume.so unseal") + 1 == (lineIndexOf swaylockSubText "substack login");
          assert !(lib.strings.hasInfix "pam_permit.so" swaylockSubText);
          # SDDM: the unseal line is immediately before the login substack
          # and the pam_permit landing immediately after it, so a face
          # success jumps over exactly that substack (whose pam_unix would
          # fail on the empty Enter that armed the face scan) and lands on
          # the permit. Strict adjacency: no other auth rule may sit in the
          # jump's path.
          assert (lineIndexOf sddmText "pam_irlume.so unseal") != -1;
          # Greeter face lines carry the kr keyring-continue arg (the jump
          # also skips an in-stack keyring module); lock lines never do.
          assert lib.strings.hasInfix "pam_irlume.so unseal ondemand kr" sddmText;
          assert !lib.strings.hasInfix " kr" kdeText;
          assert (lineIndexOf sddmText "pam_irlume.so unseal") + 1 == (lineIndexOf sddmText "substack login");
          assert (lineIndexOf sddmText "substack login") + 1 == (lineIndexOf sddmText "pam_permit.so");
          # A flat login chain gets `sufficient` with `kr` and NO permit
          # landing: when no login password is armed, face success grants
          # outright instead of jumping onto pam_deny; when a login password
          # is armed on a cold login, `kr` returns IGNORE so pam_unix and
          # pam_kwallet below still receive PAM_AUTHTOK.
          assert lib.strings.hasInfix "auth sufficient " loginText;
          assert lib.strings.hasInfix "pam_irlume.so unseal ondemand kr" loginText;
          assert (lineIndexOf loginText "pam_irlume.so unseal") + 1 == (lineIndexOf loginText "pam_unix.so likeauth nullok");
          assert !(lib.strings.hasInfix "pam_permit.so" loginText);
          assert (lineIndexOf loginText "pam_unix.so likeauth nullok") < (lineIndexOf loginText "pam_kwallet5.so");
          # With a policy include ahead of the known password substack, the
          # face line anchors on the password stack (here `login`), and the
          # policy still renders ABOVE the face line, so a face success never
          # skips it.
          assert (lineIndexOf policyThenLoginText "include company-policy") != -1;
          assert (lineIndexOf policyThenLoginText "include company-policy") < (lineIndexOf policyThenLoginText "pam_irlume.so unseal");
          assert (lineIndexOf policyThenLoginText "pam_irlume.so unseal") + 1 == (lineIndexOf policyThenLoginText "substack login");
          assert (lineIndexOf policyThenLoginText "substack login") + 1 == (lineIndexOf policyThenLoginText "pam_permit.so");
          # Placement unit tests: the accepted shapes compute their slots and
          # every unsafe layout is rejected with a reason (ok = false), which
          # the module turns into an evaluation error.
          assert (r "login" sddmShape).ok && (r "login" sddmShape).unsealOrder == 10050 && (r "login" sddmShape).landingEnable && (r "login" sddmShape).landingOrder == 10150;
          assert (r "login" negativeOrderSub).ok && (r "login" negativeOrderSub).unsealOrder == -150 && (r "login" negativeOrderSub).landingOrder == -50;
          assert (placement.computePlacement { profile = "login"; others = policyFirst; innerOf = policyEnvInner; }).ok
            && (placement.computePlacement { profile = "login"; others = policyFirst; innerOf = policyEnvInner; }).unsealOrder == 10099;
          assert (r "login" flatShape).ok && (r "login" flatShape).unsealOrder == 11650 && !(r "login" flatShape).landingEnable;
          assert (r "lock" flatShape).ok && (r "lock" flatShape).unsealOrder == 11650 && !(r "lock" flatShape).landingEnable;
          # Lock-screen placement avoids colliding with order 11000 (`pam_ussh`
          # or `lockSubStack`), precedes non-required `pam_fprintd.so` (11400)
          # while staying after `required` `pam_fprintd.so`, and precedes
          # `substack login` at order 10100.
          assert (r "lock" lockWithUssh).ok && (r "lock" lockWithUssh).unsealOrder == 11699 && !(r "lock" lockWithUssh).landingEnable;
          assert (r "lock" lockWithFprint).ok && (r "lock" lockWithFprint).unsealOrder == 11350 && !(r "lock" lockWithFprint).landingEnable;
          assert (r "lock" lockWithUsshAndFprint).ok && (r "lock" lockWithUsshAndFprint).unsealOrder == 11399 && !(r "lock" lockWithUsshAndFprint).landingEnable;
          assert (r "lock" lockWithRequiredFprint).ok && (r "lock" lockWithRequiredFprint).unsealOrder == 11699 && !(r "lock" lockWithRequiredFprint).landingEnable;
          assert !(placement.computePlacement { profile = "lock"; others = lockDelegatedBeforeUnix; innerOf = lockFatalInner; }).ok;
          assert (placement.computePlacement { profile = "lock"; others = lockDelegatedBeforeUnix; innerOf = lockSafeInner; }).ok
            && (placement.computePlacement { profile = "lock"; others = lockDelegatedBeforeUnix; innerOf = lockSafeInner; }).unsealOrder == 12899;
          assert (r "lock" sddmShape).ok && (r "lock" sddmShape).unsealOrder == 10050 && !(r "lock" sddmShape).landingEnable;
          # `pam_fprintd.so` (sufficient) and `pam_oo7.so` (optional) in a
          # skipped login stack succeed, while `required` still refuses via gate.
          assert (placement.computePlacement { profile = "login"; others = sddmShape; innerOf = fprintdInner; }).ok;
          assert (placement.computePlacement { profile = "login"; others = sddmShape; innerOf = oo7Inner; }).ok;
          assert !(placement.computePlacement { profile = "login"; others = sddmShape; innerOf = requiredFprintdInner; }).ok;
          assert !(placement.computePlacement { profile = "login"; others = sddmShape; innerOf = requiredOo7Inner; }).ok;
          assert !(r "login" ambiguous).ok;
          assert builtins.isString (r "login" ambiguous).reason;
          assert !(r "login" jumpBreaker).ok;
          assert !(r "login" occupied).ok;
          assert !(r "login" tie).ok;
          assert !(placement.computePlacement { profile = "login"; others = sddmShape; innerOf = gatedInner; }).ok;
          # A lone substack that is not a known password stack is rejected,
          # not anchored on.
          assert !(r "login" loneUnknownSub).ok;
          # Inserting exactly where an existing jump lands also rewrites it.
          assert !(r "login" jumpLanding).ok;
          # A required gate behind a nested include is still found.
          assert !(placement.computePlacement { profile = "login"; others = sddmShape; innerOf = delegatingInner; }).ok;
          # An extended control inside the skipped stack is unproven.
          assert !(placement.computePlacement { profile = "login"; others = sddmShape; innerOf = bracketedGateInner; }).ok;
          # A delegation to an unknown service is unproven, not empty-safe.
          assert !(placement.computePlacement { profile = "login"; others = sddmShape; innerOf = sn: null; }).ok;
          # A stack with no required rule cannot keep a wrong password fatal.
          assert !(placement.computePlacement { profile = "login"; others = sddmShape; innerOf = noFatalInner; }).ok;
          # Numeric jumps in spaced or non-success forms still parse.
          assert !(r "login" jumpSpaced).ok;
          assert !(r "login" jumpOnDefault).ok;
          # A top-level include anchors the wiring but takes the sufficient
          # form: libpam expands it inline, so a success=N jump would skip
          # only its first expanded rule. Its stack is still inspected for
          # gates, and a deny-first password stack is safe under sufficient.
          assert (r "login" includeLogin).ok && (r "login" includeLogin).unsealOrder == 10050 && !(r "login" includeLogin).landingEnable && (r "login" includeLogin).unsealControl == "sufficient";
          assert !(placement.computePlacement { profile = "login"; others = includeLogin; innerOf = gatedInner; }).ok;
          # pam_deny before (or without) any password verifier turns an
          # administrator's unconditional denial into a face grant.
          assert !(placement.computePlacement { profile = "login"; others = includeLogin; innerOf = denyFirstInner; }).ok;
          assert !(placement.computePlacement { profile = "login"; others = sddmShape; innerOf = denyOnlyInner; }).ok;
          # Substack anchors keep the jump stanza; flat chains and include
          # anchors use `sufficient` (with `kr` in pamArgsLogin).
          assert (r "login" sddmShape).unsealControl == "[success=1 default=ignore]";
          assert (r "login" flatShape).unsealControl == "sufficient";
          assert (r "login" flatSingleUnix).ok && (r "login" flatSingleUnix).unsealControl == "sufficient" && !(r "login" flatSingleUnix).landingEnable;
          assert (r "login" subUpper).unsealControl == "[success=1 default=ignore]";
          assert (r "lock" flatShape).unsealControl == "sufficient";
          # Flat chains enforce the same safety checks as include anchors:
          # no fatal rule above firstUnix, and no bypassed gate, extended
          # control, allowlist, or unconditional denial from firstUnix onward.
          assert !(r "login" fatalBeforeFlat).ok;
          assert !(r "login" flatThenGate).ok;
          assert !(r "login" flatThenBracketed).ok;
          assert !(r "login" flatThenAllowlist).ok;
          assert !(r "login" flatDenyFirst).ok;
          # A substack is atomic for jump counting: internal jumps neither
          # block a lock screen above the face line nor a policy substack above
          # the anchor.
          assert (placement.computePlacement { profile = "lock"; others = lockSubStack; innerOf = policySubJumpInner; }).ok
            && (placement.computePlacement { profile = "lock"; others = lockSubStack; innerOf = policySubJumpInner; }).unsealOrder == 11699;
          assert (placement.computePlacement { profile = "login"; others = policyFirst; innerOf = policySubJumpInner; }).ok;
          # Lock screens use `sufficient`, so scanStack rejects any trailing
          # 2FA/policy gate, bracketed control, allowlist, delegated gate, or
          # deny-first terminator at or after the face line while keeping
          # standard lock-screen stacks (unix/deny/kwallet/fprintd/oo7 and
          # gates ordered above the face line) accepted.
          assert (r "lock" lockWithFprintd).ok;
          assert (r "lock" lockWithOo7).ok;
          assert (r "lock" lockGatesAboveSlot).ok;
          assert (r "lock" lockTrailingDefaultSub).ok;
          assert !(r "lock" lockWithRequiredFprintd).ok;
          assert !(r "lock" lockTrailingU2f).ok;
          assert !(r "lock" lockAtSlotRequisiteU2f).ok;
          assert !(r "lock" lockAtSlotCollision).ok;
          assert lib.strings.hasInfix "occupies the order slot directly below 11400" (r "lock" lockAtSlotCollision).reason;
          assert !(r "lock" lockTrailingFaillock).ok;
          assert !(r "lock" lockTrailingSucceedIf).ok;
          assert !(r "lock" lockTrailingSufficientAllowlist).ok;
          assert !(r "lock" lockTrailingNologin).ok;
          assert !(r "lock" lockTrailingDenyFirst).ok;
          assert !(placement.computePlacement { profile = "lock"; others = lockTrailingDelegatedGate; innerOf = gatedInner; }).ok;
          assert !(placement.computePlacement { profile = "lock"; others = lockTrailingJumpSubStack; innerOf = commonAuthJumpInner; }).ok;
          # A fatal password rule above the anchor makes the face line dead,
          # directly or inside a preceding delegation.
          assert !(r "login" fatalBeforeSub).ok;
          assert !(r "login" fatalBeforeInc).ok;
          assert !(placement.computePlacement { profile = "login"; others = policyFirst; innerOf = fatalPolicyInner; }).ok;
          # Only password, keyring and denial modules may sit in a stack the
          # face success skips whole: a sufficient allowlist the password
          # path honors must not be bypassed by a face grant, on either
          # anchor form.
          assert !(placement.computePlacement { profile = "login"; others = includeLogin; innerOf = allowlistInner; }).ok;
          assert !(placement.computePlacement { profile = "login"; others = sddmShape; innerOf = allowlistInner; }).ok;
          # A required verifier cannot pass the later unconditional deny.
          assert !(placement.computePlacement { profile = "login"; others = sddmShape; innerOf = requiredUnixInner; }).ok;
          # An optional denial failure does not override a required
          # verifier's success; a trailing slash cannot name a loadable
          # verifier even if baseNameOf would normalize it.
          assert (placement.computePlacement { profile = "login"; others = sddmShape; innerOf = optionalDenyInner; }).ok;
          # A sufficient verifier inside a substack returns only from that
          # substack, not past a fatal deny in the parent. A deny inside the
          # same substack is safe when the verifier precedes it.
          assert !(placement.computePlacement { profile = "login"; others = sddmShape; innerOf = substackVerifierThenParentDeny; }).ok;
          assert (placement.computePlacement { profile = "login"; others = sddmShape; innerOf = substackVerifierAndDeny; }).ok;
          assert (placement.computePlacement { profile = "login"; others = sddmShape; innerOf = includeVerifierThenParentDeny; }).ok;
          assert !(placement.computePlacement { profile = "login"; others = sddmShape; innerOf = trailingSlashUnixInner; }).ok;
          assert !(r "login" trailingSlashFlatUnix).ok;
          # Module-name suffixes cannot impersonate the password verifier,
          # denial terminator, or a skipped keyring module.
          assert !(placement.computePlacement { profile = "login"; others = sddmShape; innerOf = spoofedDenyInner; }).ok;
          assert !(placement.computePlacement { profile = "login"; others = sddmShape; innerOf = spoofedKeyringInner; }).ok;
          assert !(placement.computePlacement { profile = "login"; others = sddmShape; innerOf = spoofedUnixInner; }).ok;
          assert !(r "login" spoofedFlatUnix).ok;
          # A denial terminator above the anchor, direct or delegated, is
          # as fatal as a required password rule.
          assert !(placement.computePlacement { profile = "login"; others = policyFirst; innerOf = denyPolicyInner; }).ok;
          # The sufficient form returns at the face line, so a required
          # rule after an include anchor would never run on a face login;
          # the jump form lands and runs it, so the same shape is fine.
          assert !(r "login" includeThenGate).ok;
          assert !(r "login" includeThenBracketed).ok;
          assert (r "login" subThenGate).ok && (r "login" subThenGate).landingEnable;
          # A required rule hiding inside a delegation after the include
          # anchor is equally bypassed by the sufficient form.
          assert !(placement.computePlacement { profile = "login"; others = includeThenDelegatedGate; innerOf = sitePolicyGateInner; }).ok;
          # An all-sufficient include anchor is accepted: with no permit
          # landing there is no denial-path hazard to require.
          assert (placement.computePlacement { profile = "login"; others = includeLogin; innerOf = sufficientOnlyInner; }).ok
            && !(placement.computePlacement { profile = "login"; others = includeLogin; innerOf = sufficientOnlyInner; }).landingEnable;
          # textMatchesRules: generated text matches (ours tolerated in a
          # wired service), overrides and dropped rules do not.
          assert placement.textMatchesRules { text = genText; rules = genRules; };
          assert placement.textMatchesRules {
            text = "# Authentication management.\nauth optional /lib/security/pam_env.so # policy-env (order 10100)\nauth [success=1 default=ignore] /nix/store/x/pam_irlume.so unseal ondemand kr # irlume (order 10500)\nauth sufficient /lib/security/pam_unix.so # unix (order 11000)\n";
            rules = genRules;
            extraNames = [ "irlume" ];
          };
          assert placement.textMatchesRules {
            text = "# Authentication management.\nauth optional /lib/security/pam_env.so # policy-env (order 10100)\nauth [success=1 default=ignore] /nix/store/x/pam_irlume.so unseal ondemand kr # irlume (order 10500)\nauth optional /nix/store/y/pam_permit.so # irlume-landing (order 10700)\nauth sufficient /lib/security/pam_unix.so # unix (order 11000)\n";
            rules = genRules;
            extraNames = [ "irlume" "irlume-landing" ];
          };
          # Generated order slots can be negative when the anchor is.
          assert placement.textMatchesRules {
            text = "# Authentication management.\nauth [success=1 default=ignore] /nix/store/x/pam_irlume.so unseal ondemand kr # irlume (order -150)\nauth optional /nix/store/y/pam_permit.so # irlume-landing (order -50)\nauth optional /lib/security/pam_env.so # policy-env (order 10100)\nauth sufficient /lib/security/pam_unix.so # unix (order 11000)\n";
            rules = genRules;
            extraNames = [ "irlume" "irlume-landing" ];
          };
          assert !placement.textMatchesRules {
            text = "# Authentication management.\nauth optional /lib/security/pam_env.so # policy-env (order 10100)\nauth required /lib/security/pam_nologin.so # irlume (order 10500)\nauth sufficient /lib/security/pam_unix.so # unix (order 11000)\n";
            rules = genRules;
            extraNames = [ "irlume" ];
          };
          assert !placement.textMatchesRules {
            text = "# Authentication management.\nauth optional /lib/security/pam_env.so # policy-env (order 10100)\nauth optional /lib/security/pam_permit.so # irlume (order 10500)\nauth sufficient /lib/security/pam_unix.so # unix (order 11000)\n";
            rules = genRules;
            extraNames = [ "irlume" ];
          };
          assert !placement.textMatchesRules {
            text = "# Authentication management.\nauth optional /lib/security/pam_env.so # policy-env (order 10100)\nauth sufficient /lib/security/company_pam_irlume.so unseal ondemand # irlume (order 10500)\nauth sufficient /lib/security/pam_unix.so # unix (order 11000)\n";
            rules = genRules;
            extraNames = [ "irlume" ];
          };
          assert !placement.textMatchesRules {
            text = "# Authentication management.\nauth optional /lib/security/pam_env.so # policy-env (order 10100)\nauth optional /lib/security/pam_permit.so extra # irlume-landing (order 10700)\nauth sufficient /lib/security/pam_unix.so # unix (order 11000)\n";
            rules = genRules;
            extraNames = [ "irlume-landing" ];
          };
          assert !placement.textMatchesRules {
            text = "# Authentication management.\nauth optional /lib/security/pam_env.so # policy-env (order 10100)\nauth required /lib/security/pam_nologin.so # hidden-gate (order 10900)\nauth sufficient /lib/security/pam_unix.so # unix (order 11000)\n";
            rules = genRules;
          };
          assert !placement.textMatchesRules { text = genText; rules = lib.drop 1 genRules; };
          # Noncanonical spellings an override could hide behind: an
          # @include, a tab-separated auth line, an indented one.
          assert !placement.textMatchesRules {
            text = "# Authentication management.\n@include site-policy\n" + (lib.concatMapStringsSep "\n" (r: "auth ${r.control} ${r.modulePath} # ${r.name} (order ${toString r.order})") genRules) + "\n";
            rules = genRules;
          };
          assert !placement.textMatchesRules {
            text = "# Authentication management.\nauth\trequired\t/lib/security/pam_nologin.so\n" + (lib.concatMapStringsSep "\n" (r: "auth ${r.control} ${r.modulePath} # ${r.name} (order ${toString r.order})") genRules) + "\n";
            rules = genRules;
          };
          assert placement.textMatchesRules {
            text = "# Authentication management.\n  auth optional /lib/security/pam_env.so # policy-env (order 10100)\n    auth sufficient /lib/security/pam_unix.so # unix (order 11000)\n";
            rules = genRules;
          };
          # A lone include of an unknown stack is refused, with or without a
          # direct pam_unix to fall back on.
          assert !(r "login" loneUnknownInc).ok;
          assert !(r "login" loneUnknownIncUnix).ok;
          # A non-empty chain with no pam_unix and no delegation has no
          # anchor; an empty chain stays inert.
          assert !(r "login" noAnchor).ok;
          assert (r "login" [ ]).ok;
          # One-sided whitespace in a numeric action still parses as a jump.
          assert !(r "login" jumpEqRight).ok;
          assert !(r "login" jumpEqLeft).ok;
          # Control keywords are case-insensitive: Substack delegates, and an
          # uppercase Required gate is still a gate.
          assert (r "login" subUpper).ok && (r "login" subUpper).unsealOrder == 10050;
          assert !(placement.computePlacement { profile = "login"; others = sddmShape; innerOf = gateCaseInner; }).ok;
          # Required evidence survives an optional-only nested include.
          assert (placement.computePlacement { profile = "login"; others = sddmShape; innerOf = sawRequiredInner; }).ok;
          # A jump inside an include expansion refuses the whole wiring.
          assert !(placement.computePlacement { profile = "login"; others = includeJumpPair; innerOf = sitePolicyJump; }).ok;
          assert sys.config.systemd.services.irlumed.environment.IRLUME_SOCKET == "/run/irlume.sock";
          # Start within multi-user.target (no boot-time ordering cycle) and
          # inherit the listening socket from irlumed.socket on service restarts.
          assert lib.elem "multi-user.target" sys.config.systemd.services.irlumed.wantedBy;
          assert !(lib.elem "multi-user.target" sys.config.systemd.services.irlumed.after);
          assert (sys.config.systemd.services.irlumed.serviceConfig.Sockets or null) == "irlumed.socket";
          # These shipped PAD cues default to /etc/irlume in the daemon.
          # A NixOS service must resolve them from its selected package too.
          assert (sys.config.systemd.services.irlumed.environment.IRLUME_VIT_PAD_MODEL or null)
            == "${sys.config.services.irlume.package}/share/irlume/models/liveness_vit.onnx";
          assert (sys.config.systemd.services.irlumed.environment.IRLUME_PAD_IR_MODEL or null)
            == "${sys.config.services.irlume.package}/share/irlume/models/flir.onnx";
          pkgs.runCommand "irlume-module-checks-ok" { } "echo 'irlume module PAM decision table verified' > $out";

        # Actual helper/PAM recovery under NixOS, including unsafe-mode refusal.
        # Limit the VM check to the architecture supported by the bundled ORT.
        checks.${if system == "x86_64-linux" then "irlume-retry-recovery" else null} =
          pkgs.testers.runNixOSTest { imports = [ ./nix/tests/retry-recovery.nix ]; };

        devShells.default = pkgs.mkShell {
          # Tools that run at build time (compilers, generators).
          nativeBuildInputs = [
            rustToolchain
            pkgs.pkg-config   # tss-esapi discovers the TPM libs through this
            pkgs.clang        # C toolchain + libclang frontend for bindgen
          ];
          # Libraries the build links against (added to PKG_CONFIG_PATH + linker).
          buildInputs = [
            pkgs.tpm2-tss     # TPM 2.0 stack; the tss-esapi crate links tss2-*
            pkgs.linux-pam    # libpam; the pamlume crate links it
            pkgs.dbus
            pkgs.systemd      # libudev for the camera lifecycle adapter
          ];

          # bindgen (pulled in transitively by v4l2-sys-mit) dlopens libclang
          # at build time and has to be told where it lives.
          LIBCLANG_PATH = "${pkgs.llvmPackages.libclang.lib}/lib";

          # v4l2-sys-mit's bindgen parses <linux/videodev2.h>; hand clang the
          # kernel UAPI headers so it can find it.
          BINDGEN_EXTRA_CLANG_ARGS = "-isystem ${pkgs.linuxHeaders}/include";

          # ort load-dynamic: where libonnxruntime.so lives at runtime.
          ORT_DYLIB_PATH = "${onnxruntime-bin}/lib/libonnxruntime.so";

          shellHook = ''
            echo "▸ irlume dev shell  ($(rustc --version))"
            echo "    build : cargo build --release"
            echo "    lint  : cargo clippy"
            echo "    run   : cargo run -p irlume-cli -- doctor"
            echo "  Note: this shell builds and runs the code, but real face /"
            echo "  camera / TPM / PAM testing still needs a physical machine."
          '';
        };
      });
}
