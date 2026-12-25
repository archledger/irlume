## irlume, built from source with buildRustPackage.
##
## Produces $out/bin/{irlume,irlumed}, the PAM modules at
## $out/lib/security/pam_irlume.so and pam_irlume_view.so, and the shipped
## ONNX weights under $out/share/irlume/models/. The NixOS module
## (nix/module.nix) points the
## daemon's IRLUME_*_MODEL env vars at that share dir, so nothing is copied
## into /etc on a Nix system.
##
## onnxruntime is NOT a build dependency: the `ort` crate uses load-dynamic,
## so libonnxruntime.so is only needed to run. The module supplies it via
## ORT_DYLIB_PATH (the runtime pinned in the flake, irlume's own build);
## nixpkgs' own onnxruntime is older than irlume's 1.24 floor and deadlocks
## at load.
{
  lib,
  stdenv,
  rustPlatform,
  pkg-config,
  desktop-file-utils,
  clang,
  tpm2-tss,
  linux-pam,
  systemd,
  dbus,
  libxcrypt,
  linuxHeaders,
  fetchurl,
  runCommand,
  # Source tree. The flake passes `self`; a plain `nix-build` falls back to a
  # cleaned copy of the repo root (drops target/ and .git).
  src ? lib.cleanSource ../.,
  # The ONNX model weights are NOT in the source tree (moved out of Git LFS so
  # builds do not consume the account's LFS bandwidth quota); fetch them by hash
  # from the models-v2 release. Keep these hashes in step with
  # models/SHA256SUMS (nix prints the correct hash on a mismatch).
  models ?
    runCommand "irlume-models" {
      glintr100 = fetchurl {
        url = "https://github.com/archledger/irlume/releases/download/models-v2/glintr100.onnx";
        sha256 = "a7933ea5330113b01c9b60351d8f4c33003f145d8470ac5f0e52ee2effe25c60";
      };
      yunet = fetchurl {
        url = "https://github.com/archledger/irlume/releases/download/models-v2/face_detection_yunet_2023mar.onnx";
        sha256 = "8f2383e4dd3cfbb4553ea8718107fc0423210dc964f9f4280604804ed2552fa4";
      };
      landmark = fetchurl {
        url = "https://github.com/archledger/irlume/releases/download/models-v2/face_landmark.onnx";
        sha256 = "821683be088447839638f79d64268bd501bdb72e5d9e262ec981c7e252956caf";
      };
      blaze = fetchurl {
        url = "https://github.com/archledger/irlume/releases/download/models-v2/blaze_face_short_range.onnx";
        sha256 = "c5453678015f6289c1d77bda88a8ba9c87574f01de1a05ba1909b9a7e08b237b";
      };
      landmarkTflite = fetchurl {
        url = "https://github.com/archledger/irlume/releases/download/models-v2/face_landmarks_detector.tflite";
        sha256 = "c7d54204ce0448474c7f3fa9af494787c0965cbdd6f20fc72867e43046bd43d5";
      };
      livenessVit = fetchurl {
        url = "https://github.com/archledger/irlume/releases/download/models-v2/liveness_vit.onnx";
        sha256 = "bd97ec01fc990f22b825f51005c883a5f073cdd6c78bcd2a688b3493cf261cbd";
      };
      flir = fetchurl {
        url = "https://github.com/archledger/irlume/releases/download/models-v2/flir.onnx";
        sha256 = "df80cea7228b92562692e56aac965d35766c77399159798c552fb3c77b410c72";
      };
    } ''
      mkdir -p "$out"
      cp "$glintr100" "$out/glintr100.onnx"
      cp "$yunet" "$out/face_detection_yunet_2023mar.onnx"
      cp "$landmark" "$out/face_landmark.onnx"
      cp "$blaze" "$out/blaze_face_short_range.onnx"
      cp "$landmarkTflite" "$out/face_landmarks_detector.tflite"
      cp "$livenessVit" "$out/liveness_vit.onnx"
      cp "$flir" "$out/flir.onnx"
    '',
}:

rustPlatform.buildRustPackage {
  pname = "irlume";
  # Derive from Cargo.toml so it never lags the released version (it had gone
  # stale at 0.4.0). The workspace crates all use version.workspace = true.
  version = (builtins.fromTOML (builtins.readFile ../Cargo.toml)).workspace.package.version;
  inherit src;

  # Vendored via importCargoLock. The two tss-esapi crates come from our
  # fork (branch irlume-patches, rev 7567f60); pamlume comes from
  # archledger/pamlume (main, signed tag v0.1.0, rev 8982f74);
  # everything else is crates.io. The tss crates share one repo/rev, so
  # importCargoLock fetches it once and both keys carry the same hash.
  # Bump hashes together with their Cargo.lock revs (nix build prints the
  # correct hash on mismatch).
  cargoLock = {
    lockFile = ../Cargo.lock;
    outputHashes = {
      "tss-esapi-7.7.0" = "sha256-DMSoJtwvVIUK++Ych15C6EM0hMk15w5oEAkUQoWhJ+A=";
      "tss-esapi-sys-0.6.0" = "sha256-DMSoJtwvVIUK++Ych15C6EM0hMk15w5oEAkUQoWhJ+A=";
      "pamlume-0.1.0" = "sha256-X2XOjzFsZ+cSznkVSfY2u8iGABWZKhseDhLOez6ahsQ=";
    };
  };

  nativeBuildInputs = [
    pkg-config
    desktop-file-utils
    clang
    rustPlatform.bindgenHook # sets LIBCLANG_PATH and the bindgen clang args
  ];

  buildInputs = [
    tpm2-tss # tss-esapi links tss2-*
    linux-pam # the PAM cdylib links libpam
    dbus # system libdbus, maintained by the distribution
    systemd # the udev adapter links libudev
    # irlumed declares #[link(name = "crypt")] for its /etc/shadow fallback.
    # nixpkgs stopped providing libcrypt transitively, and `nix build` failed
    # with "cannot find -lcrypt" at the irlumed link step. CI could not see it:
    # the nix job runs `nix flake check --no-build`, which passes on the same
    # tree that fails to build.
    libxcrypt
  ];

  # v4l2-sys-mit's bindgen parses <linux/videodev2.h>; hand clang the kernel
  # UAPI headers. bindgenHook already exports the base args, so append.
  preBuild = ''
    export BINDGEN_EXTRA_CLANG_ARGS="$BINDGEN_EXTRA_CLANG_ARGS -isystem ${linuxHeaders}/include"

    # The NixOS module stages this generation's helper outside the normally
    # group-writable Nix store, preserving recovery's ancestry trust checks.
    substituteInPlace crates/irlume-daemon/src/retry_recovery.rs \
      --replace-fail '"/usr/libexec/irlume-password-verify"' \
        '"/run/irlume-recovery/irlume-password-verify"'

    # The compiled-in helper path is an FHS path that does not exist on NixOS,
    # so the PAM module would look for it, not find it, and decline. Nothing
    # sets IRLUME_KWALLET_INIT either, so a KDE-only NixOS user with a wallet-key
    # envelope would get no wallet and no fallback, because no login password was
    # released for pam_kwallet5 to use. Point it at the store path instead.
    substituteInPlace crates/irlume-common/src/lib.rs \
      --replace-fail \
        '"/usr/libexec/irlume/irlume-kwallet-init"' \
        "\"$out/libexec/irlume/irlume-kwallet-init\"" \
      --replace-fail \
        '"/usr/libexec/irlume/irlume-gkr-unlock"' \
        "\"$out/libexec/irlume/irlume-gkr-unlock\""

    # Shipped per-camera profiles live in $out/share/irlume/cameras.d rather
    # than FHS /usr/share/irlume/cameras.d so both irlumed and irlume doctor
    # read the store path on NixOS (ADR-0023).
    substituteInPlace crates/irlume-camera/src/profiles.rs \
      --replace-fail \
        '"/usr/share/irlume/cameras.d"' \
        "\"$out/share/irlume/cameras.d\""
  '';

  # The suite needs a camera, a TPM, and PAM; none exist in the sandbox.
  # The workflow gates those behind hardware and runs unit tests elsewhere.
  doCheck = false;

  # buildRustPackage installs the two bins to $out/bin. The PAM cdylib and the
  # model weights are not bins, so place them here.
  postInstall = ''
    install -Dm0644 packaging/desktop/io.github.archledger.Irlume.desktop "$out/share/applications/io.github.archledger.Irlume.desktop"
    install -Dm0644 packaging/desktop/io.github.archledger.Irlume.svg "$out/share/icons/hicolor/scalable/apps/io.github.archledger.Irlume.svg"
    substituteInPlace "$out/share/applications/io.github.archledger.Irlume.desktop" \
      --replace-fail 'Exec=irlume tui' "Exec=$out/bin/irlume tui" \
      --replace-fail 'TryExec=irlume' "TryExec=$out/bin/irlume"
    desktop-file-validate "$out/share/applications/io.github.archledger.Irlume.desktop"

    # Both PAM modules come from cargo's artifact directory for this build,
    # target/<host tuple>/$cargoBuildType, which the build hook selects with
    # --target and --profile. Cargo documents that directory as public; the
    # per-unit copies (deps/ up to Cargo 1.99, build/<package>/<hash>/out/
    # from 1.100) are its internal build layout.
    cargoProfileDir="target/${stdenv.hostPlatform.rust.cargoShortTarget}/$cargoBuildType"
    install -Dm0755 "$cargoProfileDir/libpam_irlume.so" \
      "$out/lib/security/pam_irlume.so"
    install -Dm0644 "$cargoProfileDir/libpam_irlume_view.so" \
      "$out/lib/security/pam_irlume_view.so"

    # KDE wallet handoff helper. buildRustPackage puts every bin in $out/bin;
    # this one belongs in libexec, since it takes a secret on stdin and is only
    # meaningful inside a PAM transaction.
    # Not conditional: if cargo did not produce it, the derivation must fail
    # rather than quietly ship a build whose KDE wallet unlock cannot work.
    test -x "$out/bin/irlume-kwallet-init"
    install -Dm0755 "$out/bin/irlume-kwallet-init" \
      "$out/libexec/irlume/irlume-kwallet-init"
    rm "$out/bin/irlume-kwallet-init"

    # GNOME keyring unlock helper (#250), same libexec reasoning and the same
    # fail-loudly rule as the KDE helper above.
    test -x "$out/bin/irlume-gkr-unlock"
    install -Dm0755 "$out/bin/irlume-gkr-unlock" \
      "$out/libexec/irlume/irlume-gkr-unlock"
    rm "$out/bin/irlume-gkr-unlock"

    test -x "$out/bin/irlume-password-verify"
    install -Dm0755 "$out/bin/irlume-password-verify" "$out/libexec/irlume-password-verify"
    rm "$out/bin/irlume-password-verify"
    install -Dm0644 packaging/pam/irlume-retry-reset "$out/share/irlume/pam/irlume-retry-reset"

    install -d "$out/share/irlume/models"
    install -m0644 ${models}/*.onnx "$out/share/irlume/models/"
    install -m0644 ${models}/*.tflite "$out/share/irlume/models/"

    # Shipped per-camera profiles (ADR-0023): 0755 directory plus any regular
    # cameras.d/*.toml files at 0644 (never README.md).
    install -d -m0755 "$out/share/irlume/cameras.d"
    for profile in cameras.d/*.toml; do
      [ -e "$profile" ] || [ -L "$profile" ] || continue
      if [ -L "$profile" ] || [ ! -f "$profile" ]; then
        echo "refusing non-regular cameras.d profile: $profile" >&2
        exit 1
      fi
      install -m0644 "$profile" "$out/share/irlume/cameras.d/"
    done

    # The machine-API contract travels with the engine that implements it, so a
    # consumer validating our JSON never has to guess which schema this build
    # speaks.
    install -Dm0644 schemas/machine-api-v1.schema.json \
      "$out/share/irlume/schemas/machine-api-v1.schema.json"

    install -Dm0644 packaging/polkit/org.irlume.enroll.policy \
      "$out/share/polkit-1/actions/org.irlume.enroll.policy"
    install -Dm0644 packaging/polkit/org.irlume.recovery-manage.policy \
      "$out/share/polkit-1/actions/org.irlume.recovery-manage.policy"

    # tmpfiles.d rule for the setgid root:video emitter-lock directory (#542);
    # the NixOS module applies it via systemd.tmpfiles.rules.
    install -Dm0644 packaging/tmpfiles.d/irlume.conf \
      "$out/lib/tmpfiles.d/irlume.conf"
  '';

  meta = {
    description = "Windows Hello-style IR face login for Linux";
    homepage = "https://github.com/archledger/irlume";
    license = lib.licenses.gpl3Only;
    platforms = lib.platforms.linux;
    mainProgram = "irlume";
  };
}
