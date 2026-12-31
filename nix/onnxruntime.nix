## Pinned ONNX Runtime shared library for irlume.
##
## irlume needs onnxruntime >= 1.24 (the api-24 ABI). nixpkgs ships an older
## build that deadlocks the `ort` loader at startup, so both flake.nix and
## nix/module.nix call this derivation to fetch irlume's telemetry-free build
## (the same archive the RPM and .deb bundle). `ort` uses load-dynamic, so this
## is only needed to run, not to build.
{
  stdenv,
  fetchurl,
  autoPatchelfHook,
  binutils,
  gawk,
}:

let
  # One binding, interpolated into the derivation version and the fetch URL, so
  # a bump cannot move the label while still fetching the old archive.
  # scripts/check-packaging-parity.sh reads both ortVersion and the hash below.
  ortVersion = "1.32.0";
in
stdenv.mkDerivation {
  pname = "onnxruntime-linux-x64";
  version = ortVersion;
  src = fetchurl {
    url = "https://github.com/archledger/irlume-ci-assets/releases/download/onnxruntime-${ortVersion}-linux-x64/onnxruntime-linux-x64-${ortVersion}.tgz";
    hash = "sha256-ROrPC8VjbRVooLFY2eDggH78Vi31yszYf6mRK9n9C3M=";
  };
  # A prebuilt binary: unpack it, expose the shared library and its notices,
  # and gate the installed library after autoPatchelfHook.
  nativeBuildInputs = [
    autoPatchelfHook
    binutils
    gawk
  ];
  buildInputs = [ stdenv.cc.cc.lib ]; # libstdc++ the .so needs
  installPhase = ''
    runHook preInstall
    mkdir -p $out/lib $out/share/onnxruntime
    # The providers bridge is left out on purpose: nothing in irlume loads it.
    cp -a lib/libonnxruntime.so* $out/lib/
    cp LICENSE ThirdPartyNotices.txt PROVENANCE $out/share/onnxruntime/
    runHook postInstall
  '';
  doInstallCheck = true;
  installCheckPhase = ''
    runHook preInstallCheck
    mkdir -p gate/ort-runtime-symbols
    cp ${../scripts/check-ort-runtime.sh} gate/check-ort-runtime.sh
    cp ${../scripts/ort-runtime-symbols}/* gate/ort-runtime-symbols/
    bash gate/check-ort-runtime.sh "$out/lib/libonnxruntime.so.${ortVersion}"
    runHook postInstallCheck
  '';
}
