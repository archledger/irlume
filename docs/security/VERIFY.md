# Verify irlume's claims yourself

irlume makes measurable claims: anti-spoof numbers, encrypted storage, error
rates. None of them ask for your trust: each maps to something you can run on
your own machine and check against the docs. This page collects the
reproductions, easiest first.

If a claim in the README or docs has no reproduction path here and you think it
should, open an [issue](https://github.com/archledger/irlume/issues).

---

## 1. Your face is stored encrypted, never as an image · ~2 min

**Claim:** templates are 512-D embeddings (never images); the primary store is
AES-256-GCM encrypted under a TPM-sealed key, root-only at rest.

After enrolling a face, look at the stored profile:

```sh
sudo head -c 200 /var/lib/irlume/*.json
sudo stat -c '%a %U:%G' /var/lib/irlume/*.json
sudo ls /var/lib/irlume/cameras/ 2>/dev/null || true
sudo head -c 200 /var/lib/irlume/cameras/*.json 2>/dev/null || true
```

New encrypted writes use version `3`, with a public `key_id` and an `enc`
ciphertext field; legacy encrypted version `2` remains readable. Expect mode
`600 root:root`. The biometric data is an encrypted blob, not readable embeddings,
and no image is ever written. If you enrolled a secondary camera (0.13.0+), its
`cameras/<user>.json` store uses the same encryption as the primary
(upgraded on its next write after updating from 0.13.0), so it also reads
as an opaque `enc` blob - never as fields and floats.

On a machine **without** a TPM the daemon stores the same embeddings root-only
but unencrypted. The TUI says so on the Password Wallet and Diagnostics tabs, and the cross-machine
disk-theft test (copy the files to a second machine with its own TPM: they do
not decrypt) is written up in [`SECURITY_AT_REST.md`](SECURITY_AT_REST.md).

## 2. The per-camera anti-spoof numbers are real readings · ~2 min

**Claim:** the moiré values in
[`cross-distro/2026-07-01-arch-ubuntu-survey.md`](../cross-distro/2026-07-01-arch-ubuntu-survey.md)
(≈9–13 on one camera, ≈18–27 on another) are real readings from the code.

For a time-bounded recording of pipeline events, use
`sudo irlume trace --duration 60s --output ./trace.jsonl` (see
[Logs and pipeline tracing](../reference/TRACING.md)). The output file stays on
disk after recording (mode `0600`); delete it with `sudo rm ./trace.jsonl` when
you finish. To inspect journal lines
directly for this quick check, turn on temporary debug tracing:

```sh
sudo irlume logs debug on
```

If your camera is an **IR (Windows Hello)** one, also force the RGB path the
moiré cue lives on (it drops to the RGB / convenience tier for the test):

```sh
sudo systemctl edit irlumed     # add:  [Service]  Environment=IRLUME_FORCE_NO_IR=1
sudo systemctl restart irlumed
```

Run a check with a lit face:

```sh
irlume identify
irlume logs | grep moire
```

You will see your own camera's score, e.g. `rgb-only cues: ... moire 10 ...`.
Different camera modules read different values; that per-camera spread is the
whole reason the threshold is tunable per camera. Put things back when done:

```sh
sudo irlume logs debug off
sudo systemctl revert irlumed && sudo systemctl restart irlumed
```

## 3. It builds and passes its tests · ~5 min

**Claim:** the workspace is real, tested Rust.

```sh
git clone https://github.com/archledger/irlume
cd irlume && bash scripts/fetch-models.sh
cargo test --workspace
```

Over 6,000 unit and integration tests pass (run `cargo test --workspace -- --list`
to list all tests, including ~300 ignored hardware, PAM, and TPM tests).

## 4. The liveness gate is self-tested against ISO/IEC 30107-3 · deeper (needs your own spoofs)

**Claim:** the presentation-attack self-test methodology and results in
[`PAD_SELFTEST.md`](PAD_SELFTEST.md).

The tooling is dev-gated (`IRLUME_DEV=1`) and opens the camera directly. A live
bona-fide capture works with no extra configuration:

```sh
IRLUME_DEV=1 irlume padcapture --species live --kind bonafide \
  --det /usr/share/irlume/models/face_detection_yunet_2023mar.onnx \
  --out pad.jsonl --n 5
```

To measure attack resistance you make the spoofs yourself (a matte print, a
glossy print, a phone or tablet replay) and capture each as its own species:

```sh
IRLUME_DEV=1 irlume padcapture --species phone_replay --kind attack \
  --det /usr/share/irlume/models/face_detection_yunet_2023mar.onnx --out pad.jsonl
IRLUME_DEV=1 irlume padreport --in pad.jsonl --md report.md
```

The report gives per-species APCER / BPCER with exact-binomial confidence
intervals; a 0% point estimate on a small sample does not prove 0% (read the
upper CI bound). This is the same tooling that caught the
life-size glossy-vinyl breach documented in the
[threat model](THREAT_MODEL.md), including the failures, not just the wins.

## 5. The demographic FAR numbers · deeper (needs a face dataset)

**Claim:** the real-face False Accept Rate in [`FAIRNESS.md`](FAIRNESS.md).

Download LFW (Labeled Faces in the Wild). The all-pairs figure below was
measured on the [Kaggle
`jessicali9530/lfw-dataset`](https://www.kaggle.com/datasets/jessicali9530/lfw-dataset),
whose images are the deep-funneled alignment; any copy with the standard
`Person_Name_NNNN.jpg` filenames runs. No committed run compares copies for
this figure, and the deep-funneled copy scores differently from the original
images for the ViT PAD cue ([the dim-room
record](../research/2026-10-21-vit-dim-room-cue-evaluation.md)), so a comparison
names its copy (as in the withdrawn [ADR-0022 amendment
2026-10-22](../architecture/adr/0022-npu-inference-under-per-model-certification.md#amendment-2026-10-22-certification-corpora-and-decisions-at-full-extent)).
Then run the all-pairs benchmark against the bundled recognizer:

```sh
IRLUME_DEV=1 irlume irbench --impostor-only --dir <lfw-image-dir> \
  --det /usr/share/irlume/models/face_detection_yunet_2023mar.onnx \
  --model /usr/share/irlume/models/glintr100.onnx
```

On the full set (13,233 images, ~87M PAIRS) you get an all-pairs false-match
rate of **2.3×10⁻³ at threshold 0.50**. Read that as an UPPER BOUND, not an
impostor rate: the mode that produces it pairs every image with every other and
does not group by identity, so LFW's several-images-per-person means genuine
pairs are counted in the numerator too. A true impostor rate would be lower by
an amount this measurement does not establish. `irbench` now refuses
`--impostor-only --lfw` together for exactly this reason. Embedding all 13k images takes roughly an
hour on a CPU; `--max-images N` bounds it for a quick look, at the cost of a
noisier estimate. `FAIRNESS.md` has the full protocol and the per-group
FairFace table.

The impostor rate itself comes from the identity-grouped mode, on the copy
behind the threshold: the original, non-aligned images as packaged on
Hugging Face
([`marcelohaps/lfw`](https://huggingface.co/datasets/marcelohaps/lfw) at
`12a61458`, its `train/images` directory). `irbench --lfw --max-persons
999999` with that `--dir` and the same `--det` and `--model`, without
`--impostor-only`, separates genuine from impostor pairs and gives 2e-5 at
0.55 over 87,307,271 impostor pairs
([`lfw-aura.txt`](../recognition-results/data/lfw-aura.txt)).

## 6. The model-accuracy numbers · benchmarks/

**Claim:** the recognition, detection-cascade, and landmark figures in the
README, [`models/README.md`](../../models/README.md), the CHANGELOG, and the release
notes (LFW 99.03%, the IR-adapter overfit that justified its removal, the
cascade's 76.9% → 98.5% outdoor rescue, the 478-point mesh's 28% eye-NME gain).

The scripts that produced every one of these live in
[`../benchmarks/`](../../benchmarks/), and the raw result files are committed beside
them (`results-*.json` / `.log`); read them directly, or reproduce from scratch
on the public datasets (LFW, CBSR NIR, Oulu-CASIA NIR, Tufts Face); where each
copy was obtained is in [`../benchmarks/README.md`](../../benchmarks/README.md), and
it is not always the canonical page. Datasets,
exact protocols, the runtime, and the honest caveats (small outdoor sample;
InsightFace's non-commercial recognizer beats the permissive one irlume ships)
are all in [`../benchmarks/README.md`](../../benchmarks/README.md).

## 7. The release you downloaded is the one that was published · ~2 min

**Claim:** release packages match the maintainer's signed checksum manifest.
The release key is `F350 5339 8E3C 80FE 2089 1B82 C10B 8492 BD7F 30C6`,
committed at [`.github/release-signing-key.asc`](../../.github/release-signing-key.asc).
From a reviewed checkout, verify a directory containing all downloaded assets:

```bash
python3 scripts/verify-release-assets.py /path/to/downloaded-assets
```

This requires Python 3.11+, GnuPG, `dpkg-deb`, and `zstd` (also `rpm` with
`rpm2cpio` when an RPM is present). It verifies the signer, exact checksums,
coverage, package structure, and that no ELF binary or Arch `.BUILDINFO` embeds
a builder `/home/` path, without installing packages. Both Debian and Arch
packages are required; missing assets fail. Historical releases may need
`--require deb`, `--allow-no-metadata`, or `--allow-builder-paths`; those
exceptions are not used by the current release workflows.

The provenance workflow separately attests these verified digests as GitHub
artifact attestations. Every entry in `SHA256SUMS` is a subject: the `.deb`,
`.pkg.tar.zst` and any `irlume-selinux-*.rpm` packages plus the SBOM and VEX
documents. The workflow exports the signed bundle to the stable release asset
`multiple.intoto.jsonl`. Check each downloaded package (the command takes one
artifact at a time; replace `<version>` with the release's) with
[`gh attestation verify`](https://cli.github.com/manual/gh_attestation_verify),
which fetches the attestations from GitHub:

```bash
gh attestation verify irlume_<version>_amd64.deb --repo archledger/irlume
gh attestation verify irlume-<version>-1-x86_64.pkg.tar.zst --repo archledger/irlume
```

For offline verification, pass the downloaded bundle instead of querying the
attestation API (the certificate's repository identity is still checked
against `--repo`):

```bash
gh attestation verify irlume_<version>_amd64.deb \
  --bundle multiple.intoto.jsonl --repo archledger/irlume
```

Stricter identity checking is available through `--signer-workflow
archledger/irlume/.github/workflows/slsa-provenance.yml`, which pins the
signing workflow recorded in the attestation certificate, not just the
repository.

Releases up to and including v0.16.0 predate the migration: their
`multiple.intoto.jsonl` was produced by the slsa-github-generator, which
[slsa-verifier](https://github.com/slsa-framework/slsa-verifier) checks, not
`gh attestation`:

```bash
slsa-verifier verify-artifact irlume_*.deb irlume-*.pkg.tar.zst \
  --provenance-path multiple.intoto.jsonl \
  --source-uri github.com/archledger/irlume
```

If such a release published a SELinux RPM, include its actual filename in that
command too. Older releases still may have per-package provenance names:
v0.11.3 has
`irlume_0.11.3_amd64.deb.intoto.jsonl`, covering only the Debian package. Do
not infer Arch coverage from a successful Debian verification.

The packages are built outside CI. This attestation records the digests the
strict verifier confirmed; it does not prove a reproducible or isolated
package build. `.github/workflows/verify-release.yml` strictly checks version
releases, and `.github/workflows/slsa-provenance.yml` checks the same complete
signed inputs before attesting, attaches the bundle to the release and
confirms the uploaded bytes. Neither workflow treats an incomplete release as
verified. Follow [release finalization](../architecture/RELEASING.md).

---

**A note on effort.** Some of these reproductions are easy (1–3, 6, 7) and some take
real effort (4–5). The point is that every claim *can* be checked, against code
and data that are in this repo.
