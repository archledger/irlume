# Book 2 native backend: rung 2, Stage B readiness

The maintainer approved proceeding with the reviewed Stage B revision 4
on Archhost on 2026-12-04, after preparing the host for the offline
builds and disposable guest runs.

- Base: `7c6eefe86ae90a6deb77511eae52cddd4234f498`. The Book 2 lab files,
  design and Stage A plan match the reviewed baseline `8acebff2`.
- Reviewed plan SHA-256:
  `ea8fa515660ac054fdbc8cfe5b688faf7c217b9024fed4342144f38fac6aca91`.
  Independent review confirmed the three revision 3 blockers were addressed.
- Copy the prerequisites beneath an owner-only parent and retain the
  original master. The protected copy passed the Git object and revision
  checks for Linux and libcamera, the wheel and `bc` digest checks, and
  smoke tests for the rebuilt offline Meson environment and `bc`.
- Run B01 and B02 once per case. Run B03, the Stage A stream regressions,
  and the Stage B cases in two recorded rounds. Do not claim independent
  rounds until the verifier rejects reuse of a prior round's receipts
  (Stage A deferred item 58).
- Follow revision 4's proposed lab design. Keep `rgb-ctrl-unlisted` only
  if the development trace identifies its deterministic first streaming
  control write. Use enforcement, rather than record-all traces, to
  verify guard refusals.

The readiness check found 11.78 GiB of free scratch space and over
12 GiB of available memory, with no competing build or VM observed.
Recheck available space, memory and exclusivity before each full build.
Linux must be on the scratch filesystem for the build's hard-linked
checkout. Retain provenance and record the actual build and guest results
separately from these readiness checks.

Stage B covers only the synthetic front RGB path in the disposable lab.
Physical camera access, reporter testing, production activation, and
Stage C are outside this approval.

## Execution amendments and final proof

- **QEMU 11.1.4 pin and prerequisite parent:** Archhost ships QEMU 11.1.4 (not 11.1.3); the owner approved pinning `11.1.4` cleanly on `main` (`#1489`, `28548aed`) and moving/re-verifying the offline prerequisites beneath an owner-only parent (`O1`).
- **`CONFIG_AUDIT=y` decision:** Pinned `x86_64_defconfig` already enables `CONFIG_AUDIT=y` (required by SELinux); `--dev-audit` toggles `BOOK2_LAB_DEV_SECCOMP_LOG` in sandboxes only without a separate kernel fragment.
- **Amendment 1 (Task 8 development trace, +3 dev builds, 6 total):**
  - D1: Helper waits 6 s for its first frame and 3 s for each later frame (`ipu3-cio2.c:932-945` places the first queued buffer two slots past the read pointer at 1.05 s frames).
  - D2: Launcher parameter line uses `frames=16 deadline-ms=30000`.
  - D3: Supervisor resets changed granted front links back to the contract between `rgb-twice` launches and rechecks both graphs.
  - D4: Kept `rgb-ctrl-unlisted` (`R1`) and listed the deterministic initial `0x980911=0` and `0x9e0903=0` start writes whose driver records clamp to `1`.
  - D5: `book2-lab.patch` skips already-disabled pipe links in `configure()` link reset; immutable output link unchanged-flags enable (`0x3`) judged by end state.
  - D6: Stage map notes allocator export occurs on `ipu3-imgu_1_output` (main NV12 output), not viewfinder.
- **Amendment 2 (Task 10 Build 5, +2 dev builds, 8 total; Build 7 kill-mode passed, Build 8 unspent):**
  - D7: `book2-lab.patch` cancels remaining `queuedRequests_` on a failed `stopDevice()` after a latched `VIDIOC_STREAMOFF`, avoiding `ASSERT(data->queuedRequests_.empty())` `SIGABRT` on `rgb-ctrl-unlisted`.
- **Read-only media descriptor probe (`ro-media-link`):** Observed `RO_LINK rdwr_errno=13 ro_open=ok guard_admit=0 ioctl_rc=0 guard_latch=none link_enabled=1`, `GUARD none`, `WORKER_EXITED 0`, `1 worker link ov5693_2-0036:0 ipu3-csi2_0:0 0x1` (lab fact only, no product claim).
- **Final proof (`74c2f685362edd67eef6f03d8cbbb01491b33605`):** Fresh full evidence build (`-DBOOK2_LAB_EVIDENCE`, kill-mode sandboxes), 5 B01/B02 runs (1 round) + 63 cases across two recorded rounds (`126` receipts, `131` proof runs, zero reruns, zero kernel warnings/KASAN/lockdep, without claiming round independence per `O2`/item 58) + `ro-media-link`, archived at `artifacts/irlume/2026-12-04-1379-rung2-stage-b/final/`.
- **Second proof after review fixes (`5412e813f4d6d5dfbc01aeeba80893529aeb2012`):** Fresh full evidence build (`-DBOOK2_LAB_EVIDENCE`, kill-mode sandboxes; `boot_kernel` 290 s, `kernel` 357 s, stock libcamera 34 s, lab libcamera 38 s), 5 B01/B02 runs (1 round) + 63 cases across two recorded rounds (`126` receipts, `131` proof runs, zero reruns, zero kernel warnings/KASAN/lockdep, without claiming round independence per `O2`/item 58) + `ro-media-link`, archived at `artifacts/irlume/2026-12-04-1379-rung2-stage-b/final-r2/` (retaining `final/` untouched).
- **Third proof after second review wave (`df7109dfae4fb2cdae3cdf11bd8ae08832c6ec76`):** Fresh full evidence build (`-DBOOK2_LAB_EVIDENCE`, kill-mode sandboxes; `boot_kernel` 256 s, `kernel` 325 s, stock libcamera 29 s, lab libcamera 33 s), 5 B01/B02 runs (1 round) + 63 cases across two recorded rounds (`126` receipts, `131` proof runs, zero reruns, zero kernel warnings/KASAN/lockdep, without claiming round independence per `O2`/item 58) + `ro-media-link`, archived at `artifacts/irlume/2026-12-04-1379-rung2-stage-b/final-r3/` (retaining `final/` and `final-r2/` untouched).
- **Fourth proof after third review wave (`cdbcdf587ce5f8f84f567e1966bc0d10788d36ac`):** Fresh full evidence build (`-DBOOK2_LAB_EVIDENCE`, kill-mode sandboxes; `boot_kernel` 256 s, `kernel` 325 s, stock libcamera 30 s, lab libcamera 32 s), 5 B01/B02 runs (1 round) + 63 cases across two recorded rounds (`126` receipts, `131` proof runs, zero reruns, zero kernel warnings/KASAN/lockdep, without claiming round independence per `O2`/item 58) + `ro-media-link`, archived at `artifacts/irlume/2026-12-04-1379-rung2-stage-b/final-r4/` (retaining `final/`, `final-r2/`, and `final-r3/` untouched).
- **Fifth proof after fourth review wave (`d82351e3813fb79098b8037f88f987004cbf9347`):** Fresh full evidence build (`-DBOOK2_LAB_EVIDENCE`, kill-mode sandboxes; `boot_kernel` 255 s, `kernel` 325 s, stock libcamera 29 s, lab libcamera 33 s), 5 B01/B02 runs (1 round) + 63 cases across two recorded rounds (`126` receipts, `131` proof runs, zero reruns, zero kernel warnings/KASAN/lockdep, without claiming round independence per `O2`/item 58) + `ro-media-link`, archived at `artifacts/irlume/2026-12-04-1379-rung2-stage-b/final-r5/` (retaining `final/`, `final-r2/`, `final-r3/`, and `final-r4/` untouched).
