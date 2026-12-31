// SPDX-License-Identifier: GPL-3.0-or-later
// Copyright the irlume contributors.

//! Matching, template storage, and TPM-bound secret release.
//!
//! Decision rule (NIST SP 800-63B-4 aligned): grant only if the liveness gate
//! says Live AND the best cosine >= a FIXED threshold (0.55). At 0.55 the
//! FairFace within-group FMR is at or under 1e-4 for two of seven groups
//! (Indian 9.5e-5, White 6.8e-5) and 1.4e-4 to 4.2e-4 for the other five
//! (`docs/recognition-results/data/ff-*-aura.txt`); about 0.69 holds 1e-4 for
//! every group (docs/security/FAIRNESS.md). LFW grouped by identity gives 2e-5 at 0.55;
//! the mandatory password fallback bounds the residual. See the `RGB` threshold
//! constant below for the measured numbers. Threshold is NOT ported from
//! linhello (0.60): AuraFace's score scale differs; derive it from a
//! genuine/impostor ROC on real data.
//!
//! Storage: never store a raw recoverable face image. Store L2-normalized
//! embeddings (zeroized after use). The unlock SECRET (e.g. the login password
//! or a random release token) is SEALED IN THE TPM, gated by PCR policy, and
//! released only on a successful live+match, not the template itself.

pub mod account;
pub mod ae_control;
pub mod backend_enrollment;
pub mod biopolicy;
pub mod calib;
pub mod changepoint;
pub mod conformal;
pub mod crypto;
pub mod ek_cert;
pub mod envelope;
pub mod fusion;
pub mod keyring;
pub mod kwallet;
pub mod llr_fusion;
pub mod martingale;
pub mod multi_camera;
pub mod pad;
pub mod pcrsig;
pub mod policy;
pub mod psda;
#[cfg(any(test, feature = "ir-only-evaluation"))]
pub mod read_only;
pub mod recovery;
pub(crate) mod replacement;
pub mod storage;
pub mod storage_key;
pub mod template_key;
#[cfg(feature = "ablation-research")]
pub mod tier2_challenge;
pub mod tpm;
pub mod tpm_credential;
pub mod tpm_pcrlock;
pub mod tracking;

/// Fallible file-presence check using `symlink_metadata`, so dangling symlinks
/// and metadata errors (such as `EACCES` or `ENOTDIR`) are surfaced instead of
/// collapsed to `false`.
///
/// # Errors
/// Returns any `symlink_metadata` I/O error other than `NotFound`.
pub fn path_present(path: &std::path::Path) -> std::io::Result<bool> {
    match std::fs::symlink_metadata(path) {
        Ok(_) => Ok(true),
        Err(e) if e.kind() == std::io::ErrorKind::NotFound => Ok(false),
        Err(e) => Err(e),
    }
}

/// A per-process-unique `/tmp` path for a test that writes to a state dir. A
/// fixed path collides across users on a shared host: a CI run as one user
/// leaves the dir owned by them, so a later run as a different user gets EACCES
/// on remove/create (observed on a self-hosted runner box). The process id
/// makes each run's dir distinct; ENV_LOCK still serializes within a process.
#[cfg(test)]
pub(crate) fn test_tmp_dir(name: &str) -> String {
    use std::os::unix::fs::MetadataExt;
    use std::sync::OnceLock;

    // Identity = uid + boot id + pid + process start time (#325 review).
    // uid alone separates CI users; pid alone is not unique over time because
    // PIDs wrap at kernel.pid_max, and uid+pid still collides with a stale
    // directory left by an earlier run of the SAME user that reused the pid.
    // The boot id changes across reboots and the start time (field 22 of
    // /proc/self/stat, in clock ticks since boot) distinguishes two processes
    // that shared a pid within one boot, so a surviving directory can only
    // belong to a process that is still alive.
    static IDENTITY: OnceLock<String> = OnceLock::new();
    let identity = IDENTITY.get_or_init(|| {
        let uid = std::fs::metadata("/proc/self")
            .expect("stat /proc/self for the test temp-dir uid")
            .uid();
        let boot = std::fs::read_to_string("/proc/sys/kernel/random/boot_id")
            .expect("read /proc/sys/kernel/random/boot_id");
        let stat = std::fs::read_to_string("/proc/self/stat")
            .expect("read /proc/self/stat for the process start time");
        // Field 22 counting from 1, but comm (field 2) may contain spaces, so
        // parse after the closing paren rather than splitting the whole line.
        let after_comm = stat
            .rfind(')')
            .map(|i| &stat[i + 1..])
            .expect("/proc/self/stat has no comm field");
        let starttime = after_comm
            .split_whitespace()
            .nth(19)
            .expect("/proc/self/stat has no starttime field");
        format!(
            "u{uid}-b{}-p{}-t{starttime}",
            boot.trim().replace('-', "").get(..8).unwrap_or("00000000"),
            std::process::id(),
        )
    });
    format!("/tmp/irlume-test-{name}-{identity}")
}

/// RGB (visible-light) match threshold. Measured FAR on real faces: LFW grouped
/// by identity (13,233 images, 5,749 identities, 242,257 genuine and 87,307,271
/// impostor pairs, same pipeline as production) gives 3e-5 @ 0.50 and 2e-5 @
/// 0.55 (docs/recognition-results/data/lfw-aura.txt). The all-pairs rates,
/// 2.3e-3 @ 0.50 (docs/security/VERIFY.md section 5) and about 2.0e-3 @ 0.55 from the
/// counts above, include the genuine pairs among all 87,549,528: an upper
/// bound, not an impostor rate. Synthetic SFHQ, first 15,000 images,
/// 112,492,500 pairs: 4.71e-4 @ 0.50 and 1.43e-4 @ 0.55
/// (docs/recognition-results/data/sfhq-aura.txt); the 9.8e-5 @ 0.50 given here
/// before named no subset and could not be reproduced
/// (docs/recognition-results/2026-08-05-buffalo-l.md). **Set to 0.55** for
/// demographic headroom: on FairFace no group holds FMR≤1e-4 at 0.50 (White is
/// closest at 1.05e-4) and ~0.69 holds it for every group (docs/security/FAIRNESS.md);
/// at 0.55 two of seven groups do
/// (`docs/recognition-results/data/ff-*-aura.txt`). The change to 0.55 (commit
/// 11cf4a9e) judged from the live genuine floor that it adds no false-rejects;
/// both live-capture sessions of the 2026-08-05 record
/// (docs/recognition-results/2026-08-05-buffalo-l.md, "Instrument validation")
/// carried an AuraFace anchor run that landed on that floor, which clears 0.55.
/// Real-world FAR stays above Windows Hello's stated 1e-5 bar; the mandatory
/// password fallback bounds the residual.
/// Do NOT assume buffalo_l's 0.60; AuraFace scale differs.
pub const RGB_MATCH_THRESHOLD: f32 = 0.55;

/// IR-mode (dark) match threshold base, HIGHER than RGB because AuraFace-on-IR
/// is less discriminative. Benchmarked on the FULL CBSR NIR dataset (real
/// 850nm, 197 people, 3940 faces, 7.72M impostor pairs; the run of commit
/// d1c8cca7, whose output is not in the repository, while the committed
/// pairwise CBSR results use 6,000 pairs per arm):
/// genuine mean 0.855, impostor MAX 0.900 (genuine/impostor OVERLAP), EER
/// ≈0.8% @0.495. FAR/FRR: 0.55→ 1.3e-3/1.7%, 0.60→2.7e-4/3.0%, NIST FAR≤1e-4
/// only @0.635 (FRR 4.6%). This base now serves the DIM-LIGHT IR FALLBACK
/// (as base + [`IR_FALLBACK_MARGIN`], i.e. 0.60) and the calibration bench;
/// the PURE-DARK path uses the stricter [`IR_DARK_MATCH_THRESHOLD`]
/// (ADR-0016). Live genuine IR ~0.65 sits in the overlap zone, so raising
/// the live dark bar beyond 0.60 waits on the fleet dark-session
/// measurement.
pub const IR_MATCH_THRESHOLD: f32 = 0.55;

/// The PURE-DARK (IR-only) authentication threshold, SecureDark stage 2
/// (ADR-0016). Higher than [`IR_MATCH_THRESHOLD`] because a pure-dark grant
/// carries NO RGB evidence at all — no co-location, no RGB recognition, no
/// RGB PAD — so the IR cosine alone must clear a stricter statistical bar.
///
/// Evidence stack for 0.635 (stage 2's pre-written decision rule: raise to
/// 0.635 only if the live genuine 1st-percentile clears the effective bar by
/// >= 0.02 — satisfied with 10x margin):
/// - CBSR OR-arm of the sweep (best-of-N OR the raw centroid, 197 ids /
///   347,508 impostor decisions): 0.635 -> FAR 1.24e-4 / FRR 0.68% (0.60 ->
///   4.03e-4). Not a production decision: production forms no centroid
///   without a fitted IR calibration.
/// - Tufts cross-spectral sweep at shipped ridge lambda 0.5: best-of-N FAR
///   6.10e-5 (k=3) / 6.60e-5 (k=5) at flat 0.635. These separate-arm rates
///   do not measure the full scaled production decision; the former ~4.9e-5
///   attribution is corrected in ADR-0016's 2026-10-22 amendment.
/// - LIVE dark session (2026-08-23, minihost NexiGo, true dark, 30 auths,
///   `docs/research/2026-08-22-securedark-v1.md`): genuine best-cosine min
///   0.884 (n=23 grants) vs the 0.635-scaled bar 0.685 — margin 0.199.
///   FLIR p_fake <= 0.005 throughout; rgb_frame_mean = 0 (true dark).
///
/// What this threshold does NOT do: stop the life-size print species. ADR-0002
/// measured the vinyl banner of the enrolled user at IR cosine 0.650 — above
/// 0.635 — so prints are FLIR PAD + IR physics + per-user center/edge floor's
/// job, never the threshold's. (0.650 also brackets the practical ceiling:
/// the next rung would start denying the measured print while buying little.)
///
/// History: the old pure-dark bar was a consistency inversion — the DIM-LIGHT
/// fallback (which at least SAW an RGB face) demanded base+0.05=0.60 while
/// pure dark granted at 0.55. Stage 1 aligned both at 0.60; stage 2 raises
/// the pure-dark bar to the live-measured 0.635 while the dim-light fallback
/// (RGB-verified, more evidence) stays at its 0.60-effective bar.
pub const IR_DARK_MATCH_THRESHOLD: f32 = 0.635;

/// Match threshold for ADAPTED IR embeddings (when an IR adapter is loaded).
/// No adapter ships by default (retired 2026-07-15, ADR-0004: its training data
/// was research-only, and it worsened unseen identities); the default IR path is
/// raw AuraFace plus per-enrollment calibration. This threshold applies only when
/// a user supplies their own 512→512 adapter via `--adapter` / `IRLUME_IR_ADAPTER`.
/// 0.40 corresponds to FAR ~1e-4 on the CBSR+Oulu academic distribution (FAR≈1e-3
/// at 0.354, FAR≈1e-4 at 0.410) and MUST be re-validated on the live camera at
/// re-enroll, since a different adapter is a different cosine space.
pub const IR_ADAPTED_MATCH_THRESHOLD: f32 = 0.40;

/// Extra margin added to the IR threshold when IR is used as a DIM-LIGHT FALLBACK
/// after the RGB match already missed (Secure tier). The fallback grants a second
/// chance via the IR-emitter-lit face when ambient light is too low for RGB
/// recognition, but a second modality adds false-accept risk, so demand a
/// clearer IR match than the pure-dark path. Cross-spectral adaptive-fusion knob;
/// re-tune against live genuine IR-fallback margins.
pub const IR_FALLBACK_MARGIN: f32 = 0.05;

/// Cross-spectral IR-to-RGB match threshold base for LIT (dim-light fallback)
/// evaluation under isometric `SO(d)` calibration (ADR-0004, 2026-12-27
/// amendment).
///
/// Gate 1 Oulu-CASIA empirical measurements yielded `0 / 421,044` false accepts
/// at `0.635` with `MAX_SECONDARY_ANGLE_RAD = pi / 4` (above the
/// `IR_MATCH_THRESHOLD + IR_FALLBACK_MARGIN = 0.60` floor).
pub const LIT_CROSS_SPECTRAL_BASE: f32 = 0.635;

/// Cross-spectral IR-to-RGB match threshold base for DARK (IR-only)
/// evaluation under isometric `SO(d)` calibration (ADR-0004, 2026-12-27
/// amendment).
///
/// Strictly higher than both [`LIT_CROSS_SPECTRAL_BASE`] and
/// [`IR_DARK_MATCH_THRESHOLD`], while staying capped at `<= 0.75` under
/// [`scaled_threshold`]. Gate 1 Oulu-CASIA empirical measurements recorded
/// `0 / 421,044` false accepts already at `0.635` with
/// `MAX_SECONDARY_ANGLE_RAD = pi / 4`.
pub const DARK_CROSS_SPECTRAL_BASE: f32 = 0.650;

/// Threshold scaling per doubling of the template count. Matching takes the
/// MAX cosine over a profile's N templates, which inflates the false-accept rate
/// roughly linearly in N (union bound: P(any of N exceeds) ≈ N·p). Windows Hello
/// raises its threshold as more *users* enroll for the same reason; irlume is
/// 1:1 (PAM supplies the claimed user), so the equivalent compensation scales
/// with the number of *templates compared against*. Calibration (LFW): ~+0.05
/// cosine halves the impostor tail, so full compensation would be 0.05·log2(N),
/// but that approaches the genuine floor (~0.71) and would add false-rejects, so
/// this PARTIAL step (0.015·log2(N)) gently raises the bar while preserving the
/// accept margin. A heuristic; tune with a per-N impostor ROC.
pub const TEMPLATE_SCALE_STEP: f32 = 0.015;
/// Max upward adjustment (cosine), a safety cap kept well below the genuine
/// floor so scaling can never lock out a legitimate user.
pub const TEMPLATE_SCALE_MAX_BUMP: f32 = 0.10;

/// Effective match threshold for a profile holding `n_templates`, raised from
/// `base` to hold the false-accept rate roughly constant as templates accumulate
/// (max-over-N inflates FAR ~linearly). Monotonic in `n_templates`, capped at
/// `base + TEMPLATE_SCALE_MAX_BUMP`. `n_templates ≤ 1` returns `base` unchanged.
pub fn scaled_threshold(base: f32, n_templates: usize) -> f32 {
    if n_templates <= 1 {
        return base;
    }
    let bump = (TEMPLATE_SCALE_STEP * (n_templates as f32).log2()).min(TEMPLATE_SCALE_MAX_BUMP);
    base + bump
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn threshold_scales_monotonically_and_caps() {
        // One template (or none): unchanged.
        assert_eq!(scaled_threshold(0.55, 1), 0.55);
        assert_eq!(scaled_threshold(0.55, 0), 0.55);
        // Rises with template count.
        let t2 = scaled_threshold(0.55, 2);
        let t5 = scaled_threshold(0.55, 5);
        let t10 = scaled_threshold(0.55, 10);
        assert!(t2 > 0.55 && t5 > t2 && t10 > t5, "{t2} {t5} {t10}");
        // Stays below the genuine floor (~0.71) for realistic counts.
        assert!(t10 < 0.65, "10-template thr {t10} too high");
        // Capped: even an absurd count can't exceed base + MAX_BUMP.
        assert!(scaled_threshold(0.55, 100_000) <= 0.55 + TEMPLATE_SCALE_MAX_BUMP + 1e-6);
    }

    #[test]
    #[expect(
        clippy::assertions_on_constants,
        reason = "pin cross-spectral threshold ordering invariants"
    )]
    fn cross_spectral_threshold_bases_satisfy_security_ordering() {
        assert_eq!(LIT_CROSS_SPECTRAL_BASE, 0.635);
        assert_eq!(DARK_CROSS_SPECTRAL_BASE, 0.650);
        assert!(LIT_CROSS_SPECTRAL_BASE >= IR_MATCH_THRESHOLD + IR_FALLBACK_MARGIN);
        assert!(DARK_CROSS_SPECTRAL_BASE > LIT_CROSS_SPECTRAL_BASE);
        assert!(DARK_CROSS_SPECTRAL_BASE > IR_DARK_MATCH_THRESHOLD);
        assert!(scaled_threshold(DARK_CROSS_SPECTRAL_BASE, 100_000) <= 0.75 + 1e-6);
    }
}

/// One crate-wide lock for tests that mutate process-global environment
/// variables (IRLUME_KEYRING_DIR, IRLUME_TEMPLATE_KEY_DIR, ...): env is shared
/// across the whole test binary, so per-module locks cannot stop cross-module
/// races when the parallel runner interleaves them.
#[cfg(test)]
pub(crate) mod testenv {
    pub(crate) static ENV_LOCK: std::sync::Mutex<()> = std::sync::Mutex::new(());

    /// Points `IRLUME_TCTI` at a device that does not exist until dropped, so
    /// a test whose path wrongly reaches a TPM call fails there instead of
    /// opening the host TPM. Take [`ENV_LOCK`] first.
    pub(crate) struct NoTpm(Option<std::ffi::OsString>);

    impl NoTpm {
        pub(crate) fn set() -> Self {
            let previous = std::env::var_os("IRLUME_TCTI");
            std::env::set_var("IRLUME_TCTI", "device:/nonexistent/irlume-test-tpm");
            Self(previous)
        }
    }

    impl Drop for NoTpm {
        fn drop(&mut self) {
            match self.0.take() {
                Some(previous) => std::env::set_var("IRLUME_TCTI", previous),
                None => std::env::remove_var("IRLUME_TCTI"),
            }
        }
    }

    /// Points `IRLUME_STATE_DIR` at a fresh directory until dropped. The pending
    /// account-wide removal marker is read under the state root on every lock,
    /// load and store check, and the LiteRT key directory is scanned under it,
    /// so a test that leaves the root unset reads the installed system's: that
    /// fails closed wherever the directory exists (seen on a developer host).
    /// Take [`ENV_LOCK`] first.
    pub(crate) struct StateRoot(String, Option<std::ffi::OsString>);

    impl StateRoot {
        pub(crate) fn set(tag: &str) -> Self {
            let dir = crate::test_tmp_dir(&format!("{tag}-state-root"));
            let _ = std::fs::remove_dir_all(&dir);
            std::fs::create_dir_all(&dir).expect("create the state root");
            let previous = std::env::var_os("IRLUME_STATE_DIR");
            std::env::set_var("IRLUME_STATE_DIR", &dir);
            Self(dir, previous)
        }
    }

    impl Drop for StateRoot {
        fn drop(&mut self) {
            match self.1.take() {
                Some(previous) => std::env::set_var("IRLUME_STATE_DIR", previous),
                None => std::env::remove_var("IRLUME_STATE_DIR"),
            }
            let _ = std::fs::remove_dir_all(&self.0);
        }
    }

    /// Holds a directory at mode 0300 (write and search, no read) and sets it
    /// to 0700 when dropped. Declare it after the guard that removes the
    /// directory, so it drops first. The probe fails the test where read
    /// permission does not bind (root, CAP_DAC_OVERRIDE, CAP_DAC_READ_SEARCH)
    /// and the directory still opens.
    pub(crate) struct WithoutReadPermission<'a>(&'a std::path::Path);

    impl<'a> WithoutReadPermission<'a> {
        pub(crate) fn set(dir: &'a std::path::Path) -> Self {
            use std::os::unix::fs::PermissionsExt;
            std::fs::set_permissions(dir, std::fs::Permissions::from_mode(0o300))
                .expect("chmod 0300");
            let unreadable = Self(dir);
            if std::fs::File::open(dir).is_ok() {
                panic!(
                    "this process opens a directory without read permission (root, \
                     CAP_DAC_OVERRIDE or CAP_DAC_READ_SEARCH), so the directory sync step cannot \
                     be made to fail here: run the tests as an unprivileged user"
                );
            }
            unreadable
        }
    }

    impl Drop for WithoutReadPermission<'_> {
        fn drop(&mut self) {
            use std::os::unix::fs::PermissionsExt;
            let _ = std::fs::set_permissions(self.0, std::fs::Permissions::from_mode(0o700));
        }
    }
}
