// SPDX-License-Identifier: GPL-3.0-or-later
// Copyright the irlume contributors.

//! Dump RGB frames to disk as PPM, the color-side companion to `burst_dump`:
//! sun-blown, backlit, or BLC-settling RGB captures feed detection-floor,
//! AE-settling, and fusion analysis offline.
//!
//! Usage:
//!   cargo run --release -p irlume-camera --example rgb_burst_dump -- \
//!     [--single-stream] [--warmup <N>] [--blc <auto|boost|keep|zero>] \
//!     <out_dir> [rgb_dev] [frames]

use irlume_common::settings::RgbBlcPolicy;
use std::io::Write;
use std::process::ExitCode;

const DEFAULT_RGB_DEVICE: &str = "/dev/video0";
const DEFAULT_FRAMES: usize = 6;
const DEFAULT_DIAGNOSTIC_WARMUP: usize = 6;

#[derive(Debug, Clone, PartialEq, Eq)]
struct Args {
    out_dir: String,
    device: String,
    frames: usize,
    single_stream: bool,
    warmup: Option<usize>,
    blc: Option<RgbBlcPolicy>,
}

#[derive(Debug, Clone, Copy, PartialEq)]
struct CenterCropMetrics {
    luma: f32,
    contrast: f32,
    sharp: f32,
}

#[derive(Debug, Clone, PartialEq, Eq)]
enum ParseOutcome {
    Run(Args),
    Help,
}

fn usage() -> &'static str {
    "usage: rgb_burst_dump [--single-stream] [--warmup <N>] [--blc <auto|boost|keep|zero>] <out_dir> [rgb_dev] [frames]"
}

fn parse_args<I>(iter: I) -> Result<ParseOutcome, String>
where
    I: IntoIterator<Item = String>,
{
    let mut single_stream = false;
    let mut warmup: Option<usize> = None;
    let mut blc: Option<RgbBlcPolicy> = None;
    let mut positional: Vec<String> = Vec::new();
    let mut args = iter.into_iter();

    while let Some(arg) = args.next() {
        if arg == "--single-stream" {
            single_stream = true;
        } else if arg == "--warmup" {
            let raw = args
                .next()
                .ok_or_else(|| format!("missing value for --warmup\n{}", usage()))?;
            let n = raw
                .parse::<usize>()
                .map_err(|_| format!("invalid --warmup value '{raw}' (expected integer >= 0)"))?;
            warmup = Some(n);
        } else if let Some(raw) = arg.strip_prefix("--warmup=") {
            let n = raw
                .parse::<usize>()
                .map_err(|_| format!("invalid --warmup value '{raw}' (expected integer >= 0)"))?;
            warmup = Some(n);
        } else if arg == "--blc" {
            let raw = args
                .next()
                .ok_or_else(|| format!("missing value for --blc\n{}", usage()))?;
            let policy = RgbBlcPolicy::parse(&raw).ok_or_else(|| {
                format!("invalid --blc value '{raw}' (expected one of: auto, boost, keep, zero)")
            })?;
            blc = Some(policy);
        } else if let Some(raw) = arg.strip_prefix("--blc=") {
            let policy = RgbBlcPolicy::parse(raw).ok_or_else(|| {
                format!("invalid --blc value '{raw}' (expected one of: auto, boost, keep, zero)")
            })?;
            blc = Some(policy);
        } else if arg == "-h" || arg == "--help" {
            return Ok(ParseOutcome::Help);
        } else if arg.starts_with('-') {
            return Err(format!("unknown flag '{arg}'\n{}", usage()));
        } else {
            positional.push(arg);
        }
    }

    let out_dir = positional
        .first()
        .cloned()
        .ok_or_else(|| usage().to_owned())?;
    let device = positional
        .get(1)
        .cloned()
        .unwrap_or_else(|| DEFAULT_RGB_DEVICE.to_owned());
    let frames = match positional.get(2) {
        Some(raw) => raw
            .parse::<usize>()
            .map_err(|_| format!("invalid frame count '{raw}' (expected integer >= 0)"))?,
        None => DEFAULT_FRAMES,
    };
    if positional.len() > 3 {
        return Err(format!(
            "unexpected extra argument '{}'\n{}",
            positional[3],
            usage()
        ));
    }

    Ok(ParseOutcome::Run(Args {
        out_dir,
        device,
        frames,
        single_stream,
        warmup,
        blc,
    }))
}

#[inline]
fn bt601_luma(rgb: &[u8], w: usize, x: usize, y: usize) -> f32 {
    let off = (y * w + x) * 3;
    0.299 * f32::from(rgb[off]) + 0.587 * f32::from(rgb[off + 1]) + 0.114 * f32::from(rgb[off + 2])
}

/// Measure BT.601 luma mean, `p90 - p10` luma contrast, and 3x3 discrete
/// Laplacian variance (`4c - l - r - u - d`) over the centered 50% x 50% crop.
fn measure_center_crop(rgb: &[u8], width: u32, height: u32) -> Option<CenterCropMetrics> {
    let w = usize::try_from(width).ok()?;
    let h = usize::try_from(height).ok()?;
    let expected = w.checked_mul(h)?.checked_mul(3)?;
    if w == 0 || h == 0 || rgb.len() < expected {
        return None;
    }
    let (x0, x1) = if w >= 4 { (w / 4, w - w / 4) } else { (0, w) };
    let (y0, y1) = if h >= 4 { (h / 4, h - h / 4) } else { (0, h) };
    if x1 <= x0 || y1 <= y0 {
        return None;
    }

    let mut lumas = Vec::with_capacity((x1 - x0) * (y1 - y0));
    let mut sum = 0.0f64;
    for y in y0..y1 {
        for x in x0..x1 {
            let y_val = bt601_luma(rgb, w, x, y);
            lumas.push(y_val);
            sum += f64::from(y_val);
        }
    }
    let count = lumas.len();
    if count == 0 {
        return None;
    }
    let mean = (sum / count as f64) as f32;

    let last = count - 1;
    let p10_idx = last / 10;
    let p90_idx = (last / 10) * 9 + ((last % 10) * 9) / 10;
    let (_, p90, _) = lumas.select_nth_unstable_by(p90_idx, f32::total_cmp);
    let p90 = *p90;
    let (_, p10, _) = lumas[..=p90_idx].select_nth_unstable_by(p10_idx, f32::total_cmp);
    let contrast = (p90 - *p10).max(0.0);

    let sharp = if w >= 3 && h >= 3 {
        let lx0 = x0.max(1);
        let ly0 = y0.max(1);
        let lx1 = x1.min(w - 1);
        let ly1 = y1.min(h - 1);
        if lx1 > lx0 && ly1 > ly0 {
            let (mut l_sum, mut l_sum2, mut l_cnt) = (0.0f64, 0.0f64, 0u64);
            for y in ly0..ly1 {
                for x in lx0..lx1 {
                    let c = f64::from(bt601_luma(rgb, w, x, y));
                    let left = f64::from(bt601_luma(rgb, w, x - 1, y));
                    let right = f64::from(bt601_luma(rgb, w, x + 1, y));
                    let up = f64::from(bt601_luma(rgb, w, x, y - 1));
                    let down = f64::from(bt601_luma(rgb, w, x, y + 1));
                    let lap = 4.0 * c - left - right - up - down;
                    l_sum += lap;
                    l_sum2 += lap * lap;
                    l_cnt += 1;
                }
            }
            if l_cnt > 0 {
                let n = l_cnt as f64;
                let l_mean = l_sum / n;
                ((l_sum2 / n - l_mean * l_mean).max(0.0)) as f32
            } else {
                0.0
            }
        } else {
            0.0
        }
    } else {
        0.0
    };

    Some(CenterCropMetrics {
        luma: mean,
        contrast,
        sharp,
    })
}

fn fmt_opt_i64(val: Option<i64>) -> String {
    match val {
        Some(v) => v.to_string(),
        None => "n/a".to_owned(),
    }
}

fn write_ppm(path: &str, width: u32, height: u32, data: &[u8]) -> std::io::Result<()> {
    let mut ppm = std::fs::File::create(path)?;
    write!(ppm, "P6\n{width} {height}\n255\n")?;
    ppm.write_all(data)
}

fn run(args: &Args) -> Result<(), String> {
    std::fs::create_dir_all(&args.out_dir)
        .map_err(|err| format!("create out dir '{}': {err}", args.out_dir))?;

    let diagnostic_mode = args.single_stream || args.warmup.is_some() || args.blc.is_some();
    if args.single_stream {
        let policy = args
            .blc
            .unwrap_or_else(|| irlume_common::settings::effective_rgb_blc_policy(None));
        let warmup = args.warmup.unwrap_or(DEFAULT_DIAGNOSTIC_WARMUP);
        let cam = irlume_camera::RgbCamera::open(&args.device)
            .map_err(|err| format!("open '{}': {err}", args.device))?;
        let cap = cam
            .capture_diagnostic_single_stream(policy, warmup, args.frames)
            .map_err(|err| format!("single-stream capture: {err}"))?;
        let post_drop_blc = (cap.effective_blc_policy != RgbBlcPolicy::Keep)
            .then(|| cam.read_backlight_compensation())
            .flatten();
        println!(
            "single_stream: blc_policy={} requested_blc_policy={} warmup={} pre_streamon_blc={} post_streamon_blc={} post_drop_blc={} blc_mutated={} blc_restore={}",
            cap.effective_blc_policy.as_str(),
            policy.as_str(),
            warmup,
            fmt_opt_i64(cap.pre_streamon_blc),
            fmt_opt_i64(cap.post_streamon_blc),
            fmt_opt_i64(post_drop_blc),
            cap.blc_mutated,
            cap.blc_restore_outcome.as_str(),
        );
        for (i, f) in cap.frames.iter().enumerate() {
            let path = format!("{}/rgb{i:02}.ppm", args.out_dir);
            write_ppm(&path, f.width, f.height, &f.data)
                .map_err(|err| format!("write '{path}': {err}"))?;
            let metrics =
                measure_center_crop(&f.data, f.width, f.height).unwrap_or(CenterCropMetrics {
                    luma: 0.0,
                    contrast: 0.0,
                    sharp: 0.0,
                });
            println!(
                "rgb{i:02}: {}x{} frame_idx={} dt_ms={:.2} luma={:.2} contrast={:.2} sharp={:.2}",
                f.width,
                f.height,
                f.frame_idx,
                f.dt_ms,
                metrics.luma,
                metrics.contrast,
                metrics.sharp,
            );
        }
        return Ok(());
    }

    if diagnostic_mode {
        let policy = args
            .blc
            .unwrap_or_else(|| irlume_common::settings::effective_rgb_blc_policy(None));
        let warmup = args.warmup.unwrap_or(DEFAULT_DIAGNOSTIC_WARMUP);
        for i in 0..args.frames {
            let cam = irlume_camera::RgbCamera::open(&args.device)
                .map_err(|err| format!("open '{}': {err}", args.device))?;
            let cap = cam
                .capture_diagnostic_single_stream(policy, warmup, 1)
                .map_err(|err| format!("capture frame {i}: {err}"))?;
            let post_drop_blc = (cap.effective_blc_policy != RgbBlcPolicy::Keep)
                .then(|| cam.read_backlight_compensation())
                .flatten();
            if let Some(f) = cap.frames.first() {
                let path = format!("{}/rgb{i:02}.ppm", args.out_dir);
                write_ppm(&path, f.width, f.height, &f.data)
                    .map_err(|err| format!("write '{path}': {err}"))?;
                let metrics =
                    measure_center_crop(&f.data, f.width, f.height).unwrap_or(CenterCropMetrics {
                        luma: 0.0,
                        contrast: 0.0,
                        sharp: 0.0,
                    });
                println!(
                    "rgb{i:02}: {}x{} frame_idx={} dt_ms={:.2} luma={:.2} contrast={:.2} sharp={:.2} blc_policy={} pre_streamon_blc={} post_streamon_blc={} post_drop_blc={} blc_mutated={} blc_restore={}",
                    f.width,
                    f.height,
                    f.frame_idx,
                    f.dt_ms,
                    metrics.luma,
                    metrics.contrast,
                    metrics.sharp,
                    cap.effective_blc_policy.as_str(),
                    fmt_opt_i64(cap.pre_streamon_blc),
                    fmt_opt_i64(cap.post_streamon_blc),
                    fmt_opt_i64(post_drop_blc),
                    cap.blc_mutated,
                    cap.blc_restore_outcome.as_str(),
                );
            }
        }
        return Ok(());
    }

    // Legacy mode: preserve exact one-shot `capture_rgb` per frame behavior.
    let mut prev_at = std::time::Instant::now();
    for i in 0..args.frames {
        let f = irlume_camera::capture_rgb(&args.device)
            .map_err(|err| format!("capture frame {i}: {err}"))?;
        let now = std::time::Instant::now();
        let dt_ms = now.saturating_duration_since(prev_at).as_secs_f64() * 1000.0;
        prev_at = now;
        let path = format!("{}/rgb{i:02}.ppm", args.out_dir);
        write_ppm(&path, f.width, f.height, &f.data)
            .map_err(|err| format!("write '{path}': {err}"))?;
        let metrics =
            measure_center_crop(&f.data, f.width, f.height).unwrap_or(CenterCropMetrics {
                luma: 0.0,
                contrast: 0.0,
                sharp: 0.0,
            });
        println!(
            "rgb{i:02}: {}x{} frame_idx={} dt_ms={:.2} luma={:.2} contrast={:.2} sharp={:.2}",
            f.width, f.height, i, dt_ms, metrics.luma, metrics.contrast, metrics.sharp,
        );
    }
    Ok(())
}

fn main() -> ExitCode {
    let args = match parse_args(std::env::args().skip(1)) {
        Ok(ParseOutcome::Run(args)) => args,
        Ok(ParseOutcome::Help) => {
            println!("{}", usage());
            return ExitCode::SUCCESS;
        }
        Err(msg) => {
            eprintln!("{msg}");
            return ExitCode::from(2);
        }
    };
    if let Err(err) = run(&args) {
        eprintln!("rgb_burst_dump: {err}");
        return ExitCode::FAILURE;
    }
    ExitCode::SUCCESS
}

#[cfg(test)]
mod tests {
    use super::*;

    fn sv(items: &[&str]) -> Vec<String> {
        items.iter().map(|s| (*s).to_owned()).collect()
    }

    #[test]
    fn parse_args_preserves_legacy_positional_and_supports_phase_flags() {
        let legacy = parse_args(sv(&["/tmp/out", "/dev/video4", "12"])).unwrap();
        assert_eq!(
            legacy,
            ParseOutcome::Run(Args {
                out_dir: "/tmp/out".to_owned(),
                device: "/dev/video4".to_owned(),
                frames: 12,
                single_stream: false,
                warmup: None,
                blc: None,
            })
        );

        let phase1 = parse_args(sv(&[
            "--single-stream",
            "--warmup",
            "0",
            "--blc",
            "zero",
            "/tmp/out",
            "/dev/video0",
            "30",
        ]))
        .unwrap();
        assert_eq!(
            phase1,
            ParseOutcome::Run(Args {
                out_dir: "/tmp/out".to_owned(),
                device: "/dev/video0".to_owned(),
                frames: 30,
                single_stream: true,
                warmup: Some(0),
                blc: Some(RgbBlcPolicy::Zero),
            })
        );

        let ParseOutcome::Run(eq_form) = parse_args(sv(&[
            "/tmp/out",
            "--warmup=3",
            "--blc=keep",
            "--single-stream",
        ]))
        .unwrap() else {
            panic!("expected ParseOutcome::Run");
        };
        assert_eq!(eq_form.device, DEFAULT_RGB_DEVICE);
        assert_eq!(eq_form.frames, DEFAULT_FRAMES);
        assert_eq!(eq_form.warmup, Some(3));
        assert_eq!(eq_form.blc, Some(RgbBlcPolicy::Keep));
        assert!(eq_form.single_stream);

        assert_eq!(parse_args(sv(&["-h"])), Ok(ParseOutcome::Help));
        assert_eq!(parse_args(sv(&["--help"])), Ok(ParseOutcome::Help));
        assert_eq!(
            parse_args(sv(&["/tmp/out", "--help"])),
            Ok(ParseOutcome::Help)
        );
        assert!(parse_args(sv(&["--blc", "off", "/tmp/out"])).is_err());
        assert!(parse_args(sv(&["--warmup", "-1", "/tmp/out"])).is_err());
        assert!(parse_args(sv(&["--unknown", "/tmp/out"])).is_err());
    }

    #[test]
    fn measure_center_crop_computes_luma_contrast_and_laplacian_sharpness() {
        // Uniform gray 16x16 frame -> luma=100, contrast=0, sharp=0.
        let flat = vec![100u8; 16 * 16 * 3];
        let m_flat = measure_center_crop(&flat, 16, 16).unwrap();
        assert!((m_flat.luma - 100.0).abs() < 0.01);
        assert_eq!(m_flat.contrast, 0.0);
        assert_eq!(m_flat.sharp, 0.0);

        // Checkerboard inside center crop -> high contrast and positive Laplacian variance.
        let mut checker = vec![0u8; 16 * 16 * 3];
        for y in 0..16usize {
            for x in 0..16usize {
                let v = if (x + y) % 2 == 0 { 200u8 } else { 40u8 };
                let off = (y * 16 + x) * 3;
                checker[off] = v;
                checker[off + 1] = v;
                checker[off + 2] = v;
            }
        }
        let m_check = measure_center_crop(&checker, 16, 16).unwrap();
        assert!((m_check.luma - 120.0).abs() < 0.01);
        assert!((m_check.contrast - 160.0).abs() < 0.01);
        assert!(
            m_check.sharp > 1000.0,
            "expected high sharpness: {m_check:?}"
        );
    }
}
