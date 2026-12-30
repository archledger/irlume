// SPDX-License-Identifier: GPL-3.0-or-later
// Copyright the irlume contributors.

//! Shared numerical and chunked image-loading helpers for Phase 3 and Phase 4
//! offline ablation examples. Uses the containing example's `LoadedImage` and
//! `decode_bmp` so each harness keeps its own BMP decoder intact.

use std::fs;
use std::path::{Path, PathBuf};
use std::process::Command;

use super::{decode_bmp, LoadedImage};

pub(super) fn solve_spd_k(a: &[Vec<f64>], b: &[f64]) -> Option<Vec<f64>> {
    let k = b.len();
    if k == 0 || a.len() != k {
        return None;
    }
    let mut l = vec![vec![0.0_f64; k]; k];
    for i in 0..k {
        for j in 0..=i {
            let mut sum = a[i][j];
            for p in 0..j {
                sum -= l[i][p] * l[j][p];
            }
            if i == j {
                if !sum.is_finite() || sum <= 1e-12 {
                    return None;
                }
                l[i][j] = sum.sqrt();
            } else {
                l[i][j] = sum / l[j][j];
            }
        }
    }
    let mut y = vec![0.0_f64; k];
    for i in 0..k {
        let mut sum = b[i];
        for (p, &yp) in y.iter().enumerate().take(i) {
            sum -= l[i][p] * yp;
        }
        y[i] = sum / l[i][i];
    }
    let mut x = vec![0.0_f64; k];
    for i in (0..k).rev() {
        let mut sum = y[i];
        for p in (i + 1)..k {
            sum -= l[p][i] * x[p];
        }
        x[i] = sum / l[i][i];
    }
    x.iter().all(|v| v.is_finite()).then_some(x)
}

fn parse_p6_at(data: &[u8], start_pos: usize) -> Result<(LoadedImage, usize), String> {
    let mut pos = start_pos;
    let mut tokens: [Option<String>; 4] = [None, None, None, None];
    for slot in &mut tokens {
        loop {
            while pos < data.len() && data[pos].is_ascii_whitespace() {
                pos += 1;
            }
            if pos < data.len() && data[pos] == b'#' {
                while pos < data.len() && data[pos] != b'\n' {
                    pos += 1;
                }
                continue;
            }
            let start = pos;
            while pos < data.len() && !data[pos].is_ascii_whitespace() {
                pos += 1;
            }
            if pos == start {
                return Err("truncated P6 header".to_string());
            }
            *slot = Some(String::from_utf8_lossy(&data[start..pos]).into_owned());
            break;
        }
    }
    if pos >= data.len() || !data[pos].is_ascii_whitespace() {
        return Err("missing whitespace after P6 maxval".to_string());
    }
    pos += 1;
    if tokens[0].as_deref() != Some("P6") {
        return Err("expected P6 magic".to_string());
    }
    let w: u32 = tokens[1]
        .as_deref()
        .ok_or("missing width")?
        .parse()
        .map_err(|e| format!("bad P6 width: {e}"))?;
    let h: u32 = tokens[2]
        .as_deref()
        .ok_or("missing height")?
        .parse()
        .map_err(|e| format!("bad P6 height: {e}"))?;
    let maxval: u32 = tokens[3]
        .as_deref()
        .ok_or("missing maxval")?
        .parse()
        .map_err(|e| format!("bad P6 maxval: {e}"))?;
    if w == 0 || h == 0 || maxval == 0 || maxval > 255 {
        return Err("invalid P6 dimensions or maxval".to_string());
    }
    let need = usize::try_from(w)
        .ok()
        .and_then(|wu| usize::try_from(h).ok().and_then(|hu| wu.checked_mul(hu)))
        .and_then(|px| px.checked_mul(3))
        .ok_or("P6 RGB overflow")?;
    let end = pos.checked_add(need).ok_or("P6 end overflow")?;
    if end > data.len() {
        return Err("truncated P6 payload".to_string());
    }
    Ok((
        LoadedImage {
            rgb: data[pos..end].to_vec(),
            width: w,
            height: h,
        },
        end,
    ))
}

pub(super) fn load_image_single(path: &Path) -> Result<LoadedImage, String> {
    let is_bmp = path
        .extension()
        .and_then(|e| e.to_str())
        .is_some_and(|s| s.eq_ignore_ascii_case("bmp"));
    if is_bmp {
        let bytes = fs::read(path).map_err(|e| format!("{}: {e}", path.display()))?;
        return decode_bmp(&bytes).map_err(|e| format!("{}: {e}", path.display()));
    }
    let out = Command::new("magick")
        .arg(path)
        .args(["-depth", "8", "-colorspace", "sRGB", "ppm:-"])
        .output()
        .map_err(|e| format!("failed to run magick on {}: {e}", path.display()))?;
    if !out.status.success() {
        return Err(format!(
            "magick failed on {}: {}",
            path.display(),
            String::from_utf8_lossy(&out.stderr).trim()
        ));
    }
    parse_p6_at(&out.stdout, 0)
        .map(|(img, _)| img)
        .map_err(|e| format!("{}: {e}", path.display()))
}

/// Decodes a batch of images efficiently: pure-Rust for `.bmp`, chunked single
/// `magick ... ppm:-` calls for JPEG/PNG with single-file fallback.
pub(super) fn load_images_chunked(
    paths: &[PathBuf],
    chunk_size: usize,
) -> Vec<Result<LoadedImage, String>> {
    let mut results: Vec<Option<Result<LoadedImage, String>>> =
        (0..paths.len()).map(|_| None).collect();
    let mut non_bmp: Vec<(usize, &PathBuf)> = Vec::new();

    for (idx, p) in paths.iter().enumerate() {
        let is_bmp = p
            .extension()
            .and_then(|e| e.to_str())
            .is_some_and(|s| s.eq_ignore_ascii_case("bmp"));
        if is_bmp {
            results[idx] = Some(load_image_single(p));
        } else {
            non_bmp.push((idx, p));
        }
    }

    let step = chunk_size.max(1);
    for chunk in non_bmp.chunks(step) {
        let mut cmd = Command::new("magick");
        for &(_, p) in chunk {
            cmd.arg(p);
        }
        cmd.args(["-depth", "8", "-colorspace", "sRGB", "ppm:-"]);
        let batch_ok = match cmd.output() {
            Ok(out) if out.status.success() => {
                let mut parsed = Vec::with_capacity(chunk.len());
                let mut pos = 0usize;
                let mut ok = true;
                for _ in 0..chunk.len() {
                    match parse_p6_at(&out.stdout, pos) {
                        Ok((img, next_pos)) => {
                            parsed.push(img);
                            pos = next_pos;
                        }
                        Err(_) => {
                            ok = false;
                            break;
                        }
                    }
                }
                if ok && parsed.len() == chunk.len() {
                    for ((idx, _), img) in chunk.iter().zip(parsed.into_iter()) {
                        results[*idx] = Some(Ok(img));
                    }
                    true
                } else {
                    false
                }
            }
            _ => false,
        };
        if !batch_ok {
            for &(idx, p) in chunk {
                results[idx] = Some(load_image_single(p));
            }
        }
    }

    results
        .into_iter()
        .map(|slot| slot.unwrap_or_else(|| Err("missing image decode slot".to_string())))
        .collect()
}
