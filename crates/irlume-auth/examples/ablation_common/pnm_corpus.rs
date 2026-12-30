// SPDX-License-Identifier: GPL-3.0-or-later
// Copyright the irlume contributors.

//! Shared PNM header/normalization and corpus discovery helpers for offline
//! audit examples. Uses the containing example's `Spectrum` and `FrameEntry`.

use std::path::{Path, PathBuf};

use super::{FrameEntry, Spectrum};

pub(super) fn read_pnm_header(data: &[u8], expected_magic: &str) -> Option<(u32, u32, u32, usize)> {
    let mut pos = 0usize;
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
                return None;
            }
            *slot = Some(String::from_utf8_lossy(&data[start..pos]).into_owned());
            break;
        }
    }
    if pos >= data.len() || !data[pos].is_ascii_whitespace() {
        return None;
    }
    pos += 1;

    if tokens[0].as_deref()? != expected_magic {
        return None;
    }
    let w: u32 = tokens[1].as_deref()?.parse().ok()?;
    let h: u32 = tokens[2].as_deref()?.parse().ok()?;
    let maxval: u32 = tokens[3].as_deref()?.parse().ok()?;
    if w == 0 || h == 0 || maxval == 0 || maxval > 255 {
        return None;
    }
    Some((w, h, maxval, pos))
}

pub(super) fn normalize_pnm_samples(samples: &[u8], maxval: u32) -> Result<Vec<u8>, String> {
    if maxval == 255 {
        return Ok(samples.to_vec());
    }
    if maxval == 0 || maxval > 255 {
        return Err(format!("unsupported PNM maxval {maxval}"));
    }
    let mut out = Vec::with_capacity(samples.len());
    for &b in samples {
        let v = u32::from(b);
        if v > maxval {
            return Err(format!("PNM sample {v} exceeds declared maxval {maxval}"));
        }
        let scaled = (v * 255 + maxval / 2) / maxval;
        out.push(scaled as u8);
    }
    Ok(out)
}

pub(super) fn infer_spectrum(path: &Path) -> Option<Spectrum> {
    let ext = path
        .extension()
        .and_then(|e| e.to_str())
        .map(|s| s.to_ascii_lowercase())?;
    if ext != "pgm" && ext != "ppm" {
        return None;
    }
    if let Some(parent_name) = path
        .parent()
        .and_then(|p| p.file_name())
        .and_then(|n| n.to_str())
    {
        let lower = parent_name.to_ascii_lowercase();
        if lower == "ir" || lower == "nir" {
            return Some(Spectrum::Nir);
        }
        if lower == "rgb" {
            return Some(Spectrum::Rgb);
        }
    }
    if ext == "pgm" {
        Some(Spectrum::Nir)
    } else {
        Some(Spectrum::Rgb)
    }
}

fn collect_frames_in_dir(dir: &Path, id: &str, out: &mut Vec<FrameEntry>) -> Result<(), String> {
    let rd = std::fs::read_dir(dir).map_err(|e| format!("{}: {e}", dir.display()))?;
    for entry in rd {
        let entry = entry.map_err(|e| format!("{}: {e}", dir.display()))?;
        let path = entry.path();
        if path.is_dir() {
            collect_frames_in_dir(&path, id, out)?;
        } else if let Some(spectrum) = infer_spectrum(&path) {
            out.push(FrameEntry {
                id: id.to_string(),
                spectrum,
                path,
            });
        }
    }
    Ok(())
}

pub(super) fn discover_corpus(
    root: &Path,
    max_per_id: Option<usize>,
) -> Result<Vec<FrameEntry>, String> {
    let mut id_dirs: Vec<PathBuf> = std::fs::read_dir(root)
        .map_err(|e| format!("{}: read_dir failed: {e}", root.display()))?
        .filter_map(|e| e.ok().map(|x| x.path()))
        .filter(|p| p.is_dir())
        .collect();
    id_dirs.sort();

    let mut entries = Vec::new();
    for id_dir in id_dirs {
        let Some(id_os) = id_dir.file_name() else {
            continue;
        };
        let id = id_os.to_string_lossy().into_owned();
        let mut per_id = Vec::new();
        collect_frames_in_dir(&id_dir, &id, &mut per_id)?;
        per_id.sort_by(|a, b| {
            a.spectrum
                .cmp(&b.spectrum)
                .then_with(|| a.path.cmp(&b.path))
        });
        if let Some(cap) = max_per_id {
            per_id.truncate(cap);
        }
        entries.extend(per_id);
    }
    if entries.is_empty() {
        return Err(format!(
            "{}: no .ppm or .pgm frames found under <root>/<id>/",
            root.display()
        ));
    }
    Ok(entries)
}

#[cfg(test)]
mod tests {
    use super::*;
    use std::sync::atomic::{AtomicU64, Ordering};

    static DIR_SEQ: AtomicU64 = AtomicU64::new(0);

    #[test]
    fn read_pnm_header_rejects_malformed_inputs() {
        assert_eq!(read_pnm_header(b"", "P5"), None);
        assert_eq!(read_pnm_header(b"P6\n2 2 255\n", "P5"), None);
        assert_eq!(read_pnm_header(b"P5\n0 2 255\n", "P5"), None);
        assert_eq!(read_pnm_header(b"P5\n2 2 256\n", "P5"), None);
        assert_eq!(read_pnm_header(b"P5\n2 2 255", "P5"), None);
        assert_eq!(
            read_pnm_header(b"P5\n# c\n3 4 127\n", "P5"),
            Some((3, 4, 127, 15))
        );
    }

    #[test]
    fn discover_corpus_orders_by_id_spectrum_path_and_truncates_per_id() {
        let seq = DIR_SEQ.fetch_add(1, Ordering::Relaxed);
        let root =
            std::env::temp_dir().join(format!("irlume_pnm_corpus_{}_{seq}", std::process::id()));
        let _ = std::fs::remove_dir_all(&root);
        let a_rgb = root.join("alice").join("rgb");
        let a_nir = root.join("alice").join("ir");
        let b_dir = root.join("bob");
        std::fs::create_dir_all(&a_rgb).expect("mkdir a_rgb");
        std::fs::create_dir_all(&a_nir).expect("mkdir a_nir");
        std::fs::create_dir_all(&b_dir).expect("mkdir b_dir");

        std::fs::write(a_nir.join("a.pgm"), b"P5\n1 1 255\n\x00").expect("write");
        std::fs::write(a_rgb.join("b.ppm"), b"P6\n1 1 255\n\x00\x00\x00").expect("write");
        std::fs::write(a_rgb.join("a.ppm"), b"P6\n1 1 255\n\x00\x00\x00").expect("write");
        std::fs::write(b_dir.join("ignore.txt"), b"x").expect("write");
        std::fs::write(b_dir.join("z.pgm"), b"P5\n1 1 255\n\x00").expect("write");

        let full = discover_corpus(&root, None).expect("discover full");
        let summary: Vec<(&str, Spectrum, &str)> = full
            .iter()
            .map(|e| {
                (
                    e.id.as_str(),
                    e.spectrum,
                    e.path.file_name().and_then(|n| n.to_str()).unwrap_or(""),
                )
            })
            .collect();
        assert_eq!(
            summary,
            vec![
                ("alice", Spectrum::Rgb, "a.ppm"),
                ("alice", Spectrum::Rgb, "b.ppm"),
                ("alice", Spectrum::Nir, "a.pgm"),
                ("bob", Spectrum::Nir, "z.pgm"),
            ]
        );

        let capped = discover_corpus(&root, Some(2)).expect("discover capped");
        assert_eq!(capped.len(), 3);
        assert_eq!(capped[0].id, "alice");
        assert_eq!(capped[1].id, "alice");
        assert_eq!(capped[2].id, "bob");

        let _ = std::fs::remove_dir_all(&root);
    }
}
