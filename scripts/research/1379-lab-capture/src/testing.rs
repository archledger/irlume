// SPDX-License-Identifier: GPL-3.0-or-later
// Copyright the irlume contributors.

#![cfg(test)]

//! Test support shared by every module's tests.

use std::fs::{self, DirBuilder};
use std::io;
use std::os::unix::fs::DirBuilderExt;
use std::path::{Path, PathBuf};
use std::process;
use std::sync::atomic::{AtomicU64, Ordering};
use std::sync::{Arc, Mutex};

/// The shared test timeline: one line per recorded event (`dev`, `wrk>`,
/// `wrk<`, `jrn`, `sup`), in the order the events happened.
pub type Timeline = Arc<Mutex<Vec<String>>>;

// Copied from 1379-stage-a/fixture/src/journal_tests.rs:17-51.

/// A private `0700` case directory under `std::env::temp_dir()`, removed
/// when the test that made it ends. Child processes get only its path, so
/// an interrupted child leaves it intact.
pub struct CaseDir(PathBuf);

impl CaseDir {
    /// The next free case directory under `std::env::temp_dir()`.
    pub fn new() -> Self {
        static NEXT: AtomicU64 = AtomicU64::new(0);
        create_case(&std::env::temp_dir(), &NEXT)
    }
}

impl std::ops::Deref for CaseDir {
    type Target = Path;

    fn deref(&self) -> &Path {
        &self.0
    }
}

impl Drop for CaseDir {
    fn drop(&mut self) {
        let _ = fs::remove_dir_all(&self.0);
    }
}

/// The next free case directory under `base`. A directory left by an earlier
/// process with the same PID is skipped, never reused or removed.
fn create_case(base: &Path, next: &AtomicU64) -> CaseDir {
    for _ in 0..1024 {
        let id = next.fetch_add(1, Ordering::Relaxed);
        let path = base.join(format!("book2-lab-{}-{id}", process::id()));
        match DirBuilder::new().mode(0o700).create(&path) {
            Ok(()) => return CaseDir(path),
            Err(error) if error.kind() == io::ErrorKind::AlreadyExists => continue,
            Err(error) => panic!("cannot create lab case {}: {error}", path.display()),
        }
    }
    panic!("no free lab case name under {}", base.display());
}

/// SplitMix64, the seeded generator behind the randomised tests.
pub struct SplitMix64(pub u64);

impl SplitMix64 {
    /// The next 64 pseudo-random bits.
    pub fn next_u64(&mut self) -> u64 {
        self.0 = self.0.wrapping_add(0x9E37_79B9_7F4A_7C15);
        let mut z = self.0;
        z = (z ^ (z >> 30)).wrapping_mul(0xBF58_476D_1CE4_E5B9);
        z = (z ^ (z >> 27)).wrapping_mul(0x94D0_49BB_1331_11EB);
        z ^ (z >> 31)
    }
}
