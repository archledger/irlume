// SPDX-License-Identifier: GPL-3.0-or-later
// Copyright the irlume contributors.

fn main() {
    // Emit DF_1_NODELETE for the closed final-dispatch lifetime contract; the
    // linker flag alone does not prove dependency residency, exclusive
    // ownership or absence of handler reload.
    println!("cargo:rerun-if-changed=build.rs");
    println!("cargo:rustc-cdylib-link-arg=-Wl,-z,nodelete");
}
