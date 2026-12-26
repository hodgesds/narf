// SPDX-License-Identifier: GPL-2.0-or-later
// SPDX-FileCopyrightText: NARF contributors
// Linux kernel credits: see LICENSES.md.

//! Runs during the build, and hands a generated source file to the crate.

use std::{env, fs, path::Path};

fn main() {
    let out = env::var("OUT_DIR").expect("cargo sets OUT_DIR");
    let kernel = fs::read_to_string("/proc/sys/kernel/ostype").expect("read ostype");
    fs::write(
        Path::new(&out).join("built_on.rs"),
        format!("pub const BUILT_ON: &str = {:?};\n", kernel.trim()),
    )
    .expect("write built_on.rs");
    println!("cargo::rerun-if-changed=build.rs");
}
