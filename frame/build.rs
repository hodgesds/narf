// SPDX-License-Identifier: GPL-2.0-or-later
// SPDX-FileCopyrightText: NARF contributors
// Linux kernel credits: see LICENSES.md.

//! Relinks the kernel when a linker script under `build/linker/` changes.
//!
//! `.cargo/config.toml` and `cargo narf` pass the script as
//! `-C link-arg=-Tbuild/linker/<arch>.ld`. Cargo fingerprints rustflags as
//! text, not the files they name, so without this an edited script left the
//! previous link in place. Linux makes its link depend on the script the same way:
//! `vmlinux.unstripped` lists `$(KBUILD_LDS)` as a prerequisite
//! (scripts/Makefile.vmlinux, Linux ecd997b0189a).
//! The whole directory is watched, so a script for another architecture, or
//! one a script includes, also counts.

fn main() {
    println!("cargo:rerun-if-changed=build.rs");
    println!("cargo:rerun-if-changed=../build/linker");
}
