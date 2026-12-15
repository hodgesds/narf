// SPDX-License-Identifier: GPL-2.0-or-later
// SPDX-FileCopyrightText: NARF contributors
// Linux kernel credits: see LICENSES.md.

//! Relinks this binary when `testbin.ld` or `testbin-aarch64.ld` changes.
//!
//! The builder passes the script as `-C link-arg=-T<script>` in
//! `CARGO_ENCODED_RUSTFLAGS`. Cargo fingerprints rustflags as text, not the
//! files they name, so without this an edited script left the previous link
//! in place. Linux makes its link depend on the script the same way:
//! `vmlinux.unstripped` lists `$(KBUILD_LDS)` as a prerequisite
//! (scripts/Makefile.vmlinux, Linux ecd997b0189a).

fn main() {
    println!("cargo:rerun-if-changed=build.rs");
    println!("cargo:rerun-if-changed=testbin.ld");
    println!("cargo:rerun-if-changed=testbin-aarch64.ld");
}
