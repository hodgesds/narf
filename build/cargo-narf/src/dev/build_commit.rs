// SPDX-License-Identifier: GPL-2.0-or-later
// SPDX-FileCopyrightText: NARF contributors
// Related Linux source: scripts/setlocalversion.
// Linux kernel credits: see LICENSES.md.

//! The commit that the boot header names, patched into the linked kernel.
//!
//! `narf-frame` reserves the bytes (`NARF_BUILD_COMMIT` in
//! `frame/src/bare_main.rs`). Patching them after the link, instead of
//! compiling the commit in, keeps a new commit or a first edit from
//! recompiling `narf-frame`.
use anyhow::{bail, Context, Result};
use std::path::Path;
use std::process::{Command, Stdio};

use super::kaslr_knob::patch_symbol;

const SYMBOL: &str = "NARF_BUILD_COMMIT";
/// Bytes reserved for it in the kernel.
const LEN: usize = 24;

/// What to name: the `NARF_BUILD_COMMIT` variable, for a build without git,
/// else what `root`'s checkout says. `None` when neither knows.
pub fn commit(root: &Path) -> Result<Option<String>> {
    match std::env::var("NARF_BUILD_COMMIT") {
        Ok(set) if !set.is_empty() => {
            if set.len() > LEN || !set.bytes().all(|b| b.is_ascii_graphic()) {
                bail!("NARF_BUILD_COMMIT={set:?} is not at most {LEN} printable ASCII characters");
            }
            Ok(Some(set))
        }
        _ => Ok(from_git(root)),
    }
}

/// The first 12 digits of `HEAD`, with `setlocalversion`'s `-dirty` when a
/// tracked file differs from it. `None` without git, or when `root` is not
/// the top of a checkout: a release tarball unpacked inside another
/// repository must not name that repository's commit.
fn from_git(root: &Path) -> Option<String> {
    let git = |args: &[&str]| {
        let out = Command::new("git")
            .arg("--no-optional-locks")
            .args(args)
            .current_dir(root)
            .stderr(Stdio::null())
            .output()
            .ok()?;
        out.status
            .success()
            .then(|| String::from_utf8(out.stdout).ok())?
    };
    if !git(&["rev-parse", "--show-cdup"])?.trim().is_empty() {
        return None;
    }
    // Cut here, not with `--short`, whose length depends on how many
    // objects the clone has: the same commit must build the same kernel.
    let mut commit = git(&["rev-parse", "HEAD"])?.get(..12)?.to_string();
    if !git(&["status", "--porcelain", "--untracked-files=no"])?.is_empty() {
        commit.push_str("-dirty");
    }
    Some(commit)
}

/// Write `commit` into the image, NUL-padded; `None` writes all NULs, so an
/// image patched by an earlier build never keeps that build's commit.
pub fn set(elf: &Path, commit: Option<&str>) -> Result<()> {
    let commit = commit.unwrap_or("").as_bytes();
    let mut field = [0u8; LEN];
    field
        .get_mut(..commit.len())
        .context("commit longer than the bytes reserved for it")?
        .copy_from_slice(commit);
    patch_symbol(elf, SYMBOL, &field)
}
