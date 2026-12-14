// SPDX-License-Identifier: GPL-2.0-or-later
// SPDX-FileCopyrightText: NARF contributors
// Linux kernel credits: see LICENSES.md.

//! `mount -t btrfs` option parsing (`fs/btrfs/super.c::btrfs_parse_param`).
//!
//! The options a distro fstab carries are accepted and recorded on the
//! volume ([`crate::volume::BtrfsVolume::mount_options`]), so the writer and
//! `show_options` can honour them. CachyOS's fstab, for example, passes
//! `subvol=/@,noatime,compress=zstd:1` and the live mount adds
//! `ssd,discard=async,space_cache=v2`.
//!
//! The rule for an option NARF does not implement:
//!
//! - It is **accepted** when it is a run-time policy that leaves the on-disk
//!   format readable by every btrfs. Examples are the compression choice for
//!   new writes, discard, ssd allocation hints, commit interval, autodefrag
//!   and the free-space-tree cache choice (NARF always maintains the free
//!   space tree that the superblock declares).
//! - It is **refused** when it would change the on-disk format or recovery
//!   semantics in a way NARF cannot honour, such as `nodatasum`,
//!   `nodatacow`, `rescue=`, `usebackuproot`, `clear_cache`, `device=`
//!   (multi-device assembly is automatic), `degraded`, `space_cache=v1` and
//!   unknown options.
//!
//! `noatime`/`relatime`/`ro`/`rw` are VFS or superblock flags. `mount(8)`
//! turns them into `MS_*` flags, but they may also arrive in the data
//! string from a kernel `rootflags=`, so they are accepted as no-ops here.
//!
//! Accepted is not the same as in force, and `show_options` must not claim
//! otherwise (#3610). `nobarrier`, `noflushoncommit`, `autodefrag` and
//! `skip_balance` are accepted for fstab compatibility but never rendered:
//! every commit pre-flushes and writes the primary superblock with FUA
//! (`write_all_supers`), so barriers and flush-on-commit are always in
//! force and their negations never are; there is no autodefrag engine; and
//! a paused balance is refused by the write gate rather than skipped.
//! `flushoncommit` *is* rendered, because that behaviour is the one every
//! commit already has.

use alloc::string::String;
use core::fmt::Write as _;

use narf_filesystem::FsError;

use crate::volume::Subvol;

/// Compression algorithm requested by `compress=` / `compress-force=`.
#[derive(Copy, Clone, Debug, PartialEq, Eq)]
pub enum CompressAlgo {
    Zlib,
    Lzo,
    Zstd,
}

/// A `compress=` / `compress-force=` request.
#[derive(Copy, Clone, Debug, PartialEq, Eq)]
pub struct Compression {
    pub algo: CompressAlgo,
    /// Explicit `:N` level; `None` is the algorithm default.
    pub level: Option<u8>,
    /// `compress-force=`: compress even incompressible-looking data.
    pub force: bool,
}

/// `discard` mode.
#[derive(Copy, Clone, Debug, Default, PartialEq, Eq)]
pub enum Discard {
    /// `nodiscard` or nothing.
    #[default]
    Off,
    /// `discard` / `discard=sync`.
    Sync,
    /// `discard=async`.
    Async,
}

/// Parsed `mount -t btrfs` data string.
#[derive(Clone, Debug, Default, PartialEq, Eq)]
pub struct MountOptions {
    pub subvol: Option<Subvol>,
    /// `ro` in the data string (a kernel `rootflags=ro`).
    pub read_only: bool,
    /// `None` = `compress=no` / not given: new data is written uncompressed.
    pub compress: Option<Compression>,
    /// `compress=` / `compress-force=` was given (even as `compress=no`),
    /// so a remount can tell an explicit clear from silence, which keeps
    /// the mounted choice (`btrfs_info_to_ctx`).
    pub compress_given: bool,
    /// `None` = not given: the device default applies (`discard=async` on
    /// non-rotational devices with discard support, off otherwise —
    /// [`crate::device_opts`]). `Some(Off)` is an explicit `nodiscard` and
    /// wins over the default, as do `Some(Sync)` and `Some(Async)`.
    pub discard: Option<Discard>,
    /// `ssd` / `nossd` / `ssd_spread`; `None` = auto-detect.
    pub ssd: Option<bool>,
    /// `space_cache=v2` was requested (the free-space tree).
    pub space_cache_v2: bool,
    /// `commit=N` seconds.
    pub commit_secs: Option<u32>,
    /// `autodefrag` (`Some(true)`) / `noautodefrag` (`Some(false)`);
    /// `None` = neither given. Recorded only so a remount's silence keeps
    /// the request: there is no autodefrag engine, so it is never rendered
    /// by `show_options` (see the module docs).
    pub autodefrag: Option<bool>,
    /// `flushoncommit` (`Some(true)`) / `noflushoncommit` (`Some(false)`);
    /// `None` = neither given. Every commit already flushes (see the
    /// module docs), so only the positive form is rendered.
    pub flush_on_commit: Option<bool>,
    /// `notreelog` (`Some(true)`): every `fsync` commits the transaction
    /// instead of writing a log tree. `treelog` is `Some(false)`; `None` =
    /// neither given, which leaves the filesystem's setting as it is.
    pub notreelog: Option<bool>,
    /// `fatal_errors=panic` (`Some(true)`) or `fatal_errors=bug`
    /// (`Some(false)`): panic instead of going read-only when a
    /// transaction aborts. `None` = not given, which leaves the
    /// filesystem's setting as it is.
    pub fatal_errors_panic: Option<bool>,
}

fn parse_compress(value: Option<&str>, force: bool) -> Result<Option<Compression>, FsError> {
    // `compress` alone is zlib, like Linux.
    let value = value.unwrap_or("zlib");
    let (name, level) = match value.split_once(':') {
        Some((name, level)) => {
            let level: u8 = level.parse().map_err(|_| FsError::InvalidData)?;
            (name, Some(level))
        }
        None => (value, None),
    };
    let algo = match name {
        "zlib" => CompressAlgo::Zlib,
        "lzo" => CompressAlgo::Lzo,
        "zstd" => CompressAlgo::Zstd,
        "no" | "none" if level.is_none() => return Ok(None),
        _ => return Err(FsError::InvalidData),
    };
    // Linux clamps out-of-range levels; refuse obviously bogus ones instead
    // of recording them.
    let max = match algo {
        CompressAlgo::Zlib => 9,
        CompressAlgo::Lzo => 1,
        CompressAlgo::Zstd => 15,
    };
    if level.is_some_and(|level| level > max) {
        return Err(FsError::InvalidData);
    }
    Ok(Some(Compression { algo, level, force }))
}

/// Parse a `mount -t btrfs` data string.
pub fn parse(options: &str) -> Result<MountOptions, FsError> {
    let mut out = MountOptions::default();
    for option in options.split(',').filter(|s| !s.is_empty()) {
        let (key, value) = match option.split_once('=') {
            Some((key, value)) => (key, Some(value)),
            None => (option, None),
        };
        match (key, value) {
            ("subvolid", Some(v)) => {
                out.subvol = Some(Subvol::Id(v.parse().map_err(|_| FsError::InvalidData)?));
            }
            ("subvol", Some(v)) => {
                // Leading/trailing slashes are harmless, but empty, dot, and
                // dotdot components make resolution ambiguous and are
                // rejected.
                let path = v.trim_matches('/');
                if path.is_empty()
                    || path
                        .split('/')
                        .any(|c| c.is_empty() || c == "." || c == "..")
                {
                    return Err(FsError::Unsupported);
                }
                out.subvol = Some(Subvol::Name(String::from(path)));
            }
            ("ro", None) => out.read_only = true,
            ("rw", None) => out.read_only = false,
            // VFS/superblock flags that may arrive through `rootflags=`.
            (
                "noatime" | "relatime" | "strictatime" | "nodiratime" | "lazytime" | "nolazytime"
                | "defaults",
                None,
            ) => {}
            // Linux btrfs has no `errors=` (that is ext4's); the fatal
            // error action is `fatal_errors=bug|panic`. Accepting the
            // ext4 spelling as a no-op silently dropped a requested
            // panic, so it falls through to the refusal below.
            ("fatal_errors", Some("panic")) => out.fatal_errors_panic = Some(true),
            ("fatal_errors", Some("bug")) => out.fatal_errors_panic = Some(false),
            ("compress", v) => {
                out.compress = parse_compress(v, false)?;
                out.compress_given = true;
            }
            ("compress-force", v) => {
                out.compress = parse_compress(v, true)?;
                out.compress_given = true;
            }
            ("discard", None | Some("sync")) => out.discard = Some(Discard::Sync),
            ("discard", Some("async")) => out.discard = Some(Discard::Async),
            ("nodiscard", None) => out.discard = Some(Discard::Off),
            ("ssd" | "ssd_spread", None) => out.ssd = Some(true),
            ("nossd" | "nossd_spread", None) => out.ssd = Some(false),
            ("space_cache", Some("v2")) => out.space_cache_v2 = true,
            ("commit", Some(v)) => {
                out.commit_secs = Some(v.parse().map_err(|_| FsError::InvalidData)?);
            }
            ("autodefrag", None) => out.autodefrag = Some(true),
            ("noautodefrag", None) => out.autodefrag = Some(false),
            ("flushoncommit", None) => out.flush_on_commit = Some(true),
            ("noflushoncommit", None) => out.flush_on_commit = Some(false),
            ("notreelog", None) => out.notreelog = Some(true),
            ("treelog", None) => out.notreelog = Some(false),
            // Pure run-time behaviour with no format impact. `nobarrier`
            // and `skip_balance` are accepted for fstab compatibility but
            // are not in force and are never rendered (module docs).
            (
                "barrier"
                | "nobarrier"
                | "acl"
                | "noacl"
                | "user_subvol_rm_allowed"
                | "enospc_debug"
                | "noenospc_debug"
                | "datacow"
                | "datasum"
                | "skip_balance",
                None,
            ) => {}
            ("thread_pool" | "max_inline" | "metadata_ratio" | "check_int_print_mask", Some(_)) => {
            }
            // Everything else either changes the on-disk format / recovery
            // semantics (nodatasum, nodatacow, space_cache=v1, clear_cache,
            // norecovery, rescue=, usebackuproot, degraded, device=,
            // fragment=, ...) or is unknown.
            _ => return Err(FsError::Unsupported),
        }
    }
    Ok(out)
}

impl MountOptions {
    /// Seed a remount's options from the mounted ones (Linux
    /// `btrfs_info_to_ctx`): an option the remount does not name keeps its
    /// mounted value instead of silently reverting in `show_options`
    /// while the filesystem keeps behaving as before (#3610: `commit=`
    /// vanished from the rendered options after a remount that did not
    /// name it, though the interval itself was retained). `subvol` and
    /// `read_only` are the caller's; `discard` is seeded in
    /// `BtrfsVolume::set_mount_options`, from the core's effective mode.
    pub fn inherit_from(&mut self, current: &MountOptions) {
        if !self.compress_given {
            self.compress = current.compress;
        }
        self.ssd = self.ssd.or(current.ssd);
        // `nospace_cache` is refused, so silence is the only way the
        // mounted request can be absent from a remount.
        self.space_cache_v2 |= current.space_cache_v2;
        self.commit_secs = self.commit_secs.or(current.commit_secs);
        self.autodefrag = self.autodefrag.or(current.autodefrag);
        self.flush_on_commit = self.flush_on_commit.or(current.flush_on_commit);
        self.notreelog = self.notreelog.or(current.notreelog);
        self.fatal_errors_panic = self.fatal_errors_panic.or(current.fatal_errors_panic);
    }

    /// Linux `btrfs_show_options` order for the options NARF records, as a
    /// `,`-prefixed list (without `subvolid=`/`subvol=`, which the volume
    /// appends from the mounted tree).
    pub fn render(&self) -> String {
        let mut out = String::new();
        if let Some(c) = self.compress {
            let name = match c.algo {
                CompressAlgo::Zlib => "zlib",
                CompressAlgo::Lzo => "lzo",
                CompressAlgo::Zstd => "zstd",
            };
            let key = if c.force {
                "compress-force"
            } else {
                "compress"
            };
            let _ = write!(out, ",{key}={name}");
            if let Some(level) = c.level {
                let _ = write!(out, ":{level}");
            }
        }
        match self.ssd {
            Some(true) => out.push_str(",ssd"),
            Some(false) => out.push_str(",nossd"),
            None => {}
        }
        match self.discard {
            None | Some(Discard::Off) => {}
            Some(Discard::Sync) => out.push_str(",discard"),
            Some(Discard::Async) => out.push_str(",discard=async"),
        }
        // The free-space tree is what NARF maintains whenever the superblock
        // declares it; record only the explicit request.
        if self.space_cache_v2 {
            out.push_str(",space_cache=v2");
        }
        if let Some(commit) = self.commit_secs {
            let _ = write!(out, ",commit={commit}");
        }
        // No `autodefrag`: accepted, but no engine runs it, so rendering
        // it would claim a behaviour that is not in force.
        if self.notreelog == Some(true) {
            out.push_str(",notreelog");
        }
        // Every commit flushes before its superblock, so the positive
        // form is in force whether or not it was asked for; the negative
        // form never is and is not rendered.
        if self.flush_on_commit == Some(true) {
            out.push_str(",flushoncommit");
        }
        if self.fatal_errors_panic == Some(true) {
            out.push_str(",fatal_errors=panic");
        }
        out
    }
}
