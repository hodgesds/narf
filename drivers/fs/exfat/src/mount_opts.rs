// SPDX-License-Identifier: GPL-2.0-or-later
// SPDX-FileCopyrightText: NARF contributors
// Linux kernel credits: see LICENSES.md.

//! `exfat_parse_param` (`fs/exfat/super.c`).
//!
//! Like FAT, exFAT stores no POSIX metadata, so the mount options are the
//! ownership and permission model: `exfat_fill_super` starts from the
//! mounting task's uid, gid and umask, and `exfat_make_mode` derives each
//! inode's mode. NARF refused any non-empty data string with
//! `Unsupported` (EOPNOTSUPP), so the `mount -t exfat -o uid=1000,gid=1000`
//! form every removable-media mounter uses failed, and the mounts that
//! worked reported root-owned 0666/0444 for the whole volume.
//!
//! Unknown parameters are EINVAL, as `vfs_parse_fs_param` reports them.
//!
//! Acted on beyond ownership: `time_offset=`, `discard` (freed clusters
//! are discarded), `errors=` (continue / panic / remount-ro on a critical
//! I/O error), `keep_last_dots` (trailing dots/spaces in new names),
//! `zero_size_dir` (directories report size 0), and `allow_utime=` (who
//! besides the owner may set times).
//!
//! LINUX-GAP: `iocharset=` (NARF decodes exFAT's UTF-16 names to UTF-8 with
//! no NLS table) and the deprecated `utf8`/`debug`/`namecase=`/`codepage=`
//! are accepted and not acted on — Linux accepts each, so refusing them
//! would break a legitimate mount line, and the machinery they steer (NLS
//! tables) does not exist here.

use narf_filesystem::fsopts::{self, Opt, OwnerOpts};
use narf_filesystem::FsError;

/// The parsed mount state a volume keeps (`exfat_sb_info::options`).
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub struct ExfatOpts {
    pub owners: OwnerOpts,
    /// `discard`: discard freed clusters to the device.
    pub discard: bool,
    /// `errors=`: critical-error policy.
    pub errors: ErrorsPolicy,
    /// `keep_last_dots`: allow trailing dots/spaces in created names.
    pub keep_last_dots: bool,
    /// `zero_size_dir`: directories report `st_size` 0.
    pub zero_size_dir: bool,
    /// `allow_utime=`: the permission bits that let those who do not own a
    /// file set its times (`exfat_allow_set_time`). Without the option they
    /// are those that `dmask` leaves.
    pub allow_utime: Option<u16>,
    /// `sys_tz` / `time_offset=`: minutes to ADD to an on-disk timestamp
    /// that carries no UTC offset of its own.
    pub tz_offset_min: i16,
}

impl ExfatOpts {
    /// Linux's pre-option state.
    pub fn defaults(uid: u32, gid: u32, umask: u16) -> Self {
        Self {
            owners: OwnerOpts::from_mount(uid, gid, umask),
            discard: false,
            errors: ErrorsPolicy::Continue,
            keep_last_dots: false,
            zero_size_dir: false,
            allow_utime: None,
            tz_offset_min: 0,
        }
    }

    /// [`Self::allow_utime`] as `__exfat_fill_super` leaves it.
    pub fn allow_utime(&self) -> u16 {
        self.allow_utime.unwrap_or(!self.owners.dmask) & 0o022
    }

    /// `exfat_make_mode(sbi, attr, 0777)`:
    ///
    /// ```text
    /// if ((attr & EXFAT_ATTR_READONLY) && !(attr & EXFAT_ATTR_SUBDIR))
    ///         mode &= ~0222;
    /// if (attr & EXFAT_ATTR_SUBDIR)
    ///         return (mode & ~sbi->options.fs_dmask) | S_IFDIR;
    /// return (mode & ~sbi->options.fs_fmask) | S_IFREG;
    /// ```
    ///
    /// Note the asymmetry with FAT: exFAT has no `rodir`, so READONLY never
    /// applies to a directory.
    pub fn make_mode(&self, read_only: bool, is_dir: bool) -> u16 {
        let base: u16 = if read_only && !is_dir {
            0o777 & !0o222
        } else {
            0o777
        };
        fsopts::masked(
            base,
            if is_dir {
                self.owners.dmask
            } else {
                self.owners.fmask
            },
        )
    }
}

const ERRORS: &[&str] = &["continue", "panic", "remount-ro"];

/// `errors=` (`exfat_sb_info::options.errors`).
#[derive(Clone, Copy, Debug, Default, PartialEq, Eq)]
pub enum ErrorsPolicy {
    #[default]
    Continue,
    Panic,
    RemountRo,
}

/// `exfat_parse_param` over the parameters the generic layer did not consume.
pub fn parse(options: &str, uid: u32, gid: u32, umask: u16) -> Result<ExfatOpts, FsError> {
    let mut opts = ExfatOpts::defaults(uid, gid, umask);
    for opt in fsopts::iter(options) {
        if fsopts::is_vfs_param(opt.key) {
            continue;
        }
        if opts.owners.take(opt)? {
            continue;
        }
        apply(&mut opts, opt)?;
    }
    Ok(opts)
}

fn apply(opts: &mut ExfatOpts, opt: Opt<'_>) -> Result<(), FsError> {
    match opt.key {
        // Acted on: the timestamps exFAT stores without a UTC offset.
        "time_offset" => {
            let minutes = fsopts::int_value(opt.value, 0)?;
            // `exfat_parse_param`: "Valid range: [-23:59, +23:59]".
            if !(-23 * 60 - 59..=23 * 60 + 59).contains(&minutes) {
                return Err(FsError::InvalidData);
            }
            opts.tz_offset_min = minutes as i16;
        }
        "sys_tz" => fsopts::flag_only(opt.value)?,
        "allow_utime" => {
            opts.allow_utime = Some((fsopts::uint_value(opt.value, 8)? & 0o022) as u16);
        }
        "iocharset" => fsopts::string_value(opt.value)?,
        "errors" => {
            fsopts::enum_value(opt.value, ERRORS)?;
            opts.errors = match opt.value {
                Some("panic") => ErrorsPolicy::Panic,
                Some("remount-ro") => ErrorsPolicy::RemountRo,
                _ => ErrorsPolicy::Continue,
            };
        }
        "discard" => {
            fsopts::flag_only(opt.value)?;
            opts.discard = true;
        }
        "nodiscard" => {
            fsopts::flag_only(opt.value)?;
            opts.discard = false;
        }
        "keep_last_dots" => {
            fsopts::flag_only(opt.value)?;
            opts.keep_last_dots = true;
        }
        "zero_size_dir" => {
            fsopts::flag_only(opt.value)?;
            opts.zero_size_dir = true;
        }
        "nozero_size_dir" => {
            fsopts::flag_only(opt.value)?;
            opts.zero_size_dir = false;
        }
        // Accepted, not modelled — see the module LINUX-GAP.
        "utf8" | "debug" => fsopts::flag_only(opt.value)?,
        "namecase" | "codepage" => {
            let _ = fsopts::uint_value(opt.value, 0)?;
        }
        _ => return Err(FsError::InvalidData),
    }
    Ok(())
}

// ── kernel tests ────────────────────────────────────────────────────

use narf_kernel_test::{kernel_test_in, TestResult};

/// The mount lines exFAT media arrive with parse, the ownership options
/// reach the mode, and `exfat_make_mode`'s directory asymmetry holds.
fn smoke_exfat_opts_match_linux() -> TestResult {
    for line in [
        "",
        "uid=1000,gid=1000,umask=022",
        "rw,uid=1000,gid=1000,fmask=0133,dmask=0022,iocharset=utf8",
        "errors=remount-ro,discard,keep_last_dots,time_offset=-480",
        "sys_tz,allow_utime=0020",
    ] {
        if parse(line, 0, 0, 0o022).is_err() {
            return TestResult::Fail("a mount line Linux accepts was refused");
        }
    }
    let opts = match parse("uid=1000,gid=100,fmask=0133,dmask=0022", 0, 0, 0) {
        Ok(o) => o,
        Err(_) => return TestResult::Fail("the ownership options did not parse"),
    };
    if opts.owners.uid != 1000 || opts.owners.gid != 100 {
        return TestResult::Fail("uid=/gid= did not reach the ownership state");
    }
    if opts.make_mode(false, false) != 0o644 || opts.make_mode(false, true) != 0o755 {
        return TestResult::Fail("fmask/dmask did not reach the mode");
    }
    if opts.make_mode(true, false) != 0o444 {
        return TestResult::Fail("READONLY should clear a file's write bits");
    }
    if opts.make_mode(true, true) != 0o755 {
        return TestResult::Fail("exFAT has no rodir: READONLY must not touch a directory");
    }
    // `exfat_fill_super`: by default those that may write to a directory.
    for (line, want) in [
        ("dmask=0022", 0),
        ("dmask=0002", 0o020),
        ("umask=0", 0o022),
        ("dmask=0,allow_utime=0002", 0o002),
        ("allow_utime=0777", 0o022),
    ] {
        if parse(line, 0, 0, 0o022).map(|opts| opts.allow_utime()) != Ok(want) {
            return TestResult::Fail("allow_utime= is not Linux's");
        }
    }
    for line in [
        "bogus",
        "uid=x",
        "umask",
        "umask=778",
        "discard=1",
        "errors=explode",
        "time_offset=1440",
        "iocharset",
    ] {
        match parse(line, 0, 0, 0o022) {
            Err(FsError::InvalidData) => {}
            _ => return TestResult::Fail("an exFAT parameter Linux refuses was accepted"),
        }
    }
    TestResult::Pass
}
kernel_test_in!("drivers/fs/exfat", smoke_exfat_opts_match_linux);
