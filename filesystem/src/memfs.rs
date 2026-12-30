// SPDX-License-Identifier: GPL-2.0-or-later
// SPDX-FileCopyrightText: NARF contributors
// Linux kernel credits: see LICENSES.md.

//! `MemFs` — an in-memory read/write filesystem with hierarchy.
//!
//! Stage-4 surface for exercising the mutable [`DirOps`] paths
//! (`unlink`, `create`, `mkdir`, `rmdir`, `rename`, `symlink`).
//! Designed for the `/tmp` mount in the validate harness — small
//! files, nested directories, no persistence. Concurrency: a single
//! `IrqSafeSpinLock` per directory keeps mutations atomic; the VFS RCU dentry
//! cache serves warmed pathname reads without taking that writer lock.
//!
//! Layout: each directory owns a `DirMap` — refcounted files, directories,
//! links, FIFOs, and special nodes by name, each holding the readdir offset
//! Linux's `simple_offset` would give it. `MemFile` carries a
//! sparse page map behind an IRQ-safe lock, so concurrent readers/writers see
//! a consistent logical length and contents without sparse truncates allocating
//! physical storage. `MemSymlink` stores its target as an immutable `String`
//! and exposes the bytes via `FileOps::read`; writes return
//! `ReadOnly`. `unlink` removes the entry from the parent map but
//! keeps the file's `Arc` alive for any outstanding fd holders —
//! the bytes go away when the last fd drops, matching POSIX
//! semantics. `rmdir` rejects non-empty directories (POSIX
//! EEXIST→`Busy`).

use alloc::boxed::Box;
use alloc::string::{String, ToString};
use alloc::sync::Arc;
use alloc::vec::Vec;
use core::any::Any;
use core::fmt;
use core::sync::atomic::{AtomicBool, AtomicI64, AtomicU32, AtomicU64, Ordering};

use crate::tcb_map::{list_locked, ArenaString, TcbMap};
use narf_lib::mutex::Mutex;
use narf_lib::sync::{IrqSafeSpinLock, IrqSafeSpinLockGuard, OnceLock};
use narf_lib::tcb_arena::{TcbArc, TcbBox, TcbVec, TcbWeak};
use narf_memory::address_space::UserPagePin;
use narf_memory::kmem::{KernelCharge, KernelItem};
use narf_memory::reclaim::PageWaits;
use narf_memory::shmem::{self, Away, ShmemError, ShmemFile, ShmemInfo, ShmemPage};
use narf_memory::PhysAddr;

use crate::posix_acl::{
    AclType, PosixAcl, XATTR_NAME_POSIX_ACL_ACCESS, XATTR_NAME_POSIX_ACL_DEFAULT,
};
use crate::{
    CacheStat, DirEntry, DirOps, FileAttr, FileOps, FileType, FsDqBlk, FsDqInfo, FsError, FsFuture,
    FsInstance, FsStat, InodeAttrs, Mode, NewDirAttrs, QuotaKind, Stat, WallNs, IIF_BGRACE,
    IIF_FLAGS, IIF_IGRACE, QIF_ALL, QIF_BLIMITS, QIF_BTIME, QIF_ILIMITS, QIF_INODES, QIF_ITIME,
    QIF_SPACE,
};

mod lock_order_tests;

const PAGE_SIZE: u64 = 4096;
const SECTORS_PER_PAGE: u64 = PAGE_SIZE / 512;

/// Linux `mm/shmem.c::BOGO_INODE_SIZE` — the notional bytes one tmpfs inode
/// costs. tmpfs does not budget inodes as a count: it budgets `free_ispace`
/// bytes, of which an inode takes 1024 and an extended attribute takes
/// `simple_xattr_space()`. `nr_inodes=N` is the count form of an
/// `N * BOGO_INODE_SIZE` byte budget.
const BOGO_INODE_SIZE: u64 = 1024;

/// Linux `SHMEM_QUOTA_MAX_SPC_LIMIT` / `SHMEM_QUOTA_MAX_INO_LIMIT`
/// (`include/linux/shmem_fs.h`) — both are 2^63-1.
const SHMEM_QUOTA_MAX_LIMIT: u64 = i64::MAX as u64;

/// Linux tmpfs mount configuration.
///
/// Limits use 4-KiB pages/inodes. `None` is Linux's explicit unlimited value
/// (`size=0`, `nr_blocks=0`, or `nr_inodes=0`). The ordinary default is half
/// of allocator-managed RAM, matching `shmem_default_max_blocks()` and
/// `shmem_default_max_inodes()` in Linux `mm/shmem.c`.
#[derive(Clone, Debug, PartialEq, Eq)]
pub struct TmpFsOptions {
    pub max_blocks: Option<u64>,
    pub max_inodes: Option<u64>,
    pub root_mode: u16,
    pub root_uid: u32,
    pub root_gid: u32,
    pub noswap: bool,
    pub inode64: bool,
    /// `usrquota` — enable per-user disk-quota accounting + enforcement.
    pub usrquota: bool,
    /// `grpquota` — enable per-group disk-quota accounting + enforcement.
    pub grpquota: bool,
    /// `{usr,grp}quota_{block,inode}_hardlimit=` — the hard limit every id
    /// starts with on this mount, before `setquota` overrides it. Block
    /// limits are BYTES (Linux `memparse`), inode limits are counts; 0 is
    /// Linux's "no default limit". Mirrors `struct shmem_quota_limits`.
    pub quota_limits: QuotaDefaults,
    /// `mpol=`: the memory policy that new files start with. `None` is
    /// `default`, the policy of the task that makes a page.
    pub mpol: Option<narf_memory::RangePolicy>,
}

/// Linux `struct shmem_quota_limits` — the per-mount default hard limits
/// handed to every newly seen quota id (`mm/shmem_quota.c::shmem_acquire_dquot`).
#[derive(Copy, Clone, Debug, Default, PartialEq, Eq)]
pub struct QuotaDefaults {
    pub usrquota_bhardlimit: u64,
    pub usrquota_ihardlimit: u64,
    pub grpquota_bhardlimit: u64,
    pub grpquota_ihardlimit: u64,
}

impl TmpFsOptions {
    pub fn defaults(total_pages: u64, uid: u32, gid: u32) -> Self {
        let half = total_pages / 2;
        Self {
            max_blocks: (half != 0).then_some(half),
            max_inodes: (half != 0).then_some(half),
            root_mode: 0o1777,
            root_uid: uid,
            root_gid: gid,
            noswap: false,
            inode64: true,
            usrquota: false,
            grpquota: false,
            quota_limits: QuotaDefaults::default(),
            mpol: None,
        }
    }

    /// Parse Linux's tmpfs mount options against an explicit RAM-page total.
    /// The explicit total keeps unit/kernel tests deterministic; mounted
    /// instances use NARF's live frame total through [`TmpFs::from_options`].
    pub fn parse(options: &str, total_pages: u64, uid: u32, gid: u32) -> Result<Self, FsError> {
        let mut parsed = Self::defaults(total_pages, uid, gid);
        apply_tmpfs_options(&mut parsed, options, total_pages)?;
        Ok(parsed)
    }
}

/// `mm/shmem.c::shmem_parse_one` for one `fsconfig(2)` parameter: whether
/// tmpfs knows `key` and accepts `value` for it. Linux parses each parameter
/// as it is set — `vfs_parse_fs_param` hands it to the filesystem's
/// `parse_param`, and an unknown key (`-ENOPARAM`) or a bad value is
/// reported by that very `fsconfig` call as -EINVAL — rather than when the
/// superblock is created.
pub fn tmpfs_parse_param(key: &str, value: Option<&str>) -> Result<(), FsError> {
    // A parameter is one key: the option-string separators cannot be part
    // of it, and no tmpfs value but a node list contains a comma.
    if key.is_empty()
        || key.contains([',', '='])
        || value.is_some_and(|v| !tmpfs_mpol::is_one_option(v))
    {
        return Err(FsError::InvalidData);
    }
    // Percent sizes are validated against a RAM total; which total does not
    // change whether the parameter parses.
    const PROBE_TOTAL_PAGES: u64 = 1 << 20;
    let mut scratch = TmpFsOptions::defaults(PROBE_TOTAL_PAGES, 0, 0);
    let option = match value {
        Some(value) => alloc::format!("{key}={value}"),
        None => alloc::string::String::from(key),
    };
    apply_tmpfs_options(&mut scratch, &option, PROBE_TOTAL_PAGES)
}

/// Linux ramfs accepts `mode=` and historically ignores every other mount
/// option. It has no block or inode limits and cannot be resized.
#[derive(Clone, Debug, PartialEq, Eq)]
pub struct RamFsOptions {
    pub root_mode: u16,
    pub root_uid: u32,
    pub root_gid: u32,
}

impl RamFsOptions {
    pub fn parse(options: &str, uid: u32, gid: u32) -> Result<Self, FsError> {
        let mut parsed = Self {
            root_mode: 0o755,
            root_uid: uid,
            root_gid: gid,
        };
        for raw in options.split(',').filter(|part| !part.is_empty()) {
            let (key, value) = raw.split_once('=').unwrap_or((raw, ""));
            if key == "mode" {
                parsed.root_mode = parse_octal_mode(value)?;
            }
            // Linux ramfs intentionally ignores unknown parameters for
            // compatibility with its historical tmpfs-fallback role.
        }
        Ok(parsed)
    }
}

/// Linux `fsparam_u32oct` + `shmem_parse_one`'s `Opt_mode`:
/// `kstrtouint(value, 8, ...)` then `result.uint_32 & 07777`. An
/// out-of-range mode is MASKED, not rejected — `mode=17777` mounts with
/// 07777 — so the only failure here is a value that is not octal or does
/// not fit a `u32`.
fn parse_octal_mode(value: &str) -> Result<u16, FsError> {
    // `kstrtouint` takes plain digits: no sign, no `0o`/`0x` prefix (base
    // is fixed at 8 by the parameter spec), and rejects an empty string.
    if value.is_empty() || !value.bytes().all(|b| b.is_ascii_digit()) {
        return Err(FsError::InvalidData);
    }
    let raw = u32::from_str_radix(value, 8).map_err(|_| FsError::InvalidData)?;
    Ok((raw & 0o7777) as u16)
}

/// Linux `memparse` (`lib/cmdline.c`): `simple_strtoull(ptr, &end, 0)`
/// followed by at most ONE `K`/`M`/`G`/`T`/`P`/`E` suffix in either case.
/// Base 0 is C's `strtoull` convention — `0x`/`0X` hex, a leading `0`
/// octal, decimal otherwise.
///
/// Returns the value AND the unconsumed remainder, because every shmem
/// caller ends with Linux's `if (*rest) goto bad_value` — and `size=`
/// additionally consumes a trailing `%`. Note what Linux does NOT do: it
/// never rejects a two-character suffix such as `kB` (the `B` is left in
/// `rest`, so the caller's `*rest` test fails the mount), and it does not
/// check the shifts for overflow. NARF keeps the first behaviour exactly
/// and diverges on the second by returning EINVAL rather than wrapping to
/// a nonsense limit.
fn memparse(value: &str) -> Result<(u64, &str), FsError> {
    let (digits, radix) = if let Some(hex) = value
        .strip_prefix("0x")
        .or_else(|| value.strip_prefix("0X"))
    {
        (hex, 16)
    } else if value.len() > 1 && value.starts_with('0') {
        (&value[1..], 8)
    } else {
        (value, 10)
    };
    let end = digits
        .find(|c: char| !c.is_digit(radix))
        .unwrap_or(digits.len());
    // `simple_strtoull` stops at the first non-digit and returns what it
    // has; with NO digits at all it returns 0 and consumes nothing. The
    // callers' `*rest` test then rejects the whole value, so treat an
    // empty digit run the same way rather than parsing "" as 0.
    if end == 0 {
        return Err(FsError::InvalidData);
    }
    let base = u64::from_str_radix(&digits[..end], radix).map_err(|_| FsError::InvalidData)?;
    let rest = &digits[end..];
    let power = match rest.as_bytes().first() {
        Some(b'k') | Some(b'K') => 1,
        Some(b'm') | Some(b'M') => 2,
        Some(b'g') | Some(b'G') => 3,
        Some(b't') | Some(b'T') => 4,
        Some(b'p') | Some(b'P') => 5,
        Some(b'e') | Some(b'E') => 6,
        _ => 0,
    };
    let mut scaled = base;
    for _ in 0..power {
        scaled = scaled.checked_mul(1024).ok_or(FsError::InvalidData)?;
    }
    Ok((scaled, if power == 0 { rest } else { &rest[1..] }))
}

/// `memparse` for an option that must consume its whole value — Linux's
/// `size = memparse(...); if (*rest) goto bad_value;`.
pub(crate) fn memparse_exact(value: &str) -> Result<u64, FsError> {
    let (parsed, rest) = memparse(value)?;
    rest.is_empty()
        .then_some(parsed)
        .ok_or(FsError::InvalidData)
}

/// Linux `Opt_size`: a byte count (optionally a percentage of RAM) rounded
/// UP to whole pages. The percentage arm reproduces `shmem_parse_one`'s
/// arithmetic exactly — `size <<= PAGE_SHIFT; size *= totalram_pages();
/// do_div(size, 100)` — including its truncation, so `size=1%` of a
/// one-page machine is Linux's 1 block and not the 0 a
/// `percent * pages / 100` shortcut would give. Linux applies no ceiling
/// to the percentage: `size=200%` is a legal (over-committed) tmpfs.
fn parse_size_blocks(value: &str, total_pages: u64) -> Result<u64, FsError> {
    let (parsed, rest) = memparse(value)?;
    let bytes = match rest.strip_prefix('%') {
        Some(after) => {
            if !after.is_empty() {
                return Err(FsError::InvalidData);
            }
            let scaled = (parsed as u128)
                .saturating_mul(PAGE_SIZE as u128)
                .saturating_mul(total_pages as u128)
                / 100;
            u64::try_from(scaled).map_err(|_| FsError::InvalidData)?
        }
        None => {
            if !rest.is_empty() {
                return Err(FsError::InvalidData);
            }
            parsed
        }
    };
    Ok(bytes.div_ceil(PAGE_SIZE))
}

/// Linux `Opt_{usr,grp}quota_{block,inode}_hardlimit`: a `memparse` value
/// that must consume the whole string, must be nonzero, and must not
/// exceed `SHMEM_QUOTA_MAX_{SPC,INO}_LIMIT`.
fn parse_quota_hardlimit(value: &str) -> Result<u64, FsError> {
    let parsed = memparse_exact(value)?;
    if parsed == 0 || parsed > SHMEM_QUOTA_MAX_LIMIT {
        return Err(FsError::InvalidData);
    }
    Ok(parsed)
}

fn apply_tmpfs_options(
    parsed: &mut TmpFsOptions,
    options: &str,
    total_pages: u64,
) -> Result<(), FsError> {
    for raw in tmpfs_mpol::split_options(options) {
        let (key, value) = raw.split_once('=').unwrap_or((raw, ""));
        match key {
            "size" => {
                let blocks = parse_size_blocks(value, total_pages)?;
                parsed.max_blocks = (blocks != 0).then_some(blocks);
            }
            "nr_blocks" => {
                let blocks = memparse_exact(value)?;
                // `if (*rest || ctx->blocks > LONG_MAX) goto bad_value;`
                if blocks > i64::MAX as u64 {
                    return Err(FsError::InvalidData);
                }
                parsed.max_blocks = (blocks != 0).then_some(blocks);
            }
            "nr_inodes" => {
                let inodes = memparse_exact(value)?;
                // `if (*rest || ctx->inodes > ULONG_MAX / BOGO_INODE_SIZE)`
                // — the count is later multiplied by BOGO_INODE_SIZE to get
                // the inode-space budget, so it must not overflow that.
                if inodes > u64::MAX / BOGO_INODE_SIZE {
                    return Err(FsError::InvalidData);
                }
                parsed.max_inodes = (inodes != 0).then_some(inodes);
            }
            "mode" => parsed.root_mode = parse_octal_mode(value)?,
            "uid" => {
                parsed.root_uid = value.parse::<u32>().map_err(|_| FsError::InvalidData)?;
            }
            "gid" => {
                parsed.root_gid = value.parse::<u32>().map_err(|_| FsError::InvalidData)?;
            }
            "noswap" if value.is_empty() => parsed.noswap = true,
            "inode64" if value.is_empty() => parsed.inode64 = true,
            "inode32" if value.is_empty() => parsed.inode64 = false,
            // Disk-quota mount options. Bare `quota` turns on BOTH kinds —
            // `Opt_quota` sets `QTYPE_MASK_USR | QTYPE_MASK_GRP` — it is not
            // a synonym for `usrquota`.
            "quota" if value.is_empty() => {
                parsed.usrquota = true;
                parsed.grpquota = true;
            }
            "usrquota" if value.is_empty() => parsed.usrquota = true,
            "grpquota" if value.is_empty() => parsed.grpquota = true,
            "usrquota_block_hardlimit" => {
                parsed.quota_limits.usrquota_bhardlimit = parse_quota_hardlimit(value)?;
            }
            "grpquota_block_hardlimit" => {
                parsed.quota_limits.grpquota_bhardlimit = parse_quota_hardlimit(value)?;
            }
            "usrquota_inode_hardlimit" => {
                parsed.quota_limits.usrquota_ihardlimit = parse_quota_hardlimit(value)?;
            }
            "grpquota_inode_hardlimit" => {
                parsed.quota_limits.grpquota_ihardlimit = parse_quota_hardlimit(value)?;
            }
            // NARF advertises THP as disabled. Accepting another policy would
            // make the mount option lie about allocation behavior — which is
            // also what Linux does without CONFIG_TRANSPARENT_HUGEPAGE
            // (`goto unsupported_parameter`, i.e. -EINVAL).
            "huge" if value == "never" => {}
            "mpol" => parsed.mpol = tmpfs_mpol::parse(value)?,
            // `casefold`, `casefold=utf8-<v>` and `strict_encoding` need
            // CONFIG_UNICODE; without it `shmem_parse_opt_casefold` reports
            // -EINVAL, which is what falling through to the reject arm does.
            _ => return Err(FsError::InvalidData),
        }
    }
    Ok(())
}

#[derive(Copy, Clone, Debug, PartialEq, Eq)]
enum MemFsKind {
    Generic,
    Tmpfs,
    Ramfs,
}

/// Default quota grace period — 7 days, matching Linux `MAX_DQ_TIME`.
const DEFAULT_GRACE_SECS: u64 = 7 * 24 * 60 * 60;

/// Wall-clock seconds, for quota soft-limit grace deadlines.
fn quota_now_secs() -> u64 {
    narf_time::now_wall().secs.max(0) as u64
}

/// Per-id disk-quota accounting + limits.
///
/// Usage is counted in 4-KiB pages (the fs block), but the LIMITS are bytes,
/// as in Linux: `dquot->dq_dqb.dqb_bhardlimit` holds a byte count and
/// `fs/quota/dquot.c::check_bdq` compares it against `dqb_curspace`, also
/// bytes. Keeping bytes here is what lets a sub-page mount-option limit
/// (`usrquota_block_hardlimit=1K`) deny the first page the way Linux does
/// instead of rounding into "one page allowed" or "unlimited".
/// `*_hard`/`*_soft` of 0 means "unlimited" (Linux convention).
#[derive(Copy, Clone, Debug, Default, PartialEq, Eq)]
struct Dquot {
    blocks_used: u64,
    space_hard: u64,
    space_soft: u64,
    inodes_used: u64,
    inodes_hard: u64,
    inodes_soft: u64,
    /// Grace deadlines (wall-clock seconds); 0 = not over the soft limit.
    btime: u64,
    itime: u64,
}

/// Bytes charged for `blocks` whole tmpfs pages — Linux's
/// `__dquot_alloc_space(inode, nr << inode->i_blkbits, ...)`.
fn blocks_to_space(blocks: u64) -> u64 {
    blocks.saturating_mul(PAGE_SIZE)
}

/// Evaluate charging `add` blocks against `dq` WITHOUT mutating: returns the
/// new used count + new grace deadline, or `QuotaExceeded` if it must be
/// denied (over hard, or over soft with the grace period expired).
fn eval_blocks(dq: &Dquot, add: u64, grace: u64, now: u64) -> Result<(u64, u64), FsError> {
    let new = dq.blocks_used.saturating_add(add);
    let space = blocks_to_space(new);
    if dq.space_hard != 0 && space > dq.space_hard {
        return Err(FsError::QuotaExceeded);
    }
    let mut btime = dq.btime;
    if dq.space_soft != 0 && space > dq.space_soft {
        if btime == 0 {
            btime = now.saturating_add(grace); // just crossed — start the clock
        } else if now >= btime {
            return Err(FsError::QuotaExceeded); // grace expired
        }
    } else {
        btime = 0; // back under the soft limit
    }
    Ok((new, btime))
}

/// Inode analogue of [`eval_blocks`].
fn eval_inodes(dq: &Dquot, add: u64, grace: u64, now: u64) -> Result<(u64, u64), FsError> {
    let new = dq.inodes_used.saturating_add(add);
    if dq.inodes_hard != 0 && new > dq.inodes_hard {
        return Err(FsError::QuotaExceeded);
    }
    let mut itime = dq.itime;
    if dq.inodes_soft != 0 && new > dq.inodes_soft {
        if itime == 0 {
            itime = now.saturating_add(grace);
        } else if now >= itime {
            return Err(FsError::QuotaExceeded);
        }
    } else {
        itime = 0;
    }
    Ok((new, itime))
}

/// One quota kind's (user or group) table + grace periods.
#[derive(Debug)]
struct QuotaTable {
    on: bool,
    grace_blocks: u64,
    grace_inodes: u64,
    /// Mount-option default hard limits (`{usr,grp}quota_block_hardlimit=`
    /// in bytes, `..._inode_hardlimit=` as a count). Linux stamps these onto
    /// every id the first time it is seen
    /// (`mm/shmem_quota.c::shmem_acquire_dquot`), so an id with no explicit
    /// `setquota` still inherits the mount-wide ceiling.
    default_space_hard: u64,
    default_inodes_hard: u64,
    ids: TcbMap<u32, Dquot>,
}

impl QuotaTable {
    fn new() -> Self {
        Self {
            on: false,
            grace_blocks: DEFAULT_GRACE_SECS,
            grace_inodes: DEFAULT_GRACE_SECS,
            default_space_hard: 0,
            default_inodes_hard: 0,
            ids: TcbMap::new(),
        }
    }

    /// The limits an id starts life with: Linux's freshly acquired dquot,
    /// pre-loaded from the superblock's mount-option hard limits.
    fn fresh(&self) -> Dquot {
        Dquot {
            space_hard: self.default_space_hard,
            inodes_hard: self.default_inodes_hard,
            ..Dquot::default()
        }
    }

    /// The stored quota for `id`, or the mount's starting limits if this is
    /// the first time the id has been charged.
    fn dquot(&self, id: u32) -> Dquot {
        self.ids.get(&id).copied().unwrap_or_else(|| self.fresh())
    }

    /// Evaluate charging (`blocks`,`inodes`) to `id` without mutating: returns
    /// `(new_blocks, new_btime, new_inodes, new_itime)` or `QuotaExceeded`.
    fn eval(
        &self,
        id: u32,
        blocks: u64,
        inodes: u64,
        now: u64,
    ) -> Result<(u64, u64, u64, u64), FsError> {
        let dq = self.dquot(id);
        let (bu, bt) = eval_blocks(&dq, blocks, self.grace_blocks, now)?;
        let (iu, it) = eval_inodes(&dq, inodes, self.grace_inodes, now)?;
        Ok((bu, bt, iu, it))
    }

    /// Apply an evaluated charge to `id`.
    fn commit(&mut self, id: u32, bu: u64, bt: u64, iu: u64, it: u64) {
        let fresh = self.fresh();
        let dq = self.ids.get_or_insert(id, fresh);
        dq.blocks_used = bu;
        dq.btime = bt;
        dq.inodes_used = iu;
        dq.itime = it;
    }

    /// Uncharge (`blocks`,`inodes`) from `id`, clearing grace once back under
    /// the soft limit.
    fn uncharge(&mut self, id: u32, blocks: u64, inodes: u64) {
        if let Some(dq) = self.ids.get_mut(&id) {
            dq.blocks_used = dq.blocks_used.saturating_sub(blocks);
            dq.inodes_used = dq.inodes_used.saturating_sub(inodes);
            if dq.space_soft == 0 || blocks_to_space(dq.blocks_used) <= dq.space_soft {
                dq.btime = 0;
            }
            if dq.inodes_soft == 0 || dq.inodes_used <= dq.inodes_soft {
                dq.itime = 0;
            }
        }
    }
}

/// The per-id quota tables — the only superblock state that needs a lock.
///
/// Capacity counters deliberately live OUTSIDE this, as atomics on
/// [`MemSuper`]. Linux keeps `used_blocks` in a `percpu_counter` and reaches
/// for `sbinfo->stat_lock` only for the inode-space bookkeeping and remount
/// (`shmem_inode_acct_blocks` uses `percpu_counter_limited_add`), precisely
/// so a mount-wide lock is not in the path of every page a writer dirties.
/// A single spinlock covering the counters made every concurrent writer on
/// one tmpfs serialise against every other, which is the wrong shape for
/// `/tmp` under parallel builds.
#[derive(Debug)]
struct QuotaState {
    usr: QuotaTable,
    grp: QuotaTable,
}

impl QuotaState {
    /// Charge `blocks`/`inodes` to the file owner (`uid`,`gid`) against every
    /// active quota, all-or-nothing: if any per-id limit would be exceeded,
    /// nothing is mutated and `QuotaExceeded` is returned.
    fn charge_owner(
        &mut self,
        uid: u32,
        gid: u32,
        blocks: u64,
        inodes: u64,
    ) -> Result<(), FsError> {
        if blocks == 0 && inodes == 0 {
            return Ok(());
        }
        let now = quota_now_secs();
        // Evaluate USR + GRP first so a failure mutates nothing.
        let usr_eval = self
            .usr
            .on
            .then(|| self.usr.eval(uid, blocks, inodes, now))
            .transpose()?;
        let grp_eval = self
            .grp
            .on
            .then(|| self.grp.eval(gid, blocks, inodes, now))
            .transpose()?;
        if let Some((bu, bt, iu, it)) = usr_eval {
            self.usr.commit(uid, bu, bt, iu, it);
        }
        if let Some((bu, bt, iu, it)) = grp_eval {
            self.grp.commit(gid, bu, bt, iu, it);
        }
        Ok(())
    }

    /// Uncharge `blocks`/`inodes` from (`uid`,`gid`) — the inverse of
    /// [`Self::charge_owner`], clearing grace deadlines once back under soft.
    fn uncharge_owner(&mut self, uid: u32, gid: u32, blocks: u64, inodes: u64) {
        if self.usr.on {
            self.usr.uncharge(uid, blocks, inodes);
        }
        if self.grp.on {
            self.grp.uncharge(gid, blocks, inodes);
        }
    }

    /// Move a file's (`blocks`,`inodes`) charge from its old owner to a new one
    /// (chown), enforcing the NEW owner's quota all-or-nothing: on `QuotaExceeded`
    /// nothing changes and the caller must keep the old owner.
    fn transfer_owner(
        &mut self,
        old_uid: u32,
        old_gid: u32,
        new_uid: u32,
        new_gid: u32,
        blocks: u64,
        inodes: u64,
    ) -> Result<(), FsError> {
        let now = quota_now_secs();
        // Evaluate the new owner's incoming charge (each kind only if the id
        // actually changes) before mutating anything.
        let usr_eval = (self.usr.on && old_uid != new_uid)
            .then(|| self.usr.eval(new_uid, blocks, inodes, now))
            .transpose()?;
        let grp_eval = (self.grp.on && old_gid != new_gid)
            .then(|| self.grp.eval(new_gid, blocks, inodes, now))
            .transpose()?;
        if let Some((bu, bt, iu, it)) = usr_eval {
            self.usr.uncharge(old_uid, blocks, inodes);
            self.usr.commit(new_uid, bu, bt, iu, it);
        }
        if let Some((bu, bt, iu, it)) = grp_eval {
            self.grp.uncharge(old_gid, blocks, inodes);
            self.grp.commit(new_gid, bu, bt, iu, it);
        }
        Ok(())
    }
}

#[derive(Debug)]
struct MemSuper {
    kind: MemFsKind,
    /// This superblock's anonymous device number — Linux's
    /// `get_anon_bdev` result, reported as every inode's `st_dev`.
    dev: u64,
    /// Mount-wide block limit in 4-KiB pages. **0 is unlimited**, which is
    /// Linux's own encoding for `sbinfo->max_blocks` — keeping the same
    /// sentinel lets this be a plain atomic instead of a locked `Option`.
    max_blocks: AtomicU64,
    /// Blocks in use. Atomic, not lock-protected: this is the counter every
    /// page of every write touches, and Linux keeps its equivalent in a
    /// `percpu_counter` for exactly that reason.
    used_blocks: AtomicU64,
    /// `nr_inodes=` as a count; 0 is unlimited.
    max_inodes: AtomicU64,
    /// Inode space in USE, in bytes — the complement of Linux's
    /// `free_ispace`. An inode costs [`BOGO_INODE_SIZE`] and an extended
    /// attribute costs `simple_xattr_space()`, so xattrs eat into the same
    /// budget `nr_inodes=` sets and show up in `statfs`'s `f_ffree`,
    /// exactly as on Linux.
    used_ispace: AtomicU64,
    /// True while either quota kind is on. Read before taking [`Self::quotas`]
    /// so the overwhelmingly common quota-free mount never takes the lock at
    /// all on an allocation.
    quota_active: core::sync::atomic::AtomicBool,
    quotas: IrqSafeSpinLock<QuotaState>,
    /// Held over a rename or a link between two directories, from the look at
    /// how they stand to each other to the move: Linux's `s_vfs_rename_mutex`.
    /// Nothing else changes a [`MemDir::parent`] or takes two directories that
    /// are not parent and child ([`MemDir::lock_rename`]).
    rename_lock: Mutex<()>,
    /// `sbinfo->noswap`. Set before there is a file.
    noswap: AtomicBool,
    /// `sbinfo->mpol`: the policy that a new regular file starts with.
    mpol: IrqSafeSpinLock<Option<narf_memory::RangePolicy>>,
    /// True for a superblock minted by [`new_anon_file`] — an inode that
    /// belongs to no MOUNTED filesystem.
    ///
    /// It exists because NARF lets `O_TMPFILE` succeed on a directory whose
    /// filesystem has no native `tmpfile()`, by minting a standalone inode and
    /// materialising it later with `link_node`. Linux has no equivalent: its
    /// O_TMPFILE inode is created BY the target filesystem, so it can never be
    /// a stranger to the directory it lands in.
    ///
    /// Which means the cross-filesystem check has to tell "unowned" apart from
    /// "owned by someone else". Filing an unowned inode is an adoption, not a
    /// link across a boundary; there is no second filesystem for it to cross
    /// from. Refusing it would break every O_TMPFILE on a backend without
    /// native support.
    anonymous: core::sync::atomic::AtomicBool,
}

impl MemSuper {
    fn new(kind: MemFsKind, max_blocks: Option<u64>, max_inodes: Option<u64>) -> TcbArc<Self> {
        Self::with_quota(
            kind,
            max_blocks,
            max_inodes,
            false,
            false,
            QuotaDefaults::default(),
        )
    }

    /// A superblock for a standalone inode that belongs to no mount.
    /// Set before the `Arc` is shared, and never cleared.
    fn new_anonymous() -> TcbArc<Self> {
        let sb = Self::new(MemFsKind::Generic, None, None);
        sb.anonymous
            .store(true, core::sync::atomic::Ordering::Release);
        sb
    }

    /// Whether this superblock backs a standalone inode with no mount.
    fn is_anonymous(&self) -> bool {
        self.anonymous.load(core::sync::atomic::Ordering::Acquire)
    }

    fn with_quota(
        kind: MemFsKind,
        max_blocks: Option<u64>,
        max_inodes: Option<u64>,
        usrquota: bool,
        grpquota: bool,
        limits: QuotaDefaults,
    ) -> TcbArc<Self> {
        let mut usr = QuotaTable::new();
        usr.on = usrquota;
        usr.default_space_hard = limits.usrquota_bhardlimit;
        usr.default_inodes_hard = limits.usrquota_ihardlimit;
        let mut grp = QuotaTable::new();
        grp.on = grpquota;
        grp.default_space_hard = limits.grpquota_bhardlimit;
        grp.default_inodes_hard = limits.grpquota_ihardlimit;
        TcbArc::new(Self {
            anonymous: core::sync::atomic::AtomicBool::new(false),
            kind,
            dev: alloc_anon_dev(),
            max_blocks: AtomicU64::new(max_blocks.unwrap_or(0)),
            used_blocks: AtomicU64::new(0),
            max_inodes: AtomicU64::new(max_inodes.unwrap_or(0)),
            used_ispace: AtomicU64::new(0),
            quota_active: core::sync::atomic::AtomicBool::new(usrquota || grpquota),
            quotas: IrqSafeSpinLock::new(QuotaState { usr, grp }),
            rename_lock: Mutex::new(()),
            noswap: AtomicBool::new(false),
            mpol: IrqSafeSpinLock::new(None),
        })
    }

    /// Whether the pages of its files never go to swap: those of a ramfs, and of a tmpfs
    /// with `noswap`.
    fn keeps_pages(&self) -> bool {
        self.kind != MemFsKind::Tmpfs || self.noswap.load(Ordering::Relaxed)
    }

    /// Inode-space budget in bytes; 0 when the mount is unlimited.
    fn max_ispace(&self) -> u64 {
        self.max_inodes
            .load(Ordering::Relaxed)
            .saturating_mul(BOGO_INODE_SIZE)
    }

    /// Recompute `quota_active` after a `quotactl` turned a kind on or off.
    fn refresh_quota_active(&self, state: &QuotaState) {
        self.quota_active
            .store(state.usr.on || state.grp.on, Ordering::Release);
    }

    /// The mount's default quota hard limits, as parsed from its mount
    /// options. Used by remount validation and `show_options`.
    fn quota_defaults(&self) -> QuotaDefaults {
        let state = self.quotas.lock();
        QuotaDefaults {
            usrquota_bhardlimit: state.usr.default_space_hard,
            usrquota_ihardlimit: state.usr.default_inodes_hard,
            grpquota_bhardlimit: state.grp.default_space_hard,
            grpquota_ihardlimit: state.grp.default_inodes_hard,
        }
    }

    /// Bounded add against a mount-wide ceiling — Linux's
    /// `percpu_counter_limited_add`. A `limit` of 0 is unlimited, in which
    /// case the counter still moves (so `statfs` and remount see real usage)
    /// but nothing can fail.
    fn limited_add(counter: &AtomicU64, limit: u64, amount: u64) -> Result<(), FsError> {
        counter
            .fetch_update(Ordering::AcqRel, Ordering::Acquire, |used| {
                let new = used.checked_add(amount)?;
                (limit == 0 || new <= limit).then_some(new)
            })
            .map(|_| ())
            .map_err(|_| FsError::NoSpace)
    }

    /// Reserve `blocks` for the file owned by (`uid`,`gid`).
    ///
    /// `mm/shmem.c::shmem_inode_acct_blocks` fixes the order, and with it
    /// which error wins when both limits bite: the mount-wide limit is
    /// taken first (ENOSPC), the per-owner quota second (EDQUOT), and a
    /// quota failure rolls the block counter back
    /// (`percpu_counter_sub(&sbinfo->used_blocks, pages)`).
    fn reserve_blocks(&self, uid: u32, gid: u32, blocks: u64) -> Result<(), FsError> {
        if blocks == 0 {
            return Ok(());
        }
        Self::limited_add(
            &self.used_blocks,
            self.max_blocks.load(Ordering::Relaxed),
            blocks,
        )?;
        if self.quota_active.load(Ordering::Acquire) {
            let mut quotas = self.quotas.lock();
            if let Err(error) = quotas.charge_owner(uid, gid, blocks, 0) {
                drop(quotas);
                self.used_blocks.fetch_sub(blocks, Ordering::AcqRel);
                return Err(error);
            }
        }
        Ok(())
    }

    fn release_blocks(&self, uid: u32, gid: u32, blocks: u64) {
        if blocks == 0 {
            return;
        }
        let _ = self
            .used_blocks
            .fetch_update(Ordering::AcqRel, Ordering::Acquire, |used| {
                Some(used.saturating_sub(blocks))
            });
        if self.quota_active.load(Ordering::Acquire) {
            self.quotas.lock().uncharge_owner(uid, gid, blocks, 0);
        }
    }

    /// Charge `bytes` of inode space — the budget `nr_inodes=` sets, which
    /// extended attributes share with inodes themselves
    /// (`shmem_xattr_handler_set`).
    fn reserve_ispace(&self, bytes: u64) -> Result<(), FsError> {
        Self::limited_add(&self.used_ispace, self.max_ispace(), bytes)
    }

    fn release_ispace(&self, bytes: u64) {
        let _ = self
            .used_ispace
            .fetch_update(Ordering::AcqRel, Ordering::Acquire, |used| {
                Some(used.saturating_sub(bytes))
            });
    }

    /// `shmem_reserve_inode` then `dquot_alloc_inode`: ENOSPC when the
    /// mount's inode space is exhausted, EDQUOT when the owner's is. So is
    /// ENOSPC without memory for the inode (`__shmem_get_inode`).
    fn reserve_inode(self: &TcbArc<Self>, uid: u32, gid: u32) -> Result<InodeLease, FsError> {
        // `shmem_alloc_inode`.
        let bytes = core::mem::size_of::<MemFile>() as u64;
        let memory =
            KernelCharge::waiting(KernelItem::SlabUnreclaimable, bytes).ok_or(FsError::NoSpace)?;
        self.reserve_ispace(BOGO_INODE_SIZE)?;
        if self.quota_active.load(Ordering::Acquire) {
            let mut quotas = self.quotas.lock();
            if let Err(error) = quotas.charge_owner(uid, gid, 0, 1) {
                drop(quotas);
                self.release_ispace(BOGO_INODE_SIZE);
                return Err(error);
            }
        }
        Ok(InodeLease {
            superblock: TcbArc::clone(self),
            uid: AtomicU32::new(uid),
            gid: AtomicU32::new(gid),
            xattr_space: AtomicU64::new(0),
            _memory: memory,
        })
    }

    fn statfs(&self) -> FsStat {
        let max_blocks = self.max_blocks.load(Ordering::Relaxed);
        let used_blocks = self.used_blocks.load(Ordering::Relaxed);
        let blocks_free = max_blocks.saturating_sub(used_blocks);
        // `shmem_statfs` leaves `f_blocks`/`f_bfree` at 0 on an unlimited
        // mount — that zero IS how userspace spells "no limit here".
        let (blocks, blocks_free) = if max_blocks == 0 {
            (0, 0)
        } else {
            (max_blocks, blocks_free)
        };
        // `f_files = max_inodes`, `f_ffree = free_ispace / BOGO_INODE_SIZE`.
        let max_inodes = self.max_inodes.load(Ordering::Relaxed);
        let files_free = self
            .max_ispace()
            .saturating_sub(self.used_ispace.load(Ordering::Relaxed))
            / BOGO_INODE_SIZE;
        let (files, files_free) = if max_inodes == 0 {
            (0, 0)
        } else {
            (max_inodes, files_free)
        };
        FsStat {
            blocks,
            blocks_free,
            blocks_available: blocks_free,
            files,
            files_free,
            block_size: PAGE_SIZE as u32,
            name_len: 255,
            fragment_size: PAGE_SIZE as u32,
        }
    }

    fn reconfigure_tmpfs(&self, options: &str, total_pages: u64) -> Result<(), FsError> {
        if self.kind != MemFsKind::Tmpfs {
            return Err(FsError::Unsupported);
        }
        let mut requested_blocks = None;
        let mut requested_inodes = None;
        let mut requested_mpol = None;
        let mut seen_quota = false;
        let limits = self.quota_defaults();
        for raw in tmpfs_mpol::split_options(options) {
            let (key, value) = raw.split_once('=').unwrap_or((raw, ""));
            match key {
                "size" => {
                    requested_blocks = Some(parse_size_blocks(value, total_pages)?);
                }
                "nr_blocks" => {
                    let blocks = memparse_exact(value)?;
                    if blocks > i64::MAX as u64 {
                        return Err(FsError::InvalidData);
                    }
                    requested_blocks = Some(blocks);
                }
                "nr_inodes" => {
                    let inodes = memparse_exact(value)?;
                    if inodes > u64::MAX / BOGO_INODE_SIZE {
                        return Err(FsError::InvalidData);
                    }
                    requested_inodes = Some(inodes);
                }
                // Linux ignores root metadata on remount. The remaining
                // accepted initial-only policies are validated here too.
                "mode" => {
                    let _ = parse_octal_mode(value)?;
                }
                "uid" | "gid" => {
                    let _ = value.parse::<u32>().map_err(|_| FsError::InvalidData)?;
                }
                // "Cannot disable swap on remount". There is no `swap` to turn it
                // back on either.
                "noswap" if value.is_empty() => {
                    if !self.noswap.load(Ordering::Relaxed) {
                        return Err(FsError::InvalidData);
                    }
                }
                "inode64" | "inode32" if value.is_empty() => {}
                // `SHMEM_SEEN_QUOTA` on remount is only legal while quota is
                // already loaded — "Cannot enable quota on remount". The
                // request is then a no-op: `shmem_reconfigure` never applies
                // `quota_types`.
                "quota" | "usrquota" | "grpquota" if value.is_empty() => seen_quota = true,
                // "Cannot change global quota limit on remount" — a repeat of
                // the SAME limit is accepted, a different one is not.
                "usrquota_block_hardlimit" => {
                    if parse_quota_hardlimit(value)? != limits.usrquota_bhardlimit {
                        return Err(FsError::InvalidData);
                    }
                }
                "grpquota_block_hardlimit" => {
                    if parse_quota_hardlimit(value)? != limits.grpquota_bhardlimit {
                        return Err(FsError::InvalidData);
                    }
                }
                "usrquota_inode_hardlimit" => {
                    if parse_quota_hardlimit(value)? != limits.usrquota_ihardlimit {
                        return Err(FsError::InvalidData);
                    }
                }
                "grpquota_inode_hardlimit" => {
                    if parse_quota_hardlimit(value)? != limits.grpquota_ihardlimit {
                        return Err(FsError::InvalidData);
                    }
                }
                "huge" if value == "never" => {}
                "mpol" => requested_mpol = tmpfs_mpol::parse(value)?,
                _ => return Err(FsError::InvalidData),
            }
        }
        // `shmem_reconfigure` takes `sbinfo->stat_lock` for the whole
        // validate-then-apply sequence. Remount is rare and must not
        // interleave with another remount, so the quota lock serves as that
        // lock here even when no quota is on; the capacity counters it
        // guards are atomics read under it.
        let quotas = self.quotas.lock();
        if seen_quota && !(quotas.usr.on || quotas.grp.on) {
            return Err(FsError::InvalidData);
        }
        // Linux only validates a NONZERO request; `size=0` / `nr_inodes=0`
        // lift the limit unconditionally.
        if let Some(blocks) = requested_blocks {
            if blocks != 0 {
                if self.max_blocks.load(Ordering::Relaxed) == 0 {
                    return Err(FsError::InvalidData); // "Cannot retroactively limit size"
                }
                if self.used_blocks.load(Ordering::Relaxed) > blocks {
                    return Err(FsError::InvalidData); // "Too small a size for current use"
                }
            }
            self.max_blocks.store(blocks, Ordering::Relaxed);
        }
        if let Some(inodes) = requested_inodes {
            if inodes != 0 {
                if self.max_inodes.load(Ordering::Relaxed) == 0 {
                    return Err(FsError::InvalidData);
                }
                if inodes.saturating_mul(BOGO_INODE_SIZE) < self.used_ispace.load(Ordering::Relaxed)
                {
                    return Err(FsError::InvalidData); // "Too few inodes for current use"
                }
            }
            self.max_inodes.store(inodes, Ordering::Relaxed);
        }
        // "Preserve previous mempolicy unless mpol remount option was
        // specified", which `mpol=default` leaves NULL as well.
        if requested_mpol.is_some() {
            *self.mpol.lock() = requested_mpol;
        }
        drop(quotas);
        Ok(())
    }

    // ── quotactl backing (only meaningful on a tmpfs mount) ─────────

    fn quota_table_mut(state: &mut QuotaState, kind: QuotaKind) -> &mut QuotaTable {
        match kind {
            QuotaKind::User => &mut state.usr,
            QuotaKind::Group => &mut state.grp,
        }
    }

    fn quota_on(&self, kind: QuotaKind) -> Result<(), FsError> {
        if self.kind != MemFsKind::Tmpfs {
            return Err(FsError::Unsupported);
        }
        let mut state = self.quotas.lock();
        Self::quota_table_mut(&mut state, kind).on = true;
        self.refresh_quota_active(&state);
        Ok(())
    }

    fn quota_off(&self, kind: QuotaKind) -> Result<(), FsError> {
        if self.kind != MemFsKind::Tmpfs {
            return Err(FsError::Unsupported);
        }
        let mut state = self.quotas.lock();
        Self::quota_table_mut(&mut state, kind).on = false;
        self.refresh_quota_active(&state);
        Ok(())
    }

    fn quota_get(&self, kind: QuotaKind, id: u32) -> Result<FsDqBlk, FsError> {
        if self.kind != MemFsKind::Tmpfs {
            return Err(FsError::Unsupported);
        }
        let mut state = self.quotas.lock();
        let table = Self::quota_table_mut(&mut state, kind);
        if !table.on {
            return Err(FsError::Unsupported);
        }
        Ok(dq_to_fsdqblk(&table.dquot(id)))
    }

    fn quota_get_next(&self, kind: QuotaKind, id: u32) -> Result<(u32, FsDqBlk), FsError> {
        if self.kind != MemFsKind::Tmpfs {
            return Err(FsError::Unsupported);
        }
        let mut state = self.quotas.lock();
        let table = Self::quota_table_mut(&mut state, kind);
        if !table.on {
            return Err(FsError::Unsupported);
        }
        match table.ids.range(id..).next() {
            Some((nid, dq)) => Ok((*nid, dq_to_fsdqblk(dq))),
            None => Err(FsError::NotFound),
        }
    }

    fn quota_set(&self, kind: QuotaKind, id: u32, blk: &FsDqBlk) -> Result<(), FsError> {
        if self.kind != MemFsKind::Tmpfs {
            return Err(FsError::Unsupported);
        }
        let now = quota_now_secs();
        let mut state = self.quotas.lock();
        let table = Self::quota_table_mut(&mut state, kind);
        if !table.on {
            return Err(FsError::Unsupported);
        }
        let (grace_b, grace_i) = (table.grace_blocks, table.grace_inodes);
        let fresh = table.fresh();
        let dq = table.ids.get_or_insert(id, fresh);
        if blk.valid & QIF_BLIMITS != 0 {
            // `FsDqBlk` speaks fs blocks; the stored limit is bytes.
            dq.space_hard = blocks_to_space(blk.blocks_hard);
            dq.space_soft = blocks_to_space(blk.blocks_soft);
        }
        if blk.valid & QIF_ILIMITS != 0 {
            dq.inodes_hard = blk.inodes_hard;
            dq.inodes_soft = blk.inodes_soft;
        }
        if blk.valid & QIF_SPACE != 0 {
            dq.blocks_used = blk.blocks_used;
        }
        if blk.valid & QIF_INODES != 0 {
            dq.inodes_used = blk.inodes_used;
        }
        if blk.valid & QIF_BTIME != 0 {
            dq.btime = blk.btime;
        }
        if blk.valid & QIF_ITIME != 0 {
            dq.itime = blk.itime;
        }
        // Re-arm or clear the soft-limit grace clock against the new
        // limits/usage, unless the caller set the deadline explicitly.
        if blk.valid & QIF_BTIME == 0 {
            dq.btime = if dq.space_soft != 0 && blocks_to_space(dq.blocks_used) > dq.space_soft {
                now.saturating_add(grace_b)
            } else {
                0
            };
        }
        if blk.valid & QIF_ITIME == 0 {
            dq.itime = if dq.inodes_soft != 0 && dq.inodes_used > dq.inodes_soft {
                now.saturating_add(grace_i)
            } else {
                0
            };
        }
        Ok(())
    }

    fn quota_get_info(&self, kind: QuotaKind) -> Result<FsDqInfo, FsError> {
        if self.kind != MemFsKind::Tmpfs {
            return Err(FsError::Unsupported);
        }
        let mut state = self.quotas.lock();
        let table = Self::quota_table_mut(&mut state, kind);
        if !table.on {
            return Err(FsError::Unsupported);
        }
        Ok(FsDqInfo {
            bgrace: table.grace_blocks,
            igrace: table.grace_inodes,
            flags: 0,
            valid: 0,
        })
    }

    fn quota_set_info(&self, kind: QuotaKind, info: &FsDqInfo) -> Result<(), FsError> {
        if self.kind != MemFsKind::Tmpfs {
            return Err(FsError::Unsupported);
        }
        let mut state = self.quotas.lock();
        let table = Self::quota_table_mut(&mut state, kind);
        if !table.on {
            return Err(FsError::Unsupported);
        }
        if info.valid & IIF_BGRACE != 0 {
            table.grace_blocks = info.bgrace;
        }
        if info.valid & IIF_IGRACE != 0 {
            table.grace_inodes = info.igrace;
        }
        // IIF_FLAGS carries per-type feature flags NARF has no use for yet;
        // accept and ignore so `setquota -t` succeeds.
        let _ = IIF_FLAGS;
        Ok(())
    }
}

/// Snapshot a [`Dquot`] into the VFS-facing [`FsDqBlk`] (usage + limits, all
/// fields valid).
fn dq_to_fsdqblk(dq: &Dquot) -> FsDqBlk {
    FsDqBlk {
        // Stored in bytes (Linux `dqb_bhardlimit`), reported in fs blocks.
        blocks_hard: dq.space_hard / PAGE_SIZE,
        blocks_soft: dq.space_soft / PAGE_SIZE,
        blocks_used: dq.blocks_used,
        inodes_hard: dq.inodes_hard,
        inodes_soft: dq.inodes_soft,
        inodes_used: dq.inodes_used,
        btime: dq.btime,
        itime: dq.itime,
        valid: QIF_ALL,
    }
}

#[derive(Debug)]
struct InodeLease {
    superblock: TcbArc<MemSuper>,
    /// Owner the inode is currently charged to for quota; updated by
    /// `set_owners` (chown transfers the inode + block charge to the new owner).
    uid: AtomicU32,
    gid: AtomicU32,
    /// Inode space this node's extended attributes hold, in bytes. Tracked
    /// on the lease rather than the node so every node type releases it on
    /// the same path the inode charge is released on — `simple_xattrs_free`
    /// runs from `shmem_evict_inode` for files, directories, symlinks and
    /// special nodes alike.
    xattr_space: AtomicU64,
    /// `shmem_inode_cachep`: the memory cgroup of the task that made the inode.
    _memory: KernelCharge,
}

impl InodeLease {
    /// Transfer this node's quota charge — its inode plus `blocks` data blocks —
    /// from its current owner to (`new_uid`,`new_gid`) on chown, enforcing the
    /// new owner's quota. On `QuotaExceeded` nothing changes. Updates the lease's
    /// tracked owner so `Drop` later uncharges the right id.
    fn rechown(&self, new_uid: u32, new_gid: u32, blocks: u64) -> Result<(), FsError> {
        let old_uid = self.uid.load(Ordering::Relaxed);
        let old_gid = self.gid.load(Ordering::Relaxed);
        if self.superblock.quota_active.load(Ordering::Acquire) {
            self.superblock
                .quotas
                .lock()
                .transfer_owner(old_uid, old_gid, new_uid, new_gid, blocks, 1)?;
        }
        self.uid.store(new_uid, Ordering::Relaxed);
        self.gid.store(new_gid, Ordering::Relaxed);
        Ok(())
    }
}

impl InodeLease {
    /// Charge an extended attribute's inode space to this inode.
    fn charge_xattr(&self, bytes: u64) -> Result<(), FsError> {
        self.superblock.reserve_ispace(bytes)?;
        self.xattr_space.fetch_add(bytes, Ordering::Relaxed);
        Ok(())
    }

    /// Give back the inode space of an attribute that was replaced or
    /// removed.
    fn uncharge_xattr(&self, bytes: u64) {
        self.superblock.release_ispace(bytes);
        let _ = self
            .xattr_space
            .fetch_update(Ordering::Relaxed, Ordering::Relaxed, |held| {
                Some(held.saturating_sub(bytes))
            });
    }
}

impl Drop for InodeLease {
    fn drop(&mut self) {
        // `shmem_free_inode(sb, freed_ispace)` returns BOGO_INODE_SIZE plus
        // whatever `simple_xattrs_free` gave back, in one step.
        let held = self.xattr_space.load(Ordering::Relaxed);
        self.superblock.release_ispace(held + BOGO_INODE_SIZE);
        if self.superblock.quota_active.load(Ordering::Acquire) {
            self.superblock.quotas.lock().uncharge_owner(
                self.uid.load(Ordering::Relaxed),
                self.gid.load(Ordering::Relaxed),
                0,
                1,
            );
        }
    }
}

// Anonymous device numbers, Linux `fs/super.c::get_anon_bdev` — shared with
// every other superblock (see `inode_id`). Every superblock without a block
// device still needs a distinct `st_dev`, because that is what makes two files
// on different mounts different files: `rename` across them is EXDEV, `find
// -xdev` prunes at the boundary, `du -x` stops, and systemd's mount-point probe
// compares a directory's `st_dev` with its parent's.
use crate::inode_id::alloc_anon_dev;
use crate::tmpfs_mpol;

/// Wall-clock nanoseconds since the epoch, the unit every inode timestamp
/// is stored in.
fn wall_now_ns() -> i64 {
    stored_ns(narf_time::now_wall().as_nanos())
}

/// LINUX-GAP: tmpfs takes any 64-bit second. An `i64` of nanoseconds ends in
/// the years 1677 and 2262, so a time outside them is stored as the nearest.
fn stored_ns(ns: WallNs) -> i64 {
    ns.clamp(i64::MIN.into(), i64::MAX.into()) as i64
}

/// An inode's three timestamps, in wall-clock nanoseconds.
///
/// Kept as three atomics rather than a lock: a node exists for every file
/// the suite and a booted userspace create, and the per-node heap margin
/// here is tight (see the note on `MemFile`'s DAC atomics). Relaxed
/// ordering is right — these are independent metadata, not a
/// synchronisation point.
#[derive(Debug)]
struct Times {
    atime_ns: AtomicI64,
    mtime_ns: AtomicI64,
    ctime_ns: AtomicI64,
}

impl Times {
    /// A freshly created inode: `shmem_get_inode` stamps
    /// `simple_inode_init_ts`, so all three start at "now".
    fn now() -> Self {
        let now = wall_now_ns();
        Self {
            atime_ns: AtomicI64::new(now),
            mtime_ns: AtomicI64::new(now),
            ctime_ns: AtomicI64::new(now),
        }
    }

    /// A data change — `file_update_time` moves mtime AND ctime.
    fn touch_mtime(&self) {
        let now = wall_now_ns();
        self.mtime_ns.store(now, Ordering::Relaxed);
        self.ctime_ns.store(now, Ordering::Relaxed);
    }

    /// A metadata change — chmod, chown, link, rename, setxattr. Linux
    /// moves ONLY ctime here, which is exactly what makes ctime worth
    /// reporting separately: `chmod` must not make a file look rebuilt to
    /// `make`.
    fn touch_ctime(&self) {
        self.ctime_ns.store(wall_now_ns(), Ordering::Relaxed);
    }

    /// `atime_needs_update` of an inode with the flags `iflags`.
    fn atime_needs_update(&self, iflags: u32, relatime: bool) -> bool {
        iflags & crate::FS_NOATIME_FL == 0
            && crate::atime::needs_update(
                relatime,
                self.atime(),
                self.mtime(),
                self.ctime(),
                wall_now_ns().into(),
            )
    }

    fn touch_atime(&self) {
        self.atime_ns.store(wall_now_ns(), Ordering::Relaxed);
    }

    /// `simple_setattr` for a timestamp change: `None` leaves a time alone.
    fn set(&self, atime_ns: Option<WallNs>, mtime_ns: Option<WallNs>) {
        // `notify_change` with ATTR_ATIME/ATTR_MTIME also sets ctime:
        // "For the ATTR_*TIME cases the caller ... setattr_copy() updates
        // the ctime". So an explicit utimensat leaves a ctime of now, not
        // the time it set.
        if let Some(ns) = atime_ns {
            self.atime_ns.store(stored_ns(ns), Ordering::Relaxed);
        }
        if let Some(ns) = mtime_ns {
            self.mtime_ns.store(stored_ns(ns), Ordering::Relaxed);
        }
        if atime_ns.is_some() || mtime_ns.is_some() {
            self.touch_ctime();
        }
    }

    fn atime(&self) -> WallNs {
        self.atime_ns.load(Ordering::Relaxed).into()
    }

    fn mtime(&self) -> WallNs {
        self.mtime_ns.load(Ordering::Relaxed).into()
    }

    fn ctime(&self) -> WallNs {
        self.ctime_ns.load(Ordering::Relaxed).into()
    }
}

/// Linux `fs/xattr.c::simple_xattr_space` — the deterministic inode-space
/// charge for one extended attribute. The 40 is upstream's fixed stand-in
/// for `sizeof(struct simple_xattr)`, chosen so the number does not move
/// with the allocator or the word size.
fn simple_xattr_space(name: &str, size: usize) -> u64 {
    40 + size as u64 + name.len() as u64
}

/// An inode's extended attributes, with Linux's inode-space accounting.
///
/// tmpfs keeps xattrs in RAM like everything else, so they are budgeted
/// against the same `nr_inodes=` inode space an inode itself costs
/// (`shmem_xattr_handler_set`): setting one on a full mount returns ENOSPC,
/// and `statfs`'s `f_ffree` falls as attributes accumulate.
///
/// Every tmpfs inode type has one. `shmem_xattr_handlers` hangs off the
/// SUPERBLOCK, and `shmem_{inode,dir,special,symlink}_inode_operations` all
/// carry `.listxattr`, so directories, symlinks, sockets, FIFOs and device
/// nodes take attributes exactly as regular files do.
///
/// The map is boxed behind an `Option` and stays `None` until the first
/// attribute is set. That matters at MemFs's scale: a node exists for every
/// file the kernel-test suite and a booted userspace create, the vast
/// majority never carry an xattr, and the per-node heap margin here is
/// already tight enough that three extra spinlocks once tipped it (see the
/// atomics note on `MemFile`). An empty store is one pointer.
/// The attribute map itself. Boxed so an inode with no attributes — the
/// overwhelming majority — costs one pointer rather than a `BTreeMap`.
type XattrMap = TcbBox<TcbMap<ArenaString, TcbVec<u8>>>;

#[derive(Debug)]
struct Xattrs {
    entries: IrqSafeSpinLock<Option<XattrMap>>,
}

impl Xattrs {
    const fn new() -> Self {
        Self {
            entries: IrqSafeSpinLock::new(None),
        }
    }

    /// The half of `fs/xattr.c::xattr_permission` that needs the inode.
    ///
    /// `user.*` is refused on anything that is not a regular file or a
    /// directory, and the answer is asymmetric:
    ///
    /// ```text
    /// if (!S_ISREG(inode->i_mode) && !S_ISDIR(inode->i_mode))
    ///         return (mask & MAY_WRITE) ? -EPERM : -ENODATA;
    /// ```
    ///
    /// A set or a remove is a write, so both get EPERM; a get is already
    /// ENODATA here because the attribute cannot have been stored.
    ///
    /// Name length, the `trusted.*` capability, and resolving the prefix to
    /// a handler at all are VFS decisions that do not need the inode, so
    /// they live in the syscall layer where Linux keeps them
    /// (`import_xattr_name`, `xattr_resolve_name`) — reaching this with an
    /// unknown prefix is possible only from an in-kernel caller, and
    /// `Unsupported` is the EOPNOTSUPP that produces.
    fn check_name(name: &str, allow_user: bool) -> Result<(), FsError> {
        if name.starts_with("user.") {
            return if allow_user {
                Ok(())
            } else {
                Err(FsError::OperationNotPermitted)
            };
        }
        if name.starts_with("trusted.") || name.starts_with("security.") {
            return Ok(());
        }
        Err(FsError::Unsupported)
    }

    fn set(
        &self,
        lease: &InodeLease,
        name: &str,
        value: &[u8],
        flags: u32,
        allow_user: bool,
    ) -> Result<(), FsError> {
        Self::check_name(name, allow_user)?;
        const XATTR_CREATE: u32 = 1;
        const XATTR_REPLACE: u32 = 2;
        if flags & !(XATTR_CREATE | XATTR_REPLACE) != 0 {
            return Err(FsError::InvalidData);
        }
        // Reserve BEFORE mutating, and give back only the space the
        // replaced value held — the order `shmem_xattr_handler_set` uses,
        // so a failed set leaves the budget exactly as it found it.
        let charge = simple_xattr_space(name, value.len());
        lease.charge_xattr(charge)?;
        // Up to 64 KiB: copied before the lock is taken.
        let stored = value.iter().copied().collect();
        let mut guard = self.entries.lock();
        let attrs = guard.get_or_insert_with(|| TcbBox::new(TcbMap::new()));
        let previous = attrs.get(name).map(|old| old.len());
        // `simple_xattr_set` tests the flag BITS, and tests CREATE first:
        // passing both is not EINVAL, it is EEXIST when the attribute is
        // there and ENODATA when it is not.
        let refusal = if previous.is_some() {
            (flags & XATTR_CREATE != 0).then_some(FsError::Busy)
        } else {
            (flags & XATTR_REPLACE != 0).then_some(FsError::NotFound)
        };
        if let Some(error) = refusal {
            drop(guard);
            lease.uncharge_xattr(charge);
            return Err(error);
        }
        let replaced = attrs.insert(ArenaString::copy_from_str(name), stored);
        drop(guard);
        drop(replaced);
        if let Some(old_len) = previous {
            lease.uncharge_xattr(simple_xattr_space(name, old_len));
        }
        Ok(())
    }

    fn get(&self, name: &str) -> Result<Vec<u8>, FsError> {
        self.raw_get(name).ok_or(FsError::NotFound)
    }

    fn list(&self) -> Vec<u8> {
        // As long as a program makes it: listed into a buffer that was
        // allocated with the lock free.
        let mut list = Vec::new();
        loop {
            let guard = self.entries.lock();
            let Some(attrs) = guard.as_ref() else {
                return list;
            };
            let length: usize = attrs.keys().map(|name| name.len() + 1).sum();
            if length > list.capacity() {
                drop(guard);
                list.reserve(length);
                continue;
            }
            for name in attrs.keys() {
                list.extend_from_slice(name.as_bytes());
                list.push(0);
            }
            return list;
        }
    }

    fn remove(&self, lease: &InodeLease, name: &str, allow_user: bool) -> Result<(), FsError> {
        // A remove carries MAY_WRITE, so `user.*` on a symlink or device
        // node is EPERM whether or not the attribute is there.
        Self::check_name(name, allow_user)?;
        match self.raw_remove(name) {
            Some(value) => {
                lease.uncharge_xattr(simple_xattr_space(name, value.len()));
                Ok(())
            }
            None => Err(FsError::NotFound),
        }
    }

    // ── uncharged accessors, for POSIX ACLs ───────────────────────────
    //
    // A tmpfs ACL is not a `simple_xattr`: `simple_set_acl` stores it in
    // the inode's cached-ACL pointer and `shmem_xattr_handler_set` never
    // sees it, so it costs no inode space. NARF keeps the encoded blob in
    // the same map for storage, and these three skip the accounting to
    // match.

    fn raw_get(&self, name: &str) -> Option<Vec<u8>> {
        let mut out = Vec::new();
        loop {
            let guard = self.entries.lock();
            let value = guard.as_ref()?.get(name)?;
            let length = value.len();
            if length > out.capacity() {
                drop(guard);
                out.reserve(length);
                continue;
            }
            out.extend_from_slice(value);
            return Some(out);
        }
    }

    fn raw_insert(&self, name: &str, value: Vec<u8>) {
        let value = value.into_iter().collect();
        let replaced = self
            .entries
            .lock()
            .get_or_insert_with(|| TcbBox::new(TcbMap::new()))
            .insert(ArenaString::copy_from_str(name), value);
        drop(replaced);
    }

    fn raw_remove(&self, name: &str) -> Option<Vec<u8>> {
        let removed = self.entries.lock().as_mut()?.remove(name);
        removed.map(|value| value.as_slice().to_vec())
    }
}

/// `fs/xattr.c::do_setxattr` -> `fs/posix_acl.c::do_set_acl` ->
/// `vfs_set_acl` -> `set_posix_acl` -> `simple_set_acl`, collapsed onto one
/// node and shared by every `MemFs` inode that can hold an ACL.
///
/// `value` is the raw `system.posix_acl_{access,default}` payload. An EMPTY
/// value, or a well-formed header with zero entries, removes the ACL:
/// `do_set_acl` only decodes `if (size)`, and `posix_acl_from_xattr`
/// returns NULL for a zero-entry header, so both reach
/// `vfs_set_acl(..., NULL)`.
///
/// `setxattr`'s `XATTR_CREATE`/`XATTR_REPLACE` flags are deliberately
/// ignored — `do_setxattr` drops them on the POSIX-ACL path, passing only
/// name/value/size to `do_set_acl`.
///
/// `is_dir` is `set_posix_acl`'s
/// `if (type == ACL_TYPE_DEFAULT && !S_ISDIR(inode->i_mode)) return acl ?
/// -EACCES : 0;` — a default ACL is storable only on a directory, which is
/// what makes `setfacl -d` a directory-only operation and what stops the
/// inheritance chain at the first non-directory.
///
/// `set_posix_acl`'s other check — `inode_owner_or_capable()`, `-EPERM`
/// otherwise — is NOT here, because `FileOps`/`DirOps` methods carry no
/// credential to test it against. It lives in the syscall layer instead, in
/// `xattr_permission_check`, which routes the POSIX-ACL names to
/// `inode_owner_or_capable` and everything else to `xattr_permission`, as
/// `do_setxattr` does.
///
/// This used to say that nothing called it there yet, "so today any task
/// that can reach the inode can set its ACL". That stopped being true when
/// the xattr permission gate landed; a doc comment asserting a missing
/// permission check is worth keeping accurate in both directions.
///
/// The `default_on_file` arm above is deliberately left to this function
/// rather than the gate: `set_posix_acl` tests it FIRST and answers
/// `acl ? -EACCES : 0` without consulting the owner, so putting EPERM in
/// front of it would invert Linux's precedence.
fn memfs_set_acl(
    xattrs: &Xattrs,
    perms: &AtomicU32,
    owner: (u32, u32),
    is_dir: bool,
    ty: AclType,
    value: &[u8],
) -> Result<(), FsError> {
    let (uid, gid) = owner;
    let acl = if value.is_empty() {
        None
    } else {
        PosixAcl::from_xattr(value)?
    };
    if ty == AclType::Default {
        if !is_dir {
            return match acl {
                Some(_) => Err(FsError::PermissionDenied),
                None => Ok(()),
            };
        }
        // A default ACL is inherited, never enforced, so unlike the access
        // ACL it does not touch the directory's mode.
        return match acl {
            Some(acl) => {
                acl.valid()?;
                xattrs.raw_insert(XATTR_NAME_POSIX_ACL_DEFAULT, acl.to_xattr());
                Ok(())
            }
            None => {
                xattrs.raw_remove(XATTR_NAME_POSIX_ACL_DEFAULT);
                Ok(())
            }
        };
    }
    let acl = match acl {
        Some(acl) => acl,
        None => {
            xattrs.raw_remove(XATTR_NAME_POSIX_ACL_ACCESS);
            return Ok(());
        }
    };
    acl.valid()?;
    // `simple_set_acl` -> `posix_acl_update_mode`: the mode's low 9 bits
    // become whatever the ACL says, and an ACL that is exactly expressible
    // as mode bits is not stored at all.
    //
    // The `in_group_or_capable()` half drops S_ISGID when the caller is
    // neither in the file's group nor CAP_FSETID-privileged. No `FileOps`
    // method carries a credential, so the answer comes from the syscall
    // layer through [`crate::caller_in_group_or_capable`] — which fails
    // closed, and closed here means DROPPING the bit.
    let (mode, stored) = crate::posix_acl::posix_acl_update_mode(
        (perms.load(Ordering::Relaxed) & 0o7777) as u16,
        acl,
        crate::caller_in_group_or_capable(uid, gid),
    )?;
    match stored {
        Some(acl) => xattrs.raw_insert(XATTR_NAME_POSIX_ACL_ACCESS, acl.to_xattr()),
        None => {
            xattrs.raw_remove(XATTR_NAME_POSIX_ACL_ACCESS);
        }
    }
    perms.store(mode as u32, Ordering::Relaxed);
    Ok(())
}

/// `posix_acl_chmod` for an inode whose access ACL is in `xattrs`.
fn memfs_acl_chmod(xattrs: &Xattrs, perms: u16) -> Result<(), FsError> {
    if let Some(raw) = xattrs.raw_get(XATTR_NAME_POSIX_ACL_ACCESS) {
        // The stored blob is always a canonical `to_xattr()` of an ACL that
        // already passed `valid()` in `memfs_set_acl`, so the decode cannot
        // fail; the non-matching arm is unreachable rather than a silent skip
        // of a corrupt ACL.
        if let Ok(Some(mut acl)) = PosixAcl::from_xattr(&raw) {
            acl.chmod_masq(perms)?;
            xattrs.raw_insert(XATTR_NAME_POSIX_ACL_ACCESS, acl.to_xattr());
        }
    }
    Ok(())
}

/// Default permission bits for a freshly minted `MemFile`: 0o666
/// (rw-rw-rw-), owned by root (0, 0). This preserves the historical
/// "root-can-do-anything, everyone has rw" behaviour so DAC enforcement
/// only bites when a file is explicitly minted with tighter perms.
const DEFAULT_PERMS: u16 = 0o666;

/// Monotonic inode allocator for in-memory nodes. Every `MemFile` /
/// `MemDir` / `MemSymlink` claims a unique, stable `st_ino` at
/// construction so distinct nodes never alias. This is load-bearing for
/// more than musl's DSO dedup: systemd's `rm_rf` refuses to descend when
/// a directory and its parent share `(st_dev, st_ino)` (its "you've hit a
/// filesystem root" guard). Previously every tmpfs node reported `ino 0`
/// (the size-0/mtime-0 synthetic fallback for directories), so every
/// `mkdir`-created temp subdir looked like `/` and systemd aborted with
/// "Attempted to remove entire root file system". The base is deliberately
/// high because NARF reports `st_dev = 0` for every mount, so a low base
/// would collide with ext2's small inode numbers (root = 2).
static NEXT_INO: AtomicU64 = AtomicU64::new(0x1000_0000);

/// Claim the next unique in-memory inode number.
fn alloc_ino() -> u64 {
    NEXT_INO.fetch_add(1, Ordering::Relaxed)
}

/// What a tmpfs file has at an index: a page, or the entry of the slot of swap that it went
/// to.
///
/// The page is a frame, not a heap allocation, because that is what makes
/// `MAP_SHARED` coherent: `FileOps::mmap_fault` hands this exact frame to
/// the address space, so the bytes a mapping stores ARE the file's bytes.
/// On Linux the same object — the page-cache folio — is what `read`,
/// `write` and the PTE all reach.
///
/// Access goes through raw pointers ([`copy_out`]) rather than a `&[u8]`/`&mut [u8]`
/// slice on purpose. Once handed to `mmap_fault` the page can be written
/// by userspace at any moment, which is precisely what `MAP_SHARED` means,
/// so no Rust reference to it could honestly claim the aliasing guarantees
/// a slice carries.
struct FilePage {
    page: ShmemPage,
    /// The `fallocate` call that made this page while nobody has stored to or
    /// mapped it since (Linux: the folio is not uptodate), otherwise 0. If that
    /// call fails it takes the page back.
    fallocated: u32,
    /// It could not be read back from swap, and its block was given back
    /// (`shmem_set_folio_swapin_error`).
    uncharged: bool,
    /// Its part of `vm_committed_as`.
    _commit: narf_memory::commit::CommittedPage,
}

/// Copy `out.len()` bytes out of the page at `phys`, from `within` on.
fn copy_out(phys: PhysAddr, within: usize, out: &mut [u8]) {
    debug_assert!(within + out.len() <= PAGE_SIZE as usize);
    // SAFETY: the range is inside the frame (asserted above), which the file has while
    // its lock is held, as it is here, and `out` cannot alias it — it is a
    // caller-owned buffer, never a mapping of this frame.
    unsafe {
        let from = phys.kernel_mut_ptr::<u8>().add(within);
        core::ptr::copy_nonoverlapping(from, out.as_mut_ptr(), out.len());
    }
}

/// Copy `src` into the page at `phys`.
fn copy_in(phys: PhysAddr, within: usize, src: &[u8]) {
    debug_assert!(within + src.len() <= PAGE_SIZE as usize);
    // SAFETY: as `copy_out`. A user mapping may be writing the same frame concurrently.
    unsafe {
        let to = phys.kernel_mut_ptr::<u8>().add(within);
        core::ptr::copy_nonoverlapping(src.as_ptr(), to, src.len());
    }
    // `shmem_write_end`, `flush_dcache_folio`: the bytes may be instructions.
    narf_memory::icache::flush_dcache_page(phys);
}

/// Zero `[within, within + len)` of the page at `phys`.
fn zero_range(phys: PhysAddr, within: usize, len: usize) {
    debug_assert!(within + len <= PAGE_SIZE as usize);
    // SAFETY: as `copy_out`.
    unsafe {
        core::ptr::write_bytes(phys.kernel_mut_ptr::<u8>().add(within), 0, len);
    }
    narf_memory::icache::flush_dcache_page(phys);
}

/// Pages that one hold of a file's data lock allocates or takes out: as many
/// as a write brings at a time. The lock keeps interrupts off, so a call over a
/// long range takes it once for each such step.
const STEP_PAGES: usize = 16;

/// After how many steps a long `fallocate` lets other tasks run.
const STEPS_PER_YIELD: usize = 32;

struct FileData {
    len: u64,
    pages: TcbMap<u64, FilePage>,
    /// How many pages a truncate took out of the file and has not let go yet.
    /// They are charged until it has.
    leaving: u64,
    /// How many of `pages` have no block any more ([`FilePage::uncharged`]).
    lost: u64,
    /// The `fallocate` calls that are under way, by their number.
    calls: TcbMap<u32, Preallocation>,
}

/// `struct shmem_falloc`.
#[derive(Copy, Clone, Debug, Default)]
struct Preallocation {
    /// `nr_falloced`: pages that it has made.
    made: u64,
    /// `nr_unswapped`: how often reclaim asked for one of them.
    unswapped: u64,
}

impl FileData {
    /// An empty file: no pages, no length.
    fn empty() -> Self {
        Self {
            len: 0,
            pages: TcbMap::new(),
            leaving: 0,
            lost: 0,
            calls: TcbMap::new(),
        }
    }

    /// How many blocks the file is charged for.
    fn charged(&self) -> u64 {
        self.pages.len() as u64 - self.lost + self.leaving
    }

    /// Read into `buf` up to the first page that is not in memory. How much was read, and
    /// that page.
    fn read(&self, offset: u64, buf: &mut [u8]) -> (usize, Option<(u64, Away)>) {
        if offset >= self.len {
            return (0, None);
        }
        let available = self.len - offset;
        let count = core::cmp::min(buf.len() as u64, available) as usize;
        let mut copied = 0;
        while copied < count {
            let absolute = offset + copied as u64;
            let index = absolute / PAGE_SIZE;
            let within = (absolute % PAGE_SIZE) as usize;
            let chunk = core::cmp::min(count - copied, PAGE_SIZE as usize - within);
            let out = &mut buf[copied..copied + chunk];
            match self.pages.get(&index).map(|page| page.page.readable()) {
                Some(Ok(phys)) => {
                    if within == 0 {
                        // `shmem_file_read_iter`.
                        narf_memory::active::mark_accessed(phys, 1);
                    }
                    copy_out(phys, within, out);
                }
                Some(Err(away)) => return (copied, Some((index, away))),
                // A hole.
                None => out.fill(0),
            }
            copied += chunk;
        }
        (count, None)
    }

    fn missing_pages(&self, offset: u64, len: usize) -> Result<Vec<u64>, FsError> {
        if len == 0 {
            return Ok(Vec::new());
        }
        let end = offset
            .checked_add(len as u64)
            .and_then(|value| value.checked_sub(1))
            .ok_or(FsError::NoSpace)?;
        let first = offset / PAGE_SIZE;
        let last = end / PAGE_SIZE;
        Ok((first..=last)
            .filter(|index| !self.pages.contains_key(index))
            .collect())
    }

    /// The first of the pages `[first, stop)` that the file has but that nobody can write to
    /// now.
    fn first_away(&mut self, first: u64, stop: u64) -> Option<(u64, Away)> {
        let index = self
            .pages
            .range(first..stop)
            .find(|(_, page)| page.page.is_away())
            .map(|(index, _)| *index)?;
        let away = self.pages.get_mut(&index)?.page.get().err()?;
        Some((index, away))
    }

    fn call(&mut self, call: u32) -> Option<&mut Preallocation> {
        self.calls.get_mut(&call)
    }
}

/// The pages of a file, where reclaim finds them (`i_mapping`, `struct shmem_inode_info`).
struct FilePages {
    info: ShmemInfo,
    data: IrqSafeSpinLock<FileData>,
}

impl FilePages {
    /// An empty file. `stays`: its pages never go to swap.
    fn new(stays: bool) -> TcbArc<Self> {
        TcbArc::new(Self {
            info: ShmemInfo::new(stays),
            data: IrqSafeSpinLock::new(FileData::empty()),
        })
    }

    fn lock(&self) -> IrqSafeSpinLockGuard<'_, FileData> {
        self.data.lock()
    }
}

impl ShmemFile for FilePages {
    fn info(&self) -> &ShmemInfo {
        &self.info
    }

    fn with_page(&self, index: u64, f: &mut dyn FnMut(&mut ShmemPage)) {
        if let Some(page) = self.lock().pages.get_mut(&index) {
            f(&mut page.page);
            if page.page.swapped().is_some() {
                // `shmem_writeout` makes it a page of zeros like any other.
                page.fallocated = 0;
            }
        }
    }

    fn walk(&self, from: u64, visit: &mut dyn FnMut(u64, &ShmemPage) -> bool) {
        let data = self.lock();
        for (index, page) in data.pages.range(from..) {
            if !visit(*index, &page.page) {
                return;
            }
        }
    }

    /// What a `fallocate` has just made is not worth a slot, as that call may take it back.
    /// If there is too little memory, it does so ([`MemFile::preallocate_all`]).
    fn refuses(&self, index: u64) -> bool {
        let mut data = self.lock();
        let call = data.pages.get(&index).map_or(0, |page| page.fallocated);
        match data.call(call) {
            Some(running) => {
                running.unswapped += 1;
                true
            }
            None => false,
        }
    }
}

/// A `fallocate` call under way, until this is dropped.
struct RunningCall<'a> {
    pages: &'a FilePages,
    call: u32,
}

impl<'a> RunningCall<'a> {
    fn begin(pages: &'a FilePages) -> Self {
        static NEXT_CALL: AtomicU32 = AtomicU32::new(1);
        let call = NEXT_CALL.fetch_add(1, Ordering::Relaxed).max(1);
        pages.lock().calls.insert(call, Preallocation::default());
        Self { pages, call }
    }
}

impl Drop for RunningCall<'_> {
    fn drop(&mut self) {
        self.pages.lock().calls.remove(&self.call);
    }
}

/// How long a call has waited for pages that are away.
#[derive(Default)]
struct Waited {
    tries: u32,
    waits: PageWaits,
}

/// `SHMEM_FL_USER_MODIFIABLE`: the flags that a tmpfs inode can have.
const SHMEM_FL_USER_MODIFIABLE: u32 =
    crate::FS_IMMUTABLE_FL | crate::FS_APPEND_FL | crate::FS_NODUMP_FL | crate::FS_NOATIME_FL;
/// `SHMEM_FL_INHERITED`: those that a new inode gets from its directory.
const SHMEM_FL_INHERITED: u32 = crate::FS_NODUMP_FL | crate::FS_NOATIME_FL;
/// Those that `shmem_getattr` reports.
const SHMEM_STATX_FL: u32 = crate::FS_IMMUTABLE_FL | crate::FS_APPEND_FL | crate::FS_NODUMP_FL;

/// `shmem_fileattr_set`.
fn store_fileattr(flags: &AtomicU32, times: &Times, attr: FileAttr) -> Result<(), FsError> {
    if attr.has_fsx() || attr.flags & !SHMEM_FL_USER_MODIFIABLE != 0 {
        return Err(FsError::OperationNotSupported);
    }
    flags
        .compare_exchange(
            attr.old_flags,
            attr.flags,
            Ordering::AcqRel,
            Ordering::Acquire,
        )
        .map_err(|_| FsError::TryAgain)?;
    times.touch_ctime();
    Ok(())
}

/// In-memory file: a sparse, page-indexed byte buffer behind a lock, plus
/// per-node DAC metadata (low-9 permission bits + owner uid/gid).
struct MemFile {
    /// Unique, stable inode number (see [`NEXT_INO`]). Immutable after
    /// construction — a plain `u64`, not an atomic, per the per-node
    /// heap-cost note on the metadata fields below.
    ino: u64,
    data: TcbArc<FilePages>,
    _inode_lease: InodeLease,
    /// DAC metadata as lock-free atomics — kept deliberately small: a
    /// MemFs node is created for every file in the kernel-test suite, so
    /// three spinlocks here (vs three `AtomicU32`) measurably grew the
    /// suite's heap footprint and tipped its margin. `perms` holds the
    /// low-9 rwxrwxrwx bits; `uid`/`gid` the owner. Relaxed ordering is
    /// fine — this is independent metadata, not a synchronisation point.
    perms: AtomicU32,
    uid: AtomicU32,
    gid: AtomicU32,
    /// The three inode timestamps as wall-clock nanoseconds since the
    /// epoch. Three 8-byte atomics per node — deliberately NOT a lock, per
    /// the heap-margin note above. mtime is stamped by `write` and set
    /// explicitly through `FileOps::set_times` (utimensat/utime/utimes);
    /// ctime moves with every metadata change; atime when the VFS says so.
    times: Times,
    /// `chattr` flags ([`SHMEM_FL_USER_MODIFIABLE`]). One more
    /// `AtomicU32` per node, and the same reasoning as the DAC atoms
    /// above: a lock here would cost more than the field is worth.
    iflags: AtomicU32,
    /// Hard links to this inode. Starts at 1 for a named file and at **0**
    /// for an `O_TMPFILE` inode — Linux creates that one with
    /// `inode->i_nlink == 0` and `linkat(AT_EMPTY_PATH)` is what raises it,
    /// so `fstat` on the fd reporting 0 is the documented way to tell an
    /// unlinked temporary apart from a named file.
    nlink: AtomicU32,
    /// Linux's `I_LINKABLE`: this inode has never had a name and may still be
    /// given its first. Set by `tmpfile`, cleared by that first link and by
    /// `O_EXCL`. A file that lost its last name does not have it.
    linkable: AtomicBool,
    /// True when this node is a bound AF_UNIX socket (created by `bind()`
    /// on a pathname address). `stat`/`enumerate` then report S_IFSOCK so
    /// `stat`/`[ -S ]`/`ls -l`/`unlink` on the socket path behave like
    /// Linux (a pathname socket is a real filesystem inode). Immutable
    /// after creation — a plain `bool`, not an atomic, to stay off the
    /// per-node heap-cost path the atomics above were chosen for.
    sock: bool,
    xattrs: Xattrs,
    /// `SHMEM_I(inode)->policy`: what `mbind` gave the file's pages.
    policy: narf_memory::SharedPolicy,
}

impl MemFile {
    /// Mint a `MemFile` with default perms (0o666) and owner (0, 0).
    /// The filesystem instance this inode belongs to — NARF's `inode->i_sb`.
    /// Compared by `Arc` identity, never dereferenced for the comparison.
    fn superblock(&self) -> &TcbArc<MemSuper> {
        &self._inode_lease.superblock
    }

    fn new(superblock: &TcbArc<MemSuper>, bytes: &[u8]) -> Result<Self, FsError> {
        Self::new_with_attrs(superblock, bytes, DEFAULT_PERMS, 0, 0)
    }

    fn new_with_attrs(
        superblock: &TcbArc<MemSuper>,
        bytes: &[u8],
        perms: u16,
        uid: u32,
        gid: u32,
    ) -> Result<Self, FsError> {
        let inode_lease = superblock.reserve_inode(uid, gid)?;
        let file = MemFile {
            ino: alloc_ino(),
            data: FilePages::new(superblock.keeps_pages()),
            _inode_lease: inode_lease,
            perms: AtomicU32::new((perms & 0o7777) as u32),
            uid: AtomicU32::new(uid),
            gid: AtomicU32::new(gid),
            times: Times::now(),
            nlink: AtomicU32::new(1),
            linkable: AtomicBool::new(false),
            iflags: AtomicU32::new(0),
            sock: false,
            xattrs: Xattrs::new(),
            policy: narf_memory::SharedPolicy::new(),
        };
        // `mpol_shared_policy_init`. Without memory for it the file has none.
        let mpol = *superblock.mpol.lock();
        if mpol.is_some() {
            let _ = file.policy.set(0, i64::MAX as u64 / PAGE_SIZE + 1, mpol);
        }
        if !bytes.is_empty() {
            // A seed is all-or-nothing: unlike a userspace write there is no
            // caller to hand a short count back to, so a partial fill would
            // silently create a truncated file. Dropping `file` here
            // releases both its inode and whatever blocks it did get.
            if file.write_all(0, bytes)? != bytes.len() {
                return Err(FsError::NoSpace);
            }
        }
        Ok(file)
    }

    /// Mint a `MemFile` with explicit perms + owner. Used to seed files
    /// that must enforce a real DAC boundary (e.g. /etc/shadow 0600).
    fn with_perms_owner(bytes: Vec<u8>, perms: u16, uid: u32, gid: u32) -> Self {
        let superblock = MemSuper::new(MemFsKind::Generic, None, None);
        let file = MemFile {
            ino: alloc_ino(),
            data: FilePages::new(true),
            _inode_lease: superblock
                .reserve_inode(uid, gid)
                .expect("unlimited memfs inode reservation"),
            perms: AtomicU32::new((perms & 0o7777) as u32),
            uid: AtomicU32::new(uid),
            gid: AtomicU32::new(gid),
            times: Times::now(),
            nlink: AtomicU32::new(1),
            linkable: AtomicBool::new(false),
            iflags: AtomicU32::new(0),
            sock: false,
            xattrs: Xattrs::new(),
            policy: narf_memory::SharedPolicy::new(),
        };
        let written = file
            .write_all(0, &bytes)
            .expect("unlimited memfs seed write");
        assert_eq!(written, bytes.len(), "unlimited memfs seed write was short");
        file
    }

    /// Mint a pathname-AF_UNIX-socket node (S_IFSOCK) with the given perms.
    fn new_socket(
        superblock: &TcbArc<MemSuper>,
        perms: u16,
        uid: u32,
        gid: u32,
    ) -> Result<Self, FsError> {
        Ok(MemFile {
            ino: alloc_ino(),
            data: FilePages::new(true),
            _inode_lease: superblock.reserve_inode(uid, gid)?,
            perms: AtomicU32::new((perms & 0o7777) as u32),
            uid: AtomicU32::new(uid),
            gid: AtomicU32::new(gid),
            times: Times::now(),
            nlink: AtomicU32::new(1),
            linkable: AtomicBool::new(false),
            iflags: AtomicU32::new(0),
            sock: true,
            xattrs: Xattrs::new(),
            policy: narf_memory::SharedPolicy::new(),
        })
    }

    /// Stamp mtime (and, as `file_update_time` does, ctime) = wall-now.
    /// Called on every successful write so `make`-style newer-than
    /// comparisons see fresh build outputs as newer than their sources.
    fn touch_mtime_now(&self) {
        self.times.touch_mtime();
    }

    /// A zeroed page for `index`. It does not wait for memory: its callers hold
    /// the file's lock.
    ///
    /// No frame is -ENOMEM (`shmem_get_folio_gfp`), not -ENOSPC: a fault
    /// must wait for reclaim (`VM_FAULT_OOM`), not die of SIGBUS as it
    /// would for a full mount. A page that `vm.overcommit_memory`
    /// does not allow is -ENOSPC (`shmem_inode_acct_blocks`).
    fn alloc_zero_page(&self, index: u64) -> Result<FilePage, FsError> {
        let commit = narf_memory::commit::CommittedPage::new().map_err(|_| FsError::NoSpace)?;
        let page = self.alloc_page(index).map_err(|_| FsError::OutOfMemory)?;
        Ok(FilePage {
            page,
            fallocated: 0,
            uncharged: false,
            _commit: commit,
        })
    }

    /// The memory of a page is charged to the memory cgroup of the task that
    /// creates it (Linux `shmem_alloc_and_add_folio`). The file's policy for the
    /// page places it, and under an interleave policy the inode number plus its
    /// index (`shmem_get_pgoff_policy`).
    fn alloc_page(&self, index: u64) -> Result<ShmemPage, narf_memory::FrameAllocError> {
        ShmemPage::alloc(
            self.policy.at(index),
            self.ino.wrapping_add(index),
            self.data.info.stays(),
        )
    }

    /// Give the file `page` at `index`, where it has none.
    fn add_page(&self, data: &mut FileData, index: u64, page: FilePage) {
        self.data.info.list(|| {
            let file: TcbWeak<dyn ShmemFile> = TcbArc::<FilePages>::downgrade(&self.data);
            file
        });
        self.data.info.place(&page.page, index);
        data.pages.insert(index, page);
    }

    /// Give the file a zeroed page at `index`, where it has none, with a block.
    fn add_zero_page(&self, data: &mut FileData, index: u64) -> Result<(), FsError> {
        let (uid, gid) = self.owners();
        let superblock = &self._inode_lease.superblock;
        superblock.reserve_blocks(uid, gid, 1)?;
        match self.alloc_zero_page(index) {
            Ok(page) => {
                self.add_page(data, index, page);
                Ok(())
            }
            Err(error) => {
                superblock.release_blocks(uid, gid, 1);
                Err(error)
            }
        }
    }

    /// Have the page at `index` in memory again, which was `away`, so that it is worth
    /// trying once more. Call it without the file's lock.
    fn bring_back(&self, index: u64, away: Away, waited: &mut Waited) -> Result<(), FsError> {
        match shmem::bring_back(&*self.data, index, away, &mut waited.tries) {
            Ok(_) => Ok(()),
            Err(ShmemError::NoMemory(error)) if waited.waits.again(Err(error)) => Ok(()),
            Err(ShmemError::Io) => {
                self.uncharge_lost(index);
                Err(FsError::Io(narf_block::BlockError::IOError))
            }
            Err(ShmemError::Busy) => Err(FsError::Busy),
            Err(_) => Err(FsError::OutOfMemory),
        }
    }

    /// "Don't treat swapin error folio as alloced" (`shmem_set_folio_swapin_error`).
    fn uncharge_lost(&self, index: u64) {
        let mut data = self.data.lock();
        let lost = (data.pages.get_mut(&index))
            .filter(|page| page.page.is_lost() && !page.uncharged)
            .map(|page| page.uncharged = true)
            .is_some();
        if lost {
            data.lost += 1;
            self.release_blocks(&data, 1);
        }
    }

    /// The first of pages `[first, stop)` that the file has not could not be
    /// had. Wait until there may be memory for it again where the memory policy
    /// puts it. Call it without the file's lock. `false`: give up with
    /// `OutOfMemory`.
    fn wait_for_page(&self, first: u64, stop: u64, waits: &mut PageWaits) -> bool {
        let mut index = first;
        for (page, _) in self.data.lock().pages.range(first..stop) {
            if *page != index {
                break;
            }
            index += 1;
        }
        waits.again(self.alloc_page(index).map(drop))
    }

    /// The whole of `write(2)`. What comes before a page that cannot be had is written.
    fn write_all(&self, offset: u64, buf: &[u8]) -> Result<usize, FsError> {
        let mut waited = Waited::default();
        let mut written = 0;
        let error = loop {
            let at = offset.saturating_add(written as u64);
            match self.write_inner(at, &buf[written..]) {
                Ok((count, away)) => {
                    written += count;
                    let Some((index, away)) = away else {
                        return Ok(written);
                    };
                    if let Err(error) = self.bring_back(index, away, &mut waited) {
                        break error;
                    }
                }
                // Nothing was written, so it is the first page.
                Err(FsError::OutOfMemory)
                    if self.wait_for_page(
                        at / PAGE_SIZE,
                        at / PAGE_SIZE + 1,
                        &mut waited.waits,
                    ) => {}
                Err(error) => break error,
            }
        };
        if written == 0 {
            Err(error)
        } else {
            Ok(written)
        }
    }

    /// Write `buf` at `offset`, returning how much of it landed.
    ///
    /// A write that runs out of room part-way returns a SHORT COUNT, not an
    /// error. `mm/filemap.c::generic_perform_write` — the loop tmpfs's
    /// `shmem_file_write_iter` runs — breaks out of its per-folio loop when
    /// `write_begin` fails and ends with:
    ///
    /// ```text
    /// if (!written)
    ///         return status;
    /// iocb->ki_pos += written;
    /// return written;
    /// ```
    ///
    /// so the error surfaces only when nothing at all was written; the next
    /// write is the one that reports ENOSPC. All-or-nothing was visibly
    /// wrong: `cp` onto a nearly-full `/tmp` left an EMPTY file and
    /// reported ENOSPC, where Linux fills the filesystem and reports the
    /// short write.
    ///
    /// The common case still charges every page it needs in one go; the
    /// per-page walk is only the fallback once that bulk reservation has
    /// been refused, so a successful write takes the superblock counters
    /// exactly once regardless of size.
    ///
    /// Nor does it go past a page that is in swap or on its way there. It says which that
    /// is, unless there was no room for what comes before.
    fn write_inner(
        &self,
        offset: u64,
        buf: &[u8],
    ) -> Result<(usize, Option<(u64, Away)>), FsError> {
        let end = offset
            .checked_add(buf.len() as u64)
            .ok_or(FsError::NoSpace)?;
        let mut data = self.data.lock();
        // With the data locked: `set_owners` moves what is charged by then.
        let (uid, gid) = self.owners();
        let away = data.first_away(offset / PAGE_SIZE, end.div_ceil(PAGE_SIZE));
        let end = away.map_or(end, |(index, _)| offset.max(index * PAGE_SIZE));
        let buf = &buf[..(end - offset) as usize];
        if buf.is_empty() {
            return Ok((0, away));
        }
        let missing = data.missing_pages(offset, buf.len())?;
        let count = missing.len() as u64;
        let superblock = &self._inode_lease.superblock;
        let bulk = superblock.reserve_blocks(uid, gid, count);
        if bulk.is_ok() {
            let mut allocated = Vec::new();
            let mut failure = None;
            if allocated.try_reserve_exact(missing.len()).is_err() {
                failure = Some(FsError::NoSpace);
            } else {
                for index in missing {
                    match self.alloc_zero_page(index) {
                        Ok(page) => allocated.push((index, page)),
                        Err(error) => {
                            failure = Some(error);
                            break;
                        }
                    }
                }
            }
            match failure {
                None => {
                    for (index, page) in allocated {
                        self.add_page(&mut data, index, page);
                    }
                    let copied = Self::fill_pages(&mut data, offset, buf);
                    debug_assert_eq!(copied, buf.len());
                    data.len = core::cmp::max(data.len, end);
                    // Publish the new generation before the data lock opens.
                    // A mapper which observes the mutated bytes can therefore
                    // never validate an idle fallback page against the
                    // preceding generation.
                    drop(data);
                    self.touch_mtime_now();
                    return Ok((buf.len(), away));
                }
                Some(error) => {
                    // The heap, not the mount, ran out. Hand the blocks back
                    // and fall through to the page-at-a-time walk, which can
                    // still place whatever pages it does manage to allocate.
                    drop(allocated);
                    superblock.release_blocks(uid, gid, count);
                    let _ = error;
                }
            }
        }
        // Slow path: charge and materialise one page at a time, in ascending
        // order, so what lands is the PREFIX of the write — a short write is
        // only meaningful if the bytes that made it are the first ones.
        let mut written = 0usize;
        let mut refusal = bulk.err();
        while written < buf.len() {
            let absolute = offset + written as u64;
            let index = absolute / PAGE_SIZE;
            let within = (absolute % PAGE_SIZE) as usize;
            let chunk = core::cmp::min(buf.len() - written, PAGE_SIZE as usize - within);
            if !data.pages.contains_key(&index) {
                if let Err(error) = self.add_zero_page(&mut data, index) {
                    refusal = Some(error);
                    break;
                }
            }
            written += Self::fill_pages(&mut data, absolute, &buf[written..written + chunk]);
        }
        if written == 0 {
            // `if (!written) return status;`
            return Err(refusal.unwrap_or(FsError::NoSpace));
        }
        data.len = core::cmp::max(data.len, offset + written as u64);
        drop(data);
        self.touch_mtime_now();
        Ok((written, away.filter(|_| written == buf.len())))
    }

    /// Copy `buf` into pages that are already materialised, returning the
    /// byte count. The caller guarantees every page in range exists and is in memory.
    fn fill_pages(data: &mut FileData, offset: u64, buf: &[u8]) -> usize {
        let mut copied = 0;
        while copied < buf.len() {
            let absolute = offset + copied as u64;
            let index = absolute / PAGE_SIZE;
            let within = (absolute % PAGE_SIZE) as usize;
            let chunk = core::cmp::min(buf.len() - copied, PAGE_SIZE as usize - within);
            let page = data
                .pages
                .get_mut(&index)
                .expect("write reserved every missing page");
            page.fallocated = 0;
            let phys = page.page.get().expect("every page is in memory");
            copy_in(phys, within, &buf[copied..copied + chunk]);
            copied += chunk;
        }
        copied
    }

    fn punch_hole(&self, offset: u64, len: u64) -> Result<(), FsError> {
        let end = offset.checked_add(len).ok_or(FsError::InvalidData)?;
        // The pages wholly inside the hole go, the ends of the others are zeroed.
        let first = offset.div_ceil(PAGE_SIZE);
        let stop = (end / PAGE_SIZE).max(first);
        for index in [offset / PAGE_SIZE, end / PAGE_SIZE] {
            let page_start = index * PAGE_SIZE;
            let from = offset.saturating_sub(page_start).min(PAGE_SIZE);
            let to = (end - page_start).min(PAGE_SIZE);
            if from < to && to - from < PAGE_SIZE {
                self.zero_part(index, from as usize, (to - from) as usize)?;
            }
        }
        // Revoke installed PTEs from the punch's first page before its
        // pages leave the file, mirroring ext2's hole punch; a page left
        // mapped would keep serving what is no longer the file's.
        crate::unmap_mapping_range(self, (offset / PAGE_SIZE) * PAGE_SIZE)?;
        self.remove_pages(first, stop, |_| true);
        Ok(())
    }

    /// Zero a part of the page at `index`, if there is one. If it is in swap, it comes back
    /// for that (`shmem_get_partial_folio`). One that is lost stays as it is.
    fn zero_part(&self, index: u64, within: usize, len: usize) -> Result<(), FsError> {
        let mut waited = Waited::default();
        loop {
            let away = {
                let mut data = self.data.lock();
                match data.pages.get_mut(&index).map(|page| page.page.get()) {
                    Some(Ok(phys)) => {
                        zero_range(phys, within, len);
                        return Ok(());
                    }
                    Some(Err(away)) => away,
                    None => return Ok(()),
                }
            };
            match self.bring_back(index, away, &mut waited) {
                Err(FsError::Io(_)) => return Ok(()),
                other => other?,
            }
        }
    }

    /// The page at `index`, which stays in memory until what this returns is dropped. `None`
    /// if the file has none there, or lost it.
    fn hold_page(&self, index: u64) -> Result<Option<UserPagePin>, FsError> {
        let mut waited = Waited::default();
        loop {
            let away = {
                let mut data = self.data.lock();
                match data.pages.get_mut(&index).map(|page| page.page.get()) {
                    Some(Ok(phys)) => {
                        // SAFETY: the file has this allocator page, and its lock, which is
                        // held here, keeps it from letting go of it.
                        return Ok(Some(unsafe { UserPagePin::retain_ram(phys) }));
                    }
                    Some(Err(away)) => away,
                    None => return Ok(None),
                }
            };
            match self.bring_back(index, away, &mut waited) {
                Err(FsError::Io(_)) => return Ok(None),
                other => other?,
            }
        }
    }

    /// Take the pages among `[first, stop)` that `which` names out of the file, a
    /// step at a time, and release their block charge.
    fn remove_pages(&self, first: u64, stop: u64, which: impl Fn(&FilePage) -> bool) {
        let mut next = first;
        while next < stop {
            let from = next;
            let mut gone: [Option<FilePage>; STEP_PAGES] = [const { None }; STEP_PAGES];
            let mut found = [0u64; STEP_PAGES];
            let mut count = 0;
            let mut seen = 0;
            let mut data = self.data.lock();
            for (index, page) in data.pages.range(next..stop).take(STEP_PAGES) {
                seen += 1;
                next = *index + 1;
                if which(page) {
                    found[count] = *index;
                    count += 1;
                }
            }
            let mut released = 0;
            for (slot, index) in gone.iter_mut().zip(&found[..count]) {
                *slot = data.pages.remove(index);
                if let Some(page) = slot {
                    self.data.info.page_leaves(&page.page);
                    if page.uncharged {
                        data.lost -= 1;
                    } else {
                        released += 1;
                    }
                }
            }
            self.release_blocks(&data, released);
            drop(data);
            self.unmap_late(from * PAGE_SIZE, || gone.iter().flatten());
            drop(gone);
            if seen < STEP_PAGES {
                return;
            }
        }
    }

    /// The pages of `gone` are not in the file any more. A fault that had found one there
    /// can have mapped it after the mappings were revoked, so revoke them again from `from`
    /// on, until none is mapped.
    fn unmap_late<'a, I: Iterator<Item = &'a FilePage>>(&self, from: u64, gone: impl Fn() -> I) {
        const TRIES: u32 = 16;
        for attempt in 0..TRIES {
            if !gone().any(|page| page.page.is_mapped())
                || crate::unmap_mapping_range(self, from).is_err()
            {
                return;
            }
            shmem::pause(attempt);
        }
    }

    /// Take the pages past `len` out of the file. In one go, so that a write
    /// which grows the file again keeps what it writes; [`Self::let_go`] frees
    /// them one by one after the lock. The rest of the page that `len` lies in is zeroed.
    /// If that page is not in memory, nothing changes, and this says so.
    fn take_tail(&self, len: u64) -> Result<TcbMap<u64, FilePage>, (u64, Away)> {
        let mut data = self.data.lock();
        let (last, within) = (len / PAGE_SIZE, (len % PAGE_SIZE) as usize);
        if within != 0 {
            match data.pages.get_mut(&last).map(|page| page.page.get()) {
                Some(Ok(phys)) => zero_range(phys, within, PAGE_SIZE as usize - within),
                None | Some(Err(Away::Lost)) => {}
                Some(Err(away)) => return Err((last, away)),
            }
        }
        let removed = data.pages.split_off(&len.div_ceil(PAGE_SIZE));
        let lost = if data.lost == 0 {
            0
        } else {
            removed.values().filter(|page| page.uncharged).count() as u64
        };
        data.lost -= lost;
        data.leaving += removed.len() as u64 - lost;
        Ok(removed)
    }

    /// Free the pages past `len` that [`Self::take_tail`] took, and then release their
    /// charge.
    fn let_go(&self, len: u64, removed: TcbMap<u64, FilePage>) {
        self.unmap_late(len, || removed.values());
        let mut released = 0;
        for (_, page) in removed {
            self.data.info.page_leaves(&page.page);
            released += u64::from(!page.uncharged);
        }
        let mut data = self.data.lock();
        data.leaving -= released;
        self.release_blocks(&data, released);
    }

    /// Release the charge of `blocks` blocks that are not among `_data` any
    /// more. With the data locked, so that they are given back to the owner that
    /// [`FileOps::set_owners`] left them with (`dquot_free_block_nodirty` and
    /// `__dquot_transfer` exclude each other).
    fn release_blocks(&self, _data: &FileData, blocks: u64) {
        self._inode_lease.superblock.release_blocks(
            self.uid.load(Ordering::Relaxed),
            self.gid.load(Ordering::Relaxed),
            blocks,
        );
    }

    /// Give the holes among pages `[first, stop)`, a step at most, zeroed pages
    /// for the `fallocate` call `call`, up to the first page that is not in memory. Where it
    /// ended, and that page. On failure those made so far stay for
    /// the caller to take back.
    fn preallocate(
        &self,
        first: u64,
        stop: u64,
        call: u32,
    ) -> Result<(u64, Option<Away>), FsError> {
        let superblock = &self._inode_lease.superblock;
        let mut data = self.data.lock();
        let (uid, gid) = self.owners();
        let away = data.first_away(first, stop);
        let stop = away.map_or(stop, |(index, _)| index);
        let mut missing = (stop - first) - data.pages.range(first..stop).count() as u64;
        superblock.reserve_blocks(uid, gid, missing)?;
        for index in first..stop {
            if !data.pages.contains_key(&index) {
                match self.alloc_zero_page(index) {
                    Ok(mut page) => {
                        page.fallocated = call;
                        self.add_page(&mut data, index, page);
                        missing -= 1;
                        if let Some(running) = data.call(call) {
                            running.made += 1;
                        }
                    }
                    Err(error) => {
                        superblock.release_blocks(uid, gid, missing);
                        return Err(error);
                    }
                }
            }
        }
        Ok((stop, away.map(|(_, away)| away)))
    }

    /// Give every hole among pages `[first, stop)` a page, a step at a time, each
    /// one data-lock transaction with one block reservation, and bring back what is in swap.
    /// Between two steps the call waits for memory that reclaim can still
    /// find, lets other tasks run, and ends if its task is killed.
    ///
    /// An error comes with how far the pages reach that are to be taken back.
    async fn preallocate_all(
        &self,
        first: u64,
        stop: u64,
        call: u32,
    ) -> Result<(), (u64, FsError)> {
        let mut next = first;
        let mut waited = Waited::default();
        let mut steps = 0usize;
        while next < stop {
            let step = stop.min(next + STEP_PAGES as u64);
            if crate::killable::current_killed() {
                return Err((step, FsError::Interrupted));
            }
            let running = self.data.lock().call(call).copied();
            if running.is_some_and(|running| running.unswapped > running.made) {
                // Reclaim finds little else than what this call has made.
                return Err((step, FsError::OutOfMemory));
            }
            match self.preallocate(next, step, call) {
                Ok((end, None)) => {
                    next = end;
                    waited = Waited::default();
                }
                Ok((index, Some(away))) => {
                    // Once is enough: under pressure it can go again.
                    self.bring_back(index, away, &mut waited)
                        .map_err(|error| (step, error))?;
                    next = index + 1;
                }
                Err(FsError::OutOfMemory) if self.wait_for_page(next, step, &mut waited.waits) => {}
                Err(error) => return Err((step, error)),
            }
            steps += 1;
            if steps % STEPS_PER_YIELD == 0 {
                narf_scheduler::yield_now().await;
            }
        }
        Ok(())
    }

    /// `set_posix_acl` on a regular file — never a directory, so a DEFAULT
    /// ACL is refused. See [`memfs_set_acl`].
    fn set_acl(&self, ty: AclType, value: &[u8]) -> Result<(), FsError> {
        memfs_set_acl(&self.xattrs, &self.perms, self.owners(), false, ty, value)
    }
}

impl Drop for MemFile {
    fn drop(&mut self) {
        let (pages, lost) = {
            let mut data = self.data.lock();
            (
                core::mem::take(&mut data.pages),
                core::mem::take(&mut data.lost),
            )
        };
        let blocks = pages.len() as u64 - lost;
        for (_, page) in pages {
            self.data.info.page_leaves(&page.page);
        }
        self._inode_lease.superblock.release_blocks(
            self.uid.load(Ordering::Relaxed),
            self.gid.load(Ordering::Relaxed),
            blocks,
        );
    }
}

/// Mint a fresh empty in-memory file outside any directory. The
/// returned `FileOps` handle owns the storage; dropping the last
/// reference frees the bytes. It has a mount of its own; for
/// `memfd_create` see [`new_shmem_file`].
pub fn new_anon_file() -> TcbArc<dyn FileOps> {
    let superblock = MemSuper::new_anonymous();
    TcbArc::new(MemFile::new(&superblock, &[]).expect("unlimited anonymous memfile"))
}

/// Mint a sparse file on the kernel's own tmpfs mount, `shm_mnt`, for
/// `memfd_create` (`mm/shmem.c::shmem_file_setup`). That mount has no size
/// limit: a page is charged to the memory cgroup of the task that first writes,
/// maps or preallocates it, and a hole takes none.
pub fn new_shmem_file() -> TcbArc<dyn FileOps> {
    TcbArc::new(shm_mnt_file())
}

/// The same for `memfd_secret`: its pages never go to swap (`mapping_set_unevictable` in
/// `secretmem_file_create`).
pub fn new_secret_file() -> TcbArc<dyn FileOps> {
    let file = shm_mnt_file();
    shmem::set_stays(&*file.data, true);
    TcbArc::new(file)
}

/// Have up to `pages` pages of `file`, a file of a tmpfs or a memfd, written to swap now,
/// whether they were used lately or not (`shmem_writeout`). Returns how many went. Those that
/// somebody holds or has locked stay.
pub fn write_out(file: &dyn FileOps, pages: usize) -> usize {
    file.as_any()
        .and_then(|file| file.downcast_ref::<MemFile>())
        .map_or(0, |file| shmem::write_out(&*file.data, pages))
}

fn shm_mnt_file() -> MemFile {
    static SHM_MNT: OnceLock<TcbArc<MemSuper>> = OnceLock::new();
    let superblock = SHM_MNT.get_or_init(|| MemSuper::new(MemFsKind::Tmpfs, None, None));
    MemFile::new(superblock, &[]).expect("shm_mnt has no inode limit")
}

/// Mint a standalone in-memory file with explicit DAC metadata (initial
/// contents + low-9 perm bits + owner uid/gid). The returned `FileOps`
/// handle enforces those perms via `stat()`/`owners()`. Used by the DAC
/// kernel tests to construct a 0600 root-owned file (or a 0o666 world-rw
/// file) without going through a mounted FS.
pub fn new_file_with_perms_owner(
    bytes: Vec<u8>,
    perms: u16,
    uid: u32,
    gid: u32,
) -> TcbArc<dyn FileOps> {
    TcbArc::new(MemFile::with_perms_owner(bytes, perms, uid, gid))
}

impl fmt::Debug for MemFile {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        f.debug_struct("MemFile")
            .field("len", &self.data.lock().len)
            .finish_non_exhaustive()
    }
}

impl FileOps for MemFile {
    fn inode_is_charged(&self) -> bool {
        true
    }

    fn splice_read_page(
        &self,
        offset: u64,
        max: usize,
    ) -> Result<Option<crate::pipe_buffer::SplicePage>, FsError> {
        let index = offset / PAGE_SIZE;
        let within = (offset % PAGE_SIZE) as usize;
        let mut waited = Waited::default();
        loop {
            let away = {
                let mut data = self.data.lock();
                if offset >= data.len || max == 0 {
                    return Ok(None);
                }
                let len = max
                    .min(PAGE_SIZE as usize - within)
                    .min((data.len - offset).min(PAGE_SIZE) as usize);
                if !data.pages.contains_key(&index) {
                    self.add_zero_page(&mut data, index)?;
                }
                match data.pages.get_mut(&index).map(|page| page.page.get()) {
                    Some(Ok(phys)) => {
                        // SAFETY: the data lock retains this allocator page through the
                        // physical retain and excludes truncate, hole punch and replacement.
                        let pin = unsafe { UserPagePin::retain_ram(phys) };
                        drop(data);
                        return Ok(Some(crate::pipe_buffer::SplicePage::new(pin, within, len)));
                    }
                    Some(Err(away)) => away,
                    None => Away::Hole,
                }
            };
            self.bring_back(index, away, &mut waited)?;
        }
    }

    fn ino(&self) -> u64 {
        self.ino
    }

    /// `shmem_file_operations` sets no `.poll`, so a tmpfs regular file is
    /// not pollable — see `fs_inode_can_poll`. Constant rather than a type
    /// test because this type is only ever a regular file: MemFs has
    /// `MemFifo` and `MemSpecial` for the kinds that dispatch elsewhere, and
    /// both keep the pollable default.
    fn can_poll(&self) -> bool {
        false
    }

    /// Needed so a destination directory can recognise one of its own inodes.
    /// `MemDir::link_node` downcasts here to compare superblocks, and the
    /// default `None` would make every node — including this filesystem's own
    /// — look like it came from somewhere else.
    fn as_any(&self) -> Option<&dyn Any> {
        Some(self)
    }

    fn read<'a>(&'a self, offset: u64, buf: &'a mut [u8]) -> FsFuture<'a, usize> {
        Box::pin(async move {
            let mut waited = Waited::default();
            let mut done = 0;
            loop {
                let at = offset.saturating_add(done as u64);
                let (count, away) = self.data.lock().read(at, &mut buf[done..]);
                done += count;
                let Some((index, away)) = away else {
                    return Ok(done);
                };
                if let Err(error) = self.bring_back(index, away, &mut waited) {
                    return if done == 0 { Err(error) } else { Ok(done) };
                }
            }
        })
    }

    fn write<'a>(&'a self, offset: u64, buf: &'a [u8]) -> FsFuture<'a, usize> {
        Box::pin(async move { self.write_all(offset, buf) })
    }

    fn set_times(&self, atime_ns: Option<WallNs>, mtime_ns: Option<WallNs>) -> Result<(), FsError> {
        self.times.set(atime_ns, mtime_ns);
        Ok(())
    }

    fn inode_flags(&self) -> u32 {
        self.iflags.load(Ordering::Acquire)
    }

    fn forbid_first_link(&self) {
        self.linkable.store(false, Ordering::Relaxed);
    }

    fn fileattr_set<'a>(&'a self, attr: FileAttr) -> FsFuture<'a, ()> {
        let set = store_fileattr(&self.iflags, &self.times, attr);
        Box::pin(async move { set })
    }

    fn set_inode_flags(&self, flags: u32) -> Result<(), FsError> {
        let attr = FileAttr {
            old_flags: self.inode_flags(),
            ..FileAttr::from_flags(flags)
        };
        store_fileattr(&self.iflags, &self.times, attr)
    }

    fn atime_needs_update(&self, relatime: bool) -> bool {
        self.times.atime_needs_update(self.inode_flags(), relatime)
    }

    fn update_atime(&self) {
        self.times.touch_atime()
    }

    fn inode_attrs(&self) -> InodeAttrs {
        InodeAttrs {
            nlink: self.nlink.load(Ordering::Relaxed),
            dev: self.superblock().dev,
            atime_ns: self.times.atime(),
            ctime_ns: self.times.ctime(),
            mtime_ns: self.times.mtime(),
            has_times: true,
            tracked: true,
            flags: Some(self.inode_flags()),
            statx_flags: SHMEM_STATX_FL,
        }
    }

    fn stat(&self) -> Stat {
        let data = self.data.lock();
        Stat {
            size: data.len,
            blocks: (data.pages.len() as u64 - data.lost) * SECTORS_PER_PAGE,
            mode: Mode {
                file_type: if self.sock {
                    FileType::Socket
                } else {
                    FileType::File
                },
                perms: (self.perms.load(Ordering::Relaxed) & 0o7777) as u16,
            },
            // Report wall-ns as cycles so the stat ABI's cycles→ns
            // conversion (`stat_linux`: `cycles_to_ns(mtime_cycles)`)
            // hands userspace back the exact epoch-ns that utimensat /
            // the last write stored — the tar -x / cp -p / make
            // round-trip. 0 (never stamped) stays 0.
            //
            // This projection is NOT an exact inverse of `cycles_to_ns`:
            // the calibrated mult/shift pair can lose a nanosecond. The
            // stat/statx ABI and overlay copy-up therefore read the exact
            // value from `inode_attrs().mtime_ns`; this field only serves
            // callers that compare or order mtimes. The old pair was
            // `* cycles_per_ns()` here and `/ cycles_per_ns()` there,
            // self-cancelling ONLY while both were the same truncated
            // integer.
            mtime_cycles: crate::wall_ns_to_cycles(self.times.mtime()),
        }
    }

    fn owners(&self) -> (u32, u32) {
        (
            self.uid.load(Ordering::Relaxed),
            self.gid.load(Ordering::Relaxed),
        )
    }

    fn set_owners<'a>(&'a self, uid: u32, gid: u32) -> FsFuture<'a, ()> {
        Box::pin(async move {
            // Transfer this file's block + inode charge to the new owner,
            // enforcing their quota (chown returns EDQUOT past a hard limit).
            // Hold `data` so the page count is stable against a concurrent
            // write; lock order is data -> super.
            let data = self.data.lock();
            self._inode_lease.rechown(uid, gid, data.charged())?;
            self.uid.store(uid, Ordering::Relaxed);
            self.gid.store(gid, Ordering::Relaxed);
            drop(data);
            self.perms.fetch_and(!0o6000, Ordering::Relaxed);
            // `notify_change`/`setattr_copy`: an ownership change moves
            // ctime and leaves mtime alone.
            self.times.touch_ctime();
            Ok(())
        })
    }

    fn set_perms<'a>(&'a self, perms: u16) -> FsFuture<'a, ()> {
        Box::pin(async move {
            let perms = perms & 0o7777;
            // The other half of the mode<->ACL coherence rule. tmpfs —
            // the filesystem MemFs stands in for — ends
            // `mm/shmem.c::shmem_setattr` with
            //     if (attr->ia_valid & ATTR_MODE)
            //             error = posix_acl_chmod(idmap, dentry, inode->i_mode);
            // and `fs/posix_acl.c::posix_acl_chmod` runs
            // `__posix_acl_chmod_masq` over the ACCESS ACL. Without this a
            // `chmod` would move the mode bits while the ACL kept granting
            // the old rights — and since the mode's group triplet IS the
            // ACL_MASK, dropping it makes `chmod g-w` a no-op for every
            // maskable entry.
            memfs_acl_chmod(&self.xattrs, perms)?;
            self.perms.store(perms as u32, Ordering::Relaxed);
            // chmod is a ctime-only change: making a file executable must
            // not make `make` think it was rebuilt.
            self.times.touch_ctime();
            Ok(())
        })
    }

    fn truncate<'a>(&'a self, len: u64) -> FsFuture<'a, ()> {
        Box::pin(async move {
            let old_len = self.data.lock().len;
            if len < old_len {
                // The page that is cut comes back first and stays, so that nothing waits for
                // it once the new end shows: what others write behind that is to stay.
                let _cut = if len % PAGE_SIZE == 0 {
                    None
                } else {
                    self.hold_page(len / PAGE_SIZE)?
                };
                // Publish the new EOF first, so a racing fault is refused by
                // the EOF check in `mmap_fault`; then revoke every installed
                // PTE past it before the pages leave the file — the ordering
                // ext2's truncate uses. Without the revoke, an
                // already-mapped page keeps serving what it had
                // instead of faulting SIGBUS.
                self.data.lock().len = len;
                if let Err(error) = crate::unmap_mapping_range(self, len) {
                    self.data.lock().len = old_len;
                    return Err(error);
                }
                let mut waited = Waited::default();
                let removed = loop {
                    match self.take_tail(len) {
                        Ok(removed) => break removed,
                        Err((index, away)) => match self.bring_back(index, away, &mut waited) {
                            // It has nothing left that could be zeroed.
                            Ok(()) | Err(FsError::Io(_)) => {}
                            Err(error) => {
                                self.data.lock().len = old_len;
                                return Err(error);
                            }
                        },
                    }
                };
                self.let_go(len, removed);
            } else {
                // Extending a tmpfs file creates a hole. No page/block is
                // charged until a write or fallocate materialises it.
                self.data.lock().len = len;
            }
            self.touch_mtime_now();
            Ok(())
        })
    }

    fn set_xattr<'a>(&'a self, name: &'a str, value: &'a [u8], flags: u32) -> FsFuture<'a, ()> {
        Box::pin(async move {
            // `system.posix_acl_{access,default}` are not opaque blobs: Linux
            // routes them away from the generic xattr handler entirely
            // (`fs/xattr.c::do_setxattr` -> `set_posix_acl`/`vfs_set_acl`),
            // decodes and validates them, and keeps the file mode in step.
            // See `set_acl` below.
            if let Some(ty) = AclType::from_xattr_name(name) {
                return self.set_acl(ty, value);
            }
            // `xattr_permission` bars `user.*` on anything that is not a
            // regular file or a directory — including the S_IFSOCK inode a
            // bound pathname AF_UNIX socket leaves behind, which `MemFile`
            // also backs. Every attribute is charged inode space.
            self.xattrs
                .set(&self._inode_lease, name, value, flags, !self.sock)?;
            // `shmem_xattr_handler_set` ends with `inode_set_ctime_current`.
            self.times.touch_ctime();
            Ok(())
        })
    }

    fn get_xattr<'a>(&'a self, name: &'a str) -> FsFuture<'a, Vec<u8>> {
        Box::pin(async move { self.xattrs.get(name) })
    }

    fn list_xattr<'a>(&'a self) -> FsFuture<'a, Vec<u8>> {
        Box::pin(async move { Ok(self.xattrs.list()) })
    }

    fn remove_xattr<'a>(&'a self, name: &'a str) -> FsFuture<'a, ()> {
        Box::pin(async move {
            // `fs/xattr.c::removexattr` routes the two ACL names to
            // `vfs_remove_acl` -> `set_posix_acl(type, NULL)`, which for a
            // DEFAULT ACL on a non-directory is `return acl ? -EACCES : 0`
            // — a silent success, not ENODATA. A `MemFile` is never a
            // directory, so removing its (impossible) default ACL is a
            // no-op.
            //
            // Removing the ACCESS ACL takes the generic path below on
            // purpose: `simple_set_acl` calls `posix_acl_update_mode` with
            // a NULL acl, and `posix_acl_equiv_mode` returns 0 immediately
            // for a NULL acl without touching `*mode_p`. So the mode must
            // survive the removal untouched.
            // `fs/xattr.c::removexattr` routes BOTH ACL names away from
            // the generic path entirely:
            //
            //     if (is_posix_acl_xattr(name))
            //             return vfs_remove_acl(idmap, d, name);
            //
            // and `vfs_remove_acl` ends at `set_posix_acl(type, NULL)`.
            // For tmpfs that is `simple_set_acl(NULL)`, which caches a
            // NULL ACL and returns **0** — so removing an ACL that is not
            // there is a silent success, not ENODATA. (An absent DEFAULT
            // ACL on a non-directory takes `set_posix_acl`'s
            // `return acl ? -EACCES : 0` to the same 0.)
            //
            // The mode must survive either way: `posix_acl_update_mode`
            // hands a NULL acl to `posix_acl_equiv_mode`, which returns
            // immediately without touching `*mode_p`.
            if AclType::from_xattr_name(name).is_some() {
                if name == XATTR_NAME_POSIX_ACL_ACCESS {
                    self.xattrs.raw_remove(name);
                }
                return Ok(());
            }
            self.xattrs.remove(&self._inode_lease, name, !self.sock)?;
            self.times.touch_ctime();
            Ok(())
        })
    }

    fn fallocate_modes(&self) -> u32 {
        // KEEP_SIZE | PUNCH_HOLE
        0x03
    }

    fn fallocate<'a>(&'a self, mode: u32, offset: u64, len: u64) -> FsFuture<'a, ()> {
        Box::pin(async move {
            const KEEP_SIZE: u32 = 0x01;
            const PUNCH_HOLE: u32 = 0x02;
            // Linux tmpfs parity (mm/shmem.c::shmem_fallocate): only plain
            // preallocation and PUNCH_HOLE|KEEP_SIZE are supported —
            // ZERO_RANGE (and every other mode) gets EOPNOTSUPP. The old
            // ZERO_RANGE emulation here materialised AND memset the whole
            // range; stress-ng --shm issues a whole-object ZERO_RANGE per
            // bogo op (ignoring the error Linux gives it), so NARF paid a
            // second full 8 MiB materialisation per op that Linux refuses
            // in O(1).
            if len == 0 || mode & !(KEEP_SIZE | PUNCH_HOLE) != 0 {
                return Err(FsError::Unsupported);
            }
            if mode & PUNCH_HOLE != 0 {
                if mode != PUNCH_HOLE | KEEP_SIZE {
                    return Err(FsError::Unsupported);
                }
                return self.punch_hole(offset, len);
            }
            let end = offset.checked_add(len).ok_or(FsError::NoSpace)?;
            let first = offset / PAGE_SIZE;
            let stop = end.div_ceil(PAGE_SIZE);
            // "Try to avoid a swapstorm if len is impossible to satisfy".
            let max_blocks = self
                ._inode_lease
                .superblock
                .max_blocks
                .load(Ordering::Relaxed);
            if max_blocks != 0 && stop - first > max_blocks {
                return Err(FsError::NoSpace);
            }
            // Preallocation is all-or-nothing (Linux undoes the folios it
            // added on failure too).
            let running = RunningCall::begin(&self.data);
            let call = running.call;
            if let Err((reached, error)) = self.preallocate_all(first, stop, call).await {
                self.remove_pages(first, reached, |page| page.fallocated == call);
                return Err(error);
            }
            drop(running);
            // Plain fallocate over already-backed bytes is a semantic no-op:
            // fresh pages read as zeros exactly like the holes they replace,
            // so no mmap-cache generation change is needed. Only the EOF
            // extension below is observable.
            if mode & KEEP_SIZE == 0 {
                let mut data = self.data.lock();
                data.len = data.len.max(end);
            }
            Ok(())
        })
    }

    /// `cachestat(2)` for a tmpfs file.
    ///
    /// Exact rather than estimated: `FileData::pages` IS the page cache for
    /// this inode. A page in swap was evicted, and it was so lately if a little more memory
    /// would have kept it.
    ///
    /// None is dirty: `shmem_aops` has `noop_dirty_folio`, which leaves the tag that
    /// `filemap_cachestat` counts alone.
    fn cachestat_range(&self, first: u64, last: u64) -> Option<CacheStat> {
        let mut found = CacheStat {
            nr_cache: 0,
            nr_dirty: 0,
            nr_writeback: 0,
            nr_evicted: 0,
            nr_recently_evicted: 0,
        };
        shmem::look_through(
            &*self.data,
            first,
            last.saturating_add(1),
            &mut |_, page| {
                if page.in_memory().is_some() {
                    found.nr_cache += 1;
                } else {
                    found.nr_evicted += 1;
                    found.nr_recently_evicted += u64::from(page.went_lately());
                }
            },
        );
        Some(found)
    }

    /// `shmem_swapin_range`, for `MADV_WILLNEED`.
    fn read_ahead<'a>(&'a self, offset: u64, len: u64, _needed: u64) -> FsFuture<'a, ()> {
        Box::pin(async move {
            let end = offset.saturating_add(len).div_ceil(PAGE_SIZE);
            shmem::read_ahead(&*self.data, offset / PAGE_SIZE, end);
            Ok(())
        })
    }

    fn mmap_is_ram(&self) -> bool {
        true
    }

    /// `ramfs_mmu_get_unmapped_area`.
    fn chooses_mmap_address(&self) -> bool {
        self._inode_lease.superblock.kind == MemFsKind::Ramfs
    }

    fn is_shmem(&self) -> bool {
        true
    }

    fn with_shared_policy(&self, f: &mut dyn FnMut(&narf_memory::SharedPolicy)) -> bool {
        f(&self.policy);
        true
    }

    fn supports_mmap_fault(&self) -> bool {
        true
    }

    /// `mmap(MAP_SHARED)` backing: the frame that holds the file's page at
    /// `offset`, materialising it if this is a hole.
    ///
    /// Returning the file's OWN frame is what makes the mapping coherent.
    /// On Linux a tmpfs page and its mapped page are one object — the
    /// page-cache folio `shmem_get_folio` returns is the page
    /// `filemap_map_pages` installs — so a store through the mapping is a
    /// store to the file, and a `write(2)` lands in the page the mapping
    /// already has. The generic fallback this replaces gave each mapping a
    /// private copy, so neither could see the other.
    ///
    /// Materialising charges blocks and quota exactly as a write does: a
    /// mapping must not be a way around `size=`.
    ///
    /// Idempotent per offset, as the contract requires: a second call for
    /// the same page finds it present and returns the same frame. Each call takes a
    /// reference to it, for the mapping that the frame goes into
    /// (`EXTERNAL_REFS`, [`narf_memory::shmem::release_mapping`]).
    fn mmap_fault(&self, offset: u64) -> Result<u64, FsError> {
        let index = offset / PAGE_SIZE;
        let mut waited = Waited::default();
        loop {
            let away = {
                let mut data = self.data.lock();
                // `shmem_get_folio_gfp(.., SGP_CACHE)`: a page at or past i_size is
                // refused, and `vmf_error` turns that into VM_FAULT_SIGBUS. A fault
                // never grows the file — only write/ftruncate/fallocate do.
                if offset >= data.len {
                    return Err(FsError::BadAddress);
                }
                let is_new = !data.pages.contains_key(&index);
                if is_new {
                    self.add_zero_page(&mut data, index)?;
                }
                match data.pages.get_mut(&index) {
                    Some(page) => match page.page.map() {
                        Ok(phys) => {
                            page.fallocated = 0;
                            drop(data);
                            if is_new {
                                self.touch_mtime_now();
                            }
                            return Ok(phys.raw());
                        }
                        Err(away) => away,
                    },
                    None => Away::Hole,
                }
            };
            self.bring_back(index, away, &mut waited)?;
        }
    }

    fn seek<'a>(&'a self, offset: u64, whence: u32) -> FsFuture<'a, u64> {
        Box::pin(async move {
            const SEEK_DATA: u32 = 3;
            const SEEK_HOLE: u32 = 4;
            let data = self.data.lock();
            if offset >= data.len {
                return Err(FsError::NoSpace);
            }
            let page_index = offset / PAGE_SIZE;
            // `folio_seek_hole_data`: a page that `fallocate` made and nobody wrote to is a
            // hole still. One in swap is data.
            let mut data_pages = data
                .pages
                .range(page_index..)
                .filter(|(_, page)| page.fallocated == 0)
                .map(|(index, _)| *index);
            match whence {
                SEEK_DATA => data_pages
                    .next()
                    .map(|index| offset.max(index * PAGE_SIZE))
                    .filter(|&position| position < data.len)
                    .ok_or(FsError::NoSpace),
                SEEK_HOLE => {
                    let mut end = page_index;
                    while data_pages.next() == Some(end) {
                        end += 1;
                    }
                    Ok(offset.max(end * PAGE_SIZE).min(data.len))
                }
                _ => Err(FsError::Unsupported),
            }
        })
    }
}

/// In-memory symlink: an immutable target path. The target is stored
/// verbatim and exposed to readers via `FileOps::read`; writes return
/// `ReadOnly` (POSIX symlink targets are immutable — `symlink(2)`
/// creates and `readlink(2)` reads, but there is no `writelink(2)`).
struct MemSymlink {
    /// Unique, stable inode number (see [`NEXT_INO`]).
    ino: u64,
    target: ArenaString,
    _inode_lease: InodeLease,
    uid: AtomicU32,
    gid: AtomicU32,
    times: Times,
    /// `chattr` flags, from the directory ([`SHMEM_FL_INHERITED`]).
    iflags: u32,
    xattrs: Xattrs,
}

impl fmt::Debug for MemSymlink {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        f.debug_struct("MemSymlink")
            .field("target", &self.target)
            .finish_non_exhaustive()
    }
}

impl FileOps for MemSymlink {
    fn inode_is_charged(&self) -> bool {
        true
    }

    fn inode_flags(&self) -> u32 {
        self.iflags
    }

    fn ino(&self) -> u64 {
        self.ino
    }

    fn read<'a>(&'a self, offset: u64, buf: &'a mut [u8]) -> FsFuture<'a, usize> {
        Box::pin(async move {
            let bytes = self.target.as_bytes();
            let off = offset as usize;
            if off >= bytes.len() {
                return Ok(0);
            }
            let n = core::cmp::min(buf.len(), bytes.len() - off);
            buf[..n].copy_from_slice(&bytes[off..off + n]);
            Ok(n)
        })
    }

    fn write<'a>(&'a self, _offset: u64, _buf: &'a [u8]) -> FsFuture<'a, usize> {
        Box::pin(async move { Err(FsError::ReadOnly) })
    }

    fn stat(&self) -> Stat {
        Stat {
            size: self.target.len() as u64,
            blocks: 1,
            mode: Mode {
                file_type: FileType::Symlink,
                perms: 0o777,
            },
            mtime_cycles: 0,
        }
    }

    fn owners(&self) -> (u32, u32) {
        (
            self.uid.load(Ordering::Relaxed),
            self.gid.load(Ordering::Relaxed),
        )
    }

    fn set_owners<'a>(&'a self, uid: u32, gid: u32) -> FsFuture<'a, ()> {
        Box::pin(async move {
            // A symlink holds no data blocks; transfer only its inode charge.
            self._inode_lease.rechown(uid, gid, 0)?;
            self.uid.store(uid, Ordering::Relaxed);
            self.gid.store(gid, Ordering::Relaxed);
            Ok(())
        })
    }

    fn set_times(&self, atime_ns: Option<WallNs>, mtime_ns: Option<WallNs>) -> Result<(), FsError> {
        self.times.set(atime_ns, mtime_ns);
        Ok(())
    }

    fn atime_needs_update(&self, relatime: bool) -> bool {
        self.times.atime_needs_update(self.iflags, relatime)
    }

    fn update_atime(&self) {
        self.times.touch_atime()
    }

    fn inode_attrs(&self) -> InodeAttrs {
        InodeAttrs {
            // A symlink is never hard-linked by NARF's namespace ops.
            nlink: 1,
            dev: self._inode_lease.superblock.dev,
            atime_ns: self.times.atime(),
            ctime_ns: self.times.ctime(),
            mtime_ns: self.times.mtime(),
            has_times: true,
            tracked: true,
            flags: Some(self.iflags),
            statx_flags: SHMEM_STATX_FL,
        }
    }

    // `shmem_symlink_inode_operations` carries `.listxattr`, and the
    // handlers hang off the superblock, so a tmpfs symlink holds extended
    // attributes. `user.*` is not among them: `xattr_permission` allows
    // that namespace only on regular files and directories.
    fn set_xattr<'a>(&'a self, name: &'a str, value: &'a [u8], flags: u32) -> FsFuture<'a, ()> {
        Box::pin(async move {
            self.xattrs
                .set(&self._inode_lease, name, value, flags, false)
        })
    }

    fn get_xattr<'a>(&'a self, name: &'a str) -> FsFuture<'a, Vec<u8>> {
        Box::pin(async move { self.xattrs.get(name) })
    }

    fn list_xattr<'a>(&'a self) -> FsFuture<'a, Vec<u8>> {
        Box::pin(async move { Ok(self.xattrs.list()) })
    }

    fn remove_xattr<'a>(&'a self, name: &'a str) -> FsFuture<'a, ()> {
        Box::pin(async move { self.xattrs.remove(&self._inode_lease, name, false) })
    }
}

struct MemSpecial {
    ino: u64,
    file_type: FileType,
    rdev: u64,
    _inode_lease: InodeLease,
    perms: AtomicU32,
    uid: AtomicU32,
    gid: AtomicU32,
    times: Times,
    /// `chattr` flags, from the directory ([`SHMEM_FL_INHERITED`]).
    iflags: u32,
    xattrs: Xattrs,
}

impl fmt::Debug for MemSpecial {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        f.debug_struct("MemSpecial")
            .field("ino", &self.ino)
            .field("file_type", &self.file_type)
            .field("rdev", &self.rdev)
            .finish()
    }
}

impl FileOps for MemSpecial {
    fn inode_is_charged(&self) -> bool {
        true
    }

    /// `chrdev_open`: no driver has the number of a whiteout, 0/0.
    fn open_instance_checked(&self, _write: bool) -> Result<Option<TcbArc<dyn FileOps>>, FsError> {
        if self.rdev == 0 {
            return Err(FsError::NoDeviceAddress);
        }
        Ok(None)
    }

    fn inode_flags(&self) -> u32 {
        self.iflags
    }

    fn ino(&self) -> u64 {
        self.ino
    }

    fn read<'a>(&'a self, _offset: u64, _buf: &'a mut [u8]) -> FsFuture<'a, usize> {
        Box::pin(async { Err(FsError::Unsupported) })
    }

    fn write<'a>(&'a self, _offset: u64, _buf: &'a [u8]) -> FsFuture<'a, usize> {
        Box::pin(async { Err(FsError::Unsupported) })
    }

    fn stat(&self) -> Stat {
        Stat {
            size: 0,
            blocks: 0,
            mode: Mode {
                file_type: self.file_type,
                perms: (self.perms.load(Ordering::Relaxed) & 0o7777) as u16,
            },
            mtime_cycles: 0,
        }
    }

    fn owners(&self) -> (u32, u32) {
        (
            self.uid.load(Ordering::Relaxed),
            self.gid.load(Ordering::Relaxed),
        )
    }

    fn set_owners<'a>(&'a self, uid: u32, gid: u32) -> FsFuture<'a, ()> {
        Box::pin(async move {
            // A special node holds no data blocks; transfer only its inode
            // charge to the new owner (enforcing their inode quota).
            self._inode_lease.rechown(uid, gid, 0)?;
            self.uid.store(uid, Ordering::Relaxed);
            self.gid.store(gid, Ordering::Relaxed);
            self.perms.fetch_and(!0o6000, Ordering::Relaxed);
            Ok(())
        })
    }

    fn set_perms<'a>(&'a self, perms: u16) -> FsFuture<'a, ()> {
        Box::pin(async move {
            memfs_acl_chmod(&self.xattrs, perms & 0o7777)?;
            self.perms.store((perms & 0o7777) as u32, Ordering::Relaxed);
            self.times.touch_ctime();
            Ok(())
        })
    }

    fn rdev(&self) -> u64 {
        self.rdev
    }

    fn set_times(&self, atime_ns: Option<WallNs>, mtime_ns: Option<WallNs>) -> Result<(), FsError> {
        self.times.set(atime_ns, mtime_ns);
        Ok(())
    }

    // A socket has one, which a connect moves. That of a device is its driver's.
    fn atime_needs_update(&self, relatime: bool) -> bool {
        self.file_type == FileType::Socket && self.times.atime_needs_update(self.iflags, relatime)
    }

    fn update_atime(&self) {
        self.times.touch_atime();
    }

    fn inode_attrs(&self) -> InodeAttrs {
        InodeAttrs {
            nlink: 1,
            dev: self._inode_lease.superblock.dev,
            atime_ns: self.times.atime(),
            ctime_ns: self.times.ctime(),
            mtime_ns: self.times.mtime(),
            has_times: true,
            tracked: true,
            flags: Some(self.iflags),
            statx_flags: SHMEM_STATX_FL,
        }
    }

    // `shmem_special_inode_operations` carries `.listxattr`; a device node
    // or socket on tmpfs holds `trusted.*`/`security.*` attributes (SELinux
    // labels device nodes this way) but not `user.*`.
    fn set_xattr<'a>(&'a self, name: &'a str, value: &'a [u8], flags: u32) -> FsFuture<'a, ()> {
        Box::pin(async move {
            // `shmem_special_inode_operations` has `.set_acl = simple_set_acl`.
            if let Some(ty) = AclType::from_xattr_name(name) {
                memfs_set_acl(&self.xattrs, &self.perms, self.owners(), false, ty, value)?;
                self.times.touch_ctime();
                return Ok(());
            }
            self.xattrs
                .set(&self._inode_lease, name, value, flags, false)
        })
    }

    fn get_xattr<'a>(&'a self, name: &'a str) -> FsFuture<'a, Vec<u8>> {
        Box::pin(async move { self.xattrs.get(name) })
    }

    fn list_xattr<'a>(&'a self) -> FsFuture<'a, Vec<u8>> {
        Box::pin(async move { Ok(self.xattrs.list()) })
    }

    fn remove_xattr<'a>(&'a self, name: &'a str) -> FsFuture<'a, ()> {
        Box::pin(async move {
            // `set_posix_acl` with no ACL: there need not have been one.
            if AclType::from_xattr_name(name).is_some() {
                self.xattrs.raw_remove(name);
                self.times.touch_ctime();
                return Ok(());
            }
            self.xattrs.remove(&self._inode_lease, name, false)
        })
    }
}

/// A named FIFO plus its tmpfs/ramfs inode reservation. Open descriptions
/// retain this wrapper, so unlink cannot release inode quota prematurely.
struct MemFifo {
    node: Arc<crate::fifo::FifoNode>,
    _inode_lease: InodeLease,
    times: Times,
    /// `chattr` flags, from the directory ([`SHMEM_FL_INHERITED`]).
    iflags: u32,
    xattrs: Xattrs,
}

impl FileOps for MemFifo {
    fn inode_is_charged(&self) -> bool {
        true
    }

    fn inode_flags(&self) -> u32 {
        self.iflags
    }

    fn ino(&self) -> u64 {
        self.node.ino()
    }

    fn read<'a>(&'a self, offset: u64, buf: &'a mut [u8]) -> FsFuture<'a, usize> {
        self.node.read(offset, buf)
    }

    fn write<'a>(&'a self, offset: u64, buf: &'a [u8]) -> FsFuture<'a, usize> {
        self.node.write(offset, buf)
    }

    fn stat(&self) -> Stat {
        self.node.stat()
    }

    fn owners(&self) -> (u32, u32) {
        self.node.owners()
    }

    fn set_owners<'a>(&'a self, uid: u32, gid: u32) -> FsFuture<'a, ()> {
        Box::pin(async move {
            // As for a device node: only its inode counts for its owner.
            self._inode_lease.rechown(uid, gid, 0)?;
            self.node.set_owners(uid, gid).await
        })
    }

    fn set_perms<'a>(&'a self, perms: u16) -> FsFuture<'a, ()> {
        Box::pin(async move {
            memfs_acl_chmod(&self.xattrs, perms & 0o7777)?;
            self.times.touch_ctime();
            self.node.set_perms(perms).await
        })
    }

    fn is_stream(&self) -> bool {
        true
    }

    fn fifo_shared(&self) -> Option<Arc<crate::fifo::FifoShared>> {
        self.node.fifo_shared()
    }

    fn set_times(&self, atime_ns: Option<WallNs>, mtime_ns: Option<WallNs>) -> Result<(), FsError> {
        self.times.set(atime_ns, mtime_ns);
        Ok(())
    }

    fn atime_needs_update(&self, relatime: bool) -> bool {
        self.times.atime_needs_update(self.iflags, relatime)
    }

    fn update_atime(&self) {
        self.times.touch_atime()
    }

    fn inode_attrs(&self) -> InodeAttrs {
        InodeAttrs {
            nlink: 1,
            dev: self._inode_lease.superblock.dev,
            atime_ns: self.times.atime(),
            ctime_ns: self.times.ctime(),
            mtime_ns: self.times.mtime(),
            has_times: true,
            tracked: true,
            flags: Some(self.iflags),
            statx_flags: SHMEM_STATX_FL,
        }
    }

    // A FIFO is one of `shmem_special_inode_operations`' inodes, so it holds
    // extended attributes — ACLs, `trusted.*`/`security.*` only, since
    // `xattr_permission` confines `user.*` to regular files and directories.
    fn set_xattr<'a>(&'a self, name: &'a str, value: &'a [u8], flags: u32) -> FsFuture<'a, ()> {
        Box::pin(async move {
            // `shmem_special_inode_operations` has `.set_acl = simple_set_acl`.
            if let Some(ty) = AclType::from_xattr_name(name) {
                memfs_set_acl(
                    &self.xattrs,
                    self.node.mode_bits(),
                    self.owners(),
                    false,
                    ty,
                    value,
                )?;
                self.times.touch_ctime();
                return Ok(());
            }
            self.xattrs
                .set(&self._inode_lease, name, value, flags, false)
        })
    }

    fn get_xattr<'a>(&'a self, name: &'a str) -> FsFuture<'a, Vec<u8>> {
        Box::pin(async move { self.xattrs.get(name) })
    }

    fn list_xattr<'a>(&'a self) -> FsFuture<'a, Vec<u8>> {
        Box::pin(async move { Ok(self.xattrs.list()) })
    }

    fn remove_xattr<'a>(&'a self, name: &'a str) -> FsFuture<'a, ()> {
        Box::pin(async move {
            // `set_posix_acl` with no ACL: there need not have been one.
            if AclType::from_xattr_name(name).is_some() {
                self.xattrs.raw_remove(name);
                self.times.touch_ctime();
                return Ok(());
            }
            self.xattrs.remove(&self._inode_lease, name, false)
        })
    }
}

/// One directory entry. The discriminant carries either an `Arc`-
/// owned file, an `Arc`-owned subdirectory, an `Arc`-owned symlink,
/// an externally-minted node filed in via `link_node` (the O_TMPFILE
/// materialisation target), or an `Arc`-owned named-pipe (FIFO) node;
/// all kinds drop their underlying storage when the last reference
/// disappears.
enum Entry {
    File(TcbArc<MemFile>),
    Dir(TcbArc<MemDir>),
    Symlink(TcbArc<MemSymlink>),
    Special(TcbArc<MemSpecial>),
    /// A file node minted outside this directory and later filed into it
    /// by `DirOps::link_node` — the materialisation target of an
    /// `O_TMPFILE` fd's `linkat(AT_EMPTY_PATH)`. Held as a trait object
    /// so the fd and the name alias the exact same inode (a write through
    /// either is visible via the other). Its file type comes from
    /// `stat()` rather than a discriminant.
    Node(TcbArc<dyn FileOps>),
    /// A named pipe. The `FifoNode` owns the shared pipe buffer; every
    /// `open()` of this entry resolves to the same node (and thus the same
    /// buffer), so all openers rendezvous — see `crate::fifo`.
    Fifo(TcbArc<MemFifo>),
}

impl fmt::Debug for Entry {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        // `TcbArc<dyn FileOps>` isn't `Debug`, so a derive can't cover the
        // `Node` arm; render each variant by name.
        match self {
            Entry::File(file) => f.debug_tuple("File").field(file).finish(),
            Entry::Dir(dir) => f.debug_tuple("Dir").field(dir).finish(),
            Entry::Symlink(link) => f.debug_tuple("Symlink").field(link).finish(),
            Entry::Special(node) => f.debug_tuple("Special").field(node).finish(),
            Entry::Node(_) => f.debug_tuple("Node").finish(),
            Entry::Fifo(_) => f.debug_tuple("Fifo").finish(),
        }
    }
}

/// The type readdir reports for `entry`.
fn entry_file_type(entry: &Entry) -> FileType {
    match entry {
        Entry::File(f) if f.sock => FileType::Socket,
        Entry::File(_) => FileType::File,
        Entry::Dir(_) => FileType::Dir,
        Entry::Symlink(_) => FileType::Symlink,
        Entry::Special(node) => node.file_type,
        // A linked-in node reports whatever type it stats as (an O_TMPFILE
        // materialisation is a regular file).
        Entry::Node(n) => n.stat().mode.file_type,
        Entry::Fifo(_) => FileType::Fifo,
    }
}

/// Linux `simple_offset` (`fs/libfs.c`) bounds: an entry's readdir position
/// is an offset in `DIR_OFFSET_MIN..=DIR_OFFSET_MAX`; `DIR_OFFSET_EOD`
/// (`S32_MAX`) is the end of the directory. Offsets stay below `S32_MAX` so
/// a 32-bit `d_off` holds them.
const DIR_OFFSET_MIN: u64 = crate::DIR_POS_FIRST + 1;
const DIR_OFFSET_EOD: u64 = i32::MAX as u64;
const DIR_OFFSET_MAX: u64 = DIR_OFFSET_EOD - 1;

/// One name in a [`DirMap`].
struct DirSlot {
    entry: Entry,
    /// The name's readdir position — Linux `dentry2offset`.
    offset: u64,
}

/// A tmpfs directory's children by name, each with the readdir position it
/// holds for as long as it is linked — Linux's `struct offset_ctx`
/// (`simple_offset_add` / `simple_offset_remove` / `simple_offset_rename`).
///
/// A new name takes the next free offset, cyclically
/// (`mtree_alloc_cyclic`); removing a name frees only its own offset, so no
/// other entry's position moves and a readdir resumed after unlinks returns
/// every entry it has not reached yet. Replacing the entry under a name that
/// is already linked (a rename over it, an exchange) keeps that name's
/// offset, as `simple_offset_rename` gives the moved dentry the target's
/// offset and `simple_offset_rename_exchange` swaps the dentries between the
/// two offsets.
struct DirMap {
    by_name: TcbMap<ArenaString, DirSlot>,
    by_offset: TcbMap<u64, ArenaString>,
    /// Where the next offset search starts (`offset_ctx::next_offset`).
    next_offset: u64,
    /// `IS_DEADDIR`: the directory was removed, and takes no more names.
    dead: bool,
}

impl DirMap {
    const fn new() -> Self {
        Self {
            by_name: TcbMap::new(),
            by_offset: TcbMap::new(),
            next_offset: DIR_OFFSET_MIN,
            dead: false,
        }
    }

    fn get(&self, name: &str) -> Option<&Entry> {
        self.by_name.get(name).map(|slot| &slot.entry)
    }

    fn contains_key(&self, name: &str) -> bool {
        self.by_name.contains_key(name)
    }

    fn len(&self) -> usize {
        self.by_name.len()
    }

    /// `(name, entry)` in name order.
    fn iter(&self) -> impl Iterator<Item = (&ArenaString, &Entry)> {
        self.by_name.iter().map(|(name, slot)| (name, &slot.entry))
    }

    /// Whether `more` new names can be linked.
    fn has_free_offsets(&self, more: u64) -> bool {
        self.by_offset.len() as u64 + more <= DIR_OFFSET_MAX - DIR_OFFSET_MIN + 1
    }

    /// Whether `name` can be linked: it already is (and keeps its offset), or
    /// an offset is free for it. `simple_offset_add`'s `-ENOSPC` otherwise.
    fn has_room_for(&self, name: &str) -> bool {
        self.by_name.contains_key(name) || self.has_free_offsets(1)
    }

    /// `may_create`'s `IS_DEADDIR`, then [`Self::has_room_for`]: whether `name`
    /// can be linked.
    fn check_room(&self, name: &str) -> Result<(), FsError> {
        if self.dead {
            return Err(FsError::NotFound);
        }
        if !self.has_room_for(name) {
            return Err(FsError::NoSpace);
        }
        Ok(())
    }

    /// `vfs_rmdir`: a directory without names is dead from here on.
    fn kill(&mut self) -> Result<(), FsError> {
        if !self.by_name.is_empty() {
            return Err(FsError::Busy);
        }
        self.dead = true;
        Ok(())
    }

    /// `mtree_alloc_cyclic` over `DIR_OFFSET_MIN..=DIR_OFFSET_MAX` from
    /// `next_offset`.
    fn alloc_offset(&mut self) -> Result<u64, FsError> {
        self.check_room("")?;
        let mut offset = self.next_offset.clamp(DIR_OFFSET_MIN, DIR_OFFSET_MAX);
        // At least one offset is free, so this ends within one lap.
        while self.by_offset.contains_key(&offset) {
            offset = if offset == DIR_OFFSET_MAX {
                DIR_OFFSET_MIN
            } else {
                offset + 1
            };
        }
        self.next_offset = if offset == DIR_OFFSET_MAX {
            DIR_OFFSET_MIN
        } else {
            offset + 1
        };
        Ok(offset)
    }

    /// Link `entry` under `name`, returning the entry it replaces. A name
    /// already linked keeps its offset; a new one takes the next free offset
    /// ([`Self::check_room`] answers ahead of time whether there is one).
    fn insert(&mut self, name: String, entry: Entry) -> Result<Option<Entry>, FsError> {
        if let Some(slot) = self.by_name.get_mut(name.as_str()) {
            return Ok(Some(core::mem::replace(&mut slot.entry, entry)));
        }
        let offset = self.alloc_offset()?;
        self.by_offset
            .insert(offset, ArenaString::copy_from_str(&name));
        self.by_name
            .insert(ArenaString::copy_from_str(&name), DirSlot { entry, offset });
        Ok(None)
    }

    /// Unlink `name`, freeing its offset.
    fn remove(&mut self, name: &str) -> Option<Entry> {
        let slot = self.by_name.remove(name)?;
        self.by_offset.remove(&slot.offset);
        Some(slot.entry)
    }

    /// Swap the entries under two linked names; each name keeps its offset.
    fn exchange(&mut self, a: &str, b: &str) -> Result<(), FsError> {
        let first = self.by_name.remove(a).ok_or(FsError::NotFound)?;
        let Some(second) = self.by_name.get_mut(b) else {
            self.by_name.insert(ArenaString::copy_from_str(a), first);
            return Err(FsError::NotFound);
        };
        let DirSlot { entry, offset } = first;
        let entry = core::mem::replace(&mut second.entry, entry);
        self.by_name
            .insert(ArenaString::copy_from_str(a), DirSlot { entry, offset });
        Ok(())
    }

    /// The entry under `name`, for an exchange across two directories.
    fn get_mut(&mut self, name: &str) -> Option<&mut Entry> {
        self.by_name.get_mut(name).map(|slot| &mut slot.entry)
    }

    /// `offset_readdir`: entries from position `pos`, newest first.
    ///
    /// Linux walks the directory's children from the newest
    /// (`DIR_OFFSET_FIRST`) or from the child at the largest offset not above
    /// `pos` (`offset_dir_lookup`), each entry at its own offset, and ends at
    /// `DIR_OFFSET_EOD`. New names take higher offsets, so a listing never
    /// meets an entry created after it started (until the offsets wrap).
    /// Each entry's `next` is the offset of the one after it, or `EOD`.
    fn readdir(&self, pos: u64, max: usize, out: &mut Vec<crate::ReaddirEntry>) {
        if pos >= DIR_OFFSET_EOD {
            return;
        }
        let start = if pos <= crate::DIR_POS_FIRST {
            DIR_OFFSET_MAX
        } else {
            pos
        };
        let mut walk = self.by_offset.range(..=start).rev().peekable();
        while out.len() < max {
            let Some((_, name)) = walk.next() else {
                break;
            };
            let Some(slot) = self.by_name.get(name.as_str()) else {
                continue;
            };
            let next = walk.peek().map_or(DIR_OFFSET_EOD, |(offset, _)| **offset);
            out.push(crate::ReaddirEntry {
                name: String::from(name.as_str()),
                file_type: entry_file_type(&slot.entry),
                next,
            });
        }
    }
}

/// A directory node: owns the `BTreeMap` of children behind a lock.
/// `MemDir` is the unit of recursion — both the root and every
/// subdirectory created via `mkdir` are `MemDir`s.
struct MemDir {
    /// Unique, stable inode number (see [`NEXT_INO`]). Distinguishes a
    /// directory from its parent so systemd's `rm_rf` root-guard doesn't
    /// mistake a `mkdir`-created temp dir for the filesystem root.
    ino: u64,
    superblock: TcbArc<MemSuper>,
    _inode_lease: InodeLease,
    entries: IrqSafeSpinLock<DirMap>,
    /// This directory, for the [`Self::parent`] of its children.
    this: TcbWeak<MemDir>,
    /// The directory it was made in or moved to last (`d_parent`); none for
    /// the root. Changed under both parents' `entries` and
    /// [`MemSuper::rename_lock`].
    parent: IrqSafeSpinLock<TcbWeak<MemDir>>,
    /// Directory permission bits (low 12). Defaults to 0o777; `chmod(2)`
    /// on the directory updates it so `stat` reflects the real mode —
    /// dbus/systemd require `XDG_RUNTIME_DIR` to not be group/other-
    /// writable, so `chmod 0700` on a tmpfs dir must actually take.
    perms: AtomicU32,
    uid: AtomicU32,
    gid: AtomicU32,
    times: Times,
    /// `chattr` flags ([`SHMEM_FL_USER_MODIFIABLE`]).
    iflags: AtomicU32,
    /// Whether this directory carries a `system.posix_acl_access`. Read on
    /// every create and delete in this directory (`may_create`/
    /// `may_delete` need the ACL), so it is a byte rather than a lookup
    /// through the attribute lock.
    has_access_acl: core::sync::atomic::AtomicBool,
    /// Whether this directory carries a `system.posix_acl_default`.
    ///
    /// Every create in this directory has to ask — inheritance replaces the
    /// umask — and almost no directory has one, so the answer is kept in a
    /// byte instead of behind the xattr lock. Set and cleared by
    /// `set_xattr`/`remove_xattr` on the two ACL paths, which are the only
    /// writers of that entry.
    has_default_acl: core::sync::atomic::AtomicBool,
    /// Immediate SUBDIRECTORIES, so `st_nlink` can be Linux's
    /// `2 + subdirs` without walking the entry map on every `stat`.
    /// Maintained under the `entries` lock alongside the map itself.
    ///
    /// `find` reads a directory's link count to decide whether it can hold
    /// subdirectories at all (the leaf optimisation): a count of exactly 2
    /// means every remaining child is a non-directory and need not be
    /// stat'd. Reporting a flat 1 disabled that for every directory.
    subdirs: AtomicU32,
    /// `shmem_dir_inode_operations` carries `.listxattr`, so a tmpfs
    /// directory takes extended attributes like any other inode — this is
    /// where an SELinux label on `/tmp` itself lives.
    xattrs: Xattrs,
}

/// The `entries` of two directories, taken by [`MemDir::lock_rename`].
struct LockedPair<'a> {
    // Dropped in this order. Each guard puts the interrupt state back that it
    // found, so the one taken last goes first; the other way around,
    // interrupts are on while `second` is still held.
    second: IrqSafeSpinLockGuard<'a, DirMap>,
    first: IrqSafeSpinLockGuard<'a, DirMap>,
    /// `first` is the source's.
    source_first: bool,
    /// The child of the source that is or is above the destination, if any.
    above_destination: Option<*const MemDir>,
    /// The child of the destination that is or is above the source, if any.
    above_source: Option<*const MemDir>,
}

impl LockedPair<'_> {
    /// The source's entries and the destination's.
    fn entries(&mut self) -> (&mut DirMap, &mut DirMap) {
        if self.source_first {
            (&mut self.first, &mut self.second)
        } else {
            (&mut self.second, &mut self.first)
        }
    }
}

impl Drop for MemDir {
    /// `shrink_dcache_for_umount`: a directory goes with what is in it.
    #[inline(never)]
    fn drop(&mut self) {
        drop_names(self.take_names());
    }
}

/// Drop `names` and all that is below them, in a loop, as a tree can be as deep as
/// there is memory. The names left to do are kept for each level that has any, a
/// level at a time.
///
/// Out of line like the drop of a directory, which comes back here once, with no
/// names: the stack-frame gate takes no function that calls itself.
#[inline(never)]
fn drop_names(mut names: TcbMap<ArenaString, DirSlot>) {
    let mut levels = alloc::collections::LinkedList::new();
    loop {
        let Some((_, slot)) = names.pop_last() else {
            match levels.pop_back() {
                Some(above) => names = above,
                None => return,
            }
            continue;
        };
        let Entry::Dir(dir) = slot.entry else {
            continue;
        };
        // Whoever else has it open keeps it, and what is in it.
        let Some(mut dir) = TcbArc::into_inner(dir) else {
            continue;
        };
        let below = core::mem::replace(&mut names, dir.take_names());
        if !below.is_empty() {
            levels.push_back(below);
        }
    }
}

impl fmt::Debug for MemDir {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        f.debug_struct("MemDir")
            .field("entries", &self.entries.lock().len())
            .finish_non_exhaustive()
    }
}

impl MemDir {
    /// Everything in the directory, for its drop. Nobody else has it any more, so
    /// its lock stays free: a new directory that finds no room in its parent goes
    /// with the parent's lock held.
    fn take_names(&mut self) -> TcbMap<ArenaString, DirSlot> {
        core::mem::replace(self.entries.get_mut(), DirMap::new()).by_name
    }

    /// Up to `max` names from the `cursor`-th on.
    fn list(&self, cursor: usize, max: usize) -> Result<Vec<(String, FileType)>, FsError> {
        list_locked(
            &self.entries,
            |entries| entries.len().saturating_sub(cursor).min(max),
            |entries, out| {
                out.extend(
                    entries
                        .iter()
                        .skip(cursor)
                        .take(max)
                        .map(|(name, entry)| (String::from(name.as_str()), entry_file_type(entry))),
                );
            },
        )
    }

    /// Re-read whether this directory now holds the ACL of kind `ty`, so
    /// the lock-free probes stay in step with the attribute map.
    fn refresh_acl_flags(&self, ty: AclType) {
        let (name, flag) = match ty {
            AclType::Access => (XATTR_NAME_POSIX_ACL_ACCESS, &self.has_access_acl),
            AclType::Default => (XATTR_NAME_POSIX_ACL_DEFAULT, &self.has_default_acl),
        };
        flag.store(self.xattrs.raw_get(name).is_some(), Ordering::Release);
    }

    /// The flags of what is made in this directory.
    fn inherited_flags(&self) -> u32 {
        self.iflags.load(Ordering::Acquire) & SHMEM_FL_INHERITED
    }

    /// Record that a subdirectory appeared or disappeared, so `st_nlink`
    /// stays `2 + subdirs`.
    fn adjust_subdirs(&self, delta: i32) {
        if delta > 0 {
            self.subdirs.fetch_add(delta as u32, Ordering::Relaxed);
        } else if delta < 0 {
            let _ = self
                .subdirs
                .fetch_update(Ordering::Relaxed, Ordering::Relaxed, |count| {
                    Some(count.saturating_sub((-delta) as u32))
                });
        }
    }

    /// A namespace change in this directory: `shmem_{create,mkdir,unlink,
    /// rmdir,rename2,…}` all end at `inode_set_mtime_to_ts(dir,
    /// inode_set_ctime_current(dir))`, so both stamps move together.
    fn touch_dir_mtime(&self) {
        self.times.touch_mtime();
    }

    /// Adjust the link count of the inode an entry names, when the entry
    /// itself is added or removed. Directories are not counted here — their
    /// link count is derived from [`MemDir::subdirs`].
    /// Whether an entry names a subdirectory, i.e. whether moving it
    /// changes a parent's `st_nlink`.
    fn entry_is_dir(entry: &Entry) -> bool {
        matches!(entry, Entry::Dir(_))
    }

    /// Both directories a rename touched: `simple_rename_timestamp` stamps
    /// mtime+ctime on the old AND new parent. The moved inode's own ctime
    /// is stamped at the point it is re-filed, where the entry is still in
    /// hand.
    fn stamp_rename(&self, destination: &MemDir) {
        self.touch_dir_mtime();
        if !core::ptr::eq(self, destination) {
            destination.touch_dir_mtime();
        }
    }

    fn adjust_entry_nlink(entry: &Entry, delta: i32) {
        let file = match entry {
            Entry::File(file) => Some(&**file),
            Entry::Node(node) => node.as_any().and_then(|any| any.downcast_ref::<MemFile>()),
            _ => None,
        };
        if let Some(file) = file {
            let _ = file
                .nlink
                .fetch_update(Ordering::Relaxed, Ordering::Relaxed, |count| {
                    Some(if delta >= 0 {
                        count.saturating_add(delta as u32)
                    } else {
                        count.saturating_sub((-delta) as u32)
                    })
                });
            // Adding or dropping a name is a change to the INODE's
            // metadata: `shmem_link`/`shmem_unlink` stamp
            // `inode_set_ctime_current(inode)` on the target.
            file.times.touch_ctime();
        }
    }

    /// The subdirectory of this directory that `dir` is or is below:
    /// `lock_rename`'s trap. The caller holds [`MemSuper::rename_lock`], so it
    /// stays the answer.
    fn child_towards(&self, dir: &MemDir) -> Option<*const MemDir> {
        let mut at = dir.this.upgrade()?;
        loop {
            let up = at.parent.lock().upgrade()?;
            if core::ptr::eq(&*up, self) {
                return Some(TcbArc::as_ptr(&at));
            }
            at = up;
        }
    }

    fn is_entry_of(entry: &Entry, dir: Option<*const MemDir>) -> bool {
        matches!(entry, Entry::Dir(d) if dir == Some(TcbArc::as_ptr(d)))
    }

    /// `entry` now has its name in this directory.
    fn adopt(&self, entry: &Entry) {
        if let Entry::Dir(dir) = entry {
            *dir.parent.lock() = TcbWeak::clone(&self.this);
        }
    }

    /// Whether this directory's `entries` go before `other`'s when both are
    /// taken: Linux `lock_two_directories`. See [`Self::lock_rename`].
    fn locks_before(
        &self,
        other: &MemDir,
        above_other: Option<*const MemDir>,
        below_other: Option<*const MemDir>,
    ) -> bool {
        above_other.is_some()
            || (below_other.is_none() && core::ptr::from_ref(self) < core::ptr::from_ref(other))
    }

    /// Take the `entries` of this directory and of `destination`, a different
    /// one of the same filesystem: Linux `lock_rename`. The caller holds
    /// [`MemSuper::rename_lock`], and drops what the pair returns before it.
    ///
    /// The order of every `entries` lock (`Documentation/filesystems/
    /// directory-locking.rst`):
    ///
    /// 1. One directory: a create, an unlink, a link in it.
    /// 2. A directory, then a child of it: `rmdir`, and a rename that
    ///    replaces a directory. [`DirMap::kill`] is the only user.
    /// 3. Two directories, here only and so only one pair at a time: the one
    ///    above the other first, else by address; then, by rule 2, the
    ///    directory that is replaced, which holds neither.
    ///
    /// So each waits only for a lock further down its branch, but for the one
    /// holder of `rename_lock`, whose second directory is not above its first
    /// one. By address alone, a rename out of a directory into its parent took
    /// the two in the other order than an `rmdir` of that directory.
    fn lock_rename<'a>(&'a self, destination: &'a MemDir) -> LockedPair<'a> {
        let above_destination = self.child_towards(destination);
        let above_source = destination.child_towards(self);
        let source_first = self.locks_before(destination, above_destination, above_source);
        let (first, second) = if source_first {
            (self, destination)
        } else {
            (destination, self)
        };
        let first = first.entries.lock();
        let second = second.entries.lock_nested(1);
        LockedPair {
            second,
            first,
            source_first,
            above_destination,
            above_source,
        }
    }

    /// Whether `source` may take the place of `destination`. An empty directory
    /// that gives up its place takes no more names, so this is the last look
    /// before the move. The caller holds the `entries` of `destination`'s
    /// parent ([`Self::lock_rename`], rule 2).
    fn validate_replacement(source: &Entry, destination: &Entry) -> Result<(), FsError> {
        match (source, destination) {
            // With the locks of both parents, which are above it.
            (Entry::Dir(_), Entry::Dir(dir)) => dir.entries.lock_nested(2).kill(),
            (Entry::Dir(_), _) | (_, Entry::Dir(_)) => Err(FsError::InvalidPath),
            _ => Ok(()),
        }
    }

    /// A new device node, not in any directory yet, with the `chattr` flags that
    /// this directory hands down.
    fn new_special(
        &self,
        file_type: FileType,
        rdev: u64,
        perms: u16,
        (uid, gid): (u32, u32),
    ) -> Result<TcbArc<MemSpecial>, FsError> {
        Ok(TcbArc::new(MemSpecial {
            ino: alloc_ino(),
            file_type,
            rdev,
            _inode_lease: self.superblock.reserve_inode(uid, gid)?,
            perms: AtomicU32::new(u32::from(perms & 0o7777)),
            uid: AtomicU32::new(uid),
            gid: AtomicU32::new(gid),
            times: Times::now(),
            iflags: self.inherited_flags(),
            xattrs: Xattrs::new(),
        }))
    }

    /// `shmem_rename2`. Between two directories the caller holds
    /// [`MemSuper::rename_lock`]. `whiteout` (`shmem_whiteout`) takes the old
    /// name; it is made before any lock is taken, and goes unused if the
    /// rename is refused.
    fn rename_entry(
        &self,
        old_name: &str,
        destination: &MemDir,
        new_name: &str,
        flags: u32,
        whiteout: Option<Entry>,
    ) -> Result<(), FsError> {
        const RENAME_NOREPLACE: u32 = 1;
        const RENAME_EXCHANGE: u32 = 2;
        if flags & !(RENAME_NOREPLACE | RENAME_EXCHANGE) != 0
            || flags == RENAME_NOREPLACE | RENAME_EXCHANGE
        {
            return Err(FsError::Unsupported);
        }
        if !TcbArc::ptr_eq(&self.superblock, &destination.superblock) {
            return Err(FsError::InvalidPath);
        }
        if core::ptr::eq(self, destination) && old_name == new_name {
            return self
                .entries
                .lock()
                .contains_key(old_name)
                .then_some(())
                .ok_or(FsError::NotFound);
        }

        // A same-directory plain rename moves the cached dentry in place
        // (Linux `d_move`): the source stays hashed under its new name,
        // so a pin to it — or to a child of it — survives the rename and
        // `d_path` renders the new name. Exchange swaps two names and a
        // cross-directory rename changes the parent, neither of which the
        // in-place move covers, so those keep the unhash + republish
        // guards below.
        let same_dir_plain = core::ptr::eq(self, destination) && flags != RENAME_EXCHANGE;
        let _source_path_mutation;
        let _destination_path_mutation: Option<crate::PathMutationGuard>;
        if same_dir_plain {
            _source_path_mutation = crate::begin_path_rename(self, old_name, new_name);
            _destination_path_mutation = None;
        } else {
            _source_path_mutation = crate::begin_path_mutation(self, &[old_name]);
            _destination_path_mutation = Some(crate::begin_path_mutation(destination, &[new_name]));
        }

        // What the rename replaces goes once the locks, which keep interrupts
        // off, are free: it can be the last of a large file.
        let gone;
        // Every check runs before the maps change, so a refused rename
        // leaves each name at the readdir offset it held (`DirMap`).
        if core::ptr::eq(self, destination) {
            let mut entries = self.entries.lock();
            if flags == RENAME_EXCHANGE {
                // `simple_offset_rename_exchange`: each name keeps its offset.
                entries.exchange(old_name, new_name)?;
                drop(entries);
                // Both entries keep the same parent, so no link count
                // moves; only the timestamps do.
                self.stamp_rename(self);
                return Ok(());
            }
            if flags == RENAME_NOREPLACE && entries.contains_key(new_name) {
                return Err(FsError::Busy);
            }
            let source = entries.get(old_name).ok_or(FsError::NotFound)?;
            // The whiteout has an offset of its own. Asked before the look at
            // the target, which ends an empty directory.
            let new_names =
                u64::from(!entries.contains_key(new_name)) + u64::from(whiteout.is_some());
            if !entries.has_free_offsets(new_names) {
                return Err(FsError::NoSpace);
            }
            if let Some(target) = entries.get(new_name) {
                Self::validate_replacement(source, target)?;
            }
            // `shmem_rename2`'s `simple_offset_add(new_dentry)`: a new name
            // needs an offset before anything moves.
            entries.check_room(new_name)?;
            let source = entries.remove(old_name).ok_or(FsError::NotFound)?;
            // A replaced destination loses its name — for a file that is a
            // link count going down (and possibly to zero), for a directory
            // it is one fewer `..` pointing at this one.
            // The moved inode's name changed but its data did not, so it
            // takes a ctime stamp and no link-count change.
            Self::adjust_entry_nlink(&source, 0);
            gone = entries.insert(new_name.to_string(), source)?;
            if let Some(replaced) = &gone {
                Self::adjust_entry_nlink(replaced, -1);
                if Self::entry_is_dir(replaced) {
                    self.adjust_subdirs(-1);
                }
            }
            if let Some(whiteout) = whiteout {
                entries.insert(old_name.to_string(), whiteout)?;
            }
            drop(entries);
            drop(gone);
            // The backing map moved; move the cached dentry with it. A
            // cold name (nothing cached) returns None and the next lookup
            // publishes fresh under the new name.
            crate::rename_dentry_same_dir(self, old_name, new_name);
            self.stamp_rename(self);
            return Ok(());
        }

        let mut locked = self.lock_rename(destination);
        // Which name on either side is a directory that holds the other side.
        let (above_destination, above_source) = (locked.above_destination, locked.above_source);
        let (source_entries, destination_entries) = locked.entries();
        if flags == RENAME_EXCHANGE {
            // Each name keeps its offset; the entries trade places.
            let (Some(old), Some(new)) = (
                source_entries.get_mut(old_name),
                destination_entries.get_mut(new_name),
            ) else {
                return Err(FsError::NotFound);
            };
            if Self::is_entry_of(old, above_destination) || Self::is_entry_of(new, above_source) {
                return Err(FsError::InvalidPath);
            }
            // Each entry changes parent, so a directory on either side
            // moves its `..` link with it.
            let old_is_dir = Self::entry_is_dir(old);
            let new_is_dir = Self::entry_is_dir(new);
            core::mem::swap(old, new);
            self.adopt(old);
            destination.adopt(new);
            drop(locked);
            if old_is_dir {
                self.adjust_subdirs(-1);
                destination.adjust_subdirs(1);
            }
            if new_is_dir {
                destination.adjust_subdirs(-1);
                self.adjust_subdirs(1);
            }
            self.stamp_rename(destination);
            return Ok(());
        }
        if flags == RENAME_NOREPLACE && destination_entries.contains_key(new_name) {
            return Err(FsError::Busy);
        }
        let source = source_entries.get(old_name).ok_or(FsError::NotFound)?;
        if Self::is_entry_of(source, above_destination) {
            return Err(FsError::InvalidPath);
        }
        if whiteout.is_some() && !source_entries.has_free_offsets(1) {
            return Err(FsError::NoSpace);
        }
        if let Some(target) = destination_entries.get(new_name) {
            if Self::is_entry_of(target, above_source) {
                return Err(FsError::Busy);
            }
            Self::validate_replacement(source, target)?;
        }
        destination_entries.check_room(new_name)?;
        let source = source_entries.remove(old_name).ok_or(FsError::NotFound)?;
        let source_is_dir = Self::entry_is_dir(&source);
        Self::adjust_entry_nlink(&source, 0);
        destination.adopt(&source);
        gone = destination_entries.insert(new_name.to_string(), source)?;
        if let Some(replaced) = &gone {
            Self::adjust_entry_nlink(replaced, -1);
            if Self::entry_is_dir(replaced) {
                destination.adjust_subdirs(-1);
            }
        }
        if let Some(whiteout) = whiteout {
            source_entries.insert(old_name.to_string(), whiteout)?;
        }
        drop(locked);
        drop(gone);
        if source_is_dir {
            self.adjust_subdirs(-1);
            destination.adjust_subdirs(1);
        }
        self.stamp_rename(destination);
        Ok(())
    }

    /// `shmem_link` for a name in another directory. The caller holds
    /// [`MemSuper::rename_lock`].
    fn link_entry(
        &self,
        old_name: &str,
        destination: &MemDir,
        new_name: &str,
    ) -> Result<(), FsError> {
        let mut locked = self.lock_rename(destination);
        let (source, target) = locked.entries();
        if target.contains_key(new_name) {
            return Err(FsError::Busy);
        }
        let linked = Self::clone_linkable(source.get(old_name).ok_or(FsError::NotFound)?)?;
        target.check_room(new_name)?;
        Self::adjust_entry_nlink(&linked, 1);
        target.insert(new_name.to_string(), linked)?;
        drop(locked);
        destination.touch_dir_mtime();
        Ok(())
    }

    fn clone_linkable(entry: &Entry) -> Result<Entry, FsError> {
        match entry {
            Entry::Dir(_) => Err(FsError::InvalidPath),
            Entry::File(file) => Ok(Entry::File(TcbArc::clone(file))),
            Entry::Symlink(link) => Ok(Entry::Symlink(TcbArc::clone(link))),
            Entry::Special(node) => Ok(Entry::Special(TcbArc::clone(node))),
            Entry::Node(node) => Ok(Entry::Node(TcbArc::clone(node))),
            Entry::Fifo(node) => Ok(Entry::Fifo(TcbArc::clone(node))),
        }
    }
}

impl DirOps for MemDir {
    fn inode_is_charged(&self) -> bool {
        true
    }

    fn ino(&self) -> u64 {
        self.ino
    }

    fn dcache_identity(&self) -> (usize, u64, u64) {
        (
            TcbArc::as_ptr(&self.superblock) as *const () as usize,
            0,
            self.ino,
        )
    }

    fn rcu_walkable(&self) -> bool {
        true
    }

    fn lookup(&self, name: &str) -> Option<TcbArc<dyn FileOps>> {
        let g = self.entries.lock();
        match g.get(name)? {
            Entry::File(f) => Some(TcbArc::clone(f) as TcbArc<dyn FileOps>),
            Entry::Symlink(s) => Some(TcbArc::clone(s) as TcbArc<dyn FileOps>),
            Entry::Special(node) => Some(TcbArc::clone(node) as TcbArc<dyn FileOps>),
            Entry::Node(n) => Some(TcbArc::clone(n)),
            Entry::Fifo(p) => Some(TcbArc::clone(p) as TcbArc<dyn FileOps>),
            Entry::Dir(_) => None,
        }
    }

    fn lookup_async<'a>(&'a self, name: &'a str) -> FsFuture<'a, TcbArc<dyn FileOps>> {
        Box::pin(async move { self.lookup(name).ok_or(FsError::NotFound) })
    }

    fn lookup_dir(&self, name: &str) -> Option<TcbArc<dyn DirOps>> {
        let g = self.entries.lock();
        let dir = match g.get(name)? {
            Entry::Dir(d) => TcbArc::clone(d),
            Entry::File(_) | Entry::Special(_) | Entry::Node(_) => return None,
            // Symlinks are never auto-traversed: `readlink`-style callers want
            // target bytes via `lookup`; the VFS resolver follows explicitly.
            Entry::Symlink(_) => return None,
            Entry::Fifo(_) => return None,
        };
        Some(dir as TcbArc<dyn DirOps>)
    }

    fn lookup_dir_async<'a>(&'a self, name: &'a str) -> FsFuture<'a, TcbArc<dyn DirOps>> {
        Box::pin(async move { self.lookup_dir(name).ok_or(FsError::NotFound) })
    }

    fn iter<'a>(&'a self) -> Box<dyn Iterator<Item = DirEntry> + 'a> {
        // `DirEntry::name` is `&'static str`; we can't synthesise
        // that from our `String` keys without leaking. The kernel's
        // readdir path uses `enumerate()` (overridden below) which
        // returns owned `(String, FileType)` pairs instead.
        Box::new(core::iter::empty())
    }

    fn enumerate(&self, cursor: usize, max: usize) -> Vec<(String, FileType)> {
        self.list(cursor, max).unwrap_or_default()
    }

    fn enumerate_async<'a>(
        &'a self,
        cursor: usize,
        max: usize,
    ) -> FsFuture<'a, Vec<(String, FileType)>> {
        Box::pin(async move { self.list(cursor, max) })
    }

    /// `offset_readdir` over this directory's [`DirMap`] offsets.
    fn readdir_async<'a>(&'a self, pos: u64, max: usize) -> FsFuture<'a, Vec<crate::ReaddirEntry>> {
        Box::pin(async move {
            list_locked(
                &self.entries,
                |entries| entries.len().min(max),
                |entries, out| entries.readdir(pos, max, out),
            )
        })
    }

    fn unlink<'a>(&'a self, name: &'a str) -> FsFuture<'a, ()> {
        Box::pin(async move {
            let _path_mutation = crate::begin_path_mutation(self, &[name]);
            let mut g = self.entries.lock();
            match g.get(name) {
                None => Err(FsError::NotFound),
                Some(Entry::Dir(_)) => Err(FsError::InvalidPath),
                Some(Entry::File(_))
                | Some(Entry::Symlink(_))
                | Some(Entry::Special(_))
                | Some(Entry::Node(_))
                | Some(Entry::Fifo(_)) => {
                    let gone = g.remove(name);
                    if let Some(entry) = &gone {
                        Self::adjust_entry_nlink(entry, -1);
                    }
                    drop(g);
                    // Without the lock: it can be the last of a large file.
                    drop(gone);
                    self.touch_dir_mtime();
                    Ok(())
                }
            }
        })
    }

    fn create<'a>(&'a self, name: &'a str) -> FsFuture<'a, TcbArc<dyn FileOps>> {
        Box::pin(async move {
            let _path_mutation = crate::begin_path_mutation(self, &[name]);
            let mut g = self.entries.lock();
            if g.contains_key(name) {
                return Err(FsError::Busy);
            }
            let f = TcbArc::new(MemFile::new(&self.superblock, &[])?);
            f.iflags.store(self.inherited_flags(), Ordering::Relaxed);
            g.insert(name.to_string(), Entry::File(TcbArc::clone(&f)))?;
            drop(g);
            self.touch_dir_mtime();
            Ok(f as TcbArc<dyn FileOps>)
        })
    }

    fn create_with_attrs<'a>(
        &'a self,
        name: &'a str,
        perms: u16,
        uid: u32,
        gid: u32,
    ) -> FsFuture<'a, TcbArc<dyn FileOps>> {
        Box::pin(async move {
            let _path_mutation = crate::begin_path_mutation(self, &[name]);
            let mut g = self.entries.lock();
            if g.contains_key(name) {
                return Err(FsError::Busy);
            }
            let f = TcbArc::new(MemFile::new_with_attrs(
                &self.superblock,
                &[],
                perms,
                uid,
                gid,
            )?);
            f.iflags.store(self.inherited_flags(), Ordering::Relaxed);
            g.insert(name.to_string(), Entry::File(TcbArc::clone(&f)))?;
            drop(g);
            self.touch_dir_mtime();
            Ok(f as TcbArc<dyn FileOps>)
        })
    }

    /// Create an S_IFSOCK node — the filesystem inode Linux materialises
    /// when a pathname AF_UNIX socket is `bind()`-ed. Makes the bound path
    /// `stat`/`[ -S ]`/`ls`/`unlink`-visible (wayland, dbus, and shells all
    /// probe the socket path this way). Connection routing still goes
    /// through the socket layer's LISTENERS registry; this node is the
    /// filesystem-visible marker.
    fn create_socket<'a>(&'a self, name: &'a str, perms: u16) -> FsFuture<'a, TcbArc<dyn FileOps>> {
        self.create_socket_with_attrs(name, perms, 0, 0)
    }

    fn create_socket_with_attrs<'a>(
        &'a self,
        name: &'a str,
        perms: u16,
        uid: u32,
        gid: u32,
    ) -> FsFuture<'a, TcbArc<dyn FileOps>> {
        Box::pin(async move {
            let _path_mutation = crate::begin_path_mutation(self, &[name]);
            let mut g = self.entries.lock();
            if g.contains_key(name) {
                return Err(FsError::Busy);
            }
            let f = TcbArc::new(MemFile::new_socket(&self.superblock, perms, uid, gid)?);
            f.iflags.store(self.inherited_flags(), Ordering::Relaxed);
            g.insert(name.to_string(), Entry::File(TcbArc::clone(&f)))?;
            drop(g);
            self.touch_dir_mtime();
            Ok(f as TcbArc<dyn FileOps>)
        })
    }

    /// `shmem_mknod`: a FIFO, or a device node that keeps `rdev`. A FIFO node
    /// owns a fresh shared pipe buffer; every later `open()` of this path
    /// resolves to the same node (`lookup` above), so all openers rendezvous
    /// on that one buffer.
    fn mknod<'a>(
        &'a self,
        name: &'a str,
        file_type: FileType,
        rdev: u64,
    ) -> FsFuture<'a, TcbArc<dyn FileOps>> {
        self.mknod_with_attrs(name, file_type, rdev, 0o600, 0, 0)
    }

    fn mknod_with_attrs<'a>(
        &'a self,
        name: &'a str,
        file_type: FileType,
        rdev: u64,
        perms: u16,
        uid: u32,
        gid: u32,
    ) -> FsFuture<'a, TcbArc<dyn FileOps>> {
        Box::pin(async move {
            if !matches!(
                file_type,
                FileType::Fifo | FileType::Special | FileType::Block
            ) {
                return Err(FsError::Unsupported);
            }
            let _path_mutation = crate::begin_path_mutation(self, &[name]);
            let mut g = self.entries.lock();
            if g.contains_key(name) {
                return Err(FsError::Busy);
            }
            if file_type == FileType::Fifo {
                let fifo = TcbArc::new(MemFifo {
                    node: Arc::new(crate::fifo::FifoNode::new_owned(
                        alloc_ino(),
                        perms,
                        uid,
                        gid,
                    )),
                    _inode_lease: self.superblock.reserve_inode(uid, gid)?,
                    times: Times::now(),
                    iflags: self.inherited_flags(),
                    xattrs: Xattrs::new(),
                });
                g.insert(name.to_string(), Entry::Fifo(TcbArc::clone(&fifo)))?;
                drop(g);
                self.touch_dir_mtime();
                Ok(fifo as TcbArc<dyn FileOps>)
            } else {
                let node = self.new_special(file_type, rdev, perms, (uid, gid))?;
                g.insert(name.to_string(), Entry::Special(TcbArc::clone(&node)))?;
                drop(g);
                self.touch_dir_mtime();
                Ok(node as TcbArc<dyn FileOps>)
            }
        })
    }

    fn mkdir<'a>(&'a self, name: &'a str) -> FsFuture<'a, TcbArc<dyn DirOps>> {
        let attrs = NewDirAttrs {
            perms: 0o755,
            uid: self.uid.load(Ordering::Relaxed),
            gid: self.gid.load(Ordering::Relaxed),
        };
        self.mkdir_with_attrs(name, attrs)
    }

    fn mkdir_with_attrs<'a>(
        &'a self,
        name: &'a str,
        NewDirAttrs { perms, uid, gid }: NewDirAttrs,
    ) -> FsFuture<'a, TcbArc<dyn DirOps>> {
        Box::pin(async move {
            let _path_mutation = crate::begin_path_mutation(self, &[name]);
            let mut g = self.entries.lock();
            if g.contains_key(name) {
                return Err(FsError::Busy);
            }
            let lease = self.superblock.reserve_inode(uid, gid)?;
            let d = TcbArc::new_cyclic(|this| MemDir {
                ino: alloc_ino(),
                superblock: TcbArc::clone(&self.superblock),
                _inode_lease: lease,
                entries: IrqSafeSpinLock::new(DirMap::new()),
                this: TcbWeak::clone(this),
                parent: IrqSafeSpinLock::new(TcbWeak::clone(&self.this)),
                perms: AtomicU32::new(u32::from(perms & 0o7777)),
                uid: AtomicU32::new(uid),
                gid: AtomicU32::new(gid),
                times: Times::now(),
                iflags: AtomicU32::new(self.inherited_flags()),
                has_access_acl: core::sync::atomic::AtomicBool::new(false),
                has_default_acl: core::sync::atomic::AtomicBool::new(false),
                subdirs: AtomicU32::new(0),
                xattrs: Xattrs::new(),
            });
            g.insert(name.to_string(), Entry::Dir(TcbArc::clone(&d)))?;
            // A new subdirectory's `..` is a link to this one, so the
            // parent's `st_nlink` goes up (`shmem_mkdir` -> `inc_nlink(dir)`).
            self.adjust_subdirs(1);
            drop(g);
            self.touch_dir_mtime();
            Ok(d as TcbArc<dyn DirOps>)
        })
    }

    fn set_dir_times_async<'a>(
        &'a self,
        atime_ns: Option<WallNs>,
        mtime_ns: Option<WallNs>,
    ) -> FsFuture<'a, ()> {
        self.times.set(atime_ns, mtime_ns);
        Box::pin(async { Ok(()) })
    }

    fn dir_mtime_ns(&self) -> WallNs {
        self.times.mtime()
    }

    fn dir_inode_flags(&self) -> u32 {
        self.iflags.load(Ordering::Acquire)
    }

    fn dir_fileattr_set<'a>(&'a self, attr: FileAttr) -> FsFuture<'a, ()> {
        let set = store_fileattr(&self.iflags, &self.times, attr);
        Box::pin(async move { set })
    }

    fn access_acl_present(&self) -> Option<bool> {
        Some(self.has_access_acl.load(Ordering::Acquire))
    }

    fn default_acl(&self) -> Option<Vec<u8>> {
        // The common directory has none, and this is on the create path.
        if !self.has_default_acl.load(Ordering::Acquire) {
            return None;
        }
        self.xattrs.raw_get(XATTR_NAME_POSIX_ACL_DEFAULT)
    }

    fn dir_atime_needs_update(&self, relatime: bool) -> bool {
        self.times
            .atime_needs_update(self.dir_inode_flags(), relatime)
    }

    fn update_dir_atime(&self) {
        self.times.touch_atime()
    }

    fn inode_attrs(&self) -> InodeAttrs {
        InodeAttrs {
            // Linux gives a directory one link for its name in the parent,
            // one for its own `.`, and one more for each child's `..`.
            nlink: 2u32.saturating_add(self.subdirs.load(Ordering::Relaxed)),
            dev: self.superblock.dev,
            atime_ns: self.times.atime(),
            ctime_ns: self.times.ctime(),
            mtime_ns: self.times.mtime(),
            has_times: true,
            tracked: true,
            flags: Some(self.dir_inode_flags()),
            statx_flags: SHMEM_STATX_FL,
        }
    }

    fn dir_mode(&self) -> u16 {
        (self.perms.load(Ordering::Relaxed) & 0o7777) as u16
    }

    fn set_dir_mode(&self, perms: u16) {
        self.perms.store((perms & 0o7777) as u32, Ordering::Relaxed);
    }

    fn dir_owners(&self) -> (u32, u32) {
        (
            self.uid.load(Ordering::Relaxed),
            self.gid.load(Ordering::Relaxed),
        )
    }

    fn set_dir_owners(&self, uid: u32, gid: u32) {
        self.uid.store(uid, Ordering::Relaxed);
        self.gid.store(gid, Ordering::Relaxed);
    }

    /// `shmem_setattr` -> `dquot_transfer`: a directory counts against the
    /// quota of its owner, as any inode does.
    fn set_dir_owners_async<'a>(&'a self, uid: u32, gid: u32) -> FsFuture<'a, ()> {
        Box::pin(async move {
            self._inode_lease.rechown(uid, gid, 0)?;
            self.set_dir_owners(uid, gid);
            Ok(())
        })
    }

    fn rmdir<'a>(&'a self, name: &'a str) -> FsFuture<'a, ()> {
        Box::pin(async move {
            let _path_mutation = crate::begin_path_mutation(self, &[name]);
            let mut g = self.entries.lock();
            match g.get(name) {
                None => Err(FsError::NotFound),
                Some(Entry::File(_)) | Some(Entry::Special(_)) | Some(Entry::Node(_)) => {
                    Err(FsError::InvalidPath)
                }
                Some(Entry::Symlink(_)) => Err(FsError::InvalidPath),
                Some(Entry::Fifo(_)) => Err(FsError::InvalidPath),
                Some(Entry::Dir(d)) => {
                    // The parent, then the child ([`MemDir::lock_rename`]).
                    d.entries.lock_nested(1).kill()?;
                    let gone = g.remove(name);
                    self.adjust_subdirs(-1);
                    drop(g);
                    drop(gone);
                    self.touch_dir_mtime();
                    Ok(())
                }
            }
        })
    }

    fn symlink<'a>(&'a self, name: &'a str, target: &'a str) -> FsFuture<'a, TcbArc<dyn FileOps>> {
        let (uid, gid) = self.dir_owners();
        self.symlink_with_owner(name, target, uid, gid)
    }

    /// `shmem_symlink`: the link belongs to its maker, and so does its charge.
    fn symlink_with_owner<'a>(
        &'a self,
        name: &'a str,
        target: &'a str,
        uid: u32,
        gid: u32,
    ) -> FsFuture<'a, TcbArc<dyn FileOps>> {
        Box::pin(async move {
            let _path_mutation = crate::begin_path_mutation(self, &[name]);
            let mut g = self.entries.lock();
            if g.contains_key(name) {
                return Err(FsError::Busy);
            }
            let s = TcbArc::new(MemSymlink {
                ino: alloc_ino(),
                target: ArenaString::copy_from_str(target),
                _inode_lease: self.superblock.reserve_inode(uid, gid)?,
                uid: AtomicU32::new(uid),
                gid: AtomicU32::new(gid),
                times: Times::now(),
                iflags: self.inherited_flags(),
                xattrs: Xattrs::new(),
            });
            g.insert(name.to_string(), Entry::Symlink(TcbArc::clone(&s)))?;
            drop(g);
            self.touch_dir_mtime();
            Ok(s as TcbArc<dyn FileOps>)
        })
    }

    fn rename<'a>(&'a self, old_name: &'a str, new_name: &'a str) -> FsFuture<'a, ()> {
        Box::pin(async move { self.rename_entry(old_name, self, new_name, 0, None) })
    }

    fn supports_exchange(&self) -> bool {
        true
    }

    fn rename_to<'a>(
        &'a self,
        old_name: &'a str,
        new_dir: &'a dyn DirOps,
        new_name: &'a str,
        flags: u32,
    ) -> FsFuture<'a, ()> {
        Box::pin(async move {
            let destination = new_dir
                .as_any()
                .and_then(|value| value.downcast_ref::<MemDir>())
                .ok_or(FsError::InvalidPath)?;
            if core::ptr::eq(self, destination) {
                return self.rename_entry(old_name, self, new_name, flags, None);
            }
            let _tree = self.superblock.rename_lock.lock().await;
            self.rename_entry(old_name, destination, new_name, flags, None)
        })
    }

    fn rename_whiteout<'a>(
        &'a self,
        old_name: &'a str,
        new_dir: &'a dyn DirOps,
        new_name: &'a str,
        noreplace: bool,
        owner: (u32, u32),
    ) -> FsFuture<'a, ()> {
        Box::pin(async move {
            let destination = new_dir
                .as_any()
                .and_then(|value| value.downcast_ref::<MemDir>())
                .ok_or(FsError::InvalidPath)?;
            let whiteout = Entry::Special(self.new_special(FileType::Special, 0, 0, owner)?);
            let flags = u32::from(noreplace);
            if core::ptr::eq(self, destination) {
                return self.rename_entry(old_name, self, new_name, flags, Some(whiteout));
            }
            let _tree = self.superblock.rename_lock.lock().await;
            self.rename_entry(old_name, destination, new_name, flags, Some(whiteout))
        })
    }

    fn link<'a>(&'a self, old_name: &'a str, new_name: &'a str) -> FsFuture<'a, ()> {
        Box::pin(async move {
            let _path_mutation = crate::begin_path_mutation(self, &[new_name]);
            let mut g = self.entries.lock();
            // link(2) NEVER replaces an existing destination — EEXIST
            // (unlike rename's atomic-replace contract above).
            if g.contains_key(new_name) {
                return Err(FsError::Busy);
            }
            // Cloning the Arc IS the hard link: both names now alias the
            // one backing node, so a write through either is visible via
            // the other, and the node lives until the last name (or open
            // fd) drops it — exactly the inode refcount model. A symlink
            // entry links the symlink itself (linkat(2) default without
            // AT_SYMLINK_FOLLOW). Directories can't be hard-linked
            // (Linux: EPERM).
            let aliased = Self::clone_linkable(g.get(old_name).ok_or(FsError::NotFound)?)?;
            g.check_room(new_name)?;
            Self::adjust_entry_nlink(&aliased, 1);
            g.insert(new_name.to_string(), aliased)?;
            drop(g);
            self.touch_dir_mtime();
            Ok(())
        })
    }

    fn link_to<'a>(
        &'a self,
        old_name: &'a str,
        new_dir: &'a dyn DirOps,
        new_name: &'a str,
    ) -> FsFuture<'a, ()> {
        Box::pin(async move {
            let destination = new_dir
                .as_any()
                .and_then(|value| value.downcast_ref::<MemDir>())
                .ok_or(FsError::InvalidPath)?;
            if !TcbArc::ptr_eq(&self.superblock, &destination.superblock) {
                return Err(FsError::InvalidPath);
            }
            if core::ptr::eq(self, destination) {
                return self.link(old_name, new_name).await;
            }
            let _tree = self.superblock.rename_lock.lock().await;
            let _path_mutation = crate::begin_path_mutation(destination, &[new_name]);
            self.link_entry(old_name, destination, new_name)
        })
    }

    fn as_any(&self) -> Option<&dyn Any> {
        Some(self)
    }

    fn link_node<'a>(&'a self, name: &'a str, node: TcbArc<dyn FileOps>) -> FsFuture<'a, ()> {
        Box::pin(async move {
            let _path_mutation = crate::begin_path_mutation(self, &[name]);
            // The inode itself, not a mount's view of its owners.
            let node = node.unmapped().unwrap_or(node);
            // `fs/namei.c::vfs_link`: `if (dir->i_sb != inode->i_sb) return
            // -EXDEV;`. A hard link cannot span filesystems, and this is the
            // only place that can tell — by the time the node arrives it is a
            // bare `TcbArc<dyn FileOps>` with nothing on it naming an owner.
            //
            // Without this the node was stored verbatim, so `linkat` by fd
            // from another mount SUCCEEDED, leaving a name in this directory
            // backed by an inode this filesystem does not own: its quota, its
            // link count and its lifetime all belong somewhere else. That is
            // worse than the wrong errno it was previously reported as.
            //
            // Two ways to fail it, both EXDEV: a node that is not a `MemFile`
            // at all came from a different filesystem, and a `MemFile` whose
            // superblock is not ours came from a different MOUNT of this one.
            // The second matters because every kernel-test MemFs is a separate
            // instance, so a same-type check alone would let them cross.
            let source = node
                .as_any()
                .and_then(|any| any.downcast_ref::<MemFile>())
                .ok_or(FsError::CrossDevice)?;
            // An anonymous inode belongs to no mount, so filing it here is an
            // adoption rather than a crossing — see `MemSuper::anonymous`.
            let source_sb = source.superblock();
            if !source_sb.is_anonymous() && !TcbArc::ptr_eq(&self.superblock, source_sb) {
                return Err(FsError::CrossDevice);
            }
            let mut g = self.entries.lock();
            // linkat NEVER replaces an existing name (like `link` above).
            if g.contains_key(name) {
                return Err(FsError::Busy);
            }
            // `vfs_link`: "Make sure we don't allow creating hardlink to an
            // unlinked file":
            //
            //   if (inode->i_nlink == 0 && !(inode->i_state & I_LINKABLE))
            //           error = -ENOENT;
            //
            // `linkable` is read first: a link into another directory raises
            // the count before it clears the flag, so whoever sees it cleared
            // sees the count too.
            if !source.linkable.load(Ordering::Acquire) && source.nlink.load(Ordering::Relaxed) == 0
            {
                return Err(FsError::NotFound);
            }
            // Store the passed trait object verbatim: the caller's
            // O_TMPFILE fd and this new name now alias the one inode, so
            // the bytes already written through the fd are visible under
            // the name the instant it appears.
            let entry = Entry::Node(TcbArc::clone(&node));
            g.check_room(name)?;
            // `linkat(AT_EMPTY_PATH)` on an O_TMPFILE fd is what gives the
            // inode its first name: Linux's `shmem_tmpfile` leaves
            // `i_nlink == 0` and `vfs_link` -> `inc_nlink` raises it here.
            Self::adjust_entry_nlink(&entry, 1);
            g.insert(name.to_string(), entry)?;
            source.linkable.store(false, Ordering::Release);
            drop(g);
            self.touch_dir_mtime();
            Ok(())
        })
    }

    fn tmpfile<'a>(&'a self, mode: u32, uid: u32, gid: u32) -> FsFuture<'a, TcbArc<dyn FileOps>> {
        Box::pin(async move {
            // `shmem_tmpfile` -> `shmem_get_inode`: the owner's quota is charged
            // before there is an inode.
            let perms = (mode & 0o7777) as u16;
            let file = MemFile::new_with_attrs(&self.superblock, &[], perms, uid, gid)?;
            file.iflags.store(self.inherited_flags(), Ordering::Relaxed);
            let file = TcbArc::new(file);
            // An O_TMPFILE inode has NO name: `shmem_tmpfile` reaches
            // `d_tmpfile`, which does `inode_dec_link_count(inode)` from 1
            // to 0. `fstat` on the fd reporting `st_nlink == 0` is how
            // userspace tells an unlinked temporary from a named file, and
            // it is also the state `linkat(AT_EMPTY_PATH)` raises.
            file.nlink.store(0, Ordering::Relaxed);
            // `vfs_tmpfile` sets I_LINKABLE unless the open said O_EXCL; the
            // syscall layer takes it back for one that did.
            file.linkable.store(true, Ordering::Relaxed);
            Ok(file as TcbArc<dyn FileOps>)
        })
    }

    // A directory takes `user.*` as well: `xattr_permission` allows that
    // namespace on regular files AND directories.
    fn set_xattr<'a>(&'a self, name: &'a str, value: &'a [u8], flags: u32) -> FsFuture<'a, ()> {
        Box::pin(async move {
            // The two POSIX ACL names are not opaque blobs; a DIRECTORY is
            // also the only inode that can hold a DEFAULT ACL, which is
            // what `setfacl -d` installs and what every file created below
            // inherits.
            if let Some(ty) = AclType::from_xattr_name(name) {
                memfs_set_acl(
                    &self.xattrs,
                    &self.perms,
                    self.dir_owners(),
                    true,
                    ty,
                    value,
                )?;
                // `memfs_set_acl` may store the ACL, remove it, or store
                // nothing at all (an ACL exactly expressible as mode bits),
                // so the flags are refreshed from what actually landed.
                self.refresh_acl_flags(ty);
                self.times.touch_ctime();
                return Ok(());
            }
            self.xattrs
                .set(&self._inode_lease, name, value, flags, true)?;
            self.times.touch_ctime();
            Ok(())
        })
    }

    fn get_xattr<'a>(&'a self, name: &'a str) -> FsFuture<'a, Vec<u8>> {
        Box::pin(async move { self.xattrs.get(name) })
    }

    fn list_xattr<'a>(&'a self) -> FsFuture<'a, Vec<u8>> {
        Box::pin(async move { Ok(self.xattrs.list()) })
    }

    fn remove_xattr<'a>(&'a self, name: &'a str) -> FsFuture<'a, ()> {
        Box::pin(async move {
            // `removexattr` routes both ACL names to `vfs_remove_acl` ->
            // `set_posix_acl(type, NULL)`, which returns 0 whether or not
            // an ACL was cached.
            if let Some(ty) = AclType::from_xattr_name(name) {
                self.xattrs.raw_remove(name);
                self.refresh_acl_flags(ty);
                self.times.touch_ctime();
                return Ok(());
            }
            self.xattrs.remove(&self._inode_lease, name, true)?;
            self.times.touch_ctime();
            Ok(())
        })
    }

    fn supports_tmpfile(&self) -> bool {
        true
    }
}

/// Mutable in-memory FS. Mount-time seeding is supported via
/// [`MemFs::with_seeds`] so the validate harness can mount
/// `/tmp` already populated with a few files for unlink/read probes.
pub struct MemFs {
    name: &'static str,
    root: TcbArc<MemDir>,
    superblock: TcbArc<MemSuper>,
}

impl fmt::Debug for MemFs {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        f.debug_struct("MemFs")
            .field("name", &self.name)
            .field("root", &self.root)
            .finish_non_exhaustive()
    }
}

impl MemFs {
    #[allow(clippy::too_many_arguments)]
    fn configured(
        name: &'static str,
        kind: MemFsKind,
        max_blocks: Option<u64>,
        max_inodes: Option<u64>,
        root_mode: u16,
        root_uid: u32,
        root_gid: u32,
    ) -> Result<Self, FsError> {
        Self::configured_quota(
            name,
            kind,
            max_blocks,
            max_inodes,
            root_mode,
            root_uid,
            root_gid,
            false,
            false,
            QuotaDefaults::default(),
        )
    }

    #[allow(clippy::too_many_arguments)]
    fn configured_quota(
        name: &'static str,
        kind: MemFsKind,
        max_blocks: Option<u64>,
        max_inodes: Option<u64>,
        root_mode: u16,
        root_uid: u32,
        root_gid: u32,
        usrquota: bool,
        grpquota: bool,
        quota_limits: QuotaDefaults,
    ) -> Result<Self, FsError> {
        let superblock = MemSuper::with_quota(
            kind,
            max_blocks,
            max_inodes,
            usrquota,
            grpquota,
            quota_limits,
        );
        let lease = superblock.reserve_inode(0, 0)?;
        let root = TcbArc::new_cyclic(|this| MemDir {
            ino: alloc_ino(),
            superblock: TcbArc::clone(&superblock),
            _inode_lease: lease,
            entries: IrqSafeSpinLock::new(DirMap::new()),
            this: TcbWeak::clone(this),
            parent: IrqSafeSpinLock::new(TcbWeak::new()),
            perms: AtomicU32::new(root_mode as u32),
            uid: AtomicU32::new(root_uid),
            gid: AtomicU32::new(root_gid),
            times: Times::now(),
            iflags: AtomicU32::new(0),
            has_access_acl: core::sync::atomic::AtomicBool::new(false),
            has_default_acl: core::sync::atomic::AtomicBool::new(false),
            subdirs: AtomicU32::new(0),
            xattrs: Xattrs::new(),
        });
        Ok(Self {
            name,
            root,
            superblock,
        })
    }

    /// Empty FS.
    pub fn new(name: &'static str) -> Self {
        Self::configured(name, MemFsKind::Generic, None, None, 0o755, 0, 0)
            .expect("unlimited MemFs root inode")
    }

    /// Construct with pre-seeded files at the root. Each `(name,
    /// contents)` pair becomes a regular file at the FS's root with
    /// `contents` bytes. Names must not contain `/`.
    pub fn with_seeds(name: &'static str, seeds: &[(&str, &[u8])]) -> Self {
        Self::seeded(name, seeds, DEFAULT_PERMS)
    }

    /// [`MemFs::with_seeds`] for files that are to be executed: programs,
    /// scripts and interpreters, mode 0755.
    pub fn with_programs(name: &'static str, programs: &[(&str, &[u8])]) -> Self {
        Self::seeded(name, programs, 0o755)
    }

    fn seeded(name: &'static str, seeds: &[(&str, &[u8])], perms: u16) -> Self {
        let fs = Self::new(name);
        {
            let mut g = fs.root.entries.lock();
            for (n, c) in seeds {
                let f = TcbArc::new(
                    MemFile::new_with_attrs(&fs.superblock, c, perms, 0, 0)
                        .expect("unlimited MemFs seed inode"),
                );
                g.insert((*n).to_string(), Entry::File(f))
                    .expect("a seeded MemFs root has free readdir offsets");
            }
        }
        fs
    }

    /// Diagnostic: number of root-level entries currently in the FS.
    /// Subdirectory contents are not counted recursively.
    pub fn file_count(&self) -> usize {
        self.root.entries.lock().len()
    }

    /// Apply explicit DAC metadata (perms + owner) to a root-level file
    /// previously seeded via [`MemFs::with_seeds`]. Returns `true` if a
    /// regular file with `name` was found and updated, `false` otherwise
    /// (missing, or the entry is a dir/symlink). Used by boot-init to
    /// turn /etc/shadow into a real 0600 root-owned secret. Only the
    /// low-9 perm bits are stored.
    pub fn set_file_perms_owner(&self, name: &str, perms: u16, uid: u32, gid: u32) -> bool {
        let g = self.root.entries.lock();
        match g.get(name) {
            Some(Entry::File(f)) => {
                f.perms.store((perms & 0o7777) as u32, Ordering::Relaxed);
                f.uid.store(uid, Ordering::Relaxed);
                f.gid.store(gid, Ordering::Relaxed);
                true
            }
            _ => false,
        }
    }
}

impl FsInstance for MemFs {
    fn root(&self) -> TcbArc<dyn DirOps> {
        TcbArc::clone(&self.root) as TcbArc<dyn DirOps>
    }
    fn name(&self) -> &str {
        self.name
    }

    /// A MemFs named after a Linux pseudo-filesystem it stands in for
    /// (`securityfs`, `tracefs`, `configfs`, ...) lists as that type; any
    /// other — `/dev/shm`, `/tmp`, a labelled tree — is what Linux serves
    /// such trees from, `tmpfs`.
    fn fs_type(&self) -> &str {
        if crate::super_magic::for_fs_type(self.name) == crate::super_magic::TMPFS_MAGIC {
            "tmpfs"
        } else {
            self.name
        }
    }

    /// `configfs_get_tree`, `fuse_ctl_get_tree`: one for the type.
    fn superblock_identity(&self) -> (usize, u64) {
        match self.name {
            "configfs" => crate::single_superblock::CONFIGFS,
            "fusectl" => crate::single_superblock::FUSECTL,
            _ => (self.inode_identity(), 0),
        }
    }

    fn statfs<'a>(&'a self) -> FsFuture<'a, FsStat> {
        Box::pin(async move { Ok(self.superblock.statfs()) })
    }
}

/// Linux tmpfs: sparse page-backed files with per-mount block/inode limits,
/// mount-root metadata, and live statfs accounting.
pub struct TmpFs {
    inner: MemFs,
    /// RAM pages this mount sized itself against. Kept so a later
    /// `remount,size=N%` resolves the percentage against the same total,
    /// and so `show_options` can recover `shmem_default_max_blocks()`.
    total_pages: u64,
    /// The options this mount was created with. `show_options` needs the
    /// policy flags (`inode32`/`inode64`, `noswap`, the quota hard limits)
    /// that are not recoverable from the live superblock counters.
    options: TmpFsOptions,
}

impl fmt::Debug for TmpFs {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        f.debug_struct("TmpFs")
            .field("inner", &self.inner)
            .field("total_pages", &self.total_pages)
            .finish()
    }
}

impl TmpFs {
    pub fn from_options(options: &str, uid: u32, gid: u32) -> Result<Self, FsError> {
        Self::from_options_with_total(options, narf_memory::frame::stats().total as u64, uid, gid)
    }

    pub fn from_options_with_total(
        options: &str,
        total_pages: u64,
        uid: u32,
        gid: u32,
    ) -> Result<Self, FsError> {
        let parsed = TmpFsOptions::parse(options, total_pages, uid, gid)?;
        let inner = MemFs::configured_quota(
            "tmpfs",
            MemFsKind::Tmpfs,
            parsed.max_blocks,
            parsed.max_inodes,
            parsed.root_mode,
            parsed.root_uid,
            parsed.root_gid,
            parsed.usrquota,
            parsed.grpquota,
            parsed.quota_limits,
        )?;
        *inner.superblock.mpol.lock() = parsed.mpol;
        inner
            .superblock
            .noswap
            .store(parsed.noswap, Ordering::Relaxed);
        Ok(Self {
            inner,
            total_pages,
            options: parsed,
        })
    }

    /// Linux `mm/shmem.c::shmem_show_options` — the `,`-prefixed
    /// filesystem-specific option list `/proc/mounts` and
    /// `/proc/<pid>/mountinfo` carry for this mount.
    ///
    /// Every field is printed only when it differs from the default, which
    /// is what makes the common `tmpfs /run tmpfs rw,inode64 0 0` line
    /// short. Two deliberate shapes to keep:
    ///
    ///  * `size=` is in KiB (`K(sbinfo->max_blocks)`), not pages or bytes,
    ///    and is printed against the LIVE limit so it tracks a remount.
    ///  * `inode64`/`inode32` is always printed, since
    ///    `CONFIG_TMPFS_INODE64=y` is the modern default and userspace uses
    ///    the line to confirm which inode width it got.
    pub fn show_options(&self) -> String {
        use core::fmt::Write as _;
        let mut out = String::new();
        let superblock = &self.inner.superblock;
        let max_blocks = superblock.max_blocks.load(Ordering::Relaxed);
        let max_inodes = superblock.max_inodes.load(Ordering::Relaxed);
        // `shmem_default_max_{blocks,inodes}()` — half of RAM, in pages.
        let default_half = self.total_pages / 2;
        if max_blocks != default_half {
            // K(x) = x << (PAGE_SHIFT - 10): pages to KiB.
            let _ = write!(
                out,
                ",size={}k",
                max_blocks.saturating_mul(PAGE_SIZE / 1024)
            );
        }
        if max_inodes != default_half {
            let _ = write!(out, ",nr_inodes={}", max_inodes);
        }
        let root = self.inner.root();
        let mode = root.dir_mode();
        if mode != (0o777 | 0o1000) {
            let _ = write!(out, ",mode={:03o}", mode);
        }
        let (uid, gid) = root.dir_owners();
        if uid != 0 {
            let _ = write!(out, ",uid={}", uid);
        }
        if gid != 0 {
            let _ = write!(out, ",gid={}", gid);
        }
        let _ = write!(out, ",inode{}", if self.options.inode64 { 64 } else { 32 });
        // `huge=` is omitted: NARF is always `huge=never`, which is exactly
        // when Linux does not print it (`if (sbinfo->huge)` is false).
        let mpol = *superblock.mpol.lock();
        if let Some(policy) = mpol {
            let _ = write!(out, ",mpol={}", tmpfs_mpol::show(policy));
        }
        if self.options.noswap {
            out.push_str(",noswap");
        }
        let (usr_on, grp_on) = {
            let state = superblock.quotas.lock();
            (state.usr.on, state.grp.on)
        };
        if usr_on {
            out.push_str(",usrquota");
        }
        if grp_on {
            out.push_str(",grpquota");
        }
        let limits = self.inner.superblock.quota_defaults();
        if limits.usrquota_bhardlimit != 0 {
            let _ = write!(
                out,
                ",usrquota_block_hardlimit={}",
                limits.usrquota_bhardlimit
            );
        }
        if limits.grpquota_bhardlimit != 0 {
            let _ = write!(
                out,
                ",grpquota_block_hardlimit={}",
                limits.grpquota_bhardlimit
            );
        }
        if limits.usrquota_ihardlimit != 0 {
            let _ = write!(
                out,
                ",usrquota_inode_hardlimit={}",
                limits.usrquota_ihardlimit
            );
        }
        if limits.grpquota_ihardlimit != 0 {
            let _ = write!(
                out,
                ",grpquota_inode_hardlimit={}",
                limits.grpquota_ihardlimit
            );
        }
        out
    }
}

impl FsInstance for TmpFs {
    fn root(&self) -> TcbArc<dyn DirOps> {
        self.inner.root()
    }

    fn name(&self) -> &str {
        "tmpfs"
    }

    fn show_options(&self) -> String {
        TmpFs::show_options(self)
    }

    fn statfs<'a>(&'a self) -> FsFuture<'a, FsStat> {
        self.inner.statfs()
    }

    fn reconfigure(&self, options: &str) -> Result<(), FsError> {
        self.inner
            .superblock
            .reconfigure_tmpfs(options, self.total_pages)
    }

    fn quota_on(&self, kind: QuotaKind) -> Result<(), FsError> {
        self.inner.superblock.quota_on(kind)
    }
    fn quota_off(&self, kind: QuotaKind) -> Result<(), FsError> {
        self.inner.superblock.quota_off(kind)
    }
    fn quota_get(&self, kind: QuotaKind, id: u32) -> Result<FsDqBlk, FsError> {
        self.inner.superblock.quota_get(kind, id)
    }
    fn quota_get_next(&self, kind: QuotaKind, id: u32) -> Result<(u32, FsDqBlk), FsError> {
        self.inner.superblock.quota_get_next(kind, id)
    }
    fn quota_set(&self, kind: QuotaKind, id: u32, blk: &FsDqBlk) -> Result<(), FsError> {
        self.inner.superblock.quota_set(kind, id, blk)
    }
    fn quota_get_info(&self, kind: QuotaKind) -> Result<FsDqInfo, FsError> {
        self.inner.superblock.quota_get_info(kind)
    }
    fn quota_set_info(&self, kind: QuotaKind, info: &FsDqInfo) -> Result<(), FsError> {
        self.inner.superblock.quota_set_info(kind, info)
    }
    fn quota_sync(&self) -> Result<(), FsError> {
        // RAM-backed: quotas are always in sync. Succeed on a tmpfs mount.
        Ok(())
    }
}

/// Linux ramfs: the same POSIX in-memory inode/data behavior as tmpfs but
/// deliberately unlimited, unswappable, and non-resizable.
pub struct RamFs {
    inner: MemFs,
}

impl fmt::Debug for RamFs {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        f.debug_struct("RamFs").field("inner", &self.inner).finish()
    }
}

impl RamFs {
    pub fn from_options(options: &str, uid: u32, gid: u32) -> Result<Self, FsError> {
        let parsed = RamFsOptions::parse(options, uid, gid)?;
        Ok(Self {
            inner: MemFs::configured(
                "ramfs",
                MemFsKind::Ramfs,
                None,
                None,
                parsed.root_mode,
                parsed.root_uid,
                parsed.root_gid,
            )?,
        })
    }
}

impl FsInstance for RamFs {
    fn root(&self) -> TcbArc<dyn DirOps> {
        self.inner.root()
    }

    fn name(&self) -> &str {
        "ramfs"
    }

    fn statfs<'a>(&'a self) -> FsFuture<'a, FsStat> {
        self.inner.statfs()
    }
}

#[path = "memfs_quota_tests.rs"]
mod quota_tests;
