// SPDX-License-Identifier: GPL-2.0-or-later
// SPDX-FileCopyrightText: NARF contributors
// Linux kernel credits: see LICENSES.md.

//! The superblock across a read-write mount, and the write gate.
//!
//! On a journaled read-write mount NARF writes ext4 metadata through the
//! journal (`jbd.rs`); without one it writes in place. Either way it keeps
//! the superblock the way Linux ext4 does (`fs/ext4/super.c`):
//!
//! - **Mount read-write** (`ext4_setup_super`): clear `EXT4_VALID_FS`, bump
//!   `s_mnt_count`, set `s_mtime`, give `s_max_mnt_count` its default, and
//!   record the directory-hash signedness if `s_flags` names none
//!   (`ext4_hash_info_init`). This is written with FUA and flushed before
//!   any other write, so a crash can never leave changed metadata on a
//!   filesystem that still says it is clean. The next `e2fsck -p` (the
//!   `fsck` hook of an initramfs, `systemd-fsck`) then does a full check.
//! - **Remount read-only, last unmount** (`ext4_put_super`,
//!   `__ext4_remount`): after everything is written back, restore `s_state`
//!   to its mount-time value, plus `EXT4_ERROR_FS` if an error was seen.
//! - `syncfs` never marks the filesystem clean (Linux does not either).
//!
//! The gate ([`rw_refusal`]) decides whether a mount may write at all.
//! Under `narf.disks=root-rw` it is stricter than Linux: a filesystem with
//! recorded errors, or one that was not cleanly unmounted, stays read-only
//! until e2fsck has seen it. Linux mounts those with a warning.

use core::sync::atomic::Ordering;

use narf_block::BlockDevice;
use narf_filesystem::{FsError, PAGE_SIZE};

use super::super::htree::hash_version;
use super::super::mount_opts::{ErrorsPolicy, PolicyOptions};
use super::super::superblock::{
    compat, incompat, ro_compat, Superblock, EXT2_ERROR_FS, EXT2_FLAGS_SIGNED_HASH,
    EXT2_FLAGS_UNSIGNED_HASH, EXT2_VALID_FS, MAX_LOG_BLOCK_SIZE,
};
use super::{metadata_csum, Ext2Volume};

/// Superblock field offsets (`struct ext4_super_block`, checked against
/// e2fsprogs' `struct ext2_super_block`).
pub(crate) mod off {
    pub const MTIME: usize = 0x2c;
    pub const WTIME: usize = 0x30;
    pub const MNT_COUNT: usize = 0x34;
    pub const MAX_MNT_COUNT: usize = 0x36;
    pub const STATE: usize = 0x3a;
    pub const FEATURE_INCOMPAT: usize = 0x60;
    pub const FEATURE_RO_COMPAT: usize = 0x64;
    pub const FLAGS: usize = 0x160;
    pub const ERROR_COUNT: usize = 0x194;
    pub const FIRST_ERROR_TIME: usize = 0x198;
    pub const FIRST_ERROR_INO: usize = 0x19c;
    pub const FIRST_ERROR_BLOCK: usize = 0x1a0;
    pub const FIRST_ERROR_FUNC: usize = 0x1a8;
    pub const FIRST_ERROR_LINE: usize = 0x1c8;
    pub const LAST_ERROR_TIME: usize = 0x1cc;
    pub const LAST_ERROR_INO: usize = 0x1d0;
    pub const LAST_ERROR_LINE: usize = 0x1d4;
    pub const LAST_ERROR_BLOCK: usize = 0x1d8;
    pub const LAST_ERROR_FUNC: usize = 0x1e0;
    pub const WTIME_HI: usize = 0x274;
    pub const MTIME_HI: usize = 0x275;
    pub const FIRST_ERROR_TIME_HI: usize = 0x278;
    pub const LAST_ERROR_TIME_HI: usize = 0x279;
    pub const FIRST_ERROR_ERRCODE: usize = 0x27a;
    pub const LAST_ERROR_ERRCODE: usize = 0x27b;
}

/// `EXT4_DFL_MAX_MNT_COUNT`.
pub(crate) const EXT4_DFL_MAX_MNT_COUNT: u16 = 20;

/// Which rules the write gate applies.
#[derive(Copy, Clone, Debug, PartialEq, Eq)]
pub enum GateProfile {
    /// Linux's rules.
    Default,
    /// `narf.disks=root-rw`: the installed root of a real machine.
    RootRw,
}

impl GateProfile {
    /// The profile the boot's disk policy calls for.
    pub fn current() -> Self {
        if narf_block::disk_policy::policy() == narf_block::disk_policy::DiskPolicy::RootRw {
            Self::RootRw
        } else {
            Self::Default
        }
    }
}

/// Why a read-write mount is refused, and what the mount then does.
#[derive(Copy, Clone, Debug, PartialEq, Eq)]
pub enum Refusal {
    /// `EXT4_FEATURE_RO_COMPAT_READONLY`: Linux mounts the filesystem
    /// read-only without an error ("filesystem is read-only"), and so does
    /// NARF.
    ReadOnlyFeature,
    /// Linux refuses the read-write mount too (`ext4_feature_set_ok`
    /// returns 0, `ext4_fill_super` fails with EINVAL): a read-write
    /// request fails with `InvalidData` (EINVAL).
    Unsupported(&'static str),
    /// Linux would write this filesystem; NARF does not. A read-write
    /// request fails with `ReadOnly` (EROFS), which makes libmount retry
    /// read-only as it does for a write-protected device.
    Gate(&'static str),
}

impl Refusal {
    pub fn why(&self) -> &'static str {
        match self {
            Self::ReadOnlyFeature => "it has the READONLY feature",
            Self::Unsupported(why) | Self::Gate(why) => why,
        }
    }
}

/// Why a read-write mount of `sb` is refused, or `None` when NARF may
/// write it. `journal_clean` is whether the JBD2 log has nothing to replay
/// (a stale `RECOVER` bit is then repaired).
pub fn rw_refusal(sb: &Superblock, journal_clean: bool, profile: GateProfile) -> Option<Refusal> {
    let ro = sb.feature_ro_compat;
    // `ext4_feature_set_ok(sb, readonly = 0)`, in its order: READONLY first,
    // then any bit Linux does not know.
    if ro & ro_compat::READONLY != 0 {
        return Some(Refusal::ReadOnlyFeature);
    }
    if ro & !ro_compat::LINUX_SUPPORTED != 0 {
        return Some(Refusal::Unsupported(
            "couldn't mount RDWR because of unsupported optional features",
        ));
    }
    // LINUX-GAP: everything below is a filesystem Linux writes and NARF
    // does not (yet).
    if ro & !(ro_compat::WRITE_SUPPORTED | ro_compat::ORPHAN_PRESENT) != 0 {
        return Some(Refusal::Gate(
            "it has quota, project, bigalloc, verity or btree_dir features NARF cannot write",
        ));
    }
    if ro & ro_compat::GDT_CSUM != 0 && !sb.has_metadata_csum() {
        return Some(Refusal::Gate(
            "its group descriptors use the legacy gdt_csum checksum",
        ));
    }
    if sb.feature_incompat & incompat::RECOVER != 0 && !journal_clean {
        return Some(Refusal::Gate(
            "its journal needs recovery; mount it once with Linux or run e2fsck",
        ));
    }
    // Orphans (the orphan file, the `s_last_orphan` list) are not a reason
    // to refuse: the mount finishes them, as `ext4_orphan_cleanup` does.
    // `make_indexed_dir` would index new directories with this hash.
    if sb.feature_compat & compat::DIR_INDEX != 0 && sb.def_hash_version > hash_version::TEA {
        return Some(Refusal::Gate(
            "its default directory hash is not legacy, half-MD4 or TEA",
        ));
    }
    if profile == GateProfile::RootRw {
        // LINUX-GAP: Linux mounts these read-write with "warning: mounting
        // fs with errors" / "mounting unchecked fs". NARF writes without a
        // journal, so on a production root it insists that e2fsck has seen
        // the filesystem first.
        if sb.state & EXT2_ERROR_FS != 0 {
            return Some(Refusal::Gate("it has recorded errors; run e2fsck"));
        }
        if sb.state & EXT2_VALID_FS == 0 {
            return Some(Refusal::Gate("it was not cleanly unmounted; run e2fsck"));
        }
    }
    None
}

fn put_u16(b: &mut [u8], at: usize, v: u16) {
    b[at..at + 2].copy_from_slice(&v.to_le_bytes());
}

fn put_u32(b: &mut [u8], at: usize, v: u32) {
    b[at..at + 4].copy_from_slice(&v.to_le_bytes());
}

fn get_u16(b: &[u8], at: usize) -> u16 {
    u16::from_le_bytes([b[at], b[at + 1]])
}

fn get_u32(b: &[u8], at: usize) -> u32 {
    u32::from_le_bytes([b[at], b[at + 1], b[at + 2], b[at + 3]])
}

/// `ext4_update_tstamp`: the low 32 bits and the `_hi` byte.
fn put_time(b: &mut [u8], lo: usize, hi: usize, secs: u64) {
    put_u32(b, lo, secs as u32);
    b[hi] = (secs >> 32) as u8;
}

/// Where in the code an error was found, for the superblock's error record
/// (`s_first_error_*`, `s_last_error_*`).
#[derive(Copy, Clone, Debug)]
pub struct ErrorSite {
    /// The NARF function, recorded as Linux records `__func__`.
    pub func: &'static str,
    pub ino: u32,
    pub block: u64,
    /// The errno the operation failed with (positive; 0 means
    /// EFSCORRUPTED, as `save_error_info` defaults it).
    pub errno: i64,
}

/// `ext4_errno_to_code`: the `EXT4_ERR_*` code e2fsck reads from
/// `s_*_error_errcode`.
fn errno_to_code(errno: i64) -> u8 {
    use narf_lib::errno::*;
    match errno {
        EIO => 2,
        ENOMEM => 3,
        EBADMSG => 4, // EFSBADCRC
        EUCLEAN => 5, // EFSCORRUPTED
        ENOSPC => 6,
        ENOKEY => 7,
        EROFS => 8,
        EFBIG => 9,
        EEXIST => 10,
        ERANGE => 11,
        EOVERFLOW => 12,
        EBUSY => 13,
        ENOTDIR => 14,
        ENOTEMPTY => 15,
        ESHUTDOWN => 16,
        EFAULT => 17,
        _ => 1, // EXT4_ERR_UNKNOWN
    }
}

impl<B: BlockDevice + 'static> Ext2Volume<B> {
    /// Whether this mount writes nothing.
    pub fn is_read_only(&self) -> bool {
        self.read_only.load(Ordering::Acquire)
    }

    /// Whether new writers are frozen out for a remount read-only (see
    /// the `frozen` field): writeback and sync still run, a new
    /// transaction does not start.
    pub(crate) fn is_frozen(&self) -> bool {
        self.frozen.load(Ordering::Acquire)
    }

    /// Run `update`, which sets an access time, unless the volume is read-only
    /// or on the way there.
    pub(crate) fn with_access_time_write(&self, update: impl FnOnce()) {
        let _write = self.access_times.lock();
        if !self.is_read_only() && !self.is_frozen() {
            update();
        }
    }

    /// Test hook: freeze/thaw without a remount, so a test can pin that
    /// the freeze refuses new writers while sync still completes.
    #[doc(hidden)]
    pub(crate) fn __test_set_frozen(&self, frozen: bool) {
        self.frozen.store(frozen, Ordering::Release);
    }

    /// The `errors=` policy in force (mount option, else `s_errors`).
    pub fn errors_policy(&self) -> ErrorsPolicy {
        ErrorsPolicy::from_code(self.errors_policy.load(Ordering::Acquire))
    }

    /// Whether `data_err=abort` is in force.
    pub fn data_err_abort(&self) -> bool {
        self.data_err_abort.load(Ordering::Acquire)
    }

    /// Whether the volume is mounted as `ext2`: it takes the rename flags of
    /// `ext2_rename`, not those of `ext4_rename2`.
    pub fn is_ext2_type(&self) -> bool {
        self.ext2_type
    }

    /// Apply the policies a mount/remount named; an unnamed one keeps
    /// its current value.
    pub(crate) fn apply_policy(&self, policy: PolicyOptions) {
        if let Some(errors) = policy.errors {
            self.errors_policy.store(errors.code(), Ordering::Release);
        }
        if let Some(abort) = policy.data_err_abort {
            self.data_err_abort.store(abort, Ordering::Release);
        }
        if policy.inlinecrypt {
            self.enable_inlinecrypt();
        }
    }

    /// Why the write gate refused a read-write mount, if it did.
    pub fn refusal(&self) -> Option<Refusal> {
        self.refusal
    }

    /// One read-modify-write of the primary superblock: `f` edits the
    /// bytes, then `s_wtime` and the checksum are refreshed and the block
    /// goes to the device with FUA, followed by a cache flush, so the state
    /// is on media before the caller writes anything that depends on it.
    /// Serialized with the allocation counters' own superblock writes.
    ///
    /// The bytes edited are the device's, never the running journal
    /// transaction's copy: that copy also carries the transaction's
    /// uncommitted free-block/inode counters, `s_last_orphan` and feature
    /// bits, and writing it out with FUA (as `fs_error` does mid-operation)
    /// would make those durable while the bitmaps and descriptors they
    /// describe are still only in the log — a power cut then leaves e2fsck
    /// a superblock whose free counts disagree with the bitmaps. Instead
    /// `f` is applied again to the running and committing copies
    /// ([`Ext2Volume::patch_running_sb`]), so each transaction's commit
    /// keeps both its counters and this update.
    ///
    /// A commit's log and checkpoint I/O runs without `inode_update_lock`
    /// or `allocation_lock`; this waits for it (`sb_lock`, taken first so
    /// the allocators are not held up meanwhile), or the commit would
    /// checkpoint the superblock copy it logged over this write, or leave
    /// recovery one to replay over it.
    pub(crate) async fn sb_update(&self, mut f: impl FnMut(&mut [u8])) -> Result<(), FsError> {
        let _commit = self.lock_sb_against_commit().await;
        let _guard = self.allocation_lock.lock().await;
        let mut bytes = [0u8; 1024];
        self.read_device(1024, &mut bytes).await?;
        f(&mut bytes);
        let now = u64::from(Self::now_secs());
        put_time(&mut bytes, off::WTIME, off::WTIME_HI, now);
        metadata_csum::write_superblock_checksum(&self.superblock, &mut bytes)
            .ok_or(FsError::InvalidData)?;
        self.write_byte_range_fua(1024, &bytes).await?;
        self.patch_running_sb(&mut f, now);
        self.device.flush_result().await.map_err(FsError::Io)
    }

    /// `ext4_setup_super` for a read-write mount. Marks the filesystem
    /// dirty; [`Self::mark_clean`] undoes it.
    ///
    /// - With the journal running (`jbd.rs`), as Linux with `s_journal`:
    ///   `EXT4_VALID_FS` stays, and the journal needs recovery
    ///   (`RECOVER`, plus `ORPHAN_PRESENT` with an orphan file) until the
    ///   clean unmount. After a crash, recovery replays the log.
    /// - Without one: `EXT4_VALID_FS` is cleared, so after a crash e2fsck
    ///   checks everything; and a stale `RECOVER` / `ORPHAN_PRESENT` the
    ///   gate found clean is repaired.
    pub(crate) async fn setup_super(&self) -> Result<(), FsError> {
        let now = u64::from(Self::now_secs());
        let platform_unsigned = core::ffi::c_char::MIN == 0;
        let journaled = self.journaling();
        let orphan_file = self.superblock.feature_compat & compat::ORPHAN_FILE != 0;
        let orphans_clear = self.orphan_file_empty() && self.last_orphan().await? == 0;
        self.sb_update(|b| {
            let mut incompat_bits = get_u32(b, off::FEATURE_INCOMPAT);
            let mut ro_bits = get_u32(b, off::FEATURE_RO_COMPAT);
            let state = get_u16(b, off::STATE);
            if journaled {
                incompat_bits |= incompat::RECOVER;
                if orphan_file {
                    ro_bits |= ro_compat::ORPHAN_PRESENT;
                }
            } else {
                incompat_bits &= !incompat::RECOVER;
                // Orphans the cleanup has yet to finish keep it.
                if orphans_clear {
                    ro_bits &= !ro_compat::ORPHAN_PRESENT;
                }
                put_u16(b, off::STATE, state & !EXT2_VALID_FS);
            }
            put_u32(b, off::FEATURE_INCOMPAT, incompat_bits);
            put_u32(b, off::FEATURE_RO_COMPAT, ro_bits);
            if get_u16(b, off::MAX_MNT_COUNT) as i16 == 0 {
                put_u16(b, off::MAX_MNT_COUNT, EXT4_DFL_MAX_MNT_COUNT);
            }
            put_u16(
                b,
                off::MNT_COUNT,
                get_u16(b, off::MNT_COUNT).wrapping_add(1),
            );
            put_time(b, off::MTIME, off::MTIME_HI, now);
            let flags = get_u32(b, off::FLAGS);
            if flags & (EXT2_FLAGS_SIGNED_HASH | EXT2_FLAGS_UNSIGNED_HASH) == 0 {
                let bit = if platform_unsigned {
                    EXT2_FLAGS_UNSIGNED_HASH
                } else {
                    EXT2_FLAGS_SIGNED_HASH
                };
                put_u32(b, off::FLAGS, flags | bit);
            }
        })
        .await?;
        self.dirty_marked.store(true, Ordering::Release);
        Ok(())
    }

    /// `ext4_put_super` / remount read-only: restore `s_state` to what the
    /// mount found, with `EXT4_ERROR_FS` if this mount saw an error. The
    /// caller has written back and flushed everything first.
    ///
    /// With the journal running, first `jbd2_journal_destroy`'s part: the
    /// running transaction is committed and checkpointed and the log
    /// marked empty. Then `RECOVER` is cleared, and `ORPHAN_PRESENT` once
    /// no orphan is recorded anywhere — the orphan file, the
    /// `s_last_orphan` list, or the in-memory release queue (as
    /// `ext4_freeze` / `ext4_mark_recovery_complete` leave it; an inode
    /// the cleanup could not release keeps it).
    ///
    /// Queued orphans are drained first, under `inode_update_lock`: a
    /// volume dropped without the VFS shutdown sync (an internal mount,
    /// an error path) can hold a closed-but-not-released unlinked inode,
    /// and marking clean over it abandoned the recorded orphan — with
    /// `RECOVER` and `ORPHAN_PRESENT` cleared, the next mount might not
    /// finish it. An inode that cannot be released stays recorded and
    /// leaves `EXT4_ERROR_FS`; an error that stops writing marks nothing
    /// clean.
    ///
    /// The caller quiesces new writers first (the freeze in
    /// [`Self::remount_read_only`], or being the last reference in
    /// `Drop`): the lock is released before the superblock write, so a
    /// writer starting in between would strand its transaction behind
    /// the cleared `RECOVER`.
    pub(crate) fn mark_clean(
        &self,
    ) -> impl core::future::Future<Output = Result<(), FsError>> + '_ {
        narf_memory::context::nofs(self.mark_clean_in_scope())
    }

    /// [`Self::mark_clean`], with reclaim kept out of filesystems.
    async fn mark_clean_in_scope(&self) -> Result<(), FsError> {
        if !self.dirty_marked.load(Ordering::Acquire) {
            return Ok(());
        }
        {
            let _update = self.inode_update_lock.lock().await;
            self.drain_orphans_locked().await?;
            if self.journaling() {
                self.journal_flush().await?;
            }
        }
        // An error in the drain stopped writing and aborted the journal: the
        // log still has to be replayed.
        if self.is_read_only() {
            return Err(FsError::ReadOnly);
        }
        let mut state = self.mount_state;
        if self.errors_seen.load(Ordering::Acquire) {
            state |= EXT2_ERROR_FS;
        }
        let orphans_clear =
            self.orphan_file_empty() && self.last_orphan().await? == 0 && !self.orphans_queued();
        self.sb_update(|b| {
            put_u16(b, off::STATE, state);
            let incompat_bits = get_u32(b, off::FEATURE_INCOMPAT) & !incompat::RECOVER;
            put_u32(b, off::FEATURE_INCOMPAT, incompat_bits);
            if orphans_clear {
                let ro_bits = get_u32(b, off::FEATURE_RO_COMPAT) & !ro_compat::ORPHAN_PRESENT;
                put_u32(b, off::FEATURE_RO_COMPAT, ro_bits);
            }
        })
        .await?;
        self.dirty_marked.store(false, Ordering::Release);
        Ok(())
    }

    /// Remount read-only (`__ext4_remount` with `SB_RDONLY`): freeze new
    /// writers out, write back every dirty page and orphan, flush, mark
    /// the filesystem clean, then stop writing.
    ///
    /// The freeze comes first and is distinct from `read_only`: the VFS
    /// does not count superblock writers, so without it a writer could
    /// start a transaction after `mark_clean` cleared `RECOVER` and
    /// before `read_only` flipped, stranding it — ordinary writes then
    /// refuse, `sync_metadata` returns early, and the commit timer
    /// could still checkpoint it with `RECOVER` already gone. Frozen,
    /// a new writer is refused at `lock_inode_updates`; one already
    /// holding that lock is waited out by the sync; writeback, the
    /// orphan drain and the commit of work already started still run,
    /// because none of them consults the freeze. `read_only` flips
    /// last, and the freeze stays set on the read-only mount it leaves
    /// (a remount read-write clears it), so the commit timer cannot
    /// checkpoint anything behind the cleared `RECOVER` either.
    ///
    /// An inode unlinked while open is EBUSY (`sb_prepare_remount_readonly`:
    /// `s_remove_count`); its release needs to write. Checked again
    /// after the freeze, under the lock, so an unlink that raced the
    /// first check is caught rather than left recorded on a read-only
    /// mount. A failed remount thaws: the mount stays read-write, with
    /// `RECOVER` still set if `mark_clean` never landed.
    pub(crate) async fn remount_read_only(&self) -> Result<(), FsError> {
        if self.is_read_only() {
            return Ok(());
        }
        if self.has_open_unlinked() {
            return Err(FsError::Busy);
        }
        self.frozen.store(true, Ordering::Release);
        // The access times that were on the way are for the sync below.
        drop(self.access_times.lock());
        let result = async {
            {
                let _update = self.inode_update_lock.lock().await;
                if self.has_open_unlinked() {
                    return Err(FsError::Busy);
                }
            }
            self.sync_filesystem().await?;
            self.mark_clean().await
        }
        .await;
        match result {
            Ok(()) => {
                self.read_only.store(true, Ordering::Release);
                Ok(())
            }
            Err(error) => {
                self.frozen.store(false, Ordering::Release);
                Err(error)
            }
        }
    }

    /// Remount read-write: the gate again, over the superblock as it is on
    /// the device now, then [`Self::setup_super`].
    pub(crate) async fn remount_read_write(&self) -> Result<(), FsError> {
        // `__ext4_remount` after `ext4_forced_shutdown`: EROFS.
        if self.shut_down.load(Ordering::Acquire) {
            return Err(FsError::ReadOnly);
        }
        if !self.is_read_only() {
            return Ok(());
        }
        // An error found while the mount wrote nothing is not on disk for
        // the gate below to see, and `root-rw` asks for e2fsck after any.
        if self.errors_seen.load(Ordering::Acquire) && self.profile == GateProfile::RootRw {
            return Err(FsError::ReadOnly);
        }
        if self.device.is_read_only() {
            return Err(FsError::ReadOnly);
        }
        let mut bytes = [0u8; 1024];
        self.read_byte_range(1024, &mut bytes).await?;
        let sb = Superblock::parse(&bytes).ok_or(FsError::InvalidData)?;
        // A read-only mount repaired nothing: the flags must be clear now.
        // `__ext4_remount`: a feature set that cannot be written is EROFS.
        if let Some(refusal) = rw_refusal(&sb, false, self.profile) {
            report_refusal(&self.superblock, refusal);
            return Err(FsError::ReadOnly);
        }
        // "If we have an unprocessed orphan list hanging around from a
        // previously readonly bdev mount, require a full umount/remount".
        if self.orphans_recorded().await? {
            use core::fmt::Write as _;
            let _ = writeln!(
                narf_console::Writer,
                "EXT4-fs ({}): Couldn't remount RDWR because of unprocessed orphan inode list.  Please umount/remount instead",
                uuid_string(&self.superblock)
            );
            return Err(FsError::InvalidData);
        }
        // `__ext4_remount` starts the journal on the way to read-write
        // (`ext4_load_journal` ran at mount; `jbd2_journal_start_commit`
        // and the commit timer follow the writable state). A volume
        // mounted read-only never started it, so without this the
        // remounted filesystem writes metadata in place, unjournaled:
        // `setup_super` sees no journal, clears `EXT4_VALID_FS`, and a
        // power cut leaves torn metadata for e2fsck instead of a log
        // to replay. This is the usual boot shape (root mounted `ro`,
        // then remounted `rw`), so it must not depend on how the
        // volume was first mounted.
        // Start the journal and mark the superblock dirty while
        // ordinary writes are still refused, so `RECOVER` is on media
        // (FUA + flush in `sb_update`) before any writer can start a
        // transaction; only then let writes in. A journal already
        // running (remount read-only, then read-write again) is left
        // as it is, including on a `setup_super` failure.
        let journal_started = !self.journaling();
        if journal_started {
            self.journal_start().await?;
        }
        if let Err(error) = self.setup_super().await {
            if journal_started {
                self.journal_disable();
            }
            return Err(error);
        }
        self.read_only.store(false, Ordering::Release);
        // Thaw last: until here a new writer is still refused, so none
        // can start before `setup_super` has `RECOVER` back on media.
        self.frozen.store(false, Ordering::Release);
        Ok(())
    }

    /// `__ext4_error` → `ext4_handle_error`: record an error in the
    /// superblock (`EXT4_ERROR_FS`, `s_error_count`, the first and last
    /// error), then act on it under the `errors=` policy in force (the
    /// mount option, else `s_errors`): `remount-ro` stops writing,
    /// `panic` panics as Linux does, `continue` keeps going. Under
    /// `narf.disks=root-rw` writing stops whatever the policy says,
    /// short of the panic it asks for.
    pub(crate) async fn fs_error(&self, site: ErrorSite) {
        use core::fmt::Write as _;
        self.errors_seen.store(true, Ordering::Release);
        let _ = writeln!(
            narf_console::Writer,
            "EXT4-fs error ({}): {}: inode #{}: block {}: errno {}",
            uuid_string(&self.superblock),
            site.func,
            site.ino,
            site.block,
            site.errno
        );
        let errno = if site.errno == 0 {
            narf_lib::errno::EUCLEAN
        } else {
            site.errno
        };
        // `fsnotify_sb_error`, ahead of `ext4_handle_error`.
        narf_filesystem::watch::tell_error(&narf_filesystem::watch::FilesystemError {
            inodes: narf_filesystem::FsInstance::inode_identity(self),
            inode: (site.ino != 0).then_some(narf_filesystem::InodeKey {
                dev: 0,
                space: 0,
                ino: u64::from(site.ino),
            }),
            errno: errno as i32,
        });
        let code = errno_to_code(errno);
        // `ext4_handle_error`: an error that does not let the filesystem
        // continue aborts the journal before the error is recorded, so the
        // failed operation's partial changes are never committed.
        let policy = self.errors_policy();
        let stops = self.profile == GateProfile::RootRw || policy != ErrorsPolicy::Continue;
        // Not on a mount that writes nothing already (`!sb_rdonly`): it has
        // nothing to lose, and keeps syncing.
        if stops && !self.is_read_only() {
            self.shut_down.store(true, Ordering::Release);
            self.journal_abort();
        }
        if !self.is_read_only() {
            let now = u64::from(Self::now_secs());
            let _ = self
                .sb_update(|b| {
                    put_u16(b, off::STATE, get_u16(b, off::STATE) | EXT2_ERROR_FS);
                    let count = get_u32(b, off::ERROR_COUNT);
                    let first_unset =
                        get_u32(b, off::FIRST_ERROR_TIME) == 0 && b[off::FIRST_ERROR_TIME_HI] == 0;
                    if first_unset {
                        put_time(b, off::FIRST_ERROR_TIME, off::FIRST_ERROR_TIME_HI, now);
                        put_u32(b, off::FIRST_ERROR_INO, site.ino);
                        b[off::FIRST_ERROR_BLOCK..off::FIRST_ERROR_BLOCK + 8]
                            .copy_from_slice(&site.block.to_le_bytes());
                        put_func(b, off::FIRST_ERROR_FUNC, site.func);
                        put_u32(b, off::FIRST_ERROR_LINE, 0);
                        b[off::FIRST_ERROR_ERRCODE] = code;
                    }
                    put_u32(b, off::ERROR_COUNT, count.saturating_add(1));
                    put_time(b, off::LAST_ERROR_TIME, off::LAST_ERROR_TIME_HI, now);
                    put_u32(b, off::LAST_ERROR_INO, site.ino);
                    b[off::LAST_ERROR_BLOCK..off::LAST_ERROR_BLOCK + 8]
                        .copy_from_slice(&site.block.to_le_bytes());
                    put_func(b, off::LAST_ERROR_FUNC, site.func);
                    put_u32(b, off::LAST_ERROR_LINE, 0);
                    b[off::LAST_ERROR_ERRCODE] = code;
                })
                .await;
        }
        if policy == ErrorsPolicy::Panic {
            panic!(
                "EXT4-fs ({}): panic forced after error",
                uuid_string(&self.superblock)
            );
        }
        if (self.profile == GateProfile::RootRw || policy == ErrorsPolicy::RemountRo)
            && !self.is_read_only()
        {
            let _ = writeln!(
                narf_console::Writer,
                "EXT4-fs ({}): Remounting filesystem read-only",
                uuid_string(&self.superblock)
            );
            self.read_only.store(true, Ordering::Release);
        }
    }
}

/// `s_*_error_func`: 32 bytes, NUL-padded, not necessarily terminated.
fn put_func(b: &mut [u8], at: usize, func: &str) {
    let field = &mut b[at..at + 32];
    field.fill(0);
    let n = func.len().min(32);
    field[..n].copy_from_slice(&func.as_bytes()[..n]);
}

pub(crate) fn uuid_string(sb: &Superblock) -> alloc::string::String {
    narf_block::partition::format_uuid_bytes(&sb.uuid).to_ascii_lowercase()
}

/// What `ext4_fill_super` asks of the block size: no less than a logical
/// block of the device (`sb_set_blocksize`), and above a page none of the
/// features that Linux keeps to smaller blocks.
pub(crate) fn check_block_size(sb: &Superblock, device_block: usize) -> Result<(), FsError> {
    use core::fmt::Write as _;
    if sb.log_block_size > MAX_LOG_BLOCK_SIZE {
        // The geometry check says so.
        return Ok(());
    }
    let size = sb.block_size() as usize;
    if size < device_block {
        let _ = writeln!(
            narf_console::Writer,
            "EXT4-fs ({}): bad block size {size}",
            uuid_string(sb)
        );
        return Err(FsError::InvalidData);
    }
    let feature = if sb.feature_ro_compat & ro_compat::VERITY != 0 {
        "verity"
    } else if sb.feature_incompat & incompat::ENCRYPT != 0 {
        "encrypt"
    } else {
        return Ok(());
    };
    if size > PAGE_SIZE {
        let _ = writeln!(
            narf_console::Writer,
            "EXT4-fs ({}): bs({size}) > ps({PAGE_SIZE}) unsupported for {feature}",
            uuid_string(sb)
        );
        return Err(FsError::InvalidData);
    }
    Ok(())
}

/// Log a refused read-write mount, in the form the btrfs gate uses, and
/// keep the reason for the boot's root-mount report.
pub(crate) fn report_refusal(sb: &Superblock, refusal: Refusal) {
    use core::fmt::Write as _;
    let line = alloc::format!(
        "ext4 {}: REFUSING read-write mount: {}; mounting READ-ONLY",
        uuid_string(sb),
        refusal.why()
    );
    let _ = writeln!(narf_console::Writer, "{line}");
    narf_filesystem::rw_refusal::record(&line);
}

/// ext4 superblock feature gate (Linux `ext4_fill_super` feature
/// checks, fs/ext4/super.c): compat features may be ignored,
/// incompat features must be understood or the mount is refused,
/// ro-compat features allow a read-only mount only. #3586 is the
/// non-journaled power-off windows; the first line of defence is
/// never mounting read-write a filesystem whose on-disk state
/// (needs_recovery, orphan file, error flag) says replay/fsck first.
pub const EXT4_FEATURE_INCOMPAT_FILETYPE: u32 = 0x0002;
pub const EXT4_FEATURE_INCOMPAT_RECOVER: u32 = 0x0004;
pub const EXT4_FEATURE_INCOMPAT_JOURNAL_DEV: u32 = 0x0008;
pub const EXT4_FEATURE_INCOMPAT_META_BG: u32 = 0x0010;
pub const EXT4_FEATURE_INCOMPAT_EXTENTS: u32 = 0x0040;
pub const EXT4_FEATURE_INCOMPAT_64BIT: u32 = 0x0080;
pub const EXT4_FEATURE_INCOMPAT_MMP: u32 = 0x0100;
pub const EXT4_FEATURE_INCOMPAT_FLEX_BG: u32 = 0x0200;
pub const EXT4_FEATURE_INCOMPAT_EA_INODE: u32 = 0x0400;
pub const EXT4_FEATURE_INCOMPAT_DIRDATA: u32 = 0x1000;
pub const EXT4_FEATURE_INCOMPAT_CSUM_SEED: u32 = 0x2000;
pub const EXT4_FEATURE_INCOMPAT_LARGEDIR: u32 = 0x4000;
pub const EXT4_FEATURE_INCOMPAT_INLINE_DATA: u32 = 0x8000;
pub const EXT4_FEATURE_INCOMPAT_ENCRYPT: u32 = 0x1_0000;
pub const EXT4_FEATURE_INCOMPAT_CASEFOLD: u32 = 0x2_0000;

pub const EXT4_FEATURE_RO_COMPAT_SPARSE_SUPER: u32 = 0x0001;
pub const EXT4_FEATURE_RO_COMPAT_LARGE_FILE: u32 = 0x0002;
pub const EXT4_FEATURE_RO_COMPAT_HUGE_FILE: u32 = 0x0004;
pub const EXT4_FEATURE_RO_COMPAT_GDT_CSUM: u32 = 0x0010;
pub const EXT4_FEATURE_RO_COMPAT_DIR_NLINK: u32 = 0x0020;
pub const EXT4_FEATURE_RO_COMPAT_EXTRA_ISIZE: u32 = 0x0040;
pub const EXT4_FEATURE_RO_COMPAT_QUOTA: u32 = 0x0100;
pub const EXT4_FEATURE_RO_COMPAT_BIGALLOC: u32 = 0x0200;
pub const EXT4_FEATURE_RO_COMPAT_METADATA_CSUM: u32 = 0x0400;
pub const EXT4_FEATURE_RO_COMPAT_REPLICA: u32 = 0x0800;
pub const EXT4_FEATURE_RO_COMPAT_READONLY: u32 = 0x1000;
pub const EXT4_FEATURE_RO_COMPAT_PROJECT: u32 = 0x2000;
pub const EXT4_FEATURE_RO_COMPAT_VERITY: u32 = 0x8000;
pub const EXT4_FEATURE_RO_COMPAT_ORPHAN_PRESENT: u32 = 0x1_0000;

/// Incompat features this implementation understands; anything else
/// refuses the mount outright, as Linux refuses unknown incompat.
pub const EXT4_SUPPORTED_INCOMPAT: u32 = EXT4_FEATURE_INCOMPAT_FILETYPE
    | EXT4_FEATURE_INCOMPAT_RECOVER
    | EXT4_FEATURE_INCOMPAT_EXTENTS
    | EXT4_FEATURE_INCOMPAT_64BIT
    | EXT4_FEATURE_INCOMPAT_FLEX_BG
    | EXT4_FEATURE_INCOMPAT_CSUM_SEED
    | EXT4_FEATURE_INCOMPAT_LARGEDIR
    | EXT4_FEATURE_INCOMPAT_INLINE_DATA;

/// Ro-compat features understood for read-write; unknown ones degrade
/// to read-only rather than refusing, per Linux.
pub const EXT4_SUPPORTED_RO_COMPAT_RW: u32 = EXT4_FEATURE_RO_COMPAT_SPARSE_SUPER
    | EXT4_FEATURE_RO_COMPAT_LARGE_FILE
    | EXT4_FEATURE_RO_COMPAT_HUGE_FILE
    | EXT4_FEATURE_RO_COMPAT_GDT_CSUM
    | EXT4_FEATURE_RO_COMPAT_DIR_NLINK
    | EXT4_FEATURE_RO_COMPAT_EXTRA_ISIZE
    | EXT4_FEATURE_RO_COMPAT_METADATA_CSUM;

#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub enum Ext4MountGate {
    ReadWrite,
    /// Unknown ro-compat feature: mount ro, name the bits.
    ReadOnlyUnknownRoCompat(u32),
    /// Journal needs replay before any mount that would write.
    NeedsRecovery,
    /// Orphan file present: replay/orphan cleanup first.
    OrphanPresent,
    /// Unknown incompat feature: refuse entirely.
    RefuseUnknownIncompat(u32),
    /// Filesystem error flag set and errors=remount-ro/panic policy
    /// has not been consulted: refuse rw.
    RefuseErrorState,
}

#[derive(Clone, Copy, Debug, Default)]
pub struct Ext4SbFeatures {
    pub incompat: u32,
    pub ro_compat: u32,
    /// s_state EXT2_ERROR_FS.
    pub error_state: bool,
    /// Caller already replayed the journal this mount.
    pub recovered: bool,
}

pub fn ext4_mount_gate(sb: Ext4SbFeatures, want_rw: bool) -> Ext4MountGate {
    let unknown_incompat = sb.incompat & !EXT4_SUPPORTED_INCOMPAT;
    if unknown_incompat != 0 {
        return Ext4MountGate::RefuseUnknownIncompat(unknown_incompat);
    }
    if sb.incompat & EXT4_FEATURE_INCOMPAT_RECOVER != 0 && !sb.recovered {
        return Ext4MountGate::NeedsRecovery;
    }
    if sb.ro_compat & EXT4_FEATURE_RO_COMPAT_ORPHAN_PRESENT != 0 && !sb.recovered {
        return Ext4MountGate::OrphanPresent;
    }
    if sb.error_state && want_rw {
        return Ext4MountGate::RefuseErrorState;
    }
    let unknown_ro = sb.ro_compat & !EXT4_SUPPORTED_RO_COMPAT_RW;
    if unknown_ro != 0 && want_rw {
        return Ext4MountGate::ReadOnlyUnknownRoCompat(unknown_ro);
    }
    Ext4MountGate::ReadWrite
}

/// Whether `errors=` policy permits continuing after a metadata
/// error: continue / remount-ro / panic (Linux `ext4_error`).
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub enum Ext4ErrorsPolicy {
    Continue,
    RemountRo,
    Panic,
}

pub fn ext4_parse_errors_policy(value: &str) -> Option<Ext4ErrorsPolicy> {
    match value {
        "continue" => Some(Ext4ErrorsPolicy::Continue),
        "remount-ro" => Some(Ext4ErrorsPolicy::RemountRo),
        "panic" => Some(Ext4ErrorsPolicy::Panic),
        _ => None,
    }
}

#[cfg(test)]
mod wave3_ext4_sb_gate_tests {
    use super::*;

    fn sb(incompat: u32, ro_compat: u32) -> Ext4SbFeatures {
        Ext4SbFeatures {
            incompat,
            ro_compat,
            error_state: false,
            recovered: false,
        }
    }

    #[test]
    fn known_features_mount_rw() {
        let f = sb(
            EXT4_FEATURE_INCOMPAT_EXTENTS | EXT4_FEATURE_INCOMPAT_64BIT,
            EXT4_FEATURE_RO_COMPAT_METADATA_CSUM,
        );
        assert_eq!(ext4_mount_gate(f, true), Ext4MountGate::ReadWrite);
    }

    #[test]
    fn unknown_incompat_refuses_even_ro() {
        let f = sb(EXT4_FEATURE_INCOMPAT_ENCRYPT, 0);
        assert_eq!(
            ext4_mount_gate(f, false),
            Ext4MountGate::RefuseUnknownIncompat(EXT4_FEATURE_INCOMPAT_ENCRYPT)
        );
    }

    #[test]
    fn recovery_and_orphan_precede_rw() {
        let f = sb(EXT4_FEATURE_INCOMPAT_RECOVER, 0);
        assert_eq!(ext4_mount_gate(f, true), Ext4MountGate::NeedsRecovery);
        let mut done = f;
        done.recovered = true;
        assert_eq!(ext4_mount_gate(done, true), Ext4MountGate::ReadWrite);
        let f = sb(0, EXT4_FEATURE_RO_COMPAT_ORPHAN_PRESENT);
        assert_eq!(ext4_mount_gate(f, true), Ext4MountGate::OrphanPresent);
    }

    #[test]
    fn unknown_ro_compat_degrades_to_ro() {
        let f = sb(0, EXT4_FEATURE_RO_COMPAT_VERITY);
        assert_eq!(
            ext4_mount_gate(f, true),
            Ext4MountGate::ReadOnlyUnknownRoCompat(EXT4_FEATURE_RO_COMPAT_VERITY)
        );
        assert_eq!(ext4_mount_gate(f, false), Ext4MountGate::ReadWrite);
    }

    #[test]
    fn error_state_and_policy_parse() {
        let mut f = sb(0, 0);
        f.error_state = true;
        assert_eq!(ext4_mount_gate(f, true), Ext4MountGate::RefuseErrorState);
        assert_eq!(ext4_mount_gate(f, false), Ext4MountGate::ReadWrite);
        assert_eq!(
            ext4_parse_errors_policy("remount-ro"),
            Some(Ext4ErrorsPolicy::RemountRo)
        );
        assert_eq!(ext4_parse_errors_policy("ignore"), None);
    }
}
