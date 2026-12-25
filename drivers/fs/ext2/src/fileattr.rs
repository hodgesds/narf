// SPDX-License-Identifier: GPL-2.0-or-later
// SPDX-FileCopyrightText: NARF contributors
// Linux kernel credits: see LICENSES.md.

//! `chattr`'s inode flags: `ext4_fileattr_get`, `ext4_fileattr_set` and what
//! `__ext4_new_inode` hands down (`fs/ext4/ioctl.c`, `fs/ext4/ext4.h`).
//!
//! `i_flags` and the `FS_*_FL` flags of the ioctls have the same bits.

use narf_block::BlockDevice;
use narf_filesystem::{
    caller_capable, FileAttr, FsError, FS_APPEND_FL, FS_COMPR_FL, FS_DAX_FL, FS_DIRSYNC_FL,
    FS_ENCRYPT_FL, FS_IMMUTABLE_FL, FS_NOATIME_FL, FS_NODUMP_FL, FS_PROJINHERIT_FL, FS_SYNC_FL,
};

use crate::inode::{Inode, I_FLAGS_EXTENTS, I_FLAGS_INDEX, I_FLAGS_INLINE_DATA};
use crate::node::Ext2Node;
use crate::superblock::ro_compat;

const SECRM: u32 = 0x0000_0001;
const UNRM: u32 = 0x0000_0002;
const DIRTY: u32 = 0x0000_0100;
const COMPRBLK: u32 = 0x0000_0200;
const NOCOMPR: u32 = 0x0000_0400;
const JOURNAL_DATA: u32 = 0x0000_4000;
const NOTAIL: u32 = 0x0000_8000;
const TOPDIR: u32 = 0x0002_0000;
const VERITY: u32 = 0x0010_0000;
const EOFBLOCKS: u32 = 0x0040_0000;
pub(crate) const CASEFOLD: u32 = 0x4000_0000;

/// `EXT4_FL_USER_MODIFIABLE`.
const USER_MODIFIABLE: u32 = SECRM
    | UNRM
    | FS_COMPR_FL
    | FS_SYNC_FL
    | FS_IMMUTABLE_FL
    | FS_APPEND_FL
    | FS_NODUMP_FL
    | FS_NOATIME_FL
    | JOURNAL_DATA
    | NOTAIL
    | FS_DIRSYNC_FL
    | TOPDIR
    | I_FLAGS_EXTENTS
    | EOFBLOCKS
    | FS_DAX_FL
    | FS_PROJINHERIT_FL
    | CASEFOLD;

/// `EXT4_FL_USER_VISIBLE`.
const USER_VISIBLE: u32 = USER_MODIFIABLE
    | DIRTY
    | COMPRBLK
    | NOCOMPR
    | FS_ENCRYPT_FL
    | I_FLAGS_INDEX
    | VERITY
    | I_FLAGS_INLINE_DATA;

/// `EXT4_FL_INHERITED`.
const INHERITED: u32 = SECRM
    | UNRM
    | FS_COMPR_FL
    | FS_SYNC_FL
    | FS_NODUMP_FL
    | FS_NOATIME_FL
    | NOCOMPR
    | JOURNAL_DATA
    | NOTAIL
    | FS_DIRSYNC_FL
    | FS_PROJINHERIT_FL
    | CASEFOLD
    | FS_DAX_FL;

/// `EXT4_DAX_MUT_EXCL`.
const DAX_MUT_EXCL: u32 = VERITY | FS_ENCRYPT_FL | JOURNAL_DATA | I_FLAGS_INLINE_DATA;

/// Those that `ext4_getattr` tells `statx`.
pub(crate) const STATX: u32 =
    FS_APPEND_FL | FS_COMPR_FL | FS_ENCRYPT_FL | FS_IMMUTABLE_FL | FS_NODUMP_FL;

/// `CAP_SYS_RESOURCE`.
const CAP_SYS_RESOURCE: u32 = 24;

/// `ext4_mask_flags`: those of `flags` that `inode`'s type can have.
fn mask_flags(inode: &Inode, flags: u32) -> u32 {
    if inode.is_dir() {
        flags
    } else if inode.is_regular() {
        flags & !(FS_DIRSYNC_FL | TOPDIR | CASEFOLD | FS_PROJINHERIT_FL)
    } else {
        flags & (FS_NODUMP_FL | FS_NOATIME_FL)
    }
}

/// `dax_compatible`.
fn dax_compatible(inode: &Inode, old: u32, new: u32) -> bool {
    let excluded = if inode.is_dir() {
        DAX_MUT_EXCL & !I_FLAGS_INLINE_DATA
    } else {
        DAX_MUT_EXCL
    };
    !(new & FS_DAX_FL != 0 && old & excluded != 0 || new & excluded != 0 && old & FS_DAX_FL != 0)
}

impl Inode {
    /// `ext4_fileattr_get`.
    pub(crate) fn user_flags(&self) -> u32 {
        let flags = self.flags & USER_VISIBLE;
        if self.is_regular() {
            flags & !FS_PROJINHERIT_FL
        } else {
            flags
        }
    }

    /// Give a new inode the flags it gets from its directory
    /// (`__ext4_new_inode`).
    pub(crate) fn inherit_flags(&mut self, parent: &Inode) {
        self.flags |= mask_flags(self, parent.flags & INHERITED);
    }

    /// "Nobody gets write access to an immutable file", through a descriptor
    /// that was open before either (`ext4_write_checks`).
    ///
    /// The VFS makes this check and the next one too. It does not hold
    /// `inode_lock`, as Linux does, so whoever changes an inode makes them again
    /// with `inode_update_lock`, which `chattr` takes.
    pub(crate) fn check_not_immutable(&self) -> Result<(), FsError> {
        if self.flags & FS_IMMUTABLE_FL != 0 {
            return Err(FsError::OperationNotPermitted);
        }
        Ok(())
    }

    /// An append-only file does not lose data or a name either, nor does an
    /// append-only directory lose one of its names (`may_delete`).
    pub(crate) fn check_removable(&self) -> Result<(), FsError> {
        if self.flags & (FS_IMMUTABLE_FL | FS_APPEND_FL) != 0 {
            return Err(FsError::OperationNotPermitted);
        }
        Ok(())
    }
}

impl<B: BlockDevice + 'static> Ext2Node<B> {
    /// `ext4_fileattr_get`.
    pub(crate) async fn read_fileattr(&self) -> Result<FileAttr, FsError> {
        let inode = self.load_inode().await?;
        let mut attr = FileAttr::from_flags(inode.user_flags());
        if self.volume.superblock.feature_ro_compat & ro_compat::PROJECT != 0 {
            attr.projid = inode.projid;
        }
        Ok(attr)
    }

    /// `ext4_fileattr_set`. The VFS has checked the owner and who may change
    /// [`FS_IMMUTABLE_FL`] and [`FS_APPEND_FL`].
    pub(crate) async fn apply_fileattr(&self, attr: FileAttr) -> Result<(), FsError> {
        if self.volume.is_read_only() {
            return Err(FsError::ReadOnly);
        }
        if attr.flags & !USER_VISIBLE != 0 {
            return Err(FsError::OperationNotSupported);
        }
        // "chattr(1) grabs flags via GETFLAGS, modifies the result and passes
        // that to SETFLAGS. So we cannot easily make SETFLAGS more restrictive
        // than just silently masking off visible but not settable flags as we
        // always did."
        let new = attr.flags & USER_MODIFIABLE;
        // "Flush all the dirty pages for this file. The flush marks all the
        // pages readonly, so any subsequent attempt to write to the file
        // (particularly mmap pages) will come through the filesystem and
        // fail." And `ext4_ind_migrate` wants every block allocated.
        let flush = |inode: &Inode| {
            let gained = !inode.flags & new & FS_IMMUTABLE_FL;
            let lost = inode.flags & !new & I_FLAGS_EXTENTS;
            inode.is_regular() && gained | lost != 0
        };
        // Most of it without the lock.
        if flush(&self.load_inode().await?) {
            self.write_back_dirty(0, u64::MAX).await?;
        }

        let _update = self.volume.lock_inode_updates().await?;
        let mut inode = self.load_inode().await?;
        if inode.user_flags() != attr.old_flags {
            return Err(FsError::TryAgain);
        }
        let old = inode.flags;
        if mask_flags(&inode, new) != new {
            return Err(FsError::OperationNotSupported);
        }
        // `ext4_ioctl_check_immutable`: nothing else changes while the inode
        // stays immutable.
        if old & new & FS_IMMUTABLE_FL != 0 && old != new {
            return Err(FsError::OperationNotPermitted);
        }
        // `ext4_ioctl_setflags`.
        let changed = (old ^ new) & USER_MODIFIABLE;
        if changed & JOURNAL_DATA != 0 && !caller_capable(CAP_SYS_RESOURCE) {
            return Err(FsError::OperationNotPermitted);
        }
        // `casefold` is a feature of volumes that do not mount here.
        if !dax_compatible(&inode, old, new) || changed & CASEFOLD != 0 {
            return Err(FsError::OperationNotSupported);
        }
        // LINUX-GAP: the data of one file cannot start to be journaled
        // (`ext4_change_inode_journal_flag`), as `data=journal` is not
        // supported. It can stop.
        if changed & new & JOURNAL_DATA != 0 && self.volume.journaling() {
            return Err(FsError::OperationNotSupported);
        }
        if flush(&inode) {
            self.write_back_dirty_locked(0, u64::MAX).await?;
            inode = self.load_inode().await?;
        }
        let mut settable = USER_MODIFIABLE & !I_FLAGS_EXTENTS;
        if !self.volume.journaling() {
            // It says nothing there, and stays as it is.
            settable &= !JOURNAL_DATA;
        }
        inode.flags = inode.flags & !settable | new & settable;
        inode.touch_ctime(self.volume.current_time());
        self.volume.write_inode(self.inode_no, &inode).await?;
        if changed & new & I_FLAGS_EXTENTS != 0 {
            self.volume
                .migrate_to_extents(self.inode_no, &mut inode)
                .await?;
        } else if changed & I_FLAGS_EXTENTS != 0 {
            self.volume
                .migrate_to_block_map(self.inode_no, &mut inode)
                .await?;
        }
        // `ext4_ioctl_setproject`. One with the `project` feature is read-only.
        if attr.projid != 0 {
            return Err(FsError::OperationNotSupported);
        }
        Ok(())
    }
}
