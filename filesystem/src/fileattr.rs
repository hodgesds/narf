// SPDX-License-Identifier: GPL-2.0-or-later
// SPDX-FileCopyrightText: NARF contributors
// Linux kernel credits: see LICENSES.md.

//! What `chattr` and `lsattr` change and show of an inode (`struct fileattr`,
//! `include/linux/fileattr.h`).

use crate::{
    FS_APPEND_FL, FS_DAX_FL, FS_IMMUTABLE_FL, FS_NOATIME_FL, FS_NODUMP_FL, FS_PROJINHERIT_FL,
    FS_SYNC_FL,
};

/// `FS_XFLAG_EXTSIZE`.
pub const FS_XFLAG_EXTSIZE: u32 = 0x0000_0800;
/// `FS_XFLAG_EXTSZINHERIT`.
pub const FS_XFLAG_EXTSZINHERIT: u32 = 0x0000_1000;
/// `FS_XFLAG_COWEXTSIZE`.
pub const FS_XFLAG_COWEXTSIZE: u32 = 0x0001_0000;

/// `FS_XFLAG_PROJINHERIT`.
pub const FS_XFLAG_PROJINHERIT: u32 = 0x0000_0200;

/// The xflags that are also `FS_*_FL` flags, as `fileattr_fill_xflags` and
/// `fileattr_fill_flags` pair them.
const COMMON: [(u32, u32); 7] = [
    (0x0000_0008, FS_IMMUTABLE_FL),
    (0x0000_0010, FS_APPEND_FL),
    (0x0000_0020, FS_SYNC_FL),
    (0x0000_0040, FS_NOATIME_FL),
    (0x0000_0080, FS_NODUMP_FL),
    (0x0000_8000, FS_DAX_FL),
    (FS_XFLAG_PROJINHERIT, FS_PROJINHERIT_FL),
];
/// `FS_XFLAG_COMMON`.
pub const FS_XFLAG_COMMON: u32 = 0x82f8;
/// `FS_COMMON_FL`.
pub const FS_COMMON_FL: u32 = FS_IMMUTABLE_FL
    | FS_APPEND_FL
    | FS_SYNC_FL
    | FS_NOATIME_FL
    | FS_NODUMP_FL
    | FS_DAX_FL
    | FS_PROJINHERIT_FL;

/// `struct fileattr`: what a filesystem says of an inode, and what
/// `FS_IOC_SETFLAGS`, `FS_IOC_FSSETXATTR` and `file_setattr(2)` ask it to set,
/// once the VFS has allowed that.
#[derive(Copy, Clone, Debug, Default, PartialEq, Eq)]
pub struct FileAttr {
    /// All of the inode's `FS_*_FL` flags.
    pub flags: u32,
    /// `fsx_xflags`.
    pub xflags: u32,
    pub extsize: u32,
    pub nextents: u32,
    pub projid: u32,
    pub cowextsize: u32,
    /// `fsx_valid`: the request is a `struct fsxattr`, not flags alone.
    pub fsx: bool,
    /// What [`Self::flags`] was when the VFS checked what the caller may
    /// change. Linux holds `inode_lock` from there on. A filesystem compares it
    /// under its own lock instead, and answers [`crate::FsError::TryAgain`] if
    /// the flags have changed.
    pub old_flags: u32,
}

impl FileAttr {
    /// `fileattr_fill_flags`.
    pub fn from_flags(flags: u32) -> Self {
        let xflags = COMMON
            .iter()
            .filter(|(_, flag)| flags & flag != 0)
            .fold(0, |xflags, (xflag, _)| xflags | xflag);
        Self {
            flags,
            xflags,
            ..Self::default()
        }
    }

    /// `fileattr_fill_xflags`.
    pub fn from_xflags(xflags: u32) -> Self {
        let flags = COMMON
            .iter()
            .filter(|(xflag, _)| xflags & xflag != 0)
            .fold(0, |flags, (_, flag)| flags | flag);
        Self {
            flags,
            xflags,
            fsx: true,
            ..Self::default()
        }
    }

    /// `fileattr_has_fsx`: there is something in it that the flags cannot say.
    pub fn has_fsx(&self) -> bool {
        self.fsx
            && (self.xflags & !FS_XFLAG_COMMON != 0
                || self.extsize != 0
                || self.projid != 0
                || self.cowextsize != 0)
    }
}
