// SPDX-License-Identifier: GPL-2.0-or-later
// SPDX-FileCopyrightText: NARF contributors
// Linux kernel credits: see LICENSES.md.

//! What an overlay may do in its layers.
//!
//! The caller of an operation is checked against the overlay's own inode, as
//! for any filesystem. What the overlay then does in a layer it does with the
//! credentials it was mounted with (Linux `ovl_override_creds`), so that a
//! mounter cannot have it reach or change what it could not itself.
//!
//! LINUX-GAP: opening a file asks for the caller alone, where
//! `ovl_permission` asks for the mounter as well.

use alloc::boxed::Box;
use alloc::sync::Arc;
use alloc::vec::Vec;
use core::fmt;

use crate::{
    acl_of_dir, acl_of_file, has_unmapped_id, AccessRequest, Accessor, AclType, DirOps, FileOps,
    FileOwner, FileType, FsError, PosixAcl,
};

pub const CAP_CHOWN: u32 = 0;
pub const CAP_DAC_OVERRIDE: u32 = 1;
pub const CAP_FOWNER: u32 = 3;
pub const CAP_SYS_ADMIN: u32 = 21;
pub const CAP_MKNOD: u32 = 27;
pub const CAP_SETFCAP: u32 = 31;

pub(crate) const XATTR_NAME_CAPS: &str = "security.capability";
const S_ISVTX: u16 = 0o1000;

/// The credentials an overlay was mounted with (`ofs->creator_cred`). Ids are
/// the host's.
pub trait OverlayMounter: fmt::Debug + Send + Sync {
    /// `current_fsuid`, `current_fsgid`.
    fn ids(&self) -> (u32, u32);

    /// Who asks for access to an inode with these owners. The capabilities in
    /// it are those that count for that inode (`capable_wrt_inode_uidgid`).
    fn accessor(&self, owners: (u32, u32)) -> Accessor;

    /// Whether both ids have a mapping in the mounter's user namespace.
    fn maps(&self, owners: (u32, u32)) -> bool;

    /// `capable_wrt_inode_uidgid` for an inode with these owners.
    fn capable_over(&self, owners: (u32, u32), cap: u32) -> bool;

    /// `capable`: over the host.
    fn capable(&self, cap: u32) -> bool;

    /// The `security.capability` that a copy of a file with this one gets:
    /// read and set by the mounter (`cap_inode_getsecurity`,
    /// `cap_convert_nscap`). `None` for a value that grants nothing.
    fn copied_file_caps(&self, value: &[u8]) -> Result<Option<Vec<u8>>, FsError>;
}

/// The checks on what an overlay does in its layers. Without a mounter it was
/// made by the kernel, or by someone whom none of them refuses.
#[derive(Clone, Debug, Default)]
pub(crate) struct LayerAccess(Option<Arc<dyn OverlayMounter>>);

/// Whether `mounter` may make and remove names in `dir`.
pub async fn may_modify_dir(
    mounter: Option<Arc<dyn OverlayMounter>>,
    dir: &dyn DirOps,
) -> Result<(), FsError> {
    LayerAccess::new(mounter).modify(dir).await
}

/// `check_acl` where a filesystem may have no xattrs at all.
fn no_acl(acl: Result<Option<PosixAcl>, FsError>) -> Result<Option<PosixAcl>, FsError> {
    match acl {
        Err(FsError::NoData | FsError::OperationNotSupported | FsError::NotImplemented) => Ok(None),
        acl => acl,
    }
}

impl LayerAccess {
    pub(crate) fn new(mounter: Option<Arc<dyn OverlayMounter>>) -> Self {
        Self(mounter)
    }

    /// Whether there is anything to check.
    pub(crate) fn is_checked(&self) -> bool {
        self.0.is_some()
    }

    /// `inode_permission` on a directory of a layer.
    async fn dir(&self, dir: &dyn DirOps, want: AccessRequest) -> Result<(), FsError> {
        // "Nobody gets write access to an immutable file."
        if want.write && dir.dir_inode_flags() & crate::FS_IMMUTABLE_FL != 0 {
            return Err(FsError::OperationNotPermitted);
        }
        let Some(mounter) = &self.0 else {
            return Ok(());
        };
        let (uid, gid) = dir.dir_owners();
        if mounter.capable_over((uid, gid), CAP_DAC_OVERRIDE) {
            return Ok(());
        }
        let acl = no_acl(Box::pin(acl_of_dir(dir, AclType::Access)).await)?;
        let owner = FileOwner {
            uid,
            gid,
            perms: dir.dir_mode(),
            is_dir: true,
        };
        let accessor = mounter.accessor((uid, gid));
        if crate::posix_access_ok_with_acl(owner, &accessor, want, acl.as_ref()) {
            Ok(())
        } else {
            Err(FsError::PermissionDenied)
        }
    }

    /// A name is looked up in `dir`.
    pub(crate) async fn search(&self, dir: &dyn DirOps) -> Result<(), FsError> {
        let want = AccessRequest {
            read: false,
            write: false,
            exec: true,
        };
        self.dir(dir, want).await
    }

    /// The names in `dir` are read.
    pub(crate) async fn list(&self, dir: &dyn DirOps) -> Result<(), FsError> {
        let want = AccessRequest {
            read: true,
            write: false,
            exec: false,
        };
        self.dir(dir, want).await
    }

    /// Names in `dir` are made or removed. For one that is removed ask
    /// [`Self::remove`] too.
    pub(crate) async fn modify(&self, dir: &dyn DirOps) -> Result<(), FsError> {
        let want = AccessRequest {
            read: false,
            write: true,
            exec: true,
        };
        self.dir(dir, want).await
    }

    /// `may_delete`, but for [`Self::modify`]: a name in `dir`, of something
    /// with the owners `victim`, is removed or replaced.
    pub(crate) fn remove(&self, dir: &dyn DirOps, victim: (u32, u32)) -> Result<(), FsError> {
        if dir.dir_inode_flags() & crate::FS_APPEND_FL != 0 {
            return Err(FsError::OperationNotPermitted);
        }
        let Some(mounter) = &self.0 else {
            return Ok(());
        };
        if has_unmapped_id(victim) {
            return Err(FsError::Overflow);
        }
        let uid = mounter.ids().0;
        if dir.dir_mode() & S_ISVTX == 0
            || victim.0 == uid
            || dir.dir_owners().0 == uid
            || mounter.capable_over(victim, CAP_FOWNER)
        {
            Ok(())
        } else {
            Err(FsError::OperationNotPermitted)
        }
    }

    /// The data of a file of a lower layer is copied.
    pub(crate) async fn read(&self, file: &dyn FileOps) -> Result<(), FsError> {
        let Some(mounter) = &self.0 else {
            return Ok(());
        };
        let (uid, gid) = file.owners();
        if mounter.capable_over((uid, gid), CAP_DAC_OVERRIDE) {
            return Ok(());
        }
        let acl = no_acl(Box::pin(acl_of_file(file, AclType::Access)).await)?;
        let owner = FileOwner {
            uid,
            gid,
            perms: file.stat().mode.perms,
            is_dir: false,
        };
        let want = AccessRequest {
            read: true,
            write: false,
            exec: false,
        };
        let accessor = mounter.accessor((uid, gid));
        if crate::posix_access_ok_with_acl(owner, &accessor, want, acl.as_ref()) {
            Ok(())
        } else {
            Err(FsError::PermissionDenied)
        }
    }

    /// `inode_owner_or_capable`: something with these owners is changed as
    /// only its owner may.
    pub(crate) fn own(&self, owners: (u32, u32)) -> Result<(), FsError> {
        let Some(mounter) = &self.0 else {
            return Ok(());
        };
        if !has_unmapped_id(owners)
            && (mounter.ids().0 == owners.0 || mounter.capable_over(owners, CAP_FOWNER))
        {
            Ok(())
        } else {
            Err(FsError::OperationNotPermitted)
        }
    }

    /// `chown_ok` and `chgrp_ok`. An owner that changes needs a mapping in the
    /// mounter's user namespace too: an overlay's inodes have no other.
    pub(crate) fn chown(&self, from: (u32, u32), to: (u32, u32)) -> Result<(), FsError> {
        let Some(mounter) = &self.0 else {
            return Ok(());
        };
        let ids = mounter.ids();
        let new_uid = if to.0 == from.0 { ids.0 } else { to.0 };
        let new_gid = if to.1 == from.1 { ids.1 } else { to.1 };
        if to != from && !mounter.maps((new_uid, new_gid)) {
            return Err(FsError::Overflow);
        }
        if mounter.capable_over(from, CAP_CHOWN) {
            return Ok(());
        }
        let accessor = mounter.accessor(from);
        let own = from.0 == accessor.uid && !has_unmapped_id(from);
        let group = to.1 == from.1 || to.1 == accessor.gid || accessor.groups.contains(&to.1);
        if own && to.0 == from.0 && group {
            Ok(())
        } else {
            Err(FsError::OperationNotPermitted)
        }
    }

    /// The mounter's copy of something with these owners gets them too
    /// (`ovl_copy_up_one`, `ovl_set_attr`).
    pub(crate) fn give(&self, owners: (u32, u32)) -> Result<(), FsError> {
        match &self.0 {
            Some(mounter) if !mounter.maps(owners) => Err(FsError::Overflow),
            Some(mounter) => self.chown(mounter.ids(), owners),
            None => Ok(()),
        }
    }

    /// The owners of what the mounter makes, where that has to be said.
    pub(crate) fn ids(&self) -> Option<(u32, u32)> {
        self.0.as_ref().map(|mounter| mounter.ids())
    }

    /// Whether an inode of the overlay can have these owners
    /// (`fsuidgid_has_mapping` with the overlay's `s_user_ns`).
    pub(crate) fn maps(&self, owners: (u32, u32)) -> bool {
        self.0.as_ref().is_none_or(|mounter| mounter.maps(owners))
    }

    /// `vfs_mknod`: a device needs the host's CAP_MKNOD. The character device
    /// 0/0 is a whiteout and no device.
    pub(crate) fn mknod(&self, file_type: FileType, rdev: u64) -> Result<(), FsError> {
        let device = match file_type {
            FileType::Block => true,
            FileType::Special => rdev != 0,
            _ => false,
        };
        match &self.0 {
            Some(mounter) if device && !mounter.capable(CAP_MKNOD) => {
                Err(FsError::OperationNotPermitted)
            }
            _ => Ok(()),
        }
    }

    /// The value that the xattr `name` of a file being copied has on the
    /// copy, which has these owners (`vfs_setxattr`). `None` for one that the
    /// copy does not get: the mounter does not see it, or it means nothing.
    pub(crate) fn xattr(
        &self,
        name: &str,
        value: Vec<u8>,
        owners: (u32, u32),
    ) -> Result<Option<Vec<u8>>, FsError> {
        let Some(mounter) = &self.0 else {
            return Ok(Some(value));
        };
        if name == XATTR_NAME_CAPS {
            let copied = mounter.copied_file_caps(&value)?;
            if copied.is_some() && !mounter.capable_over(owners, CAP_SETFCAP) {
                return Err(FsError::OperationNotPermitted);
            }
            return Ok(copied);
        }
        if name.starts_with("trusted.") {
            return Ok(mounter.capable(CAP_SYS_ADMIN).then_some(value));
        }
        // `cap_inode_setxattr`.
        if name.starts_with("security.") && !mounter.capable(CAP_SYS_ADMIN) {
            return Err(FsError::OperationNotPermitted);
        }
        Ok(Some(value))
    }
}
