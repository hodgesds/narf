// SPDX-License-Identifier: GPL-2.0-or-later
// SPDX-FileCopyrightText: NARF contributors
// Linux kernel credits: see LICENSES.md.

//! Filesystem C-ABI mount/registration validation (Refs #2952).
//!
//! G13: a filesystem `.ko` registers its type and mounts
//! through the `narf_fs_*` C ABI. The unregister decision
//! landed; the mount side remains — what a module may register
//! (name, flags, ops table shape), what a mount request must
//! carry, and which combinations the kernel refuses before any
//! module code runs. A loadable filesystem is kernel code, but
//! it is still *untrusted-shaped* input at the ABI boundary:
//! null ops, a name that collides with a builtin, or a mount
//! claiming root-filesystem privileges it was not granted must
//! fail at admission, not inside the module.
//!
//! This module is that admission decision, pure: registration
//! validation, mount-request validation, and the capability
//! checks tying them together. The KABI wiring slice calls it
//! from the `narf_fs_register` / mount entry points.

/// Maximum filesystem type name length.
pub const FS_NAME_MAX: usize = 32;

/// Filesystem type flags a module may declare.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub struct FsTypeFlags(pub u32);

impl FsTypeFlags {
    /// Filesystem requires a block device.
    pub const REQUIRES_BLOCK_DEV: u32 = 1 << 0;
    /// Filesystem is a pseudo-fs (no backing device).
    pub const PSEUDO: u32 = 1 << 1;
    /// Filesystem supports user-namespace mounts.
    pub const USERNS_MOUNT: u32 = 1 << 2;
    /// Filesystem may serve as the root filesystem. Granted
    /// only to modules the boot policy names; declaring it is
    /// not sufficient.
    pub const ROOT_CAPABLE: u32 = 1 << 3;
    /// Mask of flags a module may declare at all.
    pub const DECLARABLE: u32 =
        Self::REQUIRES_BLOCK_DEV | Self::PSEUDO | Self::USERNS_MOUNT | Self::ROOT_CAPABLE;

    /// Whether all set bits are declarable.
    pub const fn is_declarable(self) -> bool {
        self.0 & !Self::DECLARABLE == 0
    }

    /// Whether a flag is set.
    pub const fn has(self, flag: u32) -> bool {
        self.0 & flag != 0
    }
}

/// Ops table shape a module presents at registration: which
/// entry points are non-null. Modelled as presence bits so
/// the decision does not dereference module pointers.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub struct FsOpsShape {
    /// mount() present.
    pub mount: bool,
    /// unmount/kill_sb present.
    pub unmount: bool,
    /// lookup present (required for any real filesystem).
    pub lookup: bool,
    /// read present.
    pub read: bool,
    /// write present (absent = read-only filesystem).
    pub write: bool,
    /// fsync present.
    pub fsync: bool,
}

/// A registration request from a module.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub struct FsRegistration<'a> {
    /// Filesystem type name.
    pub name: &'a str,
    /// Declared flags.
    pub flags: FsTypeFlags,
    /// Ops table shape.
    pub ops: FsOpsShape,
    /// Whether boot policy grants this module root capability.
    pub root_granted: bool,
}

/// Why registration was refused.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum FsRegisterError {
    /// Name empty, too long, or contains non-name characters.
    BadName,
    /// Name collides with an already-registered type.
    NameTaken,
    /// Undeclarable flag bits set.
    BadFlags,
    /// REQUIRES_BLOCK_DEV and PSEUDO both set.
    ConflictingFlags,
    /// Required ops entry point missing.
    MissingOps,
    /// ROOT_CAPABLE declared without boot-policy grant.
    RootNotGranted,
}

/// Validate a registration against the names already taken.
///
/// Name rules mirror Linux `register_filesystem`: non-empty,
/// bounded, `[a-z0-9_-]` only (the name becomes a
/// `/proc/filesystems` entry and a mount(2) argument).
pub fn validate_registration(
    request: &FsRegistration<'_>,
    taken_names: &[&str],
) -> Result<(), FsRegisterError> {
    let name = request.name;
    if name.is_empty()
        || name.len() > FS_NAME_MAX
        || !name
            .bytes()
            .all(|b| b.is_ascii_lowercase() || b.is_ascii_digit() || b == b'_' || b == b'-')
    {
        return Err(FsRegisterError::BadName);
    }
    if taken_names.contains(&name) {
        return Err(FsRegisterError::NameTaken);
    }
    if !request.flags.is_declarable() {
        return Err(FsRegisterError::BadFlags);
    }
    if request.flags.has(FsTypeFlags::REQUIRES_BLOCK_DEV) && request.flags.has(FsTypeFlags::PSEUDO)
    {
        return Err(FsRegisterError::ConflictingFlags);
    }
    if !request.ops.mount || !request.ops.unmount || !request.ops.lookup {
        return Err(FsRegisterError::MissingOps);
    }
    if request.flags.has(FsTypeFlags::ROOT_CAPABLE) && !request.root_granted {
        return Err(FsRegisterError::RootNotGranted);
    }
    Ok(())
}

/// A mount request against a registered type.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub struct FsMountRequest {
    /// Flags the type was registered with.
    pub type_flags: FsTypeFlags,
    /// A block device was supplied.
    pub has_block_dev: bool,
    /// Mount is read-only.
    pub read_only: bool,
    /// Mount is for the root filesystem.
    pub is_root: bool,
    /// Mount originates from a user namespace.
    pub from_userns: bool,
    /// The filesystem provides write ops.
    pub ops_write: bool,
}

/// Why a mount was refused.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum FsMountError {
    /// Type requires a block device and none was supplied.
    BlockDevRequired,
    /// Pseudo-fs given a block device it cannot use.
    BlockDevUnexpected,
    /// Root mount on a type not root-capable.
    RootNotCapable,
    /// User-namespace mount on a type that does not allow it.
    UsernsNotAllowed,
    /// Read-write mount on a read-only filesystem.
    ReadOnlyFilesystem,
}

/// Validate a mount request before calling module mount().
pub fn validate_mount(request: &FsMountRequest) -> Result<(), FsMountError> {
    if request.type_flags.has(FsTypeFlags::REQUIRES_BLOCK_DEV) && !request.has_block_dev {
        return Err(FsMountError::BlockDevRequired);
    }
    if request.type_flags.has(FsTypeFlags::PSEUDO) && request.has_block_dev {
        return Err(FsMountError::BlockDevUnexpected);
    }
    if request.is_root && !request.type_flags.has(FsTypeFlags::ROOT_CAPABLE) {
        return Err(FsMountError::RootNotCapable);
    }
    if request.from_userns && !request.type_flags.has(FsTypeFlags::USERNS_MOUNT) {
        return Err(FsMountError::UsernsNotAllowed);
    }
    if !request.read_only && !request.ops_write {
        return Err(FsMountError::ReadOnlyFilesystem);
    }
    Ok(())
}

#[cfg(test)]
mod tests {
    use super::*;

    fn registration<'a>(name: &'a str) -> FsRegistration<'a> {
        FsRegistration {
            name,
            flags: FsTypeFlags(FsTypeFlags::REQUIRES_BLOCK_DEV),
            ops: FsOpsShape {
                mount: true,
                unmount: true,
                lookup: true,
                read: true,
                write: true,
                fsync: true,
            },
            root_granted: false,
        }
    }

    #[test]
    fn valid_registration_passes() {
        assert_eq!(
            validate_registration(&registration("minix"), &["ext4", "btrfs"]),
            Ok(())
        );
    }

    #[test]
    fn bad_and_taken_names_refused() {
        for name in ["", "Ext4", "has space", "slash/name"] {
            assert_eq!(
                validate_registration(&registration(name), &[]),
                Err(FsRegisterError::BadName),
                "{name}"
            );
        }
        assert_eq!(
            validate_registration(&registration("ext4"), &["ext4"]),
            Err(FsRegisterError::NameTaken)
        );
    }

    #[test]
    fn flag_and_ops_validation() {
        let mut req = registration("minix");
        req.flags = FsTypeFlags(1 << 9);
        assert_eq!(
            validate_registration(&req, &[]),
            Err(FsRegisterError::BadFlags)
        );
        req.flags = FsTypeFlags(FsTypeFlags::REQUIRES_BLOCK_DEV | FsTypeFlags::PSEUDO);
        assert_eq!(
            validate_registration(&req, &[]),
            Err(FsRegisterError::ConflictingFlags)
        );
        req.flags = FsTypeFlags(FsTypeFlags::REQUIRES_BLOCK_DEV);
        req.ops.lookup = false;
        assert_eq!(
            validate_registration(&req, &[]),
            Err(FsRegisterError::MissingOps)
        );
    }

    #[test]
    fn root_capability_needs_grant() {
        let mut req = registration("minix");
        req.flags = FsTypeFlags(FsTypeFlags::REQUIRES_BLOCK_DEV | FsTypeFlags::ROOT_CAPABLE);
        assert_eq!(
            validate_registration(&req, &[]),
            Err(FsRegisterError::RootNotGranted)
        );
        req.root_granted = true;
        assert_eq!(validate_registration(&req, &[]), Ok(()));
    }

    fn mount() -> FsMountRequest {
        FsMountRequest {
            type_flags: FsTypeFlags(FsTypeFlags::REQUIRES_BLOCK_DEV),
            has_block_dev: true,
            read_only: false,
            is_root: false,
            from_userns: false,
            ops_write: true,
        }
    }

    #[test]
    fn mount_validation_matrix() {
        assert_eq!(validate_mount(&mount()), Ok(()));
        let mut m = mount();
        m.has_block_dev = false;
        assert_eq!(validate_mount(&m), Err(FsMountError::BlockDevRequired));
        let mut m = mount();
        m.type_flags = FsTypeFlags(FsTypeFlags::PSEUDO);
        assert_eq!(validate_mount(&m), Err(FsMountError::BlockDevUnexpected));
        let mut m = mount();
        m.is_root = true;
        assert_eq!(validate_mount(&m), Err(FsMountError::RootNotCapable));
        let mut m = mount();
        m.from_userns = true;
        assert_eq!(validate_mount(&m), Err(FsMountError::UsernsNotAllowed));
        let mut m = mount();
        m.ops_write = false;
        assert_eq!(validate_mount(&m), Err(FsMountError::ReadOnlyFilesystem));
        m.read_only = true;
        assert_eq!(validate_mount(&m), Ok(()));
    }
}
