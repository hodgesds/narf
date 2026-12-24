// SPDX-License-Identifier: GPL-2.0-or-later
// SPDX-FileCopyrightText: NARF contributors
// Linux kernel credits: see LICENSES.md.

//! Filesystem C-ABI file-ops consumer admission (Refs #2952).
//!
//! Phase-2 of the fs C-ABI: the read-only node surface landed,
//! the file-ops consumer wiring remains. When a `.ko`
//! filesystem provides file operations, every op the VFS may
//! call through the ABI needs an admission rule: which ops a
//! read-only filesystem must not claim, which ops require the
//! mount to be read-write, and how partial ops tables degrade
//! (a filesystem without fsync is legal; one claiming write
//! without truncate is a data-corruption shape). Linux
//! filesystems declare `file_operations` freely and the VFS
//! copes; a loadable-module ABI boundary must be stricter.
//!
//! This module is that admission decision, pure: ops shape +
//! mount mode in, admitted ops set or a named refusal out.

/// File ops a module filesystem may provide.
#[derive(Debug, Clone, Copy, PartialEq, Eq, Default)]
pub struct FileOpsShape {
    /// read present.
    pub read: bool,
    /// write present.
    pub write: bool,
    /// truncate/setattr-size present.
    pub truncate: bool,
    /// fsync present.
    pub fsync: bool,
    /// mmap present.
    pub mmap: bool,
    /// readdir present.
    pub readdir: bool,
    /// create present.
    pub create: bool,
    /// unlink present.
    pub unlink: bool,
    /// rename present.
    pub rename: bool,
    /// mkdir present.
    pub mkdir: bool,
}

/// Why an ops table was refused.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum FileOpsError {
    /// No read and no readdir: nothing can be read from this
    /// filesystem at all.
    NothingReadable,
    /// Write claimed without truncate: partial writes and
    /// O_TRUNC cannot be honoured.
    WriteWithoutTruncate,
    /// Create claimed without unlink: files can be made but
    /// never removed.
    CreateWithoutUnlink,
    /// Rename claimed without create+unlink backing.
    RenameWithoutCreateUnlink,
    /// mmap claimed without read: page faults have no source.
    MmapWithoutRead,
    /// Read-write mount requested but the ops table is
    /// read-only.
    ReadWriteMountOnReadOnlyOps,
}

/// Admitted ops: the shape plus derived capabilities the VFS
/// consumer may rely on.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub struct AdmittedFileOps {
    /// The admitted shape.
    pub shape: FileOpsShape,
    /// Filesystem can serve read-write mounts.
    pub read_write_capable: bool,
    /// fsync is a no-op success when absent on a read-only
    /// filesystem; on read-write it must be real or the VFS
    /// reports EINVAL. This flag tells the consumer which.
    pub fsync_is_noop: bool,
}

/// Validate an ops table for a mount mode.
///
/// `read_write_mount` is whether this admission is for a
/// read-write mount; registration-time admission passes
/// false and checks shape coherence only.
pub fn admit_file_ops(
    shape: FileOpsShape,
    read_write_mount: bool,
) -> Result<AdmittedFileOps, FileOpsError> {
    if !shape.read && !shape.readdir {
        return Err(FileOpsError::NothingReadable);
    }
    if shape.write && !shape.truncate {
        return Err(FileOpsError::WriteWithoutTruncate);
    }
    if shape.create && !shape.unlink {
        return Err(FileOpsError::CreateWithoutUnlink);
    }
    if shape.rename && !(shape.create && shape.unlink) {
        return Err(FileOpsError::RenameWithoutCreateUnlink);
    }
    if shape.mmap && !shape.read {
        return Err(FileOpsError::MmapWithoutRead);
    }
    let read_write_capable = shape.write && shape.truncate;
    if read_write_mount && !read_write_capable {
        return Err(FileOpsError::ReadWriteMountOnReadOnlyOps);
    }
    Ok(AdmittedFileOps {
        shape,
        read_write_capable,
        fsync_is_noop: !shape.fsync && !read_write_capable,
    })
}

#[cfg(test)]
mod tests {
    use super::*;

    fn full() -> FileOpsShape {
        FileOpsShape {
            read: true,
            write: true,
            truncate: true,
            fsync: true,
            mmap: true,
            readdir: true,
            create: true,
            unlink: true,
            rename: true,
            mkdir: true,
        }
    }

    fn readonly() -> FileOpsShape {
        FileOpsShape {
            read: true,
            readdir: true,
            ..FileOpsShape::default()
        }
    }

    #[test]
    fn full_and_readonly_tables_admitted() {
        let admitted = admit_file_ops(full(), true).unwrap();
        assert!(admitted.read_write_capable);
        assert!(!admitted.fsync_is_noop);
        let admitted = admit_file_ops(readonly(), false).unwrap();
        assert!(!admitted.read_write_capable);
        assert!(admitted.fsync_is_noop);
    }

    #[test]
    fn incoherent_tables_refused() {
        let mut shape = full();
        shape.truncate = false;
        assert_eq!(
            admit_file_ops(shape, false),
            Err(FileOpsError::WriteWithoutTruncate)
        );
        let mut shape = full();
        shape.unlink = false;
        assert_eq!(
            admit_file_ops(shape, false),
            Err(FileOpsError::CreateWithoutUnlink)
        );
        let mut shape = readonly();
        shape.rename = true;
        assert_eq!(
            admit_file_ops(shape, false),
            Err(FileOpsError::RenameWithoutCreateUnlink)
        );
        let mut shape = readonly();
        shape.read = false;
        shape.mmap = true;
        assert_eq!(
            admit_file_ops(shape, false),
            Err(FileOpsError::MmapWithoutRead)
        );
        assert_eq!(
            admit_file_ops(FileOpsShape::default(), false),
            Err(FileOpsError::NothingReadable)
        );
    }

    #[test]
    fn read_write_mount_needs_write_ops() {
        assert_eq!(
            admit_file_ops(readonly(), true),
            Err(FileOpsError::ReadWriteMountOnReadOnlyOps)
        );
    }

    #[test]
    fn missing_fsync_on_rw_is_not_noop() {
        let mut shape = full();
        shape.fsync = false;
        let admitted = admit_file_ops(shape, true).unwrap();
        assert!(!admitted.fsync_is_noop);
    }
}
