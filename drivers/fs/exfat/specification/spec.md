# exFAT — Specification

## 1. Purpose & scope

The exFAT volume and node implementation, including the write path described in the driver README.

## 2. Assumptions

Block devices are supplied by `narf-block`; the VFS owns mount attachment
and namespace policy.

## 3. Public interface

`register_fstypes()` registers `exfat` in the shared named-mount registry.
It performs no device I/O. The constructor resolves a registered block source,
validates options and returns an unattached `Arc<dyn FsInstance>`.
Both legacy mount and fsconfig use this constructor. The mounted instance
serves lookup/enumerate/read plus write, truncate, fallocate,
create/mkdir/unlink/rmdir, rename/rename_to, set-times, and set-perms
through the VFS `FileOps`/`DirOps` surface, subject to the mount-time
writable verdict (dirty, TexFAT, boot/up-case checksum failure, missing
allocation bitmap, a volume longer than its device, or a read-only device
mounts read-only). Existing volume/node APIs are described in the
[driver README](../README.md) and their Rust documentation.

## 4. Invariants

Filesystem constructors execute without the registry lock held. Missing
sources return `FsError::NotFound`; failed construction publishes no mount.
Device ownership remains pinned by the returned filesystem instance.
Mutations serialise on the volume write lock and follow the publish
ordering in `volume::write_barrier`: zeroed clusters flushed before
bitmap/FAT publication, data flushed before the publishing entry group,
tombstone flushed before cluster freeing. The first mutation stamps
`VolumeDirty` in both boot sectors before touching anything else; `sync`
clears it after a flush. Every content mutation bumps the entry's
page-cache generation before the bytes move.

A mount uses only a boot sector whose regions fit together
(`ExfatBootSector::shifts_in_range`, `regions_in_range`); any other is
`InvalidData` (`EINVAL`). A volume longer than its device mounts read-only,
and a cluster past the end of the device is `EIO`. A cluster number from the
disk, in a directory entry or a FAT link, is `EIO` unless it is in the heap,
and so is a directory longer than the heap. A list of clusters is never longer
than the clusters on the device (`clusters_on_device`). An up-case table
longer than 0x10000 entries is not read: the volume mounts read-only with the
ASCII mapping.

## 5. Architecture notes

The registration interface is shared by x86_64 and aarch64. Volume construction
uses the existing async block I/O implementation through the scheduler bridge.

## 6. Dependencies

`narf-filesystem`, `narf-block`, `narf-scheduler` and the driver runtime.

## 7. Stage assignment

Stage 4: persistent filesystem compatibility.

## 8. Open questions

TexFAT (two FATs) is refused at mount rather than modelled. Symlinks,
hard links, device nodes, xattrs, and tmpfiles have no exFAT on-disk
form. `iocharset=` and the deprecated name-case options are accepted
and not acted on (names decode as UTF-8).
