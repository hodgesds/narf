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
through the VFS `FileOps`/`DirOps` surface, unless the device is read-only.
Existing volume/node APIs are described in the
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
clears it after a flush, unless the volume was dirty when it was mounted: it
mounts read-write and stays dirty (Linux `vol_flags_persistent`). Every content mutation bumps the entry's
page-cache generation before the bytes move.
Every operation of the VFS that takes the write lock allocates in a `NO_FS` scope (`GFP_NOFS`, as in
`exfat_cache_alloc`): reclaim enters no filesystem for it and no process is killed.

The nodes of a file share its size, its attributes and its times, and go by
where its entry is now, whatever renames did (`FileId`), so one that is open
stays usable under its new name. `st_ino` is the position of the entry and
moves with it. A file or
directory that is removed keeps its clusters until nothing has it open any
more (`exfat_evict_inode`): its nodes go on reading and writing it, and no
other file gets the clusters meanwhile. It has a `st_ino` and a page-cache
generation of its own from then on. A removed directory has no names and gets
none (`ENOENT`). The last close does no I/O: the flusher frees the clusters, or
before that an allocation, a `statfs`, a sync or the unmount. A name-cache
entry that is gone holds its file until its grace period ends, which `statfs`,
`syncfs`, a remount and an operation that finds too few clusters wait for
(`rcu_barrier`), without the write lock: a destructor may need it. Only a
rename that exchanges two names is `NoSpace` at once. A remount read-only is `EBUSY` while a removed file is open,
unless an error made the volume read-only (`errors=remount-ro`).

A rename decides under the write lock that a directory does not go below
itself (`InvalidData`), and that nothing takes the place of a directory that it
is in (`Busy`; an exchange `InvalidData`). exFAT has no `..`: a node keeps the
directories above it as its lookup found them, and the volume those that moved
since the mount (`ExfatVolume::is_within`).

A mount uses only a boot sector with both signatures, no FAT geometry
(`ExfatBootSector::is_zeroed_bpb`) and regions that fit together
(`shifts_in_range`, `regions_in_range`); any other is `InvalidData`
(`EINVAL`). So is one whose boot-region checksum does not verify or that has
no allocation bitmap; a bitmap too short for the clusters is `EIO`. The
volume's sector may be larger than the device's block (up to
4096 bytes), and all sector numbers are the volume's; a smaller one is `EIO`.
A named mount of a device whose blocks are above 4096 bytes is `EINVAL`.
A volume longer than its device mounts read-write. A cluster past the end of
the device is `EIO` (`BlockError::InvalidRange`), which does not count as an
error of the volume for `errors=`, and is never allocated: when no other is
free, `NoSpace`. A cluster number from the
disk, in a directory entry or a FAT link, is `EIO` unless it is in the heap,
and so is a directory longer than the heap. A list of clusters is never longer
than the clusters on the device (`clusters_on_device`), or, for a contiguous
file, than 2^20 if that is more: the part of a file that is on the device is
read and written, and the file can be removed.

The volume's up-case table is used when it describes every code unit and its
checksum matches (`UpcaseTable::load`). Without one that does, the mount uses
the specification's recommended table (`upcase_table`), as Linux
`exfat_create_upcase_table` does. A table that runs past the end of the device
is `EIO`.

## 5. Architecture notes

The registration interface is shared by x86_64 and aarch64. Volume construction
uses the existing async block I/O implementation through the scheduler bridge.

## 6. Dependencies

`narf-filesystem`, `narf-block`, `narf-scheduler` and the driver runtime.

## 7. Stage assignment

Stage 4: persistent filesystem compatibility.

## 8. Open questions

Of two FATs the first is read and both are written, as on Linux; a volume
whose active FAT is the second is refused at mount. Symlinks,
hard links, device nodes, xattrs, and tmpfiles have no exFAT on-disk
form. `iocharset=` and the deprecated name-case options are accepted
and not acted on (names decode as UTF-8).
