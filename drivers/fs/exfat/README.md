# drivers/fs/exfat — exFAT On-Disk Filesystem Driver

A clean-room driver for the exFAT (Extended FAT) on-disk filesystem, the
layout Microsoft defined for large removable media — SDXC cards, USB sticks,
and other flash where the classic FAT32 4 GiB file-size ceiling is a problem.
It plugs into NARF's `filesystem/` VFS as a persistent, block-backed
filesystem: the VFS owns path resolution, the mount tree, and the
capability-addressed node abstraction, and this crate realizes that contract
over a block device supplied by `block/` and `drivers/storage`. It is
discovered and attached through `drivers/runtime` like the other on-disk
drivers.

The driver is organized along the structure of the exFAT format itself. The
`boot` module parses the boot sector and derives the volume geometry (sector
and cluster sizes, FAT and cluster-heap offsets, root-directory start). `fat`
walks the single File Allocation Table that chains clusters together. `volume`
is the sector/cluster I/O layer over the block device and also carries the
write-side primitives — sector and cluster writes, the §7.1 bitmap cluster
allocator, free-chain reclamation, and FAT-entry updates. `dir` understands
exFAT's directory-entry sets: the primary file entry plus its stream-extension
and file-name secondary entries, including the §6.3.3 set-checksum logic used
to validate and finalize an entry group. `upcase` loads and applies the
on-disk up-case table (and its §7.2.3 checksum) that drives exFAT's
case-insensitive-but-case-preserving name comparison. `node` is the bridge to
the VFS, presenting mounted files and directories as VFS nodes with the
file-read and directory-walk operations.

Mount, directory walk, file read, and the full write path are working:
`write`/`truncate`/`fallocate`, `create`/`mkdir`/`unlink`/`rmdir`, rename
within and across directories (including `RENAME_NOREPLACE` and
`RENAME_EXCHANGE`), set-times, and the READ_ONLY attribute bit. Mutations
run under a volume write lock with power-loss publish ordering — new
clusters are zeroed and flushed before the bitmap/FAT publish them, data
is flushed before the entry group that makes it reachable, and a group is
tombstoned and flushed before its clusters are freed, so a cut leaks
clusters rather than dangling a name. The first mutation stamps
`VolumeDirty` in both boot sectors; `sync` clears it and restamps
`PercentInUse`, but leaves a volume that was dirty at mount marked for fsck. A
volume that fails its boot-region checksum or lacks an allocation bitmap does
not mount, and one on a read-only device mounts read-only. A
volume without a valid up-case table gets the recommended one. Symlinks, hard links, device nodes, xattrs, and
tmpfiles have no exFAT on-disk form and are refused, as on Linux.

Every layout detail, magic value, and algorithm traces to the public Microsoft
exFAT specification (opened for implementation in 2019) and the OSDev Wiki
narrative, except where a file's header credits the Linux source it follows. The crate is `#![no_std]`
and hardware-independent above the block-device interface, so it runs the same
on x86_64 and aarch64.
