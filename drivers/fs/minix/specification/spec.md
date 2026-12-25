# Specification: MINIX Filesystem Driver

## 1. Purpose & scope

Clean-room read/write MINIX filesystem driver for NARF. Supports V1
(`0x137F`), V2 (`0x2468`), and V3 (`0x4D5A`) superblocks.

- **Scope:** Mount, root inode, directory enumeration, file
  read/write/truncate, create/mkdir/unlink/rmdir/symlink, rename
  with replacement and cross-directory moves (`RENAME_NOREPLACE`,
  `RENAME_EXCHANGE`; `RENAME_WHITEOUT` refused), hard links,
  `mknod` device/FIFO inodes and pathname sockets, persisted
  chmod/chown/utimens, bitmap inode/zone allocation, cap-bound DMA
  via `narf_io`.
- **Format limits:** owner ids are 16-bit (V1 gid 8-bit) and an id
  the format cannot hold is refused (`Overflow`) rather than
  truncated, by a chown and by a create, which then makes nothing. Linux
  stores 65534 for a uid above 65535;
  a new name with more bytes than an entry holds (14, 30 or 60) is
  `NameTooLong`; timestamps are whole seconds.
- **`O_TMPFILE`** makes a regular file with no link; its directory does not
  change. It is freed after the last close, unless `linkat` of the open file
  (`DirOps::link_node`) gave it a name first: `ENOENT` for a file opened with
  `O_EXCL` and for one whose names are gone. The format records no file
  without a name, so one that a crash leaves is for `fsck.minix` to free, on
  Linux too.
- **A create that fails** (no room for the contents or for the name)
  leaves no inode allocated.

## 2. On-disk layout

A MINIX volume has the following region order, by block index from
the start of the device (block size = `1 << s_log_zone_size` *
`s_block_size_unit`; `s_block_size_unit` is 1024 bytes for V1/V2,
explicit in V3):

| block | region                       |
|-------|------------------------------|
| 0     | boot block                   |
| 1     | superblock                   |
| 2..   | inode bitmap (s_imap_blocks) |
|       | zone bitmap  (s_zmap_blocks) |
|       | inode table                  |
|       | data zones                   |

The superblock starts at byte offset **1024** (so on a 512-byte
device it is sector 2; on a 1024-byte device, block 1). A named mount of
a device whose blocks are above 1024 bytes is `EINVAL`.
Root inode is **inode #1** (NOT 2 — that's ext2; MINIX uses 1).

## 3. Public interface and superblock fields

`register_fstypes()` registers `minix` in the shared named-mount registry.
The constructor resolves a registered block source, rejects unsupported options,
and returns an unattached `Arc<dyn FsInstance>` through `MinixVolume::mount`.

Dual-build (issue #2952): `builtin` (default) is the full driver above;
`module-only` (with `builtin`) leaves the `minix` name unregistered so a
loaded `minix.ko` can claim it; `module` builds the loadable frontend,
which registers on load through `narf_fs_register`, validates the
superblock and counts bitmaps for `statfs` over the `narf_fs_blk_*`
consumer handles, unregisters on unload, and registers read-only with
an empty root until the phase-2 file-ops table. It is never a
root-mount candidate and there is no `fs-minix` autoload.

### Superblock fields

V1 layout (32 bytes, bytes 0..32 of the on-disk superblock):

```
0   u16 s_ninodes
2   u16 s_nzones        (V1 only — V2/V3 use s_zones at offset 20)
4   u16 s_imap_blocks
6   u16 s_zmap_blocks
8   u16 s_firstdatazone
10  u16 s_log_zone_size
12  u32 s_max_size
16  u16 s_magic
18  u16 s_state         (V2/V3)
20  u32 s_zones         (V2/V3 only)
```

V3 adds:
```
24  u16 s_block_size
26  u8  s_disk_version
```

Magic numbers:
- 0x137F  V1, 14-byte names
- 0x138F  V1, 30-byte names
- 0x2468  V2, 14-byte names
- 0x2478  V2, 30-byte names
- 0x4D5A  V3 (`MINIX_SUPER_MAGIC3` per minix3.org)

A mount uses only a superblock `Superblock::is_valid` accepts, the checks of
Linux `minix_fill_super` and `minix_check_superblock`: a block size of 1024,
2048 or 4096, zones of one block, and bitmaps that cover the inodes and
zones, and for V1 an `s_max_size` that the zone pointers can map. Any other,
or no known magic, is `InvalidData` (`EINVAL`). A directory larger than the
data zones is `Corrupted` (`EUCLEAN`). `s_max_size` is the largest file
(`s_maxbytes`): a write at or past it, and a truncate that grows past it, is
`FileTooLarge` (`EFBIG`), and a write that crosses it is cut short there.

## 4. Inode layout

V1 (`d1_inode`, 32 bytes):
```
0   u16 i_mode
2   u16 i_uid
4   u32 i_size
8   u32 i_time
12  u8  i_gid
13  u8  i_nlinks
14  u16 i_zone[9]        (7 direct + 1 indirect + 1 dbl-indirect)
```

V2/V3 (`d2_inode`, 64 bytes):
```
0   u16 i_mode
2   u16 i_nlinks
4   u16 i_uid
6   u16 i_gid
8   u32 i_size
12  u32 i_atime
16  u32 i_mtime
20  u32 i_ctime
24  u32 i_zone[10]       (7 direct + 1 ind + 1 dbl-ind + 1 tri-ind)
```

`i_mode` low 12 bits = perms (incl. setuid/setgid/sticky); high
bits = type (POSIX `S_IF*`):
- 0o040000 directory
- 0o100000 regular file
- 0o120000 symlink
- 0o020000 character device, 0o060000 block device — the device
  number lives in `i_zone[0]`, which is not a data zone and is
  never freed as one
- 0o010000 FIFO, 0o140000 socket

## 5. Directory entries

Fixed-size, packed:
```
0   u16     d_ino
2   char    d_name[name_max]
```
Where `name_max` is 14 for the legacy magic flavours and 30 for
the long-name flavours. A zero `d_ino` marks an unused entry.
Names are NUL-terminated (or end at `name_max`).

A readdir position (`DirOps::readdir_async`) is the byte offset of a slot,
rounded up to a slot boundary as `minix_readdir` does; an entry's `next` is
the slot after it. Unlink zeroes the slot in place and create fills the
first free one, so a linked entry's position never moves.

## 6. Zone indexing

Logical block within a file → zone number lookup uses a tiered
indexing scheme identical to early Unix:

- The first 7 entries of `i_zone[]` are direct zone numbers.
- Slot 7 is a single-indirect: a zone full of zone numbers.
- Slot 8 is a double-indirect: a zone of zones-of-zone-numbers.
- (V2/V3 only) Slot 9 is a triple-indirect.

Per-zone fan-out = `block_size / sizeof(zone_ptr)`. Zone pointers
are u16 in V1, u32 in V2/V3.

## 7. Public interface

The driver implements `narf_filesystem::FsInstance` for
`MinixVolume<B: BlockDevice>`. Root returns a `MinixNode` wrapping
inode 1. `DirOps` / `FileOps` mirror the FAT driver.

## 8. Concurrency / DMA

A single per-volume `Cap<DmaBuffer, Write>` is minted at
`mount()` and reused for every block read. Drop unregisters.
`Cap::bootstrap` is never called from a per-call hot path.

## 9. Dependencies

- `narf-block`, `narf-filesystem`, `narf-io`, `narf-capabilities`,
  `narf-driver-runtime`.

## 10. References

See README.md.
