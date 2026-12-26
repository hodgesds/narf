# Specification: JFFS2

## 1. Purpose and scope

`narf-drivers-fs-jffs2` mounts JFFS2 version 2 filesystems on MTD devices.
It is a port of Linux `fs/jffs2` (v7.4-rc7) and keeps its on-flash format,
so an image moves between Linux and NARF in either direction.

In scope: the mount scan, reads of every node type Linux writes by default,
read-write on devices that program at any offset (NOR, RAM, DataFlash-like),
space reservation, garbage collection, and the VFS operations (files,
directories, symlinks, device nodes, FIFOs, sockets, hard links, rename,
attributes).

## 2. Mounting

`register_fstypes()` registers `jffs2` as a `nodev` type, like Linux. The
source names an MTD device: `mtd:<name>`, `mtd<N>`, `/dev/mtd<N>` or
`/dev/mtdblock<N>`. Anything else is `EINVAL`; a missing device is `ENODEV`.

Options, after the VFS's own: `compr=none|zlib` and `rp_size=<KiB>` (no
larger than the device). `compr=lzo` and unknown options are `EINVAL`.
`show_options` prints them back as Linux does.

A mount needs at least 5 erase blocks of at least 4 KiB and a device no
larger than 4 GiB. It is refused (`EINVAL`) when no block holds a valid
node, free space or a cleanmarker (`"Cowardly refusing to erase blocks on
filesystem with no valid JFFS2 nodes"`), and when an unknown node with the
`INCOMPAT` feature bits is found. An unknown `ROCOMPAT` node makes a
read-write mount `EROFS`. A read-write mount on a device that cannot be
written in place (NAND, read-only, `writesize > 1`) is `EROFS`.

The scan follows `jffs2_scan_eraseblock()`: a bad magic or header CRC (taken
with `JFFS2_NODE_ACCURATE` set) skips one word; a node marked obsolete, or
one that fails its node or data CRC, is dirt; a cleanmarker counts only as a
block's first node. The build keeps, per inode, the data nodes in version
order with the newest as the inode's attributes; per directory, the newest
dirent of each name (a deletion dirent hides older ones). Inodes with no
links or no attributes are deleted, cascading through directories.

`statfs` reports `JFFS2_SUPER_MAGIC` (`0x72b6`), 4 KiB blocks, free space as
`jffs2_statfs` computes it (dirty and free less the write reserve), names of
254 bytes, and an fsid of the magic and the MTD index.

## 3. Writing

Every change is a new node at the head of the current block. Space comes
from `jffs2_reserve_space()`'s rules: normal writes keep
`resv_blocks_write` blocks free, deletions `resv_blocks_deletion`, and
garbage collection the rest. When space runs short, garbage collection
runs in the writer's context until enough is free or no dirt is left
(`ENOSPC`).

- A file's data goes in nodes of at most one page, each compressed with zlib
  or rtime when that is smaller (`compr=none` stores raw, `compr=zlib` tries
  only zlib).
- Extending a file past its end, by a write or a truncate, writes a hole
  node (`JFFS2_COMPR_ZERO`), so bytes a truncate cut never reappear when
  older nodes are scanned again.
- A node replaced in full is marked obsolete on flash by clearing
  `JFFS2_NODE_ACCURATE`, as `jffs2_mark_node_obsolete()` does on NOR.
- A failed or interrupted write leaves the old node in force: nodes carry
  CRCs and versions, so the scan takes the newest complete one.

Garbage collection picks the block with most dirt (and, every 64th pass, a
clean block, for wear levelling), moves its live nodes and erases it. A data
node that is fully live is copied as it is; one partly covered by newer
nodes is rewritten as the live ranges. Deletion dirents are dropped, as on
NOR. An erase that fails marks the block bad.

## 4. VFS mapping

`Jffs2Node` serves both `FileOps` and `DirOps`. Directory positions are the
dirent version plus 2. Times are whole seconds. Device numbers are stored
in the new 4-byte `dev_t` layout and read in either layout. Directory link
counts are 2 plus one per subdirectory, plus one for the root, as
`jffs2_iget()` reports them.

A node holds 16 bits of a user or group id. An id above 65535 is refused
(`EOVERFLOW`) when an inode is made and by `chown`, before anything is
written; Linux writes the low 16 bits.

A hole node reads as zeros whatever its length. A data node that expands to
more than 4 MiB is `ENOMEM`, as in Linux, whose `kmalloc` of the node fails.

An inode that loses its last link while something has it open is deleted at its
last close (`jffs2_evict_inode`): until then it reads and writes as before, and
garbage collection moves its nodes. A directory has no names by then and gets
none (`ENOENT`). Its nodes turn into dirt when the filesystem is locked next, or
at the unmount; after a power cut the mount deletes it. The name cache holds no
inode of a JFFS2. A remount read-only is `EBUSY` while a removed inode is open.

## 5. Not ported (LINUX-GAP)

- The NAND write buffer and OOB cleanmarkers (`wbuf.c`): NAND is read-only.
- Erase block summaries (`summary.c`): every block is scanned; summary nodes
  are dirt.
- Extended attributes and ACLs (`xattr.c`, `acl.c`): their nodes are kept
  and moved by garbage collection but not served.
- The LZO and rubin compressors: such a node reads as `EIO`.
- The background garbage-collection thread (`background.c`).
- `rp_size=` is accepted and shown but does not hold space back for root.

## 6. Tests

`src/tests.rs` (`drivers/fs/jffs2`) mounts `testdata/fixture.jffs2`, built by
`testdata/gen_fixture.py` from the format alone, and checks every node type
it holds. Write tests run on an in-memory NOR device: remount round trips,
truncate and hole handling, namespace rules, garbage collection over ten
times the device's size, power cuts at points through a node write and a create, the
feature-bit rules, and the VFS layer.
