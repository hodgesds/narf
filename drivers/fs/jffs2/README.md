# JFFS2

JFFS2, the journalling flash filesystem, on an MTD device: a Rust port of
Linux `fs/jffs2` (v7.4-rc7).

```
mount -t jffs2 mtd:rootfs /mnt        # or mtd3, /dev/mtd3, /dev/mtdblock3
mount -t jffs2 -o compr=none mtd3 /mnt
```

A mount reads every erase block, checks each node's CRCs and builds the
inodes in memory, as `jffs2_scan_medium()` and `jffs2_build_filesystem()`
do. Images made by Linux or `mkfs.jffs2` mount as they are, and what NARF
writes mounts on Linux.

Read-write needs a device that programs at any 4-byte offset: NOR, RAM
(`mtdram`) and the like. On NAND, or on a device that refuses writes, a
read-write mount returns `EROFS`, so `mount(8)` retries read-only.

| file | what it holds |
|---|---|
| `src/format.rs` | On-flash node layouts (`include/uapi/linux/jffs2.h`) and the JFFS2 CRC. |
| `src/compr.rs` | zlib and rtime, chosen by priority or by `compr=`. |
| `src/scan.rs` | The mount scan and the in-memory build. |
| `src/fs.rs` | Erase blocks, raw node accounting, fragments and reads. |
| `src/write.rs` | Space reservation, node writes, truncate and the namespace. |
| `src/gc.rs` | Garbage collection and erase. |
| `src/node.rs` | The VFS `FileOps` and `DirOps`. |
| `src/lib.rs` | Mount options, the superblock and `register_fstypes()`. |
| `testdata/` | `fixture.jffs2` and the script that builds it. |

What is not ported is listed in `src/lib.rs` and
[`specification/spec.md`](specification/spec.md).

`testdata/fixture.jffs2` is built by `testdata/gen_fixture.py`, which writes
the on-flash format with Python's own zlib and CRC, independently of this
crate. Run `python3 gen_fixture.py fixture.jffs2` in `testdata/` to rebuild it.
