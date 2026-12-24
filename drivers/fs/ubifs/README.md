# UBIFS

UBIFS, the flash filesystem that runs on a UBI volume: a read-only Rust
port of Linux `fs/ubifs` (v7.4-rc7).

```
mount -t ubifs -o ro ubi0:rootfs /mnt   # or ubi0_1, ubi1, ubi:rootfs, /dev/ubi0_1
mount -t ubifs -o ro,assert=report ubi0_0 /mnt
```

A mount reads the superblock and master node, loads the index into memory,
replays the journal and serves the tree. Images made by `mkfs.ubifs` and by
Linux mount as they are, including after a power cut: like Linux on a
read-only mount, the torn tail of the journal is dropped, unlinked orphans
are deleted and file sizes are fixed, all in memory. Data compressed with
LZO, zlib or zstd is read; authenticated images are refused. Encrypted
(fscrypt) images mount: `FS_IOC_ADD_ENCRYPTION_KEY` unlocks them, and
without the key names show as no-key names.

A read-write mount returns `EROFS`, so `mount(8)` retries read-only.
Nothing attaches UBI at boot yet, so the volume must be attached first.

| file | what it holds |
|---|---|
| `src/format.rs` | On-flash node layouts (`ubifs-media.h`), keys and name hashes (`key.h`), the node check. |
| `src/scan.rs` | LEB reads, the scan of a LEB and the recovery of a torn one (`scan.c`, `recovery.c`). |
| `src/tnc.rs` | The index, loaded whole from the root the master node names. |
| `src/mount.rs` | Superblock, master node and its recovery, journal replay, orphans and size recovery. |
| `src/fs.rs` | Inodes, lookups, directory listings, data blocks, extended attributes and `statfs`. |
| `src/compr.rs`, `src/lzo.rs` | LZO (`lib/lzo`), zlib (raw deflate) and zstd decompression. |
| `src/node.rs` | The VFS `FileOps` and `DirOps`. |
| `src/lib.rs` | Mount options, mount sources, the superblock and `register_fstypes()`. |
| `src/tests/crypt.rs` | fscrypt tests on `testdata/crypt.lebs`. |
| `testdata/` | `fixture.lebs`, `crypt.lebs` and the scripts that build them. |

What is not ported is listed in `src/lib.rs` and
[`specification/spec.md`](specification/spec.md).

`testdata/fixture.lebs` is built by `testdata/gen_fixture.py`, which writes
the on-flash format with Python's own zlib and CRC and hand-made LZO and
zstd streams, independently of this crate. Run
`python3 gen_fixture.py fixture.lebs` in `testdata/` to rebuild it.

`testdata/crypt.lebs` is built the same way by
`testdata/gen_crypt_fixture.py`, with fscrypt-encrypted names, data and a
symlink from the reference model in `filesystem/testdata/fscrypt/fsref.py`
(fixed key, nonces and cookies; it prints the no-key names the tests
expect). mkfs.ubifs and fscryptctl are not available to the build, so no
Linux-made encrypted image is used. Run `python3 gen_crypt_fixture.py` in
`testdata/` to rebuild it.
