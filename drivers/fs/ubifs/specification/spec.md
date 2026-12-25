# Specification: UBIFS

## 1. Purpose and scope

`narf-drivers-fs-ubifs` mounts UBIFS filesystems on UBI volumes, read-only.
It is a port of Linux `fs/ubifs` (v7.4-rc7) and reads its on-flash format
(format versions 3 to 5, and newer versions that declare themselves
readable), so an image Linux or `mkfs.ubifs` wrote mounts as it is.

In scope: the mount (superblock, master node, index, journal replay), the
recovery Linux does on a read-only mount after an unclean unmount, and the
VFS reads: files, directories, symlinks, device nodes, FIFOs, sockets and
extended attributes.

## 2. Mounting

`register_fstypes()` registers `ubifs` as a `nodev` type, like Linux. The
source names a UBI volume as `open_ubi()` reads it: `ubiX_Y` (device X,
volume Y), `ubiY` (device 0), `ubiX:NAME`, `ubi:NAME` (device 0), with `!`
also taken for `:`, numbers in C notation, and an optional `/dev/` prefix.
Anything else is `EINVAL`; a missing device or volume is `ENODEV`.

Options, after the VFS's own: `fast_unmount`, `norm_unmount`, `bulk_read`,
`no_bulk_read`, `chk_data_crc`, `no_chk_data_crc`,
`compr=none|lzo|zlib|zstd` and `assert=report|read-only|panic`, checked and
shown back by `show_options` as `ubifs_show_options` prints them (with
`assert=` and `ubi=X,vol=Y` always). `ubi=` and `vol=` are accepted and
ignored; `auth_key=` and unknown options are `EINVAL`. A read-write mount,
and a remount to read-write, is `EROFS`.

The mount follows `ubifs_fill_super` and `mount_ubifs`:

- The UBI volume's LEB size, minimal I/O unit (raised to 8) and maximal
  write size are checked as `init_constants_early` does, and the LEB size must
  be a multiple of 8. An empty volume
  holds nothing to mount read-only (`EROFS`, as Linux's "can't format
  empty UBI volume: read-only").
- The superblock is checked as `validate_sb` does, except that an index node
  of the full fan-out must be smaller than a LEB, not only fit it. A format newer than 5
  mounts only if its read-only compatibility version is 0. Unknown feature
  flags and authentication are `EINVAL`, and so is encryption on a format
  older than 5 (format 5 has the double hash encrypted names need). When the volume is
  bigger than the filesystem, the LEB count grows to it (up to the
  superblock's maximum) in memory, as Linux's auto-resize does read-only.
- The master node is the last one in LEB 1, which must match LEB 2's. When
  they differ or one is corrupt, `ubifs_recover_master_node`'s rules pick
  the survivor, and the mount is treated as unclean. The master node is
  checked as `validate_master` does.
- The index is read whole from the root the master node names, each index
  node checked as `read_znode` does. Keys must not go down; equal keys only
  for names whose hashes collide. The nodes it names must fit the main area
  together (`EINVAL`), which bounds the memory it takes.
- The journal is replayed from the log head: each log LEB's commit-start
  and reference nodes, then each bud's nodes from the reference's offset,
  applied in sequence-number order (inodes, data, directory and
  extended-attribute entries, truncations, deletions).

After an unclean unmount (the master node's dirty flag, or a recovered
master node), and as Linux does on a read-only mount:

- The last bud of each journal head is recovered as `ubifs_recover_leb`
  does: a corrupt node is dropped when it was the last write (only empty
  flash follows it), and so is an incomplete node group at the end. Any
  other corruption fails the mount (`EUCLEAN`).
- The orphan area's inodes with no links left are deleted.
- A file whose data reaches past its inode's size is shown at the size of
  its data (`ubifs_recover_size`).

Nothing is written to the volume.

## 3. Reading

- A lookup finds the name's hash key and compares names, so names whose
  hashes collide are told apart. The R5 and test hashes are supported.
- Directory listings are in key order. A position is the name's hash
  shifted left 8 bits plus its rank among names with that hash.
- File data is read in 4 KiB blocks; a block with no data node is a hole of
  zeros, and data past the inode's size is never shown. Every data node's
  CRC is checked, and its data must decompress to the size it records.
  A zstd frame may ask for any window: a node's data is never more than 4 KiB,
  so the decoder keeps no more than 128 KiB. A frame that states or yields
  more data than a node holds, yields another size than it states, or has a
  block whose sequences or whose literals come to more than its window or
  128 KiB, whichever is smaller, is refused (`EINVAL`).
- Symlink targets and device numbers (4- or 8-byte, as Linux encodes them)
  come from the inode's inline data. Inodes are checked as
  `validate_inode` and `ubifs_iget` do.
- Extended attributes are read by name and listed in key order; a missing
  name is `ENODATA`.
- fscrypt (`crypto.c`), read-only. An inode with `UBIFS_CRYPT_FL` keeps
  its fscrypt context in the extended attribute `c`, which listings hide
  and `getxattr` cannot read (`EOPNOTSUPP`). The volume holds an fscrypt
  keyring (`FsParams`: 4 KiB data units, no stable or 32-bit inode
  numbers, so `IV_INO_LBLK_*` policies are refused); a node unlocks when
  its master key is present. An encrypted data node holds the compressed
  block zero-padded to 16 bytes and encrypted as data unit `block`;
  `compr_size` must be non-zero, at most 4 KiB and within the data
  (`EINVAL`), and only that much is decompressed. Directory entries are
  hashed over the ciphertext name and carry a cookie: with the key, names
  are decrypted and a lookup encrypts the name; without it, the listing
  gives no-key names, a short one resolves by its ciphertext and a long
  one by hash and cookie (`ubifs_tnc_lookup_dh`, `EOPNOTSUPP` without the
  double hash). A locked regular file cannot be opened or read
  (`ENOKEY`); an encrypted symlink reads as its target or no-key name,
  and `stat` reports that length. A directory or symlink under an
  encrypted directory with another policy is `EPERM` to look up, and a
  regular file that is not of the directory's policy is `EPERM` to open
  through it (`DirOps::check_open_child`, `fscrypt_file_open`; `ENOKEY`
  first when the file's own key is absent). The fscrypt ioctls
  are served on files and directories: `FS_IOC_SET_ENCRYPTION_POLICY` is
  `EROFS` (first, on a filesystem without the encryption flag, as
  `ubifs_enable_encryption`), `FS_IOC_GET_ENCRYPTION_PWSALT` is `ENOTTY`,
  and key removal locks the inodes nothing holds (`FILES_BUSY` for the
  rest).
- `statfs` reports `UBIFS_SUPER_MAGIC` (`0x24051905`), 4 KiB blocks, the
  block count of `init_constants_master`, free space as
  `ubifs_get_free_space` computes it from the master node's totals, 255-byte
  names, and an fsid folded from the UUID.

## 4. Not ported

- Writing: the journal, commit, garbage collection, the LEB properties tree
  and budgeting. UBIFS is read-only, so `statfs` cannot count journal
  changes since the last commit.
- The index is loaded whole at mount instead of being paged in.
- Authentication (`auth.c`), bulk read, and ACL or security-label
  handlers for extended attributes. fscrypt writes (new encrypted inodes,
  setting a policy) go with the rest of writing. Data CRCs are always
  checked, whatever `chk_data_crc` says.
