<!-- SPDX-License-Identifier: GPL-2.0-or-later -->
<!-- SPDX-FileCopyrightText: NARF contributors -->
<!-- Linux kernel credits: see LICENSES.md. -->

# Filesystem modules: phase-2 surface and ext4/btrfs conversion scoping

Issue #2952 (G13), remainder #3978. Census at main `7466b84e`
(2026-12-15); status updated at main `daeba501` (2026-12-20).

## 0. Status at daeba501 + this wave

Landed since the census: phase-2a node table, minix and ext4-ro
consumers serving paths, iso9660/squashfs module-mount admission
decisions. This wave adds path-serving `.ko` consumers for
iso9660 (read-only by design), fat/`vfat` and exfat (labelled
read-only intermediates, writes `-EROFS` until phase 2b), the
`[drivers.fs]` config table (`minix`/`iso9660`/`fat`/`exfat`
`"m"` rows + frame suppression, fat root factory suppressed
with the type), and CI `build-module` coverage for the three
new crates. Still owed, in order: phase-2b write/mutation +
getattr + stable cookies; squashfs (metadata/decompression in
the `.ko`) and udf (partition mapping) consumers; ext4
read-write then btrfs ro/rw/multi (ext4 `"m"` config row waits
on the timing/root call); the end-to-end `.ko` fixture
(load → mount image → serve paths → unmount → unload `-EBUSY`
while mounted → reload); mount-time `fs-<name>` autoload (root
never autoloads); 9p/jffs2/ubifs transport/MTD surfaces;
root-on-module last with an initramfs story. This document scopes converting the built-in ext4 and
btrfs drivers to loadable `.ko` modules: what blocks it, what VFS
surface is still needed, and in what order. It is a scoping record,
not a claim that either conversion exists. Root filesystems stay
built-in until the initramfs story in §5 is decided; nothing here
changes the boot root mount.

## 1. Where the surface stands

- **Phase 1 (landed):** `narf_fs_register`/`narf_fs_unregister` plus
  block-device consumer handles (`narf_fs_blk_*`) in
  `modules/src/kabi.rs`, registry + superblock adapter in
  `modules/src/module_fs.rs`. A module type mounts by explicit name,
  serves statfs/syncfs/remount/kill, and has an empty root. A module
  type never replaces a built-in name (`-EBUSY`) and is never a
  root-mount candidate.
- **First consumer (draft #3977, not landed at census):** minix
  dual-build (`builtin` / `module-only` / `module`), a
  `narf_fs_blk_geometry` export, and `rootfstype=` restriction
  honesty. Its mount is phase-1: superblock-validating, empty root.
- **Phase 2a (this slice):** `narf_fs_register2` adds read-only node
  serving — `lookup`/`readdir`/`read` callbacks over opaque
  module-minted node handles, optional `release`, Linux `d_type`
  kind values (`DT_REG` 8, `DT_DIR` 4, `DT_LNK` 10,
  `include/uapi/linux/dirent.h`). The kernel adapter validates what
  the module reports (kind, name shape, cookie advance, read count)
  and refuses writes honestly. Phase-1 registrations are unchanged,
  including the `narf_fs_register` signature CRC.

## 2. Census: what ext4 and btrfs are today

| | ext4 | btrfs |
|---|---|---|
| Crate | `drivers/fs/ext4`, ~1.4k lines over `drivers/fs/ext2` (~31.5k lines: volume, journal, node, xattr, orphan handling) | `drivers/fs/btrfs`, ~63k lines, single crate |
| Registration | initcall factory via `narf-init`; ext2-family constructors in the VFS catalog | initcall factory via `narf-init`, `register_block_fstype_ctx("btrfs", …)` |
| Crate deps beyond leaf | `narf-arch`, `narf-drivers`, `narf-driver-runtime`, `narf-capabilities`, `narf-memory`, `narf-io`, `narf-init`, `narf-scheduler`, `narf-time`, non-optional `narf-kernel-test` (ext2 and ext4 both) | `narf-boot`, `narf-console`, `narf-capabilities`, `narf-driver-runtime`, `narf-init`, `narf-io`, `narf-memory`, `narf-scheduler`, `narf-time`, plus external `blake2`/`sha2`/`miniz_oxide`/`ruzstd` |
| Kernel coupling in-tree | `frame` and `userspace` depend on the ext2/btrfs crates directly; root mount (`filesystem/src/root_mount.rs`) names `ext4`/`btrfs` as the root candidates | same, plus btrfs-specific userspace ioctl/test surface |
| Module shape today | none: no `module`/`module-only` feature, no `.ko` consumer | none |

For scale: minix is ~5.8k lines and squashfs ~2.3k. ext4-as-module
is really ext2-as-module with the ext4 contract on top; btrfs is an
order of magnitude larger than the first consumer and carries its
own compression/checksum dependencies into the `.ko`.

In Linux both are `tristate` (`CONFIG_EXT4_FS`, `CONFIG_BTRFS_FS`)
and a modular root filesystem works because the initramfs loads the
module before mounting root. NARF has no equivalent pre-root module
load path today, which is why §5 sequences root last.

## 3. What blocks conversion, in dependency order

1. **No write/mutation node surface (phase 2b).** ext4 and btrfs are
   read-write filesystems; phase 2a serves reads only. A `.ko` that
   mounts ext4 read-only is a legitimate intermediate (Linux mounts
   modular ext4 `ro` the same way), but it must be labelled and
   gated as such, never presented as the conversion done.
2. **Leaf decoupling.** A `.ko` cannot link `narf-init` (initcall
   registration), `narf-scheduler`/`narf-time`/`narf-memory`/
   `narf-io`/`narf-boot`/`narf-console` directly, or the
   non-optional `narf-kernel-test`. Each use needs a KABI export, a
   module-runtime equivalent, or cfg-gating out of the module build
   — the same decoupling the minix dual-build does at small scale.
   btrfs's external crates must build for the module target and be
   accounted in the `.ko` size/licence surface.
3. **Block surface depth.** Phase 1 gives open/read/write/flush/
   close by device name; #3977 adds geometry. ext4/btrfs also need,
   at minimum: discard/trim, write-zeroes or its honest absence,
   flush/FUA ordering guarantees stated per device, and — btrfs
   only — multi-device open (a btrfs volume spans devices; the
   consumer handle model is one device per handle, so the module
   opens each member itself once it can enumerate them from the
   superblock, which needs the seed/device-scan story decided).
4. **Name suppression + config.** The built-in type must be
   suppressible (`module-only`, as #3977 does for minix) so the
   `.ko` can claim `ext4`/`btrfs` without violating never-replace,
   and a `[drivers.fs]` config table with an `"m"` row must exist
   before either is release-selectable. Root types stay
   built-in-selectable only until §5.
5. **Hard in-tree consumers.** `frame` (composition) and `userspace`
   (mount-type handling, btrfs ioctl paths, tests) link these
   crates. A module-only build must not break their composition:
   either they cfg-gate the direct use or the module build keeps a
   built-in stub that refuses honestly.
6. **Fixture story.** Neither conversion is claimable without the
   end-to-end fixture #3978 item 2 describes (load → register →
   mount image → serve paths → unmount → unload `-EBUSY` while
   mounted → reload), run against a real ext4/btrfs image, plus
   journal-replay (ext4) and tree-log replay (btrfs) images for the
   read-write step.

## 4. VFS surface still needed (phase 2b and beyond)

Phase 2a covers lookup/readdir/read/release. Before ext4/btrfs can
serve as general-purpose module filesystems, the node table needs:

- **Mutation:** create, mkdir, unlink, rmdir, rename, link, symlink,
  truncate, write — with the VFS `PathMutationGuard`/dcache
  invalidation contract honoured kernel-side, since a module cannot
  take the guard itself.
- **Attribute refresh and setattr:** a `getattr` callback (phase 2a
  stats are lookup-time cached), chmod/chown/utimens, and the
  timestamp/uid/gid fidelity ext4/btrfs report today.
- **Stable readdir cookies:** phase 2a positions are ordinal, exact
  only for an unchanged listing. A mutable directory needs the
  module cookie threaded through `readdir_async` (Linux
  `dir_context::pos`), or `getdents` skips entries after a removal.
- **Per-file sync:** fsync/fdatasync/flush forwarding (phase 2a
  forwards directory fsync to syncfs), plus freeze/thaw.
- **xattr/ACL:** get/set/list/remove xattr and the POSIX ACL surface
  both filesystems implement built-in today.
- **mmap/page cache:** fault forwarding and cache invalidation on
  truncate/write. Without it, a module ext4 cannot back an
  executable or a shared mapping; refusing mmap honestly is the
  interim, and it is a real limitation to state in the PR that
  ships the read-only step.
- **ioctl:** a bounded, per-filesystem ioctl channel (ext4
  FIEMAP/FS_IOC_*, btrfs subvolume/snapshot/qgroup). This is where
  btrfs's surface explodes; it should be its own slice with an
  allowlist, not a generic pass-through.
- **Async discipline:** callbacks are synchronous and run through
  the module call gate on the caller's stack. A filesystem that
  waits on its own worker (btrfs transaction commit, ext4 journal
  commit) needs the gate's re-entrancy and pinning rules stated for
  long-running callbacks, or a completion-based variant. This is a
  design question to settle before the read-write step, not during.

## 5. Sequencing

Daniel confirmed this sequence as the plan 2026-12-15, with the
ext4 read-only consumer pulled forward as the fs-lane priority:
ext4 ro → ext4 rw → btrfs ro → btrfs rw/multi →
root-on-module last.

1. Phase 2a node table — landed (#3980).
2. ext4 read-only consumer over `narf_fs_register2` (non-root
   mount only; slice 1 phase-1 dual-build landed #3996, node
   ops are the follow-on slice). Minix consumer rebased onto
   `narf_fs_register2` after #3977 lands (its geometry export
   and `module-only` shape carry over), then the end-to-end
   fs `.ko` fixture (#3978 item 2), shared by both.
3. Phase 2b write/mutation + getattr + stable readdir cookies,
   proven on minix or squashfs-scale code first.
4. Read-only consumers in size order: squashfs, iso9660, then
   fat/exfat/udf. 9p/jffs2 wait on their transport/MTD consumer
   surfaces.
5. `[drivers.fs]` config table + `MODULE_CRATES` rows, only for
   types whose `.ko` serves paths. Shared-file lane: sequence
   after #3977 so registry/config/CI edits land one at a time.
6. ext4 read-write (phase 2b surface first, step 3) with
   journal replay fixtures.
7. btrfs read-only single-device module, then read-write, then
   multi-device/RAID profiles. btrfs after ext4: it is ~2× the
   ext2 substrate, carries external crypto/compression deps, and
   its ioctl surface is the largest.
8. Root-on-module last, and only with an initramfs pre-root load
   path plus `fs-<name>` autoload (Linux `request_module` in
   `get_fs_type`, `fs/filesystems.c`): until then `rootfstype=`
   naming a module type refuses, per #3977, and the boot root mount
   is unchanged.

## 6. Calls owed

1. ~~Read-only ext4/btrfs `.ko` as a labelled intermediate, or
   hold until phase 2b?~~ Decided 2026-12-15: read-only ext4
   first, labelled; btrfs read-only after ext4 read-write.
2. Sync callbacks on the caller's stack for journal/transaction
   commit, or a completion-based node table before read-write?
   Lean: settle in the phase-2b design, before ext4 read-write.
3. btrfs multi-device: module enumerates members from the
   superblock via consumer handles, or a kernel device-scan export?
   Lean: module-side enumeration; the kernel stays out of btrfs
   volume assembly, as in Linux.
4. Root-on-module: is an initramfs load path wanted at all, or do
   ext4/btrfs stay built-in for root permanently with modules only
   for non-root mounts? Lean: decide after step 6 proves the
   non-root conversion; do not build the initramfs path speculatively.
