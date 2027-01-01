# btrfs — Specification

## 1. Purpose & scope

The existing btrfs volume, subvolume and multi-device implementation. The driver README documents supported profiles and mutation operations.

## 2. Assumptions

Block devices are supplied by `narf-block`; the VFS owns mount attachment
and namespace policy.

## 3. Public interface

`register_fstypes()` registers `btrfs` in the shared named-mount registry.
It performs no device I/O. The constructor resolves a registered block source,
validates options and returns an unattached `Arc<dyn FsInstance>`.
Both legacy mount and fsconfig use this constructor. Existing volume/node APIs
are described in the [driver README](../README.md) and their Rust documentation.

Mount table identity (`/proc/<pid>/mounts`, `mountinfo`, `statmount`):

```rust
impl VolCore {
    pub fn device_name(&self) -> Option<String>;   // "/dev/nvme1n1p2"
    pub fn note_device_name(&self, name: &str);    // first one stays
}
impl BtrfsVolume {
    pub fn mounted_subvol_path(&self) -> Option<String>; // "/@", "/" for the top level
}
```

`registry::mount` records the `/dev` node of the block-registry device the
filesystem is opened from (Linux `fs_devices->latest_dev`); every view's
`FsInstance::show_devname` prints it (`btrfs_show_devname`). Selecting a
subvolume — by `subvol=`, `subvolid=` or the on-disk default — resolves its
path from the top level by `ROOT_BACKREF` / `INODE_REF`
(`btrfs_get_subvol_name_from_objectid`); `show_root` reports it as the mount's
root and `show_options` as `subvol=` for every subvolume mount (a
subvolume whose backrefs cannot be walked keeps the `subvol=` spelling it was
mounted with, or shows none for a `subvolid=` mount, and reports root `/`).

Member selection (`BtrfsVolume::select_members`; Linux `device_list_add`,
`btrfs_free_extra_devids`). A mount is given the device it names and every
other registered block device `narf.disks=` lets it use:

- The named device keeps its devid against every duplicate, unless a member it
  lists proves to be at a newer commit and a duplicate is at that commit: then
  the named device is a replaced disk that came back, and is left out.
- Another device with the fsid is a member only when the chunk tree lists its
  devid with its device UUID. The named device's chunk tree is read first, then
  that of a member it lists at a newer generation (the named device missed a
  commit), and so on. Only members choose the superblock generation to mount.
- When the named device is internal, an external one (`BlockTopology::external`
  or `removable`: USB, an SD card) never brings a newer commit: listed, it is a
  member at the commit of the member whose chunk tree was read last or behind
  it, and otherwise left out. Linux takes the newest superblock from any disk.
  To mount the commit that only an external disk has, name that disk.
- A device that is not listed, that differs in sector size, node size or
  checksum type, or that duplicates a member is left out with a console line;
  it neither replaces a member nor fails the mount. Of two devices with one
  devid and device UUID, the one at the commit of the member whose chunk tree
  was read last is taken, then the named one, then the newer one (device
  replace leaves both until the source is zeroed).
- Where the chunk tree cannot be read before assembly (RAID5/6 system chunks
  with a member missing), the devices of `sys_chunk_array` and the named
  device are members, and another unlisted device only when its superblock is
  of that same commit.
- A chunk-tree node read before assembly must carry the generation its pointer
  (`chunk_root_generation` for the root) records; otherwise the next copy is
  tried.

`registry::mount` returns another view of a mounted filesystem only for a disk
that instance runs on: the same registration, or the same partition of the same
disk by `DiskIdentity` (its driver registered it again, or it is one NVMe
namespace, with the same number, identifiers, serial and model, on another
path). The disk that the instance's first mount named also gives another view
when that mount left it out as replaced, as long as it carries the fsid.
Another disk with the fsid of a mounted filesystem is refused, `AlreadyExists`
(`EEXIST`) when its devid and device UUID are a member's and `Busy` (`EBUSY`)
otherwise. Linux 6.7 and later mount a copy of a single-device filesystem under
a temporary fsid instead; NARF does not.

```rust
impl VolCore {
    pub(crate) fn member_devices(&self) -> Vec<Arc<B>>;
    pub(crate) fn has_device(&self, devid: u64, uuid: &[u8; 16]) -> bool;
}
impl BtrfsVolume {
    pub(crate) async fn device_superblock(device: Arc<B>, domain: DomainId)
        -> Result<Superblock, FsError>;
}
```

Directory ownership and mode updates through `DirOps` use the same persistent
inode update path as `FileOps`. In particular, the ownership and mode assigned
by `mkdir(2)` are visible through both views and survive remounting; directory
setters propagate write errors instead of silently accepting an update.
`FileOps::stat`/`stat_async`, `statx_async` and `DirOps::dir_mode` preserve
all twelve inode permission bits (`0o7777`), including setuid, setgid and
sticky bits. Ownership is reported independently. Exec and namespace policy
still decide whether those bits confer privilege or restrict mutations.

Write safety (`rw_gate`)

For an installed `narf.disks=root-rw` root, the accepted on-disk checksum
algorithms are CRC32C and xxHash64. The selected algorithm covers the
superblock, metadata blocks and data checksum items on write.

Before reusing a superblock from disk, a verified mount checks its original
checksum, physical offset, filesystem and member identity, geometry and
generation. A damaged or stale source aborts the transaction. After an I/O
failure, the best-effort rewrite of the filesystem error flag always verifies
the checksum and requires the last durable generation and matching member
accounting. Otherwise the mount stays aborted and leaves the mirrors intact.

```rust
pub mod rw_gate {
    pub const WRITER_INCOMPAT: u64;      // = format::SUPPORTED_INCOMPAT_FLAGS
    pub const WRITER_COMPAT_RO: u64;     // = format::WRITE_SUPPORTED_COMPAT_RO_FLAGS
    pub const ROOT_RW_INCOMPAT: u64;     // narrow production-root set
    pub enum Profile { Default, RootRw } // RootRw under narf.disks=root-rw
    pub enum Refusal { Incompat(u64), CompatRo(u64), FreeSpaceTreeInvalid,
        NoFreeSpaceTree, LogTree(u64), ChecksumType(u16), SectorSize(u32),
        NodeSize(u32), ErrorState, SuperFlags(u64), Generation, MultiDevice(u64),
        BalanceInProgress, ReplaceInProgress, RelocationInProgress,
        Snapshotted { root: u64, last_snapshot: u64 }, DeadRoot(u64),
        SharedTreeBlock { bytenr: u64, refs: u64, flags: u64, why: &'static str } }
    pub const WRITER_HANDLES_SHARED_TREES: bool; // update_ref_for_cow implemented
    pub fn active_profile() -> Profile;
    pub fn check_superblock(sb: &Superblock, super_flags: u64, p: Profile) -> Result<(), Refusal>;
    pub async fn check_trees(vol: &BtrfsVolume<B>) -> Result<(), Refusal>;
    pub fn check_root_item(id: u64, body: &[u8]) -> Result<(), Refusal>;
    pub fn check_tree_block_item(bytenr: u64, refs: u64, flags: u64, inline: &[u8],
        root_holders: u64) -> Result<(), Refusal>;
    pub async fn check_sharing(vol: &BtrfsVolume<B>) -> Result<(), Refusal>;
    pub fn supported_features(p: Profile) -> (Vec<&str>, Vec<&str>);
    pub fn last_refusal() -> Option<String>;
}
FsInstance::always_read_only() for BtrfsVolume == is_read_only()
pub mod interop { pub fn run(mode: &str) -> InitResult }        // test vehicle
pub mod harness {                                               // test-workload targeting
    pub fn is_harness_fsid(fsid: &str) -> bool;
    pub fn check_disposable(fsid: &str, root_uuid: Option<&str>, on_root: bool)
        -> Result<(), &'static str>;
    pub fn device_is_disposable(dev: &TcbArc<dyn BlockDeviceSync>, what: &str, on_root: bool) -> bool;
}
BtrfsVolume::sync_fs(&self) -> Result<(), FsError>  // syncfs: commit + superblock + flush
```

All write profiles apply the commit metadata reserve check before staging
another operation. A transaction ends as one ends in Linux, and for no other
reason: its age reaches the commit interval (`transaction_kthread`; 30 s, or
the `commit=` mount option), an operation's metadata reservation does not fit
(space pressure: commit, then retry; `flush_space` with `COMMIT_TRANS`), an
operation borrowed the global reserve (`FsBatch::must_commit`), or something
asks for one (`sync`/`syncfs`, an `fsync` the tree-log cannot serve,
administrative work, unmount). There is no bound on the number of operations
(the 512-operation cap is gone: `smoke_btrfs_many_operations_one_transaction`).
Explicit sync commits the open batch. Tests inspecting committed tree roots
must sync successfully before checking their height.

Discard (`discard`, `discard=async`, `discard=sync`, `nodiscard`)

Linux 6.2+ defaults `discard=async` on non-rotational devices with discard
support, and this driver does the same: a mount that does not name `discard`
gets async when no member rotates and every member reports trim support
(`device_opts::discard_option` — the "every member" bar is conservative, so
one member without trim leaves the default off rather than trimming a
subset); an explicit `discard`, `discard=sync`, `discard=async` or
`nodiscard` always wins. The mode is the filesystem's (`VolCore`): a remount
that does not name it keeps the mode, and `show_options` keeps listing it.

What a durable commit freed is TRIMmed, never before, and never after the
range could have been written again. A commit pins what it freed as it
publishes, so one that fails earlier leaves no block of a live tree pinned
for the next superblock, which reuses its generation, to release and TRIM
(`smoke_btrfs_a_failed_commit_leaves_nothing_to_trim`). `unpin_through` moves
the ranges it releases into the core's `DiscardQueue` (`src/discard.rs`)
under the `pinned` lock, which the allocator takes first, and the queue
itself withholds a range from allocation from then until its TRIM has
completed. Neighbouring ranges merge. Each carries the reader epoch it was
retired at (a merged one the latest of its parts'); a TRIM issues only once
no running reader started in that epoch or earlier
(`ReaderEpochs::epoch_clear`) — a TRIM while an older-epoch reader is active
would return device garbage to it.

`VolCore::discard_next` takes one piece, at most up to the next 64 MiB
boundary (`BTRFS_ASYNC_DISCARD_DEFAULT_MAX_SIZE`), maps it to its physical
copies (`map_logical_stripes` bounded by `max_contiguous` — every copy for
mirrored profiles, the data stripe only for RAID5/6), aligns and splits each
copy by the member's discard granularity and maximum discard size (captured
from the device topology at mount; 0 is "not reported" and reads as unbounded
/ the sector size), issues `BlockDevice::discard`, and only then lets the
allocator have the range. No lock is held across the round trip, and on a
device whose queue carries discards no CPU is either (`block/` §3.4). The
worker (`spawn_discard_worker`; off in kernel-test builds, where tests drive
`drain_discards` directly) starts a pass every second and waits 1 ms between
two pieces (Linux's `iops_limit`, 1000), holding nothing meanwhile: an
unmount, a read-only remount or `nodiscard` ends the pass there. During a
TRIM it holds a view of the core, so a filesystem mounted again meanwhile
shares the core that withholds the range. Under `discard=sync` one unpaced
pass runs at the end of `write_staged_now`, so the commit that freed a range
TRIMs it before the sync returns (no reader is ever waited for).

Linux keeps untrimmed free space allocatable (`BTRFS_TRIM_STATE_UNTRIMMED`)
and so can delay a pass by two minutes; here the wait costs free space. Two
things give the waiting ranges back untrimmed: turning discard off, and an
operation that ran out of space, after the commit and before its retry
(`with_space_retry`). Neither releases a range whose TRIM is at the device.
TRIM is advisory throughout: a mapping failure or a TRIM error drops the
piece, and the range stays allocated on the device either way.

Every node for one `(filesystem core, fs-tree id, inode)` retains shared inode
metadata, size, and mapping identity. Creation acquires that reference before
releasing the operation mutex. Mutators hold the mutex from their first tree
read to staging, and the commit they may force is inside that span, so it can
be held for hundreds of milliseconds.

A readdir position (`DirOps::readdir_async`) is the `DIR_INDEX` key offset,
as in `btrfs_real_readdir`: the walk seeks to `(ino, DIR_INDEX, pos)`, an
entry's `next` is its index + 1, and the last entry's is `INT_MAX`
(`LLONG_MAX` once indexes reach `INT_MAX`). An unlink removes only its own
index, so positions survive any change between two reads.

A new name's `DIR_INDEX` is taken from the directory's count in `VolCore`,
keyed by fs tree id and directory inode — Linux's in-memory
`btrfs_inode::index_cnt` (`btrfs_set_inode_index`). The first name a mount
adds to a directory seeds the count one past the highest index in the tree
(2 for an empty directory, `btrfs_set_inode_index_count`); after that it
only grows, so removing the newest name does not give its index, and the
position a paused reader holds, to the next name created. The count is
dropped with the directory (rmdir, a rename over it, orphan eviction) and
with its tree (subvolume deletion). A subvolume's id is given once while the
filesystem is mounted (`btrfs_get_free_objectid`), and so is an inode number of
a tree (`btrfs_root::free_objectid`, which starts above the highest on disk the
first time that something is made in the tree). Unlike Linux, an open directory does not
snapshot its last index (`btrfs_opendir`'s `last_index`), so a listing can
return a name that was renamed within the directory after it began.

No read-side operation takes the operation mutex: `read`, `lookup_async`,
`lookup_dir_async`, `stat_async`, `statx_async`, `enumerate_async`,
`readdir_async` and the xattr
reads never wait for a mutator or a commit, as no Linux reader waits for a
transaction. Each namespace operation stages atomically and a read takes the
inode and its extents from one root, so it observes an operation whole or not
at all. Three rules replace the mutex on that side:

- **Space.** `begin_reader` opens a reader epoch before any root is sampled;
  what a commit releases stays withheld from the allocator until every reader
  that started before that commit has ended (`ReaderEpochs`).
- **Eviction.** `claim_for_eviction` counts an eviction before its last open
  check; `lookup_child` compares that count across resolving the name and
  publishing its anchor, and starts over if it moved.
- **Metadata.** `stat_async` and `statx_async` refresh metadata from the current
  tree, publishing it only if the inode's `update_seq` did not move and no
  mutation of the inode is in flight (odd). Writes and size changes publish
  shared metadata before releasing the mutex.

Content generations advance after acquiring that mutex and before changing
bytes or length, and again when the mutation ends. A fill runs beside the
mutation, so a generation sampled in between may tag old bytes; the second
advance keeps them from staying current. The per-inode anchor and generation
tables (`InodeTables`) hold only inodes some lookup or mapping holds: an
`MmapAnchor` removes its entry and its inode's generation when its last
reference drops, and a generation bump of an inode with no live anchor
forgets the entry instead of inserting one. Every generation is a fresh tick
from one never-repeating source, so a forgotten inode's next generation
differs from every value a page was retained under; a reopened inode misses,
never aliases. (The anchor table used to be pruned only at
power-of-two sizes and the generation table never;
`smoke_btrfs_inode_tables_track_open_files`.) Shrinking truncate publishes EOF and
revokes mappings under the operation lock before retiring extents, and revokes
again afterwards (`truncate_pagecache`), since a fault past its EOF check is
excluded by no lock; a failed revoke restores the cached inode there.

File-content reads seek to the extent at or before the requested offset and
walk only the requested window. A small read must not collect the inode's
entire extent list. Reader epochs, checksum verification, the compressed-extent
cache and zero filling of holes still cover these reads.

A write does the same (`write::window_extents`, Linux `btrfs_drop_extents`
from a `btrfs_lookup_file_extent` at the range's start): it looks up the
extent item at or before its first sector and walks forward to its last, so
what it reads is the leaves holding the items it replaces, whatever the
number of extent items the file has. Of the old contents it reads only the
partial sectors at its edges — nothing when it covers whole sectors (Linux
`prepare_one_folio`). An overwrite of one page of a file with one extent per
page therefore costs what an overwrite of any page costs
(`smoke_btrfs_overwrite_cost_tracks_range_not_extent_count`, and the
`overwrite` scenario of `cargo narf smoke btrfs-host-rw`); before, each write
read every extent item of the file, so N page-sized writes into a file of N
single-page extents read N² items. Every write is still its own
synchronous operation — data written, items staged and the path's tree
blocks rewritten before it returns; there is no delayed allocation.
`truncate`, `fallocate` and hole punching still read all of the inode's
extent items.

Tree walks (`btree::Cursor`, `last_before`, `find_item`) hold the nodes on
their path by reference to the node cache and never copy one. A path COW
whose edits to a leaf only replace items by bodies of the same length (an
overwrite's `EXTENT_DATA` and `INODE_ITEM`) patches a copy of the leaf
instead of decoding and re-tiling its items (`write::patch_leaf`,
`smoke_btrfs_patch_leaf_matches_retile`).

A compressed extent takes at most 128 KiB on disk and holds at most 128 KiB,
and a zstd frame asks for a window of at most 128 KiB
(`ZSTD_BTRFS_MAX_WINDOWLOG`); any other is `InvalidData`. So is a zstd block
whose sequences or whose literals come to more than the window or 128 KiB,
whichever is smaller (RFC 8878 `Block_Maximum_Size`): the decoder never holds
more than a window and a few blocks.

Uncompressed reads covered entirely by valid data checksums retain windows up to
128 KiB in the shared extent cache. Keys include shared-core identity,
logical byte range, compression tag and file-extent generation. Reads never
widen their requested window to fill the cache. Logical writes invalidate
overlapping entries before and after I/O, and a fill crossing a write epoch
is not retained. Verification-disabled views and larger windows bypass this
uncompressed cache. The maximum cached disk span also bounds invalidation's
backward scan; it is enforced at insertion for both entry kinds.
Missing-checksum sectors (including pending writes before commit) remain
readable through the existing policy but never populate verified windows.
The cache is bounded in bytes of heap — each entry's buffer capacity plus
128 bytes of bookkeeping — at 1/128 of RAM, never under 4 MiB nor over
128 MiB (`cache_budget::DATA_CACHE`: 32 MiB at 4 GiB of RAM, 128 MiB from
16 GiB up; 4 GiB is assumed where no frame allocator reports RAM, as in the
host harness). An 8,192-entry ceiling also bounds the least-recently-used
eviction scan. The cache registers the `btrfs-extent-data` shrinker
(`narf_memory::reclaim::register_shrinker`) on its first fill; under memory
pressure kswapd's `try_to_free` evicts least recently used entries up to its
page share, those that lie on the node it works for, as Linux page reclaim drops
clean page-cache folios
(`smoke_btrfs_extent_data_cache_bytes_and_shrink`,
`smoke_btrfs_cache_budgets_follow_ram`).

Last-link unlink and file replacement remove the name and persist `nlink=0`
with a Linux `ORPHAN_ITEM` in the owning fs tree. Existing handles and private
or shared mappings retain the original inode, data and xattrs. They remain
readable/writable. Reclamation runs
at the final reference: in the unlink, rmdir or rename that dropped the last
link when no node or mapping holds the inode (`BtrfsVolume::evict_unlinked`,
Linux's `iput` in `do_unlinkat`), else in the background reaper, which the
last handle or mapping wakes (Linux's delayed iputs; the final reference is
dropped where an eviction cannot run), and which the commit timer wakes once
an interval while orphans wait; also before a `syncfs`, when an operation
runs out of space, and at writable-mount recovery. It removes the inode and
orphan record together and releases data through the ordinary COW/backref
transaction; the commit that follows frees the extents in the block groups,
and `statfs` shows the space once that commit publishes. With more than
`orphans::ORPHAN_BACKLOG` (256) orphans waiting, every unlink also evicts up
to two others nothing holds, so a mass delete cannot outrun reclamation.
`/sys/fs/btrfs/<fsid>/debug/orphans` reads `pending N`, `evicting N`,
`evicted N` and `failed N` (`VolCore::orphan_stats`): the orphans whose
space is not reclaimed yet, those being evicted now, and the evictions done
and failed since mount.
Read-only mounts do not recover orphans. Final-view Drop only makes previously
accepted changes durable, leaving any unreaped orphan record for recovery.

`O_TMPFILE` (`DirOps::tmpfile`, `write::create_tmpfile`, Linux
`btrfs_tmpfile`) makes a regular file with `nlink=0` under an `ORPHAN_ITEM`, in
one operation; its directory does not change. The last close or, after a
crash, the next writable mount evicts it as any orphan. It takes over the
compression and no-COW flags of the directory, as every inode made in one
does (`btrfs_inherit_iflags`); a subvolume does not.
`linkat` of the open file (`DirOps::link_node`, `write::link_inode`) adds its
first name and removes the orphan item in one operation. An open file that has
a name gets another the same way. A file opened with `O_EXCL`
(`FileOps::forbid_first_link`) and one whose names are all gone are `ENOENT`, a
file of another subvolume or filesystem `EXDEV`, a 65536th link `EMLINK`. An
`fsync` of a file without a name writes nothing: no crash would bring it back.

`RENAME_EXCHANGE` (`write::exchange`, Linux `btrfs_rename_exchange`) swaps two
names of one subvolume, or two subvolumes that are in different ones; anything
else between two subvolumes is `EXDEV`. Two inodes swap as one operation of the
running transaction, and an `fsync` of either commits, as after any other rename.
With a subvolume the swap is a transaction of its own, which moves the
`ROOT_REF` and `ROOT_BACKREF` as well. Nothing goes into itself (`EINVAL`), also
no subvolume into one that it has below it.

A plain rename moves a subvolume too (`exchange::rename_subvol`, Linux
`btrfs_rename`), within its subvolume or to another one, with `RENAME_NOREPLACE`
and with `RENAME_WHITEOUT`, where the whiteout is an inode of the subvolume that
had the name. It is a transaction of its own as well. An inode between two
subvolumes is `EXDEV`. The new name may be an empty directory's, but never a
subvolume's (`ENOTEMPTY`), not even for a rename of an ordinary directory. One
that is marked read-only keeps its parent directory (`EROFS`,
`btrfs_permission`), in an exchange too. The name of a subvolume in a snapshot of
its parent has no `ROOT_REF`: it cannot be renamed (`ENOTEMPTY`), and a directory
that is renamed to it takes its place.

Deleting a subvolume (`write::destroy_subvolume`, Linux
`btrfs_delete_subvolume`) is one transaction that does not look at its tree:
the name and the root refs go, the subvolume leaves its entries of the uuid
tree, and its root item gets `refs = 0`, `BTRFS_ROOT_SUBVOL_DEAD` and an orphan
item in the root tree. No mount and no lookup finds it after that. Whoever has
an inode of it open or mapped, or a mount in it, goes on reading and writing its
tree; an `fsync` there commits. `VolCore::begin_drop` marks the tree as being
dropped and then looks for such holders, and everyone who takes hold of a
subvolume looks for that mark afterwards, so no tree is dropped under a holder.
The background reaper drops it (`src/dead_roots.rs`, `write/drop_tree.rs`; Linux
`btrfs_clean_one_deleted_snapshot`, `btrfs_drop_snapshot`), woken by the last
handle or mount, or by the commit timer. Each step is a transaction of its own
that changes about 2048 references (128 when metadata space is short) and
commits with it, in the root item, the key and level it came to
(`drop_progress`, `drop_level`). A block only this tree refers to is freed
after what it refers to; one that others refer to loses this tree's reference,
and if this tree made it, its children are first moved from its owner's name to
the block's (`FULL_BACKREF`), all the way down. Every freed block still passes
the commit's audit. Between two steps the reaper holds nothing of the
filesystem, so no step starts once the last unmount has written what is left
(`btrfs_need_cleaner_sleep`). The last step deletes the root item, the orphan
item and the qgroup. A mount for writing finds what is left by the orphan items
(`btrfs_find_orphan_roots`) and goes on, from the first block that the tree
still holds (`check_ref_exists`), and does not give their ids again; it deletes
an orphan item without a subvolume. A tree that turns out damaged is left as it
is, its space in use, until the next mount (`drivers/fs/btrfs/deadsubvol`,
`src/tests/dead_subvolumes.rs`).

Read repair (`src/repair.rs`; Linux `btrfs_repair_io_failure`). A read of a
mirrored range (DUP, RAID1/1C3/1C4, RAID10) that verified a good copy after
a bad one rewrites the bad copy from it before returning: a tree block
(`read_node*`) repairs the first copy that failed its bytenr, checksum,
content (`tree_checker::check_block`) or — for a child read through its parent (`btree::read_child_shared`,
`read_node_expecting`) — the parent's generation / level / owner / first-key check,
as `btrfs_read_extent_buffer` → `btrfs_repair_eb_io_failure`; a data sector
read through its checksum (`read_logical_checked`, every ordinary file read)
repairs every copy that failed before the good one, as
`btrfs_end_repair_bio`. A copy whose read failed with a device error counts
as failed too. Per-device error counters follow `btrfs_dev_stat_inc_and_print`
(`BtrfsVolume::dev_stats(devid)`: write, read, flush, corruption, generation;
a data checksum mismatch counts `corrupt`, a device read error `rd`, a
failed repair write `wr`) and are kept in memory only — Linux also persists
them in the device tree's `DEV_STATS` item, NARF does not yet. A repair
prints `read error corrected: ino I off O (dev devid D sector S)` (metadata:
`ino 0`, `off` the block's logical address), rate-limited as `btrfs_info_rl`
(100 per 5 s). `BtrfsVolume::repair_stats()` counts repairs and each kind of
skip. The read never fails because of its repair.

A new inode's item has its owner and mode in the transaction step that makes its
directory entry (`create_node`), whatever its type.

Default-ACL inheritance (Linux `btrfs_new_inode_prepare` → `posix_acl_create`,
`btrfs_init_inode_security`). A directory node answers
`DirOps::default_acl()` with its `system.posix_acl_default` xattr item, the
uapi blob `setxattr` stored, so the syscall layer's `open(O_CREAT)`,
`mkdir`, `mknod` and socket-`bind` paths inherit it in place of the umask; and
`DirOps::set_xattr` writes the directory inode's xattr items exactly as
`FileOps::set_xattr` does, so `mkdir` keeps the inherited access ACL and the
copied default on the new directory. Test:
`smoke_btrfs_directory_default_acl_reaches_new_inodes`
(`drivers/fs/btrfs/default-acl`).

Xattrs and POSIX ACLs (Linux `btrfs_xattr_handlers`, `fs/btrfs/acl.c`).
A directory's `DirOps::{get,set,list,remove}_xattr` are its inode's
`FileOps` ones, so `acl_of_dir` — `may_create` / `may_delete` — sees a
directory's access ACL. `system.posix_acl_access` and
`system.posix_acl_default` are not raw xattr writes on either handle
(`BtrfsNode::set_acl`, `btrfs_set_acl`): the value decodes first (`EINVAL`,
`EOPNOTSUPP` for an unknown version), a default ACL on a non-directory is
`EACCES` (removing one a no-op), the ACL must be valid (`EINVAL`), and an
access ACL sets the mode through `posix_acl_update_mode` — the mode takes
the ACL's permission bits, setgid goes unless the caller is in the group or
capable, and an ACL the mode expresses exactly is removed instead of stored.
`write::set_acl_xattr_item` writes the xattr item and the inode item (mode,
ctime, transid, sequence) in one commit (`btrfs_setxattr_trans`). An empty
value or `removexattr` removes the ACL, and removing an absent one succeeds;
`XATTR_CREATE` / `XATTR_REPLACE` do not apply to ACL names. Test:
`smoke_btrfs_directory_xattrs_and_acls_follow_btrfs_set_acl`
(`drivers/fs/btrfs/dir-xattr`). A chmod (`FileOps::set_perms`,
`DirOps::set_dir_mode_async`) ends with `posix_acl_chmod` under the same
hold of the inode lock (`btrfs_setattr` with `ATTR_MODE`): the stored access
ACL takes the new owner and other bits, its mask (or `group::` without one)
the group bits, named entries stay, and it is stored as `btrfs_set_acl`
stores one; an inode without an access ACL gets none. Test:
`smoke_btrfs_chmod_remasks_the_access_acl` (`drivers/fs/btrfs/acl-chmod`).

What does not fit one leaf item is refused before anything is staged: an
xattr larger than `BTRFS_MAX_XATTR_SIZE` with `NoSpace`, one whose name-hash
bucket is full with `Overflow` (EOVERFLOW), a name whose back reference no
longer fits the inode's `INODE_REF` item with `TooManyLinks` (extended
references are read, not written). Creating what exists is `Busy` from the
inode operations and `XATTR_CREATE`, `AlreadyExists` from the subvolume and
snapshot ioctls; the caller maps both to EEXIST. Deleting the default
subvolume is `OperationNotPermitted`. A directory entry or xattr whose name
is not UTF-8 is left out of lookups and listings (`decode_nameable_items`);
an edit of the item that holds one still fails. `st_blocks` is the inode's
`nbytes` in whole sectors. Tests: `src/tests/item_limits.rs`,
`src/tests/subvolumes.rs`.

Space accounting (`src/space_info.rs`; Linux `btrfs_statfs`,
`struct btrfs_space_info`, `btrfs_update_block_group`).

```rust
pub(crate) mod space_info {
    pub(crate) struct GroupTable { pub gen: u64, pub groups: BTreeMap<u64, Group> }
    pub(crate) async fn groups(vol: &BtrfsVolume<B>) -> Result<GroupTable, FsError>;
    pub(crate) fn note_commit(vol: &BtrfsVolume<B>, gen: u64, net: &BTreeMap<u64, i64>,
                              new_group: Option<(u64, u64, &[u8])>);
    pub(crate) async fn report(vol: &BtrfsVolume<B>) -> Result<SpaceReport, FsError>;
    pub(crate) fn statfs_blocks(report: &SpaceReport, bits: u32) -> (u64, u64, u64);
}
```

The space infos are built from the block groups (`BLOCK_GROUP_ITEM` `used`
and `flags`) of the last published commit, kept per generation: each commit
moves the table by its net change per group and adds the group of a chunk it
allocated, as `btrfs_update_block_group` moves the in-memory counters, and
sets the live superblock's `bytes_used` to what it wrote. A commit through
another path (growth, balance) leaves a generation the table does not
describe, and the next reader reads the items again. `statfs` follows
`btrfs_statfs`: `f_blocks` the device size over the data profile's copies,
`f_bfree` that less every space info's used bytes over the copies and the
global reserve, `f_bavail` the free bytes of the data block groups plus what
new data chunks could take of the unallocated device space
(`btrfs_calc_avail_data_space`) over the copies, 0 when no metadata chunk
fits and the free metadata space is less than the reserve plus 4 MiB; `f_files`
and `f_ffree` 0; `f_bsize` the sector size. NARF does not keep Linux's
per-space-info reservation counters: `bytes_reserved` reads 0,
`bytes_may_use` the part of the global reserve the metadata space backs,
`bytes_readonly` 0 (no read-only block groups), and `full` is approximated by
"no metadata chunk fits in the unallocated space" (Linux sets it when an
allocation fails). Test group `drivers/fs/btrfs/space`.

Information ioctls (`src/info_ioctl.rs`; Linux `fs/btrfs/ioctl.c`), on a
file or directory of any subvolume, as `btrfs filesystem df`, `btrfs
filesystem usage` and `btrfs device usage` issue them:

```rust
pub(crate) mod info_ioctl {
    pub(crate) fn handles(cmd: u32) -> bool;
    pub(crate) async fn dispatch(vol: &BtrfsVolume<B>, own_tree: (u64, u64), cmd: u32,
                                 input: &[u8], out_size: usize) -> Result<FsIoctlReply, FsError>;
}
```

- `BTRFS_IOC_SPACE_INFO`: `space_slots` 0 counts the entries; otherwise up
  to that many, by type (DATA, SYSTEM, METADATA, mixed) and profile index,
  then the global reserve (`BTRFS_SPACE_INFO_GLOBAL_RSV`). The reply runs
  past the 16-byte `_IOC_SIZE` into the caller's slots; the syscall layer
  copies it out whole.
- `BTRFS_IOC_FS_INFO`: devices, fsid, sizes, and on request the checksum
  type and size, the newest generation and the metadata UUID. Its `flags`
  are input although the ioctl is `_IOR`; the syscall layer copies the
  argument in for it.
- `BTRFS_IOC_DEV_INFO`: a member's uuid, size and allocation; `ENODEV` for
  a devid (and uuid, if given) with no member. `path` names the device the
  filesystem was opened from, and is empty for the other members.
- `BTRFS_IOC_TREE_SEARCH` (v1): any tree by id (0 the file's own
  subvolume), whole-key range, a leaf newer than `max_transid` or older than
  `min_transid` skipped. `CAP_SYS_ADMIN` is checked by the syscall layer
  (`EPERM`). `BTRFS_IOC_TREE_SEARCH_V2` is not served (`ENOTTY`).

`DirOps::ioctl_async` and `DirOps::snapshot_async` carry no credential, so the
syscall layer (`btrfs_ioctl_permission`, `btrfs_snapshot_permission` in
`userspace/src/handlers/sys_ioctl.rs`) decides who may use the ioctls that
change subvolumes, in the order of `fs/btrfs/ioctl.c`. All of them, and those
that change quotas, are `EROFS` through a read-only mount: that is the mount
the file was opened on, in whichever mount namespace it is. Once the system has
had a restricted mount, one that is mounted nowhere any more counts as
read-only. A file on another filesystem gets `ENOTTY` (`EOPNOTSUPP` for a
snapshot) and the request goes no further, except to a FUSE server.

- `BTRFS_IOC_SUBVOL_CREATE`, `_V2`: write and search permission on the
  directory (`EACCES`). The root directory gets its owner and mode in the commit
  that makes the subvolume (`DirOps::ioctl_new_dir_async`): the caller's
  filesystem uid and gid, and 0777 without the umask, which a default access
  list of the directory narrows further. Unlike a directory from `mkdir(2)` it
  takes neither group nor setgid bit from a setgid directory, and no access list
  (`btrfs_new_subvol_inode`, `btrfs_create_new_inode`).
- `BTRFS_IOC_SNAP_CREATE`, `_V2`: the owner of the source or `CAP_FOWNER`
  over it (`EPERM`), then as for a new subvolume.
- `BTRFS_IOC_SUBVOL_SETFLAGS`: the owner of the subvolume or `CAP_FOWNER` over
  it (`EPERM`).
- `BTRFS_IOC_SNAP_DESTROY`, `_V2`: what `rmdir(2)` asks of the directory, and
  `CAP_SYS_ADMIN` (`EPERM`). On a mount with `user_subvol_rm_allowed` write and
  search permission on the subvolume does instead, unless it is named by its id.
  The driver is then given the id of the subvolume that this was checked on, not
  the name.

`/sys/fs/btrfs/<fsid>/` (`src/sysfs.rs`; Linux `fs/btrfs/sysfs.c`),
registered by the mount that opens the filesystem, through the existing
`narf_filesystem::sysfs` kobject calls:

```rust
pub(crate) mod sysfs {
    pub(crate) fn register(vol: &Arc<BtrfsVolume<B>>, dir: &Arc<Kobject>);
    pub(crate) fn sync_allocation(vol: &BtrfsVolume<B>); // the chunk map changed
    pub(crate) fn sync_devinfo(vol: &BtrfsVolume<B>);    // a device was added or removed
}
```

- `label`, `nodesize`, `sectorsize`, `clone_alignment`, `metadata_uuid`,
  `checksum`, `generation`, `temp_fsid`, and `quota_override` (the one
  writable file).
- `features/<name>` for each feature bit set, and `extended_iref` always;
  each reads `0` or `1`.
- `allocation/global_rsv_size`, `allocation/global_rsv_reserved`, and per
  space info `allocation/{data,metadata,system}/` (`mixed/` and `system/`
  on a mixed filesystem) with `flags`, `total_bytes`, `bytes_used`,
  `bytes_pinned`, `bytes_reserved`, `bytes_may_use`, `bytes_readonly`,
  `bytes_zone_unusable`, `disk_total`, `disk_used`, and
  `<profile>/{total_bytes,used_bytes}` for each profile with block groups.
- `devinfo/<devid>/{in_fs_metadata,missing,replace_target,writeable,fsid,error_stats}`
  for each member.
- `debug/orphans` (NARF's; see the orphan paragraph above).

`label` and `extended_iref`, writable in Linux, are read-only. Not provided:
`exclusive_operation`, `read_policy`, `commit_stats`, `bg_reclaim_threshold`,
`chunk_size` and the other reclaim knobs, and `devices/` links. The attributes
read through the mount that registered them (a `Weak` reference, as
`quota_override`), and read ENOENT once it is gone.

## 4. Invariants

Without a free-space tree (never under `root-rw`, which requires one) the
allocator appends past the highest extent of each block group, one cursor per
group, and only into a group of the requested type: tree blocks into
METADATA groups (SYSTEM for the chunk tree), data into DATA groups, either
into a mixed group (the read-write gate admits a filesystem without the tree
only when every block group is mixed, so the type rule is a guard). It reports as free the bytes past those cursors, so a
batch's reservation check refuses an operation the commit could not fit; it
reported unlimited space, and a batch then took operations until its commit
failed and lost every one it had reported successful
(`smoke_btrfs_admitted_operations_survive_commit`, and the `release` scenario's
image without a free-space tree, judged by `btrfs check` and by the block
group of every extent).

A tree's root block always carries the generation its ROOT_ITEM records:
when deletions leave a root with one child, a child the transaction has not
already COWed is COWed before it becomes the root, in every tree, as Linux
`balance_level` does. Promoting it as it was left a root block of an older
generation under a root item of the new one, which Linux refuses to read
("parent transid verify failed"; `smoke_btrfs_collapsed_root_is_cowed`).

No buffer of the write, truncate, punch or read paths follows the length of
a call: a write is laid down one new extent (`MAX_WRITE_EXTENT`, 128 KiB) at a
time in one reused buffer, and a read of an uncompressed extent goes in
pieces of at most 128 KiB, as Linux works folio by folio and extent by
extent. A write of n bytes once needed a contiguous heap block of n bytes,
and the kernel aborted when a fragmented heap had none. Data-sized buffers
come from `databuf::zeroed`, which allocates fallibly: a failure is
`OutOfMemory` (ENOMEM) with nothing staged, never an abort
(`smoke_btrfs_large_write_buffers_bounded`,
`smoke_btrfs_write_buffer_failure_is_enomem`, and the `overwrite` scenario of
`cargo narf smoke btrfs-host-rw` under `btrfs check`).

A commit maintains the free-space tree incrementally (`write/free_space.rs`,
Linux `btrfs_add_to_free_space_tree` / `btrfs_remove_from_free_space_tree`
run from the delayed refs): it reads only the leaves holding the items its
allocations and frees reach (the block group's `FREE_SPACE_INFO`, the
`FREE_SPACE_EXTENT` or `FREE_SPACE_BITMAP` items around each range), edits a
private copy of those items, and path-COWs the result, so the blocks read and
written are bounded by tree height × touched leaves, independent of the size
of the tree (`smoke_btrfs_commit_cost_tracks_change_not_tree_size`). Each block group
keeps the form its `FREE_SPACE_INFO.flags` selects; none is converted.
Extent-form frees merge with an adjacent free extent on either side, never
across a block-group boundary. Bitmap ranges are found by their ordered keys,
with coverage and body bounds checked across every bitmap boundary, and
`extent_count` moves by the delta the bits on either side of the range give
(Linux `modify_free_space_bitmap`). An allocation of space the tree does not
hold free, or a free of space it already does, fails the commit before
anything is written. The free-space tree's own new and replaced blocks are
metadata allocations and frees that edit it again, as the extent and
block-group trees' are. A commit records them the way Linux runs its delayed
refs (`btrfs_run_delayed_refs` under `commit_cowonly_roots`): the three path
COWs stay open, each pass records the blocks no earlier pass recorded — into
leaves that, once COWed, are edited in place — and the commit is complete
when a pass leaves none. A committed block is replaced at most once and no
address is handed out twice, so the passes end; a guard of 1024 passes fails
the commit before anything is written. (The earlier fixed point, which
recomputed all three trees from the committed ones every round until two
rounds agreed, did not settle within its 64 rounds on a filesystem of 320
block groups with three-level trees; `cargo narf smoke btrfs-host-rw --scenario
scale` reproduces that shape.) What the trees hold afterwards is a function
of the final block lists alone. Each new block's `METADATA_ITEM` key is
checked absent from the committed extent tree before it is inserted. In
every tree a leaf that overflows is split evenly, or left full when
everything added sorts after what it held (`write::retile_leaf`; Linux
`split_leaf` splits at the middle, and `push_leaf_left` keeps appends
dense). Filling the first leaf and spilling a remainder regardless of where
the new items went left one full and one nearly empty leaf after every
insert into the middle of a full leaf, and a file whose pages were first
written in a scattered order — a mapped file written back in page-frame
order — ended up with five extent items to a 16 KiB leaf instead of two
hundred. Leaves written that way stay as they are until their items are
deleted: only extent- and free-space-tree leaves are rejoined (a sparse
committed leaf an edit reaches absorbs its right sibling; the sparser those
trees, the more leaves the records of one commit's blocks reach), since
rejoining leaves of a subvolume tree means COWing a sibling that a snapshot
may share. The on-disk format is unchanged.

The node cache of each mounted filesystem is bounded in bytes of heap — a
node's buffer plus 64 bytes of bookkeeping — at 1/128 of RAM, never under
4 MiB nor over 256 MiB (`cache_budget::NODE_CACHE`: 32 MiB, 2,048 16 KiB
nodes, at 4 GiB of RAM; 256 MiB, 16,384 nodes, from 32 GiB up; kernel tests
cap it at 4 MiB). It used to be a fixed 4,096 nodes, 64 MiB at 16 KiB,
whatever the machine. It is kept in two generations: fills and hits go to
the young one, and when the young one would outgrow half the budget the old
one is dropped and the young one takes its place. Every filesystem's node cache is registered
with one `btrfs-nodes` shrinker at mount; under pressure it drops the old
generation first and then young nodes, up to its page share and of the NUMA node
that is reclaimed for, as Linux page reclaim releases the btree inode's extent
buffers (`btree_release_folio`;
`smoke_btrfs_node_cache_bytes_and_shrink`, `smoke_btrfs_node_cache_reclaimable`). A node in
use survives any number of other fills
(`smoke_btrfs_node_cache_keeps_what_is_used`). It used to be emptied
outright when it filled, so one walk over more nodes than the bound left
nothing for the next.

CRC32C — every tree block written or read, every data sector — is computed
eight bytes a step (slicing-by-8, as Linux's generic `crc32c`), checked
against the byte-at-a-time definition
(`smoke_btrfs_crc32c_sliced_matches_bytewise`).

The allocator carves from one in-memory copy of the committed free-space tree
per filesystem (`allocator::FreeView`, Linux's per-block-group free-space
cache), read from disk on first use and advanced by each commit with exactly
the ranges that commit marked used and free in the tree. It is tied to the
tree root (address + generation) it mirrors and is re-read from disk whenever
that does not match: at mount, after a failed or aborted commit, after a
chunk allocation or any other transaction that changes block groups, and
after any path that writes the tree outside `commit_txn`. Pinned extents,
roots held by lock-free readers and superblock mirror stripes are free in the
view and withheld by each allocator, so the pinning rule is unchanged. With
`allocator::set_view_audit` (on in kernel-test builds and in
`verification/btrfs-host`) every commit re-reads the tree and fails on any
difference from the view.

Data extents are carved first-fit from the lowest address. Tree blocks are
carved next-fit: each from the lowest free space at or after the end of the
last one, across transactions, starting again from the bottom only when
nothing above fits (Linux allocates metadata from a cluster it works through,
`find_free_extent` with `meta_alloc_cluster`). The blocks one commit writes
then sit side by side, their `METADATA_ITEM`s share an extent-tree leaf, and
so do the items of the blocks the next commit replaces; filling the lowest
holes instead scatters both over as many leaves, each of which the commit has
to replace as well. The placement is a preference only: every address handed
out is free space of the right block-group type, as before.

A commit looks up only the block groups it allocates from or frees into, by
the key the chunk map gives (a block group is its chunk), and fails if the
tree does not hold exactly that item. The first commit of a mount writes the
superblock's `bytes_used` as the sum of every block group's `used`; later
commits move it by the net of the groups they changed (Linux
`btrfs_update_block_group`), and a failed commit makes the next one sum
again. With the audit on, every commit sums all block groups and fails if
moving the value does not give the same.
So what a small commit reads and writes follows the transaction: the leaves
of the extent, block-group, csum and free-space trees its records reach, each
once, and the (small, whole-repacked) root tree — not the number of block
groups, the size of those trees, or the number of recording passes
(`smoke_btrfs_commit_cost_tracks_change_not_tree_size`).

Tree blocks nothing references any more — replaced by a commit, or written
and replaced again inside one batch — are dropped from the node cache, which
is bounded by emptying it when it fills.

Metadata space is reserved before an operation is accepted, never inside a
commit (`write/reserve.rs`, Linux `btrfs_start_transaction` /
`btrfs_block_rsv_add`). An operation is staged only while the free metadata
space, after the operation's own fs-tree blocks, covers (a) twice the
*first-order* need of the batch with that operation in it — a bound on the
blocks the commit's own csum, extent, block-group and free-space edits can
allocate, `2 × height` per inserted item and `height` per modified one, with
the heights sampled when the batch opens — and (b) the global reserve: the
recorded size of the extent, csum, block-group and free-space trees, at least
256 blocks, at most 512 MiB and an eighth of the metadata space
(`btrfs_update_global_block_rsv`). The first-order share is a bound; the
doubling (for recording the commit's own blocks) and the global reserve are
sized, not proven, as in Linux, and a commit that still finds no space aborts
the transaction as before. Each commit reports the blocks it allocated beyond
its batch's reservation (`stats::max_reserve_overrun`).

An operation whose reservation does not fit is refused with `NoSpace` before
anything of it is staged, and reclaim runs for that operation, outside any
commit: the open batch is committed and its superblock written, which unpins
what earlier transactions freed, and the operation is retried
(`with_space_retry`, Linux `COMMIT_TRANS`); if it still does not fit, a
METADATA or DATA chunk is allocated in a transaction of its own and it is
retried again (`autogrow!` → `root_rw_grow`, Linux `ALLOC_CHUNK`); only then
does it return `ENOSPC`. (Linux tries the chunk before the commit; here the
batch has to close before a chunk can be allocated, so the commit comes
first.) After that commit, a METADATA chunk is allocated at once if the
metadata space, global reserve included, is within 2 MiB of 80% in use
(`alloc_metadata_ahead`, Linux `should_alloc_chunk`); otherwise a filesystem
whose free metadata barely exceeds the reserve would never reach the chunk
allocation and would run on short batches. A chunk is never allocated inside
`commit_txn`. Reclaiming orphans is
part of what is retried, so its `NoSpace` takes the same ladder, and it never
fails a sync or keeps the transaction timer from committing. `unlink`,
`rmdir` and the final eviction of an orphan may borrow the global reserve
when their reservation does not fit (Linux
`btrfs_start_transaction_fallback_global_rsv`, `evict_refill_and_join`), so a
full filesystem can still be emptied; the batch then commits at once.

Freeing a file's data is reserved for in steps, never for the file as a
whole (`write::DEALLOC_STEP_EXTENTS`, 16 extent items). A truncate that
drops more than a step's worth drops them from the end of the file, each
step a truncate of its own to an intermediate size, and the eviction of an
unlinked inode removes its extents a step at a time, the inode and its
`ORPHAN_ITEM` staying (with `nbytes` following) until the last (Linux
`btrfs_truncate` and `btrfs_evict_inode` around `btrfs_truncate_inode_items`,
which returns `-EAGAIN` for its caller to restart the transaction;
`evict_refill_and_join`). Each step is one staged operation, so what is
reserved at a time is a step's first-order need whatever the size of the
file, and the batch commits between steps when its reservation runs out
(`smoke_btrfs_release_reserves_in_steps`, and the `release` scenario of
`cargo narf smoke btrfs-host-rw`). Dropping all of a file's extents in one
operation priced every one of them at its worst case at once — some thirty
tree blocks an extent, 2.3 GiB for a 256 MiB file — which was refused on any
filesystem, and the chunk allocation that follows a refusal converted
unallocated space into METADATA chunks (four per attempt) before the
operation failed with `ENOSPC`. Each step of a truncate writes the inode's
size down to the start of the lowest item it dropped (Linux
`btrfs_inode_safe_disk_i_size_write(inode, control.last_size)` before each
restart), so a crash between two steps leaves the file at that size, above
the one asked for and with its old contents up to there, and nothing past
its end; Linux leaves the same, and has added no orphan item for a truncate
since v4.18. A truncate that drops no more than one step's worth of items
is a single operation in a single transaction: the file is at its old size
or its new one. An eviction walks the inode's items from its highest key
down, as `btrfs_truncate_inode_items(new_size = 0)` does for
`btrfs_evict_inode`, so its extents go from the end of the file first; a
crash between two steps leaves an orphan that the next writable mount goes
on reclaiming. The inode's `nbytes` follows the extents left and saturates
at zero (Linux `inode_sub_bytes`): an orphan whose count was already too low
is still evicted (`smoke_btrfs_eviction_survives_low_nbytes`) — eviction
runs ahead of every write, so failing it would fail them all. A directory
orphan, which Linux `btrfs_rmdir` leaves behind a crash while the removed
directory is still open, is evicted the same way
(`smoke_btrfs_directory_orphan_is_evicted`, and the `release` scenario
checks the image with `btrfs check` before and after). An orphan that still
has a name or directory entries is refused (`InvalidData`).

`fallocate` steps the same way, from the front of its range (Linux
`btrfs_punch_hole` → `btrfs_replace_file_extents`, which ends and restarts
its transaction whenever `btrfs_drop_extents` runs out of its one-item
reserve; `btrfs_fallocate` → `btrfs_prealloc_file_range`, one extent a
transaction). A punch drops at most 16 extent items a step, puts a hole item
in their place where the filesystem has no `NO_HOLES` (growing the one the
step before left) and takes their bytes off `nbytes`; the partial sectors at
either edge are zeroed with the first step. A preallocation lays down at
most 16 PREALLOC extents a step over what nothing covers and, without
`FALLOC_FL_KEEP_SIZE`, moves the size up to where the step reached
(`__btrfs_prealloc_file_range` writes `i_size` forward after each extent).
Its data space is checked against the free DATA space before the first step
(Linux reserves it up front, `btrfs_alloc_data_chunk_ondemand`), so a request
that cannot fit fails before anything changes, through the usual commit, grow
and retry. A zero-range punches a step's stretch (at most 16 items and 128
MiB) and preallocates the same stretch before the step ends, as
`btrfs_replace_file_extents` inserts the replacement for what it dropped
before it ends a transaction; it never returns success while a stretch it
punched is still a hole (an allocation that fails ends the call with the
error, and the retry after the filesystem grows starts over). So a crash in the middle leaves a punch or a zero-range done up
to a step boundary — zeros from the start of the range to there, the old data
after, the size untouched — and a preallocation done up to one, never
anything outside the requested bytes changed; an operation of one step is one
transaction. Each step but the last records where it left off
(`stats::take_step_marks`), which is how the harness's crash model knows the
states a step boundary may leave: only for an operation that took more than
one step, only those. `write::set_dealloc_step_sync` commits every step on
its own, for the crash tests of the `release` scenario
(`smoke_btrfs_fallocate_reserves_in_steps`).

A truncate or fallocate holds its inode's own lock (`MmapAnchor::content_lock`,
Linux `inode_lock`) from start to end, and excludes the running operation
one step at a time (`write::locked_step`: each step joins the running
transaction beside other operations, without waiting in the operation queue;
with the orphan reaping and the
grow-and-retry `autogrow!` gives a whole operation), yielding between steps
(`write::step_break`, Linux ending its transaction and
`btrfs_btree_balance_dirty`). Other operations of the filesystem run between
two steps (`smoke_btrfs_truncate_steps_let_others_run`); writes, truncates,
fallocates and attribute changes of the same inode take the inode lock too and
wait (`smoke_btrfs_truncates_of_one_file_serialize`). Each truncate step works
out its range from the tree as it is. An unlinked inode is evicted at its
last reference, as Linux evicts in the final `iput`: by the unlink, rmdir or
rename that dropped its last link when no handle or mapping holds it, else
by the background reaper once the last one closes (Linux's delayed iputs),
and before a `syncfs` (`BtrfsVolume::run_delayed_iputs`). Each eviction goes
four steps per join of the transaction. Evictions of different inodes run
side by side, as Linux's unlinking tasks evict theirs; claiming the inode
(`claim_for_eviction`) makes each the only eviction of its inode, and one
pass of the delayed iputs runs at a time. Writers, fsyncs and the commit
timer never evict (the timer wakes the reaper while orphans wait); an
operation out of space reaps before it retries, as Linux `flush_space` waits
for the delayed iputs. A mount evicts its recovered orphans whole
(`smoke_btrfs_rm_rf_beside_writers_truncates_and_fsyncs`).

A wait on a syscall's behalf — for an inode or directory lock, the rename
lock, the operation queue or the transaction — ends when the task is sent
SIGKILL (`narf_filesystem::killable`, Linux `inode_lock_killable` and
`mutex_lock_killable`). A truncate or fallocate killed between two of its
steps stops there, with the file at a step boundary, which is a state a crash
may leave as well.

An `ORPHAN_ITEM` whose inode still has links, or no longer exists, marks
no inode to reclaim. Recovery does with it what Linux `btrfs_orphan_cleanup`
does (`if (!inode || inode->vfs_inode.i_nlink)`): for an inode that has
links it first drops the inode's fs-verity items — Linux guards an fs-verity
enable with an orphan item, and one that never finished leaves a partial
descriptor and Merkle tree behind it (`btrfs_drop_verity_items`) — a bounded
number per operation, and then it deletes the orphan item. Kernels before
v4.18 left one behind every truncate. Answering it with an error failed
every writable mount of the subvolume
(`smoke_btrfs_stale_orphan_item_is_deleted`). fs-verity itself is not
implemented: a filesystem with the `VERITY` compat-ro bit is not mounted
read-write. An unlinked inode's fs-verity items go with the rest of its items
when it is evicted, as `btrfs_truncate_inode_items` removes every item of the
inode.

`fsync` and `fdatasync` of a regular file go through the tree-log
(`BtrfsVolume::fsync_file`, `write::tree_log`; Linux `btrfs_sync_file`): the
transaction does not commit. Staging records, per subvolume tree, the newest
generation that edited a key of each objectid and the count of the staged
operation that did; a file whose entry is gone or no newer than the last
superblock written returns at once (`skip_inode_logging`). Otherwise, under
the inode lock and joined to the transaction, the inode is logged: its
items that differ from the committed tree — the inode item, its name
references, all its xattrs, every file extent item that is new, changed or
past the end of the file, a hole for each range that lost its data, and the
checksums of the data extents the transaction created — go into the
subvolume's log tree (owner `BTRFS_TREE_LOG_OBJECTID`, generation = the
running transaction's). The inode lock is dropped, and the log is synced
(`tree_log::sync_log`, Linux `btrfs_sync_log`): a log root tree naming every
log tree is written, the last commit's superblock is waited for, and that
superblock is rewritten with `log_root`/`log_root_level`/`log_root_transid`
set — the transid is the running transaction's, the generation the log
tree's blocks carry, which recovery reads the log-root tree with — pre-flush,
then the FUA primary of each member only
(`BtrfsVolume::write_log_superblock`, Linux `write_all_supers` under
`btrfs_sync_log`): the mirrors keep the commit's image until the next commit,
and a mount takes the primary of two copies of one generation. Concurrent
`fsync`s share a sync
(`log_transid` against the synced count); an inode already in the log and
unchanged since writes nothing. A commit's superblock drops the pointer
and the transid (`read_raw_superblock`), which is the end of the log.

Log blocks are carved from the open batch's allocator and never recorded
by the commit; they, and every data extent a log names that the
transaction then drops, are pinned until the commit's superblock is durable
(`log_gen`, `batch_stage_refs`). A log block is never rewritten: each
logging copies its path from the last log root, so an interrupted sync
leaves the previous log whole. An inode logged earlier and changed since is
logged again by the next logging, and one unlinked since stays as it was
logged, so every log on the device holds each of its inodes as some
operation left it, never older than its last `fsync`
(`smoke_btrfs_fsync_log_keeps_a_file_unlinked_since`) — unless another
inode has one of its logged names by then: replay would give the name to
whichever has the higher number, so the transaction commits
(`smoke_btrfs_fsync_of_a_replacement_keeps_the_name`). A file reached
through a nested subvolume's directory is logged in that subvolume's tree
(`smoke_btrfs_fsync_in_a_nested_subvolume_is_durable`).

The transaction commits instead (`Logged::Commit`,
Linux `BTRFS_LOG_FORCE_COMMIT`) for: `notreelog`; an allocator without a
free-space tree; a subvolume created in this transaction; the log out of
metadata space; any error on the way (`log_full_commit`, Linux
`btrfs_set_log_full_commit`); and the cases Linux serves by logging more
than the one inode, which this driver does not log yet — a directory, any
inode that is not a regular file, an inode whose item carries generation 0
(replay reads that as "the inode exists"), an inode the committed tree has whose
names changed in this transaction, a new inode with an extended reference
or in a directory that is itself new, a new inode displacing a name whose
previous holder gained names in this transaction. A file with no link left
is neither logged nor committed. On a directory, and for `syncfs`,
everything staged so far is made durable (`sync_to_disk_exclusive`).
Concurrent commits share: each waits for the operations in flight only,
not for those queued behind them, and after the first has committed the
others find their generation durable and return
(`smoke_btrfs_fsync_logs_beside_running_operations`; the `release`
scenario's `group commit` crash case). `fdatasync` is not weaker: the size
and extent items a write's data is read back through are logged either way
(`smoke_btrfs_fdatasync_survives_a_later_crash`; Linux `btrfs_sync_file`
logs the same inode state for both).

At mount, `write::log_replay::replay_log` merges a pending log into the
subvolume trees as Linux does (`btrfs_recover_log_trees`), whoever wrote it
and whatever inodes it holds. The log is read whole first; its blocks and the
data extents it names are withheld from every allocator until the commit. Then
each stage runs over the log of every subvolume, the highest first, before the
next begins:

- inodes: in the ranges of indexes the log vouches for (`DIR_LOG_INDEX`) an
  entry it does not have is unlinked (`replay_dir_deletes`), the inode item is
  taken over (`overwrite_item`) with its xattrs (`replay_xattr_deletes`), and a
  regular file's extents past the logged size are dropped. An inode logged
  without a link is left out with everything logged for it;
- directory entries: a logged `DIR_INDEX` replaces what stands under its name
  or index, with its `DIR_ITEM` and the inode's reference, unless the log has
  that reference itself or the inode is not there (`replay_one_name`);
- names and extents: a logged `INODE_REF` or `INODE_EXTREF` gives the inode its
  names in the directories that exist and takes those the log does not have
  (`add_inode_ref`, `unlink_old_inode_refs`); a logged file extent replaces the
  range it covers, with a new extent item or one more reference, and the
  checksums the log has for the part the file has (`replay_one_extent`).

Every inode a name came or went of gets the number of its names as its link
count, the highest inode number first (`fixup_inode_link_counts`). One left
without a name becomes an orphan, which the mount evicts like any other; a
directory left without one loses its entries first, and one that had moved out
of it is counted after that. Names are bytes throughout. All of it is one
transaction, which reserves nothing (`btrfs_recover_log_trees`): no quota and no
bound on what the commit may need refuses a step, however long the log is, and
only space that is really used up fails the mount
(`smoke_btrfs_log_replay_many_extents_on_a_small_filesystem`). Its
commit clears the pointer; the trees of a subvolume and its snapshot take part
in it side by side, on one account of the references they change
(`FsBatch::refs`). A log whose subvolume was deleted is skipped
(`drivers/fs/btrfs/logreplay`, `src/tests/log_replay.rs`).
The read-write gate reads the log first (`log_replay::replayable`): each block
is the child of one parent and verified against it, every item is one the tree
checker accepts, and a data extent is whole sectors inside one chunk. A log
that fails there, or later in the replay, has changed nothing but free space:
the superblock is as it was
(`smoke_btrfs_log_replay_broken_log_changes_nothing`).
A mount fails under every profile if its log cannot be replayed, as
in Linux (`btrfs_replay_log`), and leaves the log in place: with what the
replay or the reading of the log failed with, or `Unsupported` (EOPNOTSUPP) for
the log of a filesystem with a member missing, which is never written
(`smoke_btrfs_degraded_mount_fails_for_a_pending_log`). The error is not
`ReadOnly`, for which `mount(8)` would try again read-only
(`smoke_btrfs_mount_fails_for_a_log_it_cannot_replay`). A filesystem the gate
refuses to write for something else, a feature say, fails with `Unsupported` as
long as it has a log.
Tests: `drivers/fs/btrfs/treelog` (`src/tests/tree_log.rs`).

Operations of different inodes run side by side (`txn_gate`, Linux
`num_writers` and `TRANS_STATE_COMMIT_START`). An operation takes its locks
first — a data operation (write, truncate or fallocate step, attribute or
xattr change) its inode's `content_lock`; a namespace change its directory's
lock, then the locks of the inodes it names, directories first, then by inode
number (`sorted_anchors`). One that may lock two directories neither of which
is in the other — every rename, and a link into another directory
(`link_to`) — takes the filesystem's rename lock (Linux `s_vfs_rename_mutex`)
before any of them; one of two parents locks both, an ancestor before its
descendant (`lock_two_directories`, `two_dirs_in_order`), then the inodes,
none of which may be an ancestor of a directory held. Only then an operation joins
the running transaction (`begin_data_op`, `begin_op`); it never waits for a lock while
joined. Namespace changes also queue on `op_lock`, which keeps new inode
numbers distinct; administrative work (subvolumes, snapshots, quota and
qgroup changes, remount, device replace, orphan recovery at mount) queues
there and closes the transaction for its whole span (`begin_admin`). Device
replace commits first and copies under the closed transaction: Linux lets
writers in and sends what they write to both devices, and NARF has no such
write path. A commit closes the
transaction: it waits for every joined operation to leave and lets none join
until it is done, ahead of the joiners that arrived after it. A joined
operation that needs a commit or a chunk of its own (`with_space_retry`, a
batch that must commit, growth, a shared tree made private) steps out, closes, does it
and joins again (`VolCore::exclusive`). No two evictions of one inode run
at once (`claim_for_eviction`), and one pass of the delayed iputs runs at a
time (`reaper`). Tested on four CPUs
(`smoke_btrfs_concurrent_creates_get_distinct_numbers`,
`smoke_btrfs_cross_dir_renames_do_not_deadlock`,
`smoke_btrfs_rename_up_against_rmdir`,
`smoke_btrfs_sibling_directory_renames_do_not_deadlock`,
`smoke_btrfs_orphan_eviction_beside_lookups`,
`smoke_btrfs_quota_two_concurrent_writers`).

Space a batch allocated and dropped again before any commit recorded it — a
sealed tree block a published root named, a data extent an overwritten file
named — returns to the batch's allocator only once nobody but the staging
operation can still walk the root that named it (`readers_quiet`): no reader
epoch active, no root pinned, and no other operation joined. The joined
count is what covers the write paths, which sample `fs_tree_root()` and walk
it with no reader epoch but always joined or with the transaction closed;
spans that are neither (lock-free reads, the tree log, `load_inode`, a data
write stepped out for its I/O) take the reader epoch instead, entered before
the join is given up (#3941). Tested by
`smoke_btrfs_batch_reuse_waits_for_joined_operations` and
`smoke_btrfs_rename_beside_overwrites`.

Filesystem constructors execute without the registry lock held. Missing
sources return `FsError::NotFound`; failed construction publishes no mount.
Device ownership remains pinned by the returned filesystem instance.

A volume about to be mounted read-write runs `rw_gate` after the chunk map is
loaded and before anything can write (log replay, the commit timer, any VFS
operation), once per shared core (`registry`); a core mounted read-only
runs it without the sharing walk over every metadata extent item, which
runs before its first read-write request (`ensure_sharing_checked`); a
refusal makes the core
read-only for its lifetime, is logged, and makes later read-write mounts of
it fail. A read-write `mount -t btrfs` that cannot be honoured returns
`FsError::ReadOnly` (EROFS), except for a log that cannot be replayed (above).
A mount requested read-only replays a pending log all the same and is
read-only afterwards (`smoke_btrfs_read_only_mount_replays_the_log`); on a
device that takes no writes it fails with EIO, and a read-write one with
`ReadOnly` (Linux `btrfs_replay_log`, "log replay required on RO media"). With
`rescue=nologreplay` (or `norecovery`, `nologreplay`), which only a read-only
mount may have (`MountOptions::check`), the committed trees are shown without
it, with a warning, and the log stays for the next mount: files fsynced after
the last commit show their committed state there. The root mount adds the
option under `narf.disks=root-ro`, where nothing may write to the disk.
Such a core never becomes writable: a read-write
remount, or a second mount that asks for one, is `InvalidData` (EINVAL, Linux
`btrfs_remount_rw`), or `ReadOnly` if a device takes no writes
(`smoke_btrfs_pending_log_keeps_a_read_only_filesystem_read_only`).
Data extents are allocated only from DATA block
groups and tree blocks only from METADATA ones. A write through an open file
uses the inode item from the tree, never the node's cached copy.

Subvolume trees are reference counted as Linux counts them: every committed
block a subvolume COW replaces first goes through `update_ref_for_cow`
(`backref.rs`), so a block or data extent another tree (a snapshot, a
reflink, a relocation tree) still references is never freed, and the extent
tree's inline and keyed backrefs always add up to each extent's `refs`.
Every tree of a transaction decides from the committed counts plus what all of
them changed so far (`FsBatch::refs`, Linux's delayed refs), so two trees that
share blocks — a subvolume and its snapshot — are written side by side in one
transaction (`smoke_btrfs_subvolume_and_snapshot_written_in_one_transaction`).
Independently, every commit audits each tree block it is about to free
against the extent tree (refs 1, one inline TREE_BLOCK_REF, no unreleased
FULL_BACKREF or relocation flag) before writing anything, and aborts
read-only otherwise. A ROOT_ITEM's generation changes only when its root
block moves. A superblock copy and every tree node reach the device as one
request. Lock-free readers verify each child against its parent pointer
(generation, level, owner, first key) and retry from the live root. A tree
block or a sector of data that no copy has as it should be is `EIO`
(`volume::DAMAGED`, `btrfs_read_extent_buffer`). Every node
read from the device passes `tree_checker::check_block` before it is cached or
used (Linux `btrfs_check_leaf` and `btrfs_check_node`: counts, key order, item
bodies, child addresses, the written flag, and every item by its key type as
`check_leaf_item` checks it: inodes and their names, directory entries, xattrs,
file extents, checksums, roots, orphans, chunks, devices, block groups, extents
with their references, and free space), and every node passes it again before it is
written (`btree_csum_one_bio`): one that does not is `InvalidData`, nothing of
that write reaches the device, and a commit it belongs to aborts. The chunks in
the superblock are held to the same (`tree_checker::check_sys_chunks`, Linux
`validate_sys_chunk_array`) before the first tree block is read. Only a root
may be empty, and of the trees that are never empty not even that. A walk
refuses a leaf that does not begin after the one
it left, so it ends after at most as many steps as the tree has blocks. A
commit's descent (`PathCow`) goes one level down with every step and checks
each committed block against its parent as a reader does
(`smoke_btrfs_commit_descends_to_a_leaf`). The root readers sampled has no
parent to check against, so it is pinned (`BtrfsVolume::pin_live_root`) and
the allocator never hands it out while a reader walks from it. Under
`narf.disks=root-rw` the whole-tree growth/balance path never runs; a full
space allocates one SINGLE/DUP chunk by path COW instead
(`write::alloc_chunk`, Linux `btrfs_alloc_chunk`, placed below the device's
btrfs `total_bytes`) of the type that ran short (`write::root_rw_grow`),
only when every chunk of that type has the same SINGLE or DUP profile,
and a device with no hole left is ENOSPC. A batch never stages an operation
that would leave less free metadata than its own commit may need
(`write::commit_meta_reserve`: a 256-block floor plus one block per four
reference/block changes), so a commit does not run out of space; one that
still does aborts read-only. NARF's own
shared-root snapshot ioctl is refused, and full qgroups
are left inconsistent with a rescan pending instead of being recounted. The
last view of a writable core commits what it holds.

An operation that stages more than once — a truncate or fallocate that
zeroes a partial sector before changing the size, a write past EOF that
first zeroes the old last sector's tail (Linux `btrfs_cont_expand` →
`btrfs_truncate_block`, also when a compressed extent backs that sector) —
holds commits (`VolCore::hold_commits`) so its stages land in one
transaction; a batch it fills commits after it (`write::flush_if_full`).
An ENOSPC retry still syncs between attempts. A fallocate inside an inline
file's first sector preallocates nothing there.

Testing: besides the in-kernel smokes, `cargo narf smoke btrfs-host-rw` runs the
driver in a host process (`verification/btrfs-host`) against
`mkfs.btrfs --rootdir` fixtures shaped like a CachyOS root and
`testdata/fixture-snapshots.img.sparse`, mounted exactly as a
`narf.disks=root-rw` boot mounts them. A seeded random workload is checked
against a model through NARF, `btrfs check` (with data csums) and
`btrfs restore` of every subvolume and snapshot; the recorded
write/flush/FUA stream is replayed at bounded cut points (`--exhaustive`:
every flush) with volatile writes dropped or torn, and each crashed image
must pass `btrfs check` and remount with exactly a committed state. The
`regress-*` scenarios are minimal reproductions of bugs it found. The `scale`
scenario builds the shape of an installed root on a sparse image — 320
mostly-full 1 GiB DATA block groups with some 370,000 single-sector free
extents spread over them, three-level free-space and extent trees —
runs a desktop-like workload in small transactions (save-file
loop, log appends with fsync, bursts of creates and unlinks), and reports per
commit the nodes visited and written per tree, the recording passes, the
blocks allocated beyond the reservation and the wall time. The `overwrite`
scenario builds files of 1,000 to 16,000 single-page extents (one written
in a shuffled page order), overwrites pages at random and in file order,
and fails if the fs-tree nodes visited, the nodes read from the device or
(loosely) the time per overwrite grow with the file's extent count; it also
reports sequential-write throughput in 128 KiB and 4 KiB calls. The `release`
scenario truncates and unlinks files of 1, 1,000 and 100,000 extents on a
6 GiB filesystem, and the 256 MiB truncate and 1 GiB unlink that found the
defect: each must succeed without a METADATA chunk being allocated, and no
step may reserve more than a step's worth. It then commits every step of a
truncate (to nothing, to an extent boundary, into an extent) and of an
unlink on its own and replays the write stream with a crash at every flush:
each image must pass `btrfs check` and remount with the file at one of the
step sizes.

`cargo narf smoke btrfs-cycles [--cycles 50] [--seed N] [--jobs N]` runs the
in-kernel driver through many mount lifetimes in one boot per guest
(`src/cycles.rs`, entered as `narf.rootrw_interop=cycles`). The host builds a
CachyOS-shaped root (16 KiB nodes, crc32c, block-group + free-space tree,
`--compress zstd:1`, default `@` plus `@home`, `--rootdir` seeds) in a GPT
partition on NVMe with 512-byte LBAs and boots it under `narf.disks=root-rw`
(designated root, root-rw `rw_gate` profile). The guest detaches `/`, then
per cycle mounts `@` and `@home` through the `mount -t btrfs` constructor,
verifies every file and directory of all earlier cycles against a model,
runs a seeded workload (create inline/medium/multi-MiB files, overwrite,
append, truncate up/down, punch, fallocate, rename over, hard links,
mkdir/rmdir, fsync, write+fsync+rename replace), syncs, and drops every
reference: the shared core must be gone before the next mount reads the
volume back from disk. After the last cycle the host runs `btrfs check
--check-data-csum` and `btrfs restore` on every image and compares the
result with the manifest the guest printed. `--jobs` guests (direct
`-kernel` boot, `-smp 1`, 1 GiB each, own image copy, seed + job index) run
in parallel; the default run finishes in well under three minutes.

Every read or write of a member device is one scatter-gather request over the
caller's own pages (`src/bio.rs`, Linux `btrfs_submit_bio` → `btrfs_map_bio`),
and nothing of the volume is held across a device round trip: N readers have
N requests at the device, and how many are in flight is the device queue's
business, not the volume's (it once serialised every read, exec and page
fault of a mount behind one 64 KiB coherent buffer per member;
`smoke_btrfs_sg_concurrent_readers_overlap`). A buffer the device cannot take
in place — outside the kernel direct map, starting or ending inside a device
block (read-modify-written under a per-member lock that serialises only such
runs), a segment the device refuses, or a plain reader's wait that SIGKILL may
end — goes through a bounce of order-0 frames the page list owns, so a
request a killed reader abandoned completes into frames that outlive it
(`io/` `PageList::with_owner`;
`smoke_btrfs_coherence_killed_reader_leaves_the_device_wait`). A node and a
superblock copy are one request each whatever the logical block size (the
block layer splits only to the device's limits), so the FUA primary
superblock is never torn into per-block writes. A commit writes every new
node — and every mirror of one — in flight together (`write_nodes`,
`bio::join_all`, which waits for every request even after a failure) and
then the superblock exactly as before: pre-flush, FUA primary, mirrors.

Read repair never writes over a block anything references other than with
the bytes every mirror of it must hold. btrfs never rewrites a referenced
tree block or data extent in place (Linux repair relies on the same), and
NARF's own rewrites of a logical range are: a batch's blocks written out per
operation, each sealed once published (`CowState::sealed`) and COWed to a
fresh address by the next operation, so a published block is written once;
commit write-out of fresh blocks (`write_nodes`); data always to fresh
extents (no `nodatacow`; PREALLOC is carved, never written in place); chunk
relocation copying a chunk to new stripes and swapping its mapping. What can
change a range between a bad read and its repair is a free and reallocation
(a lock-free reader of an older root still reaches the block) or a write in
flight. So a repair writes the bad copy only when all of these hold
(`smoke_btrfs_repair_*`):

- the filesystem is writable and healthy — not read-only (`sb_rdonly` in
  `btrfs_repair_io_failure`), not degraded, not aborted — and verifies
  checksums;
- the range is a direct copy of a non-RAID5/6 chunk, inside one stripe, and
  the bad copy's physical range covers no superblock copy (superblocks are
  repaired only by a commit). RAID5/6 is not repaired (skipped, counted);
- no write to any byte of the logical range is in flight, and none can start
  until the repair finishes: every logical write (`write_stripes`, hence
  `write_logical` and `write_nodes`) registers its range for its duration
  and waits for an overlapping repair; a repair registers its own range only
  when no write overlaps, else skips (`skipped_busy`). A chunk mapping swap
  (`replace_chunk_item_mapping`) registers the chunk's range, and the repair
  resolves the mapping only after registering, so it never writes through a
  stale mapping to physical space a relocation released;
- under that exclusion, the good copy re-read from the device is
  byte-identical to the bytes verified (a range freed, reallocated and
  rewritten since no longer matches: `skipped_changed`), and the bad copy
  re-read still fails the check it failed (a copy that verifies now is left
  alone, even if it differs).

The repair therefore writes exactly what the good mirror holds at that
instant, with no write to the range able to land in between. Its own reads
are not killable; a repair future dropped mid-write (only through
cancellation of the reading operation, which the write path does not yet
make safe in general) can leave its device write in flight after the range
is released — the same exposure as any dropped write future.

Relocation (balance, device removal) and device replace copy what they read
verified, never the raw first copy (`read_chunk_verified`): a tree block by
its bytenr, checksum and content, a data sector by its stored checksum, each
from the first good copy, which repairs the bad one — Linux relocation reads extents
through the verified paths, and `btrfs_dev_replace` copies through scrub. A
replaced member's stripe of a striped profile (RAID0/10/5/6) is copied piece
by piece through the logical addresses it holds (`copy_striped_member`): a
RAID10 piece from its other copy, a RAID5/6 data piece rebuilt from its full
stripe, a RAID5/6 parity piece recomputed from the verified data of its full
stripe (scrub's `scrub_raid56_parity_stripe` checks parity the same way). A
piece with no good copy (RAID0, or every copy bad) fails the operation
instead of being copied; Linux scrub skips writing such a sector and reports
it. Free space and unchecksummed data are copied as they are. Tests:
`smoke_btrfs_balance_does_not_propagate_a_corrupt_copy`,
`smoke_btrfs_replace_raid{1,10}_does_not_propagate_a_corrupt_copy`,
`smoke_btrfs_replace_raid{5,6}_rebuilds_a_corrupt_stripe`,
`smoke_btrfs_replace_raid0_refuses_a_corrupt_stripe`
(`drivers/fs/btrfs/lifecycle`).

A write-path future dropped at any await point leaves the filesystem
consistent (`smoke_btrfs_dropped_write_path_future_leaves_the_commit_clean`,
`drivers/fs/btrfs/race`). A killed task's operation is handed off to finish,
so this is only reached by cancellation, but the property is kept anyway:
an operation dropped before staging leaves its batch as it was (the COW
snapshot is parked in the batch; only allocator carve-outs of unreferenced
blocks leak until the commit); a batch commit dropped before it publishes
puts its batch back for the next flush (`UnfinishedCommit`: the publish in
`commit_txn` is one synchronous step, everything before it is fresh block
writes), and one dropped after it is done in memory; a staged
superblock whose write was dropped is put back (`write_staged_super`), so
committed transactions still become durable at the next sync; a commit's
write-out dropped half-way stays queued and is finished by whoever next
needs it (§8). A multi-step operation (truncate's tail zeroing then its size
change) dropped between steps commits the steps it staged; that is not yet
rolled back (§8 says why the hand-over does not change it).

A commit, a write to the log tree, whoever has the volume to itself (`exclusive`) and the
write-out of a commit allocate in a `NO_FS` scope: reclaim may have to wait for a commit.
Linux passes `GFP_NOFS` there, or has a scope as well (`btrfs_iget_logging`,
`create_pending_snapshot`).

## 5. Architecture notes

The registration interface is shared by x86_64 and aarch64. Volume construction
uses the existing async block I/O implementation through the scheduler bridge.

## 6. Dependencies

`narf-filesystem`, `narf-block`, `narf-scheduler` and the driver runtime.

## 7. Stage assignment

Stage 4: persistent filesystem compatibility.

## 8. Open questions

### Commit stages and the UNBLOCKED hand-over (Linux `transaction.c`)

A commit (`flush_batch_from` → `commit_batch` → `commit_txn_inner`) holds
the transaction closed (`txn_gate` close) and `txn_lock` only while it
freezes and publishes its trees; its write-out runs with the transaction
open again, so new operations join the next transaction instead of waiting
for the previous one's I/O (soak 3cde4aa39 had 24 tasks queued at
`batch_begin` behind a write-out, fsync taking tens of seconds). The stages
and their Linux counterparts (`fs/btrfs/transaction.c` in the reference
tree):

| Linux | NARF |
|---|---|
| RUNNING: `join_transaction`, `num_writers++` | `txn_gate::join` (+ `op_lock` for namespace ops), `batch_begin` |
| COMMIT_PREP: wait for `prev_trans` to reach TRANS_STATE_COMPLETED (2326–2345), new writers still join | `flush_batch_from` (transaction not closed by the caller): `finish_write_out` before closing |
| COMMIT_START / COMMIT_DOING: no new joins, wait for writers, run delayed refs, `commit_cowonly_roots`, `switch_commit_roots` | `VolCore::exclusive` closes; `commit_txn_inner` up to the publish: tree updates, node stamping, superblock image (`bytes_used` summed over the dirty extent tree) |
| frozen dirty extent buffers stay in memory until written (`btrfs_uninhibit_all_eb_writeback`, 2580) | every new node of the commit is a **dirty** node-cache entry from the freeze to the end of its write-out (`NodeCache::mark_dirty`): outside the budget, never evicted, invalidated, forgotten or replaced by a device fill; written, it becomes an ordinary clean entry; a commit that fails before publishing discards them (`DirtyNodes`) |
| UNBLOCKED: `running_transaction = NULL`, wake `transaction_wait` (2561–2566) | publish (`queue_write_out`, then `pin_extent` of what the commit freed, `commit_roots`, `publish_subvol_root`, `set_free_view`, `forget_node` of replaced blocks), then the close and `txn_lock` drop: the next batch opens at gen+1 on the published roots and free-space view, minus pinned extents |
| `btrfs_write_and_wait_transaction` (2584), `write_all_supers` (2591) | the **write-out lane** (`BtrfsVolume::finish_write_out`): one queued `WriteOut` (nodes, superblock image) at a time; `write_nodes`, then the image is staged (only now: a staged image is always the newest fully written commit) and written when due (`MAX_STAGED_COMMITS`) |
| SUPER_COMMITTED / COMPLETED, `btrfs_finish_extent_commit` (extent-tree.c) | `write_staged_super` → `note_durable` → `unpin_through(gen)`: pins carry the generation that freed them, and a superblock releases only those at or below its own |
| `cleanup_transaction` / `btrfs_handle_fs_error` on a write-out error (`scrub_continue`) | a failed write-out aborts the filesystem (loudly: every operation since the last durable generation is lost), puts the batch's subvolume roots back to the last durable commit (`WriteOut::rollback`), and a batch opened over it is dropped at its flush instead of committed (`flush_batch_closed`) |

Who finishes the write-out: the committer, once the transaction is open
again (`flush_batch_from` for an operation whose batch must commit; `commit_through` for `fsync`/`syncfs`/`msync`), or — if that
caller's future was cancelled — whoever next needs it: every commit before
it starts (`commit_txn_inner`, so every other transaction run under
`exclusive` sees it complete), administrative work (`begin_admin`, which
reads and writes the device directly), `write_staged_super` and so every
sync, and the last-unmount commit (`core_is_dirty` counts a queued
write-out). The `WriteOut` stays queued until it has succeeded, so a
cancelled write-out is redone from the start (rewriting a node with the
same bytes is harmless). A caller that keeps the transaction closed across
a flush (`sync_to_disk`, administrative work) gets the commit complete,
write-out and all, as before the hand-over.

Durability waits: `commit_through(target)` first finishes a write-out that
may already carry `target`, then — only if `target` is still in the open
batch — closes the transaction for the freeze alone
(`flush_batch_handing_over`) and waits for the write-out and superblock
outside it. A change staged after a hand-over belongs to the next
generation and is covered by the next commit, never reported durable on the
earlier superblock. Waits inside an operation stay non-killable; a killed
task's operation is no longer queued behind a write-out because nothing it
waits for (the gate, `txn_lock`, `fs_batch`) is held across one.

Tests (`drivers/fs/btrfs/commit`, `src/tests/commit_handover.rs`):
dirty node-cache entries survive invalidation, eviction, shrink and a
device fill; a cancelled write-out is finished by the next sync, and a crash
image cut before it shows the old generation; with a write-out held
(`WRITE_OUT_HOLD`), a new operation completes, an fsync after the hand-over
logs its file and waits for the commit its log hangs off, and crash images
cut during, between and after show the old generation, the new one, or the
new one with the log replayed; a failed
write-out with a later batch open aborts and leaves the device at the last
durable generation. `smoke_btrfs_superblock_releases_only_its_own_pins`
covers the per-generation pins.

A multi-step operation (truncate's tail zeroing then its size change)
dropped between its steps still commits the steps it staged. The hand-over
does not change that: what is missing is a savepoint inside the batch, and
other inodes' operations stage into the same batch between the steps, so
putting the batch back to its state before the first step would lose them.
Linux has no such case (a truncate is not cancellable); a killed task's
truncate is handed off and finishes.

### Data written outside the transaction (Linux ordered extents)

A file write (`cow_write_file_once`) writes its data holding no transaction
lock, as Linux writes a buffered write's delalloc range through an ordered
extent (`cow_file_range` reserves the extent, the bio goes out with no
transaction handle, `btrfs_finish_ordered_io` inserts the file-extent item
and checksums). Per extent: carve it from the open batch's allocator under
`fs_batch`, held only for the carve; withhold it from every allocator
(`hold_inflight_data`, part of `pinned_ranges`) — the batch it came from may
commit without it; write the data with the operation stepped out of the
running transaction (`step_out_for_io`; not while `hold_commits` keeps a
multi-stage operation in one transaction). Then join again and stage the
file-extent items, checksums and inode, at the generation of whichever
batch is open then, with the qgroup reservation taken at staging.

Invariants: nothing records an extent whose data is not on the device
(staging follows the completed write, and a superblock's pre-flush makes it
durable); a reader sees the old extents until staging; the caller's inode
lock keeps truncate, punch, fallocate, fsync and other writes of the file
out until it is staged; a failed or abandoned write stages nothing and
gives its carve back (the carving batch frees it at its commit; the
withholding ends); a killed task's write is handed off and finishes. Tests:
`smoke_btrfs_data_write_holds_no_transaction_lock` (another file's write, a
create and a commit complete while a data write is held; a crash image then
holds the old data; the held extent is not reused),
`smoke_btrfs_abandoned_data_write_returns_its_extent`.

The named mount path retains the implementation's existing format and option
limits; registration does not add support for further on-disk features.

A btrfs directory's access ACL is read from the xattr tree on every
create and delete in it (`acl_of_dir`): there is no per-inode ACL cache like
Linux's `i_acl`, and `DirOps::access_acl_present` stays "unknown", so the
mode-only fast path of `dir_mode_permits_write` is never taken on btrfs.

The create paths install an inherited access ACL through `set_xattr`, so it
passes `posix_acl_update_mode`; Linux's `btrfs_init_inode_security` stores it
directly. The mode is the same (it already came from `posix_acl_create`),
except that a setgid bit a new directory inherited is dropped when its
creator is neither in the directory's group nor capable — Linux keeps it.

A transaction's commit cannot allocate a chunk. Admission keeps it from
needing one: every operation is refused with `NoSpace` unless the free
metadata of the allocated block groups covers the global reserve and twice
the batch's first-order need, and the refusal commits, then grows the
filesystem between operations (`autogrow!`, `write::locked_step`). Linux
can also allocate a chunk inside a transaction (`btrfs_reserve_metadata_bytes`
→ `flush_space(ALLOC_CHUNK)`, the block group created by
`btrfs_create_pending_block_groups` at commit). Doing the same here would take:
the batch's allocator adopting a chunk allocated within the batch (its
free-space view extended, the chunk's own tree items staged as edits of the
same transaction rather than committed by a separate `alloc_chunk`
transaction), the chunk-tree, device-tree and block-group edits joining the
commit's fixed point, and a test in which a batch runs out of metadata at
commit with unallocated device space left.
