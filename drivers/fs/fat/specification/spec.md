# Specification: FAT Filesystem Driver

## 1. Purpose & scope

This driver provides a clean-room implementation of the FAT (File Allocation Table) filesystem family (FAT12, FAT16, FAT32) for NARF.

- **Scope:** Read/write access to FAT volumes, support for long file names (LFN), integration with NARF VFS and Page Cache.
- **Out of Scope:** exFAT support (separate driver), on-disk repair (fsck), compression/encryption.

## 2. Assumptions

- The underlying block device provides `BlockCap` with 512-byte to 4096-byte sectors; a named
  mount of one with larger blocks is `EINVAL`.
- The VFS handles path resolution and capability derivation; this driver handles the on-disk format mapping.
- Memory for metadata and data buffers is managed via NARF's DMA/Page Cache abstractions.

## 3. Public interface

`register_fstypes()` installs `fat`, `vfat`, `fat16`, `fat32` in the shared named-mount
registry without constructing a volume. Both mount syscall APIs invoke the
registered constructor with a block source and options, then attach its returned
`Arc<dyn FsInstance>` in the caller's namespace.

The driver implements the `FileSystem` trait from `narf-filesystem`.

File and directory `fsync` (including `fdatasync`) and `syncfs` call
`FatVolume::sync` (Linux `fat_file_fsync`): write every dirty FAT sector to
every FAT copy, write FSInfo's free count and next-free hint when they
changed (`fat_clusters_flush`), then drain the device through
`BlockDevice::flush_result`, preserving any `BlockError` as `FsError::Io`.
Data, directory, FAT and FSInfo writes are ordinary cached writes (no FUA);
sync is the durability boundary, as on Linux. It does not turn a sequence of
FAT metadata writes into a crash-atomic transaction. Same-directory rename
currently requires an absent target.

### FAT entry access (`fatent.rs`, Linux `fs/fat/fatent.c`)

```rust
impl<B: BlockDevice + 'static> FatVolume<B> {
    pub async fn next_cluster(&self, cluster: u32) -> Result<FatEntry, FsError>;
    pub async fn update_fat_entry(&self, cluster: u32, value: u32) -> Result<(), FsError>;
    pub async fn allocate_cluster(&self) -> Result<u32, FsError>; // NoSpace when full
    pub async fn free_chain(&self, start: u32) -> Result<(), FsError>;
    pub async fn count_free_clusters(&self) -> Result<u32, FsError>;
    pub async fn writeback_fat(&self) -> Result<(), FsError>;
    pub async fn flush_fsinfo(&self) -> Result<(), FsError>;
    pub async fn sync(&self) -> Result<(), FsError>;
}
```

Entries are read and changed in a per-volume cache of primary-FAT sectors
(at most 1 MiB, least-recently-used clean sectors evicted); a miss reads a
run of FAT sectors in one request (4 KiB ahead on a chain walk, the I/O
buffer's worth on an allocation or free-count scan). `update_fat_entry` and
`free_chain` only change the cache; `writeback_fat` writes the dirty sectors
to every FAT copy. An entry outside `2..max_cluster` is `FsError::Io`.
`allocate_cluster` is `fat_alloc_clusters` for one cluster; a full volume is
`FsError::NoSpace`. The free count follows every allocation and free once it
is known. The former `free_cluster` and the public `fsinfo` field are gone:
the allocator state lives behind the volume's `fat` mutex.

Under root disk policies, FAT reports the block guard's read-only state
at mount time. The root disk's verified EFI partition mounts writable by
default on a `root-rw` boot; `root-ro` keeps it read-only. The
per-request block guard continues to enforce revocation after mounting.

### Persistent boot log (`bootlog`)

`narf.bootlog=<token>` (8..=64 of `[A-Za-z0-9_-]`; absent or `off` =
disabled) arms a `Stage::Late` task that appends the kernel log store to
`/narf-boot-<n>.log` on the boot medium:

```rust
pub const ARG: &str = "narf.bootlog";
pub const MARKER_FILE: &str = "NARFLOG.ID";
pub const MAX_LOG_BYTES: u64 = 4 << 20; pub const MAX_LOGS: u32 = 32;
pub fn parse_config(value: Option<&str>) -> Result<Config, &'static str>;
pub fn candidate_allowed(device_name: &str) -> bool;   // usb-msc* only
pub fn marker_matches(contents: &[u8], token: &str) -> bool;
pub fn next_log_index<'a>(names: impl IntoIterator<Item = &'a str>) -> Option<u32>;
pub async fn open_session<B>(volume: &Arc<FatVolume<B>>, token: &str, cap: u64,
                             header: &[u8]) -> Result<Option<Session>, Error>;
impl Session { pub async fn append(&mut self, bytes: &[u8]) -> Result<usize, FsError>; }
pub fn start() -> narf_init::InitResult;               // the initcall
```

Only USB mass-storage devices are opened, and only a FAT volume whose root
`NARFLOG.ID` first line equals the token is written; the volume is mounted
privately, never in the VFS. Each boot creates one file and only appends,
bounded by `MAX_LOG_BYTES` (a truncation note is written once). Flushes run
every 1 s for the first minute after arming, then every 5 s, each ending in an
fsync of the log file (FAT writes are not FUA); a final flush
bounded at 3 s runs through `narf_console::set_persist_hook` on a panic or a
fatal exception, as the last saver, and before reboot/power-off. Arming sets
1 MiB of memory aside for the flush of a panic (`memory/` panic reserve), so
that one takes no lock of the heap. `narf.bootlog.selftest=panic` panics after
the first flush (QEMU validation of the panic path only).

### Key Structs

- `FatFileSystem`: Root structure representing a mounted FAT volume.
- `FatNode`: Implementation of `VNode` for FAT files and directories.

## 4. Invariants

- **Geometry:** a mount uses only a boot sector `Bpb::is_valid` accepts, the
  checks of Linux `fat_read_bpb` and `fat_fill_super`; any other is
  `InvalidData` (`EINVAL`). Those checks alone decide: the 0xAA55 signature
  is not looked at. A logical sector may be larger than the device's block
  (up to 4096 bytes), and all sector numbers are the volume's; a smaller one
  is `EIO`. `Bpb::data_clusters` is the volume's cluster
  count: what the data area holds, but never more than one FAT has entries
  for. A volume is FAT32 when only the 32-bit FAT size is set, FAT12 or
  FAT16 by its cluster count. A cluster outside the volume, from a
  directory entry or a FAT link, is `EIO`. The high half of an entry's first
  cluster counts on FAT32 only.
- **FAT Chain Integrity:** No cluster chain shall contain cycles. Any detected cycle results in an `EIO`.
  A file may reuse its last logical-to-physical cluster position for forward
  reads and writes while the chain head and volume mapping generation match.
  Changing a FAT entry in the cache, other than allocating a free cluster
  (free to end-of-chain) or extending a tail (end-of-chain to a link),
  invalidates prior positions, under the `fat` mutex, with no await between
  the change and the invalidation. A raw `write_sector` into the primary FAT
  also invalidates them; the FAT itself is written only by write-back.
- **FAT cache:** every FAT entry read or change goes through the volume's
  FAT sector cache under the `fat` mutex (Linux `lock_fat`). Write-back
  writes each run of consecutive dirty sectors as one request per FAT copy,
  the primary first, and runs when the operation that dirtied the FAT ends
  (write, truncate, unlink, rmdir, mkdir, and a create or rename that grows
  its directory), when more than a sixteenth of the cache is dirty, and at
  sync. That write-back is submitted before the directory entry that points
  into the changed chain. Lock order: `removed_writer` before `fat`,
  `fat` before `io`, `rmw` before `io`; `fat` and `rmw` are never held
  together.
- **Memory:** every operation of the VFS that takes one of these locks allocates in a `NO_FS`
  scope (`GFP_NOFS`, as in `fat_cache_alloc`): reclaim enters no filesystem for it and
  no process is killed. A mount does not, as nobody else has the volume yet.
- **Removed files** (`fat_evict_inode`): a file or directory that is removed
  keeps its clusters until nothing has it open any more. Its nodes share its
  size, its first cluster and its times, and go on reading and writing it; no
  other file gets the clusters meanwhile. It has a `st_ino` and a page-cache
  generation of its own from then on, as another file can get the slot of its
  entry. A removed directory has no names and gets none (`ENOENT`). The last
  close does no I/O: the flusher frees the clusters, or before that an
  allocation, a `statfs`, a sync or the unmount. A name-cache entry that is
  gone holds its file until its grace period ends, which `statfs`, `syncfs`, a
  remount and an allocation that finds nothing free wait for (`rcu_barrier`). A
  remount read-only is `EBUSY` while a removed file is open, unless an error
  made the volume read-only (`errors=remount-ro`). After a power cut the
  clusters are allocated to no file, as on Linux, and `fsck.fat` finds them:
  no sync marks the volume cleanly shut down while there are any.
- **Allocation:** the scan for a free cluster starts after `prev_free`, the
  cluster handed out last, and wraps at `max_cluster`. At mount `prev_free`
  is FSInfo's next-free field modulo `max_cluster`, raised to 2 when below
  it, or 2 without FSInfo (every FAT width keeps it in memory); FSInfo's
  free count is used only when it does not exceed the cluster count. Sync
  writes `prev_free` back as the next-free hint, as Linux does.
- Aligned full-sector file reads and writes span the physically contiguous
  clusters from the current position in one request, up to the volume's
  128 KiB DMA buffer (a write extends the chain while it looks ahead). A
  queue rejecting a multi-sector request makes the volume use one sector per
  request from then on. A partial sector still uses the serialized
  read-modify-write path. No data or metadata write uses FUA.
- **Failed writes:** a write or grow that fails partway frees every
  cluster it linked past the size that stands afterwards, the head of a file
  that was empty included (Linux `fat_write_failed` →
  `fat_truncate_blocks`). A write that moved some bytes before the failure
  returns their count, and that size is published (`generic_perform_write`).
  The head of an empty file is stamped into its entry only after the write
  succeeds, so this is what keeps a failed first write from orphaning it.
- **Directory positions** (`fat_readdir`): `readdir_async` positions are
  byte offsets in the directory — an entry at its first slot (the start of
  its LFN run), its `next` the slot after its short entry. Position 2 is
  byte 0 (the root's `fake_offset`; a subdirectory's on-disk `.` and `..`
  come first there); any later position that is not slot-aligned is
  `NotFound` (ENOENT). Unlink only marks slots deleted and create fills free
  slots in place, so no entry's position moves while it stays linked.
- **Atomic Metadata Updates:** Directory entry updates and FAT chain allocations must be ordered to prevent data loss on crash (as much as the format allows).
- **Concurrency:** Multiple readers allowed; single writer per file/directory (gated by VFS caps).

## 5. Architecture notes

- **Async-First:** All I/O operations are async and integrated with the NARF executor.
- **Zero-Copy:** Directory entries are parsed directly from DMA-mapped sectors when possible.
- **LFN Handling:** Long file names are supported using the "hidden" directory entry sequence described in the Microsoft spec.

## 6. Dependencies

- `narf-block`: For low-level block I/O.
- `narf-filesystem`: For VFS traits and types.
- `narf-lib`: For basic primitives.

## 7. Stage assignment

- **Stage 4:** "Compatibility" - FAT is required for interoperability with external media and UEFI boot partitions.

## 8. Open questions

- **Write Caching:** resolved: write-back FAT sector cache, written at the end of each mutating operation and at sync (see §4). NARF has no flusher thread, so there is no age-based write-back; a periodic one would let the per-operation write-back go.
- **Unmount (resolved):** the last unmount of a volume syncs it before `umount` returns (filesystem spec §3.5.2, Linux `generic_shutdown_super` → `sync_filesystem` → `fat_sync_fs`), so FSInfo changed since the last sync is written; a lazily detached volume is synced when its last open file closes, and a remount syncs first as `fat_reconfigure` does.
- **Character Encoding:** How to handle UTF-16 in LFNs relative to NARF's UTF-8 internal strings?

## References

This implementation is derived solely from the following public documentation:

1. [Microsoft FAT Gen1 Specification (v1.03)](https://download.microsoft.com/download/7/0/3/70320475-7281-420b-8594-531a7bc86e42/fatgen103.pdf)
2. [UEFI Specification (v2.10, §13.3)](https://uefi.org/specs/UEFI/2.10/13_Protocols_Media_Access.html#file-system-format)
3. [OSDev Wiki (FAT)](https://wiki.osdev.org/FAT)
