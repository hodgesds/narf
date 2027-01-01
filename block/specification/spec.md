# block — Specification

> Status: **v1.0** (Stage 4 design lock). v0.1 outlined the
> queue-based block surface; v1.0 locks the page-cache home,
> request-fairness model, barrier semantics, encryption-layer
> placement, hot-remove handling, and ABI versioning.

## 1. Purpose & scope

**Owns:** The generic interface every block device (real or virtual)
implements, the I/O scheduler that orders requests across consumers,
multi-queue dispatch, and operations that aren't just read/write:
discard/TRIM, flush, write-zeroes, zone management (deferred).

**Does NOT own:**

- Concrete block drivers — live in `drivers/{nvme,virtio,…}`.
- Filesystems or file semantics — `filesystem/`.
- DMA buffer mechanics — `io/`.
- Caching decisions (page cache equivalent) — `filesystem/` owns the
  cache; `block/` is a pass-through unless explicitly configured.

## 2. Assumptions

- `drivers/` produce devices that implement the `BlockDevice` trait.
- `io/` supplies `DmaBuffer<T>` for backing I/O.
- `ipc/` Narf-Rings carry requests between `block/` and drivers.
- `capabilities/` gates access: `Cap<BlockDevice, R>` where R ∈ {Read,
  Write, Admin, Discard}.

## 3. Public interface

Software encryption fallback bounce buffers use CPU staging pages; the
underlying hardware driver maps each submitted request for its own device.

### 3.1 Device trait

```rust
pub trait BlockDevice: Send + Sync {
    fn logical_block_size(&self) -> u32;          // 512 to 65536, a power of two
    fn physical_block_size(&self) -> u32;
    fn capacity_blocks(&self) -> u64;
    fn supports(&self, feat: BlockFeature) -> bool;

    fn submit(&self, req: BlockRequest) -> impl Future<Output = BlockCompletion>;
    fn flush(&self)                     -> impl Future<Output = ()>;
    fn discard(&self, range: LbaRange)  -> impl Future<Output = ()>;

    /// Cancel an in-flight request by kernel-assigned tag.
    /// Returns `Cancelled` (op was aborted before hardware completed),
    /// `Completed` (op finished naturally; caller should drain the
    /// completion to inspect the result), or `NotFound` (tag refers
    /// to no in-flight op — already completed and drained, or never
    /// submitted). Required by `abi/` §3.1 cancellation protocol.
    fn cancel(&self, tag: u64) -> impl Future<Output = CancelResult>;

    /// The registered device underneath, with the same block numbers, for swap
    /// files; default `None`.
    fn sync_device(&self) -> Option<TcbArc<dyn BlockDeviceSync>>;

    /// Inline encryption (§3.9); defaults: no profile, submit_inline refuses.
    fn crypto_profile(&self) -> Option<Arc<blk_crypto::CryptoProfile>>;
    fn submit_inline(&self, req: BlockRequest, crypt: blk_crypto::InlineCrypt)
        -> impl Future<Output = BlockCompletion>;
}

pub enum CancelResult { Cancelled, Completed, NotFound }
pub enum BlockFeature { Flush, Discard, WriteZeroes, Fua, Zoned, AtomicWrites }
```

Every operation future follows the executor wake contract. Before returning
`Poll::Pending`, it registers the supplied waker with the request/completion or
queue-capacity state that can make progress. Completion, device removal,
cancellation, and released queue capacity publish their state before waking
the waiter. Registration uses the same lock or a register-then-recheck pattern
as readiness inspection, preventing a lost wake during the transition to
sleep. Unsupported or synchronous no-op operations resolve immediately; an
implementation must not represent them with a future that remains pending
forever.

The synchronous device trait (`BlockDeviceSync`, `block/src/registry.rs`)
mirrors this surface for polled drivers, and the `SyncBlock` adapter
bridges it to `BlockDevice`. Its discard contract is deliberately
asymmetric (#841): `supports(BlockFeature::Discard)` is true exactly
when the sync device reports `supports_trim()` — i.e. its `trim(lba,
n_blocks)` override issues the hardware deallocation command (NVMe
Dataset Management, ATA DATA SET MANAGEMENT/TRIM, SCSI UNMAP). The
trait default `trim` errors, `submit` with `BlockOp::Trim` forwards to
`trim` and surfaces that error, and the fire-and-forget `discard()`
goes to the device's queue when that carries discards (§3.4) and else
forwards only on trim-capable devices. A device must never advertise
Discard for a no-op trim: filesystems would record blocks as freed
while the device still holds them. Wrappers forward `supports_trim`
with `trim`: `PartitionBlockDevice` offsets the range to the parent,
`EncryptedBlockDevice` translates it by the data offset (trim carries
no data, so there is nothing to encrypt), and `PolicyGuard` gates both
on the write policy — a read-only guard neither advertises Discard nor
forwards a trim, matching the queued path, which refuses
`BlockOp::Trim` via `op_writes`.

A logical block is a power of two from 512 bytes to `MAX_BLOCK_SIZE` (64 KiB,
Linux `BLK_MAX_BLOCK_SIZE`), checked by `is_valid_block_size`
(`blk_validate_block_size`). A device that reports any other size is not
registered. Nothing here or above may assume that a block fits in a page:
`read_bytes(dev, offset, &mut out)` reads a byte range whatever the block.

Two more methods are for devices that keep their data in memory, like zram.
`swap_blocks_freed(lba, n_blocks)` says that swap no longer needs those blocks
(Linux `swap_slot_free_notify`); it is called with interrupts off and must not
sleep, allocate or start I/O. `is_ram_backed()` says that no write to the device
reaches a disk, so `PolicyGuard` and `write_allowed` let it be written under
every `narf.disks=` policy, and that swap reads nothing ahead from it. A device on
top of another one must not claim that.
`PolicyGuard` forwards both.

### 3.2 Request / completion

```rust
pub struct BlockRequest {
    pub op:       BlockOp,           // Read | Write { fua: bool } | WriteZeroes | Trim
    pub lba:      u64,
    pub blocks:   u32,
    pub buffer:   Cap<DmaBuffer, _>, // cap-gated; payload never copied through block/
    pub qos:      QosHint,           // Latency | Throughput | Background
    pub user_tag: u64,               // opaque to the kernel; echoed in completion
}

pub struct BlockCompletion {
    pub tag:      u64,               // kernel-assigned; primary key for cancel
    pub user_tag: u64,               // echoed from the submission
    pub result:   Result<(), BlockError>,
    pub timing:   Option<IoTiming>,  // opt-in, via tracing/ FnTime equivalent
}
```

**Scatter-gather requests** (`block/src/sg.rs`, Linux `bio` + `bio_vec`,
`bio_split_to_limits`):

```rust
pub struct SgRequest {
    pub op:       BlockOp,
    pub lba:      u64,
    pub blocks:   u32,
    pub pages:    Cap<PageList, Read>,  // the caller's own pages (io/ §3)
    pub offset:   usize,                // byte offset of the payload in the list
    pub qos:      QosHint,
    pub user_tag: u64,
}

impl BlockDevice { fn submit_sg(&self, req: SgRequest) -> impl Future<Output = BlockCompletion>; }
impl BlockQueue  { fn submit_sg(&self, req: SgRequest) -> BoxedCompletion; }   // conforming requests only
pub fn queue::submit_sg(q: &dyn BlockQueue, req: SgRequest) -> BoxedCompletion; // through the splitter
pub fn split_to_limits(req, &QueueLimits, submit_one) -> BoxedCompletion;
```

The payload is a list of pages under one capability; no bounce buffer. The
block layer, not the submitter, fits a request to the device: `queue::submit_sg`
/ `split_to_limits` classify it against `QueueLimits` (`fit`) and cut one that
exceeds `max_transfer_bytes`, `max_segments` or `max_segment_bytes` into
whole-block children (`child_ranges`). In identity mode the splitter merges
adjacent device addresses. With translated DMA, the driver maps a private
view for its requester after splitting. The splitter checks the payload
range, page offset and alignment without requiring any device addresses.
It counts each touched page against the segment limit and bounds each
child by the single-segment byte limit in case the mapping merges every
page. Blocked DMA cannot submit. The children are issued all at once.
`SplitCompletion` completes the parent when every child has, the first
child error winning. Dropping the parent future drops (cancels)
outstanding children. `InvalidRange` is kept for
requests that can never conform: a segment misaligned to `dma_alignment`, a
single block larger than the transfer limit, a range outside the device or the
list. `BlockDevice::submit_sg`'s default refuses; devices without
scatter-gather DMA iterate the pages (`RamBlockDevice` copies page by page,
`SyncBlock` bounces each ≤ 64 KiB run through its sync calls); NVMe builds
PRP entries from the segments (one list page per command from the queue's
pool), virtio-blk one descriptor per segment. `BlockRequest` (one contiguous
`Cap<DmaBuffer, Read>`) is unchanged and remains the single-buffer form.

**Two tags, not one.** The submission carries a caller-set
`user_tag` (opaque correlation cookie) and receives a
kernel-assigned `tag` in the completion. The kernel's `tag` is
unique across all in-flight requests system-wide and is the
primary key for `cancel`. Without this split, two callers could
collide on the same `tag` and target each other's cancellations.

Zero-copy: `buffer` is a DMA buffer cap owned by the caller; the
driver DMAs directly into/out of it. `block/` is routing + scheduling,
not a copy stage.

### 3.3 I/O scheduler

`block/src/mq_deadline.rs` is Linux's **mq-deadline**
(`block/mq-deadline.c`), one per disk, in the software stage (§3.8). A
disk with a queue has it or none (`queue/scheduler`,
`QueueKnobs::set_scheduler`); as `elevator_get_default` has it, a disk with
one hardware queue starts with mq-deadline and one with several without.

- **Classes.** A request carries its submitter's I/O priority
  (`ioprio_set`, else from its scheduling policy and nice value, through
  the hook `dispatch::install_ioprio`). Real-time requests go before
  best-effort ones and those before idle ones, and a class waits while a
  higher one has requests queued or at the device; a request that waited for
  `prio_aging_expire` (10 s) goes regardless.
- **Order.** Within a class, reads and writes go in batches of up to
  `fifo_batch` (16) requests by ascending sector. A new batch starts with
  the oldest request once that has waited `read_expire` (500 ms) or
  `write_expire` (5 s), else goes on from where the last one ended. Reads go
  first, but at most `writes_starved` (2) batches while a write waits.
- **Merging** with the neighbours by sector (`elv_merge`), in front only
  with `front_merges`.
- **Limits.** `nr_requests` counts the requests of a hardware queue in the
  scheduler and at the device (twice the device's tags at first, up to
  2048); writes take only the first `async_depth` of these tags
  (`dd_limit_depth`).

`Tunable` names these settings, `QueueKnobs::set_sched_tunable` changes
them. A change of scheduler moves the queued requests over in order of
arrival. `QosHint` is a hint to the driver and does not enter into this.

LINUX-GAP: there is no kyber and no BFQ; two queued requests do not merge
with each other, be it that a third one joined them or that one comes from a
plug (`blk_mq_sched_try_insert_merge`); a request takes a device tag of any
hardware queue, not only its submitter's; `/proc/diskstats` counts from the
dispatch, not from the submission; `async_depth` starts over with the new `nr_requests` when that is stored,
where 6.8 takes the old, and compares the tag
number in the whole hardware queue, where Linux 6.8 does so in each word of
its bitmap; a switch does not wait for the requests at the device. There
are no zoned disks, so no zone locks.

### 3.4 Multi-queue dispatch

- A `BlockDevice` may expose N submission queues (typical: one per
  CPU for NVMe).
- `block/` places the scheduler upstream of the driver queues —
  request ordering happens per-device, dispatch happens per-queue.
- Consumers don't see queue multiplicity; they submit against the
  device, `block/` picks the queue (CPU-local preferred).

**Queued submission behind registry devices** (`block/src/queue.rs`,
Linux `request_queue` + `queue_limits`). The registry holds
`TcbArc<dyn BlockDeviceSync>`; a driver with a real queued data path
publishes it through the object-safe `BlockQueue`:

```rust
pub trait BlockDeviceSync {
    /* … */
    fn queue(&self) -> Option<Arc<dyn BlockQueue>> { None }   // the device's request queue
}

pub trait BlockQueue: Send + Sync {
    fn limits(&self) -> QueueLimits;                 // max transfer / segments / alignment / depth
    fn submit(&self, req: BlockRequest) -> BoxedCompletion;   // pending until the device completes
    fn flush(&self) -> BoxedResult;
    fn cancel(&self, tag: u64) -> BoxedCancel;
    fn in_flight(&self) -> usize;                     // requests at the device (diagnostic)
    fn discard(&self, range: LbaRange) -> BoxedResult;        // no buffer; the default refuses
    fn supports_discard(&self) -> bool { false }              // whether `discard` carries requests
}

pub struct QueueLimits {                              // Linux `struct queue_limits`
    pub logical_block_size: u32, pub max_transfer_bytes: u32,
    pub max_segments: u32, pub max_segment_bytes: u32, pub dma_alignment: u32,
    pub queue_depth: u32, pub nr_queues: u32,
}
```

`SyncBlock::new` resolves the device's queue once; its `submit` /
`flush_result` / `cancel` go through it and return pending futures, so
N tasks have N requests at the device at once. Without a queue the
request is performed synchronously inside `submit`, one per device at a
time, as before. `SyncBlock::discard` uses `BlockQueue::discard` when the
queue carries discards (`supports_discard`) and waits in I/O wait, its CPU
free (Linux `blkdev_issue_discard` → `submit_bio_wait`); otherwise it calls
the synchronous `trim`, which holds the CPU until the device answers. A
discard names a range, not a buffer, and has no transfer limit: the
driver's queue issues as many commands as it takes. `PolicyQueue::discard`
applies the write gate and `discard_max_bytes` and puts the pieces out one
at a time, each accounted as a request; it does not pass through the
software stage (§3.8). Wrappers forward the queue with their own contract
kept: `PartitionBlockDevice` windows it (`OffsetQueue`: range-checked,
LBA-shifted), `PolicyGuard` gates writes, write-zeroes and trims on it
exactly as it gates the sync calls (`PolicyQueue`); encrypted / LUKS
devices expose none and stay on the synchronous path. A request outside
`QueueLimits` is refused with `InvalidRange` by a bare queue; behind a
registered disk the software stage (§3.8) splits it to the disk's
`max_sectors` / `max_discard_sectors` first.

### 3.5 Registry lookup

```rust
pub fn find_block_device(name: &str) -> Option<TcbArc<dyn BlockDeviceSync>>;
pub fn find_block_device_indexed(
    name: &str,
) -> Option<(u32, TcbArc<dyn BlockDeviceSync>)>;
pub fn is_disk_claimed(disk: &str) -> bool;
```

`is_disk_claimed` tells whether someone holds the disk or one of its
partitions: a filesystem, a stacked device, an open node of a partition. The
logical block size of such a disk must stay (`LOOP_SET_BLOCK_SIZE`).

Each registered device exposes a fresh `stats` handle. Its `linux_fields()`
snapshot reports completed requests, transferred 512-byte sectors, requests
in flight, and elapsed I/O time across synchronous and queued submissions.
An undelivered queue completion contributes no successful transfer. A
partition window identifies its live backing via `BlockDeviceSync::partition_backing_id()`,
and each transfer contributes once to the corresponding whole disk.
`stats::install_submitter` supplies the calling task's accumulator. One
created with `ProcessStorageIo::for_thread` also credits its process. As on
Linux, a task is charged for the reads it submits, when it submits them and
once across registry guards, partition windows and authenticated encrypted
roots included. The block layer charges nobody for a write, because writeback
is rarely done by the task that wrote: the page cache calls
`stats::account_write(bytes)` for the task that dirties a page, and a writer
without a page cache (FAT, exFAT, Minix, a block device node) calls it itself.
`stats::paged_kb()` has the KiB of all reads and writes submitted since boot, each
once (`pgpgin` and `pgpgout` of `/proc/vmstat`).
The accumulator also carries `cancelled_write_bytes`, charged by the page
cache when the truncating task drops a still-dirty folio before writeback (see
the filesystem spec).
`BlockDeviceSync::accounts_process_io()` follows the live backing handle,
so a retained partition still charges its reader after the disk leaves the registry.

Registered GPT partitions carry their GPT type GUID, label, and unique GUID,
and those of a DOS table the PARTUUID Linux gives them
(`<disk signature>-<number>`, as `1234abcd-05`; an extended partition has
none), plus a best-effort volume UUID parsed from immutable FAT, ext, LUKS1, or LUKS2
identification bytes. `PartitionMetadata::is_efi_system_partition()` identifies
an EFI System Partition solely by its UEFI GPT type GUID, never by a volatile
device name, label, or volume UUID.
`DevFs` uses that metadata to expose `/dev/disk/by-{label,partuuid,uuid}`
aliases; discovery never validates or mounts the filesystem.
`partition::discover_volume_uuid` exposes the same bounded read-only probe to
root-selection code after an encrypted adapter has been opened.

The partition scanner (`partition::scan_and_register_partitions(parent,
name)`) registers `{name}p{n}` for each MBR or GPT entry, in place of the
partitions the disk had. It reads no disk whose logical block size is not a
power of two between 512 and 65536. The GPT entry array
is read through `partition::read_gpt_entry_array(dev, &header)` in
`GPT_ENTRY_READ_CHUNK_BYTES` (4 KiB) requests, retried one LBA at a time if a
device refuses a chunk, so a standard 128-entry (16 KiB) table never needs a
transfer larger than one page or block. Headers with an entry size other than
128 × 2^n fail with `GptError::BadEntrySize`; an array larger than
`GPT_MAX_ENTRY_ARRAY_BYTES` (1 MiB) or past the device's capacity fails with
`ScanError::EntriesTooLarge`; entries ending past the last LBA are skipped
(Linux `is_pte_valid`). Each registered partition is logged as
`block: <disk>: partition <name> at lba <start>, <n> blocks`.

A disk is read as GPT when any of its four MBR entries is a protective one at
LBA 1, so a hybrid MBR is GPT too (`is_pmbr_valid`). Otherwise
`partition::msdos` follows `block/partitions/msdos.c`: primary partitions keep
their slot's number, and the logical ones in an extended partition (types
0x05, 0x0f, 0x85) are numbered from 5 along the chain of tables, up to number
255 and 100 tables in a row without a partition. The extended partition itself
is registered as its first 1 KiB. A sector whose boot indicators are neither
0x00 nor 0x80 is a boot sector and no table. A partition of either kind that
starts past the end of the disk is left out, and one that ends there is cut.
LINUX-GAP: BSD, Solaris x86, Minix and Unixware labels inside a primary
partition are not looked for, nor is the label of AIX.

```rust
pub fn rescan(disk: &str)
    -> Result<(PartitionChange, Option<BlockIoError>), PartitionError>;
pub fn drop_partitions(disk: &str) -> PartitionChange;
pub fn add_partition(disk: &str, partno: u32, start: u64, blocks: u64)
    -> Result<PartitionChange, PartitionError>;
pub fn delete_partition(disk: &str, partno: u32)
    -> Result<PartitionChange, PartitionError>;
pub fn resize_partition(disk: &str, partno: u32, start: u64, blocks: u64)
    -> Result<(), PartitionError>;
```

These change the partitions of a registered disk (`BLKRRPART`, `BLKPG`). The
registry swaps the entries in one step under its lock. `rescan` and
`delete_partition` answer `Busy` while a partition they would remove is in use,
that is while anyone but the registry holds its guard (someone who only looks
at the registry is waited for a moment); `add_partition` and
`resize_partition` answer it for blocks or a number another partition has.
`rescan` drops the partitions of a disk whose table is gone or cannot be read,
reports an error reading the first block, and tells in `PartitionChange::table`
whether there is a table. `resize_partition` changes the length in place, so
a mounted partition's holders and queues see it at once. A partition that
`narf.disks` or `narf.esp_rw` singles out for writing may shrink but not grow
(`Protected`), or it would take in blocks the policy keeps read-only. For the
same reason one that `BLKPG` made or widened is never taken for the boot-log
stick, which is looked for when userspace runs already.
Unregistering a disk unregisters its partitions. A partition keeps one
interned name for each number, however often its disk is read.

Targeted lookups clone only the matched device `Arc`; they do not allocate an
owned registry snapshot. The indexed form captures the device and its minor
number under the same registry lock. The registry gives each device the lowest
minor under the extended block major that no other one has
(`RegisteredBlockDevice::minor`, Linux `blk_alloc_ext_minor`), and the device
keeps it for as long as it is registered, whatever comes and goes beside it.

**Names and identity.** Registry names are Linux-like and follow enumeration
order (`nvme0n1`, `nvme1n1`, ... in NVMe probe = PCI order; partitions
`<disk>p<N>`), so they are **not** an identity. A disk's identity is its
`DiskIdentity`, given at registration and inherited by its partitions:

```rust
pub struct DiskIdentity {
    pub transport: &'static str, pub bus_path: String, pub controller: String,
    pub model: String, pub serial: String, pub firmware: String,
    pub vendor_id: u16, pub nsid: u32,
    pub eui64: Option<[u8; 8]>, pub nguid: Option<[u8; 16]>, pub uuid: Option<[u8; 16]>,
}
impl DiskIdentity {
    pub fn wwid(&self) -> String;              // Linux nvme wwid_show
    pub fn by_id_names(&self) -> Vec<String>;  // udev 60-persistent-storage
    pub fn by_path_name(&self) -> Option<String>;
}
pub fn register_block_device_with_identity(name: &'static str, dev, identity: DiskIdentity);
// For a disk that cannot be read while it is registered. The write policy looks
// at its content in check_block_device, which the caller owes it.
pub fn register_block_device_unread(name: &'static str, dev);
pub fn check_block_device(name: &str);
pub fn identity_of(name: &str) -> Option<Arc<DiskIdentity>>;
pub fn find_by_fs_uuid(uuid: &str) -> Option<RegisteredBlockDevice>;   // unique match only
pub fn find_by_partuuid(uuid: &str) -> Option<RegisteredBlockDevice>;  // unique match only
pub fn find_disk_by_bus_path(bus_path: &str, nsid: u32) -> Option<RegisteredBlockDevice>;
// RegisteredBlockDevice { .., parent: Option<&'static str>, partno: Option<u32>,
//                         identity: Option<Arc<DiskIdentity>> }
pub fn registry::format_uuid_bytes(&[u8; 16]) -> String;
```

`discover_volume_uuid` also reports a btrfs `fsid` (superblock at 64 KiB).
`DevFs` adds `/dev/disk/by-id` (`nvme-<model>_<serial>`,
`nvme-<model>_<serial>_<nsid>`, `nvme-<wwid>`) and `/dev/disk/by-path`
(`pci-<bdf>-nvme-<nsid>`), `-part<N>` for partitions; sysfs exposes `wwid`,
`nsid`, `eui`, `nguid`, `uuid` and `device/{model,serial,firmware_rev}` (the
`device` link to the published controller, `narf_filesystem::sysfs::block_host`,
or a directory of the disk when no driver published one).

**Topology.** `BlockDeviceSync::topology() -> BlockTopology` reports the
medium's Linux `queue_limits` hints that userspace reads from
`/sys/block/<disk>/queue/`: `physical_block_size`, `io_min`, `io_opt`,
`alignment_offset`, `rotational`, `max_discard_sectors`,
`discard_granularity`, `max_write_zeroes_sectors`, `max_hw_sectors` (for a
device without a `BlockQueue`), `removable`, and a window's `start_sector`.
`external` is NARF's own: a disk plugged in from outside the machine (USB
mass storage, an SD card slot, an external SATA port), or a mapping on one,
which a multi-device filesystem does not let speak for an internal one.
The default reports nothing beyond the logical block size (what
`blk_validate_limits` derives for a driver that sets nothing); zero fields
take those derived defaults (`physical()`, `min_io()`, `opt_io()`,
`alignment_offset_at()`, `discard_alignment_at()`). Discard fields are
meaningful only while `supports_trim()` is true. `PolicyGuard` forwards it,
`PartitionBlockDevice` adds its start (`windowed`), and `EncryptedBlockDevice`
(and the device-mapper table over it) report the stacked view at the payload
offset (`stacked`). NVMe reports DSM / Write Zeroes reach (OPTPERF hints are
not decoded), AHCI decodes IDENTIFY words 106/209/217 and TRIM
(`ata_topology`, in the disk's logical sectors), virtio-blk is rotational. `DiskStats::inflight_rw()` splits
the in-flight count into reads and writes (discards and flushes count as
writes), for `/sys/block/<disk>/inflight`.

**Durability (flush / FUA).** `BlockDeviceSync` carries the write-cache
contract (Linux `REQ_PREFLUSH` / `REQ_FUA`):

```rust
fn flush(&self) -> Result<(), BlockIoError>;          // default Ok (write-through)
fn write_fua(&self, lba: u64, n_blocks: u16, data: &[u8]) -> Result<(), BlockIoError>;
                                                       // default: write, then flush
fn capabilities(&self) -> BlockCaps;                   // { volatile_cache, fua }
// async: BlockDevice::flush_result() -> Result<(), BlockError> (default: flush + Ok);
//        BlockOp::Write { fua: true } → write_fua through SyncBlock.
```

`flush` returns only after every write completed before it is durable.
`write_fua` makes its own data durable but does not order earlier writes
(btrfs `write_all_supers`: flush, then the superblock FUA). `PolicyGuard`,
`PartitionBlockDevice` and `EncryptedBlockDevice` forward all three; the guard
forwards `flush` even while it refuses writes (a flush carries no data).

The flush advertisement is computed, not blanket (#841): `SyncBlock`
advertises `BlockFeature::Flush` exactly when the device has no volatile
cache (`capabilities().volatile_cache == false`) or its `flush` really
drains one (`BlockDeviceSync::has_real_flush() == true`); `Fua` when the
device reports native FUA (`capabilities().fua`) or the same Flush gate
holds (the default `write_fua` is write + flush). The invariant the
trait pins: a device reporting `volatile_cache == true` must override
`flush` with a real drain and `has_real_flush` to `true`; a device whose
flush is the default no-op must report `volatile_cache == false`. A
future driver that adds a volatile cache but forgets the override fails
closed — the feature is not advertised — instead of silently claiming
a durability it never provides. `WriteZeroes` stays unconditionally
advertised: it is emulated by plain writes, so its durability is
exactly the device's write durability. Wrappers forward
`has_real_flush` with `flush` and `capabilities`.

Every device entering the registry is wrapped in a
`disk_policy::PolicyGuard`; `RegisteredBlockDevice::disk` is its physical-disk
identity (`DiskId`, never reused), shared by a disk and the partitions the
scanner registers through `register_partition_device(name, parent_name, dev,
meta)` (and by an unlocked root's device-mapper entry, registered against its
container).

```rust
pub mod disk_policy {
    pub const ARG: &str = "narf.disks";  // all | boot-only | root-ro | root-rw
    pub enum DiskPolicy { All, BootOnly, RootRo, RootRw }
    pub enum PolicyError { NotRootPolicy, NoRootUuidArg, UuidMismatch, NoSuchDevice,
        NotAPartition, IdentityMismatch, Ambiguous, EfiOrVfat, UnsupportedRootFs,
        AlreadyDesignated, Revoked }
    pub type DiskId = u64;                          // physical disk, never reused
    pub type DevId = u64;                           // registry entry, never reused
    pub fn parse(value: Option<&str>) -> Result<DiskPolicy, &'static str>;
    pub fn policy() -> DiskPolicy;                  // lazily from the cmdline
    pub fn init_from_cmdline() -> DiskPolicy;       // unknown/repeated value: BootOnly
    pub fn trust_boot_medium(device_name: &str, disk: DiskId);
    pub fn is_boot_medium(device_name: &str) -> bool;
    pub fn root_uuid_arg() -> Option<[u8; 16]>;     // the single root=UUID=
    pub fn designate_root(device_name: &str, fs_uuid: [u8; 16]) -> Result<(), PolicyError>;
    pub fn esp_rw_partuuid_arg() -> Option<[u8; 16]>; // narf.esp_rw=PARTUUID= (boot-only/root-ro)
    pub fn designate_esp(device_name: &str) -> Result<(), PolicyError>;
    pub fn designated_root() -> Option<&'static str>;
    pub fn root_writable() -> bool;
    pub fn log_stick() -> Option<&'static str>;     // boot-log stick under root policies
    pub fn mark_root_mount_settled(); pub fn root_mount_settled() -> bool;
    pub fn automount_allowed(device_name: &str) -> bool;
    pub fn write_allowed(device_name: &str) -> bool;
    pub fn refused_writes() -> u64;
    pub struct PolicyGuard; // impl BlockDeviceSync; dev_id() -> DevId
}
pub fn disk_of(name: &str) -> Option<DiskId>;
// RegisteredBlockDevice { name, dev, disk: DiskId, dev_id: DevId, partition }
// partition::{discover_volume_uuid (ext, FAT, LUKS, btrfs fsid), parse_uuid, format_uuid_bytes}
// BlockDeviceSync::is_read_only / BlockDevice::is_read_only (default false)
```

Under `BootOnly` a guard passes reads and returns `BlockIoError::ReadOnly`
for every write (first refusal per device logged) unless its disk was passed
to `trust_boot_medium`, which callers do only after matching a boot-specific
secret on the medium (the bootlog's `/NARFLOG.ID` token), using the `DiskId`
from the same registry snapshot they read the proof from. `is_read_only`
reports the guard's state through `SyncBlock` so filesystems mount a read-only
device without writing. `All` (the default) is a pass-through.

Under `RootRo` / `RootRw` nothing is writable until root mounting calls
`designate_root` for the partition whose filesystem UUID matched
`root=UUID=`. The designation (at most one per boot) re-verifies the UUID
against the command line (exactly one `root=`), the partition metadata and the
device's own superblock; refuses whole disks, ESP / vfat partitions, a UUID
carried by more than one registered device, and (under `RootRw`) anything but
btrfs or ext4, the two filesystems whose writers have a write-safety gate
(`UnsupportedRootFs`). Under `RootRw` the guard whose `DevId` was designated passes writes,
as does its verified ESP (below); under `RootRo` neither does. The root
designation is revoked for the rest of the boot if that entry is unregistered
or replaced or another device carrying
the UUID registers. `automount_allowed` admits only the `root=UUID=` candidate
(before designation), the designated root, and vfat partitions on its disk.
Both modes print a framed banner at policy resolution and at designation
naming the writable device and UUID. Under both modes `trust_boot_medium`
(the bootlog's `/NARFLOG.ID` token match) makes exactly the named USB
mass-storage entry writable, never one on the root's disk; it is forgotten
when that entry goes away. The boot log probes only after
`mark_root_mount_settled`.

**Native ESP updates:** `narf.disks=root-rw` also makes the root disk's
verified EFI partition writable by default; no additional argument is
required. After successful root designation, before ESP mounting, the
registry must contain exactly one GPT EFI System Partition on the root's
physical `DiskId`, with the same reported hardware identity. It must contain
FAT and a nonzero 128-bit PARTUUID unique across the registry (a FAT volume
serial is not a PARTUUID). Missing, malformed, ambiguous or non-ESP candidates
grant nothing; root mounting can still succeed. `root-ro` keeps ESPs read-only.

Only that ESP's never-reused `DevId` passes the synchronous and asynchronous
write gates. Its parent disk, sibling partitions, and stacked views do not
inherit permission. Removing/replacing the ESP or registering a duplicate
PARTUUID or a second ESP on the root disk permanently revokes this grant;
revoking the root also disables ESP writes. An ESP-only revocation leaves
the root usable. Registry state is
rechecked after publication to cover registration/removal during selection.
The grant is announced with the ESP's registry name and PARTUUID. It permits
FAT filesystem writes, not EFI runtime-variable/NVRAM access.

**Explicit ESP writes (`narf.esp_rw=PARTUUID=<uuid>`):** a boot that must keep
every other disk read-only (`boot-only`, or `root-ro`) and still stage a new
EFI image on the machine's own ESP names that ESP by its GPT unique partition
GUID. `disk_policy::designate_esp(name)` (called by ESP mounting before the FAT
volume is built) accepts exactly one registered, unstacked partition with the
ESP type GUID, that PARTUUID (nonzero, unique across the registry) and FAT;
`NoEspArg` (policy `all`/`root-rw`, argument absent, repeated, malformed or
zero), `UuidMismatch`, `NotAnEsp`, `NotAPartition`, `Ambiguous`,
`AlreadyDesignated` and `Revoked` refuse. Only that partition's `DevId` passes
the write gates; its disk, sibling partitions, stacked views and every other
disk do not, and it is never admitted by `automount_allowed` (so the root and
`/mnt` walks never mount it). It needs no root designation. Removal,
replacement or a second device with the PARTUUID revokes it for the rest of
the boot. Under `all` the argument is moot and under `root-rw` it is ignored
(the root disk's verified ESP above is the writable one); the policy banner
says which. `designate_esp` is the only grant; there is no implicit widening.

### 3.6 Encrypted-device stacking

`EncryptedBlockDevice` wraps an `TcbArc<dyn BlockDeviceSync>` and exposes the
decrypted payload as another `BlockDeviceSync`. Native NARF volumes use the
TPM-unseal path described in `encrypted.md`; existing Linux installations use
`EncryptedBlockDevice::open_luks1(inner, passphrase)` or
`EncryptedBlockDevice::open_luks2(inner, passphrase)`. Both paths are
read-only for metadata. LUKS2 authenticates and selects redundant metadata,
supports PBKDF2 and Argon2i/Argon2id keyslots, and maps one normal crypt
segment. Keyslot areas and payloads of both versions use the header's cipher
specification through `narf_block::dm_crypt` and the crypto API
(`aes-xts-plain64`, `aes-cbc-essiv:sha256`, ...; `encrypted.md` §3.1–§3.2),
and PBKDF2 any hash the API has. `Luks1UnlockPolicy` and `Luks2UnlockPolicy`
bound header-controlled CPU, memory, and allocation work.
The adapter exposes logical blocks of the greater of the underlying device's
LBA size and the authenticated encryption-sector size, translating each
visible request to complete underlying LBAs so partial crypto data units cannot
escape through the block trait.
`install_luks_passphrase_provider` supplies the boot-policy seam;
`open_luks_with_provider` probes version/UUID and dispatches to the appropriate
reader. Root orchestration publishes a successfully unlocked root as a
device-mapper mapping (`dm-<minor>`, `/dev/mapper/<name>`; filesystem spec
§3.0a.1). `EncryptedBlockDevice::dm_crypt_params()` reports the adapter's
public `crypt` geometry (`DmCryptParams`, 512-byte sectors), `key_len()`
its volume-key length, `cipher()` its cipher string and
`table_status(device)` the whole `crypt_status` table line, so that
mapping's table status matches Linux's without exposing key bytes.

`install_luks_passphrase_provider_with_attempts(provider, attempts)` bounds
retries to 1–5. Only `WrongPassphrase` retries; cancellation, timeout, metadata,
unsupported format, and resource-limit failures are final. Each passphrase
buffer is zeroized before another attempt. The original installation function
retains one-attempt semantics.

`disk_policy::designate_encrypted_root(name, container_uuid, &view)` retains
all partition, on-medium UUID, uniqueness, ESP, hotplug, and revocation checks.
It requires the concrete authenticated adapter to wrap the exact registered
backing Arc; root-rw additionally requires btrfs or ext4 inside that adapter. In root
policies, `root=UUID=` selects the **outer LUKS UUID**; an inner UUID alone does
not authorize probing every encrypted disk.
`registry::register_encrypted_root(name, parent, &crypt, view)` registers
`view` before named filesystem construction: the concrete adapter `crypt`
itself, or a projection that routes every request through `crypt` for as
long as it is registered (the device-mapper mapping, whose table cannot be
replaced while registered). `crypt` must wrap the exact registered backing
Arc. It refuses name collisions and
parent replacement, keeps a fresh view registration ID, and delegates writes
only to the original backing registration's live designation. Whole-disk and
unrelated partition guards remain read-only. Removing/replacing the designated
backing device revokes both guards. A failed root mount removes the view.
`fs_detect::detect_filesystem_sync(&dyn BlockDeviceSync)` offers the same
read-only probes as the Arc wrapper before adapter registration.

Linux device-mapper activation uses
`EncryptedBlockDevice::from_dm_crypt(inner, key, DmCryptParams)` after userspace
has authenticated the volume key. The caller supplies a 32-byte AES-128-XTS
or 64-byte AES-256-XTS key and `aes-xts-plain64` geometry: payload offset,
length and IV offset in 512-byte sectors, encryption-sector size
512/1024/2048/4096, and the `iv_large_sectors` selection. Construction checks
the backing geometry, alignment, address arithmetic and complete mapping
bounds without issuing I/O. The adapter retains the original guarded backing
handle and exposes a fixed mapping length. A raw DM key does not establish
LUKS authentication: neither encrypted-root designation nor
`register_encrypted_root` accepts a view constructed this way. The device
manager must use ordinary block registration and enforce caller permission,
mapping read-only state, discard opt-in, and table lifetime separately.
`from_dm_crypt_hex(inner, hex, params)` accepts the fault-contained kernel copy
of a Linux table key. The key is stored, used and destroyed in KEYS, using
paired logical and hardware domain scopes, with preemption disabled; backing metadata queries and I/O remain in the caller's domain.
The scopes restore caller state on success and error and never cross await.

`dm_crypt::crypt_ctr(params, len_sectors, lookup)` constructs a target from a
full Linux `crypt` table line: both cipher-specification syntaxes, the IV
generators `plain`/`plain64`/`plain64be`/`essiv`/`benbi`/`null`/`eboiv`/
`elephant`/`lmk`/`tcw`, multi-key specifications, hex or keyring
(`:<size>:logon|user:<desc>`) keys, and the optional features, checked in
Linux's order with Linux's `ti->error` messages and errnos (`CtrError`).
`lookup` opens the device argument; device-mapper supplies it. The data path
(`CryptEngine`) allocates its transforms once per target by crypto API name,
so the highest-priority tested driver serves it, and issues one multi-unit
request per run of sectors sharing a key. `encrypted.md` §3.5 has the
interface and the deviations (integrity/AEAD tables refused; LMK/TCW limited
to 16-byte IVs).

### 3.7 Module-backed disks

A loadable storage driver publishes a disk through the `narf_blk_*` kernel
ABI (`modules/src/module_block.rs`; design in
`modules/DATAPATH_ABI_DESIGN.md` §"Block datapath"). The modules crate
registers it with `register_block_device` as an ordinary `BlockDeviceSync`,
so this crate needs no module-specific code: the disk-write policy guard,
`/dev/<name>`, partition scanning and filesystems apply unchanged.

- `read`/`write`/`flush` are synchronous: each calls the module's request
  callback through the module call gate and returns when it does. Requests
  are split to the module's advertised maximum and serialised per disk.
- `capabilities()` reports the module's volatile-cache flag (never native
  FUA), and `has_real_flush()` is true exactly when that flag is set, so a
  write-through module disk never advertises a flush it does not perform
  (#841).
- Module errnos map to `BlockIoError`: `-ENODEV` → `DeviceRemoved`,
  `-EROFS` → `ReadOnly`, anything else → `DriverError`.
- Over a system sleep the disks of a device whose driver registered a PM
  callback hold new requests back (`held_back()`), from before the driver
  suspends until after it resumed, and the suspend waits up to 30 s for a
  running one. A request from the task that runs the suspend fails at once, and
  one whose caller cannot leave its CPU after 2 s. Hibernation holds nothing,
  because its image may go to the disk.
- Unload unregisters the disk (`unregister_block_device`) before module
  text is unmapped, and so does retirement of the device's PCI or USB
  context (unplug); a holder of the old `Arc` then sees `DeviceRemoved`.

### 3.8 Queue knobs and the software stage

Every registered disk owns one `QueueKnobs` (`block/src/knobs.rs`, the
writable half of Linux's `request_queue`); a partition window on the disk
shares it. It is initialised on first use from the device's `QueueLimits`
and `BlockTopology` (`blk_validate_limits`) and is what
`/sys/block/<disk>/queue/*` reads and writes (filesystem §3.9).

```rust
pub struct QueueKnobs { /* atomics; one per disk */ }
impl QueueKnobs {
    pub fn set_max_sectors_kb(&self, kb: u32) -> Result<(), KnobError>;      // queue_max_sectors_store
    pub fn set_discard_max_bytes(&self, bytes: u32) -> Result<(), KnobError>;
    pub fn set_read_ahead_kb(&self, kb: u32);                                // bdi->ra_pages
    pub fn set_nr_requests(&self, nr: u32) -> Result<(), KnobError>;         // per hardware queue
    pub fn set_write_cache_disabled(&self, disabled: bool);                  // "write through"
    pub fn set_feature(&self, f: Feature, on: bool);  // Rotational | AddRandom | IoStats | StableWrites
    pub fn set_nomerges(&self, v: u32);
    pub fn set_rq_affinity(&self, v: u32);
    pub fn plug(self: &Arc<Self>) -> dispatch::Plug;                         // blk_start_plug
    pub fn set_scheduler(&self, scheduler: Scheduler);  // None | MqDeadline; elevator_change
    pub fn set_sched_tunable(&self, which: Tunable, value: i32) -> Result<(), KnobError>;
    pub fn hctx_tags(&self) -> Vec<dispatch::HctxTags>; // per hctx: tags of device and scheduler, waiting
    pub fn run_hw_queues(&self);                                             // blk_mq_run_hw_queues
    /* getters: max_sectors(), ra_pages(), io_pages(), nr_requests(), scheduler(), ... */
}
pub fn knobs_of(name: &str) -> Option<Arc<QueueKnobs>>;
pub fn ra_pages_of(name: &str) -> Option<(u32, u32)>;                        // (ra_pages, io_pages)
pub fn split_rw(sector: u64, total: u64, max: u32, pbs: u32, lbs: u32) -> Vec<u64>;
pub fn split_discard(sector: u64, total: u64, max: u32, gran: u32, lbs_bytes: u32) -> Vec<u64>;
pub type RandomnessHook = fn(disk: u32, cycles: u64);
pub fn install_disk_randomness(hook: Option<RandomnessHook>) -> Option<RandomnessHook>;
```

What each knob does:

- `max_sectors_kb`: reads and writes are split at `max_sectors`, aligned
  to the physical block (`get_max_io_size`), on both the synchronous
  `PolicyGuard` path and the queued path.
- `discard_max_bytes`: discards are split at `max_discard_sectors` on
  discard-granule boundaries (`__bio_split_discard`); 0 turns discard off.
- `write_cache = write through`: flushes complete at once and FUA is
  dropped (`submit_bio_noacct`); `write back` passes both through to the
  driver (NVMe, virtio-blk and AHCI honour them).
- `iostats` gates the diskstats counters; `add_random` feeds each
  completion's timing to the installed hook (`add_disk_randomness`; the
  userspace crate installs the CSPRNG's device input). It defaults on for
  disks whose topology says so (AHCI rotating media, as `sd` does).
- `rotational` is reported through the registered device's
  `topology()`; btrfs derives `ssd` from it.
- `read_ahead_kb` / `max_sectors_kb` give `ra_pages` / `io_pages` to a
  file's read-ahead state when the file is first read
  (`userspace/src/fd/readahead.rs`).

The queued path behind a registered disk (`PolicyQueue`) goes through the
software stage (`block/src/dispatch.rs`, Linux blk-mq). Without a scheduler:
splitting as above, `nr_requests` tags per hardware queue (submitting CPU
`% nr_hw_queues`) with submitters parked on a waker when none is free,
back/front merges with waiting requests and the task's plug
(`blk_bio_list_merge`, `blk_attempt_plug_merge`; `nomerges = 2` turns
them off, 1 only the lookup by sector in a scheduler), counted in the
`merged` diskstats, and per-task `Plug`s flushed at 32 requests, a
128 KiB request, or the first wait. A tag is released when the submission
future or the stage observes its completion, or the future is dropped. Tags are numbered
per hardware queue, lowest free first (`rq->tag`); `hctx_tags()` reports
which are in use for blk-mq debugfs (filesystem §3). With the scheduler
(§3.3) a submission instead waits for one of its hardware queue's
`nr_requests` scheduler tags, then in the scheduler, until a device tag
(`device_tags()`) of any hardware queue is free and it is chosen; every
queued read and write goes this way, not the synchronous calls nor
`BlockQueue::discard`, and both tags go back together.

A driver's future sends its request when first polled and is done when
polled again. The stage does this itself: it polls a request as it dispatches
it, so that the device gets them in the order chosen, and polls those their
drivers have woken before it looks for the next to dispatch. While requests
wait, or if no submitter waits for the request, a completion queues that as
work on `kblockd`, and otherwise in 3 ms, in case the submitter does not look.
The requests of a queue without an interrupt, which ask for another poll at
each, are polled by their submitters and by one work, not by other submitters.
And a scheduler that holds requests back although the device has
tags left is asked again after 3 ms (`BLK_MQ_BUDGET_DELAY`). No submitter
has to run for another's request to go on. A flush is sequenced
behind the stage (`REQ_PREFLUSH`): submitting one flushes every plug and
the flush command reaches the driver only after every write that was
plugged, waiting on a tag or in the scheduler ahead of it has been
dispatched, so a flush cannot overtake queued writes, which the scheduler
lets go before all else for it (LINUX-GAP: Linux sends the flush past the
scheduler, and as there it covers completed writes only); requests already at the device were
submitted before it. The synchronous guard's `flush` drains the stage the
same way before forwarding. A declared write-through queue
(`write_cache = "write through"`) and a device with no real flush keep
their immediate-completion fast paths.

A request remembers its submitting CPU (`rq->mq_ctx->cpu`; a merged
submission takes the request's). A NARF completion finishes in the
submitting task, so `rq_affinity` picks the CPU the completion's wake runs
that task on (`dispatch::completion_cpu`, after `blk_mq_complete_need_ipi`):
2 the submitting CPU while it is online, 0 the CPU the completion fired on,
both through `narf_scheduler::wake_on`; 1 (the default) is the executor's
ordinary wake placement.

### 3.9 Inline encryption (`block/src/blk_crypto/`)

Linux blk-crypto (`Documentation/block/inline-encryption.rst`), used by
fscrypt's `inlinecrypt` mount option (filesystem §3.18).

```rust
pub enum CryptoMode { Aes256Xts = 1, Aes128CbcEssiv = 2, Adiantum = 3, Sm4Xts = 4 }
pub enum KeyType { Raw = 1, HwWrapped = 2 }      // also key_types_supported bits
pub const CFG_ALLOW_HW: u32;                     // BLK_CRYPTO_CFG_ALLOW_HW
pub struct CryptoConfig { mode, data_unit_size, dun_bytes, key_type, flags }
pub struct BlkCryptoKey;                         // zeroized; identity = id()
impl BlkCryptoKey {
    pub fn new(bytes, key_type, mode, dun_bytes, data_unit_size, flags)
        -> Result<Self, BlkCryptoError>;         // blk_crypto_init_key rules
    pub fn with_bytes<R>(&self, f: impl FnOnce(&[u8]) -> R) -> R; // f runs in KEYS
}
pub struct BioCryptContext { pub key: Arc<BlkCryptoKey>, pub dun: [u64; 4] }
pub struct InlineCrypt { pub slot: Option<u32>, pub key, pub dun }
pub enum BlkCryptoError { InvalidArgument, NotSupported, NoPackage, Busy,
                          Overflow, Fault, BadMessage, Io } // errno()
pub fn config_supported_natively(Option<&CryptoProfile>, &CryptoConfig) -> bool;
pub fn config_supported(Option<&CryptoProfile>, &CryptoConfig) -> bool;
pub fn start_using_key(Option<&CryptoProfile>, &BlkCryptoKey) -> Result<(), _>;
pub fn evict_key(Option<&CryptoProfile>, &BlkCryptoKey) -> Result<(), _>;
pub fn derive_sw_secret(Option<&CryptoProfile>, eph, &mut [u8; 32]) -> Result<(), _>;
pub async fn submit<D: BlockDevice>(&D, BlockRequest, Option<&BioCryptContext>)
    -> BlockCompletion;                          // native with a keyslot, else fallback
pub fn dun_increment / dun_is_contiguous / dun_to_iv;

pub mod profile {
    pub trait CryptoLlOps { keyslot_program, keyslot_evict, derive_sw_secret,
                            import_key, generate_key, prepare_key }
    pub struct CryptoCaps { max_dun_bytes_supported, key_types_supported,
                            modes_supported: [u32; 5] }
    pub struct CryptoProfile;                    // new(ops, num_slots, caps)
    // get_keyslot(&key).await -> Keyslot (shared / LRU / waits for idle),
    // evict_key, reprogram_all_keys, import/generate/prepare_key,
    // sysfs_attrs() / sysfs_modes() for queue/crypto/
}
pub mod ioctl {  // BLKCRYPTOIMPORTKEY 0xc0401289, GENERATEKEY 0xc030128a,
                 // PREPAREKEY 0xc040128b over trait UserMemory
    pub fn ioctl(Option<&CryptoProfile>, cmd, arg, &dyn UserMemory)
        -> Option<Result<(), BlkCryptoError>>;
}
pub mod model;   // ModelEngine / ModelInlineDevice: a register-level model
                 // engine for tests (no inline-encryption hardware driver yet)
```

`BlockDeviceSync` carries `crypto_profile()` and `inline_crypt_io(write,
lba, n, data, &InlineCrypt)` (defaults: none / refuse); `SyncBlock` and
`PartitionBlockDevice` forward both (a partition shares its disk's profile).
A key is shared by every domain that submits with it, so the object is shared
memory and the bytes are in KEYS: `with_bytes`, for a driver that programs a
keyslot, runs its closure there. The closure reaches shared memory and device
registers, not the memory of another domain, and must not sleep. The fallback's
keyed transform is used, wiped and freed in KEYS as well.
The fallback en/decrypts each data unit with the mode's crypto API algorithm
under the IV of its DUN (little-endian words), into a bounce buffer for a
write and in place for a read; it takes raw keys only, so a hardware-wrapped
key needs a profile supporting it (`EOPNOTSUPP` from `start_using_key`).
LINUX-GAP: no request merging by DUN contiguity, no capability intersection
for stacked devices other than partitions, the fallback keys one transform
per key instead of keeping keyslots.

### 3.10 Device-mapper tables (`block/src/dm/`)

Linux dm tables and targets (`drivers/md/dm-table.c`), without the mapped
device itself: names, ioctls, suspension and the registry entry are
`narf_filesystem::device_mapper` (filesystem §3.0a.1).

```rust
pub type DeviceLookup<'a> = &'a dyn Fn(&str) -> Result<TcbArc<TableDevice>, i32>;
pub struct TableBuilder<'a>;                     // new(read_only, lookup)
//   add_target(kind, begin, len, params), complete() -> Result<Table, TableError>
pub struct TableError { target: Option<String>, message, errno }
pub struct Table;  // sectors, devices, status(StatusType), message(sector, argv),
                   // calculate_limits, supports_discards, capabilities,
                   // read / write / discard / flush, set_event_sink,
                   // has_no_data_devices, immutable_type, may_replace,
                   // postsuspend
pub trait Target { name, read, write, discard, status, spans, lists_devices,
                   discards, flushes, io_hints, postsuspend, message, as_crypt }
pub static TARGET_TYPES: &[TargetType]; // crypt, striped, linear, zero, error, verity
pub trait EventSink { table_event, uevent(key, value) } // the mapped device
pub struct TableEvent;                           // trigger, uevent: to the bound sink
pub struct TableDevice;                          // a registered device, once per table
pub struct Limits;                               // blk_stack_limits
```

Sectors are 512 bytes. Targets cover the device from sector 0 without gaps;
`TableBuilder` applies `dm_table_add_target`'s checks and returns the message
Linux logs. A `Table` is immutable. `calculate_limits` stacks the limits of
every device a target maps, checks that each mapped area lies inside its
device on block boundaries, and that requests split at target boundaries stay
aligned to each target's block size.

A request is cut at target and stripe-chunk boundaries and its pieces go to the
devices one after another; the first failure is the result. A flush reaches
every device once. FUA is passed to the devices. Discards need every target to
take them and, but for `zero` and `error`, every device below. `striped`
counts I/O errors per stripe, marks a stripe failed in its status and raises a
table event for the first errors.

`verity` (`dm/verity/`, read-only tables) checks every data block against a
hash tree, formats 1 and 0, with any hash of the crypto API. Verified hash
blocks are kept (2 MiB, or 16 blocks if that is more; dropped on suspension). A
hash block is at most 1 MiB, where Linux sets no limit but the block layer's. A corrupt block fails the read
with an I/O error, sets the status to `C`, is logged and is announced in a
CHANGE uevent (`DM_VERITY_ERR_BLOCK_NR=<0 data|1 hash>,<block>`), the last two
for the first 100. `ignore_corruption`, `restart_on_corruption` (through
`verity::install_restart`), `panic_on_corruption`, `ignore_zero_blocks`,
`check_at_most_once` and `try_verify_in_tasklet` (no effect: reads verify where
they are issued) are taken, and so are the four FEC options: a corrupt
block, or a data block that cannot be read, is rebuilt from Reed-Solomon parity, first by the code
alone, then with the hashes naming the bad blocks. Root hash signatures
(`root_hash_sig_key_desc`) are refused as unrecognized, as by a kernel built
without them: there is no PKCS#7 verification. A table holding `verity` is not
replaced by one of another type, except `error`'s.

A mapped device can hold requests back while it is suspended, and with it every
device mapped onto it. `BlockDeviceSync::held_back() -> Option<HeldBack>` is the
wait until such a device takes requests again; wrappers forward it. `SyncBlock`
awaits it before it performs a request, flush or discard, so a waiting async
submitter leaves its CPU to other tasks. The synchronous calls wait themselves,
which only a task that can be parked may do. A device suspended between the two
is waited for by the synchronous call.

`QueueKnobs::restack(dev)` takes over the limits of a stacked device whose
table changed.

LINUX-GAP: I/O is synchronous, so a mapped device has no submission queue of
its own and stripes are not read in parallel.

## 4. Invariants & safety properties

- No byte of I/O data ever lives in `block/` address space; all
  payload movement is DMA between driver and consumer-owned buffer.
- Capability discipline: a consumer with `Cap<BlockDevice, Read>`
  cannot issue `Write` or `Discard` — the trait method is gated at
  the invocation surface.
- **Every `submit` / `flush` / `discard` resolves its
  `Cap<BlockDevice, _>` via `Cap::invoke` at dispatch time.** A
  device detach / hot-remove / admin revoke bumps the device's
  object epoch; outstanding caps return `Err(Revoked)` on their next
  operation. In-flight requests are fenced: the driver drops on-the-
  wire completions for submissions whose cap went stale during the
  trip. See `capabilities/` §3 for epoch mechanics.
- Flush ordering: a submitted flush completes only after every
  previously-submitted write on the same device has completed.
- Discard is advisory (blocks may or may not be zeroed on next read
  unless `WriteZeroes` is used); document this to callers.
- QoS hints are hints, passed on to the driver. The scheduler goes by I/O
  priority, sector and age (§3.3).
- **Submission and completion rings inherit `ipc/` §4 in full:**
  explicit release/acquire barrier pair on indices (matters on
  aarch64), cache-line partitioning, 2-bit wrap counter +
  AVAIL/USED flag, no silent completion drops.
- **Submission back-pressure: standard `ipc/` blocking-via-waker.**
  A consumer that submits faster than the device can absorb is
  blocked until queue space frees. No I/O priority is exempt.
- **Cancellation:** dropping the Future returned by `submit` requests
  cancellation, not blind discard. The driver returns a definitive
  `Cancelled` completion; the DMA buffer is reclaimed only after
  that completion arrives. Dropping without waiting for the
  `Cancelled` is a leak (and a debug-build assertion).
  **The `block/` scheduler is responsible for injecting
  `BlockDevice::cancel(tag)` on behalf of a dropped Future** — the
  user side does not need to issue cancel explicitly; the scheduler
  notices the dropped wake-target and propagates. This closes the
  DMA-buffer UAF hazard at the layer where it can be enforced.
- What the block layer and a driver allocate for a request starts no I/O to be had
  (`GFP_NOIO`): `SyncBlock` puts a `NO_IO` scope around each call of the device and each
  poll of a request's future. The memory could otherwise wait for the very device.

## 5. Architecture notes

Largely arch-neutral. Two points of contact:

- **Memory ordering of submission/completion indices** — release on
  submit, acquire on complete; drivers implement per arch.
- **Atomic 64-bit CAS** on request tag allocation — present on both
  primary archs.

## 6. Dependencies

- **Consumes:** `drivers/` (provides devices), `io/` (DMA buffers),
  `ipc/` (request Narf-Ring), `capabilities/`, `time/` (deadlines),
  `tracing/` (per-request timing via USDT), `scheduler/` (dispatch
  worker task), `rcu/` (device registry — many readers across
  filesystem and direct-block tools, rare writers on hot-plug).
- **Provides to:** `filesystem/` (primary consumer), any direct-block
  userspace tooling with an appropriate cap.

## 7. Stage assignment

| Stage | Lands                                                          |
| ----- | -------------------------------------------------------------- |
| 3     | Core `BlockDevice` trait + `cancel`, mq-deadline scheduler, flush, virtio-blk backing, **composable device stacking via `stack(inner: Cap<BlockDevice, _>, transform: BlockTransform) -> Cap<BlockDevice, _>`** so `crypto/` can register encrypted-at-rest as the first transform without forcing a Stage 4 retrofit of `filesystem/`. |
| 4     | Multi-queue dispatch, discard/TRIM, write-zeroes, per-consumer fair-share, NVMe backing. |
| post-1.0 | Zoned block devices, atomic writes, write hints (stream IDs). |

## 8. Resolved decisions

### 8.1 Page-cache home (resolved)

**Decision:** **page cache lives in `filesystem/`**, not
`block/`. `block/` is a pure pass-through queue layer:
queue, dispatch, complete. Caching policy (read-ahead, dirty
write-back, eviction) is FS-specific and benefits from FS
metadata (which blocks are inodes vs data, which dirs are
hot).

`block/` does NOT cache; every read/write hits the device
unless the FS layer above intercepts. This keeps `block/`
simple and lets per-FS caching strategies coexist.

### 8.2 Request fairness (resolved)

**Status:** not implemented; the scheduler is mq-deadline (§3.3), which
knows classes and no shares.

**Decision:** **per-cap-chain fair share** with a fallback
to per-process when the cap chain is unidentifiable. The
queue scheduler tracks a "request origin" cap chain (provided
by the caller's `Cap<BlockDevice, Submit>` badge) and
applies weighted fair queueing across chains.

Default weights:
- Latency-sensitive (badge flag set): 4×.
- Default: 1×.
- Background (badge flag set): 0.25×.

Drivers receive requests in a single FIFO; the fairness is
above the driver. Per-driver fairness (one driver hogs a
device at the expense of another) is a separate concern
handled by `Cap<Quota, Spend>` (drivers spec §17.2).

### 8.3 Barrier semantics (resolved)

**Decision:** **`flush` is sufficient; no explicit barriers**.
Modern devices (NVMe, virtio-blk) provide flush + write-back
caching that satisfies POSIX `fsync` semantics. NARF's block
layer exposes:

```rust
pub enum BlockOp {
    Read   { lba: u64, n: u16, buf: Cap<DmaBuffer, Write> },
    Write  { lba: u64, n: u16, buf: Cap<DmaBuffer, Read> },
    Flush,                            // wait for prior writes durable
    Discard{ lba: u64, n: u32 },     // TRIM/UNMAP
}
```

`Flush` is ordered: it completes after all prior `Write`s on
the same queue have hit durable media. This is the only
ordering guarantee at the block layer; FS layers compose
their own crash-consistency around `Flush`.

### 8.4 Encryption-at-rest placement (resolved)

**Decision:** **between `filesystem/` and `block/`** (per-file
or per-FS encryption), not at the device level.

`crypto/` exposes `Cap<Key<Aes256Gcm>, Use>`; the FS layer
encrypts payloads before submitting to `block/`. Full-device
encryption is a special case where the FS layer treats every
block uniformly, and is configured at mount time.

This placement lets:
- Per-file encryption (different keys per directory tree).
- Cross-device encryption survival (data on one device
  decrypts the same way on another).
- Driver-side simplicity (no crypto in driver code).

The minor cost is the FS pays the encrypt/decrypt overhead;
acceptable for v1.0. AES-NI / Crypto Extensions on modern
silicon makes it cheap.

### 8.5 Hot-remove handling (resolved)

**Decision:** **fail-fast all in-flight I/O on hot-remove**,
no live migration in v1.0.

When `bus/` signals `BusEvent::Removed` for a block device:
1. Driver's `Driver::quiesce()` runs — driver stops issuing
   new ops, waits for hardware to drain or times out.
2. `block/` revokes the device's `Cap<BlockDevice, _>`; all
   in-flight requests complete with `Err(DeviceRemoved)`.
3. FS layer above receives the errors and propagates them
   (typically as `EIO`).

Live migration (transfer in-flight requests to a different
device) is Stage 5+ work — requires multi-device replication
that's an FS concern, not a block-layer one.

## 9. ABI versioning

`block/` exports through SDK at `@v0`:

- `BlockOp` enum.
- `BlockDeviceSync` and `BlockDeviceAsync` traits (drivers
  implement; FS layers consume).
- `Cap<BlockDevice, _>` and badging (priority hints).

`BLOCK_ABI_MAJOR = 1`, `BLOCK_ABI_MINOR = 0`.

## 10. Open questions

(none — all v0.1 questions resolved in §8)
