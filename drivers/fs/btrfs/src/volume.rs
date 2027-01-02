// SPDX-License-Identifier: GPL-2.0-or-later
// SPDX-FileCopyrightText: NARF contributors
// Linux kernel credits: see LICENSES.md.

//! Mounted btrfs volume: block I/O, chunk-map bootstrap, logical reads.
//!
//! Read call chain mirrors `/usr/src/linux/fs/btrfs`: `open_ctree` reads the
//! superblock, bootstraps the chunk map from `sys_chunk_array`, walks the chunk
//! tree to complete the logical→physical map, then reads the root tree to find
//! the default FS tree. Every read above the superblock is by logical address
//! and goes through [`BtrfsVolume::read_logical`].
//!
//! Mutable metadata (the chunk map, the tree roots, the live superblock) lives
//! behind one `IrqSafeSpinLock`. The lock is **never** held across a block-I/O
//! `await`: readers snapshot the scalars they need (a physical offset, a root
//! address), drop the guard, then do I/O. Holding a spinlock across
//! `poll_blocking` would wedge the volume under an IRQ-driven backend.

use alloc::boxed::Box;
use alloc::collections::{BTreeMap, BTreeSet};
use alloc::sync::{Arc, Weak};
use alloc::vec;
use alloc::vec::Vec;

use narf_block::{BlockDevice, BlockError};
use narf_filesystem::FsError;
use narf_lib::id::DomainId;
use narf_lib::mutex::Mutex;
use narf_lib::sync::{IrqSafeSpinLock, SharedRegistryLock};
use narf_lib::tcb_map::{TcbChunks, TcbQueue};
use narf_memory::reclaim::ReclaimCtx;

use alloc::string::String;

use crate::btree;
use crate::cache_budget::{is_on_node, NodeBytes, LOOK};
use crate::chunk::{ChunkMap, ChunkProfile};
use crate::format::{self, BtrfsKey, Superblock};
use crate::inode::InodeItem;
use crate::out_of_line::boxed;
use narf_lib::tcb_arena::{TcbArc, TcbWeak};

/// Selects which subvolume a `mount -t btrfs` request roots at.
#[derive(Clone, Debug, PartialEq, Eq)]
pub enum Subvol {
    /// `subvolid=N` — a subvolume root objectid.
    Id(u64),
    /// `subvol=PATH` — a path from the top-level FS tree to a subvolume root.
    Name(String),
}

/// Profile targets for a balance conversion. `None` leaves that allocation
/// class unchanged. Mixed DATA+METADATA block groups require identical data
/// and metadata targets, as they do in Linux.
#[derive(Copy, Clone, Debug, Default, PartialEq, Eq)]
pub struct BalanceProfiles {
    pub data: Option<ChunkProfile>,
    pub metadata: Option<ChunkProfile>,
    pub system: Option<ChunkProfile>,
}

/// Counts returned by a completed synchronous balance.
#[derive(Copy, Clone, Debug, Default, PartialEq, Eq)]
pub struct BalanceStats {
    pub considered: u64,
    pub converted: u64,
}

/// One member device with its geometry. Different members may expose
/// different logical block sizes. Every read and write goes to the device as
/// its own scatter-gather request over the caller's pages ([`crate::bio`]):
/// nothing here is held across a device round trip.
#[derive(Debug)]
struct VolumeDevice<B: BlockDevice> {
    device: Arc<B>,
    capacity: u64,
    /// The device's logical block size in bytes.
    block_size: usize,
    /// DMA domain the volume's page lists are registered in.
    domain: DomainId,
    /// Member-specific embedded dev_item, preserved while common superblock
    /// transaction fields are replicated to every device.
    dev_item: IrqSafeSpinLock<[u8; format::SUPERBLOCK_DEV_ITEM_SIZE]>,
    /// Serialises the read-modify-write of a range that starts or ends
    /// inside a device block — never a node, a data sector or a superblock,
    /// which are block aligned on every supported LBA size.
    rmw: Mutex<()>,
}

/// One member device as scanned at mount: the device, the offset of the
/// superblock copy that decoded, that superblock, and its flags. Mount
/// member selection keys these by devid.
type ScannedMember<B> = (Arc<VolumeDevice<B>>, u64, Superblock, u64);

impl<B: BlockDevice> VolumeDevice<B> {
    fn new(
        device: Arc<B>,
        capacity: u64,
        dev_item: [u8; format::SUPERBLOCK_DEV_ITEM_SIZE],
        domain: DomainId,
    ) -> Arc<Self> {
        let block_size = device.logical_block_size() as usize;
        Arc::new(Self {
            device,
            capacity,
            block_size,
            domain,
            dev_item: IrqSafeSpinLock::new(dev_item),
            rmw: Mutex::new(()),
        })
    }

    /// Read `dst.len()` bytes at device byte offset `offset`.
    async fn read(&self, offset: u64, dst: &mut [u8], killable: bool) -> Result<(), FsError> {
        crate::bio::read_exact_from(
            &*self.device,
            self.block_size,
            self.domain,
            self.capacity,
            offset,
            dst,
            killable,
        )
        .await
    }

    /// Write `src` at device byte offset `offset`.
    async fn write(&self, offset: u64, src: &[u8], fua: bool) -> Result<(), FsError> {
        crate::bio::write_exact_to(
            &*self.device,
            self.block_size,
            self.domain,
            &self.rmw,
            self.capacity,
            offset,
            src,
            fua,
        )
        .await
    }
}

/// A published commit's write-out: its new nodes and the superblock image
/// that names them ([`BtrfsVolume::finish_write_out`]).
#[derive(Debug)]
pub(crate) struct WriteOut {
    /// The commit's generation.
    pub(crate) gen: u64,
    /// Every node the commit allocated, stamped; dirty in the node cache
    /// until written.
    pub(crate) nodes: Vec<(u64, Vec<u8>)>,
    /// The superblock image, staged once the nodes are out.
    pub(crate) raw_super: Vec<u8>,
    /// [`BtrfsVolume::write_node_root_admin`]'s gate.
    pub(crate) root_admin: bool,
    /// Subvolume roots, `(tree, (root, level))`, as the last durable commit
    /// left them: put back if the write-out fails, so what readers see is
    /// what the device holds.
    pub(crate) rollback: Vec<(u64, (u64, u8))>,
}

/// Test-only: while set, a write-out waits before writing anything, as one
/// held up by a saturated device would; [`WRITE_OUT_HELD`] once one has.
#[cfg(feature = "kernel-test")]
pub(crate) static WRITE_OUT_HOLD: core::sync::atomic::AtomicBool =
    core::sync::atomic::AtomicBool::new(false);
#[cfg(feature = "kernel-test")]
pub(crate) static WRITE_OUT_HELD: core::sync::atomic::AtomicBool =
    core::sync::atomic::AtomicBool::new(false);

/// A data extent withheld from allocation while its write is in flight
/// ([`BtrfsVolume::hold_inflight_data`]); released on drop.
pub(crate) struct InflightData<'a> {
    list: &'a IrqSafeSpinLock<TcbChunks<(u64, u64)>>,
    range: (u64, u64),
}

impl Drop for InflightData<'_> {
    fn drop(&mut self) {
        let mut list = self.list.lock();
        if let Some(at) = list.iter().position(|r| *r == self.range) {
            list.swap_remove(at);
        }
    }
}

/// Test-only: while set, a data write waits before its device write
/// ([`DATA_WRITE_HELD`] once one has), as one held up by a slow device.
#[cfg(feature = "kernel-test")]
pub(crate) static DATA_WRITE_HOLD: core::sync::atomic::AtomicBool =
    core::sync::atomic::AtomicBool::new(false);
#[cfg(feature = "kernel-test")]
pub(crate) static DATA_WRITE_HELD: core::sync::atomic::AtomicBool =
    core::sync::atomic::AtomicBool::new(false);

/// Test-only: while set, a data write waits after carving its extent and
/// registering the inflight hold, with the batch lock still held
/// ([`CARVE_HELD`] once one has), as a writer preempted in that window
/// would. The hold must already withhold the extent from every allocator.
#[cfg(feature = "kernel-test")]
pub(crate) static CARVE_HOLD: core::sync::atomic::AtomicBool =
    core::sync::atomic::AtomicBool::new(false);
#[cfg(feature = "kernel-test")]
pub(crate) static CARVE_HELD: core::sync::atomic::AtomicBool =
    core::sync::atomic::AtomicBool::new(false);

/// Cached metadata nodes, keyed by logical address.
///
/// `epoch` is what makes filling the cache safe against a concurrent write.
/// A reader that misses must drop the lock to do its I/O, and a writer may
/// invalidate that very address while the read is in flight; inserting the
/// bytes afterwards would publish a node that is already stale. The reader
/// samples `epoch` before its read and only inserts if no invalidation has
/// happened since, so a racing write costs a skipped fill rather than a wrong
/// answer.
///
/// The cache is bounded in bytes, in two generations. Every fill and every
/// hit lands in `young`; when `young` would grow past half the budget, `old`
/// is dropped and `young` takes its place. A node used since the last
/// turn-over therefore survives the next one, and only nodes nothing has
/// touched for a whole generation go. (It used to be one map emptied when it
/// reached the bound, so a walk over more nodes than the bound — every extent
/// item of a large fragmented file, say — left nothing behind for the next
/// one, which read it all from the device again, upper levels included.)
///
/// The budget is [`crate::cache_budget::NODE_CACHE`] of RAM; it used to be a
/// fixed 4,096 nodes, 64 MiB at 16 KiB whatever the machine.
///
/// `dirty` holds a frozen commit's nodes from the moment the commit fixes
/// them until its write-out has put them on the device (Linux keeps a
/// transaction's dirty extent buffers in memory until
/// `btrfs_write_and_wait_transaction` has written them). Readers of the
/// trees that commit published find them there; nothing may evict,
/// invalidate or replace them meanwhile, because the device does not hold
/// them yet: they sit outside the two generations and the budget, an
/// invalidation of their range leaves them alone, and a device fill of
/// their address is not published.
#[derive(Debug)]
struct NodeCache {
    young: BTreeMap<u64, Arc<alloc::vec::Vec<u8>>>,
    old: BTreeMap<u64, Arc<alloc::vec::Vec<u8>>>,
    dirty: BTreeMap<u64, Arc<alloc::vec::Vec<u8>>>,
    /// Bytes charged for `young` and `old` ([`node_charge`]).
    young_bytes: NodeBytes,
    old_bytes: NodeBytes,
    /// Where a shrinker for one node goes on, that passed over many nodes of others.
    look_from: u64,
    /// Most bytes both generations may hold together.
    budget: usize,
    epoch: u64,
}

/// One generation of the [`NodeCache`], as retired by a turn-over: dropped
/// by the caller once the cache lock is released, since it frees up to half
/// the cache's nodes.
type RetiredNodes = BTreeMap<u64, Arc<alloc::vec::Vec<u8>>>;

/// Bookkeeping a cached node costs on top of its bytes: the `Arc` header and
/// `Vec` triple, and its share of the map's B-tree node.
const NODE_ENTRY_OVERHEAD: usize = 64;

/// What caching `node` costs the heap.
fn node_charge(node: &Arc<alloc::vec::Vec<u8>>) -> usize {
    node.capacity() + NODE_ENTRY_OVERHEAD
}

/// The node cache budget of a filesystem mounted now. Kernel tests keep the
/// 4 MiB they always had, so a test still turns the cache over and the
/// many fixtures a run mounts stay small.
fn node_cache_budget() -> usize {
    let budget = crate::cache_budget::NODE_CACHE.of(crate::cache_budget::total_ram_bytes());
    if cfg!(feature = "kernel-test") {
        budget.min(4 * crate::cache_budget::MIB)
    } else {
        budget
    }
}

/// Commits allowed to stage before the superblock is forced out.
///
/// Bounds two things: how much work a crash discards, and how long pinned
/// extents withhold free space.
///
/// One, because staging a second buys nothing measurable. Deferring the
/// superblock was worth having when every operation committed — it was then
/// the only thing amortising a write and a barrier across more than one
/// mutation. Now that a transaction carries every operation of its commit
/// interval, that amortisation has already happened, and the superblock is
/// one write per batch rather than one per operation. Interleaved paired runs
/// of the write smoke put a depth of 1 at 2.51e9 cycles against 2.49e9 for a
/// depth of 2 — a 0.7% difference on a host whose run-to-run spread is nearer
/// 2x, which is to say no difference at all.
///
/// So the depth is spent on the other side of the trade instead: at 1, a
/// crash can discard one batch rather than two, and freed space is withheld
/// for one commit rather than two. Both are paid for in real failure
/// behaviour; the throughput it would have bought is not there to lose.
const MAX_STAGED_COMMITS: usize = 1;

impl NodeCache {
    fn new(budget: usize) -> Self {
        Self {
            young: BTreeMap::new(),
            old: BTreeMap::new(),
            dirty: BTreeMap::new(),
            young_bytes: NodeBytes::new(),
            old_bytes: NodeBytes::new(),
            look_from: 0,
            budget,
            epoch: 0,
        }
    }

    /// Test-only: bytes both generations hold.
    #[cfg(feature = "kernel-test")]
    fn bytes(&self) -> usize {
        self.young_bytes.total() + self.old_bytes.total()
    }

    /// Drop `logical` and advance the epoch, so any fill already in flight for
    /// it (or for anything else) declines to publish.
    fn invalidate(&mut self, logical: u64) {
        self.remove(logical);
        self.epoch = self.epoch.wrapping_add(1);
    }

    /// The cached node at `logical`, which becomes young again.
    fn get(&mut self, logical: u64) -> Option<(Arc<alloc::vec::Vec<u8>>, Option<RetiredNodes>)> {
        if let Some(hit) = self.dirty.get(&logical) {
            return Some((hit.clone(), None));
        }
        if let Some(hit) = self.young.get(&logical) {
            return Some((hit.clone(), None));
        }
        let hit = self.old.remove(&logical)?;
        self.old_bytes.sub(&hit, node_charge(&hit));
        let retired = self.insert(logical, hit.clone());
        Some((hit, retired))
    }

    /// Cache `node` at `logical`. Returns the generation this retired, if
    /// it turned the cache over. A dirty node at `logical` is not replaced:
    /// it is newer than anything the device can have returned.
    fn insert(&mut self, logical: u64, node: Arc<alloc::vec::Vec<u8>>) -> Option<RetiredNodes> {
        if self.dirty.contains_key(&logical) {
            return None;
        }
        if let Some(stale) = self.old.remove(&logical) {
            self.old_bytes.sub(&stale, node_charge(&stale));
        }
        let charge = node_charge(&node);
        if let Some(slot) = self.young.get_mut(&logical) {
            self.young_bytes.add(&node, charge);
            let replaced = core::mem::replace(slot, node);
            self.young_bytes.sub(&replaced, node_charge(&replaced));
            return None;
        }
        // Turn over before the young generation outgrows half the budget, so
        // the two together never exceed it (a node bigger than half the
        // budget, which no floor allows, would still be kept alone).
        let retired = (!self.young.is_empty()
            && self.young_bytes.total() + charge > self.budget / 2)
            .then(|| {
                self.old_bytes = core::mem::replace(&mut self.young_bytes, NodeBytes::new());
                core::mem::replace(&mut self.old, core::mem::take(&mut self.young))
            });
        self.young_bytes.add(&node, charge);
        self.young.insert(logical, node);
        retired
    }

    /// Hold `node` at `logical` as dirty until [`Self::clean`]: a frozen
    /// commit's node, not on the device yet. Any clean copy of the address
    /// goes, and the epoch moves so no fill in flight publishes over it.
    fn mark_dirty(&mut self, logical: u64, node: Arc<alloc::vec::Vec<u8>>) {
        self.remove(logical);
        self.dirty.insert(logical, node);
        self.epoch = self.epoch.wrapping_add(1);
    }

    /// The dirty node at `logical` is done with. Written, it becomes an
    /// ordinary young entry; discarded (its commit failed before it
    /// published, so no tree references the address), it is dropped and the
    /// next reader goes to the device. The epoch moves either way, so a fill
    /// that read the address before the write finished does not publish what
    /// it read.
    fn clean(&mut self, logical: u64, written: bool) -> Option<RetiredNodes> {
        let node = self.dirty.remove(&logical)?;
        self.epoch = self.epoch.wrapping_add(1);
        written.then(|| self.insert(logical, node)).flatten()
    }

    /// Whether `logical` is held dirty.
    fn is_dirty(&self, logical: u64) -> bool {
        self.dirty.contains_key(&logical)
    }

    /// Drop the node cached at `logical`, if any. A dirty node stays: until
    /// its write-out ends, the cache is the only place it exists.
    fn remove(&mut self, logical: u64) {
        if let Some(node) = self.young.remove(&logical) {
            self.young_bytes.sub(&node, node_charge(&node));
        }
        if let Some(node) = self.old.remove(&logical) {
            self.old_bytes.sub(&node, node_charge(&node));
        }
    }

    /// Test-only: [`Self::shrink_on`] for every NUMA node.
    #[cfg(feature = "kernel-test")]
    fn shrink(&mut self, max_bytes: usize) -> usize {
        self.shrink_on(&ReclaimCtx::global(0), max_bytes)
    }

    /// Give back at most `max_bytes` (the shrinker's share): the old
    /// generation first, whose nodes nothing has used since the last
    /// turn-over, then the young one. Returns the bytes released.
    ///
    /// Allocation-free. Dropping an entry does not move the epoch: what is
    /// left is still current, and a fill in flight may still publish.
    ///
    /// With a NUMA node in `ctx` only of what lies there.
    fn shrink_on(&mut self, ctx: &ReclaimCtx, max_bytes: usize) -> usize {
        let mut freed = 0;
        let mut looks = LOOK;
        for (map, bytes) in [
            (&mut self.old, &mut self.old_bytes),
            (&mut self.young, &mut self.young_bytes),
        ] {
            let mut from = self.look_from;
            while bytes.of(ctx) != 0 {
                let Some((&at, node)) = map.range(from..).next() else {
                    break;
                };
                if !is_on_node(ctx, node) {
                    looks -= 1;
                    if looks == 0 {
                        self.look_from = at;
                        return freed;
                    }
                    from = at + 1;
                    continue;
                }
                let charge = node_charge(node);
                if freed + charge > max_bytes {
                    return freed;
                }
                if let Some(node) = map.remove(&at) {
                    bytes.sub(&node, charge);
                }
                from = at;
                freed += charge;
            }
        }
        self.look_from = 0;
        freed
    }

    /// Addresses of the cached nodes in `[from, end)`.
    fn cached_in(&self, from: u64, end: u64) -> alloc::vec::Vec<u64> {
        self.young
            .range(from..end)
            .chain(self.old.range(from..end))
            .map(|(&addr, _)| addr)
            .collect()
    }

    /// Test-only: whether a node read once per insert survives twice the
    /// budget of other inserts, and whether the cache stays within its
    /// budget in bytes.
    #[cfg(feature = "kernel-test")]
    fn __test_keeps_what_is_used() -> bool {
        const NODESIZE: usize = 16 * 1024;
        const NODES: usize = 64;
        let budget = NODES * (NODESIZE + NODE_ENTRY_OVERHEAD);
        let mut cache = NodeCache::new(budget);
        let node = || Arc::new(alloc::vec![0u8; NODESIZE]);
        let hot = 7u64;
        let _ = cache.insert(hot, node());
        for cold in 0..2 * NODES as u64 {
            let _ = cache.insert(1000 + cold, node());
            if cache.get(hot).is_none() || cache.bytes() > budget {
                return false;
            }
        }
        // What nothing used for a generation is gone; what was just put in
        // is not.
        let last = 1000 + 2 * NODES as u64 - 1;
        cache.get(1000).is_none() && cache.get(last).is_some() && {
            cache.remove(last);
            cache.invalidate(hot);
            cache.get(last).is_none() && cache.get(hot).is_none() && cache.epoch == 1
        }
    }
}

/// Every mounted filesystem's node cache, for the shrinker.
static NODE_CACHES: SharedRegistryLock<Vec<Weak<IrqSafeSpinLock<NodeCache>>>> =
    SharedRegistryLock::new(Vec::new());

static NODE_SHRINKER_REGISTERED: core::sync::atomic::AtomicBool =
    core::sync::atomic::AtomicBool::new(false);

/// Let reclaim shrink `cache` under memory pressure, as Linux's btree inode
/// hands its extent buffers' pages to page reclaim
/// (`btree_release_folio`). One shrinker covers every filesystem; caches of
/// unmounted filesystems are dropped from the list here.
fn register_node_cache(cache: &Arc<IrqSafeSpinLock<NodeCache>>) {
    {
        let mut caches = NODE_CACHES.lock();
        caches.retain(|cache| cache.strong_count() != 0);
        caches.push(Arc::downgrade(cache));
    }
    if !NODE_SHRINKER_REGISTERED.swap(true, core::sync::atomic::Ordering::AcqRel) {
        narf_memory::reclaim::register_shrinker(narf_memory::reclaim::Shrinker {
            name: "btrfs-nodes",
            holds: narf_memory::reclaim::Holds::Heap,
            count: node_shrinker_count,
            scan: node_shrinker_scan,
        });
    }
}

/// Shrinker `count`: base pages the node caches hold. Allocation-free.
fn node_shrinker_count(ctx: &ReclaimCtx) -> usize {
    let caches = NODE_CACHES.lock();
    let bytes = caches
        .iter()
        .filter_map(Weak::upgrade)
        .fold(0usize, |sum, cache| {
            let cache = cache.lock();
            sum.saturating_add(cache.young_bytes.of(ctx) + cache.old_bytes.of(ctx))
        });
    bytes / crate::cache_budget::PAGE
}

/// Shrinker `scan`: release at most `nr` base pages of cached nodes, never
/// reporting more. Allocation-free.
fn node_shrinker_scan(ctx: &ReclaimCtx, nr: usize) -> usize {
    let max = nr.saturating_mul(crate::cache_budget::PAGE);
    let mut freed = 0usize;
    let caches = NODE_CACHES.lock();
    for cache in caches.iter().filter_map(Weak::upgrade) {
        if freed >= max {
            break;
        }
        freed += cache.lock().shrink_on(ctx, max - freed);
    }
    freed / crate::cache_budget::PAGE
}

/// Test-only: [`NodeCache::__test_keeps_what_is_used`].
#[cfg(feature = "kernel-test")]
pub(crate) fn __test_node_cache_keeps_what_is_used() -> bool {
    NodeCache::__test_keeps_what_is_used()
}

/// Test-only: a dirty node survives everything that drops clean ones — an
/// invalidation of its range, eviction by a full cache, a shrink, a
/// `forget` — and a device fill of its address does not replace it; once
/// written it is an ordinary clean entry, and a discarded one (its commit
/// failed before publishing) is gone.
#[cfg(feature = "kernel-test")]
pub(crate) fn __test_node_cache_dirty_entries() -> Result<(), &'static str> {
    const NODESIZE: usize = 16 * 1024;
    let budget = 8 * (NODESIZE + NODE_ENTRY_OVERHEAD);
    let mut cache = NodeCache::new(budget);
    let frozen = Arc::new(alloc::vec![0xAAu8; NODESIZE]);
    let at = 4 * NODESIZE as u64;
    let _ = cache.insert(at, Arc::new(alloc::vec![0x11u8; NODESIZE]));
    cache.mark_dirty(at, frozen.clone());
    let holds = |cache: &mut NodeCache| {
        cache
            .get(at)
            .is_some_and(|(node, _)| Arc::ptr_eq(&node, &frozen))
    };
    if !holds(&mut cache) {
        return Err("a dirty node did not replace the clean copy of its address");
    }
    // A device fill of the address (stale bytes) is not published.
    let _ = cache.insert(at, Arc::new(alloc::vec![0x22u8; NODESIZE]));
    // Invalidation, as a write of an overlapping range does.
    for addr in cache.cached_in(at, at + NODESIZE as u64) {
        cache.invalidate(addr);
    }
    cache.remove(at);
    // Eviction: far more clean nodes than the budget holds, then a shrink.
    for n in 0..64u64 {
        let _ = cache.insert(
            (100 + n) * NODESIZE as u64,
            Arc::new(alloc::vec![0u8; NODESIZE]),
        );
    }
    cache.shrink(usize::MAX);
    if !holds(&mut cache) {
        return Err("a dirty node was replaced, invalidated or evicted");
    }
    if cache.bytes() != 0 {
        return Err("a dirty node was charged to the budget");
    }
    let _ = cache.clean(at, true);
    if !holds(&mut cache) || cache.is_dirty(at) {
        return Err("a written dirty node did not become a clean entry");
    }
    cache.shrink(usize::MAX);
    if cache.get(at).is_some() {
        return Err("a written node stayed unevictable");
    }
    cache.mark_dirty(at, frozen.clone());
    let _ = cache.clean(at, false);
    if cache.get(at).is_some() {
        return Err("a discarded dirty node stayed cached");
    }
    Ok(())
}

/// Test-only: fill a node cache with a 16-node budget far past it and
/// report whether it stayed within the budget in bytes, then whether a
/// shrink releases no more than asked, the old generation before the young
/// one, and everything when asked for everything.
#[cfg(feature = "kernel-test")]
pub(crate) fn __test_node_cache_bytes_and_shrink() -> Result<(), &'static str> {
    const NODESIZE: usize = 16 * 1024;
    let charge = NODESIZE + NODE_ENTRY_OVERHEAD;
    let budget = 16 * charge;
    let mut cache = NodeCache::new(budget);
    for logical in 0..1000u64 {
        let _ = cache.insert(logical * NODESIZE as u64, Arc::new(vec![0u8; NODESIZE]));
        if cache.bytes() > budget {
            return Err("node cache outgrew its byte budget");
        }
    }
    let (old, young) = (cache.old_bytes.total(), cache.young_bytes.total());
    if old == 0 || young == 0 {
        return Err("node cache did not keep two generations");
    }
    if cache.shrink(charge - 1) != 0 {
        return Err("shrink released more than it was asked for");
    }
    if cache.shrink(charge) != charge || cache.old_bytes.total() != old - charge {
        return Err("shrink did not release the old generation first");
    }
    // Each NUMA node gives up what lies there, and nothing else.
    for node in 0..narf_memory::FRAME_MAX_NUMA_NODES {
        let ctx = ReclaimCtx::for_node(node, 0);
        let (there, all) = (
            cache.old_bytes.of(&ctx) + cache.young_bytes.of(&ctx),
            cache.bytes(),
        );
        let one = charge.min(there);
        if cache.shrink_on(&ctx, charge) != one || cache.bytes() != all - one {
            return Err("a shrink for one node went by another");
        }
    }
    let rest = cache.bytes();
    if cache.shrink(usize::MAX) != rest || cache.bytes() != 0 {
        return Err("a full shrink left nodes behind");
    }
    if !cache.young.is_empty() || !cache.old.is_empty() {
        return Err("byte count and maps disagree after a shrink");
    }
    Ok(())
}

/// Test-only: the reclaim shrinker sees this filesystem's node cache, and
/// `(bytes cached, budget)` of it.
#[cfg(feature = "kernel-test")]
impl<B: BlockDevice> VolCore<B> {
    pub(crate) fn __test_node_cache_bytes(&self) -> (usize, usize) {
        let cache = self.nodes.lock();
        (cache.bytes(), cache.budget)
    }

    pub(crate) fn __test_node_cache_registered(&self) -> bool {
        NODE_CACHES
            .lock()
            .iter()
            .any(|cache| core::ptr::eq(cache.as_ptr(), Arc::as_ptr(&self.nodes)))
    }

    /// Entries in the anchor and generation tables.
    pub(crate) fn __test_inode_table_sizes(&self) -> (usize, usize) {
        let tables = self.inode_tables.lock();
        (tables.anchors.len(), tables.generations.values.len())
    }
}

/// Test-only: drive the node-cache shrinker as kswapd would.
#[cfg(feature = "kernel-test")]
pub(crate) fn __test_node_shrinker(nr: usize) -> (usize, usize) {
    let ctx = narf_memory::reclaim::ReclaimCtx::global(nr);
    let count = node_shrinker_count(&ctx);
    (count, node_shrinker_scan(&ctx, nr))
}

/// Mutable volume metadata guarded by one lock (never held across I/O).
#[derive(Debug)]
struct VolState {
    /// The live superblock. Its tree roots and `generation` advance on a COW
    /// write; the read path snapshots the roots it needs.
    superblock: Superblock,
    /// Physical offset of the superblock copy selected at mount. Reads use this
    /// until the next commit rewrites every mirror and heals the primary.
    superblock_source: (u64, u64),
    /// Completed logical→physical chunk map.
    chunk_map: ChunkMap,
    /// Live root of every subvolume some mount (or an in-flight commit) has
    /// selected, keyed by tree objectid. Shared by every mount of the
    /// filesystem, so a batch staged through one mount of a subvolume is seen
    /// by every other mount of it, as Linux shares one `btrfs_root` per tree.
    subvols: BTreeMap<u64, LiveSubvol>,
    /// Highest logical address handed out by a write this session. Seeds the
    /// next write's allocator so successive writes don't collide before the
    /// extent tree records the allocations. Reset to 0 at mount.
    alloc_floor: u64,
}

/// The live state of one subvolume tree, shared by every mount of it.
#[derive(Copy, Clone, Debug)]
struct LiveSubvol {
    root: u64,
    level: u8,
    /// On-disk `btrfs_root_item.flags` (`BTRFS_ROOT_SUBVOL_RDONLY`).
    flags: u64,
    /// Mounts currently rooted at this subvolume.
    mounts: usize,
    /// The subvolume was deleted. Its tree stays until nothing holds it
    /// ([`VolCore::begin_drop`]).
    dead: bool,
}

/// The inode numbers of one fs tree ([`VolCore::take_inode_number`]).
#[derive(Copy, Clone, Debug, Default)]
struct InodeNumbers {
    /// The highest one that is known to be or to have been in use.
    highest: u64,
    /// `highest` counts what is on disk (`btrfs_init_root_free_objectid`).
    counted: bool,
}

/// A live tree root pinned against reallocation while a lock-free reader
/// walks from it ([`BtrfsVolume::pin_live_root`]).
pub(crate) struct RootPin<B: BlockDevice> {
    core: Arc<VolCore<B>>,
    root: u64,
}

impl<B: BlockDevice> RootPin<B> {
    pub(crate) fn root(&self) -> u64 {
        self.root
    }
}

impl<B: BlockDevice> Drop for RootPin<B> {
    fn drop(&mut self) {
        let mut pins = self.core.reader_roots.lock();
        if let Some(count) = pins.get_mut(&self.root) {
            *count -= 1;
            if *count == 0 {
                pins.remove(&self.root);
            }
        }
    }
}

/// What the lock-free read side keeps the allocator from reusing.
///
/// A reader takes no operation lock (Linux reads a page-cache folio and walks
/// the btree without waiting for a transaction, and neither may NARF: a commit
/// lasts hundreds of milliseconds on a real root). The tree it walks is immutable
/// COW state, but a commit frees blocks and extents that tree still names, and
/// the next transaction may reallocate them while the reader's I/O is on its
/// way. Linux closes that with the folio lock against truncate and with commit
/// roots; here every commit's freed ranges stay withheld until each reader that
/// started before that commit has finished, RCU-style.
#[derive(Debug, Default)]
pub(crate) struct ReaderEpochs {
    /// Advanced by every durable commit ([`VolCore::unpin_through`]).
    current: u64,
    /// Running readers per the epoch they started in.
    active: BTreeMap<u64, u32>,
    /// Ranges a commit released while older readers ran: `(last epoch that
    /// can reference it, start, len)`, oldest epoch first.
    retired: TcbQueue<(u64, u64, u64)>,
}

impl ReaderEpochs {
    fn enter(&mut self) -> u64 {
        *self.active.entry(self.current).or_insert(0) += 1;
        self.current
    }

    fn exit(&mut self, epoch: u64) {
        let Some(count) = self.active.get_mut(&epoch) else {
            return;
        };
        *count -= 1;
        if *count > 0 {
            return;
        }
        // Only the oldest epoch withholds anything: a younger one going
        // leaves every range where it was.
        let oldest = self.active.keys().next() == Some(&epoch);
        self.active.remove(&epoch);
        if oldest {
            self.prune();
        }
    }

    /// A commit made this range unreachable from every tree a reader starting
    /// after the next [`Self::advance`] can sample. A reader that started in the
    /// current epoch or earlier may still reference it.
    fn retire(&mut self, start: u64, len: u64) {
        if !self.active.is_empty() {
            self.retired.push_back((self.current, start, len));
        }
    }

    /// Whoever starts reading from now on starts in the next epoch.
    fn advance(&mut self) {
        self.current += 1;
    }

    /// No running reader started in `epoch` or earlier, so a range retired
    /// at `epoch` is safe to TRIM: nothing can still read the freed blocks.
    fn epoch_clear(&self, epoch: u64) -> bool {
        self.active
            .keys()
            .next()
            .is_none_or(|&oldest| oldest > epoch)
    }

    fn prune(&mut self) {
        let Some(oldest) = self.active.keys().next().copied() else {
            self.retired.clear();
            return;
        };
        // `current` only grows, so `retired` is ordered by epoch.
        while self
            .retired
            .front()
            .is_some_and(|&(epoch, _, _)| epoch < oldest)
        {
            self.retired.pop_front();
        }
    }
}

/// A running lock-free read ([`VolCore::begin_reader`]).
#[derive(Debug)]
pub(crate) struct ReaderGuard<B: BlockDevice> {
    core: Arc<VolCore<B>>,
    epoch: u64,
}

impl<B: BlockDevice> Drop for ReaderGuard<B> {
    fn drop(&mut self) {
        self.core.reader_epochs.lock().exit(self.epoch);
    }
}

/// A data operation stepped out of the transaction for its I/O
/// ([`BtrfsVolume::step_out_for_io`]), holding the reader epoch that keeps
/// the root it sampled before stepping out walkable meanwhile. The epoch is
/// entered before the join is given up, so there is no instant at which
/// neither protects the sampled root, and it is released only after
/// [`Self::step_in`] has rejoined (#3941).
pub(crate) struct SteppedOut<'a, B: BlockDevice> {
    upgrade: Option<crate::txn_gate::Upgrade<'a>>,
    _reader: ReaderGuard<B>,
}

impl<B: BlockDevice> SteppedOut<'_, B> {
    /// Join the transaction again, waiting behind any close.
    pub(crate) async fn step_in(self) {
        if let Some(upgrade) = self.upgrade {
            upgrade.step_in().await;
        }
    }
}

/// Guard of [`VolCore::hold_commits`]; releases the hold when dropped (also
/// when the operation's future is dropped mid-way).
#[derive(Debug)]
pub(crate) struct CommitHold<'a>(&'a core::sync::atomic::AtomicUsize);

/// A wait on a syscall's behalf that SIGKILL ends ([`narf_filesystem::killable`]).
/// The error never reaches the caller's program: a task sent SIGKILL does
/// not return from its system call.
///
/// It is [`FsError::Interrupted`] (Linux `-EINTR` from a `*_killable` wait),
/// distinct from every answer about the filesystem: a lookup or read that
/// ends this way must not be taken for a miss, corruption or a busy object.
pub(crate) async fn killable<F: core::future::Future>(future: F) -> Result<F::Output, FsError> {
    narf_filesystem::killable::killable(future)
        .await
        .ok_or(FsError::Interrupted)
}

/// Mark direct copy `copy` as one a repair should rewrite.
fn note_bad_copy(bad: &mut u32, copy: usize) {
    if copy < 32 {
        *bad |= 1 << copy;
    }
}

/// What a read of a tree block or of data ends with when no copy is what it
/// should be: `-EIO`, as `btrfs_read_extent_buffer` and `btrfs_check_read_bio`
/// have it.
pub(crate) const DAMAGED: FsError = FsError::Io(BlockError::IOError);

/// Whether a walk that ended with `error` may have gone through blocks that a
/// commit freed and somebody else wrote since: another walk, from the tree's
/// current root, can go well.
pub(crate) fn may_be_stale(error: FsError) -> bool {
    error == FsError::InvalidData || error == DAMAGED
}

/// What became of the copies a verified read tried, for the error it reports
/// when none served.
///
/// A copy that was read but failed verification is corruption
/// ([`DAMAGED`], which `with_root_retry!` re-reads from a moved root).
/// Copies that could not be read at all report the device's error, as
/// `btrfs_read_extent_buffer` returns `-EIO`: a failed device is not a
/// corrupt tree. A killed caller's abandoned wait ends the read at once with
/// [`FsError::Interrupted`]; the next copy's wait would be abandoned too, and
/// the caller must not read it as corruption.
#[derive(Default)]
struct CopyFailure {
    mismatched: bool,
    read_error: Option<FsError>,
}

impl CopyFailure {
    fn read_failed(&mut self, error: FsError) -> Result<(), FsError> {
        if error == FsError::Interrupted {
            return Err(error);
        }
        // Only a device or allocation failure is reported as such; a copy
        // with no usable stripe (a missing member) stays what it was.
        if error.is_walk_failure() {
            self.read_error = Some(error);
        }
        Ok(())
    }

    fn mismatch(&mut self) {
        self.mismatched = true;
    }

    fn into_error(self) -> FsError {
        match (self.mismatched, self.read_error) {
            (false, Some(error)) => error,
            _ => DAMAGED,
        }
    }
}

/// One running operation ([`VolCore::begin_op`], [`VolCore::begin_data_op`],
/// [`VolCore::begin_admin`]). The transaction guard is declared first, so it
/// is released before the queue moves on.
pub(crate) enum OpGuard<'a> {
    Joined {
        _joined: crate::txn_gate::Joined<'a>,
    },
    Queued {
        _joined: crate::txn_gate::Joined<'a>,
        _queue: narf_lib::mutex::MutexGuard<'a, ()>,
    },
    Admin {
        _closed: crate::txn_gate::Closed<'a>,
        _queue: narf_lib::mutex::MutexGuard<'a, ()>,
    },
}

impl Drop for CommitHold<'_> {
    fn drop(&mut self) {
        self.0.fetch_sub(1, core::sync::atomic::Ordering::AcqRel);
    }
}

/// Per-mount state: which subvolume this mount exposes.
#[derive(Debug)]
struct ViewState {
    /// Selected FS-tree objectid.
    fs_tree_id: u64,
    /// Cached root-directory inode (objectid 256), for the sync `root()` path.
    root_inode: Option<InodeItem>,
    /// The selected subvolume's path from the top level (`/@`), resolved when
    /// it was selected; `None` for the top level itself.
    subvol_path: Option<String>,
}

/// What a mount that brings a filesystem up was asked for.
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
enum Request {
    Writable,
    ReadOnly,
    /// Read-only, and a pending log stays as it is (`rescue=nologreplay`).
    KeepLog,
}

/// A mounted btrfs filesystem as one mount sees it: a subvolume root over the
/// shared [`VolCore`].
///
/// Linux splits the same way: one `btrfs_fs_info` (with its transaction,
/// allocator, superblock commit and `transaction_kthread`) per filesystem, and
/// each mount's `sb->s_root` a dentry inside whichever subvolume
/// `btrfs_get_subvol_root`/`get_tree_subvol` selected. Every mount of one
/// filesystem therefore shares one writer; [`crate::registry`] hands out
/// views over a single core per fsid, and the core is freed with its last view.
///
/// Dereferences to the core, so filesystem-wide state reads the same through
/// any view.
#[derive(Debug)]
pub struct BtrfsVolume<B: BlockDevice> {
    core: Arc<VolCore<B>>,
    pub self_weak: TcbWeak<BtrfsVolume<B>>,
    view: IrqSafeSpinLock<ViewState>,
    /// This mount was requested read-only. The core may still be writable
    /// through other mounts, as a Linux `ro` bind of a `rw` superblock is.
    view_read_only: core::sync::atomic::AtomicBool,
    /// The `mount -t btrfs` data options this volume was mounted with
    /// (compression, discard, ...). Recorded so the writer and
    /// `show_options` can honour them; see [`crate::mount_opts`].
    mount_options: IrqSafeSpinLock<crate::mount_opts::MountOptions>,
}

impl<B: BlockDevice> core::ops::Deref for BtrfsVolume<B> {
    type Target = VolCore<B>;
    fn deref(&self) -> &VolCore<B> {
        &self.core
    }
}

impl<B: BlockDevice> Drop for BtrfsVolume<B> {
    fn drop(&mut self) {
        let (id, mounted) = {
            let view = self.view.lock();
            (view.fs_tree_id, view.root_inode.is_some())
        };
        let dead = match self.core.state.lock().subvols.get_mut(&id) {
            Some(live) => {
                live.mounts = live.mounts.saturating_sub(1);
                live.dead
            }
            None => false,
        };
        // A mount kept a deleted subvolume; an internal view does not wake the
        // reaper, which takes such views itself.
        if dead && mounted {
            self.core.wake_reaper();
        }
        // The last view of the core: nothing else can commit for it now.
        if Arc::strong_count(&self.core) == 1 {
            (self.core.last_view_dropped)(&self.core);
        }
    }
}

/// Accessors on the shared core.
impl<B: BlockDevice> VolCore<B> {
    /// Whether this filesystem's background reaper acts.
    pub(crate) fn reaper_on(&self) -> bool {
        self.reaper_on.load(core::sync::atomic::Ordering::Acquire)
    }

    /// Test-only: let this filesystem's background reaper act.
    #[cfg(feature = "kernel-test")]
    pub(crate) fn enable_reaper_for_test(&self) {
        self.reaper_on
            .store(true, core::sync::atomic::Ordering::Release);
    }

    /// The reaper's sleep until an unlinked inode's last reference goes.
    pub(crate) fn reap_wanted(&self) -> ReapWanted {
        ReapWanted(Arc::clone(&self.inode_tables))
    }

    /// Wake the reaper whatever the inodes did, as Linux's
    /// `transaction_kthread` wakes the cleaner every interval: the commit
    /// timer does so while orphans wait, so one an eviction gave up on (an
    /// error, a killed task, a read-only spell) is retried.
    pub(crate) fn wake_reaper(&self) {
        let waker = {
            let mut tables = self.inode_tables.lock();
            tables.reap_wanted = true;
            tables.reap_waker.take()
        };
        if let Some(waker) = waker {
            waker.wake();
        }
    }

    /// The live superblock's generation (the last committed transaction).
    pub(crate) fn committed_generation(&self) -> u64 {
        self.state.lock().superblock.generation
    }

    /// Current content generation for inode `ino` in fs tree `tree`
    /// (see [`CacheGenerations`]). An inode nobody has issued a
    /// generation for yet is assigned a fresh tick on first read:
    /// issuing lazily here (rather than only on mutation) is what
    /// gives a pre-existing, never-mutated file an instance-unique
    /// value before any page can be retained under it.
    pub(crate) fn cache_generation(&self, tree: u64, ino: u64) -> u64 {
        let mut tables = self.inode_tables.lock();
        let generations = &mut tables.generations;
        match generations.values.get(&(tree, ino)) {
            Some(&generation) => generation,
            None => {
                let generation = generations.fresh_tick();
                generations.values.insert((tree, ino), generation);
                generation
            }
        }
    }

    /// Record a change to inode `ino` in fs tree `tree`: a content
    /// mutation (bytes or length), the inode's destruction, or a
    /// create. Assigns a fresh tick rather than incrementing, so the
    /// value afterwards names the new instance / epoch and no earlier
    /// tenant's. Content mutations issue an epoch before changing bytes
    /// or length and another once they are done (a fill runs concurrently
    /// with them, so one sampled in between may hold old bytes and must not
    /// outlive the mutation; the same seqcount shape as Linux's
    /// `mapping->invalidate_lock`/`filemap_invalidate_lock` fill exclusion).
    /// An allocating operation may retry after ENOSPC; each attempt gets
    /// its own epochs, including attempts that end in partial errors.
    ///
    /// With no live anchor for the inode (it is not open: an unlink of a
    /// closed file, a create before its node exists) the entry is removed
    /// instead: the next [`Self::cache_generation`] then issues a fresh
    /// tick, newer than every value issued before, which is all a bump
    /// promises — and nothing is left behind for an inode nobody holds.
    /// Checked under the same lock that publishes anchors, so an anchor
    /// cannot appear between the check and the update.
    pub(crate) fn bump_cache_generation(&self, tree: u64, ino: u64) {
        let mut tables = self.inode_tables.lock();
        let open = tables
            .anchors
            .get(&(tree, ino))
            .is_some_and(|anchor| anchor.strong_count() != 0);
        if open {
            let generation = tables.generations.fresh_tick();
            tables.generations.values.insert((tree, ino), generation);
        } else {
            tables.generations.values.remove(&(tree, ino));
        }
    }

    /// `btrfs_get_free_objectid` for the root tree: an id above every one that
    /// is on disk (`highest_on_disk`) and every one given or deleted since the
    /// mount. It is never given again, so whatever is still open in a deleted
    /// subvolume never means another one. `None` when there are no more.
    pub(crate) fn take_subvol_id(&self, highest_on_disk: u64) -> Option<u64> {
        use core::sync::atomic::Ordering;
        self.subvol_id_max
            .fetch_max(highest_on_disk, Ordering::AcqRel);
        self.subvol_id_max
            .fetch_update(Ordering::AcqRel, Ordering::Acquire, |max| {
                (max < format::LAST_FREE_OBJECTID).then(|| max + 1)
            })
            .ok()
            .map(|max| max + 1)
    }

    /// Subvolume `id` is about to be deleted: its id stays taken.
    pub(crate) fn retire_subvol_id(&self, id: u64) {
        self.subvol_id_max
            .fetch_max(id, core::sync::atomic::Ordering::AcqRel);
    }

    /// `btrfs_get_free_objectid` for fs tree `tree`: an inode number above
    /// every one that is on disk and every one given or deleted since the mount.
    /// `Ok(None)` if the tree's highest is not known yet: the caller reads it and
    /// asks again with `highest_on_disk`. `NoSpace` when there are no more.
    pub(crate) fn take_inode_number(
        &self,
        tree: u64,
        highest_on_disk: Option<u64>,
    ) -> Result<Option<u64>, FsError> {
        let mut numbers = self.inode_numbers.lock();
        let numbers = numbers.entry(tree).or_default();
        if let Some(on_disk) = highest_on_disk {
            numbers.highest = numbers.highest.max(on_disk);
            numbers.counted = true;
        }
        if !numbers.counted {
            return Ok(None);
        }
        let next = numbers.highest.saturating_add(1);
        if next >= format::LAST_FREE_OBJECTID {
            return Err(FsError::NoSpace);
        }
        numbers.highest = next;
        Ok(Some(next))
    }

    /// The last name of inode `ino` of fs tree `tree` goes: its number stays
    /// taken.
    pub(crate) fn retire_inode_number(&self, tree: u64, ino: u64) {
        let mut numbers = self.inode_numbers.lock();
        let numbers = numbers.entry(tree).or_default();
        numbers.highest = numbers.highest.max(ino);
    }

    /// Forget every generation issued for fs tree `tree` (subvolume
    /// destruction), with its orphans and counts. Its id is not
    /// given to another subvolume ([`Self::take_subvol_id`]).
    pub(crate) fn prune_cache_generations(&self, tree: u64) {
        self.inode_tables
            .lock()
            .generations
            .values
            .retain(|&(t, _), _| t != tree);
        self.orphans.lock().retain(|&(t, _)| t != tree);
        self.dir_index_cnt.lock().retain(|&(t, _), _| t != tree);
        self.inode_numbers.lock().remove(&tree);
    }

    /// `btrfs_set_inode_index`: take directory `dir` of fs tree `tree`'s
    /// next `DIR_INDEX`, seeding the count with `first` — one past the
    /// directory's last index on disk — if this mount has not added a name
    /// to it yet. A count another operation seeded meanwhile wins.
    pub(crate) fn take_dir_index(&self, tree: u64, dir: u64, first: Option<u64>) -> Option<u64> {
        let mut counts = self.dir_index_cnt.lock();
        let count = match counts.entry((tree, dir)) {
            alloc::collections::btree_map::Entry::Occupied(entry) => entry.into_mut(),
            alloc::collections::btree_map::Entry::Vacant(entry) => entry.insert(first?),
        };
        let index = *count;
        *count = index.checked_add(1)?;
        Some(index)
    }

    /// The directory `dir` of fs tree `tree` was removed: its count goes
    /// with its inode (`btrfs_evict_inode`).
    pub(crate) fn forget_dir_index(&self, tree: u64, dir: u64) {
        self.dir_index_cnt.lock().remove(&(tree, dir));
    }

    /// The discard mode (Linux `fs_info->mount_opt` `DISCARD_*`).
    pub(crate) fn discard_mode(&self) -> crate::mount_opts::Discard {
        use crate::mount_opts::Discard;
        match self
            .discard_mode
            .load(core::sync::atomic::Ordering::Acquire)
        {
            1 => Discard::Sync,
            2 => Discard::Async,
            _ => Discard::Off,
        }
    }

    /// Whether the background discard worker runs.
    pub(crate) fn discard_worker_on(&self) -> bool {
        self.discard_worker_on
            .load(core::sync::atomic::Ordering::Acquire)
    }

    /// Record the per-member discard limits captured at mount
    /// (`devid` → (`max_discard_sectors`, `discard_granularity` bytes)).
    pub(crate) fn set_discard_limits(&self, limits: alloc::vec::Vec<(u64, u32, u32)>) {
        *self.discard_limits.lock() = limits
            .into_iter()
            .map(|(devid, max, gran)| (devid, (max, gran)))
            .collect();
    }

    /// Set the discard mode. Turning it off gives up the TRIMs not issued
    /// yet, so their ranges become allocatable at once; one already at the
    /// device keeps its range withheld until it completes.
    pub(crate) fn set_discard_mode(&self, mode: crate::mount_opts::Discard) {
        use crate::mount_opts::Discard;
        let raw = match mode {
            Discard::Off => 0,
            Discard::Sync => 1,
            Discard::Async => 2,
        };
        self.discard_mode
            .store(raw, core::sync::atomic::Ordering::Release);
        if mode == Discard::Off {
            self.release_waiting_discards();
        }
    }

    /// Let the allocator have the ranges waiting for a TRIM, untrimmed: when
    /// discard is turned off, and when an operation is out of space. Linux
    /// needs no such step, its untrimmed free space
    /// (`BTRFS_TRIM_STATE_UNTRIMMED`) is allocatable all along.
    pub(crate) fn release_waiting_discards(&self) {
        self.discards.lock().release_waiting();
    }

    /// TRIM one logical range on every device that holds a copy of it, in
    /// pieces the member accepts: mirrored profiles TRIM every copy, RAID5/6
    /// only the data stripe (parity is never a freed range to TRIM). A
    /// mapping failure or a TRIM error drops the piece — TRIM is advisory
    /// and the range stays allocated on the device either way.
    async fn trim_range(&self, start: u64, len: u64) {
        let mut at = start;
        let end = start.saturating_add(len);
        while at < end {
            let (contig, stripes) = {
                let state = self.state.lock();
                let chunk_map = &state.chunk_map;
                let contig = match chunk_map.max_contiguous(at) {
                    Ok(contig) => contig,
                    Err(_) => return,
                };
                let stripes = match chunk_map.map_logical_stripes(at) {
                    Ok(stripes) => stripes,
                    Err(_) => return,
                };
                (contig, stripes)
            };
            let piece = contig.min(end - at);
            for stripe in stripes {
                self.trim_on_device(stripe.devid, stripe.physical, piece)
                    .await;
            }
            at += piece;
        }
    }

    /// TRIM `[physical, physical + len)` on one member, aligned to the
    /// member's discard granularity and split to its maximum discard size.
    async fn trim_on_device(&self, devid: u64, physical: u64, len: u64) {
        let Some((device, block_size)) = self
            .devices
            .lock()
            .get(&devid)
            .map(|member| (member.device.clone(), member.block_size))
        else {
            return;
        };
        let (max_sectors, granularity) = self
            .discard_limits
            .lock()
            .get(&devid)
            .copied()
            .unwrap_or((0, 0));
        // 0 is "not reported": an unbounded discard, aligned to the sector
        // size (Linux falls back the same way from a missing granularity).
        let max_bytes = u64::from(if max_sectors == 0 {
            u32::MAX
        } else {
            max_sectors
        }) * 512;
        let gran = u64::from(if granularity == 0 {
            self.sectorsize
        } else {
            granularity
        })
        .max(1);
        let lba_size = block_size.max(1) as u64;
        let mut p = physical.div_ceil(gran) * gran;
        let end = physical.saturating_add(len) / gran * gran;
        while p < end {
            let bytes = (end - p).min(max_bytes);
            let blocks = bytes / lba_size;
            if blocks > 0 {
                device
                    .discard(narf_block::LbaRange {
                        start: p / lba_size,
                        blocks,
                    })
                    .await;
            }
            p += bytes;
        }
    }

    /// TRIM the next piece of freed space at or after `from` that no running
    /// reader can still reference, and let the allocator have it. Returns
    /// where a pass goes on, `None` when nothing is left for it. Ranges a
    /// reader may still read stay queued for a later pass.
    ///
    /// No lock is held across the device round trip. A caller dropped during
    /// it leaves the range withheld for the rest of the mount: the command is
    /// still at the device (dropping a submission only asks for its
    /// cancellation), and nothing here would see it complete.
    pub(crate) async fn discard_next(&self, from: u64) -> Option<u64> {
        if self.discard_mode() == crate::mount_opts::Discard::Off {
            // A commit that read the mode before it was turned off may have
            // queued its ranges after the queue was emptied.
            self.release_waiting_discards();
            return None;
        }
        let (start, len) = {
            let mut queue = self.discards.lock();
            queue.take(from, |epoch| self.reader_epochs.lock().epoch_clear(epoch))
        }?;
        self.trim_range(start, len).await;
        self.discards.lock().complete(start);
        Some(start.saturating_add(len))
    }

    /// One whole pass over the discard queue, each TRIM issued as the last
    /// one completes: `discard=sync`, where the commit waits for it. The
    /// `discard=async` worker paces its pass
    /// ([`crate::write::spawn_discard_worker`]).
    pub(crate) async fn drain_discards(&self) {
        let mut at = 0;
        while let Some(next) = self.discard_next(at).await {
            at = next;
        }
    }

    /// The live [`MmapAnchor`] of inode `ino` in fs tree `tree`, created on
    /// first use. An anchor removes its own entry when its last holder
    /// drops it ([`MmapAnchor`]'s `Drop`).
    pub(crate) fn mmap_anchor(&self, tree: u64, ino: u64, inode: InodeItem) -> Arc<MmapAnchor> {
        let mut tables = self.inode_tables.lock();
        if let Some(anchor) = tables.anchors.get(&(tree, ino)).and_then(Weak::upgrade) {
            return anchor;
        }
        let anchor = Arc::new(MmapAnchor {
            tables: Arc::downgrade(&self.inode_tables),
            tree,
            ino,
            inode: IrqSafeSpinLock::new(inode),
            live_size: core::sync::atomic::AtomicU64::new(inode.size),
            update_seq: core::sync::atomic::AtomicU64::new(0),
            content_lock: Mutex::new(()),
            linkable: core::sync::atomic::AtomicBool::new(false),
        });
        // Replaces at most a dead entry whose anchor's `Drop` has not run
        // yet; that `Drop` then finds this anchor in place and leaves both
        // it and the generation alone.
        tables.anchors.insert((tree, ino), Arc::downgrade(&anchor));
        anchor
    }

    pub(crate) fn inode_is_open(&self, tree: u64, ino: u64) -> bool {
        self.inode_tables
            .lock()
            .anchors
            .get(&(tree, ino))
            .is_some_and(|inode| inode.strong_count() != 0)
    }

    pub(crate) fn note_orphan(&self, tree: u64, ino: u64) {
        self.orphans.lock().insert((tree, ino));
        let anchor = self
            .inode_tables
            .lock()
            .anchors
            .get(&(tree, ino))
            .and_then(Weak::upgrade);
        if let Some(anchor) = anchor {
            let mut inode = anchor.inode.lock();
            inode.nlink = 0;
            // Refuse a racing refresh that read the pre-unlink tree. By two:
            // an in-flight mutation keeps the sequence odd.
            anchor
                .update_seq
                .fetch_add(2, core::sync::atomic::Ordering::Release);
        }
    }

    /// All orphans not yet evicted (test assertions; the
    /// production pass reads bounded pieces via `orphans_after`).
    #[cfg(any(test, feature = "kernel-test"))]
    pub(crate) fn orphan_snapshot(&self) -> Vec<(u64, u64)> {
        self.orphans.lock().iter().copied().collect()
    }

    /// Up to `max` orphans after `after` (from the first with `None`), in
    /// `(tree, ino)` order: a pass reads the set a bounded piece at a time.
    pub(crate) fn orphans_after(&self, after: Option<(u64, u64)>, max: usize) -> Vec<(u64, u64)> {
        use core::ops::Bound::{Excluded, Unbounded};
        let orphans = self.orphans.lock();
        match after {
            Some(key) => orphans
                .range((Excluded(key), Unbounded))
                .take(max)
                .copied()
                .collect(),
            None => orphans.iter().take(max).copied().collect(),
        }
    }

    /// Whether `(tree, ino)` is an orphan not yet evicted.
    pub(crate) fn is_orphan(&self, tree: u64, ino: u64) -> bool {
        self.orphans.lock().contains(&(tree, ino))
    }

    /// Orphans not yet evicted.
    pub(crate) fn orphan_count(&self) -> usize {
        self.orphans.lock().len()
    }

    pub(crate) fn has_dead_roots(&self) -> bool {
        !self.inode_tables.lock().dead_roots.is_empty()
    }

    /// One orphan evicted whole.
    pub(crate) fn note_orphan_evicted(&self) {
        self.orphans_evicted
            .fetch_add(1, core::sync::atomic::Ordering::Relaxed);
    }

    /// One eviction failed (its orphan stays for the next pass or mount).
    pub(crate) fn note_orphan_failed(&self) {
        self.orphan_evict_failures
            .fetch_add(1, core::sync::atomic::Ordering::Relaxed);
    }

    /// The orphan backlog and what has become of it since mount
    /// (`/sys/fs/btrfs/<fsid>/debug/orphans`).
    pub(crate) fn orphan_stats(&self) -> OrphanStats {
        OrphanStats {
            pending: self.orphan_count() as u64,
            evicting: self.evicting.lock().len() as u64,
            evicted: self
                .orphans_evicted
                .load(core::sync::atomic::Ordering::Relaxed),
            failed: self
                .orphan_evict_failures
                .load(core::sync::atomic::Ordering::Relaxed),
        }
    }

    pub(crate) fn forget_orphan(&self, tree: u64, ino: u64) {
        self.orphans.lock().remove(&(tree, ino));
        self.evicting.lock().remove(&(tree, ino));
        self.forget_dir_index(tree, ino);
    }

    /// The transaction accumulating operations that have not committed yet.
    pub(crate) fn fs_batch(&self) -> &Mutex<Option<crate::write::FsBatch>> {
        &self.fs_batch
    }

    /// Seconds a transaction may stay open (`fs_info->commit_interval`).
    pub(crate) fn commit_interval_secs(&self) -> u32 {
        self.commit_interval_secs
            .load(core::sync::atomic::Ordering::Acquire)
    }

    /// Transaction cost counters ([`crate::stats::CommitStats`]).
    pub(crate) fn commit_stats(&self) -> &crate::stats::CommitStats {
        &self.stats
    }

    /// The cached in-memory free-space view, if any.
    pub(crate) fn free_view(&self) -> Option<Arc<crate::allocator::FreeView>> {
        self.free_view.lock().clone()
    }

    /// Replace the cached free-space view; `None` drops it, so the next
    /// allocator reads the free-space tree from disk.
    pub(crate) fn set_free_view(&self, view: Option<Arc<crate::allocator::FreeView>>) {
        *self.free_view.lock() = view;
    }

    /// Take the cached free-space view out, leaving none behind.
    pub(crate) fn take_free_view(&self) -> Option<Arc<crate::allocator::FreeView>> {
        self.free_view.lock().take()
    }

    /// The cached block-group table of the space accounting
    /// ([`crate::space_info::groups`]).
    pub(crate) fn space_groups(&self) -> &IrqSafeSpinLock<Option<crate::space_info::GroupTable>> {
        &self.space_groups
    }

    /// The registered sysfs directory ([`crate::sysfs`]).
    pub(crate) fn sysfs_handle(&self) -> &IrqSafeSpinLock<Option<crate::sysfs::Handle<B>>> {
        &self.sysfs
    }

    /// Where the last tree block was allocated (its end), for the next
    /// allocator to carry on from ([`crate::allocator::Allocator`]).
    pub(crate) fn node_cursor(&self) -> u64 {
        self.node_cursor.load(core::sync::atomic::Ordering::Relaxed)
    }

    /// Remember where the last tree block was allocated.
    pub(crate) fn set_node_cursor(&self, cursor: u64) {
        self.node_cursor
            .store(cursor, core::sync::atomic::Ordering::Relaxed);
    }

    /// Whether a commit of this mount has already written a superblock
    /// `bytes_used` it summed from the block groups, so later commits may
    /// move it by their own changes instead of summing again.
    pub(crate) fn bytes_used_summed(&self) -> bool {
        self.bytes_used_summed
            .load(core::sync::atomic::Ordering::Acquire)
    }

    /// Record (or, with `false`, forget) that the superblock's `bytes_used`
    /// is the sum of the block groups.
    pub(crate) fn set_bytes_used_summed(&self, summed: bool) {
        self.bytes_used_summed
            .store(summed, core::sync::atomic::Ordering::Release);
    }

    /// No mount of this filesystem may write (mounted or remounted ro).
    pub(crate) fn is_core_read_only(&self) -> bool {
        self.read_only.load(core::sync::atomic::Ordering::Acquire)
    }

    /// The filesystem UUID this instance serves.
    pub fn fsid(&self) -> [u8; 16] {
        self.state.lock().superblock.fsid
    }

    /// The device `/proc/mounts` and `/proc/<pid>/mountinfo` name this
    /// filesystem by (`btrfs_show_devname`), whichever device or subvolume a
    /// mount of it was asked for.
    pub fn device_name(&self) -> Option<String> {
        self.device_name.lock().clone()
    }

    /// Record the device the filesystem was opened from. The first one
    /// stays: Linux sets `latest_dev` when the devices are opened, and a
    /// later mount through another member of the same filesystem is a view of
    /// the open one.
    pub fn note_device_name(&self, name: &str) {
        let mut slot = self.device_name.lock();
        if slot.is_none() {
            *slot = Some(String::from(name));
        }
    }

    /// The member devices, in devid order.
    pub(crate) fn member_devices(&self) -> Vec<Arc<B>> {
        self.devices
            .lock()
            .values()
            .map(|member| member.device.clone())
            .collect()
    }

    /// Whether member `devid` of this instance carries the device UUID
    /// `uuid`.
    pub(crate) fn has_device(&self, devid: u64, uuid: &[u8; 16]) -> bool {
        const UUID: core::ops::Range<usize> = format::DEV_ITEM_UUID..format::DEV_ITEM_UUID + 16;
        self.devices
            .lock()
            .get(&devid)
            .is_some_and(|member| member.dev_item.lock()[UUID] == *uuid)
    }

    /// Mounts currently rooted at subvolume `id`, across every view.
    pub fn subvol_mount_count(&self, id: u64) -> usize {
        self.state
            .lock()
            .subvols
            .get(&id)
            .map_or(0, |live| live.mounts)
    }
}

/// One btrfs inode's `MAP_SHARED` identity. Every open of a btrfs file gets
/// its own [`crate::node::BtrfsNode`], but `MAP_SHARED` mappings of the
/// same inode must share pages across those opens (journald writes its
/// journal through one mapping while `journalctl` reads it through
/// another). The address of the single live anchor per `(fs tree, inode)`
/// is what `FileOps::mmap_backing_identity` reports; every node of the
/// inode holds it, so it cannot be reused while any mapping exists.
#[derive(Debug)]
pub(crate) struct MmapAnchor {
    /// The table this anchor is published in, for its `Drop`.
    tables: Weak<IrqSafeSpinLock<InodeTables>>,
    pub(crate) tree: u64,
    ino: u64,
    pub(crate) inode: IrqSafeSpinLock<InodeItem>,
    pub(crate) live_size: core::sync::atomic::AtomicU64,
    /// Sequence of the owning side's updates to `inode`/`live_size`, written
    /// under the `inode` lock: odd while a mutation of this inode is in
    /// flight. A lock-free `stat` refresh samples it before reading the tree
    /// and publishes only if it did not move, so a tree read that lost a
    /// race never overwrites what the mutation published.
    pub(crate) update_seq: core::sync::atomic::AtomicU64,
    /// Held for the whole of a write, truncate, fallocate or attribute
    /// change of this inode — Linux `inode_lock`. A truncate or fallocate
    /// takes the volume's operation lock only per step and lets other work
    /// run between its steps; this keeps every other content change of the
    /// same inode out until it is done.
    pub(crate) content_lock: Mutex<()>,
    /// The inode never had a name and may get one (Linux `I_LINKABLE`): it was
    /// made by `O_TMPFILE` without `O_EXCL`.
    pub(crate) linkable: core::sync::atomic::AtomicBool,
}

impl MmapAnchor {
    /// The inode's number.
    pub(crate) fn ino(&self) -> u64 {
        self.ino
    }
}

impl Drop for MmapAnchor {
    /// The inode's last lookup or mapping is gone: forget its anchor entry
    /// and its content generation, so neither table grows with every file
    /// ever opened. The generation may go because nothing can match it any
    /// more: a page retained under it is keyed by this anchor's address,
    /// which no later open is promised to get, and the inode's next
    /// generation is a fresh tick no page was ever retained under (see
    /// [`CacheGenerations`]). Linux likewise frees `btrfs_inode` (and its
    /// `i_version`) when the last reference to an inode goes.
    ///
    /// Leaves both alone if a newer anchor of the inode has already taken
    /// the slot (it was published after this one's last reference went but
    /// before this ran): that anchor carries the inode's generation on.
    fn drop(&mut self) {
        let Some(tables) = self.tables.upgrade() else {
            return;
        };
        let unlinked = self.inode.lock().nlink == 0;
        let mut tables = tables.lock();
        let key = (self.tree, self.ino);
        let mine = tables
            .anchors
            .get(&key)
            .is_some_and(|anchor| core::ptr::eq(anchor.as_ptr(), self));
        if mine {
            tables.anchors.remove(&key);
            tables.generations.values.remove(&key);
        }
        // The last reference to an unlinked inode: queue its delayed iput
        // and wake the reaper (Linux `btrfs_add_delayed_iput` waking the
        // cleaner kthread).
        // The last reference to an inode of a deleted subvolume may be what
        // its tree was kept for.
        let waker = if unlinked || tables.dead_roots.contains_key(&self.tree) {
            tables.reap_wanted = true;
            tables.reap_waker.take()
        } else {
            None
        };
        drop(tables);
        if let Some(waker) = waker {
            waker.wake();
        }
    }
}

/// The orphan backlog of one filesystem ([`VolCore::orphan_stats`]).
#[derive(Clone, Copy, Debug, Default, PartialEq, Eq)]
pub(crate) struct OrphanStats {
    /// Unlinked inodes whose items are not evicted yet.
    pub(crate) pending: u64,
    /// Of those, the ones an eviction is working on now.
    pub(crate) evicting: u64,
    /// Orphans evicted whole since mount.
    pub(crate) evicted: u64,
    /// Evictions that failed since mount (each orphan stays pending).
    pub(crate) failed: u64,
}

/// The orphan reaper's sleep: ready once an unlinked inode's last reference
/// has gone since it last woke ([`crate::write::orphan_reaper`]).
pub(crate) struct ReapWanted(pub(crate) Arc<IrqSafeSpinLock<InodeTables>>);

impl core::future::Future for ReapWanted {
    type Output = ();

    fn poll(
        self: core::pin::Pin<&mut Self>,
        cx: &mut core::task::Context<'_>,
    ) -> core::task::Poll<()> {
        let mut tables = self.0.lock();
        if core::mem::take(&mut tables.reap_wanted) {
            return core::task::Poll::Ready(());
        }
        tables.reap_waker = Some(cx.waker().clone());
        core::task::Poll::Pending
    }
}

/// Per-inode tables of one filesystem instance, keyed by
/// `(fs tree id, inode number)`, under one lock so an anchor's publication,
/// its removal and the generation updates that depend on whether it is live
/// are atomic with respect to each other. The generation domain is exactly
/// the identity domain, so both live on the shared core, not a mount view.
#[derive(Debug)]
pub(crate) struct InodeTables {
    /// Live [`MmapAnchor`]s. An entry outlives its anchor only between the
    /// anchor's last reference and its `Drop`.
    anchors: BTreeMap<(u64, u64), Weak<MmapAnchor>>,
    /// Content generations of open inodes ([`CacheGenerations`]).
    generations: CacheGenerations,
    /// An unlinked inode's last reference has gone: the reaper has work.
    reap_wanted: bool,
    /// The reaper, asleep until then.
    reap_waker: Option<core::task::Waker>,
    /// The deleted subvolumes whose trees are still there, and whether the
    /// tree is being dropped: from then on nothing may take hold of it.
    dead_roots: BTreeMap<u64, bool>,
}

/// Content-generation counters for one filesystem instance, backing
/// `FileOps::mmap_cache_generation` and keyed by the same
/// `(fs tree id, inode number)` pair as the identity anchors above.
/// Nodes are minted per lookup, so the counter cannot live on the
/// node: two opens of one file are two objects, and a write through
/// one must invalidate pages retained through the other. The core is
/// the one place every view (mount) of the filesystem shares.
///
/// Values are NOT per-inode counters: every assignment — the first
/// read of an inode, a content mutation, a create — draws a fresh
/// core-wide tick. A generation therefore names one file *instance*
/// at one mutation epoch: two different inodes can never hold the
/// same value, so a retained page's recorded generation can only
/// ever match the file instance that published it. That uniqueness
/// is what makes the generation half of the page cache's
/// (identity, generation) guard sound even when an identity
/// anchor's address is recycled.
///
/// It is also what makes forgetting an entry safe: a forgotten key
/// is reissued from the same tick source, so its next value differs
/// from every value any page was ever retained under, and a
/// reopened inode can only miss, never alias an old instance.
/// Entries are kept only for inodes with a live [`MmapAnchor`]:
/// the anchor's `Drop` forgets its inode's entry,
/// and a bump of an inode without one forgets instead of
/// inserting, so the map tracks the files open now rather than
/// every file ever touched.
#[derive(Debug)]
pub(crate) struct CacheGenerations {
    values: BTreeMap<(u64, u64), u64>,
    /// Next tick to issue. Starts at 1: 0 is never a real generation,
    /// so an inode with no entry yet cannot alias an issued one.
    next_tick: u64,
}

impl CacheGenerations {
    fn new() -> Self {
        Self {
            values: BTreeMap::new(),
            next_tick: 1,
        }
    }

    fn fresh_tick(&mut self) -> u64 {
        let tick = self.next_tick;
        self.next_tick = self.next_tick.wrapping_add(1);
        if self.next_tick == 0 {
            self.next_tick = 1;
        }
        tick
    }
}

/// The filesystem-wide half of a mount (Linux `btrfs_fs_info`): devices,
/// superblock, chunk map, node cache, the running transaction and its
/// allocator, pinned extents, and the commit timer.
#[derive(Debug)]
pub struct VolCore<B: BlockDevice> {
    /// Live [`MmapAnchor`]s and the content generations backing
    /// `FileOps::mmap_cache_generation` ([`InodeTables`]), by
    /// `(fs tree id, inode number)`. Shared with the anchors, which remove
    /// themselves when dropped.
    inode_tables: Arc<IrqSafeSpinLock<InodeTables>>,
    /// Unlinked inode items are persisted with Linux ORPHAN_ITEM records.
    /// Cleanup waits for every lookup/mapping anchor, then runs under op_lock.
    orphans: IrqSafeSpinLock<BTreeSet<(u64, u64)>>,
    /// Orphans evicted whole since mount, and evictions that failed.
    orphans_evicted: core::sync::atomic::AtomicU64,
    orphan_evict_failures: core::sync::atomic::AtomicU64,
    /// The next `DIR_INDEX` of each directory a name was added to since the
    /// mount, by `(fs tree id, directory inode)` — Linux's in-memory
    /// `btrfs_inode::index_cnt`. Seeded from the directory's last index the
    /// first time (`btrfs_set_inode_index_count`) and only ever incremented
    /// (`btrfs_set_inode_index`), so the index of a removed name is never
    /// handed to a later one while the filesystem is mounted: a reader
    /// paused at a directory position is not given a different entry there.
    dir_index_cnt: IrqSafeSpinLock<BTreeMap<(u64, u64), u64>>,
    /// The highest inode number of each fs tree that something was made in or
    /// deleted from since the mount (`btrfs_root::free_objectid`).
    inode_numbers: IrqSafeSpinLock<BTreeMap<u64, InodeNumbers>>,
    /// The highest subvolume id that is or was in use since the mount
    /// (`btrfs_root::free_objectid` of the root tree, less one); 0 until one
    /// is asked for or deleted.
    subvol_id_max: core::sync::atomic::AtomicU64,
    /// Source device passed first at mount. Retained for compatibility with
    /// single-device callers and tests; logical I/O routes through `devices`.
    pub device: Arc<B>,
    /// Immutable geometry (copied out of the superblock so hot reads need no
    /// lock).
    magic: u64,
    nodesize: u32,
    sectorsize: u32,
    domain: DomainId,
    /// On-disk metadata/data checksum algorithm selected by the superblock.
    csum_type: u16,
    /// Enforce per-node/superblock checksum verification.
    verify_checksums: bool,
    /// Missing members make a redundant array readable but never writable.
    degraded: bool,
    /// Mounted read-only: requested, or a member device reports
    /// `is_read_only` (`narf.disks=boot-only`). Nothing is ever written —
    /// no log replay (a pending log tree refuses the mount), no commit timer,
    /// and every device write funnel returns `ReadOnly`. A later read-write
    /// mount of the same filesystem may clear it ([`BtrfsVolume::make_writable`]),
    /// as Linux's `btrfs_reconfigure` flips the superblock to rw.
    read_only: core::sync::atomic::AtomicBool,
    /// Serialises closing a transaction against opening the next one, so a
    /// new batch never builds its allocator or generation from state an
    /// in-flight commit is about to change (Linux waits on
    /// `fs_info->trans_lock`/`TRANS_STATE_COMMIT_START` the same way).
    txn_lock: Mutex<()>,
    /// Serialises mutating operations on the filesystem, from their first
    /// tree read to their staging. Every operation computes its edits (the new
    /// inode number, the directory index, the extents a write displaces) from
    /// the tree as it reads it; another CPU's operation staging in between
    /// would make those edits collide (two inodes with one number, one
    /// directory index for two names). Linux holds the parent directory's
    /// `i_rwsem` and the btree path locks for the same span; one lock per
    /// filesystem is the coarse equivalent.
    ///
    /// It also spans whatever commit such an operation forces, so it can be
    /// held for hundreds of milliseconds at a time. Nothing on the read side
    /// (`read`, `lookup`, `stat`) may take it, exactly as no Linux reader
    /// waits for a transaction: see [`ReaderEpochs`] and `evictions`.
    ///
    /// Data operations — writes, truncate and fallocate steps, attribute and
    /// xattr changes — no longer take it: each holds its inode's lock
    /// (`MmapAnchor::content_lock`, Linux `inode_lock`) and joins the
    /// running transaction (`txn_gate`), side by side with others. What
    /// still queues here: namespace changes (which also hold their
    /// directories' and inodes' locks) and administrative work (subvolumes,
    /// snapshots, quotas, remount, mount-time recovery), which closes the
    /// transaction for itself.
    op_lock: Mutex<()>,
    /// The running transaction's door ([`crate::txn_gate`]): every
    /// operation joins it for its read-to-stage span; a commit — `fsync`,
    /// `syncfs`, the commit timer, or one an operation needs — closes it,
    /// waiting for the operations in flight and keeping new ones out (Linux
    /// `num_writers` and `TRANS_STATE_COMMIT_START`).
    txn_gate: crate::txn_gate::TxnGate,
    /// One pass of the delayed iputs at a time (the background reaper, a
    /// `syncfs`, an out-of-space retry, mount recovery). An unlink evicting
    /// the inode it unlinked does not take it: the eviction claim
    /// ([`BtrfsVolume::claim_for_eviction`]) keeps two evictions of one
    /// inode apart.
    reaper: Mutex<()>,
    /// Whether the background reaper acts: not in kernel-test builds, whose
    /// tests drive every operation of their volume themselves (a fault
    /// injected or a crash armed included), unless a test turns it on.
    reaper_on: core::sync::atomic::AtomicBool,
    /// Held by every rename, and by a link into another directory, around
    /// their inode locks: whoever locks two directories neither of which is in
    /// the other (Linux `s_vfs_rename_mutex` in `lock_rename`).
    rename_lock: Mutex<()>,
    /// Held across a read-modify-write of a RAID5/6 full stripe: the peers'
    /// data read, the data slice and the parity written ([`BtrfsVolume::write_raid56`]).
    raid56_lock: Mutex<()>,
    /// Generation of the newest superblock this core has written to the
    /// device (Linux `fs_info->last_trans_committed`, counted at the
    /// superblock write rather than at the commit, because a commit's
    /// superblock may be staged in memory for a while).
    durable_gen: core::sync::atomic::AtomicU64,
    /// Generation of the newest transaction an operation has staged into.
    staged_gen: core::sync::atomic::AtomicU64,
    /// `(tree, objectid)` → the newest generation that staged an edit of a
    /// key with that objectid, for generations not yet durable: everything
    /// of an inode — its item, its names (`INODE_REF`), its extents, its
    /// xattrs — is keyed by its number. `fsync` of a file whose entry is gone
    /// or durable has nothing to wait for (Linux `btrfs_inode_in_log` /
    /// `inode->last_trans <= last_committed` in `btrfs_sync_file`).
    dirty_objects: IrqSafeSpinLock<BTreeMap<(u64, u64), (u64, u64)>>,
    /// Counts staged operations, so the tree-log can tell whether an object
    /// changed after it was logged (Linux `inode->last_sub_trans` against
    /// `last_log_commit`). The second half of a `dirty_objects` entry.
    stage_seq: core::sync::atomic::AtomicU64,
    /// The log trees of the running transaction ([`crate::write::tree_log`];
    /// Linux `root->log_root` under `root->log_mutex`).
    tree_log: Mutex<crate::write::tree_log::LogState>,
    /// One log sync at a time (Linux `log_root_tree->log_mutex`); logging
    /// goes on beside it.
    log_sync: Mutex<()>,
    /// The generation whose `fsync`s must commit instead of logging (Linux
    /// `fs_info->last_trans_log_full_commit`).
    log_full_commit: core::sync::atomic::AtomicU64,
    /// The generation log trees were last written for: what a log names
    /// stays unallocated until the commit that replaces the log.
    log_gen: core::sync::atomic::AtomicU64,
    /// `notreelog`.
    notreelog: core::sync::atomic::AtomicBool,
    /// `fatal_errors=panic`: panic when a transaction aborts instead of
    /// continuing read-only.
    fatal_errors_panic: core::sync::atomic::AtomicBool,
    /// Discard mode (Linux `fs_info->mount_opt` `DISCARD_*`): 0 = off,
    /// 1 = sync, 2 = async. Set at mount (the device default, or an
    /// explicit option) and by remount.
    discard_mode: core::sync::atomic::AtomicU8,
    /// Ranges a durable commit freed, waiting for their TRIM or having one
    /// at the device. Only what no running reader can still reference is
    /// TRIMmed; the allocator withholds every range in here.
    discards: IrqSafeSpinLock<crate::discard::DiscardQueue>,
    /// Per-member discard limits from the device topology at mount
    /// (`devid` → (`max_discard_sectors`, `discard_granularity` bytes));
    /// 0 in either slot is "not reported".
    discard_limits: IrqSafeSpinLock<BTreeMap<u64, (u32, u32)>>,
    /// Whether the background discard worker runs: not in kernel-test
    /// builds, whose tests drive [`VolCore::drain_discards`] themselves
    /// (as with `reaper_on`), unless a test turns it on.
    discard_worker_on: core::sync::atomic::AtomicBool,
    /// Raw `flags` word of the selected superblock (for [`crate::rw_gate`]).
    super_flags: u64,
    /// The write-safety gate's verdict, computed once at mount: `Some` means
    /// no mount of this core may ever write (see [`crate::rw_gate`]).
    rw_refusal: IrqSafeSpinLock<Option<crate::rw_gate::Refusal>>,
    /// The gate's sharing walk ([`crate::rw_gate::check_sharing`]) has run
    /// for this core. A core mounted read-only skips it (it reads every
    /// metadata extent item, slow on a root with many snapshots, and a read
    /// error in it would only matter for writing); the first request to
    /// write runs it ([`BtrfsVolume::ensure_sharing_checked`]).
    sharing_checked: core::sync::atomic::AtomicBool,
    /// The commit timer (Linux `transaction_kthread`) runs once per core.
    timer_started: core::sync::atomic::AtomicBool,
    /// Seconds a transaction may stay open before the commit timer commits
    /// it (Linux `fs_info->commit_interval`): 30, or the `commit=` option.
    commit_interval_secs: core::sync::atomic::AtomicU32,
    /// A remount to read-only is draining the running transaction: new
    /// operations are refused while the commit it forces still writes.
    frozen: core::sync::atomic::AtomicBool,
    devices: IrqSafeSpinLock<BTreeMap<u64, Arc<VolumeDevice<B>>>>,
    state: IrqSafeSpinLock<VolState>,
    /// A stamped superblock image whose commit has completed in memory but
    /// which is not yet on disk, plus whether it must go through the
    /// root-admin write path.
    ///
    /// Batching commits means the superblock stops flipping per write. The
    /// tree blocks are already out and `commit_roots` has advanced the
    /// in-memory roots, so readers follow the new tree; only durability lags.
    /// A crash here loses every staged commit and the filesystem falls back to
    /// the last superblock on disk — which is intact precisely because the
    /// blocks it references are pinned until this image lands.
    staged_super: IrqSafeSpinLock<Option<(alloc::vec::Vec<u8>, bool)>>,
    /// The published commit whose write-out has not finished (Linux: the
    /// transaction between TRANS_STATE_UNBLOCKED and TRANS_STATE_COMPLETED);
    /// see [`BtrfsVolume::finish_write_out`].
    write_out: Mutex<Option<WriteOut>>,
    /// Commits staged since the superblock last reached disk.
    staged_count: core::sync::atomic::AtomicUsize,
    /// Multi-stage operations in flight ([`VolCore::hold_commits`]): while
    /// non-zero, a batch that must commit ([`crate::write::FsBatch::must_commit`])
    /// is not committed between their stages.
    commit_holds: core::sync::atomic::AtomicUsize,
    /// Test-only: abort the next commit after its nodes are written but before
    /// the superblock, standing in for a crash at the one instant the COW
    /// invariant is load-bearing.
    #[cfg(feature = "kernel-test")]
    crash_before_super: core::sync::atomic::AtomicBool,
    /// Test-only: that crash happened; nothing more reaches the superblock.
    #[cfg(feature = "kernel-test")]
    crashed: core::sync::atomic::AtomicBool,
    /// Test-only: fail the next commit once its trees are frozen, before it
    /// publishes them.
    #[cfg(feature = "kernel-test")]
    fail_before_publish: core::sync::atomic::AtomicBool,
    /// Extents freed by published commits, withheld from allocation until a
    /// superblock that no longer references them is durable. Until its commit
    /// publishes, a freed extent needs no pin: the committed trees still
    /// record it as used. Two kinds of range that no committed tree names are
    /// pinned while the transaction runs: tree-log blocks, and an extent born
    /// and dropped in one batch that a log may name.
    ///
    /// This is Linux's `trans->transaction->pinned_extents`. Freeing a block
    /// mid-transaction does NOT return it to the allocator
    /// (`extent-tree.c::pin_down_extent`); `btrfs_commit_transaction` releases
    /// the set only after `write_all_supers` succeeds, with the comment "the
    /// super is written, we can safely allow the tree-loggers to go about
    /// their business".
    ///
    /// The invariant that buys: a block a transaction freed cannot be
    /// reallocated until a superblock referencing the tree that no longer uses
    /// it is on disk. Without it, a crash between writing new nodes and
    /// writing the superblock leaves the committed tree pointing at a block
    /// that has already been overwritten — silent corruption, and invisible to
    /// `btrfs check` until after the crash.
    ///
    /// Each range carries the generation of the transaction that freed it,
    /// `(gen, start, len)`, and a superblock of generation `g` releases only
    /// the ranges freed at or below `g` (Linux keeps the set per transaction
    /// and `btrfs_finish_extent_commit` releases one transaction's set once
    /// that transaction's superblock is written). With one commit frozen
    /// while the previous one's superblock is still going out, a global
    /// release would hand the newer commit's freed blocks back before any
    /// durable superblock stopped referencing them.
    pinned: IrqSafeSpinLock<TcbChunks<(u64, u64, u64)>>,
    /// Data extents carved for a write whose data is still being written,
    /// with no transaction lock held (Linux: the reserved extent of an
    /// ordered extent, `btrfs_reserve_extent` before the bio, the file
    /// extent item inserted only by `btrfs_finish_ordered_io`). Every
    /// allocator withholds them ([`BtrfsVolume::pinned_ranges`]): the batch
    /// they were carved from may commit — without recording them — before
    /// the write stages them into a later one. See [`InflightData`].
    data_inflight: IrqSafeSpinLock<TcbChunks<(u64, u64)>>,
    /// Tree roots a lock-free reader is walking from, with a count per
    /// address ([`BtrfsVolume::pin_live_root`]). A reader verifies every
    /// child it reads against its parent's pointer (generation, level, first
    /// key), so a block freed and reused under it is caught — except the
    /// root, which has no parent. A root the reader sampled can be retired
    /// by the next operation, committed, unpinned and handed out again while
    /// the reader is still on its way to it; the reader would then walk
    /// whatever was written there as if it were the tree (seen as ENOENT and
    /// as wrong file contents in the SMP racing-writers test). The allocator
    /// withholds these addresses ([`crate::allocator::Allocator::build`]).
    reader_roots: IrqSafeSpinLock<BTreeMap<u64, u32>>,
    /// Which committed-free ranges a running lock-free reader may still be
    /// reading ([`ReaderEpochs`]).
    reader_epochs: IrqSafeSpinLock<ReaderEpochs>,
    /// Inodes final eviction has started on. A lookup takes no operation
    /// lock, so it can resolve a name to an inode that an unlink and the
    /// orphan reaper then destroy before the lookup's anchor exists: the
    /// reaper enters the inode here before its last open check, the lookup
    /// looks for its own inode here after publishing its anchor, and
    /// whichever loses that race notices (the reaper skips the inode, the
    /// lookup starts over). Only the lookup of that inode starts over;
    /// evictions of other inodes never send a lookup back (they once did,
    /// through a filesystem-wide counter, and continuous eviction starved
    /// every lookup).
    evicting: IrqSafeSpinLock<BTreeSet<(u64, u64)>>,
    /// Lookups sent back by an eviction of the inode they resolved.
    lookup_retries: core::sync::atomic::AtomicU64,
    /// Metadata node cache, keyed by logical address.
    ///
    /// Consecutive commits path-COW the same upper levels of the extent,
    /// csum and free-space trees, and every operation descends the fs tree
    /// from its root. Every miss costs an (emulated) device read plus a
    /// full-node checksum verification, and both are pure repetition for a
    /// block nothing has written since.
    nodes: Arc<IrqSafeSpinLock<NodeCache>>,
    /// Set when a transaction was lost after its operations had already
    /// reported success. See [`Self::abort_transaction`].
    aborted: core::sync::atomic::AtomicBool,
    /// Operations turned away since the abort. See [`Self::note_refused`].
    refused_after_abort: core::sync::atomic::AtomicU64,
    /// Logical writes and read repairs in flight ([`crate::repair`]).
    pub(crate) io_ranges: crate::repair::IoRanges,
    /// What read repair has done.
    pub(crate) repair_counters: crate::repair::RepairCounters,
    /// Per-device error counters (`btrfs_device::dev_stat_values`).
    pub(crate) dev_stats: crate::repair::DevStats,
    /// Test hook between a read's verification and its repair.
    #[cfg(feature = "kernel-test")]
    pub(crate) repair_hook: IrqSafeSpinLock<Option<crate::repair::RepairHook>>,
    /// `BTRFS_FS_QUOTA_OVERRIDE` — see [`Self::quota_override`].
    quota_override: core::sync::atomic::AtomicBool,
    /// Operations accumulated into the transaction that has not committed yet.
    /// An async mutex rather than a spinlock: an operation holds it across its
    /// tree reads and node writes, which is also what serialises the shared
    /// allocator inside it.
    fs_batch: Mutex<Option<crate::write::FsBatch>>,
    /// What transactions have cost so far ([`crate::stats::CommitStats`]).
    stats: crate::stats::CommitStats,
    /// The committed free-space tree, in memory, once something has needed
    /// it ([`crate::allocator::FreeView`]). `None` until then, and again
    /// whenever it may no longer match the tree.
    free_view: IrqSafeSpinLock<Option<Arc<crate::allocator::FreeView>>>,
    /// The committed block groups with their `used` bytes, once something
    /// has asked for the space accounting ([`crate::space_info`]): `None`
    /// until then, and again whenever a commit the table did not follow
    /// has moved them.
    space_groups: IrqSafeSpinLock<Option<crate::space_info::GroupTable>>,
    /// `/sys/fs/btrfs/<fsid>/` and the mount its attributes read through,
    /// once registered ([`crate::sysfs`]).
    sysfs: IrqSafeSpinLock<Option<crate::sysfs::Handle<B>>>,
    /// End of the last tree block allocated (0: none yet). A hint only.
    node_cursor: core::sync::atomic::AtomicU64,
    /// A commit of this mount summed the block groups into the superblock's
    /// `bytes_used` ([`Self::bytes_used_summed`]).
    bytes_used_summed: core::sync::atomic::AtomicBool,
    /// Run when the last mount (view) of this core drops: commits whatever a
    /// writable core still holds (see [`commit_on_last_drop`]). A function
    /// pointer because `Drop` cannot carry the `'static` bound committing
    /// needs; it is instantiated where the core is built.
    last_view_dropped: fn(&Arc<VolCore<B>>),
    /// The drop-time commit has been started once; a failed one is not
    /// retried by every internal view that drops after it.
    drop_commit_tried: core::sync::atomic::AtomicBool,
    /// The device the filesystem was opened from, as `/proc/mounts` names
    /// it — Linux's `fs_devices->latest_dev->name`, which
    /// `btrfs_show_devname` prints. `None` for a device the block registry
    /// does not know (a test's RAM disk).
    device_name: IrqSafeSpinLock<Option<String>>,
}

/// Whether a core still holds work no superblock on disk describes: a batch
/// with staged operations, or a committed transaction whose superblock is
/// only staged. A batch lock held by someone else counts as dirty.
fn core_is_dirty<B: BlockDevice>(core: &VolCore<B>) -> Option<u64> {
    let staged = core.staged_super.lock().is_some()
        || match core.write_out.try_lock() {
            Some(slot) => slot.is_some(),
            None => true,
        };
    let batch_tree = match core.fs_batch.try_lock() {
        Some(guard) => guard
            .as_ref()
            .filter(|batch| batch.has_ops())
            .map(|batch| batch.tree_id()),
        None => Some(format::FS_TREE_OBJECTID),
    };
    match (batch_tree, staged) {
        (Some(tree), _) => Some(tree),
        (None, true) => Some(format::FS_TREE_OBJECTID),
        (None, false) => None,
    }
}

/// The last mount of a writable filesystem went away (umount, a dropped
/// internal mount): make everything it accepted durable instead of silently
/// discarding the open batch and the staged superblock with the core (Linux
/// `close_ctree` → `btrfs_commit_super`).
///
/// Drop cannot block, so the commit runs on an internal view of the core:
/// polled once in place — on a synchronous block device with nothing else
/// holding the locks that completes it — and otherwise handed to the
/// executor, which keeps the core alive until it is done. A failure is
/// logged and leaves the filesystem in its error state; it is never retried
/// in a loop.
fn commit_on_last_drop<B: BlockDevice + 'static>(core: &Arc<VolCore<B>>) {
    use core::fmt::Write as _;
    if core.is_core_read_only() || core.aborted.load(core::sync::atomic::Ordering::Acquire) {
        return;
    }
    let Some(tree) = core_is_dirty(core) else {
        return;
    };
    if core
        .drop_commit_tried
        .swap(true, core::sync::atomic::Ordering::AcqRel)
    {
        return;
    }
    let view = BtrfsVolume::view_for_tree(core, tree);
    let mut commit: core::pin::Pin<
        alloc::boxed::Box<dyn core::future::Future<Output = ()> + Send>,
    > = alloc::boxed::Box::pin(async move {
        // Drop makes accepted changes durable; it does not start a new
        // eviction transaction. Unreaped ORPHAN_ITEMs remain recoverable at
        // the next writable mount, even when no scheduler work can run.
        if let Err(error) = view.sync_to_disk().await {
            let _ = writeln!(
                    narf_console::Writer,
                    "btrfs: commit at last unmount FAILED ({error:?}); the filesystem stays at its last durable generation"
                );
        }
    });
    let waker = noop_waker();
    let mut cx = core::task::Context::from_waker(&waker);
    if commit.as_mut().poll(&mut cx).is_pending() {
        narf_scheduler::spawn_with_spec(commit, crate::write::background_task_spec());
    }
}

/// A waker that does nothing, for the single in-place poll above.
fn noop_waker() -> core::task::Waker {
    use core::task::{RawWaker, RawWakerVTable, Waker};
    fn raw() -> RawWaker {
        RawWaker::new(core::ptr::null(), &VTABLE)
    }
    unsafe fn clone(_: *const ()) -> RawWaker {
        raw()
    }
    unsafe fn noop(_: *const ()) {}
    static VTABLE: RawWakerVTable = RawWakerVTable::new(clone, noop, noop, noop);
    // SAFETY: the vtable never dereferences the (null) data pointer.
    unsafe { Waker::from_raw(raw()) }
}

/// `CAP_SYS_RESOURCE` — see [`BtrfsVolume::quota_override`].
const CAP_SYS_RESOURCE: u32 = 24;

/// Render a 16-byte fsid the way btrfs names its sysfs directory.
fn format_fsid(fsid: &[u8; 16]) -> alloc::string::String {
    let mut out = alloc::string::String::with_capacity(36);
    for (i, byte) in fsid.iter().enumerate() {
        if matches!(i, 4 | 6 | 8 | 10) {
            out.push('-');
        }
        out.push_str(&alloc::format!("{byte:02x}"));
    }
    out
}

/// Whether the `count`-th refused operation is one to report: 1, 10, 100, ...
pub(crate) const fn refusal_is_reported(count: u64) -> bool {
    let mut power = 1u64;
    loop {
        if count == power {
            return true;
        }
        if count < power {
            return false;
        }
        match power.checked_mul(10) {
            Some(next) => power = next,
            None => return false,
        }
    }
}

impl<B: BlockDevice + 'static> BtrfsVolume<B> {
    // ── Geometry accessors (lock-free) ─────────────────────────────

    pub fn magic(&self) -> u64 {
        self.magic
    }

    pub fn nodesize(&self) -> usize {
        self.nodesize as usize
    }

    pub fn sectorsize(&self) -> u32 {
        self.sectorsize
    }

    pub fn total_bytes(&self) -> u64 {
        self.state.lock().superblock.total_bytes
    }

    pub fn verify_checksums(&self) -> bool {
        self.verify_checksums
    }

    pub(crate) fn csum_type(&self) -> u16 {
        self.csum_type
    }

    /// All checksum algorithms accepted at mount are emitted by the COW writer.
    /// A subvolume marked read-only in its root item remains read-only, and so
    /// does one whose transaction was aborted.
    pub(crate) fn supports_writes(&self) -> bool {
        !self.core_read_only()
            && !self.view_read_only()
            && !self.degraded
            && !self.aborted.load(core::sync::atomic::Ordering::Acquire)
            && self.fs_tree_flags() & format::ROOT_SUBVOL_RDONLY == 0
    }

    /// [`Self::supports_writes`] and not being remounted read-only: the check
    /// an operation passes before it starts. The write funnels keep using
    /// `supports_writes`, so the draining commit itself can still land.
    pub(crate) fn admits_writes(&self) -> bool {
        let admitted =
            self.supports_writes() && !self.frozen.load(core::sync::atomic::Ordering::Acquire);
        if !admitted && self.aborted.load(core::sync::atomic::Ordering::Acquire) {
            self.note_refused();
        }
        admitted
    }

    /// Keep an aborted filesystem audible. The abort itself is reported
    /// once, and a caller that only sees `EROFS` minutes later has no way
    /// to connect it to that line — while the on-disk logs that would have
    /// carried it stopped with the filesystem. Repeat the fact at the 1st,
    /// 10th, 100th, ... refused operation: frequent while the failure is
    /// fresh, bounded however long userspace keeps retrying.
    fn note_refused(&self) {
        use core::sync::atomic::Ordering;
        let count = self.refused_after_abort.fetch_add(1, Ordering::Relaxed) + 1;
        if refusal_is_reported(count) {
            use core::fmt::Write as _;
            let _ = writeln!(
                narf_console::Writer,
                "btrfs: READ-ONLY after a failed commit: {count} write operation(s) refused since (see the 'transaction commit failed' line)"
            );
        }
    }

    /// The gate for administrative writers that may legitimately run on a
    /// subvolume marked read-only (`BTRFS_IOC_SUBVOL_SETFLAGS` clearing that
    /// very flag, qgroup/quota administration): everything
    /// [`Self::admits_writes`] requires except the subvolume's `RDONLY` flag.
    pub(crate) fn admits_admin_writes(&self) -> bool {
        use core::sync::atomic::Ordering;
        !self.core_read_only()
            && !self.view_read_only()
            && !self.degraded
            && !self.aborted.load(Ordering::Acquire)
            && !self.frozen.load(Ordering::Acquire)
    }

    fn view_read_only(&self) -> bool {
        self.view_read_only
            .load(core::sync::atomic::Ordering::Acquire)
    }

    /// `mount -o remount,ro` (Linux `btrfs_reconfigure` →
    /// `btrfs_remount_ro`): stop admitting operations, commit the running
    /// transaction and make its superblock durable (`btrfs_commit_super`),
    /// then mark the filesystem read-only. The superblock is shared by every
    /// mount of the filesystem, so they all become read-only, as on Linux.
    /// The commit timer idles while the filesystem is read-only.
    pub async fn remount_read_only(&self) -> Result<(), FsError> {
        use core::sync::atomic::Ordering;
        if self.core_read_only() {
            return Ok(());
        }
        // Thawed on every way out, the wait below killed or this future
        // dropped included: a filesystem left frozen is still writable
        // (`core_read_only` is false) and refuses every write.
        struct Thaw<'a>(&'a core::sync::atomic::AtomicBool);
        impl Drop for Thaw<'_> {
            fn drop(&mut self) {
                self.0.store(false, core::sync::atomic::Ordering::Release);
            }
        }
        self.frozen.store(true, Ordering::Release);
        let _thaw = Thaw(&self.frozen);
        // Wait out any operation admitted before the freeze; none can start
        // after it.
        let _ops = self.begin_admin().await?;
        // From here on dropped before `_ops`: an operation that waited must
        // not find the filesystem frozen once the transaction opens again.
        let _thaw_first = _thaw;
        loop {
            self.sync_to_disk().await?;
            // Close the window an operation admitted just before the freeze
            // could still use: flip only with no batch open and nothing
            // staged, under the lock every new batch must take.
            let _txn = self.txn_lock().lock().await;
            let mut batch = self.fs_batch().lock().await;
            let pending = batch.as_ref().is_some_and(|b| b.has_ops())
                || self.staged_super.lock().is_some()
                || self.write_out_pending();
            if pending {
                continue;
            }
            *batch = None;
            self.read_only.store(true, Ordering::Release);
            return Ok(());
        }
    }

    /// Run the gate's deferred sharing walk if this core was mounted
    /// read-only and has not had it yet; a refusal is recorded like one at
    /// mount (and makes [`Self::make_writable`] fail). Called before any
    /// read-write request on such a core.
    pub(crate) async fn ensure_sharing_checked(&self) -> Result<(), FsError> {
        use core::sync::atomic::Ordering;
        if self.sharing_checked.load(Ordering::Acquire) {
            return Ok(());
        }
        let verdict = boxed!(crate::rw_gate::check_sharing(self)).await;
        if let Err(why) = verdict {
            let mut refusal = self.rw_refusal.lock();
            if refusal.is_none() {
                *refusal = Some(why);
            }
        }
        self.sharing_checked.store(true, Ordering::Release);
        Ok(())
    }

    /// Test accessor: the RAID5/6 full stripe holding `logical`.
    #[cfg(feature = "kernel-test")]
    pub(crate) fn __test_raid56_set(
        &self,
        logical: u64,
    ) -> Result<crate::chunk::Raid56Set, FsError> {
        self.state.lock().chunk_map.raid56_set(logical)
    }

    /// Test accessor: whether the gate's sharing walk has run for this core.
    #[cfg(feature = "kernel-test")]
    pub(crate) fn __test_sharing_checked(&self) -> bool {
        self.sharing_checked
            .load(core::sync::atomic::Ordering::Acquire)
    }

    /// `mount -o remount,rw` (`btrfs_remount_rw`): make the filesystem
    /// writable again, refused (`ReadOnly` → EROFS) exactly where a
    /// read-write mount would be, and clear this mount's own read-only
    /// request.
    ///
    /// A core that was read-only skipped orphan recovery at mount
    /// (`recover_orphans` admits no writes there), so the flip runs it, as
    /// Linux's remount to read-write runs the recovery a read-only mount
    /// deferred. Without it the orphan items a crash left behind — and the
    /// extents they retain — survive every later write until a fresh
    /// writable mount. A pending tree-log still refuses the flip in
    /// [`Self::make_writable`]: replaying it is a writable mount's work.
    pub async fn remount_read_write(&self) -> Result<(), FsError> {
        let was_read_only = self.core_read_only();
        self.make_writable()?;
        self.view_read_only
            .store(false, core::sync::atomic::Ordering::Release);
        if was_read_only {
            self.recover_orphans().await?;
        }
        Ok(())
    }

    /// The data options recorded at mount (see [`crate::mount_opts`]).
    pub fn mount_options(&self) -> crate::mount_opts::MountOptions {
        self.mount_options.lock().clone()
    }

    /// Record the data options of the mount that built this volume.
    ///
    /// `commit=N` sets the filesystem's commit interval, as
    /// `btrfs_parse_param` sets `fs_info->commit_interval`: 0 means the
    /// default, and a mount that does not give the option leaves the
    /// interval as it is (`btrfs_info_to_ctx` on a remount).
    pub fn set_mount_options(&self, options: crate::mount_opts::MountOptions) {
        if let Some(secs) = options.commit_secs {
            let secs = match secs {
                0 => crate::write::DEFAULT_COMMIT_INTERVAL_SECS,
                secs => secs,
            };
            self.core
                .commit_interval_secs
                .store(secs, core::sync::atomic::Ordering::Release);
        }
        // `notreelog` is the filesystem's (`fs_info->mount_opt`): a mount or
        // remount that names neither it nor `treelog` leaves it alone.
        if let Some(notreelog) = options.notreelog {
            self.core
                .notreelog
                .store(notreelog, core::sync::atomic::Ordering::Release);
        }
        // `fatal_errors=` is the filesystem's too, with the same
        // leave-it-alone rule when a remount does not name it.
        if let Some(panic) = options.fatal_errors_panic {
            self.core
                .fatal_errors_panic
                .store(panic, core::sync::atomic::Ordering::Release);
        }
        // `discard` is the filesystem's too: a mount or remount that does
        // not name it leaves the mode as it is (the mount default, or the
        // previous remount's choice); an explicit mode replaces it, and
        // turning it off gives up the queued TRIMs. The stored
        // options keep the effective mode, so `show_options` stays truthful
        // across a remount that does not name it.
        let mut options = options;
        // The stored options are what `show_options` renders, and Linux
        // prints `commit=` only for a non-default interval: `commit=0`
        // (the default) and `commit=30` itself store as no option.
        if matches!(
            options.commit_secs,
            Some(0) | Some(crate::write::DEFAULT_COMMIT_INTERVAL_SECS)
        ) {
            options.commit_secs = None;
        }
        if let Some(discard) = options.discard {
            self.core.set_discard_mode(discard);
        } else {
            options.discard = Some(self.core.discard_mode());
        }
        *self.mount_options.lock() = options;
    }

    /// Objectid of the mounted subvolume (`5` = the top-level FS tree).
    pub fn mounted_subvol_id(&self) -> u64 {
        self.view.lock().fs_tree_id
    }

    /// The mounted subvolume's path from the top level, `/` for the top
    /// level: the root `/proc/<pid>/mountinfo` reports for this mount and
    /// the `subvol=` it shows. `None` for a subvolume whose path its backrefs
    /// could not give when it was selected.
    pub fn mounted_subvol_path(&self) -> Option<String> {
        let view = self.view.lock();
        if view.fs_tree_id == format::FS_TREE_OBJECTID {
            return Some(String::from("/"));
        }
        view.subvol_path.clone()
    }

    pub fn is_read_only(&self) -> bool {
        self.core_read_only() || self.view_read_only()
    }

    /// Refuse all further writes, because a transaction was lost after its
    /// operations had already reported success.
    ///
    /// This is `btrfs_abort_transaction`, whose comment states the same
    /// reasoning: "We only mark the transaction aborted and then set the file
    /// system read-only. This will prevent new transactions from starting."
    /// There is nothing else honest to do. A batch commits many operations at
    /// once; if it fails, the callers of the operations it held have already
    /// been told those succeeded, and there is no one left to report the
    /// failure to. Continuing to accept writes would build the next
    /// transaction on a tree those callers believe contains their work and
    /// which does not.
    ///
    /// Read paths keep working, and they show the last committed tree — the
    /// lost operations are absent from it, which is the truth.
    pub(crate) fn abort_transaction(&self) {
        self.aborted
            .store(true, core::sync::atomic::Ordering::Release);
    }

    /// A successful device read can return a torn superblock, especially
    /// after a failed FUA write. Check the original bytes before changing
    /// bytenr, clearing a log pointer or stamping a fresh checksum.
    /// Adapted from NARF's scan_member in drivers/fs/btrfs/src/volume.rs
    /// (https://github.com/hodgesds/narf at 507ab0ff50). Here the mounted
    /// filesystem already determines the checksum algorithm and identity.
    fn check_super_source(
        &self,
        devid: u64,
        source: u64,
        raw: &[u8],
        verify: bool,
    ) -> Result<(u64, u64), FsError> {
        if raw.len() != format::SUPERBLOCK_SIZE
            || format::le64(raw, format::SUPERBLOCK_BYTENR_OFFSET)? != source
            || Superblock::checksum_type(raw)? != self.csum_type
            || (verify
                && !crate::checksum::verify(
                    self.csum_type,
                    &raw[format::CSUM_SIZE..],
                    &raw[..format::CSUM_SIZE],
                )?)
        {
            return Err(FsError::InvalidData);
        }
        let (sb, _) = Superblock::decode_header(raw)?;
        if sb.fsid != self.fsid()
            || sb.devid != devid
            || !self.has_device(devid, &sb.dev_uuid)
            || sb.sectorsize != self.sectorsize
            || sb.nodesize != self.nodesize
        {
            return Err(FsError::InvalidData);
        }
        Ok((sb.generation, sb.num_devices))
    }

    /// Persist `BTRFS_SUPER_FLAG_ERROR` into the last durable superblock
    /// image, best-effort (Linux `btrfs_handle_fs_error` sets the flag and
    /// calls `write_all_supers`). Without it the abort is in-memory only:
    /// a remount would mount read-write over a filesystem whose last
    /// transaction was lost, where Linux refuses RW until the error state
    /// is cleared. The image written is the last committed one with only
    /// the flag added — never the failed transaction's roots. Failure to
    /// persist (the device is presumably why we aborted) is ignored; the
    /// in-memory abort still holds for this mount.
    pub(crate) async fn persist_super_error_flag(&self) {
        if self.core_read_only() || self.degraded {
            return;
        }
        // A machine that crashed records no error.
        #[cfg(feature = "kernel-test")]
        if self.crashed.load(core::sync::atomic::Ordering::Acquire) {
            return;
        }
        // Read the on-disk image directly, never the staged one: a staged
        // image may name the very transaction whose write-out just failed,
        // and publishing it here would commit roots the device may not
        // have. Only the flag changes; generation and roots stay at the
        // last durable commit.
        let (devid, source) = self.state.lock().superblock_source;
        let mut raw = Vec::new();
        if raw.try_reserve_exact(format::SUPERBLOCK_SIZE).is_err() {
            return;
        }
        raw.resize(format::SUPERBLOCK_SIZE, 0);
        if self
            .read_physical_unkillable(devid, source, &mut raw)
            .await
            .is_err()
        {
            return;
        }
        // A failed primary write may have written none, some or all of
        // its sectors. Never turn a damaged or unacknowledged image into
        // the authoritative copy on every mirror. Leave recovery to mount.
        let durable = (self.durable_gen(), self.devices.lock().len() as u64);
        if self.check_super_source(devid, source, &raw, true) != Ok(durable) {
            return;
        }
        let off = crate::rw_gate::OFF_SUPER_FLAGS;
        let Some(flags) = raw
            .get(off..off + 8)
            .and_then(|b| b.try_into().ok())
            .map(u64::from_le_bytes)
        else {
            return;
        };
        if flags & crate::rw_gate::SUPER_FLAG_ERROR != 0 {
            return;
        }
        // write_all_supers substitutes the live dev_item of each member.
        // A failed chunk allocation can already have advanced bytes_used.
        // Refuse the best-effort rewrite if it would mix generations.
        let d = format::SUPERBLOCK_DEV_ITEM_OFFSET;
        let mut other = Vec::new();
        let mut members = Vec::new();
        {
            let devices = self.devices.lock();
            if members.try_reserve_exact(devices.len()).is_err() {
                return;
            }
            members.extend(devices.iter().map(|(&id, m)| (id, *m.dev_item.lock())));
        }
        for (id, item) in members {
            let disk = if id == devid {
                &raw
            } else {
                if other.is_empty() {
                    if other.try_reserve_exact(format::SUPERBLOCK_SIZE).is_err() {
                        return;
                    }
                    other.resize(format::SUPERBLOCK_SIZE, 0);
                }
                let at = format::SUPERBLOCK_OFFSET;
                if self
                    .read_physical_unkillable(id, at, &mut other)
                    .await
                    .is_err()
                    || self.check_super_source(id, at, &other, true) != Ok(durable)
                {
                    return;
                }
                &other
            };
            if disk[d..d + format::SUPERBLOCK_DEV_ITEM_SIZE] != item {
                return;
            }
        }
        raw[off..off + 8]
            .copy_from_slice(&(flags | crate::rw_gate::SUPER_FLAG_ERROR).to_le_bytes());
        let _ = self
            .write_all_supers(&raw, format::SUPERBLOCK_MIRROR_OFFSETS.len())
            .await;
    }

    /// Whether `BTRFS_FS_QUOTA_OVERRIDE` is set on this filesystem.
    ///
    /// Half of the condition; the other half is the RESERVING caller holding
    /// CAP_SYS_RESOURCE, which is checked at the reservation itself. Linux
    /// requires both:
    ///
    /// ```text
    /// if (test_bit(BTRFS_FS_QUOTA_OVERRIDE, &fs_info->flags) &&
    ///     capable(CAP_SYS_RESOURCE))
    ///         enforce = false;
    /// ```
    ///
    /// The flag alone is not the bypass. An administrator turning it on does
    /// not disable quota enforcement for everyone — unprivileged writers stay
    /// enforced, and only a privileged one may dig the filesystem out from
    /// under a limit it can no longer write beneath.
    pub(crate) fn quota_override(&self) -> bool {
        self.quota_override
            .load(core::sync::atomic::Ordering::Acquire)
    }

    /// Set or clear `BTRFS_FS_QUOTA_OVERRIDE`.
    ///
    /// Linux exposes this as `/sys/fs/btrfs/<uuid>/quota_override`, whose
    /// store handler requires CAP_SYS_RESOURCE (`fs/btrfs/sysfs.c`); the
    /// attribute registered at mount enforces that before calling here.
    pub(crate) fn set_quota_override(&self, on: bool) {
        self.quota_override
            .store(on, core::sync::atomic::Ordering::Release);
    }

    /// Test-only: set the flag without going through sysfs, so the bypass can
    /// be exercised independently of the attribute that publishes it.
    #[cfg(feature = "kernel-test")]
    pub(crate) fn __test_set_quota_override(&self, on: bool) {
        self.set_quota_override(on);
    }

    /// The write-safety gate's refusal, if it refused this core.
    #[cfg(feature = "kernel-test")]
    pub(crate) fn rw_refusal(&self) -> Option<crate::rw_gate::Refusal> {
        self.rw_refusal.lock().clone()
    }

    /// Whether a transaction has been aborted on this volume.
    pub(crate) fn transaction_aborted(&self) -> bool {
        self.aborted.load(core::sync::atomic::Ordering::Acquire)
    }

    /// `(devid, physical capacity)` for every assembled member.
    pub(crate) fn member_capacities(&self) -> Vec<(u64, u64)> {
        self.devices
            .lock()
            .iter()
            .map(|(&devid, member)| (devid, member.capacity))
            .collect()
    }

    /// The member devices with their devids, in devid order.
    pub(crate) fn member_devices_with_ids(&self) -> Vec<(u64, Arc<B>)> {
        self.devices
            .lock()
            .iter()
            .map(|(&devid, member)| (devid, member.device.clone()))
            .collect()
    }

    pub(crate) fn member_dev_items(&self) -> Vec<(u64, [u8; format::SUPERBLOCK_DEV_ITEM_SIZE])> {
        self.devices
            .lock()
            .iter()
            .map(|(&devid, member)| (devid, *member.dev_item.lock()))
            .collect()
    }

    fn device_uuid(&self, devid: u64, capacity: u64) -> [u8; 16] {
        let sb = self.superblock();
        let mut uuid = sb.fsid;
        let salt = devid ^ capacity.rotate_left(17) ^ sb.generation.rotate_left(31);
        for (index, byte) in uuid.iter_mut().enumerate() {
            *byte ^= salt.rotate_left((index * 7) as u32) as u8;
            *byte = byte.wrapping_add((index as u8).wrapping_mul(0x3d));
        }
        // RFC-4122-shaped bits are conventional for btrfs UUIDs even though
        // the on-disk format treats the field as opaque.
        uuid[6] = (uuid[6] & 0x0f) | 0x40;
        uuid[8] = (uuid[8] & 0x3f) | 0x80;
        uuid
    }

    async fn new_member(
        &self,
        device: Arc<B>,
        dev_item: [u8; format::SUPERBLOCK_DEV_ITEM_SIZE],
    ) -> Result<Arc<VolumeDevice<B>>, FsError> {
        let logical = device.logical_block_size() as usize;
        if !(512..=4096).contains(&logical) || !logical.is_power_of_two() {
            return Err(FsError::Unsupported);
        }
        let capacity = device
            .capacity_blocks()
            .checked_mul(logical as u64)
            .ok_or(FsError::InvalidData)?;
        if capacity <= 1024 * 1024 || capacity % u64::from(self.sectorsize) != 0 {
            return Err(FsError::InvalidData);
        }
        Ok(VolumeDevice::new(device, capacity, dev_item, self.domain))
    }

    /// Add a writable member and commit its `DEV_ITEM` plus superblocks. New
    /// chunks continue to use the current profiles; a later balance can spread
    /// existing allocations onto the member.
    pub async fn add_device(&self, device: Arc<B>) -> Result<u64, FsError> {
        if !self.supports_writes() {
            return Err(FsError::ReadOnly);
        }
        if self
            .devices
            .lock()
            .values()
            .any(|member| Arc::ptr_eq(&member.device, &device))
        {
            return Err(FsError::Busy);
        }
        let devid = self
            .devices
            .lock()
            .keys()
            .next_back()
            .copied()
            .unwrap_or(0)
            .checked_add(1)
            .ok_or(FsError::InvalidData)?;
        let logical = device.logical_block_size() as u64;
        let capacity = device
            .capacity_blocks()
            .checked_mul(logical)
            .ok_or(FsError::InvalidData)?;
        let total = capacity / u64::from(self.sectorsize) * u64::from(self.sectorsize);
        let mut item = [0u8; format::SUPERBLOCK_DEV_ITEM_SIZE];
        item[0..8].copy_from_slice(&devid.to_le_bytes());
        item[8..16].copy_from_slice(&total.to_le_bytes());
        item[24..28].copy_from_slice(&self.sectorsize.to_le_bytes());
        item[28..32].copy_from_slice(&self.sectorsize.to_le_bytes());
        item[32..36].copy_from_slice(&self.sectorsize.to_le_bytes());
        item[66..82].copy_from_slice(&self.device_uuid(devid, total));
        item[82..98].copy_from_slice(&self.superblock().fsid);
        let member = self.new_member(device, item).await?;
        self.devices.lock().insert(devid, member);
        if let Err(error) = crate::write::grow_add_chunk(self).await {
            self.devices.lock().remove(&devid);
            return Err(error);
        }
        crate::sysfs::sync_devinfo(self);
        Ok(devid)
    }

    /// Relocate selected block groups onto freshly allocated physical extents
    /// and atomically replace their chunk geometry. Logical addresses do not
    /// change, so file/tree backreferences remain valid while the profile does.
    pub async fn balance_profiles(
        &self,
        profiles: BalanceProfiles,
    ) -> Result<BalanceStats, FsError> {
        if !self.supports_writes() {
            return Err(FsError::ReadOnly);
        }
        crate::write::balance_profiles(self, profiles, None).await
    }

    /// Replace one member with another device while retaining its devid, UUID,
    /// and physical stripe offsets. Only allocated device extents are copied.
    ///
    /// The running transaction commits first, as `btrfs_dev_replace_start`
    /// commits before the copy, and no operation starts until the
    /// replacement's superblock is written. Linux lets writers in and sends
    /// what they write to both devices; NARF has no such write path, and a
    /// write behind the copy would be missing from the replacement.
    pub async fn replace_device(&self, devid: u64, target: Arc<B>) -> Result<(), FsError> {
        if !self.supports_writes() {
            return Err(FsError::ReadOnly);
        }
        if crate::rw_gate::active_profile() == crate::rw_gate::Profile::RootRw {
            return Err(FsError::Unsupported);
        }
        let _admin = self.begin_admin().await?;
        // Also ends the tree-log: its pointer lives only in the superblock,
        // and the one written below names no log.
        self.sync_to_disk().await?;
        let source = self.member(devid)?;
        if self
            .devices
            .lock()
            .values()
            .any(|member| Arc::ptr_eq(&member.device, &target))
        {
            return Err(FsError::Busy);
        }
        let replacement = self.new_member(target, *source.dev_item.lock()).await?;
        if replacement.capacity < source.capacity {
            return Err(FsError::NoSpace);
        }
        // Copy what the member holds verified, from a good copy where its
        // own is bad (Linux `btrfs_dev_replace` copies through scrub, which
        // checks every block and repairs it from another mirror or, on
        // RAID5/6, rebuilds it from the rest of its full stripe). A stripe
        // of a mirrored profile holds its chunk 1:1 and is read logically; a
        // striped profile's stripe is copied piece by piece through the
        // logical addresses it holds ([`Self::copy_striped_member`]).
        let csum_root = if self.verify_checksums {
            let (root_tree, _) = self.root_tree_root();
            Some(
                crate::roots::find_root(self, root_tree, format::CSUM_TREE_OBJECTID)
                    .await?
                    .0,
            )
        } else {
            None
        };
        for (start, length, chunk) in crate::write::device_extents(self, devid).await? {
            let linear = {
                let g = self.state.lock();
                matches!(
                    (g.chunk_map.max_contiguous(chunk), g.chunk_map.chunk_remaining(chunk)),
                    (Ok(a), Ok(b)) if a == b
                ) && g.chunk_map.raid56_set(chunk).is_err()
            };
            if !linear && self.verify_checksums {
                self.copy_striped_member(devid, chunk, csum_root, &replacement)
                    .await?;
                continue;
            }
            let mut offset = 0u64;
            while offset < length {
                let take = (length - offset).min(128 * 1024) as usize;
                let bytes = if linear && self.verify_checksums {
                    self.read_chunk_verified(chunk + offset, take, true, true, csum_root)
                        .await?
                } else {
                    let mut bytes = vec![0u8; take];
                    source.read(start + offset, &mut bytes, false).await?;
                    bytes
                };
                replacement.write(start + offset, &bytes, false).await?;
                offset += take as u64;
            }
        }
        let raw = self.read_raw_superblock().await?;
        self.devices.lock().insert(devid, replacement);
        self.write_superblock(&raw).await?;
        let zero = vec![0u8; format::SUPERBLOCK_SIZE];
        for &offset in &format::SUPERBLOCK_MIRROR_OFFSETS {
            if offset + format::SUPERBLOCK_SIZE as u64 <= source.capacity {
                source.write(offset, &zero, false).await?;
            }
        }
        source.device.flush_result().await.map_err(FsError::Io)?;
        Ok(())
    }

    /// Device replace of a striped chunk's stripe on member `devid` (RAID0,
    /// RAID10, RAID5, RAID6): every piece of the chunk that member holds is
    /// read through its logical address, verified and repaired like any
    /// read ([`Self::read_chunk_verified`]: a RAID10 piece from its other
    /// copy, a RAID5/6 data piece rebuilt from its full stripe), and written
    /// at the member's physical offset on `replacement`. A RAID5/6 parity
    /// piece is recomputed from the verified data of its full stripe — Linux
    /// scrub (`scrub_raid56_parity_stripe`) checks parity against the data
    /// the same way. RAID0 has no second copy: a piece bad on the member
    /// fails the replace (Linux scrub skips writing a sector it could not
    /// repair and reports it; refusing the replace keeps the bad bytes off
    /// the new member either way).
    ///
    /// Boxed out of line: the future is built in this frame, not in the
    /// replace's.
    #[inline(never)]
    fn copy_striped_member<'a>(
        &'a self,
        devid: u64,
        chunk: u64,
        csum_root: Option<u64>,
        replacement: &'a VolumeDevice<B>,
    ) -> crate::write::BoxFut<'a, ()> {
        Box::pin(self.copy_striped_member_inner(devid, chunk, csum_root, replacement))
    }

    async fn copy_striped_member_inner(
        &self,
        devid: u64,
        chunk: u64,
        csum_root: Option<u64>,
        replacement: &VolumeDevice<B>,
    ) -> Result<(), FsError> {
        let (chunk_start, chunk_len) = self.state.lock().chunk_map.chunk_bounds(chunk)?;
        let end = chunk_start + chunk_len;
        let raid56 = self.state.lock().chunk_map.raid56_set(chunk_start);
        match raid56 {
            Err(FsError::Unsupported) => {
                let mut logical = chunk_start;
                while logical < end {
                    let (take, on_member) = {
                        let g = self.state.lock();
                        let take = g.chunk_map.max_contiguous(logical)?;
                        let on_member: Vec<u64> = g
                            .chunk_map
                            .map_logical_stripes(logical)?
                            .into_iter()
                            .filter(|loc| loc.devid == devid)
                            .map(|loc| loc.physical)
                            .collect();
                        (take, on_member)
                    };
                    if !on_member.is_empty() {
                        let bytes = self
                            .read_chunk_verified(logical, take as usize, true, true, csum_root)
                            .await?;
                        for physical in on_member {
                            replacement.write(physical, &bytes, false).await?;
                        }
                    }
                    logical += take;
                }
                Ok(())
            }
            Err(error) => Err(error),
            Ok(_) => {
                let mut row = chunk_start;
                while row < end {
                    let set = self.state.lock().chunk_map.raid56_set(row)?;
                    let stripe_len = set.stripe_len as usize;
                    let parity_here = set.parity.iter().any(|loc| loc.devid == devid);
                    let mut data: Vec<Vec<u8>> = Vec::with_capacity(set.data.len());
                    for (index, loc) in set.data.iter().enumerate() {
                        if loc.devid != devid && !parity_here {
                            continue;
                        }
                        let logical = row + index as u64 * set.stripe_len;
                        let bytes = self
                            .read_chunk_verified(logical, stripe_len, true, true, csum_root)
                            .await?;
                        if loc.devid == devid {
                            replacement.write(loc.physical, &bytes, false).await?;
                        }
                        data.push(bytes);
                    }
                    if parity_here {
                        let slices: Vec<&[u8]> = data.iter().map(Vec::as_slice).collect();
                        let (p, q) = crate::raid56::syndromes(&slices, set.parity.len() == 2)?;
                        for (index, loc) in set.parity.iter().enumerate() {
                            if loc.devid == devid {
                                let parity = if index == 0 {
                                    p.as_slice()
                                } else {
                                    q.as_slice()
                                };
                                replacement.write(loc.physical, parity, false).await?;
                            }
                        }
                    }
                    row += set.stripe_len * set.data.len() as u64;
                }
                Ok(())
            }
        }
    }

    /// Remove a member, first relocating every chunk stripe that resides on it
    /// while retaining each block group's current profile.
    pub async fn remove_device(&self, devid: u64) -> Result<(), FsError> {
        if !self.supports_writes() {
            return Err(FsError::ReadOnly);
        }
        if self.devices.lock().len() <= 1 {
            return Err(FsError::Busy);
        }
        if !crate::write::device_extent_ranges(self, devid)
            .await?
            .is_empty()
        {
            crate::write::balance_profiles(self, BalanceProfiles::default(), Some(devid)).await?;
        }
        let removed = self
            .devices
            .lock()
            .remove(&devid)
            .ok_or(FsError::NotFound)?;
        self.select_live_superblock_source()?;
        if let Err(error) = crate::write::grow_add_chunk(self).await {
            self.devices.lock().insert(devid, removed);
            self.select_live_superblock_source()?;
            return Err(error);
        }
        crate::sysfs::sync_devinfo(self);
        let zero = vec![0u8; format::SUPERBLOCK_SIZE];
        for &offset in &format::SUPERBLOCK_MIRROR_OFFSETS {
            if offset + format::SUPERBLOCK_SIZE as u64 <= removed.capacity {
                removed.write(offset, &zero, false).await?;
            }
        }
        removed.device.flush_result().await.map_err(FsError::Io)?;
        Ok(())
    }

    /// Objectid of the currently mounted fs tree (`5` for the top-level tree).
    pub(crate) fn fs_tree_id(&self) -> u64 {
        self.view.lock().fs_tree_id
    }

    /// On-disk `btrfs_root_item.flags` for the mounted subvolume.
    pub(crate) fn fs_tree_flags(&self) -> u64 {
        let id = self.fs_tree_id();
        self.state
            .lock()
            .subvols
            .get(&id)
            .map_or(0, |live| live.flags)
    }

    // ── State snapshots (brief lock, no I/O) ───────────────────────

    /// Currently mounted fs-tree/subvolume root `(logical, level)`.
    pub fn fs_tree_root(&self) -> (u64, u8) {
        let id = self.fs_tree_id();
        self.state
            .lock()
            .subvols
            .get(&id)
            .map_or((0, 0), |live| (live.root, live.level))
    }

    /// Root-tree root `(logical, level)` from the live superblock.
    pub fn root_tree_root(&self) -> (u64, u8) {
        let g = self.state.lock();
        (g.superblock.root, g.superblock.root_level)
    }

    /// Number of chunks currently in the map.
    pub fn chunk_map_len(&self) -> usize {
        self.state.lock().chunk_map.len()
    }

    /// Translate a logical address to a physical offset via the chunk map.
    pub fn map_logical(&self, logical: u64) -> Result<u64, FsError> {
        self.state.lock().chunk_map.map_logical(logical)
    }

    /// Translate a logical address to its primary and optional single-device
    /// DUP copy.
    #[cfg(feature = "kernel-test")]
    pub(crate) fn map_logical_copies(&self, logical: u64) -> Result<(u64, Option<u64>), FsError> {
        self.state.lock().chunk_map.map_logical_copies(logical)
    }

    /// Logical ranges the allocator must never hand out because a
    /// superblock copy lives under them (see
    /// [`ChunkMap::super_stripe_exclusions`]).
    pub(crate) fn super_stripe_exclusions(&self) -> Vec<(u64, u64)> {
        self.state
            .lock()
            .chunk_map
            .super_stripe_exclusions(&format::SUPERBLOCK_MIRROR_OFFSETS)
    }

    /// Logical bytes left in the containing chunk/block group.
    pub(crate) fn logical_chunk_remaining(&self, logical: u64) -> Result<u64, FsError> {
        self.state.lock().chunk_map.chunk_remaining(logical)
    }

    /// `(start, length)` of the chunk — and so of the block group — that
    /// contains `logical`.
    pub(crate) fn logical_chunk_bounds(&self, logical: u64) -> Result<(u64, u64), FsError> {
        self.state.lock().chunk_map.chunk_bounds(logical)
    }

    /// Resolve every direct copy of a logical byte, preserving device ids.
    pub fn map_logical_stripes(
        &self,
        logical: u64,
    ) -> Result<Vec<crate::chunk::StripeLocation>, FsError> {
        self.state.lock().chunk_map.map_logical_stripes(logical)
    }

    /// Snapshot of the live superblock (for statfs / write bookkeeping).
    pub fn superblock(&self) -> Superblock {
        self.state.lock().superblock.clone()
    }

    // ── Physical / logical reads ───────────────────────────────────

    fn member(&self, devid: u64) -> Result<Arc<VolumeDevice<B>>, FsError> {
        self.devices
            .lock()
            .get(&devid)
            .cloned()
            .ok_or(FsError::NotFound)
    }

    /// Read `dst.len()` bytes at a member device's physical byte offset.
    pub(crate) async fn read_physical_on(
        &self,
        devid: u64,
        offset: u64,
        dst: &mut [u8],
    ) -> Result<(), FsError> {
        let member = self.member(devid)?;
        // A plain reader — a lookup, a file read, a page fill — gives up its
        // place in the queue for the device when its task is sent SIGKILL
        // (Linux `folio_lock_killable` in `filemap_read`). Not inside an
        // operation or a commit: a read that is part of one completes, as
        // Linux never interrupts a transaction's own reads.
        let killable = !(self.txn_gate.closed_by_current() || self.txn_gate.joined_by_current());
        member.read(offset, dst, killable).await
    }

    /// Read one direct-copy choice, splitting at chunk/stripe boundaries.
    async fn read_logical_copy(
        &self,
        logical: u64,
        dst: &mut [u8],
        copy: usize,
    ) -> Result<(), FsError> {
        let mut done = 0usize;
        while done < dst.len() {
            let at = logical
                .checked_add(done as u64)
                .ok_or(FsError::InvalidData)?;
            let (locations, contiguous) = {
                let g = self.state.lock();
                (
                    g.chunk_map.map_logical_stripes(at)?,
                    g.chunk_map.max_contiguous(at)?,
                )
            };
            let take = (dst.len() - done).min(contiguous as usize);
            if let Some(location) = locations.get(copy) {
                self.read_physical_on(
                    location.devid,
                    location.physical,
                    &mut dst[done..done + take],
                )
                .await?;
            } else if copy == locations.len() {
                self.reconstruct_raid56(at, &mut dst[done..done + take])
                    .await?;
            } else {
                return Err(FsError::NotFound);
            }
            done += take;
        }
        Ok(())
    }

    /// Rebuild one RAID5/6 logical data slice. The requested stripe is treated
    /// as absent even when readable, which gives checksum-aware callers an
    /// independent parity-derived retry for silent corruption.
    async fn reconstruct_raid56(&self, logical: u64, dst: &mut [u8]) -> Result<(), FsError> {
        let set = self.state.lock().chunk_map.raid56_set(logical)?;
        let delta = logical
            .checked_sub(set.logical_start)
            .ok_or(FsError::InvalidData)?;
        let target = (delta / set.stripe_len) as usize;
        let within = delta % set.stripe_len;
        if target >= set.data.len() || dst.len() as u64 > set.stripe_len - within {
            return Err(FsError::InvalidData);
        }

        let mut data = Vec::with_capacity(set.data.len());
        let mut unavailable = 1usize; // requested data stripe is intentionally absent
        for (index, location) in set.data.iter().enumerate() {
            if index == target {
                data.push(None);
                continue;
            }
            let mut bytes = vec![0u8; dst.len()];
            if self
                .read_physical_on(location.devid, location.physical + within, &mut bytes)
                .await
                .is_ok()
            {
                data.push(Some(bytes));
            } else {
                unavailable += 1;
                data.push(None);
            }
        }

        let mut parity = Vec::with_capacity(set.parity.len());
        for location in &set.parity {
            let mut bytes = vec![0u8; dst.len()];
            if self
                .read_physical_on(location.devid, location.physical + within, &mut bytes)
                .await
                .is_ok()
            {
                parity.push(Some(bytes));
            } else {
                unavailable += 1;
                parity.push(None);
            }
        }
        if unavailable > set.parity.len() {
            return Err(FsError::NotFound);
        }
        crate::raid56::recover(
            &mut data,
            parity.first().and_then(Option::as_deref),
            parity.get(1).and_then(Option::as_deref),
            dst.len(),
        )?;
        dst.copy_from_slice(data[target].as_deref().ok_or(FsError::InvalidData)?);
        Ok(())
    }

    fn logical_read_copies(&self, logical: u64) -> Result<usize, FsError> {
        let g = self.state.lock();
        let direct = g.chunk_map.map_logical_stripes(logical)?.len();
        match g.chunk_map.raid56_set(logical) {
            Ok(_) => Ok(direct + 1),
            Err(FsError::Unsupported) => Ok(direct),
            Err(error) => Err(error),
        }
    }

    /// Read `len` bytes at btrfs *logical* address `logical`. The range must lie
    /// within a single chunk (true for any node or single extent read).
    pub async fn read_logical(&self, logical: u64, len: usize) -> Result<Vec<u8>, FsError> {
        // Resolve both physical copies under the lock, then release it before
        // I/O. A plain logical read can retry transport failure; callers with a
        // checksum (notably read_node and the data-csum path) retry corruption.
        let mut buf = crate::databuf::zeroed(len)?;
        let copies = self.logical_read_copies(logical)?;
        let mut last = FsError::NotFound;
        for copy in 0..copies {
            match self.read_logical_copy(logical, &mut buf, copy).await {
                Ok(()) => return Ok(buf),
                Err(error) => last = error,
            }
        }
        Err(last)
    }

    /// Read `len` bytes at `logical` from the first copy only, for a caller
    /// that checks them and has its own fallback to the other copies.
    pub(crate) async fn read_logical_first_copy(
        &self,
        logical: u64,
        len: usize,
    ) -> Result<Vec<u8>, FsError> {
        let mut buf = crate::databuf::zeroed(len)?;
        self.read_logical_copy(logical, &mut buf, 0).await?;
        Ok(buf)
    }

    /// Read a logical range from the first physical copy whose bytes match the
    /// supplied on-disk data checksum. Unlike [`Self::read_logical`], checksum
    /// failure is part of copy selection, so a readable-but-corrupt primary DUP
    /// stripe falls back to its mirror.
    ///
    /// A copy that failed before the good one is then rewritten from it
    /// (Linux `btrfs_end_repair_bio` → `btrfs_repair_io_failure` for every
    /// mirror tried before the good one; see [`crate::repair`]). `owner` is
    /// the `(inode, file offset)` of `logical`, for the repair message.
    pub(crate) async fn read_logical_checked(
        &self,
        logical: u64,
        len: usize,
        stored: &[u8],
        owner: Option<(u64, u64)>,
    ) -> Result<Vec<u8>, FsError> {
        let mut buf = crate::databuf::zeroed(len)?;
        let copies = self.logical_read_copies(logical)?;
        let mut failure = CopyFailure::default();
        let mut bad = 0u32;
        for copy in 0..copies {
            if let Err(error) = self.read_logical_copy(logical, &mut buf, copy).await {
                failure.read_failed(error)?;
                self.note_copy_read_error(logical, copy, error, &mut bad, true);
                continue;
            }
            let digest = crate::checksum::digest(self.csum_type, &buf)?;
            if digest.get(..stored.len()) == Some(stored) {
                if bad != 0 {
                    self.repair_copies(crate::repair::Request {
                        logical,
                        good: &buf,
                        good_copy: copy,
                        bad,
                        verify: crate::repair::Verify::Data(stored),
                        owner: owner.unwrap_or((0, logical)),
                    })
                    .await;
                }
                return Ok(buf);
            }
            // `btrfs_data_csum_ok`: a data checksum mismatch counts against
            // the device the copy came from.
            if let Some(devid) = self.copy_devid(logical, copy) {
                self.dev_stats
                    .inc_and_print(devid, crate::repair::DEV_STAT_CORRUPTION_ERRS);
            }
            note_bad_copy(&mut bad, copy);
            failure.mismatch();
        }
        Err(failure.into_error())
    }

    /// The member device direct copy `copy` of `logical` lives on.
    fn copy_devid(&self, logical: u64, copy: usize) -> Option<u64> {
        let g = self.state.lock();
        let locations = g.chunk_map.map_logical_stripes(logical).ok()?;
        locations.get(copy).map(|location| location.devid)
    }

    /// A direct copy could not be read: a device error counts against the
    /// device (`btrfs_log_dev_io_error`, `BTRFS_DEV_STAT_READ_ERRS`) and,
    /// when `mark`, marks the copy for repair (Linux rewrites a mirror it
    /// failed to read like one that failed verification). A copy with no
    /// usable stripe (a missing member) is neither.
    fn note_copy_read_error(
        &self,
        logical: u64,
        copy: usize,
        error: FsError,
        bad: &mut u32,
        mark: bool,
    ) {
        if !matches!(error, FsError::Io(_)) {
            return;
        }
        if let Some(devid) = self.copy_devid(logical, copy) {
            self.dev_stats
                .inc_and_print(devid, crate::repair::DEV_STAT_READ_ERRS);
            if mark {
                note_bad_copy(bad, copy);
            }
        }
    }

    /// Rewrite the copies a read found bad from the one it verified
    /// ([`crate::repair`]). Best effort: the read has its bytes whatever
    /// becomes of the repair. Boxed so a read's own future stays small.
    fn repair_copies<'a>(
        &'a self,
        req: crate::repair::Request<'a>,
    ) -> core::pin::Pin<Box<dyn core::future::Future<Output = ()> + Send + 'a>> {
        Box::pin(self.repair_copies_inner(req))
    }

    async fn repair_copies_inner(&self, req: crate::repair::Request<'_>) {
        use crate::repair::{RepairCounters as C, Verify};
        let counters = &self.repair_counters;
        // `btrfs_repair_io_failure`: nothing is written to a filesystem
        // mounted read-only or past a critical error. NARF also writes
        // nothing degraded or while a remount to read-only drains
        // (`frozen`), and a copy is only known good when it was verified
        // against its checksum.
        if self.core_read_only()
            || self.frozen.load(core::sync::atomic::Ordering::Acquire)
            || self.degraded
            || self.aborted.load(core::sync::atomic::Ordering::Acquire)
            || !self.verify_checksums
        {
            C::bump(&counters.skipped_read_only);
            return;
        }
        let len = req.good.len() as u64;

        #[cfg(feature = "kernel-test")]
        if let Some(hook) = self.repair_hook.lock().as_ref() {
            (hook.0)(req.logical);
        }

        // Rule 3: no write to the range in flight, none can start until this
        // is done, and the chunk mapping cannot change under it (a mapping
        // swap registers the chunk's range as a write) — so the mapping is
        // resolved only now.
        let Some(_range) = self.io_ranges.try_begin_repair(req.logical, len) else {
            C::bump(&counters.skipped_busy);
            return;
        };
        let (locations, contiguous, raid56) = {
            let g = self.state.lock();
            (
                g.chunk_map.map_logical_stripes(req.logical),
                g.chunk_map.max_contiguous(req.logical),
                g.chunk_map.raid56_set(req.logical).is_ok(),
            )
        };
        let (Ok(locations), Ok(contiguous)) = (locations, contiguous) else {
            C::bump(&counters.skipped_unsupported);
            return;
        };
        if raid56 || contiguous < len || req.good_copy >= locations.len() {
            C::bump(&counters.skipped_unsupported);
            return;
        }

        // Rule 4: the good copy still holds exactly what was verified.
        let Ok(mut buf) = crate::databuf::zeroed(req.good.len()) else {
            C::bump(&counters.failed);
            return;
        };
        let good = locations[req.good_copy];
        if self
            .read_physical_unkillable(good.devid, good.physical, &mut buf)
            .await
            .is_err()
            || buf.as_slice() != req.good
        {
            C::bump(&counters.skipped_changed);
            return;
        }

        for (copy, bad) in locations.iter().enumerate() {
            if copy >= 32 || req.bad & (1 << copy) == 0 || copy == req.good_copy {
                continue;
            }
            // Never a superblock copy: those are written by a commit only.
            let end = bad.physical.saturating_add(len);
            if format::SUPERBLOCK_MIRROR_OFFSETS
                .iter()
                .any(|&sb| sb < end && bad.physical < sb + format::SUPERBLOCK_SIZE as u64)
            {
                C::bump(&counters.skipped_unsupported);
                continue;
            }
            // The bad copy must still fail the check it failed: one that
            // verifies now was rewritten since, and is not ours to touch.
            let still_bad = match self
                .read_physical_unkillable(bad.devid, bad.physical, &mut buf)
                .await
            {
                Ok(()) => !match req.verify {
                    Verify::Node(expect) => {
                        self.node_verifies(req.logical, &buf) && expect.is_none_or(|ok| ok(&buf))
                    }
                    Verify::Data(stored) => crate::checksum::digest(self.csum_type, &buf)
                        .is_ok_and(|digest| digest.get(..stored.len()) == Some(stored)),
                },
                Err(FsError::Io(_)) => true,
                Err(_) => {
                    C::bump(&counters.skipped_unsupported);
                    continue;
                }
            };
            if !still_bad {
                C::bump(&counters.skipped_changed);
                continue;
            }
            match self
                .write_physical_on(bad.devid, bad.physical, req.good)
                .await
            {
                Ok(()) => {
                    C::bump(&counters.repaired);
                    crate::repair::report_corrected(
                        req.owner.0,
                        req.owner.1,
                        bad.devid,
                        bad.physical,
                    );
                }
                Err(_) => {
                    C::bump(&counters.failed);
                    self.dev_stats
                        .inc_and_print(bad.devid, crate::repair::DEV_STAT_WRITE_ERRS);
                }
            }
        }
    }

    /// The checks a node read applies (`btrfs_validate_extent_buffer`): its
    /// recorded bytenr, its checksum when the mount verifies them, and what it
    /// holds ([`crate::tree_checker::check_block`]).
    fn node_verifies_as_read(&self, logical: u64, buf: &[u8]) -> Result<bool, FsError> {
        if format::le64(buf, 48)? != logical {
            return Ok(false);
        }
        let intact = !self.verify_checksums
            || crate::checksum::verify(
                self.csum_type,
                &buf[format::CSUM_SIZE..],
                &buf[..format::CSUM_SIZE],
            )?;
        Ok(intact && crate::tree_checker::check_block(buf, &self.check_limits()).is_ok())
    }

    /// What [`crate::tree_checker`] goes by on this filesystem.
    fn check_limits(&self) -> crate::tree_checker::Limits {
        crate::tree_checker::Limits::of(&self.state.lock().superblock)
    }

    /// A tree block's own checks: the bytenr it records, its checksum and what
    /// it holds.
    fn node_verifies(&self, logical: u64, buf: &[u8]) -> bool {
        format::le64(buf, 48).ok() == Some(logical)
            && crate::checksum::verify(
                self.csum_type,
                &buf[format::CSUM_SIZE..],
                &buf[..format::CSUM_SIZE],
            )
            .unwrap_or(false)
            && crate::tree_checker::check_block(buf, &self.check_limits()).is_ok()
    }

    /// [`Self::read_physical_on`] that a fatal signal does not end, for a
    /// read that is part of a write: a repair runs to its end, and so does
    /// the read-modify-write of a RAID5/6 stripe — a commit's write-out runs
    /// with the transaction open, so [`Self::read_physical_on`] would take
    /// it for a plain reader's, and a killed task would abort the
    /// filesystem.
    pub(crate) async fn read_physical_unkillable(
        &self,
        devid: u64,
        offset: u64,
        dst: &mut [u8],
    ) -> Result<(), FsError> {
        self.member(devid)?.read(offset, dst, false).await
    }

    /// Read `len` bytes of a chunk being relocated or copied to a new
    /// member, verified as Linux reads them (`relocate_data_extent` /
    /// `relocate_tree_block` read through the ordinary verified paths;
    /// `btrfs_dev_replace` copies through scrub): a tree block through its
    /// own bytenr and checksum, a data sector through its stored checksum,
    /// each from the first good mirror (repairing the bad one). Bytes that
    /// are neither — free space, a data sector without a checksum — are read
    /// as they are. A data sector bad on every copy fails the copy.
    ///
    /// `metadata`/`data`: the chunk's block-group type; a mixed chunk tries
    /// each block as a tree block first.
    pub(crate) async fn read_chunk_verified(
        &self,
        logical: u64,
        len: usize,
        metadata: bool,
        data: bool,
        csum_root: Option<u64>,
    ) -> Result<Vec<u8>, FsError> {
        if !metadata {
            return match (data, csum_root) {
                (true, Some(root)) => crate::csum::read_checked(self, root, logical, len).await,
                _ => self.read_logical(logical, len).await,
            };
        }
        let mut out = crate::databuf::zeroed(len)?;
        let block = self.nodesize();
        let mut done = 0usize;
        while done < len {
            let at = logical + done as u64;
            let take = (len - done).min(block - (at % block as u64) as usize);
            let mut filled = false;
            if metadata && take == self.nodesize() && at % self.nodesize() as u64 == 0 {
                // One attempt, no retry loop: most of a metadata chunk can be
                // free space, which never verifies.
                if let Ok(node) = Box::pin(self.read_node_attempt(at, None)).await {
                    out[done..done + take].copy_from_slice(&node);
                    filled = true;
                }
            }
            if !filled {
                let bytes = match (data, csum_root) {
                    (true, Some(root)) => crate::csum::read_checked(self, root, at, take).await?,
                    _ => self.read_logical(at, take).await?,
                };
                out[done..done + take].copy_from_slice(&bytes);
            }
            done += take;
        }
        Ok(out)
    }

    /// Test-only: `(devid, physical)` of every direct copy of `logical`.
    #[cfg(feature = "kernel-test")]
    pub(crate) fn __test_copy_locations(&self, logical: u64) -> Vec<(u64, u64)> {
        let g = self.state.lock();
        g.chunk_map
            .map_logical_stripes(logical)
            .map(|v| v.iter().map(|l| (l.devid, l.physical)).collect())
            .unwrap_or_default()
    }

    /// Test-only: run `hook` between a read's verification and its repair.
    #[cfg(feature = "kernel-test")]
    pub(crate) fn __test_set_repair_hook(&self, hook: Option<crate::repair::RepairHook>) {
        *self.repair_hook.lock() = hook;
    }

    /// What read repair has done on this filesystem.
    pub fn repair_stats(&self) -> crate::repair::RepairStats {
        self.repair_counters.snapshot()
    }

    /// The error counters of member `devid` (`BTRFS_IOC_GET_DEV_STATS`
    /// order: write, read, flush, corruption, generation).
    pub fn dev_stats(&self, devid: u64) -> [u32; 5] {
        self.dev_stats.get(devid)
    }

    /// Read one b-tree node (a `nodesize` block) at logical address `logical`,
    /// validating its self-recorded `bytenr` and, when
    /// [`verify_checksums`](Self::verify_checksums) is set, its checksum.
    pub async fn read_node(&self, logical: u64) -> Result<Vec<u8>, FsError> {
        self.read_node_shared(logical)
            .await
            .map(|arc| (*arc).clone())
    }

    /// [`Self::read_node`] without copying the node out of the cache.
    ///
    /// A cache hit here is an `Arc` bump rather than a `nodesize` memcpy. That
    /// matters because the commit path's hottest reader — the extent tree's
    /// path COW — descends the same internal nodes for every edit, and each
    /// descent used to copy 16 KiB per level. Callers that need to mutate a node still take `read_node` and
    /// get their own copy.
    pub async fn read_node_shared(&self, logical: u64) -> Result<Arc<Vec<u8>>, FsError> {
        self.read_node_expecting(logical, None).await
    }

    /// [`Self::read_node_shared`] for a child reached through a parent
    /// pointer: `expect` is the parent's check of the child (generation,
    /// level, first key — Linux `btrfs_tree_parent_check`, applied by
    /// `btrfs_validate_extent_buffer` to each mirror). A copy that fails it
    /// is a bad mirror like one that fails its checksum: the next copy is
    /// read, and a good one repairs it. A cache hit is returned unchecked;
    /// the caller still applies its check.
    pub(crate) async fn read_node_expecting(
        &self,
        logical: u64,
        expect: Option<crate::repair::ParentCheck<'_>>,
    ) -> Result<Arc<Vec<u8>>, FsError> {
        // A block of the running batch is rewritten in place at the same
        // address by later operations, and another CPU can read it from the
        // device in the middle of that write (a reader takes no operation
        // lock). The torn image fails its checksum; by the time the read is
        // retried the writer has finished and published the new bytes in the
        // cache. A block that is genuinely bad fails every attempt.
        // Only a copy that failed verification is worth reading again; a
        // killed caller's abandoned wait ends the read at once.
        let mut last = DAMAGED;
        for _ in 0..3 {
            match self.read_node_attempt(logical, expect).await {
                Ok(node) => {
                    self.stats.note_read(&node);
                    return Ok(node);
                }
                Err(FsError::Interrupted) => return Err(FsError::Interrupted),
                Err(error) => last = error,
            }
        }
        Err(last)
    }

    async fn read_node_attempt(
        &self,
        logical: u64,
        expect: Option<crate::repair::ParentCheck<'_>>,
    ) -> Result<Arc<Vec<u8>>, FsError> {
        // Serve from the node cache when nothing has written this address
        // since it was filled. A hit skips both the device read and the
        // full-node checksum verification; the clone is a memcpy against an
        // I/O plus a checksum over the whole node.
        let epoch = {
            let mut cache = self.nodes.lock();
            if let Some((hit, retired)) = cache.get(logical) {
                drop(cache);
                drop(retired);
                return Ok(hit);
            }
            cache.epoch
        };

        let mut buf = vec![0u8; self.nodesize()];
        let copies = self.logical_read_copies(logical)?;
        let mut failure = CopyFailure::default();
        // `btrfs_read_extent_buffer` repairs the first mirror that failed
        // (`failed_mirror`) once a later one verified.
        let mut bad = 0u32;
        for copy in 0..copies {
            if let Err(error) = self.read_logical_copy(logical, &mut buf, copy).await {
                failure.read_failed(error)?;
                // Every failed read counts; only the first failure is
                // repaired (`failed_mirror`).
                let first = bad == 0;
                self.note_copy_read_error(logical, copy, error, &mut bad, first);
                continue;
            }
            if !self.node_verifies_as_read(logical, &buf)? || expect.is_some_and(|ok| !ok(&buf)) {
                failure.mismatch();
                if bad == 0 {
                    note_bad_copy(&mut bad, copy);
                }
                continue;
            }
            if bad != 0 {
                self.repair_copies(crate::repair::Request {
                    logical,
                    good: &buf,
                    good_copy: copy,
                    bad,
                    verify: crate::repair::Verify::Node(expect),
                    owner: (0, logical),
                })
                .await;
            }
            crate::stats::note_device_read();
            let shared = Arc::new(core::mem::take(&mut buf));
            // Only cache a node that passed BOTH checks above — a copy that
            // failed one is retried from another mirror, and caching it would
            // make a transient bad mirror permanent for this mount.
            let mut cache = self.nodes.lock();
            // A write landed while this read was in flight if the epoch
            // moved; the bytes in hand may already be stale, so drop them
            // rather than publish them.
            let retired = (cache.epoch == epoch)
                .then(|| cache.insert(logical, shared.clone()))
                .flatten();
            drop(cache);
            drop(retired);
            return Ok(shared);
        }
        Err(failure.into_error())
    }

    // ── Mount ──────────────────────────────────────────────────────

    /// Mount with checksum verification enabled.
    pub async fn mount(device: Arc<B>, domain: DomainId) -> Result<TcbArc<Self>, FsError> {
        Self::mount_opts(device, domain, true).await
    }

    /// Mount a volume from an explicit set of member devices. The first device
    /// is the requested source; additional devices with another FSID are
    /// ignored, matching registry-wide discovery.
    pub async fn mount_devices(
        devices: Vec<Arc<B>>,
        domain: DomainId,
    ) -> Result<TcbArc<Self>, FsError> {
        Self::mount_devices_opts(devices, domain, true).await
    }

    /// Mount and, if a subvolume is selected, root the volume at that subvolume
    /// instead of the default `FS_TREE`.
    pub async fn mount_subvol(
        device: Arc<B>,
        domain: DomainId,
        verify_checksums: bool,
        subvol: Option<Subvol>,
    ) -> Result<TcbArc<Self>, FsError> {
        let volume = boxed!(Self::mount_opts(device, domain, verify_checksums)).await?;
        if let Some(sel) = subvol {
            boxed!(volume.switch_to_subvol(&sel)).await?;
        }
        boxed!(volume.recover_orphans()).await?;
        Ok(volume)
    }

    /// Multi-device equivalent of [`Self::mount_subvol`].
    pub async fn mount_subvol_devices(
        devices: Vec<Arc<B>>,
        domain: DomainId,
        verify_checksums: bool,
        subvol: Option<Subvol>,
    ) -> Result<TcbArc<Self>, FsError> {
        let volume = boxed!(Self::mount_devices_opts(devices, domain, verify_checksums)).await?;
        if let Some(sel) = subvol {
            boxed!(volume.switch_to_subvol(&sel)).await?;
        }
        boxed!(volume.recover_orphans()).await?;
        Ok(volume)
    }

    /// Re-root the volume at the named/identified subvolume: resolve its tree in
    /// the root tree and cache its root directory inode. Subsequent `root()`
    /// calls start there.
    pub async fn switch_to_subvol(&self, sel: &Subvol) -> Result<(), FsError> {
        // A batch belongs to one subvolume: its accumulated COW descends from
        // that subvolume's tree, and the commit stamps the result into the
        // ROOT_ITEM named by `fs_tree_id`. Re-rooting with one open would
        // commit the previous subvolume's tree into the new subvolume's root
        // item. Log replay walks several roots in a row and is the path that
        // reaches this. The commit waits for any running operation of
        // another mount (see `txn_gate`).
        {
            let _op = boxed!(self.begin_commit()).await?;
            boxed!(crate::write::flush_batch(self)).await?;
        }
        // The resolution reads the root tree (and the trees on the path)
        // without the operation lock, as any reader does. Every commit
        // re-packs the root tree, so a commit landing meanwhile (another
        // mount's writes, the commit timer) can free and reuse the blocks of
        // the root tree sampled here: the reads then fail their parent
        // checks (`btree::verify_child`). Retry from the new root, as the
        // VFS read paths do; a failure against an unchanged root is real.
        let mut attempt = 0;
        let (subvol_id, subvol_root, subvol_level, subvol_flags, root_inode, path) = loop {
            let (root_tree, _) = self.root_tree_root();
            let resolved = async {
                let (id, root, level, flags) = match sel {
                    Subvol::Id(n) => {
                        let (bytenr, level, flags) =
                            boxed!(crate::roots::find_live_root(self, root_tree, *n))
                                .await?
                                .ok_or(FsError::NotFound)?;
                        (*n, bytenr, level, flags)
                    }
                    Subvol::Name(path) => boxed!(self.resolve_subvol_path(root_tree, path)).await?,
                };
                let inode = boxed!(self.load_inode_in(root, format::FIRST_FREE_OBJECTID)).await?;
                // `mount_subvol` names the mount by the subvolume's own path,
                // whatever selected it (`subvolid=`, the default subvolume, or
                // a `subvol=` spelled with extra slashes). A filesystem whose
                // backrefs cannot be walked keeps the spelling it was given.
                let path = match boxed!(self.subvol_path_of(root_tree, id)).await {
                    Ok(path) => Some(path),
                    Err(_) => match sel {
                        Subvol::Name(path) => Some(alloc::format!("/{}", path.trim_matches('/'))),
                        Subvol::Id(_) => None,
                    },
                };
                Ok::<_, FsError>((id, root, level, flags, inode, path))
            }
            .await;
            match resolved {
                Err(error)
                    if attempt < 4
                        && may_be_stale(error)
                        && self.root_tree_root().0 != root_tree =>
                {
                    attempt += 1;
                }
                other => break other?,
            }
        };
        self.select_subvol(subvol_id, subvol_root, subvol_level, subvol_flags);
        {
            let mut view = self.view.lock();
            view.root_inode = Some(root_inode);
            view.subvol_path = path.filter(|path| path != "/");
        }
        // Deleted since its root item was read.
        if self.subvol_is_dead(subvol_id) {
            return Err(FsError::NotFound);
        }
        Ok(())
    }

    /// `btrfs_get_subvol_name_from_objectid`: the path of subvolume `id`
    /// from the top-level subvolume (`/` for the top level). Walks the
    /// subvolume's `ROOT_BACKREF` to its parent subvolume and the directory
    /// it sits in, then that directory's `INODE_REF`s up to the parent's root
    /// directory, and repeats until the top level.
    async fn subvol_path_of(&self, root_tree: u64, mut id: u64) -> Result<String, FsError> {
        // Names, innermost first.
        let mut names: Vec<String> = Vec::new();
        // A tree of trees is bounded by the subvolume count; a loop in the
        // backrefs is corruption.
        let mut budget = 1usize << 16;
        let mut step = || -> Result<(), FsError> {
            budget = budget.checked_sub(1).ok_or(FsError::InvalidData)?;
            Ok(())
        };
        while id != format::FS_TREE_OBJECTID {
            step()?;
            // `btrfs_search_backwards(root, (id, ROOT_BACKREF, -1))`.
            let refs =
                crate::btree::collect_for(self, root_tree, id, format::ROOT_BACKREF_KEY).await?;
            let (key, body) = refs.last().ok_or(FsError::NotFound)?;
            let parent = key.offset;
            // `struct btrfs_root_ref { dirid, sequence, name_len }` + name.
            let mut dirid = format::le64(body, 0)?;
            let len = usize::from(format::le16(body, 16)?);
            let name = body.get(18..18 + len).ok_or(FsError::InvalidData)?;
            names.push(String::from_utf8_lossy(name).into_owned());
            let (parent_root, _, _) =
                crate::roots::find_root_with_flags(self, root_tree, parent).await?;
            while dirid != format::FIRST_FREE_OBJECTID {
                step()?;
                let refs =
                    crate::btree::collect_for(self, parent_root, dirid, format::INODE_REF_KEY)
                        .await?;
                let (key, body) = refs.last().ok_or(FsError::NotFound)?;
                // `struct btrfs_inode_ref { index, name_len }` + name.
                let len = usize::from(format::le16(body, 8)?);
                let name = body.get(10..10 + len).ok_or(FsError::InvalidData)?;
                names.push(String::from_utf8_lossy(name).into_owned());
                dirid = key.offset;
            }
            id = parent;
        }
        names.reverse();
        Ok(alloc::format!("/{}", names.join("/")))
    }

    /// Resolve a `subvol=PATH` from the top-level FS_TREE. Ordinary directory
    /// components stay in the current tree; a ROOT_ITEM component enters that
    /// subvolume at inode 256. The final component itself must be a subvolume.
    async fn resolve_subvol_path(
        &self,
        root_tree: u64,
        path: &str,
    ) -> Result<(u64, u64, u8, u64), FsError> {
        let mut components = path.split('/').peekable();
        let mut dir_ino = format::FIRST_FREE_OBJECTID;
        let (mut tree_root, _) = crate::roots::find_fs_tree(self, root_tree).await?;

        while let Some(name) = components.next() {
            if name.is_empty() || name == "." || name == ".." {
                return Err(FsError::Unsupported);
            }
            let key = BtrfsKey::new(
                dir_ino,
                format::DIR_ITEM_KEY,
                u64::from(crate::checksum::name_hash(name.as_bytes())),
            );
            let body = crate::btree::find_item(self, tree_root, &key)
                .await?
                .ok_or(FsError::NotFound)?;
            let entry = crate::dir::decode_dir_items(&body)?
                .into_iter()
                .find(|entry| entry.name == name)
                .ok_or(FsError::NotFound)?;

            match entry.location.item_type {
                format::ROOT_ITEM_KEY => {
                    let subvol_id = entry.location.objectid;
                    let (bytenr, level, flags) =
                        crate::roots::find_live_root(self, root_tree, subvol_id)
                            .await?
                            .ok_or(FsError::NotFound)?;
                    if components.peek().is_none() {
                        return Ok((subvol_id, bytenr, level, flags));
                    }
                    tree_root = bytenr;
                    dir_ino = format::FIRST_FREE_OBJECTID;
                }
                format::INODE_ITEM_KEY if components.peek().is_some() => {
                    let inode = self
                        .load_inode_in(tree_root, entry.location.objectid)
                        .await?;
                    if !inode.is_dir() {
                        return Err(FsError::NotFound);
                    }
                    dir_ino = entry.location.objectid;
                }
                _ => return Err(FsError::NotFound),
            }
        }
        Err(FsError::NotFound)
    }

    /// Mount, optionally disabling checksum verification (test bring-up only).
    pub async fn mount_opts(
        device: Arc<B>,
        domain: DomainId,
        verify_checksums: bool,
    ) -> Result<TcbArc<Self>, FsError> {
        boxed!(Self::mount_devices_opts(
            alloc::vec![device],
            domain,
            verify_checksums
        ))
        .await
    }

    /// Mount from an explicit member set, optionally disabling checksum
    /// verification (test bring-up only).
    pub async fn mount_devices_opts(
        input: Vec<Arc<B>>,
        domain: DomainId,
        verify_checksums: bool,
    ) -> Result<TcbArc<Self>, FsError> {
        boxed!(Self::mount_devices_with(
            input,
            domain,
            verify_checksums,
            Request::Writable
        ))
        .await
    }

    /// [`Self::mount_devices_opts`] that never writes to any member (see
    /// [`BtrfsVolume::is_read_only`]). A pending fsync log tree is left alone:
    /// the mount shows the last commit (Linux `rescue=nologreplay`).
    pub async fn mount_devices_read_only(
        input: Vec<Arc<B>>,
        domain: DomainId,
        verify_checksums: bool,
    ) -> Result<TcbArc<Self>, FsError> {
        boxed!(Self::mount_devices_with(
            input,
            domain,
            verify_checksums,
            Request::KeepLog
        ))
        .await
    }

    /// [`Self::mount_devices_opts`] for a mount asked for read-only. A pending
    /// fsync log tree is replayed first, which writes, as Linux replays it; on
    /// members that take no writes the mount fails.
    pub(crate) async fn mount_devices_ro_replaying(
        input: Vec<Arc<B>>,
        domain: DomainId,
        verify_checksums: bool,
    ) -> Result<TcbArc<Self>, FsError> {
        boxed!(Self::mount_devices_with(
            input,
            domain,
            verify_checksums,
            Request::ReadOnly
        ))
        .await
    }

    /// Read what `device` says it is: its preferred superblock copy, chosen as
    /// a mount chooses it. `InvalidData` when it carries none, `Unsupported`
    /// when it carries one this driver cannot mount.
    async fn scan_member(
        device: Arc<B>,
        domain: DomainId,
        verify_checksums: bool,
    ) -> Result<ScannedMember<B>, FsError> {
        let logical = device.logical_block_size() as usize;
        if !(512..=4096).contains(&logical) || !logical.is_power_of_two() {
            return Err(FsError::Unsupported);
        }
        let capacity = device
            .capacity_blocks()
            .checked_mul(logical as u64)
            .ok_or(FsError::InvalidData)?;
        if capacity < format::SUPERBLOCK_OFFSET + format::SUPERBLOCK_SIZE as u64 {
            return Err(FsError::InvalidData);
        }
        let member = VolumeDevice::new(
            device,
            capacity,
            [0u8; format::SUPERBLOCK_DEV_ITEM_SIZE],
            domain,
        );
        let mut best: Option<(u64, Superblock, [u8; format::SUPERBLOCK_DEV_ITEM_SIZE], u64)> = None;
        let mut saw_unsupported = false;
        for &offset in &format::SUPERBLOCK_MIRROR_OFFSETS {
            if offset + format::SUPERBLOCK_SIZE as u64 > capacity {
                continue;
            }
            let mut candidate = vec![0u8; format::SUPERBLOCK_SIZE];
            if member.read(offset, &mut candidate, false).await.is_err() {
                continue;
            }
            if format::le64(&candidate, format::SUPERBLOCK_BYTENR_OFFSET) != Ok(offset) {
                continue;
            }
            let candidate_csum = match Superblock::checksum_type(&candidate) {
                Ok(kind) if crate::checksum::is_supported(kind) => kind,
                Ok(_) => {
                    saw_unsupported = true;
                    continue;
                }
                Err(_) => continue,
            };
            if verify_checksums
                && !matches!(
                    crate::checksum::verify(
                        candidate_csum,
                        &candidate[format::CSUM_SIZE..format::SUPERBLOCK_SIZE],
                        &candidate[..format::CSUM_SIZE],
                    ),
                    Ok(true)
                )
            {
                continue;
            }
            let decoded = match Superblock::decode(&candidate) {
                Ok(sb) if sb.device_total_bytes <= capacity => sb,
                Ok(_) => continue,
                Err(FsError::Unsupported) => {
                    saw_unsupported = true;
                    continue;
                }
                Err(_) => continue,
            };
            if best
                .as_ref()
                .is_none_or(|(_, current, _, _)| superblock_preferred(&decoded, current))
            {
                let start = format::SUPERBLOCK_DEV_ITEM_OFFSET;
                let mut dev_item = [0u8; format::SUPERBLOCK_DEV_ITEM_SIZE];
                dev_item
                    .copy_from_slice(&candidate[start..start + format::SUPERBLOCK_DEV_ITEM_SIZE]);
                let flags = format::le64(&candidate, crate::rw_gate::OFF_SUPER_FLAGS)?;
                best = Some((offset, decoded, dev_item, flags));
            }
        }
        match best {
            Some((offset, superblock, dev_item, flags)) => {
                *member.dev_item.lock() = dev_item;
                Ok((member, offset, superblock, flags))
            }
            None if saw_unsupported => Err(FsError::Unsupported),
            None => Err(FsError::InvalidData),
        }
    }

    /// The superblock a mount of `device` would go by.
    pub(crate) async fn device_superblock(
        device: Arc<B>,
        domain: DomainId,
    ) -> Result<Superblock, FsError> {
        let (_, _, superblock, _) = boxed!(Self::scan_member(device, domain, true)).await?;
        Ok(superblock)
    }

    /// Choose the members among the scanned devices, one per devid. The first
    /// device is the one the mount named.
    ///
    /// A device is a member when the filesystem lists it: its devid and device
    /// UUID are in the chunk tree (Linux `btrfs_find_device` in
    /// `device_list_add` and `read_one_dev` matches both; a device the chunk
    /// tree does not list is dropped by `btrfs_free_extra_devids`). The named
    /// device's own chunk tree is asked first. A member it lists at a newer
    /// generation, because the named device missed a commit, is asked next,
    /// and so on: so no device has a say in what the filesystem is before a
    /// member vouched for it. Every other device with the filesystem's UUID
    /// is left alone, whatever its generation.
    ///
    /// Of two devices with one devid and device UUID, the one at the commit
    /// of the member asked last is taken, then the named one, then the newer
    /// one, then the first. The named device therefore keeps its devid
    /// against any duplicate while its own chunk tree is the newest known.
    /// Once a member it lists proves to be at a newer commit, a duplicate at
    /// that commit takes the devid: the named device was replaced and has
    /// come back.
    ///
    /// An external disk ([`Self::is_external`]) has no say when the named one
    /// is internal: it is a member at the commit of the member asked last or
    /// behind it, and never brings a newer one. A mount that names the
    /// external disk goes by it.
    async fn select_members(
        mut scanned: Vec<ScannedMember<B>>,
        verify_checksums: bool,
    ) -> Result<BTreeMap<u64, ScannedMember<B>>, FsError> {
        let source = scanned
            .first()
            .map(|(_, _, sb, _)| sb.clone())
            .ok_or(FsError::InvalidData)?;
        scanned.retain(|(_, _, sb, _)| {
            if sb.fsid != source.fsid {
                return false;
            }
            let same_geometry = sb.sectorsize == source.sectorsize
                && sb.nodesize == source.nodesize
                && sb.csum_type == source.csum_type;
            if !same_geometry {
                report_left_out(sb);
            }
            same_geometry
        });
        if scanned.len() == 1 {
            return Ok(scanned
                .into_iter()
                .map(|member| (member.2.devid, member))
                .collect());
        }
        let external: Vec<bool> = scanned
            .iter()
            .map(|(member, _, _, _)| Self::is_external(&member.device))
            .collect();
        let mut authority = 0usize;
        let picked = loop {
            let (listed, complete) =
                boxed!(Self::listed_devices(&scanned, authority, verify_checksums)).await?;
            let asked = &scanned[authority].2;
            let rank = |index: usize| {
                let sb = &scanned[index].2;
                (
                    index == authority,
                    same_common_superblock(asked, sb),
                    index == 0,
                    !external[index],
                    sb.generation,
                )
            };
            // Whether the mount may go by this superblock as well as by the
            // one asked.
            let vouched = |index: usize| {
                let sb = &scanned[index].2;
                index == authority
                    || external[0]
                    || !external[index]
                    || sb.generation < asked.generation
                    || (same_common_superblock(asked, sb) && !superblock_preferred(sb, asked))
            };
            let mut picked: BTreeMap<u64, usize> = BTreeMap::new();
            for (index, (_, _, sb, _)) in scanned.iter().enumerate() {
                let member = index == authority
                    || match listed.get(&sb.devid) {
                        Some(uuid) => *uuid == sb.dev_uuid,
                        // Not every member could be learned: the named
                        // device and those of the very commit are taken.
                        None => !complete && (index == 0 || same_common_superblock(asked, sb)),
                    };
                if member
                    && vouched(index)
                    && picked
                        .get(&sb.devid)
                        .is_none_or(|&current| rank(index) > rank(current))
                {
                    picked.insert(sb.devid, index);
                }
            }
            let newest = picked
                .values()
                .copied()
                .max_by_key(|&index| scanned[index].2.generation)
                .unwrap_or(authority);
            if scanned[newest].2.generation <= scanned[authority].2.generation {
                break picked;
            }
            authority = newest;
        };
        let mut members = BTreeMap::new();
        for (index, member) in scanned.into_iter().enumerate() {
            let devid = member.2.devid;
            if picked.get(&devid) == Some(&index) {
                members.insert(devid, member);
            } else {
                report_left_out(&member.2);
            }
        }
        Ok(members)
    }

    /// Whether `device` is plugged in from outside the machine, or its
    /// medium can be changed.
    fn is_external(device: &B) -> bool {
        device.sync_device().is_some_and(|disk| {
            let topology = disk.topology();
            topology.external || topology.removable
        })
    }

    /// The devices, devid to device UUID, that make up the filesystem as of
    /// the superblock of `scanned[authority]`, and whether that is all of
    /// them: from the chunk tree, or, where it cannot be read before the
    /// volume is assembled (a RAID5/6 system chunk with a member missing),
    /// only those that hold a stripe of a system chunk.
    async fn listed_devices(
        scanned: &[ScannedMember<B>],
        authority: usize,
        verify_checksums: bool,
    ) -> Result<(BTreeMap<u64, [u8; 16]>, bool), FsError> {
        let system = crate::chunk::sys_array_devices(&scanned[authority].2.sys_chunk_array)?;
        let listed = boxed!(Self::chunk_tree_devices(
            scanned,
            authority,
            &system,
            verify_checksums
        ))
        .await;
        Ok(match listed {
            Ok(devices) => (devices, true),
            Err(_) => (system, false),
        })
    }

    /// Every `DEV_ITEM` of the chunk tree that the superblock of
    /// `scanned[authority]` names. `system` are the devices its system chunks
    /// are on.
    async fn chunk_tree_devices(
        scanned: &[ScannedMember<B>],
        authority: usize,
        system: &BTreeMap<u64, [u8; 16]>,
        verify_checksums: bool,
    ) -> Result<BTreeMap<u64, [u8; 16]>, FsError> {
        /// Room for the items of a thousand devices in half-full 4 KiB nodes.
        const MAX_NODES: usize = 64;
        const LAST: BtrfsKey =
            BtrfsKey::new(format::DEV_ITEMS_OBJECTID, format::DEV_ITEM_KEY, u64::MAX);
        let superblock = &scanned[authority].2;
        let chunk_map = ChunkMap::seed_from_superblock(superblock)?;
        let root = Self::read_system_node(
            scanned,
            authority,
            system,
            &chunk_map,
            superblock.chunk_root,
            superblock.chunk_root_generation,
            verify_checksums,
        )
        .await?;
        // DEV_ITEM keys sort before every CHUNK_ITEM: they fill the left edge
        // of the tree, read here one level at a time.
        let mut nodes = vec![root];
        let mut visited = 1usize;
        while btree::level(nodes.first().ok_or(FsError::InvalidData)?)? > 0 {
            let mut children = Vec::new();
            for node in &nodes {
                for slot in 0..btree::nritems(node)? as usize {
                    if btree::internal_key(node, slot)? > LAST {
                        break;
                    }
                    visited += 1;
                    if visited > MAX_NODES {
                        return Err(FsError::InvalidData);
                    }
                    let child = Self::read_system_node(
                        scanned,
                        authority,
                        system,
                        &chunk_map,
                        btree::internal_blockptr(node, slot)?,
                        btree::internal_ptr_gen(node, slot)?,
                        verify_checksums,
                    )
                    .await?;
                    btree::verify_child(node, slot, &child)?;
                    children.push(child);
                }
            }
            nodes = children;
        }
        let mut devices = BTreeMap::new();
        for leaf in &nodes {
            for slot in 0..btree::nritems(leaf)? as usize {
                let key = btree::leaf_item_key(leaf, slot)?;
                if key > LAST {
                    break;
                }
                if key.objectid != format::DEV_ITEMS_OBJECTID
                    || key.item_type != format::DEV_ITEM_KEY
                {
                    continue;
                }
                let uuid = btree::leaf_item_data(leaf, slot)?
                    .get(format::DEV_ITEM_UUID..format::DEV_ITEM_UUID + 16)
                    .and_then(|bytes| <[u8; 16]>::try_from(bytes).ok())
                    .ok_or(FsError::InvalidData)?;
                devices.insert(key.offset, uuid);
            }
        }
        Ok(devices)
    }

    /// Read the chunk-tree node at `logical`, written by transaction
    /// `generation`, before any volume exists, from the devices in `system`
    /// alone, the copies on `scanned[authority]` first. A copy of another
    /// generation is a bad copy, as in `btrfs_read_extent_buffer`: a member
    /// that missed a commit may hold one. No parity reconstruction.
    async fn read_system_node(
        scanned: &[ScannedMember<B>],
        authority: usize,
        system: &BTreeMap<u64, [u8; 16]>,
        chunk_map: &ChunkMap,
        logical: u64,
        generation: u64,
        verify_checksums: bool,
    ) -> Result<Vec<u8>, FsError> {
        let superblock = &scanned[authority].2;
        let stripes = chunk_map.map_logical_stripes(logical)?;
        let limits = crate::tree_checker::Limits::of(superblock);
        let mut node = vec![0u8; superblock.nodesize as usize];
        let mut order: Vec<usize> = (0..scanned.len()).collect();
        order.swap(0, authority);
        for index in order {
            let (member, _, sb, _) = &scanned[index];
            if system.get(&sb.devid) != Some(&sb.dev_uuid) {
                continue;
            }
            for stripe in &stripes {
                if stripe.devid != sb.devid {
                    continue;
                }
                if member
                    .read(stripe.physical, &mut node, false)
                    .await
                    .is_err()
                {
                    continue;
                }
                let intact = !verify_checksums
                    || matches!(
                        crate::checksum::verify(
                            superblock.csum_type,
                            &node[format::CSUM_SIZE..],
                            &node[..format::CSUM_SIZE],
                        ),
                        Ok(true)
                    );
                // `btrfs_header.bytenr` sits where the superblock's does.
                if intact
                    && format::le64(&node, format::SUPERBLOCK_BYTENR_OFFSET) == Ok(logical)
                    && format::le64(&node, 80) == Ok(generation)
                    && crate::tree_checker::check_block(&node, &limits).is_ok()
                {
                    return Ok(node);
                }
            }
        }
        Err(DAMAGED)
    }

    async fn mount_devices_with(
        input: Vec<Arc<B>>,
        domain: DomainId,
        verify_checksums: bool,
        request: Request,
    ) -> Result<TcbArc<Self>, FsError> {
        let read_only_requested = request != Request::Writable;
        let source_device = input.first().cloned().ok_or(FsError::NotFound)?;
        let mut scanned = Vec::new();
        for (index, device) in input.into_iter().enumerate() {
            match boxed!(Self::scan_member(device, domain, verify_checksums)).await {
                Ok(member) => scanned.push(member),
                // The requested source must carry a filesystem; any other
                // device that does not is no candidate.
                Err(error) if index == 0 => return Err(error),
                Err(_) => {}
            }
        }

        // One member per devid ([`Self::select_members`]), and no more
        // members than the newest superblock declares. Two crash windows
        // leave a scanned set that violates both, with every byte of the
        // filesystem intact:
        //
        // - device replace writes the replacement's superblock (same
        //   devid and device UUID, same generation, copy already flushed)
        //   before zeroing the source's, so a cut between them scans two
        //   devices with one devid; a cut during the copy scans the
        //   target's stale superblock from a previous life at an older
        //   generation.
        // - device remove commits `num_devices - 1` to the survivors
        //   before zeroing the removed member's superblocks, so a cut
        //   between them scans one member too many, at an older
        //   generation.
        //
        // Linux resolves both through the dev tree and the dev-replace
        // item; refusing the mount outright (the old behaviour) made the
        // filesystem unmountable until an operator wiped a superblock by
        // hand. Drop excess members older than the newest generation (the
        // removed member). Excess at the newest generation is still
        // refused: nothing on disk says which of them the filesystem
        // means.
        let mut members = boxed!(Self::select_members(scanned, verify_checksums)).await?;
        let mut inconsistent_members = false;
        let max_generation = members
            .values()
            .map(|(_, _, sb, _)| sb.generation)
            .max()
            .ok_or(FsError::InvalidData)?;
        let num_devices = members
            .values()
            .filter(|(_, _, sb, _)| sb.generation == max_generation)
            .map(|(_, _, sb, _)| sb.num_devices)
            .max()
            .ok_or(FsError::InvalidData)?;
        while members.len() as u64 > num_devices {
            let stale = members
                .iter()
                .filter(|(_, (_, _, sb, _))| sb.generation < max_generation)
                .min_by_key(|(_, (_, _, sb, _))| sb.generation)
                .map(|(&devid, _)| devid);
            match stale {
                Some(devid) => {
                    members.remove(&devid);
                }
                None => return Err(FsError::InvalidData),
            }
        }
        let mut devices = BTreeMap::new();
        let mut selected: Option<(u64, u64, Superblock, u64)> = None;
        let mut common_superblock: Option<Superblock> = None;
        for (devid, (member, offset, candidate, flags)) in members {
            devices.insert(devid, member);
            if let Some(common) = &common_superblock {
                // Members a generation apart legitimately differ; only a
                // same-generation disagreement is inconsistency (the
                // degraded check below already covers the lag).
                if common.generation == candidate.generation {
                    inconsistent_members |= !same_common_superblock(common, &candidate);
                }
            } else {
                common_superblock = Some(candidate.clone());
            }
            if selected
                .as_ref()
                .is_none_or(|(_, _, current, _)| superblock_preferred(&candidate, current))
            {
                selected = Some((candidate.devid, offset, candidate, flags));
            }
        }
        let (source_devid, source_offset, superblock, super_flags) =
            selected.ok_or(FsError::InvalidData)?;
        // A member left behind by an interrupted multi-device commit
        // (#3609): its superblock is a generation behind, but every
        // data/metadata write of the newest commit reached it before
        // the superblock phase was cut — only the super copy lags.
        // Linux mounts such a filesystem read-write and the next
        // commit's `write_all_supers` rewrites every member's
        // superblock, healing the lag. Treating the lag itself as
        // degraded made the filesystem permanently read-only with
        // no heal path, since super writes are refused while
        // degraded. Degraded is therefore only a missing member or
        // a same-generation disagreement (real inconsistency, where
        // no member's superblock can be trusted as newest).
        let degraded = degraded_mount(
            devices.len() < superblock.num_devices as usize,
            inconsistent_members,
        );
        let csum_type = superblock.csum_type;
        let read_only =
            read_only_requested || devices.values().any(|member| member.device.is_read_only());
        // `btrfs_check_features`: unknown incompat bits were already refused
        // by `Superblock::decode`. A compat_ro bit the writer does not maintain
        // permits a read-only mount and refuses a read-write one.
        if !read_only && superblock.compat_ro_unwritable() != 0 {
            // Named on the console (and kept for the root-rw failure banner):
            // the operator must see *which* feature stopped the write mount.
            crate::rw_gate::report_refused_mount(
                &superblock.fsid,
                crate::rw_gate::active_profile(),
                &crate::rw_gate::Refusal::CompatRo(superblock.compat_ro_unwritable()),
            );
            return Err(FsError::Unsupported);
        }
        // Linux's artificial dependency: block-group-tree requires no-holes
        // and a valid free-space tree (`btrfs_check_features`,
        // `btrfs_validate_super`).
        if superblock.has_block_group_tree()
            && (superblock.incompat_flags & format::INCOMPAT_NO_HOLES == 0
                || superblock.compat_ro_flags & format::COMPAT_RO_FREE_SPACE_TREE_VALID == 0)
        {
            return Err(FsError::InvalidData);
        }

        // Seed the chunk map so the chunk tree is reachable by logical address.
        let seed = ChunkMap::seed_from_superblock(&superblock)?;
        seed.map_logical(superblock.chunk_root)?;

        let node_cache = Arc::new(IrqSafeSpinLock::new(NodeCache::new(node_cache_budget())));
        register_node_cache(&node_cache);
        let core = Arc::new(VolCore {
            inode_tables: Arc::new(IrqSafeSpinLock::new(InodeTables {
                anchors: BTreeMap::new(),
                generations: CacheGenerations::new(),
                reap_wanted: false,
                reap_waker: None,
                dead_roots: BTreeMap::new(),
            })),
            reaper_on: core::sync::atomic::AtomicBool::new(cfg!(not(feature = "kernel-test"))),
            orphans: IrqSafeSpinLock::new(BTreeSet::new()),
            orphans_evicted: core::sync::atomic::AtomicU64::new(0),
            orphan_evict_failures: core::sync::atomic::AtomicU64::new(0),
            dir_index_cnt: IrqSafeSpinLock::new(BTreeMap::new()),
            inode_numbers: IrqSafeSpinLock::new(BTreeMap::new()),
            subvol_id_max: core::sync::atomic::AtomicU64::new(0),
            device: source_device,
            magic: superblock.magic,
            nodesize: superblock.nodesize,
            sectorsize: superblock.sectorsize,
            domain,
            csum_type,
            verify_checksums,
            degraded,
            read_only: core::sync::atomic::AtomicBool::new(read_only),
            super_flags,
            rw_refusal: IrqSafeSpinLock::new(None),
            sharing_checked: core::sync::atomic::AtomicBool::new(false),
            txn_lock: Mutex::new(()),
            op_lock: Mutex::new(()),
            txn_gate: crate::txn_gate::TxnGate::new(),
            reaper: Mutex::new(()),
            rename_lock: Mutex::new(()),
            raid56_lock: Mutex::new(()),
            durable_gen: core::sync::atomic::AtomicU64::new(superblock.generation),
            staged_gen: core::sync::atomic::AtomicU64::new(superblock.generation),
            dirty_objects: IrqSafeSpinLock::new(BTreeMap::new()),
            stage_seq: core::sync::atomic::AtomicU64::new(0),
            tree_log: Mutex::new(crate::write::tree_log::LogState::default()),
            log_sync: Mutex::new(()),
            log_full_commit: core::sync::atomic::AtomicU64::new(0),
            log_gen: core::sync::atomic::AtomicU64::new(0),
            notreelog: core::sync::atomic::AtomicBool::new(false),
            fatal_errors_panic: core::sync::atomic::AtomicBool::new(false),
            discard_mode: core::sync::atomic::AtomicU8::new(0),
            discards: IrqSafeSpinLock::new(crate::discard::DiscardQueue::default()),
            discard_limits: IrqSafeSpinLock::new(BTreeMap::new()),
            discard_worker_on: core::sync::atomic::AtomicBool::new(cfg!(not(
                feature = "kernel-test"
            ))),
            timer_started: core::sync::atomic::AtomicBool::new(false),
            commit_interval_secs: core::sync::atomic::AtomicU32::new(
                crate::write::DEFAULT_COMMIT_INTERVAL_SECS,
            ),
            frozen: core::sync::atomic::AtomicBool::new(false),
            devices: IrqSafeSpinLock::new(devices),
            staged_super: IrqSafeSpinLock::new(None),
            write_out: Mutex::new(None),
            staged_count: core::sync::atomic::AtomicUsize::new(0),
            commit_holds: core::sync::atomic::AtomicUsize::new(0),
            #[cfg(feature = "kernel-test")]
            crash_before_super: core::sync::atomic::AtomicBool::new(false),
            #[cfg(feature = "kernel-test")]
            crashed: core::sync::atomic::AtomicBool::new(false),
            #[cfg(feature = "kernel-test")]
            fail_before_publish: core::sync::atomic::AtomicBool::new(false),
            pinned: IrqSafeSpinLock::new(TcbChunks::new()),
            data_inflight: IrqSafeSpinLock::new(TcbChunks::new()),
            reader_roots: IrqSafeSpinLock::new(BTreeMap::new()),
            reader_epochs: IrqSafeSpinLock::new(ReaderEpochs::default()),
            evicting: IrqSafeSpinLock::new(BTreeSet::new()),
            lookup_retries: core::sync::atomic::AtomicU64::new(0),
            nodes: node_cache,
            aborted: core::sync::atomic::AtomicBool::new(false),
            refused_after_abort: core::sync::atomic::AtomicU64::new(0),
            io_ranges: crate::repair::IoRanges::default(),
            repair_counters: crate::repair::RepairCounters::default(),
            dev_stats: crate::repair::DevStats::default(),
            #[cfg(feature = "kernel-test")]
            repair_hook: IrqSafeSpinLock::new(None),
            quota_override: core::sync::atomic::AtomicBool::new(false),
            fs_batch: Mutex::new(None),
            stats: crate::stats::CommitStats::default(),
            free_view: IrqSafeSpinLock::new(None),
            space_groups: IrqSafeSpinLock::new(None),
            sysfs: IrqSafeSpinLock::new(None),
            node_cursor: core::sync::atomic::AtomicU64::new(0),
            bytes_used_summed: core::sync::atomic::AtomicBool::new(false),
            last_view_dropped: commit_on_last_drop::<B>,
            drop_commit_tried: core::sync::atomic::AtomicBool::new(false),
            device_name: IrqSafeSpinLock::new(None),
            state: IrqSafeSpinLock::new(VolState {
                superblock,
                superblock_source: (source_devid, source_offset),
                chunk_map: seed,
                subvols: BTreeMap::new(),
                alloc_floor: 0,
            }),
        });
        let volume = Self::new_view(core, read_only_requested);

        // Complete the chunk map and locate the FS tree now that the volume can
        // read nodes.
        boxed!(volume.finish_mount(request)).await?;
        if !volume.core_read_only() {
            volume.start_commit_timer();
        }
        volume.register_sysfs();
        Ok(volume)
    }

    /// A fresh mount over `core`, not yet rooted at any subvolume.
    fn new_view(core: Arc<VolCore<B>>, read_only: bool) -> TcbArc<Self> {
        TcbArc::new_cyclic(|self_weak| BtrfsVolume {
            core,
            self_weak: self_weak.clone(),
            view: IrqSafeSpinLock::new(ViewState {
                fs_tree_id: 0,
                root_inode: None,
                subvol_path: None,
            }),
            view_read_only: core::sync::atomic::AtomicBool::new(read_only),
            mount_options: IrqSafeSpinLock::new(crate::mount_opts::MountOptions::default()),
        })
    }

    /// An internal view of `core` rooted at tree `id`, for work the core does
    /// on behalf of whichever mount opened it: committing a batch staged
    /// through another mount, or the commit timer. `id` must be a tracked
    /// subvolume (every batch's tree is).
    pub(crate) fn view_for_tree(core: &Arc<VolCore<B>>, id: u64) -> TcbArc<Self> {
        let volume = Self::new_view(core.clone(), false);
        let mut view = volume.view.lock();
        if let Some(live) = core.state.lock().subvols.get_mut(&id) {
            live.mounts += 1;
        }
        view.fs_tree_id = id;
        drop(view);
        volume
    }

    /// Track subvolume `id` as live (#3275): a nested subvolume
    /// reached by descending a `ROOT_ITEM` entry is not mounted,
    /// so nothing recorded its root/level/flags and every node in
    /// it pinned a stale root and refused writes. Recording it
    /// (mounts = 0) makes its live root follow commits exactly
    /// as a mounted subvolume's does. An already-tracked tree
    /// keeps its live root — it may be newer than the root tree
    /// the descent sampled — but its flags refresh, so a
    /// `SUBVOL_SETFLAGS` through another mount is honoured.
    pub(crate) fn track_subvol(&self, id: u64, root: u64, level: u8, flags: u64) {
        let mut g = self.state.lock();
        match g.subvols.get_mut(&id) {
            // Deleted while the lookup was under way.
            Some(live) if live.dead => {}
            Some(live) => live.flags = flags,
            None => {
                g.subvols.insert(
                    id,
                    LiveSubvol {
                        root,
                        level,
                        flags,
                        mounts: 0,
                        dead: false,
                    },
                );
            }
        }
    }

    /// Whether subvolume `id` is deleted. Its id is not given to another
    /// ([`VolCore::take_subvol_id`]), so the mark stays.
    pub(crate) fn subvol_is_dead(&self, id: u64) -> bool {
        self.state
            .lock()
            .subvols
            .get(&id)
            .is_some_and(|live| live.dead)
    }

    /// Subvolume `id` is deleted (`btrfs_add_dead_root`), with the root, level
    /// and flags of its root item. Whoever has it open goes on with the tree as
    /// they have it.
    pub(crate) fn note_subvol_deleted(&self, id: u64, (root, level): (u64, u8), flags: u64) {
        // One found at mount too: its root item goes with the drop, its mark
        // here does not.
        self.retire_subvol_id(id);
        {
            let mut g = self.state.lock();
            // Also where nobody tracks it yet: a lookup under way may have
            // read its root item already.
            let live = g.subvols.entry(id).or_insert(LiveSubvol {
                root,
                level,
                flags,
                mounts: 0,
                dead: true,
            });
            live.dead = true;
            live.flags = flags;
        }
        self.inode_tables.lock().dead_roots.entry(id).or_default();
        self.wake_reaper();
    }

    /// The deleted subvolumes whose trees are still there.
    pub(crate) fn dead_roots(&self) -> Vec<u64> {
        narf_lib::sync::snapshot_pre_reserved(
            || self.inode_tables.lock(),
            |tables| tables.dead_roots.len(),
            |tables, dead| dead.extend(tables.dead_roots.keys().copied()),
        )
    }

    /// Whether the tree of the deleted subvolume `id` is being dropped, or is
    /// gone.
    pub(crate) fn subvol_is_dropped(&self, id: u64) -> bool {
        self.subvol_is_dead(id)
            && self
                .inode_tables
                .lock()
                .dead_roots
                .get(&id)
                .is_none_or(|dropping| *dropping)
    }

    /// Take the deleted subvolume `id` for dropping its tree, unless something
    /// holds it: a mount rooted in it, or an inode of it that is open or
    /// mapped. The mark comes first: whoever takes hold of the subvolume does
    /// so and then looks at the mark ([`Self::subvol_is_dropped`]), so one of
    /// the two sees the other.
    pub(crate) fn begin_drop(&self, id: u64) -> bool {
        if let Some(dropping) = self.inode_tables.lock().dead_roots.get_mut(&id) {
            if *dropping {
                return true;
            }
            *dropping = true;
        } else {
            return false;
        }
        let mounted = self.subvol_mount_count(id) != 0;
        let mut tables = self.inode_tables.lock();
        let held = mounted
            || tables
                .anchors
                .range((id, 0)..=(id, u64::MAX))
                .any(|(_, inode)| inode.strong_count() != 0);
        if held {
            tables.dead_roots.insert(id, false);
            return false;
        }
        drop(tables);
        // Its unlinked inodes go with the tree.
        self.prune_cache_generations(id);
        true
    }

    /// The tree of the deleted subvolume `id` is dropped.
    pub(crate) fn forget_dead_root(&self, id: u64) {
        self.inode_tables.lock().dead_roots.remove(&id);
    }

    /// On-disk root-item flags of tracked subvolume `id`.
    pub(crate) fn subvol_flags(&self, id: u64) -> Option<u64> {
        self.state.lock().subvols.get(&id).map(|live| live.flags)
    }

    /// A write view of this mount's core rooted at nested
    /// subvolume `id` (#3275), inheriting this mount's
    /// read-only request and mount options: writing
    /// `/mnt/home/file` is the same mount, so its options
    /// (compression, discard) and its `ro` bind apply.
    pub(crate) fn view_for_nested(&self, id: u64) -> TcbArc<Self> {
        let volume = Self::view_for_tree(&self.core, id);
        volume
            .view_read_only
            .store(self.view_read_only(), core::sync::atomic::Ordering::Release);
        let options = self.mount_options.lock().clone();
        *volume.mount_options.lock() = options;
        volume
    }

    /// The filesystem-wide state this mount is a view of.
    pub fn core(&self) -> &Arc<VolCore<B>> {
        &self.core
    }

    /// The core itself is read-only (no mount of it may write).
    pub(crate) fn core_read_only(&self) -> bool {
        self.read_only.load(core::sync::atomic::Ordering::Acquire)
    }

    /// Test-only: the queue mutating operations wait in (see the field).
    #[cfg(feature = "kernel-test")]
    pub(crate) fn op_lock(&self) -> &Mutex<()> {
        &self.op_lock
    }

    /// Start one namespace change: wait in the operation queue (`op_lock`),
    /// then join the running transaction. The caller already holds the
    /// directory and inode locks it needs (never taken while joined: see
    /// [`crate::txn_gate`]).
    pub(crate) async fn begin_op(&self) -> Result<OpGuard<'_>, FsError> {
        let queue = killable(self.op_lock.lock()).await?;
        let joined = killable(self.txn_gate.join()).await?;
        Ok(OpGuard::Queued {
            _joined: joined,
            _queue: queue,
        })
    }

    /// Start one data operation (or one step of a truncate or fallocate):
    /// join the running transaction, beside every other operation joined.
    /// The caller holds its inode's lock.
    pub(crate) async fn begin_data_op(&self) -> Result<OpGuard<'_>, FsError> {
        Ok(OpGuard::Joined {
            _joined: killable(self.txn_gate.join()).await?,
        })
    }

    /// Start administrative work (subvolumes, snapshots, quotas, remount,
    /// recovery): wait in the operation queue, then close the transaction
    /// to every other operation for the whole of it.
    pub(crate) async fn begin_admin(&self) -> Result<OpGuard<'_>, FsError> {
        let queue = killable(self.op_lock.lock()).await?;
        let closed = killable(self.txn_gate.close()).await?;
        // Administrative work reads and writes the device under the closed
        // transaction: the last commit's write-out completes first.
        self.finish_write_out().await?;
        Ok(OpGuard::Admin {
            _closed: closed,
            _queue: queue,
        })
    }

    /// Close the transaction for a commit forced from outside any
    /// operation: waits for the operations in flight, not for those queued
    /// behind them.
    pub(crate) async fn begin_commit(&self) -> Result<crate::txn_gate::Closed<'_>, FsError> {
        killable(self.txn_gate.close()).await
    }

    /// Run `work` with the transaction closed — a commit, a chunk
    /// allocation, any transaction of its own over the committed trees.
    ///
    /// Called with the transaction already closed, it is the closer that
    /// runs (nothing joined runs while it is closed) and `work` runs
    /// directly. Called by a joined operation, the operation steps out,
    /// closes, runs `work` and joins again, waiting like any other joiner
    /// ([`crate::txn_gate::Upgrade`]); operation code calls this only at a
    /// point where it holds nothing it read from the tree beyond what its
    /// inode and directory locks keep stable. With nothing joined it closes
    /// first (mount, unmount, tests).
    ///
    /// What `work` allocates does not enter a filesystem to be had, since that may want
    /// the transaction (`GFP_NOFS`).
    pub(crate) async fn exclusive<T>(&self, work: impl core::future::Future<Output = T>) -> T {
        if self.txn_gate.closed_by_current() {
            return narf_memory::context::nofs(work).await;
        }
        let upgrade = self
            .txn_gate
            .joined_by_current()
            .then(|| crate::txn_gate::Upgrade::step_out(&self.txn_gate));
        let out = {
            // No write-out wait here: what `work` commits finishes the
            // previous write-out first (`commit_txn_inner`), and a second
            // await before `work` would keep a third copy of it in every
            // caller's future.
            // The scope is made here for the same reason.
            let _closed = self.txn_gate.close().await;
            narf_memory::context::nofs(work).await
        };
        if let Some(upgrade) = upgrade {
            upgrade.step_in().await;
        }
        out
    }

    /// Run a commit's freeze (`freeze`, which publishes and leaves its
    /// write-out queued) with the transaction closed, and its write-out with
    /// the transaction open — Linux `btrfs_commit_transaction` from
    /// COMMIT_PREP to COMPLETED:
    ///
    /// - the previous commit's write-out completes first, with the
    ///   transaction still open (COMMIT_PREP waits for `prev_trans` to reach
    ///   TRANS_STATE_COMPLETED before COMMIT_START);
    /// - the transaction closes for the freeze (COMMIT_START .. DOING);
    /// - it opens again (UNBLOCKED), and this commit's write-out runs while
    ///   new operations join the next transaction (to COMPLETED).
    ///
    /// A joined caller (an operation whose batch must commit) steps out for
    /// all of it, as [`Self::exclusive`] does, and joins again only once its
    /// commit is complete: its own join is not what holds the next commit's
    /// close back while this write-out runs.
    pub(crate) async fn commit_handing_over(
        &self,
        freeze: impl core::future::Future<Output = Result<(), FsError>>,
    ) -> Result<(), FsError> {
        if self.txn_gate.closed_by_current() {
            freeze.await?;
            return self.finish_write_out().await;
        }
        let upgrade = self
            .txn_gate
            .joined_by_current()
            .then(|| crate::txn_gate::Upgrade::step_out(&self.txn_gate));
        let result = async {
            self.finish_write_out().await?;
            {
                let _closed = self.txn_gate.close().await;
                self.finish_write_out().await?;
                freeze.await?;
            }
            self.finish_write_out().await
        }
        .await;
        if let Some(upgrade) = upgrade {
            upgrade.step_in().await;
        }
        result
    }

    /// Whether the transaction is closed (by the running code, when it is
    /// the one asking: nothing joined runs while it is).
    pub(crate) fn txn_closed(&self) -> bool {
        self.txn_gate.closed_by_current()
    }

    /// Test-only: close the transaction, as a commit would.
    #[cfg(feature = "kernel-test")]
    pub(crate) fn close_txn(&self) -> crate::txn_gate::CloseFuture<'_> {
        self.txn_gate.close()
    }

    /// Test-only: join the transaction, as an operation in flight would.
    #[cfg(feature = "kernel-test")]
    pub(crate) fn join_txn(&self) -> crate::txn_gate::JoinFuture<'_> {
        self.txn_gate.join()
    }

    /// Test-only: empty the node cache, so what reads tree blocks next reads
    /// them from the device.
    #[cfg(feature = "kernel-test")]
    pub(crate) fn __test_empty_node_cache(&self) {
        // `shrink` frees up to the bytes it is given.
        self.nodes.lock().shrink(usize::MAX);
    }

    /// Test-only: whether the running code is joined to the transaction.
    #[cfg(feature = "kernel-test")]
    pub(crate) fn txn_joined(&self) -> bool {
        self.txn_gate.joined_by_current()
    }

    /// Withhold the data extent `[start, start + len)`, just carved from the
    /// open batch, from every allocator until the returned guard drops —
    /// after its write has been staged, or when the write gives up (the
    /// carve is then returned: the batch that carved it frees it at its
    /// commit, which does not record it).
    pub(crate) fn hold_inflight_data(&self, start: u64, len: u64) -> InflightData<'_> {
        self.data_inflight.lock().push((start, len));
        InflightData {
            list: &self.data_inflight,
            range: (start, len),
        }
    }

    /// Test-only: the data extents being written outside any transaction.
    #[cfg(feature = "kernel-test")]
    pub(crate) fn inflight_data(&self) -> alloc::vec::Vec<(u64, u64)> {
        self.data_inflight.lock().iter().copied().collect()
    }

    /// Leave the running transaction for a stretch of work that holds
    /// nothing a commit needs — a data write between its extent carve and
    /// its staging (Linux writes data with no transaction handle) — so a
    /// commit, and every operation queued behind it, need not wait for its
    /// I/O. The caller may still walk the root it sampled before stepping
    /// out (a partial write reads the old window through it), and once out
    /// it no longer counts as joined for [`Self::readers_quiet`], so the
    /// returned guard holds a reader epoch across the whole span, entered
    /// before the join is given up. A caller that stays joined — not joined
    /// at all, or a multi-stage operation keeping its stages in one
    /// transaction ([`Self::hold_commits`]) — gets the epoch alone, which
    /// covers its walk the same way. Join again with
    /// [`SteppedOut::step_in`].
    pub(crate) fn step_out_for_io(&self) -> SteppedOut<'_, B> {
        let reader = self.begin_reader();
        let upgrade = (!self.commits_held() && self.txn_gate.joined_by_current())
            .then(|| crate::txn_gate::Upgrade::step_out(&self.txn_gate));
        SteppedOut {
            upgrade,
            _reader: reader,
        }
    }

    /// The cross-directory rename lock (see the field).
    pub(crate) fn rename_lock(&self) -> &Mutex<()> {
        &self.rename_lock
    }

    /// The orphan reaper's lock, if no other operation is reaping.
    pub(crate) fn try_reaper(&self) -> Option<narf_lib::mutex::MutexGuard<'_, ()>> {
        self.reaper.try_lock()
    }

    /// The reaper lock, waiting for a pass that holds it.
    pub(crate) async fn reaper_lock(&self) -> Result<narf_lib::mutex::MutexGuard<'_, ()>, FsError> {
        killable(self.reaper.lock()).await
    }

    /// Generation of the newest superblock written to the device.
    pub(crate) fn durable_gen(&self) -> u64 {
        self.durable_gen.load(core::sync::atomic::Ordering::Acquire)
    }

    /// An operation has staged `edits` into the transaction of generation
    /// `gen` in subvolume tree `tree`: remember which objects it touched.
    pub(crate) fn note_staged(&self, tree: u64, objectids: impl Iterator<Item = u64>, gen: u64) {
        self.staged_gen
            .fetch_max(gen, core::sync::atomic::Ordering::AcqRel);
        let seq = self
            .stage_seq
            .fetch_add(1, core::sync::atomic::Ordering::AcqRel)
            + 1;
        let mut dirty = self.dirty_objects.lock();
        for objectid in objectids {
            let slot = dirty.entry((tree, objectid)).or_insert((gen, seq));
            *slot = (slot.0.max(gen), seq);
        }
    }

    /// The count of staged operations so far. Read before sampling a tree
    /// root: the tree then holds at least every operation up to it.
    pub(crate) fn stage_seq(&self) -> u64 {
        self.stage_seq.load(core::sync::atomic::Ordering::Acquire)
    }

    /// The [`Self::stage_seq`] of the last operation that changed object
    /// `objectid` of tree `tree` and is not durable by a commit yet; 0 if
    /// there is none.
    pub(crate) fn staged_seq(&self, tree: u64, objectid: u64) -> u64 {
        self.dirty_objects
            .lock()
            .get(&(tree, objectid))
            .map_or(0, |&(_, seq)| seq)
    }

    /// The running transaction's log trees.
    pub(crate) fn tree_log(&self) -> &Mutex<crate::write::tree_log::LogState> {
        &self.tree_log
    }

    /// Serialises log syncs.
    pub(crate) fn log_sync_lock(&self) -> &Mutex<()> {
        &self.log_sync
    }

    /// Whether `fsync` may use the tree-log (`notreelog` unset).
    pub(crate) fn treelog_enabled(&self) -> bool {
        !self.notreelog.load(core::sync::atomic::Ordering::Acquire)
    }

    /// Whether an aborted transaction panics (`fatal_errors=panic`)
    /// instead of leaving the filesystem read-only.
    pub(crate) fn fatal_errors_panics(&self) -> bool {
        self.fatal_errors_panic
            .load(core::sync::atomic::Ordering::Acquire)
    }

    /// Whether `fsync`s of generation `gen` must commit (Linux
    /// `btrfs_need_log_full_commit`).
    pub(crate) fn log_full_commit(&self, gen: u64) -> bool {
        self.log_full_commit
            .load(core::sync::atomic::Ordering::Acquire)
            == gen
    }

    /// Make every further `fsync` of generation `gen` commit (Linux
    /// `btrfs_set_log_full_commit`).
    pub(crate) fn set_log_full_commit(&self, gen: u64) {
        self.log_full_commit
            .store(gen, core::sync::atomic::Ordering::Release);
    }

    /// The generation log trees were last written for, 0 if never.
    pub(crate) fn log_gen(&self) -> u64 {
        self.log_gen.load(core::sync::atomic::Ordering::Acquire)
    }

    /// A log tree of generation `gen` is about to be written. Called with
    /// the batch locked, as [`Self::log_gen`] is read.
    pub(crate) fn note_log_written(&self, gen: u64) {
        self.log_gen
            .store(gen, core::sync::atomic::Ordering::Release);
    }

    /// A superblock naming a log is on the device.
    pub(crate) fn note_log_synced(&self) {
        self.stats
            .log_syncs
            .fetch_add(1, core::sync::atomic::Ordering::Relaxed);
    }

    /// The generation whose superblock must be durable before every change
    /// to object `objectid` of tree `tree` is, or `None` if all of them are.
    pub(crate) fn dirty_generation(&self, tree: u64, objectid: u64) -> Option<u64> {
        let durable = self.durable_gen();
        self.dirty_objects
            .lock()
            .get(&(tree, objectid))
            .map(|&(gen, _)| gen)
            .filter(|&gen| gen > durable)
    }

    /// The generation whose superblock must be durable before everything
    /// staged or committed so far is.
    pub(crate) fn newest_generation(&self) -> u64 {
        self.staged_gen
            .load(core::sync::atomic::Ordering::Acquire)
            .max(self.superblock().generation)
    }

    /// A superblock of generation `gen` is on the device.
    fn note_durable(&self, gen: u64) {
        let before = self
            .durable_gen
            .fetch_max(gen, core::sync::atomic::Ordering::AcqRel);
        if gen > before {
            self.dirty_objects.lock().retain(|_, staged| staged.0 > gen);
        }
    }

    /// Serialises closing one transaction against opening the next.
    pub(crate) fn txn_lock(&self) -> &Mutex<()> {
        &self.txn_lock
    }

    /// Start the core's commit timer and orphan reaper once.
    fn start_commit_timer(&self) {
        if !self
            .timer_started
            .swap(true, core::sync::atomic::Ordering::AcqRel)
        {
            crate::write::spawn_commit_timer(&self.core);
            crate::write::spawn_orphan_reaper(&self.core);
            crate::write::spawn_discard_worker(&self.core);
        }
    }

    /// Another mount of an already-mounted filesystem (Linux
    /// `btrfs_get_tree_subvol` finding the existing `fs_info`): a new view over
    /// the same core, rooted at `subvol` or the default subvolume. Shares the
    /// running transaction, allocator, superblock commit and commit timer with
    /// every other mount of `core`.
    ///
    /// A read-write request against a core that was mounted read-only makes
    /// the core writable first ([`Self::make_writable`]).
    pub async fn mount_view(
        core: &Arc<VolCore<B>>,
        subvol: Option<Subvol>,
        read_only: bool,
    ) -> Result<TcbArc<Self>, FsError> {
        let volume = Self::new_view(core.clone(), read_only);
        if !read_only {
            boxed!(volume.ensure_sharing_checked()).await?;
            volume.make_writable()?;
        }
        boxed!(volume.select_default_root()).await?;
        if let Some(selector) = &subvol {
            boxed!(volume.switch_to_subvol(selector)).await?;
        }
        boxed!(volume.recover_orphans()).await?;
        Ok(volume)
    }

    /// Flip a read-only core to read-write, as `btrfs_reconfigure` does when
    /// any mount of a read-only superblock asks for rw. Refused when a member
    /// device itself refuses writes, the filesystem is degraded, or the
    /// superblock carries a compat_ro feature the writer does not maintain.
    /// A pending tree-log CAN exist here — a `rescue=nologreplay` mount leaves
    /// it in place — and only a new mount replays it, so the
    /// flip then fails with `InvalidData` (EINVAL), as `btrfs_remount_rw`'s
    /// does ("mount required to replay tree-log, cannot remount read-write").
    pub(crate) fn make_writable(&self) -> Result<(), FsError> {
        if !self.core_read_only() {
            return Ok(());
        }
        let sb = self.superblock();
        let profile = crate::rw_gate::active_profile();
        let refusal = self.rw_refusal.lock().clone();
        if let Some(why) = refusal.filter(|why| !matches!(why, crate::rw_gate::Refusal::LogTree(_)))
        {
            crate::rw_gate::report(&sb.fsid, profile, &why);
            return Err(FsError::ReadOnly);
        }
        if self.degraded
            || sb.compat_ro_unwritable() != 0
            || self
                .devices
                .lock()
                .values()
                .any(|member| member.device.is_read_only())
        {
            return Err(FsError::ReadOnly);
        }
        if sb.log_root != 0 {
            crate::rw_gate::report_pending_log(&sb.fsid, profile, sb.log_root);
            return Err(FsError::InvalidData);
        }
        self.read_only
            .store(false, core::sync::atomic::Ordering::Release);
        self.start_commit_timer();
        Ok(())
    }

    /// Say that the mount fails because the log was not replayed, and why.
    fn log_not_replayed(&self, error: FsError) -> FsError {
        let sb = self.superblock();
        let profile = crate::rw_gate::active_profile();
        crate::rw_gate::report_unreplayed_log(&sb.fsid, profile, sb.log_root, error);
        error
    }

    /// A pending log is replayed whatever kind of mount was asked for
    /// (`btrfs_replay_log`), so the filesystem has to take writes until that
    /// is done: with a member that takes none the mount fails, with EIO as
    /// "log replay required on RO media", or with EROFS where the mount was to
    /// be read-write, as opening the device for it does.
    fn open_for_replay(&self, request: Request) -> Result<(), FsError> {
        use core::sync::atomic::Ordering;
        let guarded = self
            .devices
            .lock()
            .values()
            .any(|member| member.device.is_read_only());
        if guarded {
            return Err(self.log_not_replayed(if request == Request::Writable {
                FsError::ReadOnly
            } else {
                FsError::Io(narf_block::BlockError::IOError)
            }));
        }
        if self.degraded || self.superblock().compat_ro_unwritable() != 0 {
            return Err(self.log_not_replayed(FsError::Unsupported));
        }
        self.read_only.store(false, Ordering::Release);
        self.view_read_only.store(false, Ordering::Release);
        Ok(())
    }

    /// Run [`crate::rw_gate`] once per core and remember the verdict. A
    /// writable core that is refused turns read-only (logged); a read-only
    /// one keeps the verdict for [`Self::make_writable`].
    ///
    /// A pending log that cannot be replayed is an error for a writable core:
    /// the mount fails with what stopped the replay, as `open_ctree` fails
    /// when `btrfs_replay_log` does. A read-only filesystem in its place
    /// would show files without their last `fsync`s, and say so only on the
    /// console.
    async fn apply_rw_gate(&self) -> Result<(), FsError> {
        let profile = crate::rw_gate::active_profile();
        let sb = self.superblock();
        // A pending log is grounds for refusal only when it is broken
        // (`write::log_replay::replayable`): any other is replayed.
        let mut gate_sb = sb.clone();
        let mut log_error = None;
        if gate_sb.log_root != 0 && !self.core_read_only() {
            match crate::write::log_replay::replayable(self).await {
                Ok(()) => gate_sb.log_root = 0,
                Err(error) => log_error = Some(error),
            }
        }
        let verdict = match crate::rw_gate::check_superblock(&gate_sb, self.super_flags, profile) {
            Ok(()) if self.core_read_only() => crate::rw_gate::check_trees_basic(self).await,
            Ok(()) => {
                let verdict = crate::rw_gate::check_trees(self).await;
                self.sharing_checked
                    .store(true, core::sync::atomic::Ordering::Release);
                verdict
            }
            Err(why) => Err(why),
        };
        let Err(why) = verdict else {
            return Ok(());
        };
        if !self.core_read_only() {
            self.read_only
                .store(true, core::sync::atomic::Ordering::Release);
            if let (crate::rw_gate::Refusal::LogTree(at), Some(error)) = (&why, log_error) {
                crate::rw_gate::report_unreplayed_log(&sb.fsid, profile, *at, error);
                return Err(error);
            }
            crate::rw_gate::report(&sb.fsid, profile, &why);
        }
        *self.rw_refusal.lock() = Some(why);
        Ok(())
    }

    /// Publish `/sys/fs/btrfs/<uuid>/quota_override`, the control surface
    /// Linux gives `BTRFS_FS_QUOTA_OVERRIDE` (`fs/btrfs/sysfs.c`).
    ///
    /// The store handler requires CAP_SYS_RESOURCE, as Linux's does:
    ///
    /// ```text
    /// if (!capable(CAP_SYS_RESOURCE))
    ///         return -EPERM;
    /// ...
    /// if (knob > 1)
    ///         return -EINVAL;
    /// ```
    ///
    /// Note this is a SECOND capability check, not the same one as the
    /// bypass: turning the knob on is an administrative act, and using it is a
    /// per-write one. A privileged administrator can enable it and
    /// unprivileged writers still get no bypass.
    ///
    /// The closures hold a `Weak`. A strong reference here would make the
    /// sysfs tree own every filesystem ever mounted, and unmount would never
    /// release one; a dead `Weak` simply makes the attribute inert.
    fn register_sysfs(&self) {
        use narf_filesystem::sysfs::{get_or_create_child, kobject_add_writable_attr, sysfs_root};
        let fsid = self.state.lock().superblock.fsid;
        let dir = {
            let root = sysfs_root();
            let fs = get_or_create_child(&root, "fs");
            let btrfs = get_or_create_child(&fs, "btrfs");
            get_or_create_child(&btrfs, &format_fsid(&fsid))
        };
        let show_ref = self.self_weak.clone();
        let store_ref = self.self_weak.clone();
        kobject_add_writable_attr(
            &dir,
            "quota_override",
            move || match show_ref.upgrade() {
                Some(vol) => alloc::format!("{}\n", u8::from(vol.quota_override())),
                None => alloc::string::String::from("0\n"),
            },
            move |data| {
                // EPERM before EINVAL, as Linux checks in that order: whether
                // you may set it does not depend on what you are setting.
                if !narf_filesystem::caller_capable(CAP_SYS_RESOURCE) {
                    return Err(FsError::OperationNotPermitted);
                }
                let text = core::str::from_utf8(data)
                    .map_err(|_| FsError::InvalidData)?
                    .trim();
                // `kstrtoul` then `if (knob > 1) return -EINVAL;`.
                let knob: u64 = text.parse().map_err(|_| FsError::InvalidData)?;
                if knob > 1 {
                    return Err(FsError::InvalidData);
                }
                if let Some(vol) = store_ref.upgrade() {
                    vol.set_quota_override(knob != 0);
                }
                Ok(())
            },
        );
        if let Some(this) = self.self_weak.upgrade() {
            crate::sysfs::register(&this, &dir);
        }
    }

    /// Walk the chunk tree to complete the logical→physical map, then read the
    /// root tree to find the default FS tree. Requires the b-tree engine.
    async fn finish_mount(&self, request: Request) -> Result<(), FsError> {
        let (chunk_root, root_tree, root_level) = {
            let g = self.state.lock();
            (
                g.superblock.chunk_root,
                g.superblock.root,
                g.superblock.root_level,
            )
        };
        let _ = root_level;

        // 1. Collect every CHUNK_ITEM from the chunk tree and add it to the map.
        //    Chunk items are keyed (FIRST_CHUNK_TREE_OBJECTID, CHUNK_ITEM, logical).
        let chunks = boxed!(crate::btree::collect_for(
            self,
            chunk_root,
            format::FIRST_FREE_OBJECTID, // 256 == BTRFS_FIRST_CHUNK_TREE_OBJECTID
            format::CHUNK_ITEM_KEY,
        ))
        .await?;
        {
            let mut g = self.state.lock();
            for (key, body) in &chunks {
                g.chunk_map.insert_chunk_item(key.offset, body)?;
            }
        }

        // 1b. Block-group tree (`load_global_roots` for objectid 11): load its
        //     root and cross-check every block group against its chunk, as
        //     `btrfs_read_block_groups` does. Without the feature the items sit
        //     in the extent tree and are read lazily by the writer.
        if let crate::block_group::BgHome::BlockGroupTree { root, .. } =
            boxed!(crate::block_group::bg_home(self, root_tree)).await?
        {
            let chunk_items: Vec<(u64, Vec<u8>)> = chunks
                .iter()
                .map(|(key, body)| (key.offset, body.clone()))
                .collect();
            boxed!(crate::block_group::validate_block_groups(
                self,
                root,
                true,
                &chunk_items
            ))
            .await?;
        }

        // 1c. Before anything can write (log replay below, the commit timer,
        //     any VFS operation): the read-write safety gate. A refusal makes
        //     this core read-only for its lifetime, and later read-write
        //     mounts of it are refused; a log that cannot be replayed fails
        //     the mount.
        let sb = self.superblock();
        let read_only = (self.core_read_only(), self.view_read_only());
        let replay = sb.log_root != 0 && request != Request::KeepLog;
        if replay {
            self.open_for_replay(request)?;
        }
        boxed!(self.apply_rw_gate()).await?;

        // 2. Find the FS_TREE root item (5, ROOT_ITEM, *) in the root tree and
        //    extract its root node address + level.
        let (fs_root, fs_level, fs_flags) = boxed!(crate::roots::find_root_with_flags(
            self,
            root_tree,
            format::FS_TREE_OBJECTID
        ))
        .await?;
        self.select_subvol(format::FS_TREE_OBJECTID, fs_root, fs_level, fs_flags);

        // 2b. Replay a pending fsync tree-log (crash recovery) before anything
        //     reads the fs tree. The replay commits into the fs tree and publishes
        //     the recovered roots via `commit_roots`, so later steps see them.
        if replay {
            if self.core_read_only() {
                // The gate refused the filesystem for something else: what
                // cannot be written is not replayed, and does not mount.
                return Err(self.log_not_replayed(FsError::Unsupported));
            }
            boxed!(crate::write::log_replay::replay_log(self))
                .await
                .map_err(|error| self.log_not_replayed(error))?;
            // Read-only again, if that is what was asked for.
            use core::sync::atomic::Ordering;
            self.read_only.store(read_only.0, Ordering::Release);
            self.view_read_only.store(read_only.1, Ordering::Release);
        } else if sb.log_root != 0 {
            // `rescue=nologreplay`: the state as of the last full commit,
            // consistent but without the fsyncs made since, and the log still
            // there for the next mount to replay. `make_writable` and the rw
            // gate keep refusing writes while the log exists.
            use core::fmt::Write as _;
            let _ = writeln!(
                narf_console::Writer,
                "btrfs: WARNING: unreplayed fsync log (log_root {:#x}); read-only mount \
                 without replay: files fsynced after the last commit show their \
                 committed state until a mount replays the log",
                sb.log_root
            );
            return boxed!(self.select_default_root()).await;
        }
        boxed!(self.select_default_root()).await?;
        boxed!(self.recover_orphans()).await
    }

    /// Root this mount at the top-level tree, cache its root inode, then honour
    /// the on-disk default subvolume. Steps 3–4 of mount, shared with
    /// [`Self::mount_view`].
    async fn select_default_root(&self) -> Result<(), FsError> {
        // A lock-free read of the root tree, which a concurrent commit may
        // re-pack and reuse (see `switch_to_subvol`): retry from the live
        // root tree when that is what failed.
        let mut attempt = 0;
        loop {
            let (root_tree, _) = self.root_tree_root();
            match boxed!(self.select_default_root_from(root_tree)).await {
                Err(error)
                    if attempt < 4
                        && may_be_stale(error)
                        && self.root_tree_root().0 != root_tree =>
                {
                    attempt += 1;
                }
                other => return other,
            }
        }
    }

    async fn select_default_root_from(&self, root_tree: u64) -> Result<(), FsError> {
        let (fs_root, fs_level, fs_flags) = boxed!(crate::roots::find_root_with_flags(
            self,
            root_tree,
            format::FS_TREE_OBJECTID
        ))
        .await?;
        self.select_subvol(format::FS_TREE_OBJECTID, fs_root, fs_level, fs_flags);

        // 3. Cache the root-directory inode so the synchronous `root()` path has
        //    it without I/O.
        let root_inode = boxed!(self.load_inode(format::FIRST_FREE_OBJECTID)).await?;
        self.view.lock().root_inode = Some(root_inode);

        // 4. Honor the on-disk default subvolume, if one is set to a subvolume
        //    other than FS_TREE (an explicit `subvolid=`/`subvol=` overrides this
        //    afterwards in `mount_subvol`).
        if let Some(id) = boxed!(self.default_subvol_id(root_tree)).await? {
            if id != format::FS_TREE_OBJECTID {
                // Named first: the future borrows the selector, so it cannot
                // be a temporary inside the `boxed!` closure.
                let selector = Subvol::Id(id);
                boxed!(self.switch_to_subvol(&selector)).await?;
            }
        }
        Ok(())
    }

    /// The objectid of the on-disk default subvolume, from the root tree's
    /// `ROOT_TREE_DIR` "default" `DIR_ITEM`. `None` if unset.
    pub(crate) async fn default_subvol_id(&self, root_tree: u64) -> Result<Option<u64>, FsError> {
        let key = BtrfsKey::new(
            format::ROOT_TREE_DIR_OBJECTID,
            format::DIR_ITEM_KEY,
            u64::from(crate::checksum::name_hash(b"default")),
        );
        let body = match crate::btree::find_item(self, root_tree, &key).await? {
            Some(b) => b,
            None => return Ok(None),
        };
        let entry = crate::dir::decode_dir_items(&body)?
            .into_iter()
            .find(|e| e.name == "default");
        match entry {
            Some(e) if e.location.item_type == format::ROOT_ITEM_KEY => {
                Ok(Some(e.location.objectid))
            }
            _ => Ok(None),
        }
    }

    /// Read and decode the inode item `(ino, INODE_ITEM, 0)` from the default
    /// FS tree. The reader epoch is taken here, before the root is sampled:
    /// callers reach this joined, under a reader epoch of their own, and
    /// neither — a namespace change resolving a name before it joins, a
    /// truncate or fallocate refreshing its cache after its last step has
    /// left the transaction — and the walk must not cross a staging that
    /// recycled the sampled root's blocks either way (#3941).
    pub async fn load_inode(&self, ino: u64) -> Result<InodeItem, FsError> {
        let _reader = self.begin_reader();
        let (fs_root, _) = self.fs_tree_root();
        self.load_inode_in(fs_root, ino).await
    }

    /// Read and decode the inode item `(ino, INODE_ITEM, 0)` from the tree
    /// rooted at logical `tree_root` (a subvolume's fs tree, or the default).
    pub async fn load_inode_in(&self, tree_root: u64, ino: u64) -> Result<InodeItem, FsError> {
        if tree_root == 0 {
            return Err(FsError::NotFound);
        }
        let key = BtrfsKey::new(ino, format::INODE_ITEM_KEY, 0);
        let body = crate::btree::find_item(self, tree_root, &key)
            .await?
            .ok_or(FsError::NotFound)?;
        InodeItem::decode(&body)
    }

    /// Cached root-directory inode (available after mount completes).
    pub fn root_inode(&self) -> Option<InodeItem> {
        self.view.lock().root_inode
    }

    /// The session allocation floor — writes seed their allocator from at least
    /// this to avoid colliding with earlier same-session writes.
    pub fn alloc_floor(&self) -> u64 {
        self.state.lock().alloc_floor
    }

    /// Raise the session allocation floor after a write.
    pub fn set_alloc_floor(&self, v: u64) {
        let mut g = self.state.lock();
        g.alloc_floor = g.alloc_floor.max(v);
    }

    // ── Writes (Phase 7 COW path) ──────────────────────────────────

    /// Write `src` at physical device byte offset `offset` (block-granular,
    /// read-modify-write for partial leading/trailing blocks).
    pub(crate) async fn write_physical_on(
        &self,
        devid: u64,
        offset: u64,
        src: &[u8],
    ) -> Result<(), FsError> {
        if self.core_read_only() {
            return Err(FsError::ReadOnly);
        }
        let member = self.member(devid)?;
        member.write(offset, src, false).await
    }

    /// Write `src` at btrfs *logical* address `logical` (single-chunk range).
    pub async fn write_logical(&self, logical: u64, src: &[u8]) -> Result<(), FsError> {
        if !self.supports_writes() {
            return Err(FsError::ReadOnly);
        }
        self.write_logical_unchecked(logical, src).await.map(|_| ())
    }

    /// Root-tree transaction write used only to change the mounted subvolume's
    /// own read-only flag. Clearing that flag must be able to commit while the
    /// current live subvolume is still read-only; ordinary mutations continue
    /// to go through [`Self::write_logical`] and its writeability check.
    async fn write_logical_unchecked(&self, logical: u64, src: &[u8]) -> Result<u64, FsError> {
        // Every node write funnels through here, so this is the one place the
        // node cache has to be invalidated.
        //
        // The epoch moves on BOTH sides of the write, and both are load
        // bearing. Before, so no reader can take a hit on bytes this write is
        // about to replace. After, because a reader that missed and started
        // its device read while the write was still in flight may hold
        // pre-write bytes; without the second bump its epoch check would pass
        // and it would publish them as current.
        let _ = self.invalidate_nodes(logical, src.len());
        self.write_stripes(logical, src).await?;
        Ok(self.invalidate_nodes(logical, src.len()))
    }

    /// Write `src` to every stripe of its logical range (Linux
    /// `btrfs_map_bio`: one bio per mirror, all in flight together), split at
    /// chunk / stripe boundaries. No cache bookkeeping: the callers'.
    async fn write_stripes(&self, logical: u64, src: &[u8]) -> Result<(), FsError> {
        // Held until every mirror's write finished: a read repair of any byte
        // of this range waits for it, or this waits for the repair.
        let _writing = self.io_ranges.begin_write(logical, src.len() as u64).await;
        let mut done = 0usize;
        while done < src.len() {
            let at = logical
                .checked_add(done as u64)
                .ok_or(FsError::InvalidData)?;
            let (locations, contiguous, raid56) = {
                let g = self.state.lock();
                let raid56 = match g.chunk_map.raid56_set(at) {
                    Ok(set) => Some(set),
                    Err(FsError::Unsupported) => None,
                    Err(error) => return Err(error),
                };
                (
                    g.chunk_map.map_logical_stripes(at)?,
                    g.chunk_map.max_contiguous(at)?,
                    raid56,
                )
            };
            let take = (src.len() - done).min(contiguous as usize);
            let piece = &src[done..done + take];
            if let Some(set) = raid56 {
                self.write_raid56(at, piece, &set).await?;
            } else if let [only] = locations.as_slice() {
                self.write_physical_on(only.devid, only.physical, piece)
                    .await?;
            } else {
                // DUP / RAID1 / RAID10: every copy at once; a failed copy
                // fails the write once every copy has finished.
                let mirrors: Vec<crate::bio::IoFut<'_>> = locations
                    .iter()
                    .map(|location| -> crate::bio::IoFut<'_> {
                        Box::pin(self.write_physical_on(location.devid, location.physical, piece))
                    })
                    .collect();
                crate::bio::join_all(mirrors, crate::bio::WRITE_WINDOW).await?;
            }
            done += take;
        }
        Ok(())
    }

    /// Write a commit's new metadata nodes — all of them in flight together,
    /// the device's queue bounding how many — and keep them cached
    /// (Linux `btrfs_write_marked_extents` → `write_one_eb` per dirty
    /// buffer, then `btrfs_wait_tree_block_writeback`). `root_admin` is the
    /// [`Self::write_node_root_admin`] gate.
    ///
    /// The node-cache epoch moves once before every write and once after
    /// every write completed, so a reader whose device read overlapped ANY
    /// of them declines to publish what it holds (see
    /// [`Self::write_logical_unchecked`]); the written bytes are then
    /// published under the final epoch.
    pub(crate) async fn write_nodes(
        &self,
        nodes: &[(u64, &[u8])],
        root_admin: bool,
    ) -> Result<(), FsError> {
        let refused = if root_admin {
            // Root-admin skips only the subvolume's own RDONLY flag; a
            // read-only or aborted filesystem takes no writes from anyone.
            self.degraded
                || self.core_read_only()
                || self.aborted.load(core::sync::atomic::Ordering::Acquire)
        } else {
            !self.supports_writes()
        };
        if refused {
            return Err(FsError::ReadOnly);
        }
        // `btree_csum_one_bio`: a block that no reader would take is not
        // written, and the transaction it belongs to does not commit.
        let limits = self.check_limits();
        for &(logical, buf) in nodes {
            if let Err(reason) = crate::tree_checker::check_block(buf, &limits) {
                use core::fmt::Write as _;
                let _ = writeln!(
                    narf_console::Writer,
                    "btrfs: tree block {logical:#x} is not written: {reason}"
                );
                return Err(FsError::InvalidData);
            }
        }
        // Nodes a frozen commit holds dirty in the cache: readers keep
        // finding them there through the write, and the write makes them
        // clean (or drops them, if it failed).
        let dirty: Vec<bool> = {
            let cache = self.nodes.lock();
            nodes.iter().map(|&(l, _)| cache.is_dirty(l)).collect()
        };
        for &(logical, buf) in nodes {
            self.stats.note_write(buf);
            let _ = self.invalidate_nodes(logical, buf.len());
        }
        let writes: Vec<crate::bio::IoFut<'_>> = nodes
            .iter()
            .map(|&(logical, buf)| -> crate::bio::IoFut<'_> {
                Box::pin(self.write_stripes(logical, buf))
            })
            .collect();
        let written = crate::bio::join_all(writes, crate::bio::WRITE_WINDOW).await;
        // The trailing invalidation also drops what a reader published from
        // a device read that overlapped a write (pre-write or torn bytes).
        let mut epoch = 0;
        for &(logical, buf) in nodes {
            epoch = self.invalidate_nodes(logical, buf.len());
        }
        if written.is_ok() {
            for (&(logical, buf), _) in nodes.iter().zip(&dirty).filter(|(_, &d)| !d) {
                self.cache_written_node(logical, buf, epoch);
            }
        }
        // A failed write leaves them dirty: the write-out that failed aborts
        // the filesystem, and they stay what readers of its published trees
        // see.
        if written.is_ok() {
            for (&(logical, _), _) in nodes.iter().zip(&dirty).filter(|(_, &d)| d) {
                let retired = self.nodes.lock().clean(logical, true);
                drop(retired);
            }
        }
        written
    }

    /// Hold a frozen commit's nodes dirty in the node cache until
    /// [`Self::write_nodes`] has written them: from here on a reader of the
    /// trees they belong to finds them in memory, never on a device that
    /// does not have them yet.
    pub(crate) fn mark_nodes_dirty(&self, nodes: &[(u64, &[u8])]) {
        let nodesize = self.nodesize();
        for &(logical, buf) in nodes.iter().filter(|(_, b)| b.len() == nodesize) {
            let node = Arc::new(buf.to_vec());
            self.nodes.lock().mark_dirty(logical, node);
            narf_block::stats::account_write(nodesize as u64);
        }
    }

    /// Drop dirty nodes of a commit that failed before it published.
    pub(crate) fn discard_dirty_nodes(&self, addrs: &[u64]) {
        for &logical in addrs {
            let retired = self.nodes.lock().clean(logical, false);
            drop(retired);
        }
    }

    /// Hand a published commit's write-out to the filesystem. The lane must
    /// be empty: every commit finishes the previous write-out before it
    /// starts ([`Self::finish_write_out`]), and only a commit, with the
    /// transaction closed, queues one.
    pub(crate) async fn queue_write_out(&self, job: WriteOut) -> Result<(), FsError> {
        let mut slot = self.write_out.lock().await;
        if slot.is_some() {
            return Err(FsError::InvalidData);
        }
        *slot = Some(job);
        Ok(())
    }

    /// Whether a published commit's write-out has not finished.
    pub(crate) fn write_out_pending(&self) -> bool {
        match self.write_out.try_lock() {
            Some(slot) => slot.is_some(),
            None => true,
        }
    }

    /// Finish the published commit's write-out, if one is outstanding: its
    /// nodes, then its superblock image, staged and — when due — written
    /// (Linux `btrfs_write_and_wait_transaction`, then `write_all_supers`
    /// for `super_for_commit`). Commits are written in the order they
    /// published, and a superblock only after every node it references.
    ///
    /// Whoever needs the commit complete calls this: the committer, the next
    /// commit before it starts, a sync. The job stays queued until it has
    /// succeeded, so a caller cancelled half-way leaves it for the next one,
    /// which writes it again from the start (rewriting a node with the same
    /// bytes is harmless). A failed write-out aborts the filesystem: the
    /// trees in memory were published on top of blocks the device does not
    /// have, so nothing may be committed over them (Linux
    /// `btrfs_handle_fs_error` / `cleanup_transaction`).
    ///
    /// Boxed, and out of line so the future is built in this frame: it is
    /// awaited from every closer of the transaction, and its state would
    /// otherwise sit in each of their frames.
    #[inline(never)]
    pub(crate) fn finish_write_out(&self) -> crate::write::BoxFut<'_, ()> {
        Box::pin(narf_memory::context::nofs(self.finish_write_out_inner()))
    }

    async fn finish_write_out_inner(&self) -> Result<(), FsError> {
        let mut slot = self.write_out.lock().await;
        let result = match slot.as_ref() {
            None => return Ok(()),
            Some(job) => self.run_write_out(job).await,
        };
        let job = slot.take();
        drop(slot);
        if let Err(error) = result {
            self.abort_transaction();
            self.persist_super_error_flag().await;
            for &(tree, (root, level)) in job.iter().flat_map(|job| &job.rollback) {
                BtrfsVolume::view_for_tree(self.core(), tree).advance_fs_root(root, level);
            }
            use core::fmt::Write as _;
            let _ = writeln!(
                narf_console::Writer,
                "btrfs: ================================================================\n\
                 btrfs: FILESYSTEM IS NOW READ-ONLY\n\
                 btrfs:   writing out the commit of generation {} failed: {error:?}\n\
                 btrfs:   every operation since generation {} is lost\n\
                 btrfs:   every later write returns EROFS until the next mount\n\
                 btrfs: ================================================================",
                job.as_ref().map_or(0, |job| job.gen),
                self.durable_gen(),
            );
            if self.fatal_errors_panics() {
                panic!("btrfs: writing out the commit failed ({error:?}); fatal_errors=panic");
            }
            return Err(error);
        }
        Ok(())
    }

    async fn run_write_out(&self, job: &WriteOut) -> Result<(), FsError> {
        #[cfg(feature = "kernel-test")]
        while WRITE_OUT_HOLD.load(core::sync::atomic::Ordering::Acquire) {
            WRITE_OUT_HELD.store(true, core::sync::atomic::Ordering::Release);
            narf_time::sleep_ms(1).await;
        }
        let refs: Vec<(u64, &[u8])> = job.nodes.iter().map(|(a, b)| (*a, b.as_slice())).collect();
        self.write_nodes(&refs, job.root_admin).await?;
        drop(refs);
        // Stand in for a crash at the one instant the COW invariant is load
        // bearing: nodes written, superblock still pointing at the previous
        // tree. The errno is irrelevant — what matters is never reaching the
        // superblock write, leaving the device exactly as a crash here would.
        #[cfg(feature = "kernel-test")]
        if self.take_crash_before_super() {
            return Err(FsError::Unsupported);
        }
        // Staged only now that every node it references is on the device:
        // the staged image is always the newest fully written commit. The
        // pins are released after it is written, not here
        // (`btrfs_finish_extent_commit` after `write_all_supers`).
        if self.stage_superblock(job.raw_super.clone(), job.root_admin) {
            self.write_staged_now().await?;
        }
        Ok(())
    }

    /// Keep a multi-stage operation (truncate's tail zeroing then its size
    /// change, a write's EOF-tail zeroing then the write) in one transaction:
    /// until the returned guard drops, a batch that comes to need a commit
    /// is not committed, so a crash can expose all of the operation or none
    /// of it. The caller commits it afterwards (`write::flush_if_due`).
    pub(crate) fn hold_commits(&self) -> CommitHold<'_> {
        self.commit_holds
            .fetch_add(1, core::sync::atomic::Ordering::AcqRel);
        CommitHold(&self.commit_holds)
    }

    /// Whether a [`Self::hold_commits`] guard is live.
    pub(crate) fn commits_held(&self) -> bool {
        self.commit_holds
            .load(core::sync::atomic::Ordering::Acquire)
            != 0
    }

    /// Hold a completed commit's superblock image in memory instead of writing
    /// it, and report whether the batch is now long enough to force out.
    pub(crate) fn stage_superblock(&self, raw: alloc::vec::Vec<u8>, root_admin: bool) -> bool {
        *self.staged_super.lock() = Some((raw, root_admin));
        let staged = self
            .staged_count
            .fetch_add(1, core::sync::atomic::Ordering::AcqRel)
            + 1;
        staged >= MAX_STAGED_COMMITS
    }

    /// Make every write that has already returned durable on disk.
    ///
    /// This is `fsync`'s contract, stated as a requirement rather than as a
    /// description of how commits happen to work. Two things can be
    /// outstanding, and both are discharged here, in this order:
    ///
    ///  1. operations accumulated into a batch that has not committed — their
    ///     tree blocks are on disk but no superblock names them yet;
    ///  2. a committed transaction whose superblock is staged in memory.
    ///
    /// Both halves are needed and neither is sufficient. Writing the staged
    /// superblock without committing the batch publishes a tree that predates
    /// the writes this call was made for; committing the batch without writing
    /// the superblock leaves the result in memory.
    ///
    /// Putting both here rather than at the call sites is what keeps the
    /// contract from depending on someone remembering: every durability path
    /// — `fsync`, unmount, a full staged-superblock quota — is this one
    /// function.
    ///
    /// `smoke_btrfs_fsync_survives_a_later_crash` holds this to account: it
    /// fsyncs, crashes the following commit, and requires the fsynced data
    /// back. Deferring commits without doing the work here turns that red.
    /// [`Self::sync_to_disk`] from outside any operation (`fsync` of a
    /// directory, `syncfs`): make everything staged or committed so far
    /// durable.
    pub async fn sync_to_disk_exclusive(&self) -> Result<(), FsError> {
        self.commit_through(self.newest_generation()).await
    }

    /// `fsync` of the regular file `ino` of this mount's tree (Linux
    /// `btrfs_sync_file`): log the inode under its lock, sync the log, and
    /// commit the transaction only when the log cannot carry the change.
    ///
    /// The steps and their order are Linux's:
    ///
    /// 1. nothing newer than the last durable superblock: return
    ///    (`skip_inode_logging`);
    /// 2. take the inode lock, join the transaction
    ///    (`btrfs_start_transaction`: no commit starts beneath the log);
    /// 3. log the inode (`btrfs_log_dentry_safe`), then drop the inode
    ///    lock: the log is a consistent version of the file, and later
    ///    changes belong to a later `fsync`;
    /// 4. sync the log (`btrfs_sync_log`) and leave the transaction;
    /// 5. `BTRFS_LOG_FORCE_COMMIT`, or any failure on the way: commit
    ///    (`btrfs_commit_transaction`).
    ///
    /// The file's data is on the device before any of this: a write puts
    /// its extents out before it stages them (Linux's
    /// `btrfs_wait_ordered_range` has nothing left to wait for).
    pub(crate) async fn fsync_file(&self, ino: u64, inode_lock: &Mutex<()>) -> Result<(), FsError> {
        let tree = self.fs_tree_id();
        if self.dirty_generation(tree, ino).is_none() {
            return Ok(());
        }
        let logged = {
            let _inode = killable(inode_lock.lock()).await?;
            if self.dirty_generation(tree, ino).is_none() {
                return Ok(());
            }
            let joined = self.begin_data_op().await?;
            (crate::write::tree_log::log_inode(self, ino).await, joined)
        };
        use crate::write::tree_log::Logged;
        match logged {
            (Ok(Logged::Nothing), _joined) => return Ok(()),
            (Ok(Logged::InLog { gen, transid }), joined) => {
                // Whoever waits for the log is behind this one (`btrfs_sync_log`).
                let synced = narf_memory::context::nofs(crate::write::tree_log::sync_log(
                    self, gen, transid,
                ))
                .await;
                drop(joined);
                match synced {
                    Ok(true) => return Ok(()),
                    Ok(false) => {}
                    // The log may be half written: nothing of this
                    // generation may rely on it again.
                    Err(_) => self.set_log_full_commit(gen),
                }
            }
            (Ok(Logged::Commit), _joined) => {}
            (Err(_), _joined) => {}
        }
        match self.dirty_generation(tree, ino) {
            Some(gen) => self.commit_through(gen).await,
            None => Ok(()),
        }
    }

    /// Make the transaction of generation `target` durable, committing the
    /// open one if no superblock of `target` or later has been written.
    ///
    /// Waits for the running operation, so the commit cannot land between
    /// another CPU's tree reads and its staging — but not for the operations
    /// queued behind it (`txn_gate`). Concurrent callers share commits:
    /// whoever gets the lock first commits everything open, and each one
    /// after it finds its generation durable and returns (Linux joins an
    /// `fsync` to the transaction already committing,
    /// `btrfs_commit_transaction` with `cur_trans->state >= COMMIT_START`).
    ///
    /// The transaction is closed only while the commit freezes and publishes
    /// its trees; the write-out it waits for runs with the transaction open,
    /// so operations queued behind the sync join the next transaction instead
    /// of waiting for this one's I/O (Linux TRANS_STATE_UNBLOCKED). A commit
    /// already writing out `target` is waited for, not repeated; a change
    /// staged after the hand-over is in the open transaction and needs the
    /// next commit, never this one.
    ///
    /// Boxed, out of line: every `fsync`/`msync`/`syncfs` future would
    /// otherwise hold the commit's and the write-out's states inline.
    #[inline(never)]
    pub(crate) fn commit_through(&self, target: u64) -> crate::write::BoxFut<'_, ()> {
        Box::pin(self.commit_through_inner(target))
    }

    async fn commit_through_inner(&self, target: u64) -> Result<(), FsError> {
        if self.durable_gen() >= target {
            return Ok(());
        }
        // A commit that published `target` may still be writing it out (its
        // superblock goes out with it: `MAX_STAGED_COMMITS`).
        self.finish_write_out().await?;
        if self.durable_gen() >= target {
            return Ok(());
        }
        if self.superblock().generation < target {
            let commit = self.begin_commit().await?;
            if self.superblock().generation < target {
                // No orphan eviction here: what an fsync owes is the commit
                // (eviction runs at the final iput and in the background
                // reaper).
                crate::write::flush_batch_handing_over(self).await?;
            }
            drop(commit);
        }
        self.write_staged_super().await?;
        // Whoever waited for the write-out of `target` first was told it
        // failed, and took the job with it: this caller finds none, nothing
        // staged, and the device flushes. Its changes are lost all the same
        // (Linux: every waiter on the transaction sees `cur_trans->aborted`).
        if self.durable_gen() < target && self.transaction_aborted() {
            return Err(FsError::ReadOnly);
        }
        Ok(())
    }

    /// `syncfs`: [`Self::sync_to_disk_exclusive`] plus a trailing device
    /// flush, so the superblock mirrors (written without FUA) are durable as
    /// well. Safe from a pre-shutdown hook while the block devices still run:
    /// it waits for the running operation, takes no IRQ-masking lock across
    /// I/O, and on a read-only filesystem only flushes.
    ///
    /// An aborted filesystem flushes and then fails with `ReadOnly`: changes
    /// it accepted were lost with the transaction that aborted, so a sync —
    /// the one before power-off included — must not report them durable
    /// (Linux `btrfs_sync_fs` gets -EROFS from `btrfs_attach_transaction_barrier`
    /// once `BTRFS_FS_ERROR` is set, and `sync_filesystem` returns it).
    pub async fn sync_fs(&self) -> Result<(), FsError> {
        let aborted = self.aborted.load(core::sync::atomic::Ordering::Acquire);
        if !self.core_read_only() && !aborted {
            // Evict what no handle holds any more before the commit, as
            // Linux runs the delayed iputs before a filesystem goes away
            // (`close_ctree`), so a syncfs before shutdown leaves no orphan
            // behind that it could have reclaimed.
            self.run_delayed_iputs().await;
            self.sync_to_disk_exclusive().await?;
        }
        self.flush().await?;
        if aborted {
            return Err(FsError::ReadOnly);
        }
        Ok(())
    }

    pub fn sync_to_disk(&self) -> crate::write::BoxFut<'_, ()> {
        alloc::boxed::Box::pin(self.exclusive(async move {
            crate::write::flush_batch(self).await?;
            self.write_staged_super().await
        }))
    }

    /// Push the staged superblock, if any, through to the device — the second
    /// half of [`Self::sync_to_disk`], on its own.
    ///
    /// A commit calls this rather than `sync_to_disk` when it has filled the
    /// staged-superblock quota. It must not go the long way round: the batch
    /// this commit came from was taken before it started, so there is nothing
    /// of its own left to flush, and calling back into the batch machinery
    /// from inside a commit makes the two mutually recursive for no gain.
    pub(crate) async fn write_staged_super(&self) -> Result<(), FsError> {
        // A published commit still being written out stages its image only
        // when its nodes are out.
        self.finish_write_out().await?;
        self.write_staged_now_boxed().await
    }

    /// [`Self::write_staged_now`], boxed out of line (see
    /// [`Self::finish_write_out`]).
    #[inline(never)]
    fn write_staged_now_boxed(&self) -> crate::write::BoxFut<'_, ()> {
        Box::pin(self.write_staged_now())
    }

    /// [`Self::write_staged_super`] without finishing the write-out first:
    /// the write-out's own last step.
    async fn write_staged_now(&self) -> Result<(), FsError> {
        let staged = self.staged_super.lock().take();
        let Some((raw, root_admin)) = staged else {
            // Nothing outstanding; the barrier is all that is owed (fsync of
            // data already covered by a durable superblock).
            return self.flush().await;
        };
        // A caller whose future is dropped mid-write must not take the image
        // with it: the in-memory trees already describe it, and with it gone
        // a later sync would find nothing staged and flush only, leaving the
        // committed transactions never durable. Put back on drop; rewriting
        // a superblock that partly landed is idempotent.
        struct KeepStaged<'a> {
            slot: &'a IrqSafeSpinLock<Option<(alloc::vec::Vec<u8>, bool)>>,
            image: Option<(alloc::vec::Vec<u8>, bool)>,
        }
        impl Drop for KeepStaged<'_> {
            fn drop(&mut self) {
                if let Some(image) = self.image.take() {
                    let mut slot = self.slot.lock();
                    if slot.is_none() {
                        *slot = Some(image);
                    }
                }
            }
        }
        let mut keep = KeepStaged {
            slot: &self.staged_super,
            image: Some((raw, root_admin)),
        };
        // Every staged commit's nodes were written before this point. The
        // superblock writer issues the one pre-flush that makes them durable
        // before the FUA primary (`write_all_supers`).
        let raw = keep
            .image
            .as_ref()
            .map(|(raw, _)| raw.clone())
            .unwrap_or_default();
        let written = if root_admin {
            self.write_superblock_root_admin(&raw).await
        } else {
            self.write_superblock(&raw).await
        };
        // On failure `keep` puts the image back as it drops: it is still what
        // the in-memory trees describe. The filesystem is then in its error
        // state and takes no writes.
        written?;
        keep.image = None;
        self.staged_count
            .store(0, core::sync::atomic::Ordering::Release);
        // Only now, exactly as `btrfs_finish_extent_commit` runs only after
        // `write_all_supers` — and only what the transactions this image
        // covers freed.
        self.unpin_through(format::super_generation(&raw).unwrap_or(0));
        // `discard=sync`: TRIM what this commit freed before the sync
        // returns, bounded to ranges no reader still references (Linux
        // issues the discards from `btrfs_commit_transaction` under
        // `discard=sync`). Async mode leaves them to the worker.
        if self.core.discard_mode() == crate::mount_opts::Discard::Sync {
            self.core.drain_discards().await;
        }
        Ok(())
    }

    /// Test-only: make the next commit stop after writing its nodes, leaving
    /// the superblock pointing at the previous tree — the state a crash mid
    /// commit produces.
    #[cfg(feature = "kernel-test")]
    pub(crate) fn arm_crash_before_super(&self) {
        self.crash_before_super
            .store(true, core::sync::atomic::Ordering::Release);
    }

    /// Test-only: make the next commit fail with an I/O error after freezing
    /// its trees and before publishing them. The machine goes on, unlike
    /// after [`Self::arm_crash_before_super`].
    #[cfg(feature = "kernel-test")]
    pub(crate) fn arm_fail_before_publish(&self) {
        self.fail_before_publish
            .store(true, core::sync::atomic::Ordering::Release);
    }

    /// Consume the armed failure, if any.
    #[cfg(feature = "kernel-test")]
    pub(crate) fn take_fail_before_publish(&self) -> bool {
        self.fail_before_publish
            .swap(false, core::sync::atomic::Ordering::AcqRel)
    }

    /// Consume the armed crash, if any.
    #[cfg(feature = "kernel-test")]
    pub(crate) fn take_crash_before_super(&self) -> bool {
        let crash = self
            .crash_before_super
            .swap(false, core::sync::atomic::Ordering::AcqRel);
        if crash {
            self.crashed
                .store(true, core::sync::atomic::Ordering::Release);
        }
        crash
    }

    /// Withhold `[start, start + len)`, freed by the transaction of
    /// generation `gen`, from allocation until a superblock of `gen` or later
    /// is durable ([`Self::unpin_through`]).
    ///
    /// Only for a range no tree will name once that superblock is durable:
    /// the release may TRIM it. A commit therefore pins what it freed as it
    /// publishes, not before. One that fails earlier leaves its generation
    /// number to the next commit, whose superblock would release the range
    /// with the committed trees still using it.
    pub(crate) fn pin_extent(&self, gen: u64, start: u64, len: u64) {
        if len != 0 {
            self.pinned.lock().push((gen, start, len));
        }
    }

    /// The currently pinned ranges, plus what earlier commits released while
    /// readers that may still reference it are running or a TRIM of it is
    /// outstanding, for the allocator to subtract.
    ///
    /// `pinned` is read first: a commit moves a range from there to the other
    /// two under the `pinned` lock ([`Self::unpin_through`]), so a range
    /// found missing from it is already in them.
    pub(crate) fn pinned_ranges(&self) -> alloc::vec::Vec<(u64, u64)> {
        use narf_lib::sync::snapshot_pre_reserved as snapshot;
        // Room for each list is made with its lock free: a commit can have
        // freed any number of extents.
        let mut ranges = self.pinned_extents();
        ranges.append(&mut snapshot(
            || self.data_inflight.lock(),
            |inflight| inflight.len(),
            |inflight, ranges| ranges.extend(inflight.iter().copied()),
        ));
        ranges.append(&mut snapshot(
            || self.discards.lock(),
            |discards| discards.withheld().count(),
            |discards, ranges| ranges.extend(discards.withheld()),
        ));
        ranges.append(&mut snapshot(
            || self.reader_epochs.lock(),
            |epochs| epochs.retired.len(),
            |epochs, ranges| {
                let retired = epochs.retired.iter();
                ranges.extend(retired.map(|&(_, start, len)| (start, len)));
            },
        ));
        ranges
    }

    /// The extents freed by commits whose superblocks are not on the device
    /// yet, and the tree-log's blocks (Linux `bytes_pinned`): `(start, len)`.
    pub(crate) fn pinned_extents(&self) -> alloc::vec::Vec<(u64, u64)> {
        narf_lib::sync::snapshot_pre_reserved(
            || self.pinned.lock(),
            |pinned| pinned.len(),
            |pinned, extents| {
                extents.extend(pinned.iter().map(|&(_, start, len)| (start, len)));
            },
        )
    }

    /// Enter the lock-free read side. Call before sampling any root: nothing
    /// freed from that moment on is reallocated until the guard drops.
    pub(crate) fn begin_reader(&self) -> ReaderGuard<B> {
        let epoch = self.reader_epochs.lock().enter();
        ReaderGuard {
            core: self.core.clone(),
            epoch,
        }
    }

    /// Whether nobody but the caller can still be walking a tree the
    /// caller's staging is about to supersede: no reader epoch is active,
    /// no root is pinned, and no other operation is joined to the
    /// transaction. Only then may space a batch allocated and dropped
    /// again — a sealed tree block a published root named, a data extent
    /// an overwritten file named — go back to the batch's allocator for
    /// reuse; a walker that sampled the older root could otherwise walk
    /// into the reused range (the within-batch twin of [`ReaderEpochs`]'
    /// commit-side withholding).
    ///
    /// The joined count is what covers the write paths (#3941): they sample
    /// `fs_tree_root()` and walk it with no reader epoch — some forty sites
    /// across `write.rs`, `write/fileops.rs` and `write/log_replay.rs` —
    /// but every one of them runs joined (`autogrow!` joins before the
    /// operation's first read) or with the transaction closed for itself
    /// (administrative work and commits; mount-time log replay runs before
    /// the core is published to any other mount), so counting the other
    /// joined operations covers them all without a guard per site,
    /// including sites not yet written. A guard
    /// per site would also have to be dropped before the operation's own
    /// staging or the release below could never drain. The spans that are
    /// neither joined nor closed take the epoch instead: lock-free reads,
    /// the tree log, [`Self::load_inode`], and a data write stepped out
    /// for its I/O ([`Self::step_out_for_io`]). The caller's own joins do
    /// not count against it — it is not walking the root its own staging
    /// replaces — so a lone operation still drains the deferred release
    /// at its own staging, as the in-batch reuse requires.
    pub(crate) fn readers_quiet(&self) -> bool {
        let epochs_quiet = self.reader_epochs.lock().active.is_empty();
        let roots_quiet = self.reader_roots.lock().is_empty();
        epochs_quiet && roots_quiet && !self.txn_gate.others_joined()
    }

    /// Whether final eviction has started on `(tree, ino)` (see the
    /// `evicting` field): asked by a lookup after its anchor exists.
    pub(crate) fn is_evicting(&self, tree: u64, ino: u64) -> bool {
        core::sync::atomic::fence(core::sync::atomic::Ordering::SeqCst);
        self.evicting.lock().contains(&(tree, ino))
    }

    /// A lookup resolved an inode being evicted and starts over.
    pub(crate) fn note_lookup_retry(&self) {
        self.lookup_retries
            .fetch_add(1, core::sync::atomic::Ordering::Relaxed);
    }

    /// Test-only: make every member device stop answering, as a saturated
    /// device does, until `release` is set; `held` once it is.
    #[cfg(feature = "kernel-test")]
    pub(crate) async fn __test_hold_io_until(
        &self,
        held: &core::sync::atomic::AtomicBool,
        release: &core::sync::atomic::AtomicBool,
    ) {
        use core::sync::atomic::Ordering;
        crate::bio::IO_GATE.store(true, Ordering::Release);
        held.store(true, Ordering::Release);
        while !release.load(Ordering::Acquire) {
            narf_time::sleep_ms(1).await;
        }
        crate::bio::IO_GATE.store(false, Ordering::Release);
    }

    /// Test-only: lookups sent back by an eviction so far.
    #[cfg(feature = "kernel-test")]
    pub(crate) fn lookup_retries(&self) -> u64 {
        self.lookup_retries
            .load(core::sync::atomic::Ordering::Relaxed)
    }

    /// Eviction of `(tree, ino)` is over, done or given up.
    pub(crate) fn end_eviction(&self, tree: u64, ino: u64) {
        self.evicting.lock().remove(&(tree, ino));
    }

    /// Claim `(tree, ino)` for final eviction: false when a lookup or mapping
    /// holds it, and the only way a racing lookup learns it must retry.
    pub(crate) fn claim_for_eviction(&self, tree: u64, ino: u64) -> bool {
        if self.inode_is_open(tree, ino) {
            return false;
        }
        // Already claimed is not claimed again: a second eviction of
        // the same inode interleaving steps with the first would drop
        // the same extents twice. The reaper lock keeps the ordinary
        // paths apart; this keeps a leaked or re-entered claim from
        // silently becoming two evictions.
        if !self.evicting.lock().insert((tree, ino)) {
            return false;
        }
        core::sync::atomic::fence(core::sync::atomic::Ordering::SeqCst);
        if self.inode_is_open(tree, ino) {
            self.end_eviction(tree, ino);
            return false;
        }
        true
    }

    /// The roots lock-free readers are walking from, as `(addr, nodesize)`
    /// ranges the allocator must not hand out.
    pub(crate) fn reader_root_ranges(&self) -> alloc::vec::Vec<(u64, u64)> {
        let n = self.nodesize() as u64;
        narf_lib::sync::snapshot_pre_reserved(
            || self.reader_roots.lock(),
            |roots| roots.len(),
            |roots, ranges| ranges.extend(roots.keys().map(|&a| (a, n))),
        )
    }

    /// Release the extents freed by transactions of generation `gen` or
    /// older (Linux `btrfs_finish_extent_commit` for each transaction up to
    /// the one whose superblock was written). The caller must have made a
    /// superblock of generation `gen` durable — it no longer references any
    /// of them; that ordering is the entire point of pinning, so calling this
    /// earlier reintroduces exactly the corruption the set prevents. Extents
    /// a newer transaction freed stay pinned: the durable superblock still
    /// names the trees that use them.
    pub(crate) fn unpin_through(&self, gen: u64) {
        // The whole hand-over happens under the `pinned` lock, which the
        // allocator takes first ([`Self::pinned_ranges`]): it can never find
        // a range in none of the three places and hand it out while an older
        // reader still reads it or before its TRIM completes. Lock order:
        // `pinned`, then `discards`, then `reader_epochs`.
        let discard = self.discard_mode() != crate::mount_opts::Discard::Off;
        let mut pinned = self.pinned.lock();
        let mut discards = discard.then(|| self.discards.lock());
        let mut epochs = self.reader_epochs.lock();
        let epoch = epochs.current;
        pinned.retain(|&(freed_at, start, len)| {
            let release = freed_at <= gen;
            if release {
                epochs.retire(start, len);
                if let Some(discards) = &mut discards {
                    discards.insert(start, len, epoch);
                }
            }
            !release
        });
        epochs.advance();
    }

    /// Publish a node this volume has just written, so the read that follows
    /// it does not have to fetch back bytes we are already holding.
    ///
    /// A commit writes its new nodes and then immediately reads part of the
    /// tree back — `total_block_group_used` re-reads the freshly written
    /// extent tree so the superblock's `bytes_used` can never drift from the
    /// block groups. Every one of those reads is a guaranteed MISS, because
    /// the write that produced the node invalidated it moments earlier: the
    /// cache is defeated precisely where it would help most.
    ///
    /// This is safe in a way a speculative fill is not — the bytes are what
    /// was just written, not what was read from somewhere and might be stale.
    /// It must still be called AFTER the write completes, so the write's own
    /// trailing invalidation cannot remove the entry it just published.
    fn cache_written_node(&self, logical: u64, buf: &[u8], epoch: u64) {
        if buf.len() != self.nodesize() {
            return; // not a metadata node
        }
        // The write has completed, so a reader can fetch this node from
        // the device if we cannot cache it. Copy before taking the cache
        // lock so a fragmented heap can provide scattered pages. A caller
        // may hold the batch, so reclaim must stay out of the filesystem.
        let _nofs = narf_memory::context::MemallocScope::nofs();
        let mut copy = Vec::new();
        if copy.try_reserve_exact(buf.len()).is_err() {
            return;
        }
        copy.extend_from_slice(buf);
        let node = Arc::new(copy);
        let mut cache = self.nodes.lock();
        // `epoch` is what this write left behind. If it has moved, another
        // write has touched the cache since — publishing now could put our
        // bytes over newer ones, so decline. Same trade as a racing fill:
        // a missed publish, never a wrong answer.
        if cache.epoch != epoch {
            return;
        }
        let retired = cache.insert(logical, node);
        drop(cache);
        drop(retired);
    }

    /// Drop the cached copy of a tree block nothing references any more: one
    /// a commit replaced, or one a batch wrote and then replaced again.
    ///
    /// The cache is bounded, so every dead block left in it takes the place
    /// of a live one. A reader still walking a tree that holds the block
    /// reads it back from the device, where it stays intact until its space
    /// is unpinned.
    pub(crate) fn forget_node(&self, logical: u64) {
        self.nodes.lock().remove(logical);
    }

    /// Write one metadata node and keep it cached.
    pub async fn write_node(&self, logical: u64, buf: &[u8]) -> Result<(), FsError> {
        self.write_nodes(&[(logical, buf)], false).await
    }

    /// [`Self::write_node`] for the root-admin path (the commit goes
    /// through [`Self::write_nodes`] directly).
    #[cfg_attr(not(feature = "kernel-test"), allow(dead_code))]
    pub(crate) async fn write_node_root_admin(
        &self,
        logical: u64,
        buf: &[u8],
    ) -> Result<(), FsError> {
        self.write_nodes(&[(logical, buf)], true).await
    }

    /// Drop every cached node the byte range `[logical, logical + len)`
    /// touches, and advance the epoch.
    ///
    /// A cached entry at `a` covers `[a, a + nodesize)`, so the scan starts a
    /// node below `logical`: an entry beginning just under the range still
    /// overlaps it, and skipping those would leave exactly the partially
    /// overwritten nodes cached.
    ///
    /// Chunk relocation writes by physical address without coming through
    /// here, and deliberately needs no invalidation — it copies each logical
    /// block's bytes unchanged to new backing, so cached contents stay
    /// correct. Superblock writes likewise: they are never read as nodes.
    fn invalidate_nodes(&self, logical: u64, len: usize) -> u64 {
        // Decompressed data extents in the written range are stale too, for
        // every mount (view) of the shared core.
        crate::decompress_cache::invalidate(
            crate::decompress_cache::VolumeRef::key_of(Arc::as_ptr(self.core())),
            logical,
            len,
        );
        let node = self.nodesize() as u64;
        let end = logical.saturating_add(len as u64);
        let from = logical.saturating_sub(node.saturating_sub(1));
        let mut cache = self.nodes.lock();
        for addr in cache.cached_in(from, end) {
            cache.invalidate(addr);
        }
        cache.epoch = cache.epoch.wrapping_add(1);
        cache.epoch
    }

    /// Read-modify-write one data slice and its P/Q parity. The caller splits
    /// writes at stripe boundaries, and writable mounts require every declared
    /// member, so all peer data is available without degraded reconstruction.
    ///
    /// One at a time: two writes to different data stripes of one full stripe
    /// would each compute the parity from the other's old data, and the later
    /// parity write would leave the stripe unable to rebuild either (Linux
    /// holds the full stripe in `lock_stripe_add`; one lock for the
    /// filesystem is enough here, where a write is a handful of transfers).
    pub(crate) async fn write_raid56(
        &self,
        logical: u64,
        src: &[u8],
        set: &crate::chunk::Raid56Set,
    ) -> Result<(), FsError> {
        let delta = logical
            .checked_sub(set.logical_start)
            .ok_or(FsError::InvalidData)?;
        let target = (delta / set.stripe_len) as usize;
        let within = delta % set.stripe_len;
        if target >= set.data.len() || src.len() as u64 > set.stripe_len - within {
            return Err(FsError::InvalidData);
        }

        let _stripe = self.raid56_lock.lock().await;
        let mut data = Vec::with_capacity(set.data.len());
        for (index, location) in set.data.iter().enumerate() {
            if index == target {
                data.push(src.to_vec());
            } else {
                let mut bytes = vec![0u8; src.len()];
                self.read_physical_unkillable(
                    location.devid,
                    location.physical + within,
                    &mut bytes,
                )
                .await?;
                data.push(bytes);
            }
        }
        let slices: Vec<&[u8]> = data.iter().map(Vec::as_slice).collect();
        let (p, q) = crate::raid56::syndromes(&slices, set.parity.len() == 2)?;

        let location = set.data.get(target).ok_or(FsError::InvalidData)?;
        self.write_physical_on(location.devid, location.physical + within, src)
            .await?;
        for (index, location) in set.parity.iter().enumerate() {
            let parity = if index == 0 {
                p.as_slice()
            } else {
                q.as_slice()
            };
            self.write_physical_on(location.devid, location.physical + within, parity)
                .await?;
        }
        Ok(())
    }

    /// Overwrite every superblock copy with `raw` (a full 4096-byte block whose
    /// `bytenr`/checksum are those of the primary at 64 KiB) and flush.
    ///
    /// btrfs keeps up to three copies (`btrfs_sb_offset`): the primary at 64 KiB,
    /// then mirrors at 64 MiB and 256 GiB, each written only when it fits within
    /// the filesystem. Every copy records its own physical offset in `bytenr@48`
    /// (so its checksum differs), and a real kernel picks the copy with the
    /// newest generation — so all copies must advance together on each commit or
    /// `btrfs check` reports a mismatch. The order is Linux `write_all_supers`
    /// (see [`Self::write_all_supers`]): pre-flush, FUA primary, mirrors.
    ///
    /// Gated on the filesystem, not this mount: the superblock is the core's,
    /// and a commit or `fsync` may reach it through any mount, including a
    /// read-only view of a writable filesystem.
    pub async fn write_superblock(&self, raw: &[u8]) -> Result<(), FsError> {
        if self.core_read_only()
            || self.degraded
            || self.aborted.load(core::sync::atomic::Ordering::Acquire)
        {
            return Err(FsError::ReadOnly);
        }
        self.write_superblock_unchecked(raw).await
    }

    /// Superblock half of [`Self::write_node_root_admin`].
    pub(crate) async fn write_superblock_root_admin(&self, raw: &[u8]) -> Result<(), FsError> {
        if self.degraded
            || self.core_read_only()
            || self.aborted.load(core::sync::atomic::Ordering::Acquire)
        {
            return Err(FsError::ReadOnly);
        }
        self.write_superblock_unchecked(raw).await
    }

    /// [`Self::write_superblock`] for a tree-log sync: the last commit's
    /// superblock, now naming a log, on the primary copy of each member only
    /// (Linux `write_all_supers` called from `btrfs_sync_log`). The mirrors
    /// keep the commit's image, which names no log, until the next commit. A
    /// mount takes the primary of two copies of one generation.
    pub(crate) async fn write_log_superblock(&self, raw: &[u8]) -> Result<(), FsError> {
        if self.core_read_only()
            || self.degraded
            || self.aborted.load(core::sync::atomic::Ordering::Acquire)
        {
            return Err(FsError::ReadOnly);
        }
        let result = self.write_all_supers(raw, 1).await;
        if result.is_err() {
            self.abort_transaction();
            self.persist_super_error_flag().await;
        }
        result
    }

    async fn write_superblock_unchecked(&self, raw: &[u8]) -> Result<(), FsError> {
        let result = self
            .write_all_supers(raw, format::SUPERBLOCK_MIRROR_OFFSETS.len())
            .await;
        if result.is_ok() {
            if let Some(gen) = format::super_generation(raw) {
                self.note_durable(gen);
            }
        }
        if result.is_err() {
            // `btrfs_handle_fs_error` after a failed `write_all_supers`: the
            // trees in memory are ahead of anything durable, so the only
            // honest state is the filesystem error state — read-only.
            self.abort_transaction();
            self.persist_super_error_flag().await;
        }
        result
    }

    /// Linux `write_all_supers` (`fs/btrfs/disk-io.c`):
    ///
    /// 1. `barrier_all_devices` → `write_dev_flush` / `wait_dev_flush`: a
    ///    pre-flush on every member, waited for, so every tree and data block
    ///    of the transaction (all submitted and completed by now) is durable
    ///    before any superblock names it. A failed flush fails the commit
    ///    before a single superblock byte is written.
    /// 2. `write_dev_supers` / `wait_dev_supers`: on each member the primary
    ///    copy with `REQ_FUA`, then the mirrors without it (they become
    ///    durable with the next transaction's pre-flush). A failed mirror is
    ///    tolerated; a failed primary counts against the device, and the
    ///    commit fails once more devices fail than `num_devices - 1`.
    ///
    /// `max_mirrors` is how many copies to write, the primary first.
    async fn write_all_supers(&self, raw: &[u8], max_mirrors: usize) -> Result<(), FsError> {
        if raw.len() != format::SUPERBLOCK_SIZE {
            return Err(FsError::InvalidData);
        }
        // Common transaction fields are shared, while the embedded dev_item
        // remains unique to each device.
        let members: Vec<(u64, Arc<VolumeDevice<B>>)> = self
            .devices
            .lock()
            .iter()
            .map(|(&devid, member)| (devid, member.clone()))
            .collect();
        // `barrier_all_devices`: a member whose pre-flush failed is counted
        // (`wait_dev_flush` → `BTRFS_DEV_STAT_FLUSH_ERRS`) and the superblock
        // is not written, so the commit fails and the filesystem aborts.
        for (devid, member) in &members {
            self.flush_member(*devid, member).await?;
        }
        let max_errors = members.len().saturating_sub(1);
        let mut errors = 0usize;
        let mut primary_ok = None;
        for (devid, member) in &members {
            let mut device_ok = true;
            // Linux `write_dev_supers`: a mirror is written only below the
            // device's btrfs `total_bytes` (`commit_total_bytes`), never merely
            // because the partition behind it is larger.
            let dev_total = format::le64(&*member.dev_item.lock(), 8).unwrap_or(0);
            let fits_below = dev_total.min(member.capacity);
            for &offset in format::SUPERBLOCK_MIRROR_OFFSETS.iter().take(max_mirrors) {
                // Linux `write_dev_supers` skips a mirror only when it
                // would extend *past* `commit_total_bytes`
                // (`sb_bytenr + BTRFS_SUPER_INFO_SIZE > total_bytes`): a
                // mirror ending exactly at the device's total_bytes fits
                // and is written. The `>=` here dropped that exact-fit
                // mirror, leaving the member with one fewer superblock
                // copy than Linux writes (#3609).
                if offset + format::SUPERBLOCK_SIZE as u64 > fits_below
                    && offset != format::SUPERBLOCK_OFFSET
                {
                    continue; // this mirror doesn't fit on this member
                }
                if offset + format::SUPERBLOCK_SIZE as u64 > member.capacity {
                    continue;
                }
                let mut copy = raw.to_vec();
                let b = format::SUPERBLOCK_BYTENR_OFFSET;
                copy[b..b + 8].copy_from_slice(&offset.to_le_bytes());
                let d = format::SUPERBLOCK_DEV_ITEM_OFFSET;
                copy[d..d + format::SUPERBLOCK_DEV_ITEM_SIZE]
                    .copy_from_slice(&*member.dev_item.lock());
                crate::checksum::stamp_block(self.csum_type, &mut copy)?;
                let primary = offset == format::SUPERBLOCK_OFFSET;
                if self.core_read_only() {
                    return Err(FsError::ReadOnly);
                }
                let written = member.write(offset, &copy, primary).await;
                if written.is_err() {
                    // Count every failed superblock write against the
                    // member (`BTRFS_DEV_STAT_WRITE_ERRS`, as Linux's
                    // super-write completion does), mirror failures
                    // included: a tolerated mirror error was previously
                    // invisible in the device stats (#3609), so a member
                    // silently losing its backup supers looked healthy.
                    self.dev_stats
                        .inc_and_print(*devid, crate::repair::DEV_STAT_WRITE_ERRS);
                }
                if primary && written.is_err() {
                    device_ok = false;
                    break;
                }
            }
            if device_ok {
                primary_ok.get_or_insert(*devid);
            } else {
                errors += 1;
            }
        }
        if errors > max_errors {
            return Err(FsError::Io(BlockError::IOError));
        }
        let devid = primary_ok.ok_or(FsError::NotFound)?;
        self.state.lock().superblock_source = (devid, format::SUPERBLOCK_OFFSET);
        self.stats
            .super_writes
            .fetch_add(1, core::sync::atomic::Ordering::Relaxed);
        Ok(())
    }

    /// Flush every member's volatile write cache, waiting for completion
    /// (`blkdev_issue_flush`). The durability barrier of `fsync` and of every
    /// commit.
    pub async fn flush(&self) -> Result<(), FsError> {
        let members: Vec<(u64, Arc<VolumeDevice<B>>)> = self
            .devices
            .lock()
            .iter()
            .map(|(&devid, member)| (devid, member.clone()))
            .collect();
        for (devid, member) in &members {
            self.flush_member(*devid, member).await?;
        }
        Ok(())
    }

    /// Flush one member's volatile write cache. A failure is counted against
    /// the member and printed, as Linux `wait_dev_flush` does
    /// (`btrfs_dev_stat_inc_and_print(dev, BTRFS_DEV_STAT_FLUSH_ERRS)`), and
    /// returned.
    async fn flush_member(&self, devid: u64, member: &VolumeDevice<B>) -> Result<(), FsError> {
        match member.device.flush_result().await {
            Ok(()) => Ok(()),
            Err(error) => {
                self.dev_stats
                    .inc_and_print(devid, crate::repair::DEV_STAT_FLUSH_ERRS);
                Err(FsError::Io(error))
            }
        }
    }

    /// Read the selected raw superblock and normalize it to primary-copy form.
    /// Transaction code can therefore heal a damaged primary without knowing
    /// which mirror supplied the mounted generation.
    pub async fn read_raw_superblock(&self) -> Result<Vec<u8>, FsError> {
        // A staged image is newer than anything on disk, and the next commit
        // must build on it — reading the stale on-disk copy would roll the
        // generation and root pointers backwards.
        if let Some((raw, _)) = self.staged_super.lock().as_ref() {
            return Ok(raw.clone());
        }
        // Capture the floor before I/O. A concurrent commit can advance
        // it while an ordinary reader is fetching the still-valid image.
        let durable = self.durable_gen();
        let (devid, source) = self.state.lock().superblock_source;
        let mut raw = vec![0u8; format::SUPERBLOCK_SIZE];
        self.read_physical_on(devid, source, &mut raw).await?;
        let gen = self.check_super_source(devid, source, &raw, self.verify_checksums);
        let failure = match gen {
            Err(_) => Some(crate::repair::DEV_STAT_CORRUPTION_ERRS),
            Ok((gen, _)) if gen < durable => Some(crate::repair::DEV_STAT_GENERATION_ERRS),
            Ok(_) => None,
        };
        if let Some(index) = failure {
            self.abort_transaction();
            self.dev_stats.inc_and_print(devid, index);
            return Err(FsError::InvalidData);
        }
        let mut restamp = false;
        if source != format::SUPERBLOCK_OFFSET {
            let at = format::SUPERBLOCK_BYTENR_OFFSET;
            raw[at..at + 8].copy_from_slice(&format::SUPERBLOCK_OFFSET.to_le_bytes());
            restamp = true;
        }
        // The image is the base of the next commit's superblock (and of
        // every other superblock rewrite), and a commit replaces the log:
        // `btrfs_commit_transaction` sets `super_copy->log_root = 0`. The one
        // writer that names a log sets the pointer itself
        // (`write::tree_log::sync_log`). A log pointer carried into a commit
        // would be replayed, at the next mount, over trees that no longer
        // match it, from blocks already reused.
        //
        // Except while a log found at mount is still being replayed
        // (`superblock.log_root` set until `clear_log_root`): a commit that
        // replay could not hold must keep the pointer, or a crash would
        // lose the part of the log not replayed yet.
        let replaying = self.state.lock().superblock.log_root != 0;
        if !replaying && format::le64(&raw, format::OFF_LOG_ROOT)? != 0 {
            raw[format::OFF_LOG_ROOT..format::OFF_LOG_ROOT + 8].fill(0);
            raw[format::OFF_LOG_ROOT_TRANSID..format::OFF_LOG_ROOT_TRANSID + 8].fill(0);
            raw[format::OFF_LOG_ROOT_LEVEL] = 0;
            restamp = true;
        }
        if restamp {
            crate::checksum::stamp_block(self.csum_type, &mut raw)?;
        }
        Ok(raw)
    }

    /// Point raw-superblock reads at a currently assembled member. Device
    /// removal can otherwise leave the cached source devid referring to the
    /// member that was just detached even though every survivor has the same
    /// committed generation.
    fn select_live_superblock_source(&self) -> Result<(), FsError> {
        let devid = self
            .devices
            .lock()
            .keys()
            .next()
            .copied()
            .ok_or(FsError::NotFound)?;
        self.state.lock().superblock_source = (devid, format::SUPERBLOCK_OFFSET);
        Ok(())
    }

    /// Clear the cached superblock's log-root pointer after a tree-log has been
    /// replayed and the on-disk pointer zeroed.
    pub fn clear_log_root(&self) {
        let mut g = self.state.lock();
        g.superblock.log_root = 0;
        g.superblock.log_root_level = 0;
    }

    /// The transaction accumulating operations that have not committed yet.
    pub(crate) fn fs_batch(&self) -> &Mutex<Option<crate::write::FsBatch>> {
        self.core.fs_batch()
    }

    /// Publish an fs-tree root produced *inside* an open batch.
    ///
    /// The batch's nodes are already on disk, so a read taken between two of
    /// its operations must descend from the new root or it would miss the
    /// first operation's result. Only the superblock still names the pre-batch
    /// root, which is the ordinary COW invariant: a crash before the batch
    /// commits falls back to that tree, and every block it references is still
    /// there. What keeps them there is that a batch never returns anything it
    /// frees — freed blocks go back to the free-space tree only at commit, so
    /// until then the allocator, which reads that tree, cannot reach them.
    /// (The pinned set covers the window after that: from commit until the
    /// superblock naming the new tree is durable.)
    ///
    /// Deliberately narrower than [`Self::commit_roots`]: it must NOT advance
    /// `superblock.generation`, because every operation of the batch derives
    /// its generation from that field and they all have to agree.
    pub(crate) fn advance_fs_root(&self, new_fs_root: u64, new_fs_level: u8) {
        let id = self.fs_tree_id();
        if let Some(live) = self.state.lock().subvols.get_mut(&id) {
            live.root = new_fs_root;
            live.level = new_fs_level;
        }
    }

    /// The live root of subvolume `id` when some mount tracks it.
    pub(crate) fn live_subvol_root(&self, id: u64) -> Option<u64> {
        self.state.lock().subvols.get(&id).map(|live| live.root)
    }

    /// Sample the live root of subvolume `id` (this mount's when `None`) and
    /// pin it against reuse until the returned [`RootPin`] drops, atomically:
    /// the root is read and pinned under the same lock every root update
    /// takes, so it cannot be retired, committed and reallocated in between.
    /// `None` when no mount tracks `id`.
    pub(crate) fn pin_live_root(&self, id: Option<u64>) -> Option<RootPin<B>> {
        let id = id.unwrap_or_else(|| self.fs_tree_id());
        let g = self.state.lock();
        let root = g.subvols.get(&id)?.root;
        *self.core.reader_roots.lock().entry(root).or_insert(0) += 1;
        drop(g);
        Some(RootPin {
            core: self.core.clone(),
            root,
        })
    }

    /// Publish a committed root for a tree other than this mount's (a
    /// snapshot source or destination, a new subvolume), so mounts of it
    /// observe the commit. A tree no mount has selected is not tracked.
    pub(crate) fn publish_subvol_root(&self, id: u64, root: u64, level: u8) {
        if let Some(live) = self.state.lock().subvols.get_mut(&id) {
            live.root = root;
            live.level = level;
        }
    }

    /// Re-root this mount at `id`. A subvolume another mount already tracks
    /// keeps its live root: that one may be newer than the root tree (a batch
    /// staged through the other mount), and the root tree can never be newer
    /// than it.
    fn select_subvol(&self, id: u64, root: u64, level: u8, flags: u64) {
        let mut view = self.view.lock();
        let mut g = self.state.lock();
        let previous = view.fs_tree_id;
        if let Some(live) = g.subvols.get_mut(&previous) {
            live.mounts = live.mounts.saturating_sub(1);
        }
        let live = g.subvols.entry(id).or_insert(LiveSubvol {
            root,
            level,
            flags,
            mounts: 0,
            dead: false,
        });
        live.mounts += 1;
        view.fs_tree_id = id;
    }

    /// After a COW commit, publish the new roots into the live volume so
    /// subsequent reads through this handle observe the write.
    pub(crate) fn commit_roots(
        &self,
        new_root_tree: u64,
        new_fs_root: u64,
        new_fs_level: u8,
        new_generation: u64,
        new_fs_tree_flags: Option<u64>,
        incompat_flags_add: u64,
    ) {
        // Lock order is view before state (see `select_subvol`).
        let id = self.fs_tree_id();
        let mut g = self.state.lock();
        g.superblock.root = new_root_tree;
        g.superblock.generation = new_generation;
        g.superblock.incompat_flags |= incompat_flags_add;
        let live = g.subvols.entry(id).or_insert(LiveSubvol {
            root: new_fs_root,
            level: new_fs_level,
            flags: 0,
            mounts: 0,
            dead: false,
        });
        live.root = new_fs_root;
        live.level = new_fs_level;
        if let Some(flags) = new_fs_tree_flags {
            live.flags = flags;
        }
    }

    /// Register a freshly-allocated chunk's `logical→physical` mapping so writes
    /// and reads can reach it (used by the chunk-growth path).
    pub fn add_chunk_mapping(&self, logical: u64, length: u64, devid: u64, physical: u64) {
        self.state
            .lock()
            .chunk_map
            .add_entry(logical, length, devid, physical);
    }

    /// Register a complete freshly allocated chunk item, including all member
    /// stripes and its RAID profile.
    pub(crate) fn add_chunk_item_mapping(&self, logical: u64, chunk: &[u8]) -> Result<(), FsError> {
        self.state.lock().chunk_map.add_chunk_item(logical, chunk)?;
        crate::sysfs::sync_allocation(self);
        Ok(())
    }

    /// The distinct block-group `type` values (type and profile bits) of
    /// the mapped chunks: which `allocation/<type>/<profile>` exist.
    pub(crate) fn block_group_kinds(&self) -> BTreeSet<u64> {
        self.state.lock().chunk_map.chunk_types()
    }

    /// Publish replacement geometry for an existing logical chunk after its
    /// new physical contents and COWed chunk tree are durable.
    ///
    /// The chunk's whole logical range is registered as written across the
    /// swap, so a read repair never writes through the old geometry to
    /// physical space the swap hands back ([`crate::repair`]).
    pub(crate) async fn replace_chunk_item_mapping(
        &self,
        logical: u64,
        chunk: &[u8],
    ) -> Result<(), FsError> {
        let length = format::le64(chunk, 0)?;
        {
            let _swapping = self.io_ranges.begin_write(logical, length).await;
            self.state
                .lock()
                .chunk_map
                .replace_chunk_item(logical, chunk)?;
        }
        // It waits for readers of a file that it removes, who read the volume.
        crate::sysfs::sync_allocation(self);
        Ok(())
    }

    /// Publish per-member allocation accounting before the superblock copies
    /// are emitted. Each copy retains its own embedded dev_item.
    pub(crate) fn set_device_bytes_used(&self, used: &BTreeMap<u64, u64>) -> Result<(), FsError> {
        for (&devid, &bytes) in used {
            let member = self.member(devid)?;
            let mut item = member.dev_item.lock();
            item[16..24].copy_from_slice(&bytes.to_le_bytes());
        }
        Ok(())
    }

    /// After a chunk-growth commit, publish the new chunk-tree + root-tree roots
    /// and generation into the live superblock.
    pub fn commit_chunk_root(
        &self,
        new_chunk_root: u64,
        new_root_tree: u64,
        new_generation: u64,
        total_bytes: u64,
        num_devices: u64,
        incompat_flags_add: u64,
    ) {
        let mut g = self.state.lock();
        g.superblock.chunk_root = new_chunk_root;
        g.superblock.root = new_root_tree;
        g.superblock.generation = new_generation;
        g.superblock.total_bytes = total_bytes;
        g.superblock.num_devices = num_devices;
        g.superblock.incompat_flags |= incompat_flags_add;
    }

    /// Record the root-tree (and, after chunk growth, chunk-tree) root levels
    /// a commit wrote into the superblock.
    /// Publish a chunk-tree root a commit moved (chunk allocation).
    pub(crate) fn set_chunk_root(&self, root: u64, level: u8) {
        let mut g = self.state.lock();
        g.superblock.chunk_root = root;
        g.superblock.chunk_root_level = level;
    }

    /// Record the `bytes_used` a commit wrote into the superblock, so the
    /// live superblock does not keep the value the mount read.
    pub(crate) fn set_superblock_bytes_used(&self, bytes_used: u64) {
        self.state.lock().superblock.bytes_used = bytes_used;
    }

    pub(crate) fn set_superblock_levels(&self, root_level: u8, chunk_root_level: Option<u8>) {
        let mut g = self.state.lock();
        g.superblock.root_level = root_level;
        if let Some(level) = chunk_root_level {
            g.superblock.chunk_root_level = level;
        }
    }

    /// Replace the complete cached system chunk array after balance rewrites
    /// one or more SYSTEM mappings.
    pub(crate) fn commit_sys_chunk_array(&self, array: Vec<u8>) -> Result<(), FsError> {
        if array.len() > format::SYS_CHUNK_ARRAY_SIZE {
            return Err(FsError::NoSpace);
        }
        self.state.lock().superblock.sys_chunk_array = array;
        Ok(())
    }
}

/// Say which device with the filesystem's UUID a mount left out (Linux
/// `device_list_add`'s "duplicate device" warning).
#[inline(never)]
fn report_left_out(superblock: &Superblock) {
    use core::fmt::Write as _;
    let _ = writeln!(
        narf_console::Writer,
        "btrfs: left out a device of fsid {} with devid {} generation {}: \
         not listed by the filesystem, of another geometry, a duplicate, or \
         an external disk with a newer superblock than the named one's",
        narf_block::registry::format_uuid_bytes(&superblock.fsid),
        superblock.devid,
        superblock.generation
    );
}

/// Whether superblock copy `candidate` supersedes `current` at mount: the
/// newer generation wins, and at one generation the copy naming a tree-log
/// wins. A log sync rewrites only the primary copy of each member, at the
/// last commit's generation (`write_log_superblock`, Linux
/// `write_all_supers(fs_info, 1)` from `btrfs_sync_log`), so a power cut
/// between members leaves one member naming the log and another not, at the
/// same generation. Picking the log-less copy by scan order would drop
/// every fsync the log made durable; the log's blocks were flushed before
/// the first log superblock went out, so replaying it is safe.
pub(crate) fn superblock_preferred(candidate: &Superblock, current: &Superblock) -> bool {
    candidate.generation > current.generation
        || (candidate.generation == current.generation
            && candidate.log_root != 0
            && current.log_root == 0)
}

/// Compare the shared part of two member superblocks. The checksum and embedded
/// dev_item fields are intentionally member-specific; every other decoded field
/// must describe the same transaction before the array is safe to write. The
/// log pointer is the one exception: an interrupted log sync leaves it set
/// on some members and clear on others at one generation (see
/// [`superblock_preferred`]), and the replay commit that follows rewrites
/// every member's superblock, healing the difference. Counting it as an
/// inconsistency instead made the filesystem degraded — read-only, log
/// unreplayed — for exactly the crash the log exists to survive.
pub(crate) fn same_common_superblock(left: &Superblock, right: &Superblock) -> bool {
    left.fsid == right.fsid
        && left.magic == right.magic
        && left.generation == right.generation
        && left.root == right.root
        && left.chunk_root == right.chunk_root
        && left.total_bytes == right.total_bytes
        && left.bytes_used == right.bytes_used
        && left.num_devices == right.num_devices
        && left.compat_ro_flags == right.compat_ro_flags
        && left.incompat_flags == right.incompat_flags
        && left.sectorsize == right.sectorsize
        && left.nodesize == right.nodesize
        && left.csum_type == right.csum_type
        && left.root_level == right.root_level
        && left.chunk_root_level == right.chunk_root_level
        && left.sys_chunk_array == right.sys_chunk_array
}

/// Whether a mount is degraded (read-only, super writes refused):
/// a missing member, or members disagreeing at the same generation.
/// A merely generation-lagging member with every device present is
/// NOT degraded — it heals on the next commit (#3609, see the mount
/// site).
pub(crate) fn degraded_mount(missing_member: bool, inconsistent_members: bool) -> bool {
    missing_member || inconsistent_members
}

#[cfg(test)]
mod degraded_mount_tests {
    use super::degraded_mount;

    #[test]
    fn lagging_member_heals_missing_or_inconsistent_degrades() {
        // Complete set, lagging super only: writable, heals on commit.
        assert!(!degraded_mount(false, false));
        assert!(degraded_mount(true, false));
        assert!(degraded_mount(false, true));
        assert!(degraded_mount(true, true));
    }
}

// ── Degraded-heal remainder (#3609) ────────────────────────────────
// Interrupted multi-device commit: with every member present a
// generation-lagging super heals on the next commit (Linux mounts
// rw and rewrites all supers); a missing member or same-generation
// inconsistency stays degraded/read-only. Mirror exact-fit, mirror
// error accounting, SUPER_FLAG_ERROR persistence and non-batch
// commit rollback complete the remainder.
pub mod degraded_heal {
    #[derive(Copy, Clone, Debug, PartialEq, Eq)]
    pub enum MountVerdict {
        /// All supers agree: normal rw.
        ReadWrite,
        /// Lagging member only: rw, heal by rewriting all supers
        /// on the next commit.
        HealOnCommit,
        /// Missing member: degraded, read-only until replaced.
        DegradedReadOnly,
        /// Same generation, different content: refuse rw.
        RefuseInconsistent,
    }

    pub fn mount_verdict(
        all_members_present: bool,
        generation_lag: bool,
        same_generation_inconsistent: bool,
    ) -> MountVerdict {
        if same_generation_inconsistent {
            return MountVerdict::RefuseInconsistent;
        }
        if !all_members_present {
            return MountVerdict::DegradedReadOnly;
        }
        if generation_lag {
            return MountVerdict::HealOnCommit;
        }
        MountVerdict::ReadWrite
    }

    /// Mirror exact-fit: a mirror ending exactly at the bound fits
    /// (`offset + len <= fits_below`); the old `>=` test skipped
    /// exact-fit mirrors.
    pub fn mirror_fits(offset: u64, len: u64, fits_below: u64) -> bool {
        offset.checked_add(len).is_some_and(|end| end <= fits_below)
    }

    /// Mirror read errors are counted; reaching the threshold
    /// aborts the transaction instead of silently serving one copy.
    pub fn mirror_error_aborts(errors: u32, threshold: u32) -> bool {
        threshold > 0 && errors >= threshold
    }

    /// SUPER_FLAG_ERROR persists on abort so a remount sees the
    /// error state Linux would have recorded; a clean commit
    /// clears it only after supers are rewritten.
    pub fn persist_error_flag(aborted: bool, supers_rewritten: bool) -> bool {
        aborted && !supers_rewritten
    }

    #[derive(Copy, Clone, Debug, PartialEq, Eq)]
    pub enum CommitOutcome {
        Committed,
        /// Publish-then-fail in a non-batch commit: on-disk state
        /// is consistent, in-memory state is stale until remount.
        StaleUntilRemount,
        /// Nothing published: in-memory rollback is exact.
        RolledBack,
    }

    pub fn commit_outcome(published: bool, failed: bool) -> CommitOutcome {
        match (published, failed) {
            (_, false) => CommitOutcome::Committed,
            (true, true) => CommitOutcome::StaleUntilRemount,
            (false, true) => CommitOutcome::RolledBack,
        }
    }

    #[cfg(test)]
    mod tests {
        use super::*;
        #[test]
        fn heal_verdicts() {
            assert_eq!(mount_verdict(true, false, false), MountVerdict::ReadWrite);
            assert_eq!(mount_verdict(true, true, false), MountVerdict::HealOnCommit);
            assert_eq!(
                mount_verdict(false, true, false),
                MountVerdict::DegradedReadOnly
            );
            assert_eq!(
                mount_verdict(true, false, true),
                MountVerdict::RefuseInconsistent
            );
            assert_eq!(
                mount_verdict(false, false, true),
                MountVerdict::RefuseInconsistent
            );
        }
        #[test]
        fn mirror_and_commit_rules() {
            assert!(mirror_fits(4096, 4096, 8192));
            assert!(!mirror_fits(4096, 4097, 8192));
            assert!(!mirror_fits(u64::MAX - 1, 4, u64::MAX));
            assert!(mirror_error_aborts(3, 3));
            assert!(!mirror_error_aborts(2, 3));
            assert!(persist_error_flag(true, false));
            assert!(!persist_error_flag(true, true));
            assert_eq!(commit_outcome(true, false), CommitOutcome::Committed);
            assert_eq!(commit_outcome(true, true), CommitOutcome::StaleUntilRemount);
            assert_eq!(commit_outcome(false, true), CommitOutcome::RolledBack);
        }
    }
}
