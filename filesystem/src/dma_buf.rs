// SPDX-License-Identifier: GPL-2.0-or-later
// SPDX-FileCopyrightText: NARF contributors
// Linux kernel credits: see LICENSES.md.

//! Generic dma-buf core: the reservation object and Linux `dma_buf_ioctl`.
//!
//! Linux keeps this in `drivers/dma-buf/` rather than in any exporter: every
//! dma-buf, whatever driver backs it, answers the same `DMA_BUF_IOCTL_*`
//! set against its `struct dma_resv`. NARF mirrors the split. An exporter
//! (the DRM PRIME files in `drivers/gpu`, or any future V4L2 `VIDIOC_EXPBUF`
//! file) owns one [`DmaBufObject`] per underlying buffer, shares it among
//! every fd and handle naming that buffer, and forwards its
//! `FileOps::ioctl_user` to [`dma_buf_ioctl`].
//!
//! sync_file fds belong to the syscall layer, which owns the fd table. The
//! core reaches them only through [`IoctlContext::sync_file_fences`] and
//! [`IoctlContext::install_sync_file`].
//!
//! An exporter that prepares the buffer for CPU access (Linux
//! `dma_buf_ops.begin_cpu_access`, such as xe's migration of a VRAM export
//! to system memory for reads) implements [`DmaBufCpuAccess`]; its file's
//! DMA_BUF_IOCTL_SYNC awaits it before the implicit-fence wait, in the
//! [`DmaDataDirection`] the SYNC flags give. Exporters without the hook
//! (the DRM PRIME exporters' `drm_gem_prime_dmabuf_ops`) use
//! [`dma_buf_ioctl`] as it is.
//!
//! An importer that can follow a moving buffer registers as a dynamic
//! attachment ([`DmaBufAttachOps`], Linux `dma_buf_dynamic_attach` with
//! `importer_ops`); the exporter calls [`DmaBufObject::invalidate_mappings`]
//! before it moves the backing store. Static importers register nothing and
//! keep the exporter's pin-on-map.
//!
//! Linux refs: `drivers/dma-buf/dma-buf.c` (`dma_buf_ioctl`,
//! `dma_buf_export_sync_file`, `dma_buf_import_sync_file`,
//! `dma_buf_set_name`, `__dma_buf_begin_cpu_access`,
//! `dma_buf_dynamic_attach`, `dma_buf_invalidate_mappings`),
//! `drivers/dma-buf/dma-resv.c`, `include/uapi/linux/dma-buf.h`.

use crate::{DrmFence, FileOps, FsError, FsFuture, InstallFdError, IoctlContext};
#[cfg(feature = "kernel-test")]
use alloc::sync::Arc;
use alloc::vec::Vec;
use narf_lib::sync::{tcb_vec_snapshot_pre_reserved, IrqSafeSpinLock};
use narf_lib::tcb_arena::TcbVec;
use narf_lib::tcb_arena::{TcbArc, TcbWeak};

/// A new dma-buf inode: `dma_buf_getfile` makes one
/// `alloc_anon_inode(dma_buf_mnt->mnt_sb)` per buffer and renumbers it from a
/// dmabuf-private 64-bit counter (`atomic64_inc_return`, from 1).
pub fn dma_buf_inode() -> crate::inode_id::InodeId {
    static NEXT: core::sync::atomic::AtomicU64 = core::sync::atomic::AtomicU64::new(1);
    crate::inode_id::InodeId {
        dev: crate::inode_id::PseudoFs::DmaBuf.dev(),
        ino: NEXT.fetch_add(1, core::sync::atomic::Ordering::Relaxed),
    }
}

/// `is_dma_buf_file`: every exporter's file has a [`dma_buf_inode`].
pub fn is_dma_buf_file(file: &dyn FileOps) -> bool {
    file.inode_attrs().dev == crate::inode_id::PseudoFs::DmaBuf.dev()
}

/// `DMA_BUF_SYNC_READ` = `(1 << 0)` (`include/uapi/linux/dma-buf.h`).
pub const DMA_BUF_SYNC_READ: u64 = 1;
/// `DMA_BUF_SYNC_WRITE` = `(2 << 0)`.
pub const DMA_BUF_SYNC_WRITE: u64 = 2;
/// `DMA_BUF_SYNC_RW`.
pub const DMA_BUF_SYNC_RW: u64 = DMA_BUF_SYNC_READ | DMA_BUF_SYNC_WRITE;
/// `DMA_BUF_SYNC_START` = `(0 << 2)`: the absence of END.
pub const DMA_BUF_SYNC_START: u64 = 0;
/// `DMA_BUF_SYNC_END` = `(1 << 2)`.
pub const DMA_BUF_SYNC_END: u64 = 4;
/// `DMA_BUF_SYNC_VALID_FLAGS_MASK`.
pub const DMA_BUF_SYNC_VALID_FLAGS_MASK: u64 = DMA_BUF_SYNC_RW | DMA_BUF_SYNC_END;
/// `DMA_BUF_NAME_LEN`, including the terminating NUL.
pub const DMA_BUF_NAME_LEN: usize = 32;

/// `_IOW('b', 0, struct dma_buf_sync)` — one `__u64 flags`.
pub const DMA_BUF_IOCTL_SYNC: u32 = 0x4008_6200;
/// `_IOW('b', 1, __u32)`.
pub const DMA_BUF_SET_NAME_A: u32 = 0x4004_6201;
/// `_IOW('b', 1, __u64)`.
pub const DMA_BUF_SET_NAME_B: u32 = 0x4008_6201;
/// `_IOWR('b', 2, struct dma_buf_export_sync_file)` — `{ __u32 flags; __s32 fd; }`.
pub const DMA_BUF_IOCTL_EXPORT_SYNC_FILE: u32 = 0xc008_6202;
/// `_IOW('b', 3, struct dma_buf_import_sync_file)` — `{ __u32 flags; __s32 fd; }`.
pub const DMA_BUF_IOCTL_IMPORT_SYNC_FILE: u32 = 0x4008_6203;

const EINVAL: i64 = 22;
const EMFILE: i64 = 24;
const ENOTTY: i64 = 25;

/// Linux `enum dma_data_direction` of a CPU access bracket, as
/// `dma_buf_ioctl` derives it from DMA_BUF_IOCTL_SYNC's direction bits.
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub enum DmaDataDirection {
    /// `DMA_BIDIRECTIONAL`: `DMA_BUF_SYNC_RW`.
    Bidirectional,
    /// `DMA_TO_DEVICE`: `DMA_BUF_SYNC_WRITE`.
    ToDevice,
    /// `DMA_FROM_DEVICE`: `DMA_BUF_SYNC_READ`.
    FromDevice,
}

impl DmaDataDirection {
    /// The direction of DMA_BUF_IOCTL_SYNC `flags`; `None` when neither
    /// direction bit is set (`dma_buf_ioctl`'s -EINVAL).
    pub fn from_sync_flags(flags: u64) -> Option<Self> {
        match flags & DMA_BUF_SYNC_RW {
            DMA_BUF_SYNC_RW => Some(Self::Bidirectional),
            DMA_BUF_SYNC_WRITE => Some(Self::ToDevice),
            DMA_BUF_SYNC_READ => Some(Self::FromDevice),
            _ => None,
        }
    }

    /// The CPU reads what the device wrote: `DMA_BIDIRECTIONAL` or
    /// `DMA_FROM_DEVICE` (`xe_dma_buf_begin_cpu_access`'s `reads`).
    pub fn cpu_reads(self) -> bool {
        matches!(self, Self::Bidirectional | Self::FromDevice)
    }

    /// The CPU writes for the device: `DMA_BIDIRECTIONAL` or
    /// `DMA_TO_DEVICE` (`__dma_buf_begin_cpu_access`'s `write`).
    pub fn cpu_writes(self) -> bool {
        matches!(self, Self::Bidirectional | Self::ToDevice)
    }
}

/// Linux `dma_buf_ops.begin_cpu_access` of an exporter that prepares its
/// buffer for CPU access. `dma_buf_begin_cpu_access` runs it first, with
/// no dma-buf lock held, and the implicit-fence wait follows only when it
/// succeeds; its error is the ioctl's. It may do GPU work (a migration), so
/// it is asynchronous: the exporter file whose `ioctl_user` answers
/// DMA_BUF_IOCTL_SYNC START awaits it. A second call after the buffer is
/// prepared must be cheap, as a parked SYNC re-executes.
pub trait DmaBufCpuAccess: Send + Sync {
    fn begin_cpu_access(&self, direction: DmaDataDirection) -> FsFuture<'_, ()>;
}

/// The kernel mapping of a dma-buf that its exporter reaches for the importer
/// ([`FileOps::dma_buf_vmap`], Linux `struct iosys_map`), until it is dropped.
/// The buffer stays usable that long: its device is awake, and where the
/// exporter moves the buffer, the writes follow it.
pub trait DmaBufVmap: Send + Sync {
    /// Store `data` at byte `offset`. The buffer's fences are the importer's
    /// to look at, as with any mapping. It runs under the importer's locks, so
    /// it must neither block nor enter an importer.
    fn write(&self, offset: u64, data: &[u8]) -> Result<(), FsError>;
}

/// Linux `enum dma_resv_usage`, in its documented total order: querying a
/// usage returns every fence whose usage is less than or equal to it. NARF
/// produces only WRITE and READ fences; KERNEL and BOOKKEEP exist so the
/// ordering reads the same as Linux.
#[derive(Clone, Copy, Debug, PartialEq, Eq, PartialOrd, Ord)]
pub enum DmaResvUsage {
    Kernel,
    Write,
    Read,
    Bookkeep,
}

/// Linux `dma_resv_usage_rw(write)`: a new write must wait for every existing
/// reader and writer (`READ`), a new read only for existing writers (`WRITE`).
pub fn dma_resv_usage_rw(write: bool) -> DmaResvUsage {
    if write {
        DmaResvUsage::Read
    } else {
        DmaResvUsage::Write
    }
}

/// Immutable fence identity, sampled before entering a driver's admission lock.
/// Linux dma_fence context/seqno do not change during the fence lifetime.
#[derive(Clone)]
pub struct DmaResvFence {
    fence: TcbArc<dyn DrmFence>,
    context: Option<u64>,
    seqno: u64,
}
impl core::fmt::Debug for DmaResvFence {
    fn fmt(&self, f: &mut core::fmt::Formatter<'_>) -> core::fmt::Result {
        f.debug_struct("DmaResvFence")
            .field("context", &self.context)
            .field("seqno", &self.seqno)
            .finish_non_exhaustive()
    }
}
impl DmaResvFence {
    pub fn new(fence: TcbArc<dyn DrmFence>) -> Self {
        Self {
            context: fence.context(),
            seqno: fence.seqno(),
            fence,
        }
    }
    fn same_context(&self, other: &Self) -> bool {
        TcbArc::ptr_eq(&self.fence, &other.fence)
            || (self.context.is_some() && self.context == other.context)
    }
}

#[derive(Clone, Debug)]
struct ReservationEntry {
    fence: DmaResvFence,
    usage: DmaResvUsage,
}
impl ReservationEntry {
    fn replaced_by(&self, fence: &DmaResvFence, usage: DmaResvUsage) -> bool {
        self.fence.same_context(fence) && self.usage >= usage && fence.seqno >= self.fence.seqno
    }
}

// Extends NARF's two-phase reservation snapshots (https://github.com/hodgesds/narf,
// filesystem/src/dma_buf.rs at 3b27c6607e, based on Linux dma-resv.c).
// A submission commonly replaces the sole writer on each buffer. Keep its
// reference inline in both the observation and the deferred drop. Only the
// shared reservation itself needs the full context and sequence metadata.
enum FenceBatch<T> {
    One(T),
    Many(Vec<T>),
}
impl<T> FenceBatch<T> {
    fn as_slice(&self) -> &[T] {
        match self {
            Self::One(entry) => core::slice::from_ref(entry),
            Self::Many(entries) => entries,
        }
    }
}

struct Observation {
    fence: TcbArc<dyn DrmFence>,
    usage: DmaResvUsage,
    done: bool,
}
impl Observation {
    fn capture(entry: &ReservationEntry) -> Self {
        Self {
            fence: entry.fence.fence.clone(),
            usage: entry.usage,
            done: false,
        }
    }
}

/// Completed observations and an addition generation from one reservation.
/// Construct outside all driver admission locks: polling foreign fences may
/// enter their driver. A completed fence remains terminal forever.
pub struct DmaResvSnapshot<'a> {
    owner: &'a DmaResv,
    generation: u64,
    entries: FenceBatch<Observation>,
}
impl core::fmt::Debug for DmaResvSnapshot<'_> {
    fn fmt(&self, f: &mut core::fmt::Formatter<'_>) -> core::fmt::Result {
        f.debug_struct("DmaResvSnapshot")
            .field("generation", &self.generation)
            .field("entries", &self.entries.as_slice().len())
            .finish_non_exhaustive()
    }
}
impl DmaResvSnapshot<'_> {
    pub fn has_fences(&self, usage: DmaResvUsage) -> bool {
        self.pending(usage).next().is_some()
    }
    /// Pending fences at the requested usage when this snapshot was sampled.
    pub fn pending(&self, usage: DmaResvUsage) -> impl Iterator<Item = &TcbArc<dyn DrmFence>> {
        self.entries
            .as_slice()
            .iter()
            .filter(move |entry| !entry.done && entry.usage <= usage)
            .map(|entry| &entry.fence)
    }
    fn completed(&self, entry: &ReservationEntry) -> bool {
        self.entries
            .as_slice()
            .iter()
            .any(|old| old.done && TcbArc::ptr_eq(&old.fence, &entry.fence.fence))
    }
    /// Check under the exporter admission lock before CPU access or an
    /// implicit GPU admission. All exporter mutation paths must share it.
    pub fn is_current(&self) -> bool {
        self.owner.generation() == self.generation
    }
}

/// Removed references, retained until after the exporter's admission lock is
/// dropped. Dropping an arbitrary fence can enter another device's driver.
#[must_use = "drop retired fences only after releasing driver admission locks"]
pub struct DmaResvRetired(FenceBatch<TcbArc<dyn DrmFence>>);
impl core::fmt::Debug for DmaResvRetired {
    fn fmt(&self, f: &mut core::fmt::Formatter<'_>) -> core::fmt::Result {
        f.debug_struct("DmaResvRetired")
            .field("count", &self.0.as_slice().len())
            .finish()
    }
}

// A VM can import buffers from several exporters. Only publishing KERNEL work
// invalidates its observation that all mapped reservations are clear.
static KERNEL_FENCE_EPOCH: core::sync::atomic::AtomicU64 = core::sync::atomic::AtomicU64::new(0);

/// [`narf_lib::sync::vec_reserve_outside_lock`] for a `TcbVec`
/// registry: replacement arena storage is allocated with no lock
/// held, then the live elements move into it under the lock.
fn tcb_reserve_outside_lock<T>(lock: &IrqSafeSpinLock<TcbVec<T>>, additional: usize) {
    for _ in 0..4 {
        let (len, capacity) = {
            let guard = lock.lock();
            (guard.len(), guard.capacity())
        };
        let want = len.saturating_add(additional);
        if capacity >= want {
            return;
        }
        let mut spare = TcbVec::new();
        if spare
            .try_reserve_exact(want.max(capacity.saturating_mul(2)).max(4))
            .is_err()
        {
            return;
        }
        let old = {
            let mut guard = lock.lock();
            if guard.capacity() >= guard.len().saturating_add(additional) {
                return;
            }
            if spare.capacity() < guard.len().saturating_add(additional) {
                continue;
            }
            // `append` moves in place; `drain` would allocate here.
            spare.append(&mut guard);
            core::mem::replace(&mut *guard, spare)
        };
        drop(old);
        return;
    }
}

/// Linux `struct dma_resv`: the implicit-sync fences attached to one buffer.
pub struct DmaResv {
    fences: IrqSafeSpinLock<TcbVec<ReservationEntry>>,
    /// Counts additions, including same-context replacements.
    generation: core::sync::atomic::AtomicU64,
}
impl core::fmt::Debug for DmaResv {
    fn fmt(&self, f: &mut core::fmt::Formatter<'_>) -> core::fmt::Result {
        f.debug_struct("DmaResv")
            .field("fences", &self.fences.lock().len())
            .finish()
    }
}
impl Default for DmaResv {
    fn default() -> Self {
        Self {
            fences: IrqSafeSpinLock::new(TcbVec::new()),
            generation: core::sync::atomic::AtomicU64::new(0),
        }
    }
}
impl DmaResv {
    pub fn new() -> Self {
        Self::default()
    }

    fn capture(&self) -> (u64, FenceBatch<Observation>) {
        // Capture the generation in the same critical section as the list.
        // An addition between unlocking and reading the generation would
        // otherwise make a stale list pass the admission check.
        let mut many = Vec::new();
        loop {
            let fences = self.fences.lock();
            let generation = self.generation.load(core::sync::atomic::Ordering::Acquire);
            if let [entry] = fences.as_slice() {
                break (generation, FenceBatch::One(Observation::capture(entry)));
            }
            let len = fences.len();
            if len > many.capacity() {
                drop(fences);
                many.reserve_exact(len);
                continue;
            }
            many.extend(fences.iter().map(Observation::capture));
            break (generation, FenceBatch::Many(many));
        }
    }

    /// Snapshot under the reservation lock, then invoke foreign callbacks
    /// only after releasing it. Identity metadata was captured at insertion.
    pub fn snapshot(&self) -> DmaResvSnapshot<'_> {
        let (generation, mut entries) = self.capture();
        let captured = match &mut entries {
            FenceBatch::One(entry) => core::slice::from_mut(entry),
            FenceBatch::Many(entries) => entries.as_mut_slice(),
        };
        for entry in captured {
            entry.done = entry.fence.is_signalled();
        }
        DmaResvSnapshot {
            owner: self,
            generation,
            entries,
        }
    }

    /// Whether work of `usage` is still pending. Unlike [`Self::snapshot`] this
    /// allocates nothing, for reclaim. No fence may be added or replaced
    /// meanwhile, as when the caller has the only reference to the buffer.
    pub fn is_busy(&self, usage: DmaResvUsage) -> bool {
        let mut at = 0;
        loop {
            // Asked without the lock: a foreign fence can enter its driver.
            let fence = {
                let fences = self.fences.lock();
                let Some(entry) = fences.get(at) else {
                    return false;
                };
                (entry.usage <= usage).then(|| entry.fence.fence.clone())
            };
            if fence.is_some_and(|fence| !fence.is_signalled()) {
                return true;
            }
            at += 1;
        }
    }

    /// Publish a batch without any fence callback or final foreign reference
    /// drop under this or the caller's admission lock. Stale snapshots may
    /// prune only their proven-terminal entries; they never remove later work.
    /// A conflict decision additionally requires Snapshot::is_current under
    /// the exporter's common admission lock before calling this operation.
    pub fn add_prepared(
        &self,
        snapshot: &DmaResvSnapshot<'_>,
        additions: &[(DmaResvFence, DmaResvUsage)],
    ) -> DmaResvRetired {
        assert!(
            core::ptr::eq(self, snapshot.owner),
            "reservation snapshot owner"
        );
        // A single replacement needs neither a spare arena slot nor a
        // retirement vector. Recheck the live slot even for a stale snapshot.
        if let (FenceBatch::One(_), [(fence, usage)]) = (&snapshot.entries, additions) {
            let mut fences = self.fences.lock();
            if let [old] = fences.as_mut_slice() {
                if snapshot.completed(old) || old.replaced_by(fence, *usage) {
                    let retired = core::mem::replace(&mut old.fence, fence.clone());
                    old.usage = *usage;
                    self.note_additions(additions);
                    return DmaResvRetired(FenceBatch::One(retired.fence));
                }
            }
        }
        // Retired-entry storage and fence-list growth are reserved
        // before the reservation lock is taken, so publishing a
        // batch allocates nothing under it.
        let mut retired = Vec::new();
        let _ = retired.try_reserve_exact(snapshot.entries.as_slice().len() + additions.len());
        tcb_reserve_outside_lock(&self.fences, additions.len());
        let mut fences = self.fences.lock();
        if additions.is_empty() {
            return DmaResvRetired(FenceBatch::Many(retired));
        }
        let mut index = 0;
        while index < fences.len() {
            if snapshot.completed(&fences[index]) {
                retired.push(fences.remove(index).fence.fence);
            } else {
                index += 1;
            }
        }
        for (fence, usage) in additions {
            let entry = ReservationEntry {
                fence: fence.clone(),
                usage: *usage,
            };
            if let Some(slot) = fences.iter_mut().find(|old| old.replaced_by(fence, *usage)) {
                retired.push(core::mem::replace(slot, entry).fence.fence);
            } else {
                fences.push(entry);
            }
        }
        self.note_additions(additions);
        DmaResvRetired(FenceBatch::Many(retired))
    }

    // Called with the reservation locked, after installing every addition.
    fn note_additions(&self, additions: &[(DmaResvFence, DmaResvUsage)]) {
        if additions
            .iter()
            .any(|(_, usage)| *usage == DmaResvUsage::Kernel)
        {
            KERNEL_FENCE_EPOCH.fetch_add(1, core::sync::atomic::Ordering::Release);
        }
        self.generation
            .fetch_add(additions.len() as u64, core::sync::atomic::Ordering::AcqRel);
    }

    /// Linux dma_resv_add_fence: same-context later/stronger replacement and
    /// terminal pruning. All callbacks and retired drops occur without locks.
    pub fn add_fence(&self, fence: TcbArc<dyn DrmFence>, usage: DmaResvUsage) {
        let prepared = DmaResvFence::new(fence);
        let snapshot = self.snapshot();
        drop(self.add_prepared(&snapshot, &[(prepared, usage)]));
    }
    /// Changes when any reservation publishes KERNEL work, including replacements.
    /// Sample before checking a set of buffers. An empty result remains valid
    /// while both this epoch and membership of that set remain unchanged.
    pub fn kernel_fence_epoch() -> u64 {
        KERNEL_FENCE_EPOCH.load(core::sync::atomic::Ordering::Acquire)
    }

    pub fn generation(&self) -> u64 {
        let _fences = self.fences.lock();
        self.generation.load(core::sync::atomic::Ordering::Acquire)
    }
    /// Linux dma_resv_get_fences: no foreign callback under the lock.
    pub fn fences(&self, usage: DmaResvUsage) -> Vec<TcbArc<dyn DrmFence>> {
        // A VM looking for kernel work usually finds only a client writer.
        // Move matching references straight to the result, polling unlocked.
        let pending = |entry: Observation| {
            (entry.usage <= usage && !entry.fence.is_signalled()).then_some(entry.fence)
        };
        match self.capture().1 {
            FenceBatch::One(entry) => pending(entry).into_iter().collect(),
            FenceBatch::Many(entries) => entries.into_iter().filter_map(pending).collect(),
        }
    }
}

/// Linux `struct dma_buf_attach_ops` of a dynamic importer: the callback
/// the exporter's move reaches through [`DmaBufObject::invalidate_mappings`].
pub trait DmaBufAttachOps: Send + Sync {
    /// `invalidate_mappings`: drop every cached mapping of the buffer and map
    /// it again before any further DMA. It runs with no dma-buf lock held,
    /// from the exporter's move path, so it must neither block nor await.
    /// Until the exporter's reservation fences retire, work the importer
    /// already submitted may still access the old placement; the exporter
    /// waits for them before it moves.
    fn invalidate_mappings(&self);
}

/// One exported buffer's dma-buf state, shared by every fd and GEM handle
/// that names the buffer (Linux `struct dma_buf`'s `resv` and `name`), and
/// its dynamic attachments (the dynamic part of `dmabuf->attachments`).
pub struct DmaBufObject {
    pub resv: DmaResv,
    /// `dmabuf->poll` and its fence callbacks.
    poll: TcbArc<DmaBufPoll>,
    name: IrqSafeSpinLock<Option<TcbVec<u8>>>,
    /// Dynamic importers, held weakly: the importer's attachment owns its
    /// ops and detaches them when it drops.
    importers: IrqSafeSpinLock<TcbVec<TcbWeak<dyn DmaBufAttachOps>>>,
}

impl Default for DmaBufObject {
    fn default() -> Self {
        Self {
            resv: DmaResv::new(),
            poll: TcbArc::new(DmaBufPoll::default()),
            name: IrqSafeSpinLock::new(None),
            importers: IrqSafeSpinLock::new(TcbVec::new()),
        }
    }
}

/// How often a fence callback looks at a pending fence again. A fence with
/// a completion hint (its interrupt) wakes it sooner; for one without, this
/// is the only wake.
const FENCE_RECHECK_NS: u64 = 1_000_000;

/// `dmabuf->poll` with its two fence callbacks, `cb_in` and `cb_out`
/// (`struct dma_buf_poll_cb_t`).
#[derive(Debug, Default)]
struct DmaBufPoll {
    /// The wait queue `dma_buf_poll` waits on.
    wait: narf_lib::readiness::WaitQueue,
    /// `cb_in.active | cb_out.active`: the events a callback in flight
    /// will wake.
    active: core::sync::atomic::AtomicU32,
}

impl DmaBufPoll {
    /// `dma_buf_poll_add_cb` for `event` on `fence`, unless that event's
    /// callback is already in flight ("Check that callback isn't busy").
    fn add_cb(self: &TcbArc<Self>, event: u32, fence: TcbArc<dyn DrmFence>) {
        use core::sync::atomic::Ordering;
        if self.active.fetch_or(event, Ordering::AcqRel) & event != 0 {
            return;
        }
        // On any CPU, as Linux runs the callback wherever the fence signals.
        // It looks at the fence the way the pollers do, in their system calls,
        // and `active` and the wait queue are shared with those already.
        narf_scheduler::spawn_with_spec(
            Self::fence_cb(TcbArc::downgrade(self), event, fence),
            narf_scheduler::TaskSpec::kernel_any(),
        );
    }

    /// `dma_fence_add_callback(fence, .., dma_buf_poll_cb)`: once `fence`
    /// signals, `dma_buf_poll_cb` wakes the `event` waiters and clears the
    /// callback's `active` for the next poll. Linux holds the dma-buf file
    /// until then; this lets go when the buffer goes.
    async fn fence_cb(poll: TcbWeak<Self>, event: u32, fence: TcbArc<dyn DrmFence>) {
        use core::future::Future;
        use core::sync::atomic::Ordering;
        while !fence.is_signalled() {
            if poll.strong_count() == 0 {
                return;
            }
            let deadline = narf_time::monotonic_ns().saturating_add(FENCE_RECHECK_NS);
            let mut hint = fence.completion_hint(&fence, deadline);
            let mut timer = core::pin::pin!(narf_time::SleepUntil::new(
                narf_time::Deadline::after_ns(FENCE_RECHECK_NS).as_instant()
            ));
            let hinted = core::future::poll_fn(|cx| {
                if hint
                    .as_mut()
                    .is_some_and(|f| f.as_mut().poll(cx).is_ready())
                {
                    return core::task::Poll::Ready(true);
                }
                timer.as_mut().poll(cx).map(|()| false)
            })
            .await;
            // A hint can end without the fence signalled (an error, a lost
            // device): wait out the recheck before looking again.
            if hinted && !fence.is_signalled() {
                timer.as_mut().await;
            }
        }
        if let Some(poll) = poll.upgrade() {
            // Cleared first: a poller the wake runs at once may add the
            // next callback.
            poll.active.fetch_and(!event, Ordering::AcqRel);
            poll.wait.wake(event);
        }
    }
}

impl core::fmt::Debug for DmaBufObject {
    fn fmt(&self, f: &mut core::fmt::Formatter<'_>) -> core::fmt::Result {
        f.debug_struct("DmaBufObject")
            .field("resv", &self.resv)
            .field("name", &self.name.lock().as_deref())
            .field("dynamic_importers", &self.dynamic_importers())
            .finish()
    }
}

impl DmaBufObject {
    pub fn new() -> Self {
        Self::default()
    }

    /// Linux `dma_buf_poll`'s mask: `POLL_IN` once no fence a read must wait
    /// for is pending (`dma_resv_usage_rw(false)`: the writers), `POLL_OUT`
    /// once none a write must wait for is (`dma_resv_usage_rw(true)`: every
    /// reader and writer). For each that is not ready, a callback on the
    /// first pending fence wakes the pollers when it signals
    /// (`dma_buf_poll_add_cb`); they then look again, and wait on the next
    /// pending fence if there is one.
    pub fn poll_readiness(&self) -> u32 {
        let mut mask = 0;
        for (write, event) in [(true, crate::POLL_OUT), (false, crate::POLL_IN)] {
            match self
                .resv
                .fences(dma_resv_usage_rw(write))
                .into_iter()
                .next()
            {
                None => mask |= event,
                Some(fence) => self.poll.add_cb(event, fence),
            }
        }
        mask
    }

    /// `poll_wait(file, &dmabuf->poll, poll)` then [`Self::poll_readiness`],
    /// for a one-shot `poll(2)` waiter (`FileOps::arm_readiness`).
    pub fn arm_readiness(
        &self,
        id: u64,
        interest: u32,
        waker: &core::task::Waker,
    ) -> core::task::Poll<u32> {
        self.poll
            .wait
            .arm(id, interest, waker, || self.poll_readiness())
    }

    /// The same for an epoll registration, which stays on `dmabuf->poll`
    /// until disarmed (`FileOps::arm_readiness_persistent`).
    pub fn arm_readiness_persistent(
        &self,
        id: u64,
        interest: u32,
        waker: &core::task::Waker,
    ) -> u32 {
        self.poll
            .wait
            .arm_persistent(id, interest, waker, || self.poll_readiness())
    }

    /// Take waiter `id` off `dmabuf->poll`.
    pub fn disarm_readiness(&self, id: u64) {
        self.poll.wait.disarm(id);
    }

    /// The `DMA_BUF_SET_NAME` name (without its NUL), if one was set.
    pub fn name(&self) -> Option<Vec<u8>> {
        // Copy into storage reserved outside the name lock.
        loop {
            let len = self.name.lock().as_ref().map_or(0, |name| name.len());
            let mut out = Vec::new();
            if out.try_reserve_exact(len).is_err() {
                return self
                    .name
                    .lock()
                    .as_ref()
                    .map(|name| name.as_slice().to_vec());
            }
            let guard = self.name.lock();
            match guard.as_ref() {
                None => return None,
                Some(name) if name.len() <= out.capacity() => {
                    out.extend_from_slice(name);
                    return Some(out);
                }
                Some(_) => continue,
            }
        }
    }

    /// `dma_buf_dynamic_attach`'s `list_add` of an attachment whose
    /// importer has `invalidate_mappings` (after the exporter's `attach`
    /// op admitted it).
    pub fn attach_dynamic(&self, importer: TcbWeak<dyn DmaBufAttachOps>) {
        // Importer-list storage is reserved with the list lock
        // released; the locked section only retains and pushes.
        let mut importer = Some(importer);
        for attempt in 0..4 {
            tcb_reserve_outside_lock(&self.importers, 1);
            let mut importers = self.importers.lock();
            importers.retain(|live| live.strong_count() != 0);
            if importers.len() < importers.capacity() || attempt == 3 {
                importers.push(importer.take().expect("importer not yet installed"));
                return;
            }
        }
    }

    /// `dma_buf_detach` of a dynamic attachment: no later move notifies it.
    pub fn detach_dynamic(&self, importer: &TcbWeak<dyn DmaBufAttachOps>) {
        self.importers
            .lock()
            .retain(|live| live.strong_count() != 0 && !TcbWeak::ptr_eq(live, importer));
    }

    /// Live dynamic attachments.
    pub fn dynamic_importers(&self) -> usize {
        self.importers
            .lock()
            .iter()
            .filter(|live| live.strong_count() != 0)
            .count()
    }

    /// Linux `dma_buf_invalidate_mappings`, which an exporter calls before
    /// it moves the buffer: every dynamic importer drops its mappings and
    /// maps again before further DMA. Static attachments are pinned and are
    /// not told. The callbacks run after the attachment list lock is
    /// released. Returns how many importers were notified.
    pub fn invalidate_mappings(&self) -> usize {
        let importers: Vec<TcbArc<dyn DmaBufAttachOps>> =
            tcb_vec_snapshot_pre_reserved(&self.importers)
                .iter()
                .filter_map(TcbWeak::upgrade)
                .collect();
        for importer in &importers {
            importer.invalidate_mappings();
        }
        importers.len()
    }
}

fn neg(errno: i64) -> Result<u64, FsError> {
    Ok((-errno) as u64)
}

/// Re-poll interval of a parked implicit-sync wait.
const WAIT_REPOLL_NS: u64 = 1_000_000;
/// Slice of the synchronous in-kernel fallback wait.
const WAIT_SLICE_MS: u64 = 50;

/// Linux `dma_buf_ioctl` for any dma-buf `obj`.
///
/// Errors Linux reports with an errno that has no [`FsError`] mapping in the
/// syscall layer (`EMFILE`, `ENOTTY`) are returned in the `Ok(-errno)` wire
/// form, as other device ioctls in NARF do. `Err(WouldBlock)` follows a
/// successful [`IoctlContext::restart_after`].
pub fn dma_buf_ioctl(
    obj: &DmaBufObject,
    cmd: u32,
    arg: u64,
    ctx: &dyn IoctlContext,
) -> Result<u64, FsError> {
    match cmd {
        DMA_BUF_IOCTL_SYNC => {
            let mut raw = [0u8; 8];
            ctx.read(arg, &mut raw)?;
            let flags = u64::from_ne_bytes(raw);
            if flags & !DMA_BUF_SYNC_VALID_FLAGS_MASK != 0 {
                return neg(EINVAL);
            }
            // DMA_FROM_DEVICE / DMA_TO_DEVICE / DMA_BIDIRECTIONAL; neither
            // direction bit is -EINVAL.
            let Some(direction) = DmaDataDirection::from_sync_flags(flags) else {
                return neg(EINVAL);
            };
            let write = direction.cpu_writes();
            if flags & DMA_BUF_SYNC_END != 0 {
                // dma_buf_end_cpu_access: NARF's exporters are CPU-coherent
                // and have no `end_cpu_access` hook, so this is 0.
                return Ok(0);
            }
            // dma_buf_begin_cpu_access → __dma_buf_begin_cpu_access: wait,
            // interruptibly and without timeout, on the implicit fences of
            // `dma_resv_usage_rw(write)`. (The exporters that reach this,
            // like `drm_gem_prime_dmabuf_ops`, have no `begin_cpu_access`
            // ([`DmaBufCpuAccess`]), and coherent memory needs no cache
            // maintenance.)
            //
            // The wait is `dma_resv_wait_timeout(.., intr = true, ..)`: a
            // user task parks and re-executes this ioctl (everything above is
            // validation only, so re-execution is idempotent), and a signal
            // over the parked ioctl restarts it under SA_RESTART or completes
            // it with -EINTR, exactly as -ERESTARTSYS does. The park wakes
            // on the fence's completion hint, and re-polls every millisecond
            // for a fence without one (as a dma-buf poll's fence callback).
            for fence in obj.resv.fences(dma_resv_usage_rw(write)) {
                if fence.is_signalled() {
                    continue;
                }
                if ctx.restart_on(WAIT_REPOLL_NS, &mut || {
                    fence.completion_hint(
                        &fence,
                        narf_time::monotonic_ns().saturating_add(WAIT_REPOLL_NS),
                    )
                }) {
                    return Err(FsError::WouldBlock);
                }
                // No executor to park on: only an in-kernel caller (the
                // kernel-test harness) reaches this, never a user task, so
                // there is no signal to be interrupted by.
                while !fence.wait(WAIT_SLICE_MS) {}
            }
            Ok(0)
        }
        DMA_BUF_SET_NAME_A | DMA_BUF_SET_NAME_B => {
            // strndup_user(buf, DMA_BUF_NAME_LEN): strnlen_user faulting is
            // -EFAULT, a string longer than 31 bytes (no NUL within 32) is
            // -EINVAL.
            let mut name = TcbVec::new();
            name.reserve(DMA_BUF_NAME_LEN);
            let mut terminated = false;
            for index in 0..DMA_BUF_NAME_LEN as u64 {
                let mut byte = [0u8; 1];
                ctx.read(arg.wrapping_add(index), &mut byte)?;
                if byte[0] == 0 {
                    terminated = true;
                    break;
                }
                name.push(byte[0]);
            }
            if !terminated {
                return neg(EINVAL);
            }
            // The displaced name drops after the lock is released.
            let displaced = {
                let mut slot = obj.name.lock();
                (*slot).replace(name)
            };
            drop(displaced);
            Ok(0)
        }
        DMA_BUF_IOCTL_EXPORT_SYNC_FILE => {
            let mut raw = [0u8; 8];
            ctx.read(arg, &mut raw)?;
            let flags = u32::from_ne_bytes(raw[0..4].try_into().unwrap()) as u64;
            if flags & !DMA_BUF_SYNC_RW != 0 || flags & DMA_BUF_SYNC_RW == 0 {
                return neg(EINVAL);
            }
            // get_unused_fd_flags precedes the snapshot; the context reserves
            // first. dma_resv_get_singleton(resv, usage_rw(write)).
            let fences = obj
                .resv
                .fences(dma_resv_usage_rw(flags & DMA_BUF_SYNC_WRITE != 0));
            let mut report = |fd: i32| {
                let mut out = raw;
                out[4..8].copy_from_slice(&fd.to_ne_bytes());
                ctx.write(arg, &out)
            };
            match ctx.install_sync_file(fences, &mut report) {
                Ok(_) => Ok(0),
                Err(InstallFdError::NoDescriptor) => neg(EMFILE),
                Err(InstallFdError::Report(error)) => Err(error),
            }
        }
        DMA_BUF_IOCTL_IMPORT_SYNC_FILE => {
            let mut raw = [0u8; 8];
            ctx.read(arg, &mut raw)?;
            let flags = u32::from_ne_bytes(raw[0..4].try_into().unwrap()) as u64;
            if flags & !DMA_BUF_SYNC_RW != 0 || flags & DMA_BUF_SYNC_RW == 0 {
                return neg(EINVAL);
            }
            let fd = i32::from_ne_bytes(raw[4..8].try_into().unwrap());
            // sync_file_get_fence: a bad fd and a non-sync_file are one NULL.
            let Some(fences) = ctx.sync_file_fences(fd) else {
                return neg(EINVAL);
            };
            let usage = if flags & DMA_BUF_SYNC_WRITE != 0 {
                DmaResvUsage::Write
            } else {
                DmaResvUsage::Read
            };
            // dma_fence_unwrap_for_each → dma_resv_add_fence per leaf.
            for fence in fences {
                obj.resv.add_fence(fence, usage);
            }
            Ok(0)
        }
        _ => neg(ENOTTY),
    }
}

#[cfg(feature = "kernel-test")]
mod poll_tests {
    //! Linux `dma_buf_poll`: the mask, and the fence callbacks that wake its
    //! pollers (drivers/dma-buf/dma-buf.c). Every assertion is on the
    //! pollers' counting waker, never on time.
    use super::*;
    use crate::{POLL_IN, POLL_OUT};
    use core::sync::atomic::{AtomicBool, AtomicUsize, Ordering};
    use narf_kernel_test::{kernel_test_in, TestResult};

    const POLLER: u64 = 0xDB_F011;

    #[derive(Default)]
    struct WakeCount(AtomicUsize);
    impl alloc::task::Wake for WakeCount {
        fn wake(self: Arc<Self>) {
            self.0.fetch_add(1, Ordering::SeqCst);
        }
        fn wake_by_ref(self: &Arc<Self>) {
            self.0.fetch_add(1, Ordering::SeqCst);
        }
    }

    fn counting_waker() -> (Arc<WakeCount>, core::task::Waker) {
        let count = Arc::new(WakeCount::default());
        (count.clone(), core::task::Waker::from(count))
    }

    /// A device fence whose completion hint is its interrupt.
    struct Fence {
        done: AtomicBool,
        irq: TcbArc<narf_lib::readiness::Readiness>,
    }
    impl Fence {
        fn pending() -> TcbArc<Self> {
            TcbArc::new(Self {
                done: AtomicBool::new(false),
                irq: TcbArc::new(narf_lib::readiness::Readiness::new(0)),
            })
        }
    }
    impl DrmFence for Fence {
        fn is_signalled(&self) -> bool {
            self.done.load(Ordering::Acquire)
        }
        fn wait(&self, _: u64) -> bool {
            self.is_signalled()
        }
        fn completion_hint(
            &self,
            this: &TcbArc<dyn DrmFence>,
            _deadline_ns: u64,
        ) -> Option<FsFuture<'static, bool>> {
            let _ = this;
            let irq = self.irq.clone();
            Some(alloc::boxed::Box::pin(core::future::poll_fn(move |cx| {
                irq.arm(POLLER + 1, POLL_IN, cx.waker()).map(|_| Ok(true))
            })))
        }
    }

    /// Signal `fence` from another task, as its interrupt does, then run
    /// executor rounds and due timers until `done`.
    fn signal_from_task(fence: &TcbArc<Fence>, mut done: impl FnMut() -> bool) -> bool {
        let fence = fence.clone();
        narf_scheduler::spawn(async move {
            fence.done.store(true, Ordering::Release);
            fence.irq.set(POLL_IN, 0);
        });
        narf_scheduler::responsive_spin_until(
            || {
                narf_scheduler::poll_one_round_nested();
                let _ = narf_time::hrtimer::hrtimer_run_softirq();
                done()
            },
            narf_time::Deadline::after_ns(1_000_000_000),
        )
    }

    /// `dma_buf_poll`'s mask: `EPOLLIN` waits only for writers, `EPOLLOUT`
    /// for readers and writers alike.
    fn dma_buf_poll_mask_follows_the_reservation() -> TestResult {
        let buffer = DmaBufObject::new();
        if buffer.poll_readiness() != POLL_IN | POLL_OUT {
            return TestResult::Fail("idle buffer not readable and writable");
        }
        let reader = Fence::pending();
        buffer.resv.add_fence(reader.clone(), DmaResvUsage::Read);
        if buffer.poll_readiness() != POLL_IN {
            return TestResult::Fail("pending reader did not hold back writes only");
        }
        let writer = Fence::pending();
        buffer.resv.add_fence(writer.clone(), DmaResvUsage::Write);
        if buffer.poll_readiness() != 0 {
            return TestResult::Fail("pending writer did not hold back reads");
        }
        reader.done.store(true, Ordering::Release);
        writer.done.store(true, Ordering::Release);
        if buffer.poll_readiness() != POLL_IN | POLL_OUT {
            return TestResult::Fail("signalled fences still hold the buffer back");
        }
        TestResult::Pass
    }
    kernel_test_in!(
        "filesystem/dma_buf",
        dma_buf_poll_mask_follows_the_reservation
    );

    /// `poll(2)` on a dma-buf with a pending writer parks on `dmabuf->poll`,
    /// and the writer's fence signalling in another task wakes it through
    /// the fence callback (`dma_buf_poll_cb`).
    fn dma_buf_poll_wakes_when_another_task_signals_the_fence() -> TestResult {
        let buffer = DmaBufObject::new();
        let writer = Fence::pending();
        buffer.resv.add_fence(writer.clone(), DmaResvUsage::Write);
        let (count, waker) = counting_waker();
        if buffer.arm_readiness(POLLER, POLL_IN, &waker).is_ready() {
            buffer.disarm_readiness(POLLER);
            return TestResult::Fail("buffer readable while its writer is pending");
        }
        let woke = signal_from_task(&writer, || count.0.load(Ordering::SeqCst) != 0);
        buffer.disarm_readiness(POLLER);
        if !woke {
            return TestResult::Fail("fence signal did not wake the poller");
        }
        if buffer.poll_readiness() & POLL_IN == 0 {
            return TestResult::Fail("woken poller finds the buffer unreadable");
        }
        TestResult::Pass
    }
    kernel_test_in!(
        "filesystem/dma_buf",
        dma_buf_poll_wakes_when_another_task_signals_the_fence
    );

    /// The fence callback may run on any CPU: with this one, the boot CPU,
    /// stuck in one long poll, a signalled fence still wakes the poller.
    fn dma_buf_poll_wakes_without_the_boot_cpu() -> TestResult {
        let buffer = DmaBufObject::new();
        let writer = Fence::pending();
        buffer.resv.add_fence(writer.clone(), DmaResvUsage::Write);
        let (count, waker) = counting_waker();
        let mut parked = false;
        let woke = narf_scheduler::__wait_off_this_cpu_for_test(
            || {
                parked = buffer.arm_readiness(POLLER, POLL_IN, &waker).is_pending();
                writer.done.store(true, Ordering::Release);
                writer.irq.set(POLL_IN, 0);
            },
            || count.0.load(Ordering::SeqCst) != 0,
            5_000_000_000,
        );
        buffer.disarm_readiness(POLLER);
        if !parked {
            return TestResult::Fail("buffer readable while its writer is pending");
        }
        if !woke {
            return TestResult::Fail("the fence callback waited for the boot CPU");
        }
        TestResult::Pass
    }
    kernel_test_in!(
        "filesystem/dma_buf",
        dma_buf_poll_wakes_without_the_boot_cpu
    );

    /// An epoll registration stays on `dmabuf->poll`: a later fence, seen
    /// when epoll looks at the level again, gets its own callback, whose
    /// signal wakes the same registration.
    fn dma_buf_epoll_registration_wakes_for_each_fence() -> TestResult {
        let buffer = DmaBufObject::new();
        let first = Fence::pending();
        buffer.resv.add_fence(first.clone(), DmaResvUsage::Read);
        let (count, waker) = counting_waker();
        if buffer.arm_readiness_persistent(POLLER, POLL_OUT, &waker) != 0 {
            buffer.disarm_readiness(POLLER);
            return TestResult::Fail("buffer writable while a reader is pending");
        }
        let result = (|| {
            if !signal_from_task(&first, || count.0.load(Ordering::SeqCst) != 0) {
                return TestResult::Fail("first fence did not wake the registration");
            }
            let woken = count.0.load(Ordering::SeqCst);
            let second = Fence::pending();
            buffer.resv.add_fence(second.clone(), DmaResvUsage::Write);
            if buffer.poll_readiness() & POLL_OUT != 0 {
                return TestResult::Fail("buffer writable while a writer is pending");
            }
            if !signal_from_task(&second, || count.0.load(Ordering::SeqCst) > woken) {
                return TestResult::Fail("second fence did not wake the registration");
            }
            if buffer.poll_readiness() & POLL_OUT == 0 {
                return TestResult::Fail("woken registration finds the buffer unwritable");
            }
            TestResult::Pass
        })();
        buffer.disarm_readiness(POLLER);
        result
    }
    kernel_test_in!(
        "filesystem/dma_buf",
        dma_buf_epoll_registration_wakes_for_each_fence
    );
}
