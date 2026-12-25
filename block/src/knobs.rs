// SPDX-License-Identifier: GPL-2.0-or-later
// SPDX-FileCopyrightText: NARF contributors
// Linux request-queue knobs: block/blk-sysfs.c (queue_*_store),
// block/blk-settings.c (blk_validate_limits, blk_apply_bdi_limits),
// block/blk-merge.c (get_max_io_size, __bio_split_discard),
// drivers/char/random.c (add_disk_randomness).
// Linux kernel credits: see LICENSES.md.

//! The writable half of a disk's request queue — what
//! `/sys/block/<disk>/queue/` stores (Linux `struct request_queue` flags and
//! the user fields of `struct queue_limits`) — and the effective limits the
//! block layer enforces with them.
//!
//! One [`QueueKnobs`] belongs to each whole-disk registration
//! ([`crate::RegisteredBlockDevice::knobs`]); a partition shares its disk's,
//! as a Linux partition submits through its disk's `request_queue`. The
//! registry's [`crate::disk_policy::PolicyGuard`] — the one path every
//! consumer reaches a registered device through — applies them:
//!
//! * `max_sectors_kb` — reads and writes are split so no request exceeds
//!   `max_sectors` ([`max_io_sectors`], `get_max_io_size`), on the
//!   synchronous calls and on the queued path alike;
//! * `discard_max_bytes` — discards are split at `max_discard_sectors`,
//!   ending on discard-granule boundaries ([`split_discard`],
//!   `__bio_split_discard`);
//! * `write_cache` — "write through" strips flushes (completed at once,
//!   never reaching the device) and FUA (a plain write), as
//!   `submit_bio_noacct` does for `!bdev_write_cache`;
//! * `nr_requests`, `nomerges` — the queued path's tag depth and merging
//!   ([`crate::dispatch`]);
//! * `scheduler` — mq-deadline or none ([`Scheduler`]), for a disk with a
//!   queue, and its settings in `iosched/`;
//! * `iostats` — whether new requests are accounted in `stat` /
//!   `/proc/diskstats` ([`crate::stats`]);
//! * `add_random` — completion timing fed to the entropy pool through the
//!   hook the pool installs ([`install_disk_randomness`]);
//! * `rotational` — reported by the guard's
//!   [`crate::BlockDeviceSync::topology`], so every consumer (btrfs `ssd`
//!   detection, the read-ahead default) sees the knob;
//! * `read_ahead_kb` — the device's `bdi->ra_pages`, which the read path's
//!   on-demand read-ahead sizes its window from ([`ra_pages_of`]).
//!
//! Hardware limits are read from the device the first time the knobs are
//! used (never under the registry lock: a driver's limits take its own
//! locks) and re-read by every sysfs access ([`QueueKnobs::refresh`]).

use alloc::sync::Arc;
use core::sync::atomic::{AtomicBool, AtomicU32, AtomicU8, AtomicUsize, Ordering};

use narf_lib::sync::IrqSafeSpinLock;

use crate::mq_deadline::{SchedState, Tunable};
use crate::registry::{BlockCaps, BlockDeviceSync};
use crate::topology::BlockTopology;
use crate::QueueLimits;

/// Linux `BLK_DEF_MAX_SECTORS_CAP` (block/blk.h): the default
/// `max_sectors` cap, 4 MiB in 512-byte sectors.
pub const BLK_DEF_MAX_SECTORS_CAP: u32 = (4 << 20) >> 9;
/// Linux `BLK_MIN_SEGMENT_SIZE` (block/blk.h) in sectors: the smallest
/// `max_sectors_kb` a user may set.
pub const BLK_MIN_USER_SECTORS: u32 = 4096 / 512;
/// Linux `BLKDEV_MIN_RQ` (include/linux/blkdev.h).
pub const BLKDEV_MIN_RQ: u32 = 4;
/// Linux `BLKDEV_DEFAULT_RQ` (include/linux/blk-mq.h).
pub const BLKDEV_DEFAULT_RQ: u32 = 128;
/// Linux `MAX_SCHED_RQ` (block/blk-mq-sched.h): the most scheduler tags.
pub const MAX_SCHED_RQ: u32 = 16 * BLKDEV_DEFAULT_RQ;
/// Linux `VM_READAHEAD_PAGES` (include/linux/pagemap.h): 128 KiB.
pub const VM_READAHEAD_PAGES: u32 = (128 * 1024) / 4096;
/// 512-byte sectors per 4 KiB page (`PAGE_SECTORS`).
const PAGE_SECTORS: u32 = 4096 / 512;
/// Linux `BIO_MAX_SIZE` (`UINT_MAX` bytes): what one bio may carry.
const BIO_MAX_SIZE: u64 = u32::MAX as u64;

/// Why a knob store was refused.
#[derive(Copy, Clone, Debug, PartialEq, Eq)]
pub enum KnobError {
    /// The value is out of range (`-EINVAL`).
    Invalid,
    /// The device is gone (`-ENODEV`).
    NoDevice,
}

/// One read of what a device reports about itself.
#[derive(Copy, Clone, Debug)]
pub struct DeviceLimits {
    /// Logical block size in bytes (at least 512).
    pub lbs: u32,
    pub topo: BlockTopology,
    pub caps: BlockCaps,
    /// The device really deallocates (`supports_trim`).
    pub discard: bool,
    /// The submission queue's limits, when the device has one.
    pub queue: Option<QueueLimits>,
}

impl DeviceLimits {
    pub fn read(dev: &dyn BlockDeviceSync) -> Self {
        Self {
            lbs: dev.lba_size().max(512),
            topo: dev.topology(),
            caps: dev.capabilities(),
            discard: dev.supports_trim(),
            queue: dev.queue().map(|q| q.limits()),
        }
    }

    pub fn lbs_sectors(&self) -> u32 {
        (self.lbs / 512).max(1)
    }

    pub fn physical(&self) -> u32 {
        self.topo.physical(self.lbs)
    }

    /// `max_hw_sectors` after `blk_validate_limits`: the submission
    /// queue's transfer limit, or the synchronous interface's
    /// `u16::MAX` blocks per call, rounded down to the logical block.
    pub fn max_hw_sectors(&self) -> u32 {
        let raw = match self.queue {
            Some(q) => q.max_transfer_bytes / 512,
            None if self.topo.max_hw_sectors != 0 => self.topo.max_hw_sectors,
            None => u32::from(u16::MAX).saturating_mul(self.lbs_sectors()),
        };
        let raw = raw.max(self.lbs_sectors());
        raw - raw % self.lbs_sectors()
    }

    /// `max_sectors` (`blk_validate_limits`) for a user cap of `user`
    /// sectors (0 = none).
    pub fn max_sectors(&self, user: u32) -> u32 {
        let hw = self.max_hw_sectors();
        let io_opt = self.topo.opt_io(self.lbs);
        let io_min = self.topo.min_io(self.lbs);
        let cap = BLK_DEF_MAX_SECTORS_CAP << 9;
        let sectors = if user != 0 {
            hw.min(user)
        } else if io_opt > cap {
            hw.min(io_opt >> 9)
        } else if io_min > cap {
            hw.min(io_min >> 9)
        } else {
            hw.min(BLK_DEF_MAX_SECTORS_CAP)
        };
        // A user may set less than a block, of which one request moves one.
        (sectors - sectors % self.lbs_sectors()).max(self.lbs_sectors())
    }

    /// One request carries one contiguous buffer through the synchronous
    /// interface; a submission queue states its own segment limits.
    pub fn max_segments(&self) -> u32 {
        self.queue.map_or(1, |q| q.max_segments)
    }

    pub fn max_segment_size(&self) -> u32 {
        self.queue
            .map_or(self.max_hw_sectors().saturating_mul(512), |q| {
                q.max_segment_bytes
            })
    }

    /// What the memory of a direct transfer has to be aligned to, in bytes
    /// (`dma_alignment + 1`): Linux's default of a sector where the driver
    /// states no need of its own.
    pub fn dma_alignment(&self) -> u32 {
        match self.queue.map_or(0, |q| q.dma_alignment) {
            0 | 1 => 512,
            n => n,
        }
    }

    /// Hardware queues (`nr_hw_queues`); one for a synchronous device.
    pub fn nr_hw_queues(&self) -> u32 {
        self.queue.map_or(1, |q| q.nr_queues.max(1))
    }

    /// Tags per hardware queue (`tag_set->queue_depth`, what
    /// `nr_requests` starts at): the queue set's tags spread over its
    /// hardware queues, or one for a device every request reaches
    /// synchronously.
    pub fn queue_depth(&self) -> u32 {
        self.queue
            .map_or(1, |q| (q.queue_depth / q.nr_queues.max(1)).max(1))
    }

    /// `max_hw_discard_sectors`: 0 unless the device really deallocates.
    /// A driver that discards without stating a reach takes any range
    /// (`BlockDeviceSync::trim` is unbounded), which Linux's 32-bit
    /// sector count caps at `UINT_MAX`.
    pub fn max_hw_discard_sectors(&self) -> u32 {
        match (self.discard, self.topo.max_discard_sectors) {
            (false, _) => 0,
            (true, 0) => u32::MAX,
            (true, n) => n,
        }
    }

    /// `discard_granularity` in bytes; 0 for a device that cannot discard.
    pub fn discard_granularity(&self) -> u32 {
        if self.max_hw_discard_sectors() == 0 {
            0
        } else {
            self.topo.discard_granularity_bytes(self.lbs)
        }
    }
}

/// Linux `QUEUE_SYSFS_FEATURE` flags a user may flip.
#[derive(Copy, Clone, Debug, PartialEq, Eq)]
pub enum Feature {
    Rotational,
    AddRandom,
    IoStats,
    StableWrites,
}

/// The I/O schedulers a disk can have (`elv_list`).
#[derive(Copy, Clone, Debug, PartialEq, Eq)]
pub enum Scheduler {
    None,
    MqDeadline,
}

impl Scheduler {
    pub const fn name(self) -> &'static str {
        match self {
            Self::None => "none",
            Self::MqDeadline => "mq-deadline",
        }
    }

    /// The one a store to `queue/scheduler` names (`elevator_change`):
    /// anything that begins with "none", or a name or its alias.
    pub fn parse(name: &str) -> Option<Self> {
        match name {
            _ if name.starts_with("none") => Some(Self::None),
            "mq-deadline" | "deadline" => Some(Self::MqDeadline),
            _ => None,
        }
    }
}

const UNINIT: u8 = 0;
const INITIALISING: u8 = 1;
const READY: u8 = 2;

/// The queue knobs of one disk. See the module docs.
pub struct QueueKnobs {
    /// The disk this belongs to (the entropy-input device number).
    disk: u64,
    state: AtomicU8,
    hw: IrqSafeSpinLock<Option<DeviceLimits>>,
    // ── user state ───────────────────────────────────────────────
    /// `queue_limits::max_user_sectors` (0 = no user cap).
    max_user_sectors: AtomicU32,
    /// `queue_limits::max_user_discard_sectors`.
    max_user_discard_sectors: AtomicU32,
    /// `bdi->ra_pages` in 4 KiB pages.
    ra_pages: AtomicU32,
    /// `q->nr_requests` (0 = what the queue or its scheduler starts with).
    nr_requests: AtomicU32,
    /// The disk has a scheduler. Changed under the stage's lock, with it.
    scheduled: AtomicBool,
    /// `BLK_FLAG_WRITE_CACHE_DISABLED`.
    wc_disabled: AtomicBool,
    rotational: AtomicBool,
    add_random: AtomicBool,
    iostats: AtomicBool,
    stable_writes: AtomicBool,
    /// `QUEUE_FLAG_NOMERGES << 1 | QUEUE_FLAG_NOXMERGES`.
    nomerges: AtomicU8,
    /// `QUEUE_FLAG_SAME_COMP << QUEUE_FLAG_SAME_FORCE`.
    rq_affinity: AtomicU8,
    // ── effective limits, recomputed by `commit` ─────────────────
    max_sectors: AtomicU32,
    max_discard_sectors: AtomicU32,
    /// Discard granularity in sectors (at least 1).
    discard_granularity: AtomicU32,
    pbs_sectors: AtomicU32,
    lbs_sectors: AtomicU32,
    /// The device has a volatile write cache (`BLK_FEAT_WRITE_CACHE`).
    volatile_cache: AtomicBool,
    depth: AtomicU32,
    hw_queues: AtomicU32,
    max_segments: AtomicU32,
    /// `bdi->io_pages`: `max_sectors` in pages.
    io_pages: AtomicU32,
    /// The queued path's software stage: tags, waiting requests, plugs.
    pub(crate) stage: crate::dispatch::Stage,
}

impl core::fmt::Debug for QueueKnobs {
    fn fmt(&self, f: &mut core::fmt::Formatter<'_>) -> core::fmt::Result {
        f.debug_struct("QueueKnobs")
            .field("disk", &self.disk)
            .field("ready", &self.ready())
            .field("max_sectors", &self.max_sectors())
            .field("nr_requests", &self.nr_requests())
            .finish_non_exhaustive()
    }
}

impl QueueKnobs {
    /// Knobs for disk `disk`; the defaults are taken from the device on
    /// first use ([`Self::ensure`]).
    pub fn new(disk: u64) -> Self {
        Self {
            disk,
            state: AtomicU8::new(UNINIT),
            hw: IrqSafeSpinLock::new(None),
            max_user_sectors: AtomicU32::new(0),
            max_user_discard_sectors: AtomicU32::new(u32::MAX),
            ra_pages: AtomicU32::new(0),
            nr_requests: AtomicU32::new(0),
            scheduled: AtomicBool::new(false),
            wc_disabled: AtomicBool::new(false),
            rotational: AtomicBool::new(false),
            add_random: AtomicBool::new(false),
            iostats: AtomicBool::new(true),
            stable_writes: AtomicBool::new(false),
            nomerges: AtomicU8::new(0),
            rq_affinity: AtomicU8::new(0),
            max_sectors: AtomicU32::new(0),
            max_discard_sectors: AtomicU32::new(0),
            discard_granularity: AtomicU32::new(1),
            pbs_sectors: AtomicU32::new(1),
            lbs_sectors: AtomicU32::new(1),
            volatile_cache: AtomicBool::new(false),
            depth: AtomicU32::new(1),
            hw_queues: AtomicU32::new(1),
            max_segments: AtomicU32::new(1),
            io_pages: AtomicU32::new(0),
            stage: crate::dispatch::Stage::new(),
        }
    }

    /// Whether the defaults have been taken from the device. Until then
    /// nothing is enforced (requests pass through unchanged).
    pub fn ready(&self) -> bool {
        self.state.load(Ordering::Acquire) == READY
    }

    /// Take the defaults from `dev` (the raw device under the guard) the
    /// first time. Cheap once ready. Never call with a lock held that a
    /// driver's limit query may take.
    pub fn ensure(&self, dev: &dyn BlockDeviceSync) {
        if self.ready() {
            return;
        }
        if self
            .state
            .compare_exchange(UNINIT, INITIALISING, Ordering::AcqRel, Ordering::Acquire)
            .is_err()
        {
            // Another CPU (or this one, further up: reading a guard's
            // limits builds its queue, which asks for the knobs) is taking
            // the defaults; until it is done requests pass through
            // unenforced.
            return;
        }
        let limits = DeviceLimits::read(dev);
        // The values Linux starts a queue with (`blk_alloc_queue` +
        // the driver's features; blk-mq queues carry `BLK_FEAT_IO_STAT`
        // and `QUEUE_FLAG_MQ_DEFAULT`'s `QUEUE_FLAG_SAME_COMP`).
        self.rotational
            .store(limits.topo.rotational, Ordering::Relaxed);
        self.add_random
            .store(limits.topo.add_random, Ordering::Relaxed);
        self.stable_writes
            .store(limits.topo.stable_writes, Ordering::Relaxed);
        self.rq_affinity
            .store(u8::from(limits.queue.is_some()), Ordering::Relaxed);
        *self.hw.lock() = Some(limits);
        self.commit();
        // `elevator_get_default`: a disk with one hardware queue.
        if limits.queue.is_some_and(|q| q.nr_queues == 1) {
            self.set_scheduler(Scheduler::MqDeadline);
        }
        self.state.store(READY, Ordering::Release);
    }

    /// Re-read the device's own limits (a reset can change them) and
    /// re-derive the effective ones. Sysfs calls this on every access.
    pub fn refresh(&self, dev: &dyn BlockDeviceSync) {
        if !self.ready() {
            self.ensure(dev);
            return;
        }
        let limits = DeviceLimits::read(dev);
        *self.hw.lock() = Some(limits);
        self.recompute();
    }

    /// Take the limits of a stacked device whose table changed
    /// (`dm_table_set_restrictions`): they may differ in any way from the
    /// previous table's, and `rotational` follows the devices below.
    pub fn restack(&self, dev: &dyn BlockDeviceSync) {
        if !self.ready() {
            self.ensure(dev);
            return;
        }
        let limits = DeviceLimits::read(dev);
        self.rotational
            .store(limits.topo.rotational, Ordering::Relaxed);
        *self.hw.lock() = Some(limits);
        self.commit();
    }

    /// The device limits as last read.
    pub fn device_limits(&self) -> Option<DeviceLimits> {
        *self.hw.lock()
    }

    /// Re-derive the effective limits (`blk_validate_limits`).
    fn recompute(&self) {
        let Some(hw) = self.device_limits() else {
            return;
        };
        let user = self.max_user_sectors.load(Ordering::Relaxed);
        let max_sectors = hw.max_sectors(user);
        self.max_sectors.store(max_sectors, Ordering::Relaxed);
        self.io_pages
            .store(max_sectors / PAGE_SECTORS, Ordering::Relaxed);
        let user_discard = self.max_user_discard_sectors.load(Ordering::Relaxed);
        self.max_discard_sectors.store(
            hw.max_hw_discard_sectors().min(user_discard),
            Ordering::Relaxed,
        );
        self.discard_granularity
            .store((hw.discard_granularity() / 512).max(1), Ordering::Relaxed);
        self.pbs_sectors
            .store((hw.physical() / 512).max(1), Ordering::Relaxed);
        self.lbs_sectors.store(hw.lbs_sectors(), Ordering::Relaxed);
        self.volatile_cache
            .store(hw.caps.volatile_cache, Ordering::Relaxed);
        self.depth.store(hw.queue_depth(), Ordering::Relaxed);
        self.hw_queues.store(hw.nr_hw_queues(), Ordering::Relaxed);
        self.max_segments
            .store(hw.max_segments().max(1), Ordering::Relaxed);
    }

    /// `queue_limits_commit_update`: re-derive the limits, then
    /// `blk_apply_bdi_limits` — read-ahead of at least twice the optimal
    /// I/O size (the largest request for a rotational disk that states
    /// none), never below `VM_READAHEAD_PAGES`, and never decreased.
    fn commit(&self) {
        self.recompute();
        let Some(hw) = self.device_limits() else {
            return;
        };
        let mut io_opt = u64::from(hw.topo.opt_io(hw.lbs));
        if io_opt == 0 && self.rotational() {
            io_opt = u64::from(self.max_sectors()) << 9;
        }
        let want = u32::try_from((io_opt * 2) >> 12)
            .unwrap_or(u32::MAX)
            .max(VM_READAHEAD_PAGES);
        self.ra_pages.fetch_max(want, Ordering::Relaxed);
    }

    // ── effective values the I/O paths read ──────────────────────

    /// `queue_limits::max_sectors`.
    pub fn max_sectors(&self) -> u32 {
        self.max_sectors.load(Ordering::Relaxed)
    }
    /// `queue_limits::max_hw_sectors`.
    pub fn max_hw_sectors(&self) -> u32 {
        self.device_limits().map_or(0, |l| l.max_hw_sectors())
    }
    /// `queue_limits::max_discard_sectors`.
    pub fn max_discard_sectors(&self) -> u32 {
        self.max_discard_sectors.load(Ordering::Relaxed)
    }
    /// Discard granularity in 512-byte sectors (at least 1).
    pub fn discard_granularity_sectors(&self) -> u32 {
        self.discard_granularity.load(Ordering::Relaxed)
    }
    pub fn physical_block_sectors(&self) -> u32 {
        self.pbs_sectors.load(Ordering::Relaxed)
    }
    pub fn logical_block_sectors(&self) -> u32 {
        self.lbs_sectors.load(Ordering::Relaxed)
    }
    /// Most segments one request may carry (`max_segments`).
    pub fn max_segments(&self) -> u32 {
        self.max_segments.load(Ordering::Relaxed)
    }
    /// `blk_queue_write_cache`: the device has a volatile cache and the
    /// user has not declared it write-through.
    pub fn write_cache(&self) -> bool {
        self.volatile_cache.load(Ordering::Relaxed) && !self.cache_disabled()
    }
    /// The user declared the cache write-through
    /// (`BLK_FLAG_WRITE_CACHE_DISABLED`): flushes complete at once and FUA
    /// is dropped. A device that reports no volatile cache keeps getting
    /// them (its driver makes them no-ops): a driver that states no
    /// capabilities may still cache, and dropping its flushes would be the
    /// unsafe direction.
    pub fn cache_disabled(&self) -> bool {
        self.wc_disabled.load(Ordering::Relaxed)
    }
    /// Tags per hardware queue the device has (`tag_set->queue_depth`).
    pub fn queue_depth(&self) -> u32 {
        self.depth.load(Ordering::Relaxed)
    }
    /// Hardware queues.
    pub fn nr_hw_queues(&self) -> u32 {
        self.hw_queues.load(Ordering::Relaxed).max(1)
    }
    /// `q->nr_requests`: requests each hardware queue may have in flight, or
    /// in the scheduler and in flight if there is one, which starts with
    /// twice the device's tags (`blk_mq_init_sched`).
    pub fn nr_requests(&self) -> u32 {
        match self.nr_requests.load(Ordering::Relaxed) {
            0 if self.scheduled.load(Ordering::Relaxed) => {
                2 * self.queue_depth().min(BLKDEV_DEFAULT_RQ)
            }
            0 => self.queue_depth(),
            nr => nr,
        }
    }
    /// Requests of a hardware queue the device may have at once
    /// (`hctx->tags`).
    pub fn device_tags(&self) -> u32 {
        if self.scheduled.load(Ordering::Relaxed) {
            self.queue_depth()
        } else {
            self.nr_requests()
        }
    }
    /// The I/O scheduler; `None` for a disk that cannot have one, because
    /// requests do not go through a queue (`elv_support_iosched`).
    pub fn scheduler(&self) -> Option<Scheduler> {
        self.device_limits()?.queue?;
        Some(if self.scheduled.load(Ordering::Relaxed) {
            Scheduler::MqDeadline
        } else {
            Scheduler::None
        })
    }
    /// The scheduler's counters.
    pub fn sched_state(&self) -> Option<SchedState> {
        self.stage.sched_state()
    }
    /// A setting of the scheduler (`queue/iosched/`).
    pub fn sched_tunable(&self, which: Tunable) -> Option<i32> {
        self.stage.tunable(which, self.nr_requests())
    }
    /// `bdi->ra_pages`.
    pub fn ra_pages(&self) -> u32 {
        self.ra_pages.load(Ordering::Relaxed)
    }
    /// `bdi->io_pages`.
    pub fn io_pages(&self) -> u32 {
        self.io_pages.load(Ordering::Relaxed)
    }
    pub fn rotational(&self) -> bool {
        self.rotational.load(Ordering::Relaxed)
    }
    pub fn add_random(&self) -> bool {
        self.add_random.load(Ordering::Relaxed)
    }
    pub fn iostats(&self) -> bool {
        self.iostats.load(Ordering::Relaxed)
    }
    pub fn feature(&self, f: Feature) -> bool {
        self.flag(f).load(Ordering::Relaxed)
    }
    /// `queue_nomerges_show`: 2 = no merges, 1 = no extended merges.
    pub fn nomerges(&self) -> u8 {
        self.nomerges.load(Ordering::Relaxed)
    }
    /// `queue_rq_affinity_show`.
    pub fn rq_affinity(&self) -> u8 {
        self.rq_affinity.load(Ordering::Relaxed)
    }
    /// `max_user_sectors` (0 = none).
    pub fn max_user_sectors(&self) -> u32 {
        self.max_user_sectors.load(Ordering::Relaxed)
    }
    /// `discard_max_bytes` was set to 0: the queue takes no discards
    /// (`bdev_max_discard_sectors` is 0, so `submit_bio_noacct` fails
    /// them).
    pub fn discard_disabled(&self) -> bool {
        self.max_user_discard_sectors.load(Ordering::Relaxed) == 0
    }

    fn flag(&self, f: Feature) -> &AtomicBool {
        match f {
            Feature::Rotational => &self.rotational,
            Feature::AddRandom => &self.add_random,
            Feature::IoStats => &self.iostats,
            Feature::StableWrites => &self.stable_writes,
        }
    }

    // ── stores, validated as blk-sysfs.c validates them ──────────

    /// `queue_max_sectors_store` + `blk_validate_limits`.
    pub fn set_max_sectors_kb(&self, kb: u32) -> Result<(), KnobError> {
        // `lim->max_user_sectors = max_sectors_kb << 1` into an unsigned
        // int.
        let user = kb.wrapping_shl(1);
        if user != 0 && user < BLK_MIN_USER_SECTORS {
            return Err(KnobError::Invalid);
        }
        self.max_user_sectors.store(user, Ordering::Relaxed);
        self.commit();
        Ok(())
    }

    /// `queue_max_discard_sectors_store`: a whole number of granules.
    pub fn set_discard_max_bytes(&self, bytes: u32) -> Result<(), KnobError> {
        let granularity = self
            .device_limits()
            .ok_or(KnobError::NoDevice)?
            .discard_granularity();
        if bytes & granularity.wrapping_sub(1) != 0 {
            return Err(KnobError::Invalid);
        }
        self.max_user_discard_sectors
            .store(bytes >> 9, Ordering::Relaxed);
        self.commit();
        Ok(())
    }

    /// `queue_ra_store`: whole 4 KiB pages.
    pub fn set_read_ahead_kb(&self, kb: u32) {
        self.ra_pages.store(kb >> 2, Ordering::Relaxed);
    }

    /// `queue_requests_store`: `BLKDEV_MIN_RQ` at least, and at most the
    /// device's tags, or [`MAX_SCHED_RQ`] with a scheduler.
    pub fn set_nr_requests(&self, nr: u32) -> Result<(), KnobError> {
        self.stage.update_depth(|| {
            let given = nr;
            let nr = nr.max(BLKDEV_MIN_RQ);
            // Also what is shown, if a device has fewer tags than that.
            if [given, nr].contains(&self.nr_requests()) {
                return Ok(false);
            }
            let most = if self.scheduled.load(Ordering::Relaxed) {
                MAX_SCHED_RQ.max(self.nr_requests())
            } else {
                self.queue_depth()
            };
            if nr > most {
                return Err(KnobError::Invalid);
            }
            self.nr_requests.store(nr, Ordering::Relaxed);
            Ok(true)
        })?;
        // A larger depth lets waiting requests go now.
        self.stage.kick_all(self);
        Ok(())
    }

    /// `elevator_change`. `nr_requests` goes back to what the choice starts
    /// with.
    pub fn set_scheduler(&self, scheduler: Scheduler) {
        let on = scheduler == Scheduler::MqDeadline;
        self.stage.set_scheduler(on, self, || {
            self.scheduled.store(on, Ordering::Relaxed);
            self.nr_requests.store(0, Ordering::Relaxed);
        });
    }

    /// Change a setting of the scheduler, cut to its range.
    pub fn set_sched_tunable(&self, which: Tunable, value: i32) -> Result<(), KnobError> {
        if self.stage.set_tunable(which, value, self) {
            Ok(())
        } else {
            Err(KnobError::NoDevice)
        }
    }

    /// `queue_wc_store`.
    pub fn set_write_cache_disabled(&self, disabled: bool) {
        self.wc_disabled.store(disabled, Ordering::Relaxed);
        self.commit();
    }

    /// `queue_feature_store`.
    pub fn set_feature(&self, f: Feature, on: bool) {
        self.flag(f).store(on, Ordering::Relaxed);
        self.commit();
    }

    /// `queue_nomerges_store`: 2 = none, any other non-zero value = no
    /// extended merges.
    pub fn set_nomerges(&self, v: u32) {
        let flags = match v {
            0 => 0,
            2 => 2,
            _ => 1,
        };
        self.nomerges.store(flags, Ordering::Relaxed);
    }

    /// `queue_rq_affinity_store`: values other than 0–2 are accepted and
    /// ignored.
    pub fn set_rq_affinity(&self, v: u32) {
        if v <= 2 {
            self.rq_affinity.store(v as u8, Ordering::Relaxed);
        }
    }

    /// Feed one completion's timing to the entropy pool when the queue
    /// asks for it (`BLK_FEAT_ADD_RANDOM` → `add_disk_randomness`).
    pub(crate) fn note_completion(&self) {
        if self.add_random() {
            add_disk_randomness(self.disk);
        }
    }

    /// Start a per-task plug on this disk ([`crate::dispatch::Plug`]).
    pub fn plug(self: &Arc<Self>) -> crate::dispatch::Plug {
        crate::dispatch::Plug::start(self.clone())
    }

    /// Tags in use on each hardware queue, and requests waiting for one.
    pub fn tag_snapshot(&self) -> alloc::vec::Vec<(u32, usize)> {
        self.stage.snapshot()
    }

    /// Each of the `nr_hw_queues` hardware queues' tags: which numbers are
    /// in use (blk-mq debugfs `hctxN/tags_bitmap`).
    pub fn hctx_tags(&self) -> alloc::vec::Vec<crate::dispatch::HctxTags> {
        let mut tags = self.stage.hctx_tags();
        tags.resize(self.nr_hw_queues() as usize, Default::default());
        tags
    }

    /// `blk_mq_run_hw_queues`: dispatch what waits on every hardware queue
    /// while it has free tags.
    pub fn run_hw_queues(&self) {
        self.stage.kick_all(self);
    }
}

// ── request splitting (pure) ─────────────────────────────────────

/// Linux `get_max_io_size` for a read or write starting at `sector`: at
/// most `max_sectors`, ending on a physical-block boundary when that
/// still leaves something, else on a logical-block boundary. Sizes in
/// 512-byte sectors.
pub fn max_io_sectors(sector: u64, max_sectors: u32, pbs: u32, lbs: u32) -> u32 {
    let pbs = u64::from(pbs.max(1));
    let lbs = lbs.max(1);
    let start = sector % pbs;
    let end = start + u64::from(max_sectors);
    let end = end - end % pbs;
    if end > start {
        (end - start) as u32
    } else {
        max_sectors - max_sectors % lbs
    }
}

/// Cut a read or write of `total` sectors at `sector` into the lengths
/// (in sectors) of the requests `bio_split_rw` makes of it. One element
/// when it fits; empty for an empty request.
pub fn split_rw(
    sector: u64,
    total: u64,
    max_sectors: u32,
    pbs: u32,
    lbs: u32,
) -> alloc::vec::Vec<u64> {
    let mut out = alloc::vec::Vec::new();
    let mut at = sector;
    let mut left = total;
    while left > 0 {
        let max = u64::from(max_io_sectors(at, max_sectors, pbs, lbs));
        if max == 0 {
            // A limit below one logical block: nothing can split it.
            out.push(left);
            break;
        }
        let n = left.min(max);
        out.push(n);
        at += n;
        left -= n;
    }
    out
}

/// Cut a discard of `total` sectors at `sector` the way repeated
/// `__bio_split_discard` does: pieces of at most `max_discard_sectors`
/// (and of what one bio carries, `BIO_MAX_SIZE` rounded down to the
/// logical block), each ending on a `granularity`-sector boundary when
/// it is cut (the device's `discard_alignment` is 0). Sizes in sectors.
pub fn split_discard(
    sector: u64,
    total: u64,
    max_discard_sectors: u32,
    granularity: u32,
    lbs_bytes: u32,
) -> alloc::vec::Vec<u64> {
    let mut out = alloc::vec::Vec::new();
    let granularity = u64::from(granularity.max(1));
    let lbs_bytes = u64::from(lbs_bytes.max(512));
    let allowed = (BIO_MAX_SIZE - BIO_MAX_SIZE % lbs_bytes) >> 9;
    let mut max = u64::from(max_discard_sectors).min(allowed);
    max -= max % granularity;
    if max == 0 {
        if total > 0 {
            out.push(total);
        }
        return out;
    }
    let mut at = sector;
    let mut left = total;
    while left > 0 {
        if left <= max {
            out.push(left);
            break;
        }
        let mut split = max;
        // If the next piece would start misaligned, stop this one at the
        // previous granule boundary.
        let tmp = (at + split) % granularity;
        if split > tmp {
            split -= tmp;
        }
        out.push(split);
        at += split;
        left -= split;
    }
    out
}

// ── the entropy input ────────────────────────────────────────────

/// `fn(num, cycles)`: mix one device event into the entropy pool.
pub type RandomnessHook = fn(u32, u64);

static RANDOMNESS: AtomicUsize = AtomicUsize::new(0);

/// Install the entropy pool's device-timing input (Linux
/// `add_disk_randomness` → `add_timer_randomness`); returns the previous
/// one. `None` removes it. The pool installs it at boot; tests swap it.
pub fn install_disk_randomness(hook: Option<RandomnessHook>) -> Option<RandomnessHook> {
    let new = hook.map_or(0, |h| h as usize);
    let old = RANDOMNESS.swap(new, Ordering::AcqRel);
    if old == 0 {
        None
    } else {
        // SAFETY: the slot only ever holds 0 or a `RandomnessHook`.
        Some(unsafe { core::mem::transmute::<usize, RandomnessHook>(old) })
    }
}

/// `add_disk_randomness(disk)`: the event number is `0x100 + disk` (Linux
/// uses `0x100 + disk_devt`), the timing the cycle counter.
fn add_disk_randomness(disk: u64) {
    let addr = RANDOMNESS.load(Ordering::Acquire);
    if addr == 0 {
        return;
    }
    // SAFETY: as in `install_disk_randomness`.
    let hook: RandomnessHook = unsafe { core::mem::transmute::<usize, RandomnessHook>(addr) };
    hook(0x100u32.wrapping_add(disk as u32), narf_time::now_cycles());
}

// ── lookups ──────────────────────────────────────────────────────

/// The queue knobs of registered device `name` (a partition's are its
/// disk's), with their defaults taken.
pub fn knobs_of(name: &str) -> Option<Arc<QueueKnobs>> {
    let (knobs, dev) = crate::registry::knobs_by_name(name)?;
    knobs.ensure(&*dev);
    Some(knobs)
}

/// `(bdi->ra_pages, bdi->io_pages)` of registered device `name`: what a
/// file on it starts its read-ahead window from (`file_ra_state_init`,
/// `ractl_max_pages`).
pub fn ra_pages_of(name: &str) -> Option<(u32, u32)> {
    knobs_of(name).map(|k| (k.ra_pages(), k.io_pages()))
}
