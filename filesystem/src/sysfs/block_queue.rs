// SPDX-License-Identifier: GPL-2.0-or-later
// SPDX-FileCopyrightText: NARF contributors
// Linux block sysfs ABI: block/blk-sysfs.c (queue_*_show/store), block/genhd.c
// (disk_*_show, part_inflight_show), block/partitions/core.c (part_*_show),
// block/disk-events.c and block/blk-settings.c::blk_validate_limits.
// Linux kernel credits: see LICENSES.md.

//! `/sys/block/<disk>/queue/` and the gendisk / partition attributes around
//! it — what `lsblk` (`PHY-SEC`, `MIN-IO`, `ROTA`, `DISC-*`, `RQ-SIZE`, `RA`,
//! `WSAME`, `START`, `ALIGNMENT`), partitioners and mkfs read.
//!
//! Read-only limits come live from the registered device: its logical block
//! size, its [`narf_block::BlockTopology`] (physical block, I/O hints,
//! rotation, discard and write-zeroes reach), its write-cache capabilities and,
//! when it has one, its submission queue's [`narf_block::QueueLimits`]
//! (transfer, segment and tag limits). Writable knobs are validated exactly as
//! Linux validates them and keep their value per registration (keyed by
//! [`narf_block::disk_policy::DevId`], so a re-registered disk starts from its
//! own defaults); each knob without a NARF consumer says so in a `LINUX-GAP`
//! note.

use alloc::collections::BTreeMap;
use alloc::format;
use alloc::string::{String, ToString};
use alloc::sync::{Arc, Weak};
use core::sync::atomic::{AtomicBool, AtomicU32, AtomicU8, Ordering};

use narf_block::disk_policy::DevId;
use narf_block::registry::{BlockDeviceSync, RegisteredBlockDevice};
use narf_lib::sync::IrqSafeSpinLock;

use super::{
    get_or_create_child, kobject_add_attr, kobject_add_writable_attr, kstrtoull10, Kobject,
};
use crate::FsError;

/// Linux `BLK_DEF_MAX_SECTORS_CAP` (block/blk.h): the default
/// `max_sectors` cap, 4 MiB in 512-byte sectors.
const BLK_DEF_MAX_SECTORS_CAP: u32 = (4 << 20) >> 9;
/// Linux `BLK_MIN_SEGMENT_SIZE` (block/blk.h) in sectors: the smallest
/// `max_sectors_kb` a user may set.
const BLK_MIN_USER_SECTORS: u32 = 4096 / 512;
/// Linux `BLKDEV_MIN_RQ` (include/linux/blkdev.h).
const BLKDEV_MIN_RQ: u32 = 4;
/// Linux `VM_READAHEAD_PAGES` (include/linux/pagemap.h): 128 KiB.
const VM_READAHEAD_KB: u64 = 128;
/// Linux `DISK_MAX_PARTS` (include/linux/blkdev.h).
const DISK_MAX_PARTS: u32 = 256;

/// One snapshot of a device's limits, read through its registry guard.
struct Limits {
    lbs: u32,
    topo: narf_block::BlockTopology,
    caps: narf_block::BlockCaps,
    discard: bool,
    queue: Option<narf_block::QueueLimits>,
}

impl Limits {
    fn read(dev: &dyn BlockDeviceSync) -> Self {
        Self {
            lbs: dev.lba_size().max(512),
            topo: dev.topology(),
            caps: dev.capabilities(),
            discard: dev.supports_trim(),
            queue: dev.queue().map(|q| q.limits()),
        }
    }

    fn of(dev: &Weak<dyn BlockDeviceSync>) -> Option<Self> {
        dev.upgrade().map(|dev| Self::read(&*dev))
    }

    fn lbs_sectors(&self) -> u32 {
        (self.lbs / 512).max(1)
    }

    fn physical(&self) -> u32 {
        self.topo.physical(self.lbs)
    }

    /// `max_hw_sectors` after `blk_validate_limits`: the submission
    /// queue's transfer limit, or the synchronous interface's
    /// `u16::MAX` blocks per call, rounded down to the logical block.
    fn max_hw_sectors(&self) -> u32 {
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
    fn max_sectors(&self, user: u32) -> u32 {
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
        sectors - sectors % self.lbs_sectors()
    }

    /// One request carries one contiguous buffer through the synchronous
    /// interface; a submission queue states its own segment limits.
    fn max_segments(&self) -> u32 {
        self.queue.map_or(1, |q| q.max_segments)
    }

    fn max_segment_size(&self) -> u32 {
        self.queue
            .map_or(self.max_hw_sectors().saturating_mul(512), |q| {
                q.max_segment_bytes
            })
    }

    /// Requests in flight at once: the queue set's tags, or one for a
    /// device every request reaches synchronously.
    fn queue_depth(&self) -> u32 {
        self.queue.map_or(1, |q| q.queue_depth.max(1))
    }

    /// `max_hw_discard_sectors`: 0 unless the device really deallocates.
    /// A driver that discards without stating a reach takes any range
    /// (`BlockDeviceSync::trim` is unbounded), which Linux's 32-bit
    /// sector count caps at `UINT_MAX`.
    fn max_hw_discard_sectors(&self) -> u32 {
        match (self.discard, self.topo.max_discard_sectors) {
            (false, _) => 0,
            (true, 0) => u32::MAX,
            (true, n) => n,
        }
    }

    fn discard_granularity(&self) -> u32 {
        if self.max_hw_discard_sectors() == 0 {
            0
        } else {
            self.topo.discard_granularity_bytes(self.lbs)
        }
    }
}

/// The user-writable queue knobs of one registration.
#[derive(Debug)]
struct Tunables {
    /// `queue_limits::max_user_sectors` (0 = no user cap).
    max_user_sectors: AtomicU32,
    /// `queue_limits::max_user_discard_sectors`.
    max_user_discard_sectors: AtomicU32,
    /// `bdi->ra_pages` in 4 KiB pages.
    ra_pages: AtomicU32,
    /// `q->nr_requests` (0 = the queue depth, as at allocation).
    nr_requests: AtomicU32,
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
}

impl Tunables {
    /// The values Linux starts a queue with, from the device's limits.
    fn new(l: &Limits) -> Self {
        // `blk_apply_bdi_limits`: twice the optimal I/O, or twice the
        // largest request for a rotational disk that states none, but
        // never under `VM_READAHEAD_PAGES`.
        let mut io_opt = u64::from(l.topo.opt_io(l.lbs));
        if io_opt == 0 && l.topo.rotational {
            io_opt = u64::from(l.max_sectors(0)) << 9;
        }
        let ra_kb = ((io_opt * 2) >> 10).max(VM_READAHEAD_KB);
        Self {
            max_user_sectors: AtomicU32::new(0),
            max_user_discard_sectors: AtomicU32::new(u32::MAX),
            ra_pages: AtomicU32::new(u32::try_from(ra_kb >> 2).unwrap_or(u32::MAX)),
            nr_requests: AtomicU32::new(0),
            wc_disabled: AtomicBool::new(false),
            rotational: AtomicBool::new(l.topo.rotational),
            add_random: AtomicBool::new(false),
            // blk-mq queues start with `BLK_FEAT_IO_STAT`.
            iostats: AtomicBool::new(true),
            stable_writes: AtomicBool::new(false),
            nomerges: AtomicU8::new(0),
            // `QUEUE_FLAG_MQ_DEFAULT` carries `QUEUE_FLAG_SAME_COMP`.
            rq_affinity: AtomicU8::new(u8::from(l.queue.is_some())),
        }
    }
}

/// Knob state by registration. Pruned on every block refresh.
static TUNABLES: IrqSafeSpinLock<BTreeMap<DevId, Arc<Tunables>>> =
    IrqSafeSpinLock::new(BTreeMap::new());

fn tunables(id: DevId, dev: &dyn BlockDeviceSync) -> Arc<Tunables> {
    if let Some(t) = TUNABLES.lock().get(&id) {
        return t.clone();
    }
    // Read the device without the map lock held: a driver's limits may
    // take its own locks.
    let fresh = Arc::new(Tunables::new(&Limits::read(dev)));
    TUNABLES.lock().entry(id).or_insert(fresh).clone()
}

/// Drop the knobs of registrations that are gone.
pub(super) fn prune(live: &[DevId]) {
    TUNABLES.lock().retain(|id, _| live.contains(id));
}

/// `queue_var_store`: `kstrtoul(page, 10, ..)`, rejecting anything past
/// `UINT_MAX`.
fn queue_var_store(buf: &[u8]) -> Result<u32, FsError> {
    u32::try_from(kstrtoull10(buf)?).map_err(|_| FsError::InvalidData)
}

fn line(v: impl core::fmt::Display) -> String {
    format!("{v}\n")
}

/// Add a read-only attribute computed from the device's live limits.
fn limit_attr(
    kobj: &Kobject,
    name: &'static str,
    dev: &Weak<dyn BlockDeviceSync>,
    show: impl Fn(&Limits) -> String + Send + Sync + 'static,
) {
    let dev = dev.clone();
    kobject_add_attr(kobj, name, move || {
        Limits::of(&dev).map_or_else(|| line(0), |l| show(&l))
    });
}

/// A Linux `QUEUE_SYSFS_FEATURE` read-write flag (`queue_feature_store`).
fn feature_attr(
    kobj: &Kobject,
    name: &'static str,
    t: &Arc<Tunables>,
    flag: fn(&Tunables) -> &AtomicBool,
) {
    let show = t.clone();
    let store = t.clone();
    kobject_add_writable_attr(
        kobj,
        name,
        move || line(u8::from(flag(&show).load(Ordering::Relaxed))),
        move |buf| {
            let v = queue_var_store(buf)?;
            flag(&store).store(v != 0, Ordering::Relaxed);
            Ok(())
        },
    );
}

/// Populate a whole disk's `queue/` directory (`blk_register_queue`).
fn add_queue_attrs(queue: &Arc<Kobject>, entry: &RegisteredBlockDevice) {
    let t = tunables(entry.dev_id, &*entry.dev);
    let dev: Weak<dyn BlockDeviceSync> = Arc::downgrade(&entry.dev);

    // No elevator is attached to any NARF queue.
    kobject_add_attr(queue, "scheduler", || "none\n".to_string());
    let logical = dev.clone();
    kobject_add_attr(queue, "logical_block_size", move || {
        line(logical.upgrade().map_or(0, |d| d.lba_size()))
    });
    limit_attr(queue, "hw_sector_size", &dev, |l| line(l.lbs));
    limit_attr(queue, "physical_block_size", &dev, |l| line(l.physical()));
    limit_attr(queue, "minimum_io_size", &dev, |l| {
        line(l.topo.min_io(l.lbs))
    });
    limit_attr(queue, "optimal_io_size", &dev, |l| {
        line(l.topo.opt_io(l.lbs))
    });
    limit_attr(queue, "max_hw_sectors_kb", &dev, |l| {
        line(l.max_hw_sectors() >> 1)
    });
    limit_attr(queue, "max_segments", &dev, |l| line(l.max_segments()));
    limit_attr(queue, "max_segment_size", &dev, |l| {
        line(l.max_segment_size())
    });
    limit_attr(queue, "chunk_sectors", &dev, |_| line(0));
    limit_attr(queue, "discard_granularity", &dev, |l| {
        line(l.discard_granularity())
    });
    limit_attr(queue, "discard_max_hw_bytes", &dev, |l| {
        line(u64::from(l.max_hw_discard_sectors()) << 9)
    });
    // Deprecated constants (`QUEUE_SYSFS_SHOW_CONST`), still read by lsblk.
    limit_attr(queue, "discard_zeroes_data", &dev, |_| line(0));
    limit_attr(queue, "write_same_max_bytes", &dev, |_| line(0));
    limit_attr(queue, "write_zeroes_max_bytes", &dev, |l| {
        line(u64::from(l.topo.max_write_zeroes_sectors) << 9)
    });
    // `blk_validate_limits` drops FUA from a device without a write cache.
    limit_attr(queue, "fua", &dev, |l| {
        line(u8::from(l.caps.fua && l.caps.volatile_cache))
    });
    // NARF drives no zoned (ZBC / ZNS) or DAX device.
    limit_attr(queue, "zoned", &dev, |_| "none\n".to_string());
    limit_attr(queue, "dax", &dev, |_| line(0));

    // max_sectors_kb: `queue_max_sectors_store` + `blk_validate_limits`.
    // LINUX-GAP: the block layer splits requests at the device's own
    // transfer limit (`QueueLimits::max_transfer_bytes`); a lower user cap
    // is validated and reported but does not shrink NARF's requests.
    {
        let (show_dev, show_t) = (dev.clone(), t.clone());
        let (store_dev, store_t) = (dev.clone(), t.clone());
        kobject_add_writable_attr(
            queue,
            "max_sectors_kb",
            move || {
                let user = show_t.max_user_sectors.load(Ordering::Relaxed);
                line(Limits::of(&show_dev).map_or(0, |l| l.max_sectors(user)) >> 1)
            },
            move |buf| {
                let kb = queue_var_store(buf)?;
                // `lim->max_user_sectors = max_sectors_kb << 1` into an
                // unsigned int.
                let user = kb.wrapping_shl(1);
                if user != 0 && user < BLK_MIN_USER_SECTORS {
                    return Err(FsError::InvalidData);
                }
                if store_dev.upgrade().is_none() {
                    return Err(FsError::NoDevice);
                }
                store_t.max_user_sectors.store(user, Ordering::Relaxed);
                Ok(())
            },
        );
    }

    // discard_max_bytes: `queue_max_discard_sectors_store`.
    // LINUX-GAP: `BlockDeviceSync::trim` ranges are not split at the user
    // cap; the value is validated and reported only.
    {
        let (show_dev, show_t) = (dev.clone(), t.clone());
        let (store_dev, store_t) = (dev.clone(), t.clone());
        kobject_add_writable_attr(
            queue,
            "discard_max_bytes",
            move || {
                let user = show_t.max_user_discard_sectors.load(Ordering::Relaxed);
                let hw = Limits::of(&show_dev).map_or(0, |l| l.max_hw_discard_sectors());
                line(u64::from(hw.min(user)) << 9)
            },
            move |buf| {
                let bytes = queue_var_store(buf)?;
                let granularity = Limits::of(&store_dev)
                    .ok_or(FsError::NoDevice)?
                    .discard_granularity();
                if bytes & granularity.wrapping_sub(1) != 0 {
                    return Err(FsError::InvalidData);
                }
                store_t
                    .max_user_discard_sectors
                    .store(bytes >> 9, Ordering::Relaxed);
                Ok(())
            },
        );
    }

    // read_ahead_kb: `queue_ra_store` keeps whole 4 KiB pages.
    // LINUX-GAP: NARF's page cache does no block-device read-ahead; the
    // window is stored and reported only.
    {
        let (show_t, store_t) = (t.clone(), t.clone());
        kobject_add_writable_attr(
            queue,
            "read_ahead_kb",
            move || line(u64::from(show_t.ra_pages.load(Ordering::Relaxed)) << 2),
            move |buf| {
                let kb = queue_var_store(buf)?;
                store_t.ra_pages.store(kb >> 2, Ordering::Relaxed);
                Ok(())
            },
        );
    }

    // nr_requests: `queue_requests_store` with no elevator.
    // LINUX-GAP: the driver's tag count is not resized; a smaller value
    // is validated and reported only.
    {
        let (show_dev, show_t) = (dev.clone(), t.clone());
        let (store_dev, store_t) = (dev.clone(), t.clone());
        kobject_add_writable_attr(
            queue,
            "nr_requests",
            move || {
                let depth = Limits::of(&show_dev).map_or(0, |l| l.queue_depth());
                match show_t.nr_requests.load(Ordering::Relaxed) {
                    0 => line(depth),
                    nr => line(nr),
                }
            },
            move |buf| {
                let mut nr = queue_var_store(buf)?;
                let depth = Limits::of(&store_dev)
                    .ok_or(FsError::NoDevice)?
                    .queue_depth();
                let current = match store_t.nr_requests.load(Ordering::Relaxed) {
                    0 => depth,
                    nr => nr,
                };
                if nr == current {
                    return Ok(());
                }
                nr = nr.max(BLKDEV_MIN_RQ);
                if nr > depth {
                    return Err(FsError::InvalidData);
                }
                store_t.nr_requests.store(nr, Ordering::Relaxed);
                Ok(())
            },
        );
    }

    // write_cache: `queue_wc_show` / `queue_wc_store`.
    // LINUX-GAP: declaring the cache "write through" does not stop NARF
    // from issuing flushes (the safe direction); it is reported only.
    {
        let (show_dev, show_t) = (dev.clone(), t.clone());
        let store_t = t.clone();
        kobject_add_writable_attr(
            queue,
            "write_cache",
            move || {
                let cache = Limits::of(&show_dev).is_some_and(|l| l.caps.volatile_cache);
                if cache && !show_t.wc_disabled.load(Ordering::Relaxed) {
                    "write back\n".to_string()
                } else {
                    "write through\n".to_string()
                }
            },
            move |buf| {
                let disable = if buf.starts_with(b"write back") {
                    false
                } else if buf.starts_with(b"write through") || buf.starts_with(b"none") {
                    true
                } else {
                    return Err(FsError::InvalidData);
                };
                store_t.wc_disabled.store(disable, Ordering::Relaxed);
                Ok(())
            },
        );
    }

    // LINUX-GAP: no I/O scheduler or allocator consults rotational,
    // and stable_writes has no page-cache consumer.
    feature_attr(queue, "rotational", &t, |t| &t.rotational);
    feature_attr(queue, "stable_writes", &t, |t| &t.stable_writes);
    // LINUX-GAP: block completions never feed the entropy pool.
    feature_attr(queue, "add_random", &t, |t| &t.add_random);
    // LINUX-GAP: `stat` / `/proc/diskstats` accounting stays on.
    feature_attr(queue, "iostats", &t, |t| &t.iostats);

    // nomerges: `queue_nomerges_store` (2 = none, other non-zero = no
    // extended merges). LINUX-GAP: NARF's block layer merges no requests.
    {
        let (show_t, store_t) = (t.clone(), t.clone());
        kobject_add_writable_attr(
            queue,
            "nomerges",
            move || line(show_t.nomerges.load(Ordering::Relaxed)),
            move |buf| {
                let v = queue_var_store(buf)?;
                let flags = match v {
                    0 => 0,
                    2 => 2,
                    _ => 1,
                };
                store_t.nomerges.store(flags, Ordering::Relaxed);
                Ok(())
            },
        );
    }

    // rq_affinity: `queue_rq_affinity_store`; values other than 0–2 are
    // accepted and ignored. LINUX-GAP: completions run where the driver's
    // interrupt lands.
    {
        let (show_t, store_t) = (t.clone(), t.clone());
        kobject_add_writable_attr(
            queue,
            "rq_affinity",
            move || line(show_t.rq_affinity.load(Ordering::Relaxed)),
            move |buf| {
                let v = queue_var_store(buf)?;
                if v <= 2 {
                    store_t.rq_affinity.store(v as u8, Ordering::Relaxed);
                }
                Ok(())
            },
        );
    }

    // io_poll: `queue_poll_show` / `queue_poll_store` — no NARF queue
    // offers polled completion (`BLK_FEAT_POLL`), so a write is EINVAL.
    kobject_add_writable_attr(
        queue,
        "io_poll",
        || line(0),
        |buf| {
            queue_var_store(buf)?;
            Err(FsError::InvalidData)
        },
    );
}

/// `sscanf(buf, "%ld", ..)` as `disk_events_poll_msecs_store` parses it:
/// leading whitespace, an optional sign, at least one digit; trailing
/// bytes are ignored.
fn scan_long(buf: &[u8]) -> Option<i64> {
    let s = core::str::from_utf8(buf).ok()?.trim_start();
    let (neg, digits) = match s.as_bytes().first() {
        Some(b'-') => (true, &s[1..]),
        Some(b'+') => (false, &s[1..]),
        _ => (false, s),
    };
    let end = digits
        .bytes()
        .position(|b| !b.is_ascii_digit())
        .unwrap_or(digits.len());
    let v: i64 = digits[..end].parse().ok()?;
    Some(if neg { -v } else { v })
}

/// `inflight`: requests at the device by direction (`part_inflight_show`).
fn add_inflight(kobj: &Kobject, entry: &RegisteredBlockDevice) {
    let stats = entry.stats.clone();
    kobject_add_attr(kobj, "inflight", move || {
        let [r, w] = stats.inflight_rw();
        format!("{:8} {:8}\n", r as u32, w as u32)
    });
}

/// The gendisk attributes of a whole disk (`disk_attrs`, `disk_events_attrs`).
pub(super) fn add_disk_attrs(kobj: &Arc<Kobject>, entry: &RegisteredBlockDevice, no_part: bool) {
    let dev: Weak<dyn BlockDeviceSync> = Arc::downgrade(&entry.dev);
    add_inflight(kobj, entry);
    // `bdev_alignment_offset(disk->part0)` / `bdev_discard_alignment`:
    // the whole disk's own offsets (a device stacked on a window carries
    // its window's alignment as its own, `BlockTopology::stacked`).
    limit_attr(kobj, "alignment_offset", &dev, |l| {
        line(l.topo.alignment_offset_at(l.lbs, 0) as i32)
    });
    limit_attr(kobj, "discard_alignment", &dev, |_| line(0));
    limit_attr(kobj, "capability", &dev, |_| line(0));
    // Every NARF disk numbers its partitions from the extended range
    // (`BLOCK_EXT_MAJOR`), so `disk->minors` is 0 and up to
    // `DISK_MAX_PARTS` partitions are allowed — except a device-mapper
    // disk, which Linux allocates one minor with `GENHD_FL_NO_PART`.
    let (range, ext_range) = if no_part { (1, 1) } else { (0, DISK_MAX_PARTS) };
    kobject_add_attr(kobj, "range", move || line(range));
    kobject_add_attr(kobj, "ext_range", move || line(ext_range));
    kobject_add_attr(kobj, "hidden", || line(0));
    // `diskseq`: the never-reused sequence number of this disk
    // registration (Linux `inc_diskseq`), the registry's `DiskId`.
    let seq = entry.disk;
    kobject_add_attr(kobj, "diskseq", move || line(seq));
    // No NARF disk reports media-change or eject events and none is
    // polled (`disk->ev` is NULL): both event lists are empty and
    // `events_poll_msecs` is -1, its store ENODEV once validated.
    kobject_add_attr(kobj, "events", String::new);
    kobject_add_attr(kobj, "events_async", String::new);
    kobject_add_writable_attr(
        kobj,
        "events_poll_msecs",
        || "-1\n".to_string(),
        |buf| {
            let interval = scan_long(buf).ok_or(FsError::InvalidData)?;
            if interval < 0 && interval != -1 {
                return Err(FsError::InvalidData);
            }
            Err(FsError::NoDevice)
        },
    );
    let removable = dev.clone();
    kobject_add_attr(kobj, "removable", move || {
        line(u8::from(
            Limits::of(&removable).is_some_and(|l| l.topo.removable),
        ))
    });
    let queue = get_or_create_child(kobj, "queue");
    add_queue_attrs(&queue, entry);
}

/// The attributes of a partition (`part_attrs`): its start and its
/// alignment relative to the disk's physical blocks and discard granules.
pub(super) fn add_partition_attrs(kobj: &Arc<Kobject>, entry: &RegisteredBlockDevice) {
    let dev: Weak<dyn BlockDeviceSync> = Arc::downgrade(&entry.dev);
    add_inflight(kobj, entry);
    limit_attr(kobj, "start", &dev, |l| line(l.topo.start_sector));
    limit_attr(kobj, "alignment_offset", &dev, |l| {
        line(l.topo.alignment_offset_at(l.lbs, l.topo.start_sector))
    });
    limit_attr(kobj, "discard_alignment", &dev, |l| {
        if l.max_hw_discard_sectors() == 0 {
            line(0)
        } else {
            line(l.topo.discard_alignment_at(l.lbs, l.topo.start_sector))
        }
    });
}

// ── Smoke tests ───────────────────────────────────────────────────────

/// A disk whose identify data reports a 4 KiB physical sector behind
/// 512-byte logical blocks, rotation and a 1024-sector TRIM reach.
#[derive(Debug)]
pub(super) struct TopoDisk;

impl BlockDeviceSync for TopoDisk {
    fn lba_size(&self) -> u32 {
        512
    }
    fn capacity(&self) -> u64 {
        1 << 16
    }
    fn read(&self, _: u64, _: u16, _: &mut [u8]) -> Result<(), narf_block::BlockIoError> {
        Ok(())
    }
    fn write(&self, _: u64, _: u16, _: &[u8]) -> Result<(), narf_block::BlockIoError> {
        Ok(())
    }
    fn supports_trim(&self) -> bool {
        true
    }
    fn trim(&self, _: u64, _: u64) -> Result<(), narf_block::BlockIoError> {
        Ok(())
    }
    fn topology(&self) -> narf_block::BlockTopology {
        narf_block::BlockTopology {
            physical_block_size: 4096,
            rotational: true,
            max_discard_sectors: 1024,
            ..Default::default()
        }
    }
}

fn smoke_sysfs_block_queue_limits_and_knobs() -> narf_kernel_test::TestResult {
    use narf_kernel_test::TestResult;
    super::__reset_for_test();
    let snap = narf_block::registry::__snapshot_for_test();
    narf_block::registry::__reset_for_test();
    // The guard offers discard only where writes are allowed.
    use narf_block::disk_policy::{DiskPolicy, __set_policy_for_test};
    __set_policy_for_test(Some(DiskPolicy::All));
    let disk: Arc<dyn BlockDeviceSync> = Arc::new(TopoDisk);
    narf_block::registry::register_block_device("smoke-topo0", disk.clone());
    narf_block::registry::register_partition_device(
        "smoke-topo0p1",
        "smoke-topo0",
        Arc::new(narf_block::partition::PartitionBlockDevice::new(
            disk, 2047, 4096,
        )),
        None,
    );
    super::refresh_block_devices();
    let result = (|| -> Result<(), &'static str> {
        let virt = super::get_root()
            .get_child("devices")
            .and_then(|d| d.get_child("virtual"))
            .and_then(|d| d.get_child("block"))
            .ok_or("no virtual block dir")?;
        let node = virt.get_child("smoke-topo0").ok_or("disk node")?;
        let part = node.get_child("smoke-topo0p1").ok_or("partition node")?;
        let queue = node.get_child("queue").ok_or("queue dir")?;
        let read = |k: &Kobject, a: &str| k.attr_show(a).unwrap_or_default();
        for (attr, want) in [
            ("hw_sector_size", "512\n"),
            ("logical_block_size", "512\n"),
            ("physical_block_size", "4096\n"),
            ("minimum_io_size", "4096\n"),
            ("optimal_io_size", "0\n"),
            ("rotational", "1\n"),
            ("discard_granularity", "4096\n"),
            ("discard_max_hw_bytes", "524288\n"),
            ("discard_max_bytes", "524288\n"),
            ("discard_zeroes_data", "0\n"),
            ("write_zeroes_max_bytes", "0\n"),
            // Synchronous device: u16::MAX blocks per call, one segment.
            ("max_hw_sectors_kb", "32767\n"),
            ("max_sectors_kb", "4096\n"),
            ("max_segments", "1\n"),
            ("nr_requests", "1\n"),
            // Rotational without io_opt: twice the 4 MiB request size.
            ("read_ahead_kb", "8192\n"),
            ("write_cache", "write through\n"),
            ("fua", "0\n"),
            ("zoned", "none\n"),
            ("dax", "0\n"),
            ("io_poll", "0\n"),
            ("nomerges", "0\n"),
            ("rq_affinity", "0\n"),
            ("iostats", "1\n"),
            ("add_random", "0\n"),
            ("stable_writes", "0\n"),
            ("chunk_sectors", "0\n"),
        ] {
            if read(&queue, attr) != want {
                return Err("queue attribute differs from blk-sysfs");
            }
        }
        let store = |a: &str, v: &[u8]| queue.attr_store(a, v).unwrap_or(Ok(()));
        if store("max_sectors_kb", b"2\n") != Err(FsError::InvalidData)
            || store("max_sectors_kb", b"64\n").is_err()
            || read(&queue, "max_sectors_kb") != "64\n"
            || store("max_sectors_kb", b"0\n").is_err()
            || read(&queue, "max_sectors_kb") != "4096\n"
        {
            return Err("max_sectors_kb store must clamp like queue_max_sectors_store");
        }
        if store("read_ahead_kb", b"130\n").is_err() || read(&queue, "read_ahead_kb") != "128\n" {
            return Err("read_ahead_kb keeps whole pages");
        }
        if store("nr_requests", b"1\n").is_err()
            || store("nr_requests", b"8\n") != Err(FsError::InvalidData)
        {
            return Err("nr_requests is bounded by the queue depth");
        }
        if store("discard_max_bytes", b"1000\n") != Err(FsError::InvalidData)
            || store("discard_max_bytes", b"8192\n").is_err()
            || read(&queue, "discard_max_bytes") != "8192\n"
        {
            return Err("discard_max_bytes must be a granule multiple");
        }
        if store("rotational", b"0\n").is_err()
            || read(&queue, "rotational") != "0\n"
            || store("write_cache", b"bogus\n") != Err(FsError::InvalidData)
            || store("write_cache", b"write back\n").is_err()
            || store("io_poll", b"1\n") != Err(FsError::InvalidData)
            || store("nomerges", b"7\n").is_err()
            || read(&queue, "nomerges") != "1\n"
        {
            return Err("feature knobs must store like Linux");
        }
        let entry = narf_block::block_devices()
            .into_iter()
            .find(|e| e.name == "smoke-topo0")
            .ok_or("registry entry")?;
        if read(&node, "diskseq") != format!("{}\n", entry.disk)
            || read(&node, "inflight") != "       0        0\n"
            || read(&node, "alignment_offset") != "0\n"
            || read(&node, "range") != "0\n"
            || read(&node, "ext_range") != "256\n"
            || !read(&node, "events").is_empty()
            || read(&node, "events_poll_msecs") != "-1\n"
            || node.attr_store("events_poll_msecs", b"-5\n") != Some(Err(FsError::InvalidData))
            || node.attr_store("events_poll_msecs", b"100\n") != Some(Err(FsError::NoDevice))
        {
            return Err("gendisk attributes differ from genhd.c");
        }
        // 2047 is one sector short of a 4 KiB boundary.
        if read(&part, "start") != "2047\n"
            || read(&part, "alignment_offset") != "512\n"
            || read(&part, "discard_alignment") != "512\n"
            || part.get_child("queue").is_some()
            || part.has_attr("removable")
            || read(&queue, "scheduler") != "none\n"
        {
            return Err("partition attributes differ from partitions/core.c");
        }
        Ok(())
    })();
    __set_policy_for_test(None);
    narf_block::registry::__restore_for_test(snap);
    super::__reset_for_test();
    match result {
        Ok(()) => TestResult::Pass,
        Err(why) => TestResult::Fail(why),
    }
}
narf_kernel_test::kernel_test_in!(
    "filesystem/sysfs/block-queue",
    smoke_sysfs_block_queue_limits_and_knobs
);
