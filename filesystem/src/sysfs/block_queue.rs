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
//! (transfer, segment and tag limits). The writable knobs are the disk's
//! [`narf_block::QueueKnobs`] — the state the block layer enforces (request
//! splitting, tag depth, merging, write-cache stripping, accounting, entropy
//! input) and the page cache sizes its read-ahead from — validated exactly as
//! Linux validates them. A re-registered disk starts from its own defaults.

use alloc::format;
use alloc::string::{String, ToString};
use alloc::sync::Arc;
use narf_lib::tcb_arena::{TcbArc, TcbWeak};

use narf_block::knobs::{DeviceLimits, Feature, KnobError, QueueKnobs, Scheduler};
use narf_block::mq_deadline::Tunable;
use narf_block::registry::{BlockDeviceSync, RegisteredBlockDevice};
use narf_lib::sync::IrqSafeSpinLock;

use super::{
    get_or_create_child, kobject_add_attr, kobject_add_writable_attr, kstrtoull10, Kobject,
    SettleRemovals,
};
use crate::FsError;

/// Linux `DISK_MAX_PARTS` (include/linux/blkdev.h).
const DISK_MAX_PARTS: u32 = 256;

fn limits_of(dev: &TcbWeak<dyn BlockDeviceSync>) -> Option<DeviceLimits> {
    dev.upgrade().map(|dev| DeviceLimits::read(&*dev))
}

/// `queue_var_store`: `kstrtoul(page, 10, ..)`, rejecting anything past
/// `UINT_MAX`.
fn queue_var_store(buf: &[u8]) -> Result<u32, FsError> {
    u32::try_from(kstrtoull10(buf)?).map_err(|_| FsError::InvalidData)
}

fn line(v: impl core::fmt::Display) -> String {
    format!("{v}\n")
}

fn knob_err(e: KnobError) -> FsError {
    match e {
        KnobError::Invalid => FsError::InvalidData,
        KnobError::NoDevice => FsError::NoDevice,
    }
}

/// Add a read-only attribute computed from the device's live limits.
fn limit_attr(
    kobj: &Kobject,
    name: &'static str,
    dev: &TcbWeak<dyn BlockDeviceSync>,
    show: impl Fn(&DeviceLimits) -> String + Send + Sync + 'static,
) {
    let dev = dev.clone();
    kobject_add_attr(kobj, name, move || {
        limits_of(&dev).map_or_else(|| line(0), |l| show(&l))
    });
}

/// The disk's knobs with its limits re-read; `None` once the device is
/// gone.
fn live(dev: &TcbWeak<dyn BlockDeviceSync>, knobs: &Arc<QueueKnobs>) -> Option<Arc<QueueKnobs>> {
    let dev = dev.upgrade()?;
    knobs.refresh(&*dev);
    Some(knobs.clone())
}

/// A read-write knob: `show` and `store` see the disk's knobs, live.
fn knob_attr(
    kobj: &Kobject,
    name: &'static str,
    dev: &TcbWeak<dyn BlockDeviceSync>,
    knobs: &Arc<QueueKnobs>,
    show: impl Fn(&QueueKnobs) -> String + Send + Sync + 'static,
    store: impl Fn(&QueueKnobs, &[u8]) -> Result<(), FsError> + Send + Sync + 'static,
) {
    let (show_dev, show_k) = (dev.clone(), knobs.clone());
    let (store_dev, store_k) = (dev.clone(), knobs.clone());
    kobject_add_writable_attr(
        kobj,
        name,
        move || live(&show_dev, &show_k).map_or_else(|| line(0), |k| show(&k)),
        move |buf| {
            let k = live(&store_dev, &store_k).ok_or(FsError::NoDevice)?;
            store(&k, buf)
        },
    );
}

/// A Linux `QUEUE_SYSFS_FEATURE` read-write flag (`queue_feature_store`).
fn feature_attr(
    kobj: &Kobject,
    name: &'static str,
    dev: &TcbWeak<dyn BlockDeviceSync>,
    knobs: &Arc<QueueKnobs>,
    flag: Feature,
) {
    knob_attr(
        kobj,
        name,
        dev,
        knobs,
        move |k| line(u8::from(k.feature(flag))),
        move |k, buf| {
            let v = queue_var_store(buf)?;
            k.set_feature(flag, v != 0);
            Ok(())
        },
    );
}

/// `queue/scheduler`: `elv_iosched_show` / `elv_iosched_store`.
fn add_scheduler_attr(
    queue: &TcbArc<Kobject>,
    dev: &TcbWeak<dyn BlockDeviceSync>,
    knobs: &Arc<QueueKnobs>,
) {
    let dir = TcbArc::downgrade(queue);
    let (iosched_dev, iosched_knobs) = (dev.clone(), knobs.clone());
    knob_attr(
        queue,
        "scheduler",
        dev,
        knobs,
        |k| {
            let Some(current) = k.scheduler() else {
                return "none\n".to_string();
            };
            let mut text = String::new();
            for one in [Scheduler::None, Scheduler::MqDeadline] {
                if one == current {
                    text += &format!("[{}] ", one.name());
                } else {
                    text += &format!("{} ", one.name());
                }
            }
            text + "\n"
        },
        move |k, buf| {
            // A disk without a request queue takes anything and does nothing.
            if k.scheduler().is_none() {
                return Ok(());
            }
            // `strscpy` into `ELV_NAME_MAX` bytes.
            let buf = &buf[..buf.len().min(15)];
            let end = buf.iter().position(|b| *b == 0).unwrap_or(buf.len());
            let name = core::str::from_utf8(&buf[..end])
                .map_err(|_| FsError::InvalidData)?
                .trim_matches(|c: char| c.is_ascii_whitespace());
            k.set_scheduler(Scheduler::parse(name).ok_or(FsError::InvalidData)?);
            if let Some(queue) = dir.upgrade() {
                update_iosched(&queue, &iosched_dev, &iosched_knobs);
            }
            Ok(())
        },
    );
    update_iosched(queue, dev, knobs);
}

/// `queue/iosched/` (`elv_register_queue`): the settings of the disk's
/// scheduler, while it has one.
fn update_iosched(
    queue: &TcbArc<Kobject>,
    dev: &TcbWeak<dyn BlockDeviceSync>,
    knobs: &Arc<QueueKnobs>,
) {
    /// Of two stores at once, the later one here sees both choices made.
    static UPDATE: IrqSafeSpinLock<()> = IrqSafeSpinLock::new(());
    let _settle = SettleRemovals::after_unlock();
    let _guard = UPDATE.lock();
    if knobs.scheduler() != Some(Scheduler::MqDeadline) {
        queue.remove_child("iosched");
        return;
    }
    let iosched = get_or_create_child(queue, "iosched");
    for which in Tunable::ALL {
        knob_attr(
            &iosched,
            which.name(),
            dev,
            knobs,
            move |k| k.sched_tunable(which).map_or_else(String::new, line),
            move |k, buf| {
                // `kstrtoint(page, 0, ..)`.
                let value = core::str::from_utf8(buf)
                    .ok()
                    .and_then(|text| crate::fsopts::kstrtoint(text, 0))
                    .ok_or(FsError::InvalidData)?;
                k.set_sched_tunable(which, value).map_err(knob_err)
            },
        );
    }
}

/// Populate a whole disk's `queue/` directory (`blk_register_queue`).
fn add_queue_attrs(queue: &TcbArc<Kobject>, entry: &RegisteredBlockDevice) {
    let knobs = &entry.knobs;
    let dev: TcbWeak<dyn BlockDeviceSync> = TcbArc::downgrade(&entry.dev);

    add_scheduler_attr(queue, &dev, knobs);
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
    // As a mask.
    limit_attr(queue, "dma_alignment", &dev, |l| {
        line(l.dma_alignment() - 1)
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
    // Reads and writes are split at it (`narf_block::knobs::split_rw`).
    knob_attr(
        queue,
        "max_sectors_kb",
        &dev,
        knobs,
        |k| line(k.max_sectors() >> 1),
        |k, buf| {
            k.set_max_sectors_kb(queue_var_store(buf)?)
                .map_err(knob_err)
        },
    );

    // discard_max_bytes: `queue_max_discard_sectors_store`. Discards are
    // split at it on granule boundaries (`split_discard`); 0 turns them
    // off.
    knob_attr(
        queue,
        "discard_max_bytes",
        &dev,
        knobs,
        |k| line(u64::from(k.max_discard_sectors()) << 9),
        |k, buf| {
            k.set_discard_max_bytes(queue_var_store(buf)?)
                .map_err(knob_err)
        },
    );

    // read_ahead_kb: `queue_ra_store` keeps whole 4 KiB pages; buffered
    // reads of files on the disk size their read-ahead window from it.
    knob_attr(
        queue,
        "read_ahead_kb",
        &dev,
        knobs,
        |k| line(u64::from(k.ra_pages()) << 2),
        |k, buf| {
            k.set_read_ahead_kb(queue_var_store(buf)?);
            Ok(())
        },
    );

    // nr_requests: `queue_requests_store` — the requests each hardware
    // queue may have at the device, or with a scheduler there and in the
    // scheduler; submitters beyond it wait.
    knob_attr(
        queue,
        "nr_requests",
        &dev,
        knobs,
        |k| line(k.nr_requests()),
        |k, buf| k.set_nr_requests(queue_var_store(buf)?).map_err(knob_err),
    );

    // write_cache: `queue_wc_show` / `queue_wc_store`. "write through"
    // completes flushes at once and drops FUA.
    knob_attr(
        queue,
        "write_cache",
        &dev,
        knobs,
        |k| {
            if k.write_cache() {
                "write back\n".to_string()
            } else {
                "write through\n".to_string()
            }
        },
        |k, buf| {
            let disable = if buf.starts_with(b"write back") {
                false
            } else if buf.starts_with(b"write through") || buf.starts_with(b"none") {
                true
            } else {
                return Err(FsError::InvalidData);
            };
            k.set_write_cache_disabled(disable);
            Ok(())
        },
    );

    // rotational: reported by the disk's topology to every consumer
    // (btrfs `ssd` detection, the read-ahead default). add_random: I/O
    // completions feed the entropy pool. iostats: `stat` and
    // `/proc/diskstats` count new requests.
    feature_attr(queue, "rotational", &dev, knobs, Feature::Rotational);
    // LINUX-GAP: stable_writes has no page-cache consumer: NARF does not
    // wait for writeback before letting a page under I/O be redirtied.
    feature_attr(queue, "stable_writes", &dev, knobs, Feature::StableWrites);
    feature_attr(queue, "add_random", &dev, knobs, Feature::AddRandom);
    feature_attr(queue, "iostats", &dev, knobs, Feature::IoStats);

    // nomerges: `queue_nomerges_store` (2 = none, other non-zero = no
    // extended merges, which only an elevator makes).
    knob_attr(
        queue,
        "nomerges",
        &dev,
        knobs,
        |k| line(k.nomerges()),
        |k, buf| {
            k.set_nomerges(queue_var_store(buf)?);
            Ok(())
        },
    );

    // rq_affinity: `queue_rq_affinity_store`; values other than 0–2 are
    // accepted and ignored. A NARF completion finishes in the submitting
    // task, so the CPU its wake runs the task on is the completion CPU:
    // 2 the submitting CPU, 0 the CPU the completion fired on, 1 the
    // executor's wake placement (narf_block::dispatch).
    knob_attr(
        queue,
        "rq_affinity",
        &dev,
        knobs,
        |k| line(k.rq_affinity()),
        |k, buf| {
            k.set_rq_affinity(queue_var_store(buf)?);
            Ok(())
        },
    );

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

    add_crypto_attrs(queue, &*entry.dev);
}

/// `queue/crypto/` (`blk_crypto_sysfs_register`): present only for a disk
/// with an inline encryption profile, its attributes and `modes/` files
/// as visible for the profile's capabilities, which are fixed for the
/// disk's lifetime.
fn add_crypto_attrs(queue: &TcbArc<Kobject>, dev: &dyn BlockDeviceSync) {
    let Some(profile) = dev.crypto_profile() else {
        return;
    };
    let crypto = get_or_create_child(queue, "crypto");
    for (name, value) in profile.sysfs_attrs() {
        kobject_add_attr(&crypto, name, move || value.clone());
    }
    let modes = get_or_create_child(&crypto, "modes");
    for (name, value) in profile.sysfs_modes() {
        kobject_add_attr(&modes, name, move || value.clone());
    }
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
pub(super) fn add_disk_attrs(kobj: &TcbArc<Kobject>, entry: &RegisteredBlockDevice, no_part: bool) {
    let dev: TcbWeak<dyn BlockDeviceSync> = TcbArc::downgrade(&entry.dev);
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
    // or zram disk, which Linux allocates one minor with
    // `GENHD_FL_NO_PART`.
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
            limits_of(&removable).is_some_and(|l| l.topo.removable),
        ))
    });
    let queue = get_or_create_child(kobj, "queue");
    add_queue_attrs(&queue, entry);
}

/// The attributes of a partition (`part_attrs`): its start and its
/// alignment relative to the disk's physical blocks and discard granules.
pub(super) fn add_partition_attrs(kobj: &TcbArc<Kobject>, entry: &RegisteredBlockDevice) {
    let dev: TcbWeak<dyn BlockDeviceSync> = TcbArc::downgrade(&entry.dev);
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
    let disk: TcbArc<dyn BlockDeviceSync> = TcbArc::new(TopoDisk);
    narf_block::registry::register_block_device("smoke-topo0", disk.clone());
    narf_block::registry::register_partition_device(
        "smoke-topo0p1",
        "smoke-topo0",
        TcbArc::new(narf_block::partition::PartitionBlockDevice::new(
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
            ("dma_alignment", "511\n"),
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
        // The stores land in the knobs the block layer enforces and the
        // read path sizes its window from.
        store("max_sectors_kb", b"64\n").map_err(|_| "max_sectors_kb 64 refused")?;
        let knobs = narf_block::knobs::knobs_of("smoke-topo0").ok_or("no knobs")?;
        if knobs.max_sectors() != 128
            || narf_block::knobs::ra_pages_of("smoke-topo0p1") != Some((32, 16))
        {
            return Err("queue stores must reach the block layer's knobs");
        }
        store("max_sectors_kb", b"0\n").map_err(|_| "max_sectors_kb 0 refused")?;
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

/// A disk with an inline encryption profile (the model engine's).
#[derive(Debug)]
struct CryptoDisk(Arc<narf_block::blk_crypto::CryptoProfile>);

impl BlockDeviceSync for CryptoDisk {
    fn lba_size(&self) -> u32 {
        512
    }
    fn capacity(&self) -> u64 {
        64
    }
    fn read(&self, _: u64, _: u16, _: &mut [u8]) -> Result<(), narf_block::BlockIoError> {
        Ok(())
    }
    fn write(&self, _: u64, _: u16, _: &[u8]) -> Result<(), narf_block::BlockIoError> {
        Ok(())
    }
    fn crypto_profile(&self) -> Option<Arc<narf_block::blk_crypto::CryptoProfile>> {
        Some(self.0.clone())
    }
}

/// `queue/crypto/` (block/blk-crypto-sysfs.c): present for a disk with an
/// inline encryption profile, absent otherwise.
fn smoke_sysfs_block_queue_crypto() -> narf_kernel_test::TestResult {
    use narf_block::blk_crypto::model::{ModelCaps, ModelEngine};
    use narf_block::blk_crypto::CryptoProfile;
    use narf_kernel_test::TestResult;
    let caps = ModelCaps::default();
    let Ok(engine) = ModelEngine::new(caps.num_slots) else {
        return TestResult::Fail("model engine");
    };
    super::__reset_for_test();
    let snap = narf_block::registry::__snapshot_for_test();
    narf_block::registry::__reset_for_test();
    let profile = CryptoProfile::new(engine, caps.num_slots, caps.caps);
    narf_block::registry::register_block_device("smoke-ice0", TcbArc::new(CryptoDisk(profile)));
    narf_block::registry::register_block_device("smoke-plain0", TcbArc::new(TopoDisk));
    super::refresh_block_devices();
    let result = (|| -> Result<(), &'static str> {
        let virt = super::get_root()
            .get_child("devices")
            .and_then(|d| d.get_child("virtual"))
            .and_then(|d| d.get_child("block"))
            .ok_or("no virtual block dir")?;
        let queue = |disk: &str| {
            virt.get_child(disk)
                .and_then(|d| d.get_child("queue"))
                .ok_or("queue dir")
        };
        if queue("smoke-plain0")?.get_child("crypto").is_some() {
            return Err("queue/crypto exists for a disk without a profile");
        }
        let crypto = queue("smoke-ice0")?
            .get_child("crypto")
            .ok_or("no queue/crypto")?;
        let modes = crypto.get_child("modes").ok_or("no queue/crypto/modes")?;
        let read = |k: &Kobject, a: &str| k.attr_show(a).unwrap_or_default();
        for (kobj, attr, want) in [
            (&crypto, "hw_wrapped_keys", "supported\n"),
            (&crypto, "max_dun_bits", "64\n"),
            (&crypto, "num_keyslots", "2\n"),
            (&crypto, "raw_keys", "supported\n"),
            (&modes, "AES-256-XTS", "0x1e00\n"),
            (&modes, "AES-128-CBC-ESSIV", "0x1e00\n"),
        ] {
            if read(kobj, attr) != want {
                return Err("a queue/crypto attribute differs from blk-crypto-sysfs");
            }
        }
        if modes.has_attr("Adiantum") || modes.has_attr("SM4-XTS") {
            return Err("an unsupported mode has a file");
        }
        Ok(())
    })();
    narf_block::registry::__restore_for_test(snap);
    super::__reset_for_test();
    match result {
        Ok(()) => TestResult::Pass,
        Err(why) => TestResult::Fail(why),
    }
}
narf_kernel_test::kernel_test_in!(
    "filesystem/sysfs/block-queue",
    smoke_sysfs_block_queue_crypto
);
