// SPDX-License-Identifier: GPL-2.0-or-later
// SPDX-FileCopyrightText: NARF contributors
// Linux kernel credits: see LICENSES.md.

//! `/sys/kernel/debug/block/<disk>/`: the blk-mq debugfs tree.
//!
//! Port of Linux block/blk-mq-debugfs.c over NARF's software stage
//! (`narf_block::dispatch`): `blk_debugfs_root` ("block"), one directory
//! per whole disk (`blk_register_queue`), and for a blk-mq disk (one with
//! a request queue, the disks NARF gives `rq_affinity` 1)
//! `blk_mq_debugfs_register`'s files:
//!
//! * queue: `poll_stat` (empty in 7.4), `requeue_list` (NARF never
//!   requeues), `pm_only` (no runtime-PM gate: 0), `state`
//!   (`blk_flags_show` of the queue flags NARF has, and the `run` /
//!   `start` / `kick` writes), `zone_wplugs` (no zoned disks);
//! * `hctx<N>/` per hardware queue: `state` and `flags` (none set),
//!   `dispatch` (no driver-busy list), `ctx_map` (the CPUs mapped to it,
//!   none pending), `tags_bitmap` (the stage's numbered tags,
//!   `sbitmap_bitmap_show`), `sched_tags_bitmap` (those of the scheduler,
//!   empty without one), `sched_tags` (empty, as `tags` below), `active` (0:
//!   tags are not shared), `dispatch_busy` (0: drivers never answer
//!   BUSY), `type` (`default`);
//! * `hctx<N>/cpu<M>/` per CPU the queue serves (`cpu % nr_hw_queues`):
//!   `default_rq_list`, `read_rq_list`, `poll_rq_list`, empty (NARF has
//!   no per-CPU software queues);
//! * `sched/` while the scheduler is mq-deadline
//!   (`deadline_queue_debugfs_attrs`): `batching`, `starved`,
//!   `async_depth`, `dispatch` (empty: nothing is inserted at the head),
//!   `owned_by_driver`, `queued`.
//!
//! LINUX-GAP: `hctx<N>/busy` and the scheduler's `*_fifo_list` and
//! `*_next_rq` (a `blk_mq_debugfs_rq_show` line for each request: its `%p`,
//! `cmd_flags`, `rq_flags`) and `hctx<N>/tags` (the `sbitmap_queue`
//! internals: `wake_batch`, wait queues, allocation hints) are not
//! published: the stage keeps neither,
//! and a FIFO of waiters is not an `sbitmap_queue`. The queue flags NARF
//! has no layer for (`STATS`, `QOS_ENABLED`: no blk-stat / rq-qos) never
//! appear; there is no `rqos/` directory.
//!
//! The tree follows the block registry: a refresh hook on `block/` adds a
//! directory for each registered whole disk and removes those gone. Every
//! file looks its disk up by name when read, so a re-registered disk is
//! read live.

use alloc::format;
use alloc::string::String;
use alloc::sync::Arc;
use alloc::vec::Vec;
use core::fmt::Write as _;

use narf_block::knobs::{QueueKnobs, Scheduler};
use narf_block::mq_deadline::{SchedState, Tunable};

use super::{DebugDir, DebugFile};
use crate::FsError;

/// `blk_debugfs_root`.
pub const ROOT: &str = "block";
const OWNER: &str = "blk-mq";

/// `blk_queue_flag_name`, in `QUEUE_FLAG_*` bit order.
pub const QUEUE_FLAG_NAMES: [&str; 18] = [
    "DYING",
    "NOMERGES",
    "SAME_COMP",
    "FAIL_IO",
    "NOXMERGES",
    "SAME_FORCE",
    "INIT_DONE",
    "STATS",
    "REGISTERED",
    "QUIESCED",
    "RQ_ALLOC_TIME",
    "HCTX_ACTIVE",
    "SQ_SCHED",
    "DISABLE_WBT_DEF",
    "NO_ELV_SWITCH",
    "QOS_ENABLED",
    "BIO_ISSUE_TIME",
    "ZONED_QD1_WRITES",
];

/// `blk_flags_show` + `"\n"`: the set bits' names, `|`-separated.
pub fn flags_text(flags: u64, names: &[&str]) -> String {
    let mut out = String::new();
    for i in 0..64 {
        if flags & (1 << i) == 0 {
            continue;
        }
        if !out.is_empty() {
            out.push('|');
        }
        match names.get(i) {
            Some(name) => out.push_str(name),
            None => {
                let _ = write!(out, "{i}");
            }
        }
    }
    out.push('\n');
    out
}

/// The queue flags of a registered blk-mq disk: `INIT_DONE` and
/// `REGISTERED`, `nomerges` (2 `NOMERGES`, 1 `NOXMERGES`) and `rq_affinity`
/// (1 `SAME_COMP`, 2 `SAME_COMP|SAME_FORCE`), as `queue_nomerges_store` /
/// `queue_rq_affinity_store` set them.
pub fn queue_flags(nomerges: u8, rq_affinity: u8) -> u64 {
    const NOMERGES: u64 = 1 << 1;
    const SAME_COMP: u64 = 1 << 2;
    const NOXMERGES: u64 = 1 << 4;
    const SAME_FORCE: u64 = 1 << 5;
    const INIT_DONE: u64 = 1 << 6;
    const REGISTERED: u64 = 1 << 8;
    let mut flags = INIT_DONE | REGISTERED;
    flags |= match nomerges {
        2 => NOMERGES,
        1 => NOXMERGES,
        _ => 0,
    };
    flags |= match rq_affinity {
        2 => SAME_COMP | SAME_FORCE,
        1 => SAME_COMP,
        _ => 0,
    };
    flags
}

/// `sbitmap_bitmap_show` of a `depth`-bit map: bytes low bit first, 16 to
/// a line under a `%08x:` offset, a space before every second byte.
pub fn sbitmap_bitmap_show(words: &[u64], depth: usize) -> String {
    let mut out = String::new();
    let bytes = depth.div_ceil(8);
    for offset in 0..bytes {
        let mut byte = 0u8;
        for b in 0..8 {
            let bit = offset * 8 + b;
            if bit < depth
                && words
                    .get(bit / 64)
                    .is_some_and(|w| w >> (bit % 64) & 1 != 0)
            {
                byte |= 1 << b;
            }
        }
        if offset & 0xf == 0 {
            if offset != 0 {
                out.push('\n');
            }
            let _ = write!(out, "{offset:08x}:");
        }
        if offset & 1 == 0 {
            out.push(' ');
        }
        let _ = write!(out, "{byte:02x}");
    }
    if bytes != 0 {
        out.push('\n');
    }
    out
}

/// `queue_state_write`: `run` (`blk_mq_run_hw_queues`), `start` (no NARF
/// hardware queue is ever stopped) or `kick` (no requeue list); anything
/// else, or 16 bytes or more, is EINVAL.
pub fn queue_state_write(knobs: &QueueKnobs, buf: &[u8]) -> Result<(), FsError> {
    if buf.len() >= 16 {
        return Err(FsError::InvalidData);
    }
    let op = core::str::from_utf8(buf)
        .map_err(|_| FsError::InvalidData)?
        .trim_matches(|c: char| c.is_ascii_whitespace());
    match op {
        "run" => knobs.run_hw_queues(),
        "start" | "kick" => {}
        _ => return Err(FsError::InvalidData),
    }
    Ok(())
}

/// The CPUs whose submissions go to hardware queue `hctx` (the stage maps
/// CPU `c` to `c % nr_hw`).
pub fn hctx_cpus(hctx: u32, nr_hw: u32, cpus: u32) -> impl Iterator<Item = u32> {
    (0..cpus).filter(move |c| c % nr_hw.max(1) == hctx)
}

/// The knobs of registered disk `name`, if it is a blk-mq disk.
fn mq_knobs(name: &str) -> Option<Arc<QueueKnobs>> {
    let knobs = narf_block::knobs::knobs_of(name)?;
    knobs.device_limits()?.queue?;
    Some(knobs)
}

/// A file of disk `disk` showing `show(knobs)`; ENODEV once the disk is no
/// longer a registered blk-mq disk.
fn disk_file(
    mode: u16,
    disk: &'static str,
    show: impl Fn(&QueueKnobs) -> String + Send + Sync + 'static,
) -> DebugFile {
    DebugFile::show(mode, move |out| {
        let knobs = mq_knobs(disk).ok_or(FsError::NoDevice)?;
        out.push_str(&show(&knobs));
        Ok(())
    })
}

/// A file whose text is fixed.
fn text_file(mode: u16, text: &'static str) -> DebugFile {
    DebugFile::show(mode, move |out| {
        out.push_str(text);
        Ok(())
    })
}

/// `blk_mq_debugfs_queue_attrs`.
fn add_queue_files(dir: &DebugDir, disk: &'static str) {
    dir.ensure_file("poll_stat", || text_file(0o400, ""));
    dir.ensure_file("requeue_list", || text_file(0o400, ""));
    dir.ensure_file("pm_only", || text_file(0o600, "0\n"));
    dir.ensure_file("state", || {
        disk_file(0o600, disk, |k| {
            const SQ_SCHED: u64 = 1 << 12;
            let mut flags = queue_flags(k.nomerges(), k.rq_affinity());
            if k.scheduler() == Some(Scheduler::MqDeadline) {
                flags |= SQ_SCHED;
            }
            flags_text(flags, &QUEUE_FLAG_NAMES)
        })
        .store(move |buf| {
            let knobs = mq_knobs(disk).ok_or(FsError::NoDevice)?;
            queue_state_write(&knobs, buf)
        })
    });
    dir.ensure_file("zone_wplugs", || text_file(0o400, ""));
}

/// `blk_mq_debugfs_hctx_attrs` (less `busy` and `tags`).
fn add_hctx_files(dir: &DebugDir, disk: &'static str, hctx: u32) {
    dir.ensure_file("state", || text_file(0o400, "\n"));
    dir.ensure_file("flags", || text_file(0o400, "\n"));
    dir.ensure_file("dispatch", || text_file(0o400, ""));
    dir.ensure_file("ctx_map", || {
        disk_file(0o400, disk, move |k| {
            let n = hctx_cpus(hctx, k.nr_hw_queues(), narf_lib::smp::cpu_count()).count();
            sbitmap_bitmap_show(&[], n)
        })
    });
    dir.ensure_file("tags_bitmap", || {
        disk_file(0o400, disk, move |k| {
            let tags = k.hctx_tags();
            let words = tags
                .get(hctx as usize)
                .map(|t| t.bitmap.clone())
                .unwrap_or_default();
            sbitmap_bitmap_show(&words, k.device_tags() as usize)
        })
    });
    dir.ensure_file("sched_tags", || text_file(0o400, ""));
    dir.ensure_file("sched_tags_bitmap", || {
        disk_file(0o400, disk, move |k| {
            if k.scheduler() != Some(Scheduler::MqDeadline) {
                return String::new();
            }
            let tags = k.hctx_tags();
            let words = tags
                .get(hctx as usize)
                .map(|t| t.sched_bitmap.clone())
                .unwrap_or_default();
            sbitmap_bitmap_show(&words, k.nr_requests() as usize)
        })
    });
    dir.ensure_file("active", || text_file(0o400, "0\n"));
    dir.ensure_file("dispatch_busy", || text_file(0o400, "0\n"));
    dir.ensure_file("type", || text_file(0o400, "default\n"));
}

/// `deadline_queue_debugfs_attrs` (less the request lists).
fn add_sched_files(dir: &DebugDir, disk: &'static str) {
    let counter = |show: fn(&QueueKnobs, SchedState) -> String| {
        disk_file(0o400, disk, move |k| {
            k.sched_state().map_or_else(String::new, |s| show(k, s))
        })
    };
    let classes = |[rt, be, idle]: [u32; 3]| format!("{rt} {be} {idle}\n");
    dir.ensure_file("batching", || counter(|_, s| format!("{}\n", s.batching)));
    dir.ensure_file("starved", || counter(|_, s| format!("{}\n", s.starved)));
    dir.ensure_file("async_depth", || {
        counter(|k, _| {
            k.sched_tunable(Tunable::AsyncDepth)
                .map_or_else(String::new, |n| format!("{n}\n"))
        })
    });
    dir.ensure_file("dispatch", || text_file(0o400, ""));
    dir.ensure_file("owned_by_driver", || {
        disk_file(0o400, disk, move |k| {
            k.sched_state()
                .map_or_else(String::new, |s| classes(s.owned_by_driver))
        })
    });
    dir.ensure_file("queued", || {
        disk_file(0o400, disk, move |k| {
            k.sched_state()
                .map_or_else(String::new, |s| classes(s.queued))
        })
    });
}

/// `blk_mq_debugfs_ctx_attrs`.
fn add_ctx_files(dir: &DebugDir) {
    for name in ["default_rq_list", "read_rq_list", "poll_rq_list"] {
        dir.ensure_file(name, || text_file(0o400, ""));
    }
}

/// The `<prefix><N>` names in `dir` whose N is not wanted.
fn stale(dir: &DebugDir, prefix: &str, keep: impl Fn(u32) -> bool) -> Vec<String> {
    dir.names()
        .into_iter()
        .filter(|n| {
            n.strip_prefix(prefix)
                .and_then(|i| i.parse::<u32>().ok())
                .is_some_and(|i| !keep(i))
        })
        .collect()
}

/// Bring disk `disk`'s directory in line with its queue.
pub fn populate_disk(dir: &DebugDir, disk: &'static str) {
    let Some(knobs) = mq_knobs(disk) else {
        return;
    };
    add_queue_files(dir, disk);
    if knobs.scheduler() == Some(Scheduler::MqDeadline) {
        if let Some(sched) = dir.dir("sched") {
            add_sched_files(&sched, disk);
        }
    } else {
        dir.remove("sched");
    }
    let nr_hw = knobs.nr_hw_queues();
    let cpus = narf_lib::smp::cpu_count();
    for name in stale(dir, "hctx", |i| i < nr_hw) {
        dir.remove(&name);
    }
    for hctx in 0..nr_hw {
        let Some(hdir) = dir.dir(&format!("hctx{hctx}")) else {
            continue;
        };
        add_hctx_files(&hdir, disk, hctx);
        for name in stale(&hdir, "cpu", |c| c < cpus && c % nr_hw == hctx) {
            hdir.remove(&name);
        }
        for cpu in hctx_cpus(hctx, nr_hw, cpus) {
            if let Some(cdir) = hdir.dir(&format!("cpu{cpu}")) {
                add_ctx_files(&cdir);
            }
        }
    }
}

/// `block/` in line with the registered whole disks.
fn refresh() {
    let Some(root) = DebugDir::root().child(ROOT) else {
        return;
    };
    let disks: Vec<&'static str> = narf_block::registry::block_devices()
        .into_iter()
        .filter(|e| e.parent.is_none())
        .map(|e| e.name)
        .collect();
    for name in root.names() {
        if !disks.contains(&name.as_str()) {
            root.remove(&name);
        }
    }
    for disk in disks {
        if let Some(dir) = root.dir(disk) {
            populate_disk(&dir, disk);
        }
    }
}

/// `blk_debugfs_root = debugfs_create_dir("block", NULL)`, kept in step
/// with the block registry.
pub(crate) fn init() {
    if let Some(root) = DebugDir::root().dir(ROOT) {
        root.set_refresh(OWNER, refresh);
    }
}

#[cfg(feature = "kernel-test")]
#[path = "blk_mq_tests.rs"]
mod tests;
