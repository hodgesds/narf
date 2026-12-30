// SPDX-License-Identifier: GPL-2.0-or-later
// SPDX-FileCopyrightText: NARF contributors
// Linux kernel credits: see LICENSES.md.

//! `/proc/sys/vm/*` — virtual-memory sysctl knobs.
//!
//! # Fidelity notes
//!
//! Some of these knobs are **accept-and-log stubs**: writes parse and store
//! the value in an atomic so a subsequent read round-trips correctly, but no
//! kernel path consults the stored value yet.  The header comment on each
//! key says whether it is wired (affects real behaviour), a stub, or
//! read-only computed.
//!
//! Keys that ARE wired:
//!   - `dirty_ratio`, `dirty_bytes`, `dirty_background_ratio`,
//!     `dirty_background_bytes` — the dirty-memory thresholds
//!     `balance_dirty_pages` throttles writers against and the flusher
//!     writes down to (`crate::writeback::dirty_throttle`). As on Linux,
//!     setting a ratio zeroes its `_bytes` twin and the other way round.
//!   - `dirty_writeback_centisecs`, `dirty_expire_centisecs` — the flusher's
//!     period and the age at which it writes a dirty inode
//!     (`crate::writeback`).
//!   - `min_free_kbytes`  — drives the live `min` free-page reserve via
//!     `narf_memory::reclaim::set_min_free_pages` (kB/4); the allocator's
//!     watermark check and kswapd wake-up read the derived band. Read
//!     reflects `reclaim::watermark_min() * 4`.
//!   - `watermark_scale_factor` — drives the reclaim band gap via
//!     `narf_memory::reclaim::set_watermark_scale_factor`.
//!   - `swappiness`         — drives kswapd's file-vs-anon reclaim balance
//!     via `narf_memory::reclaim::set_swappiness`; read reflects the live
//!     `reclaim::swappiness()`.
//!   - `overcommit_memory` — selects the live overcommit policy
//!     (0=heuristic, 1=always, 2=never) via
//!     `narf_memory::reclaim::set_overcommit_mode`. `overcommit_ratio`,
//!     `overcommit_kbytes`, `admin_reserve_kbytes` and `user_reserve_kbytes`
//!     are the limits of its mode 2 (`narf_memory::commit`).
//!   - `zone_reclaim_mode`, `min_unmapped_ratio`, `min_slab_ratio` — reclaim of
//!     the local node before another is used (`memory/src/reclaim/node.rs`).
//!   - `page-cluster`     — how many pages come back from swap around the one that
//!     is needed, as a power of 2 (`narf_memory::swap_cache`).
//!   - `drop_caches`      — write triggers `narf_memory::reclaim::drop_caches`.
//!   - `max_map_count`    — the most mappings an address space may have
//!     (`narf_memory::set_max_map_count`).
//!   - `panic_on_oom`     — asked by the OOM killer before it picks a process.
//!   - `oom_kill_allocating_task` — whether the OOM killer takes the process that asks for
//!     the memory, whatever the others have.
//!   - `oom_dump_tasks`   — whether the OOM killer's report has a table of the processes.
//!   - `nr_hugepages`, `nr_hugepages_mempolicy`, `nr_overcommit_hugepages`
//!     — the default hstate's pool (`narf_memory::hugetlb`).
//!
//! Everything else stores the written integer in an `AtomicU64` so
//! tooling that writes then reads (e.g. `sysctl -w swappiness=10`) sees
//! a consistent value.
//!
//! # Deferred
//!   - Memory-cgroup per-cgroup sysctls (`memory.limit_in_bytes`, etc.)
//!     are a cgroup subsystem concern, not `/proc/sys/vm`.
//!
//! Linux refs:
//!   `mm/vmscan.c`   (swappiness, vfs_cache_pressure)
//!   `mm/page-writeback.c` `vm_page_writeback_sysctls[]` (dirty knobs)
//!   `mm/oom_kill.c` (overcommit_*, panic_on_oom)
//!   `mm/mmap.c`     (max_map_count, overcommit_memory)
//!   `kernel/sysctl.c` vm_table[] array

extern crate alloc;

use alloc::string::String;
use core::sync::atomic::{AtomicI32, AtomicU64, Ordering};

use super::sys::register_sysctl;
use super::sys::SysctlEntry;
use crate::writeback::dirty_throttle;
use crate::FsError;

// ── Per-key storage cells ────────────────────────────────────────
//
// One `AtomicU64` per writable key so reads/writes are lock-free.
// All statics are const-initialised to Linux defaults.

static VFS_CACHE_PRESSURE: AtomicU64 = AtomicU64::new(100);
static VFS_CACHE_PRESSURE_DENOM: AtomicU64 = AtomicU64::new(100);

/// `vfs_pressure_ratio`: as how many `objects` of the caches of names and inodes count for
/// reclaim, by `vm.vfs_cache_pressure`.
pub(crate) fn vfs_pressure_ratio(objects: u64) -> u64 {
    let pressure = VFS_CACHE_PRESSURE.load(Ordering::Relaxed);
    objects.saturating_mul(pressure) / VFS_CACHE_PRESSURE_DENOM.load(Ordering::Relaxed)
}
static PANIC_ON_OOM: AtomicU64 = AtomicU64::new(0);
static OOM_DUMP_TASKS: AtomicI32 = AtomicI32::new(1);
static OOM_KILL_ALLOCATING_TASK: AtomicI32 = AtomicI32::new(0);

// ── Parse helpers ────────────────────────────────────────────────

fn parse_u64(s: &str) -> Result<u64, FsError> {
    s.parse::<u64>().map_err(|_| FsError::InvalidData)
}

fn parse_u64_max(s: &str, max: u64) -> Result<u64, FsError> {
    let v = parse_u64(s)?;
    if v > max {
        Err(FsError::InvalidData)
    } else {
        Ok(v)
    }
}

// ── Read helpers ─────────────────────────────────────────────────

fn read_u64(cell: &AtomicU64) -> String {
    let v = cell.load(Ordering::Relaxed);
    alloc::format!("{}\n", v)
}

/// Render a computed (non-atomic) `u64` for a wired key's `read`.
fn read_val(v: u64) -> String {
    alloc::format!("{}\n", v)
}

// ── hugetlb (default hstate) ─────────────────────────────────────

fn hugetlb_default() -> narf_memory::hugetlb::HstateStats {
    narf_memory::hugetlb::hstate_stats(narf_memory::hugetlb::DEFAULT_HSTATE)
}

/// `hugetlb_sysctl_handler_common(obey_mempolicy, ..)` on a write.
fn hugetlb_resize(s: &str, obey_mempolicy: bool) -> Result<(), FsError> {
    let count = parse_u64(s)?;
    let nodes = if obey_mempolicy {
        narf_memory::hugetlb::mempolicy_nodes()
    } else {
        narf_memory::hugetlb::memory_nodes()
    };
    narf_memory::hugetlb::set_max_huge_pages(
        narf_memory::hugetlb::DEFAULT_HSTATE,
        count,
        None,
        nodes,
    )
    .map_err(|e| match e {
        narf_memory::hugetlb::HugeTlbError::NoMemory => FsError::OutOfMemory,
        _ => FsError::InvalidData,
    })
}

// ── drop_caches trigger ──────────────────────────────────────────

/// Write-only: 1=drop the clean pages of files, 2=drop what the caches of the
/// kernel can give back and return the heap's empty frames to the buddy, 3=both,
/// 4=no more lines in the kernel log about it (`narf_memory::reclaim::drop_caches`).
/// Like Linux, concurrent writers are not serialised:
/// the shrinkers and the slab release each take their own locks, and must
/// not run under an IRQ-masking spinlock held across them.
///
/// Linux ref: `fs/drop_caches.c` `drop_caches_sysctl_handler`, `mm/vmscan.c`
/// `drop_slab`.
fn drop_caches_read() -> String {
    // Write-only per Linux convention; reading returns "0\n".
    String::from("0\n")
}

fn drop_caches_write(s: &str) -> Result<(), FsError> {
    let v = parse_u64_max(s, 4)?;
    if v == 0 {
        return Err(FsError::InvalidData);
    }
    narf_memory::reclaim::drop_caches(v);
    Ok(())
}

// ── Registration ─────────────────────────────────────────────────

/// Register every `/proc/sys/vm/*` sysctl. Called once at boot.
/// Idempotent — repeated calls replace the existing entries.
pub fn register_all() {
    // swappiness: 0-200; default 60. WIRED to the reclaimer's file-vs-anon
    // balance: kswapd splits each reclaim pass's target by this value. Reads
    // reflect the LIVE knob. Linux ref: `mm/vmscan.c` `vm.swappiness`.
    register_sysctl(SysctlEntry {
        path: "vm/swappiness",
        read: || read_val(narf_memory::reclaim::swappiness()),
        write: Some(|s| {
            let v = parse_u64_max(s, 200)?;
            narf_memory::reclaim::set_swappiness(v);
            Ok(())
        }),
        perms: 0o644,
    });

    // page-cluster: 0-31. Linux ref: `mm/swap_state.c` `swap_readahead_sysctl_table`,
    // with `mm/swap.c` `page_cluster`.
    register_sysctl(SysctlEntry {
        path: "vm/page-cluster",
        read: || read_val(u64::from(narf_memory::swap_cache::page_cluster())),
        write: Some(|s| {
            let most = u64::from(narf_memory::swap_cache::PAGE_CLUSTER_MAX);
            let order = parse_u64_max(s, most)?;
            narf_memory::swap_cache::set_page_cluster(order as u32);
            Ok(())
        }),
        perms: 0o644,
    });

    // zone_reclaim_mode, min_unmapped_ratio and min_slab_ratio: whether, and with
    // how much cache on it, a node is reclaimed from before an allocation goes to
    // another one.
    // Linux ref: `mm/vmscan.c` `node_reclaim`, `mm/page_alloc.c`
    // `sysctl_min_unmapped_ratio_sysctl_handler`.
    register_sysctl(SysctlEntry {
        path: "vm/zone_reclaim_mode",
        read: || read_val(narf_memory::reclaim::zone_reclaim_mode() as u64),
        write: Some(|s| {
            let mode = parse_u64_max(s, i32::MAX as u64)?;
            narf_memory::reclaim::set_zone_reclaim_mode(mode as u32);
            Ok(())
        }),
        perms: 0o644,
    });
    register_sysctl(SysctlEntry {
        path: "vm/min_unmapped_ratio",
        read: || read_val(narf_memory::reclaim::min_unmapped_ratio()),
        write: Some(|s| {
            narf_memory::reclaim::set_min_unmapped_ratio(parse_u64_max(s, 100)?);
            Ok(())
        }),
        perms: 0o644,
    });
    register_sysctl(SysctlEntry {
        path: "vm/min_slab_ratio",
        read: || read_val(narf_memory::reclaim::min_slab_ratio()),
        write: Some(|s| {
            narf_memory::reclaim::set_min_slab_ratio(parse_u64_max(s, 100)?);
            Ok(())
        }),
        perms: 0o644,
    });

    // vfs_cache_pressure, vfs_cache_pressure_denom: how many of the cached names and inodes
    // reclaim counts ([`vfs_pressure_ratio`]).
    register_sysctl(SysctlEntry {
        path: "vm/vfs_cache_pressure",
        read: || read_u64(&VFS_CACHE_PRESSURE),
        write: Some(|s| {
            let v = parse_u64_max(s, i32::MAX as u64)?;
            VFS_CACHE_PRESSURE.store(v, Ordering::Relaxed);
            Ok(())
        }),
        perms: 0o644,
    });
    register_sysctl(SysctlEntry {
        path: "vm/vfs_cache_pressure_denom",
        read: || read_u64(&VFS_CACHE_PRESSURE_DENOM),
        write: Some(|s| {
            let v = parse_u64_max(s, i32::MAX as u64)?;
            if v < 100 {
                return Err(FsError::InvalidData);
            }
            VFS_CACHE_PRESSURE_DENOM.store(v, Ordering::Relaxed);
            Ok(())
        }),
        perms: 0o644,
    });

    // dirty_background_ratio: 0-100; default 10. WIRED: the share of
    // dirtyable memory at which the flusher starts writing in the
    // background. Writing it zeroes dirty_background_bytes
    // (`dirty_background_ratio_handler`).
    register_sysctl(SysctlEntry {
        path: "vm/dirty_background_ratio",
        read: || read_val(dirty_throttle::dirty_background_ratio()),
        write: Some(|s| dirty_throttle::set_dirty_background_ratio(parse_u64(s)?)),
        perms: 0o644,
    });

    // dirty_background_bytes: default 0 (use the ratio). WIRED: the same
    // threshold as a byte count. Writing it zeroes dirty_background_ratio;
    // 0 is -EINVAL and more than 2^32 pages -ERANGE
    // (`dirty_background_bytes_handler`).
    register_sysctl(SysctlEntry {
        path: "vm/dirty_background_bytes",
        read: || read_val(dirty_throttle::dirty_background_bytes()),
        write: Some(|s| dirty_throttle::set_dirty_background_bytes(parse_u64(s)?)),
        perms: 0o644,
    });

    // dirty_ratio: 0-100; default 20. WIRED: the share of dirtyable memory
    // at which a task dirtying pages is made to wait for writeback
    // (`balance_dirty_pages`). Writing it zeroes dirty_bytes
    // (`dirty_ratio_handler`).
    register_sysctl(SysctlEntry {
        path: "vm/dirty_ratio",
        read: || read_val(dirty_throttle::dirty_ratio()),
        write: Some(|s| dirty_throttle::set_dirty_ratio(parse_u64(s)?)),
        perms: 0o644,
    });

    // dirty_bytes: default 0 (use the ratio). WIRED: the same threshold as
    // a byte count. Writing it zeroes dirty_ratio; less than two pages is
    // -EINVAL and more than 2^32 pages -ERANGE (`dirty_bytes_handler`).
    register_sysctl(SysctlEntry {
        path: "vm/dirty_bytes",
        read: || read_val(dirty_throttle::dirty_bytes()),
        write: Some(|s| dirty_throttle::set_dirty_bytes(parse_u64(s)?)),
        perms: 0o644,
    });

    // dirty_expire_centisecs: default 3000. WIRED: the periodic flusher pass
    // writes inodes that have been dirty for longer than this.
    register_sysctl(SysctlEntry {
        path: "vm/dirty_expire_centisecs",
        read: || read_val(dirty_throttle::dirty_expire_interval()),
        write: Some(|s| dirty_throttle::set_dirty_expire_interval(parse_u64(s)?)),
        perms: 0o644,
    });

    // dirty_writeback_centisecs: default 500. WIRED: the flusher's period;
    // 0 disables periodic writeback. A change wakes the flushers so it takes
    // effect at once (`dirty_writeback_centisecs_handler`).
    register_sysctl(SysctlEntry {
        path: "vm/dirty_writeback_centisecs",
        read: || read_val(dirty_throttle::dirty_writeback_interval()),
        write: Some(|s| dirty_throttle::set_dirty_writeback_interval(parse_u64(s)?)),
        perms: 0o644,
    });

    // overcommit_memory: 0=heuristic 1=always 2=never (`narf_memory::commit`). The
    // OOM killer runs in every mode, as in Linux. Linux ref: `mm/util.c`
    // `overcommit_policy_handler`.
    register_sysctl(SysctlEntry {
        path: "vm/overcommit_memory",
        read: || read_val(narf_memory::reclaim::overcommit_mode() as u64),
        write: Some(|s| {
            let v = parse_u64_max(s, 2)?;
            narf_memory::reclaim::set_overcommit_mode(v as u8);
            Ok(())
        }),
        perms: 0o644,
    });

    // overcommit_ratio: default 50, any int. Linux ref: `mm/util.c`
    // `overcommit_ratio_handler` (`proc_dointvec`).
    register_sysctl(SysctlEntry {
        path: "vm/overcommit_ratio",
        read: || alloc::format!("{}\n", narf_memory::commit::overcommit_ratio()),
        write: Some(|s| {
            let int = (i64::from(i32::MIN), i64::from(i32::MAX));
            let percent = super::sys_kernel::parse_dointvec_minmax(s, int.0, int.1)?;
            narf_memory::commit::set_overcommit_ratio(percent as i32);
            Ok(())
        }),
        perms: 0o644,
    });

    // overcommit_kbytes: default 0 (use ratio). Linux ref: `mm/util.c`
    // `overcommit_kbytes_handler`.
    register_sysctl(SysctlEntry {
        path: "vm/overcommit_kbytes",
        read: || read_val(narf_memory::commit::overcommit_kbytes()),
        write: Some(|s| {
            narf_memory::commit::set_overcommit_kbytes(parse_u64(s)?);
            Ok(())
        }),
        perms: 0o644,
    });

    // admin_reserve_kbytes and user_reserve_kbytes: what mode 2 keeps free for a
    // task with CAP_SYS_ADMIN, and from one large process. Linux ref: `mm/util.c`.
    register_sysctl(SysctlEntry {
        path: "vm/admin_reserve_kbytes",
        read: || read_val(narf_memory::commit::admin_reserve_kbytes()),
        write: Some(|s| {
            narf_memory::commit::set_admin_reserve_kbytes(parse_u64(s)?);
            Ok(())
        }),
        perms: 0o644,
    });
    register_sysctl(SysctlEntry {
        path: "vm/user_reserve_kbytes",
        read: || read_val(narf_memory::commit::user_reserve_kbytes()),
        write: Some(|s| {
            narf_memory::commit::set_user_reserve_kbytes(parse_u64(s)?);
            Ok(())
        }),
        perms: 0o644,
    });

    // min_free_kbytes: WIRED to the frame allocator's `min` watermark reserve.
    // The reserve is in pages (4 KiB); reads reflect the LIVE reserve (which the
    // setter clamps to a sane band), so a write-then-read round-trips through
    // the same clamping Linux applies. Linux ref: `mm/page_alloc.c`
    // `min_free_kbytes_sysctl_handler` → `setup_per_zone_wmarks`.
    register_sysctl(SysctlEntry {
        path: "vm/min_free_kbytes",
        read: || read_val(narf_memory::reclaim::watermark_min() * 4),
        write: Some(|s| {
            let kb = parse_u64(s)?;
            narf_memory::reclaim::set_min_free_pages(kb / 4);
            Ok(())
        }),
        perms: 0o644,
    });

    // watermark_scale_factor: WIRED. Sets the gap between watermarks in units of
    // 1/10000 of RAM; a larger value widens the reclaim band. Linux ref:
    // `mm/page_alloc.c` `watermark_scale_factor_sysctl_handler`.
    register_sysctl(SysctlEntry {
        path: "vm/watermark_scale_factor",
        read: || read_val(narf_memory::reclaim::watermark_scale_factor()),
        write: Some(|s| {
            let v = parse_u64(s)?;
            narf_memory::reclaim::set_watermark_scale_factor(v);
            Ok(())
        }),
        perms: 0o644,
    });

    // max_map_count: `proc_dointvec_minmax` from 0, on an int.
    register_sysctl(SysctlEntry {
        path: "vm/max_map_count",
        read: || read_val(narf_memory::max_map_count()),
        write: Some(|s| {
            let v = parse_u64_max(s, i32::MAX as u64)?;
            narf_memory::set_max_map_count(v);
            Ok(())
        }),
        perms: 0o644,
    });

    // drop_caches: write-only trigger, see `drop_caches_read`.
    register_sysctl(SysctlEntry {
        path: "vm/drop_caches",
        read: drop_caches_read,
        write: Some(drop_caches_write),
        perms: 0o200,
    });

    // nr_hugepages / nr_hugepages_mempolicy / nr_overcommit_hugepages: WIRED
    // to the default (2 MiB) hstate. Reads report `max_huge_pages` and
    // `nr_overcommit_huge_pages`; writes resize the pool. Linux ref:
    // `mm/hugetlb_sysctl.c` `hugetlb_sysctl_handler_common`,
    // `hugetlb_overcommit_handler`.
    register_sysctl(SysctlEntry {
        path: "vm/nr_hugepages",
        read: || read_val(hugetlb_default().max_huge_pages as u64),
        write: Some(|s| hugetlb_resize(s, false)),
        perms: 0o644,
    });
    register_sysctl(SysctlEntry {
        path: "vm/nr_hugepages_mempolicy",
        read: || read_val(hugetlb_default().max_huge_pages as u64),
        write: Some(|s| hugetlb_resize(s, true)),
        perms: 0o644,
    });
    register_sysctl(SysctlEntry {
        path: "vm/nr_overcommit_hugepages",
        read: || read_val(hugetlb_default().overcommit as u64),
        write: Some(|s| {
            let v = parse_u64(s)?;
            narf_memory::hugetlb::set_nr_overcommit(narf_memory::hugetlb::DEFAULT_HSTATE, v)
                .map_err(|_| FsError::InvalidData)
        }),
        perms: 0o644,
    });

    // panic_on_oom: 0=disabled 1=when the machine is out of memory, 2=at a
    // memory cgroup's limit too; default 0.
    register_sysctl(SysctlEntry {
        path: "vm/panic_on_oom",
        read: || read_u64(&PANIC_ON_OOM),
        write: Some(|s| {
            let v = parse_u64_max(s, 2)?;
            PANIC_ON_OOM.store(v, Ordering::Relaxed);
            Ok(())
        }),
        perms: 0o644,
    });
    // oom_kill_allocating_task: default 0, any int (`proc_dointvec`).
    register_sysctl(SysctlEntry {
        path: "vm/oom_kill_allocating_task",
        read: || alloc::format!("{}\n", OOM_KILL_ALLOCATING_TASK.load(Ordering::Relaxed)),
        write: Some(|s| {
            let int = (i64::from(i32::MIN), i64::from(i32::MAX));
            let v = super::sys_kernel::parse_dointvec_minmax(s, int.0, int.1)?;
            OOM_KILL_ALLOCATING_TASK.store(v as i32, Ordering::Relaxed);
            Ok(())
        }),
        perms: 0o644,
    });
    // oom_dump_tasks: default 1, any int (`proc_dointvec`).
    register_sysctl(SysctlEntry {
        path: "vm/oom_dump_tasks",
        read: || alloc::format!("{}\n", OOM_DUMP_TASKS.load(Ordering::Relaxed)),
        write: Some(|s| {
            let int = (i64::from(i32::MIN), i64::from(i32::MAX));
            let v = super::sys_kernel::parse_dointvec_minmax(s, int.0, int.1)?;
            OOM_DUMP_TASKS.store(v as i32, Ordering::Relaxed);
            Ok(())
        }),
        perms: 0o644,
    });
}

// ── Public accessors for wired keys ─────────────────────────────

/// `vm.panic_on_oom`: 0, 1 or 2.
#[inline]
pub fn panic_on_oom() -> u64 {
    PANIC_ON_OOM.load(Ordering::Relaxed)
}

/// `vm.oom_kill_allocating_task`: whether the process that asks for the memory is killed.
pub fn oom_kill_allocating_task() -> bool {
    OOM_KILL_ALLOCATING_TASK.load(Ordering::Relaxed) != 0
}

/// `vm.oom_dump_tasks`: whether the report of the OOM killer has the processes.
pub fn oom_dump_tasks() -> bool {
    OOM_DUMP_TASKS.load(Ordering::Relaxed) != 0
}

// ── Tests ────────────────────────────────────────────────────────

use narf_kernel_test::{kernel_test_in, TestResult};

use super::{lookup_registry, ProcNodeSnapshot};

/// Helper: look up a registered sysctl, call ProcFile::read, return String.
fn sysctl_read(path: &[&str]) -> Option<String> {
    match lookup_registry(path) {
        Some(ProcNodeSnapshot::File(f)) => String::from_utf8(f.read()).ok(),
        _ => None,
    }
}

/// Helper: look up a registered sysctl, call ProcFile::write.
fn sysctl_write(path: &[&str], val: &[u8]) -> Option<Result<usize, crate::FsError>> {
    match lookup_registry(path) {
        Some(ProcNodeSnapshot::File(f)) => Some(f.write(val)),
        _ => None,
    }
}

/// Ensure register_all has been called (idempotent).
fn ensure_registered() {
    register_all();
}

fn smoke_vm_swappiness_default() -> TestResult {
    ensure_registered();
    // Reset the LIVE knob to its default before reading to isolate from
    // other tests, then restore whatever it was.
    let saved = narf_memory::reclaim::swappiness();
    narf_memory::reclaim::set_swappiness(60);
    let read = sysctl_read(&["sys", "vm", "swappiness"]);
    narf_memory::reclaim::set_swappiness(saved);
    match read {
        Some(s) if s == "60\n" => TestResult::Pass,
        other => {
            let _ = other;
            TestResult::Fail("vm/swappiness default read did not return '60\\n'")
        }
    }
}
kernel_test_in!("filesystem/procfs/sys_vm", smoke_vm_swappiness_default);

fn smoke_vm_swappiness_write_roundtrip() -> TestResult {
    ensure_registered();
    let saved = narf_memory::reclaim::swappiness();
    // Write drives the live reclaim knob, not a local shadow copy.
    let w = sysctl_write(&["sys", "vm", "swappiness"], b"200\n");
    let live = narf_memory::reclaim::swappiness();
    let readback = sysctl_read(&["sys", "vm", "swappiness"]);
    narf_memory::reclaim::set_swappiness(saved);
    if !matches!(w, Some(Ok(_))) {
        return TestResult::Fail("vm/swappiness write '200' failed");
    }
    if live != 200 {
        return TestResult::Fail("vm/swappiness write '200' did not update the live knob");
    }
    match readback {
        Some(s) if s == "200\n" => TestResult::Pass,
        _ => TestResult::Fail("vm/swappiness read after write '200' did not return '200\\n'"),
    }
}
kernel_test_in!(
    "filesystem/procfs/sys_vm",
    smoke_vm_swappiness_write_roundtrip
);

/// `vm.page-cluster` is what is read ahead by, and takes no more than 31.
fn smoke_vm_page_cluster_drives_readahead() -> TestResult {
    use narf_memory::swap_cache::{page_cluster, set_page_cluster};

    ensure_registered();
    let path = ["sys", "vm", "page-cluster"];
    let saved = page_cluster();
    let written = sysctl_write(&path, b"5\n");
    let live = page_cluster();
    let read = sysctl_read(&path);
    let refused = sysctl_write(&path, b"32\n");
    let kept = page_cluster();
    set_page_cluster(saved);
    if !matches!(written, Some(Ok(_))) || live != 5 || read.as_deref() != Some("5\n") {
        return TestResult::Fail("vm/page-cluster does not set how much is read ahead");
    }
    if !matches!(refused, Some(Err(FsError::InvalidData))) || kept != 5 {
        return TestResult::Fail("vm/page-cluster takes more than 31");
    }
    TestResult::Pass
}
kernel_test_in!(
    "filesystem/procfs/sys_vm",
    smoke_vm_page_cluster_drives_readahead
);

fn smoke_vm_swappiness_rejects_out_of_range() -> TestResult {
    ensure_registered();
    let w = sysctl_write(&["sys", "vm", "swappiness"], b"201\n");
    match w {
        Some(Err(crate::FsError::InvalidData)) => TestResult::Pass,
        _ => TestResult::Fail("vm/swappiness write '201' should return InvalidData"),
    }
}
kernel_test_in!(
    "filesystem/procfs/sys_vm",
    smoke_vm_swappiness_rejects_out_of_range
);

/// The knob is the limit that address spaces are held to, an int from 0.
fn smoke_vm_max_map_count_is_the_live_limit() -> TestResult {
    ensure_registered();
    let path = &["sys", "vm", "max_map_count"];
    let saved = narf_memory::max_map_count();
    let write = sysctl_write(path, b"262144\n");
    let live = narf_memory::max_map_count();
    let readback = sysctl_read(path);
    let too_big = sysctl_write(path, b"2147483648\n");
    narf_memory::set_max_map_count(saved);
    if !matches!(write, Some(Ok(_))) || live != 262_144 || readback.as_deref() != Some("262144\n") {
        return TestResult::Fail("vm/max_map_count does not set the limit");
    }
    if !matches!(too_big, Some(Err(crate::FsError::InvalidData))) {
        return TestResult::Fail("vm/max_map_count took more than an int holds");
    }
    if narf_memory::DEFAULT_MAX_MAP_COUNT != 65530 {
        return TestResult::Fail("vm/max_map_count does not start at Linux's 65530");
    }
    TestResult::Pass
}
kernel_test_in!(
    "filesystem/procfs/sys_vm",
    smoke_vm_max_map_count_is_the_live_limit
);

fn smoke_vm_drop_caches_write_3() -> TestResult {
    ensure_registered();
    let w = sysctl_write(&["sys", "vm", "drop_caches"], b"3\n");
    match w {
        Some(Ok(_)) => TestResult::Pass,
        _ => TestResult::Fail("vm/drop_caches write '3' should return Ok"),
    }
}
kernel_test_in!("filesystem/procfs/sys_vm", smoke_vm_drop_caches_write_3);

fn smoke_vm_overcommit_memory_valid() -> TestResult {
    ensure_registered();
    let saved = narf_memory::reclaim::overcommit_mode() as u8;
    for &v in &[b"0\n" as &[u8], b"1\n", b"2\n"] {
        if !matches!(
            sysctl_write(&["sys", "vm", "overcommit_memory"], v),
            Some(Ok(_))
        ) {
            narf_memory::reclaim::set_overcommit_mode(saved);
            return TestResult::Fail("vm/overcommit_memory valid write failed");
        }
    }
    narf_memory::reclaim::set_overcommit_mode(saved);
    TestResult::Pass
}
kernel_test_in!("filesystem/procfs/sys_vm", smoke_vm_overcommit_memory_valid);

/// The name of a switch, its value, and whether the OOM killer takes it to be on.
type Switch = (&'static str, &'static AtomicI32, fn() -> bool);

/// `vm.oom_dump_tasks` and `vm.oom_kill_allocating_task` are off with 0 alone.
fn smoke_vm_oom_switches() -> TestResult {
    ensure_registered();
    let switches: [Switch; 2] = [
        ("oom_dump_tasks", &OOM_DUMP_TASKS, oom_dump_tasks),
        (
            "oom_kill_allocating_task",
            &OOM_KILL_ALLOCATING_TASK,
            oom_kill_allocating_task,
        ),
    ];
    for (name, cell, is_on) in switches {
        let saved = cell.load(Ordering::Relaxed);
        let path = ["sys", "vm", name];
        let set = |value: &str| {
            let written = sysctl_write(&path, value.as_bytes());
            let same = sysctl_read(&path).as_deref() == Some(value);
            (matches!(written, Some(Ok(_))) && same).then(is_on)
        };
        let seen = [set("0\n"), set("-1\n"), set("1\n")];
        cell.store(saved, Ordering::Relaxed);
        if seen != [Some(false), Some(true), Some(true)] {
            return TestResult::Fail("a switch of the OOM killer does not do what it says");
        }
    }
    TestResult::Pass
}
kernel_test_in!("filesystem/procfs/sys_vm", smoke_vm_oom_switches);

/// `proc_dointvec`: a number below 0 is one, and what is beyond an int is not.
fn smoke_vm_overcommit_ratio_is_an_int() -> TestResult {
    use narf_memory::commit;

    ensure_registered();
    let (ratio, kbytes) = (commit::overcommit_ratio(), commit::overcommit_kbytes());
    let path = ["sys", "vm", "overcommit_ratio"];
    let verdict = (|| {
        if !matches!(sysctl_write(&path, b"-20\n"), Some(Ok(_)))
            || commit::overcommit_ratio() != -20
        {
            return Err("vm/overcommit_ratio did not take a number below 0");
        }
        if sysctl_read(&path).as_deref().map(str::trim) != Some("-20") {
            return Err("vm/overcommit_ratio does not read as it was written");
        }
        for beyond in [&b"-2147483649\n"[..], b"2147483648\n", b"-\n"] {
            if !matches!(sysctl_write(&path, beyond), Some(Err(FsError::InvalidData))) {
                return Err("vm/overcommit_ratio took what is no int");
            }
        }
        if commit::overcommit_ratio() != -20 {
            return Err("a refused write changed vm/overcommit_ratio");
        }
        Ok(())
    })();
    match kbytes {
        0 => commit::set_overcommit_ratio(ratio),
        kbytes => commit::set_overcommit_kbytes(kbytes),
    }
    match verdict {
        Ok(()) => TestResult::Pass,
        Err(why) => TestResult::Fail(why),
    }
}
kernel_test_in!(
    "filesystem/procfs/sys_vm",
    smoke_vm_overcommit_ratio_is_an_int
);

fn smoke_vm_overcommit_memory_rejects_3() -> TestResult {
    ensure_registered();
    match sysctl_write(&["sys", "vm", "overcommit_memory"], b"3\n") {
        Some(Err(crate::FsError::InvalidData)) => TestResult::Pass,
        _ => TestResult::Fail("vm/overcommit_memory write '3' should return InvalidData"),
    }
}
kernel_test_in!(
    "filesystem/procfs/sys_vm",
    smoke_vm_overcommit_memory_rejects_3
);

fn smoke_vm_overcommit_memory_updates_live_mode() -> TestResult {
    ensure_registered();
    let saved = narf_memory::reclaim::overcommit_mode() as u8;
    // Write drives the live reclaim policy, not a local shadow copy.
    let w = sysctl_write(&["sys", "vm", "overcommit_memory"], b"1\n");
    let live = narf_memory::reclaim::overcommit_mode() as u64;
    let readback = sysctl_read(&["sys", "vm", "overcommit_memory"]);
    // Restore the boot default so later tests / the live kernel are unperturbed.
    narf_memory::reclaim::set_overcommit_mode(saved);
    if !matches!(w, Some(Ok(_))) {
        return TestResult::Fail("vm/overcommit_memory write '1' failed");
    }
    if live != 1 {
        return TestResult::Fail("vm/overcommit_memory write '1' did not set live mode to Always");
    }
    match readback {
        Some(s) if s == "1\n" => TestResult::Pass,
        _ => TestResult::Fail("vm/overcommit_memory read after write '1' did not return '1\\n'"),
    }
}
kernel_test_in!(
    "filesystem/procfs/sys_vm",
    smoke_vm_overcommit_memory_updates_live_mode
);

fn smoke_vm_min_free_kbytes_roundtrip() -> TestResult {
    ensure_registered();
    let saved = narf_memory::reclaim::watermark_min();
    // 8192 kB = 2048 pages, comfortably inside the [512, 65536]-page clamp,
    // so the kB->pages->kB round-trip is exact.
    let w = sysctl_write(&["sys", "vm", "min_free_kbytes"], b"8192\n");
    let live_pages = narf_memory::reclaim::watermark_min();
    let readback = sysctl_read(&["sys", "vm", "min_free_kbytes"]);
    narf_memory::reclaim::set_min_free_pages(saved);
    if !matches!(w, Some(Ok(_))) {
        return TestResult::Fail("vm/min_free_kbytes write '8192' failed");
    }
    if live_pages != 2048 {
        return TestResult::Fail(
            "vm/min_free_kbytes write '8192' did not set watermark_min to 2048 pages",
        );
    }
    match readback {
        Some(s) if s == "8192\n" => TestResult::Pass,
        _ => {
            TestResult::Fail("vm/min_free_kbytes read after write '8192' did not return '8192\\n'")
        }
    }
}
kernel_test_in!(
    "filesystem/procfs/sys_vm",
    smoke_vm_min_free_kbytes_roundtrip
);

fn smoke_vm_watermark_scale_factor_roundtrip() -> TestResult {
    ensure_registered();
    let saved = narf_memory::reclaim::watermark_scale_factor();
    let w = sysctl_write(&["sys", "vm", "watermark_scale_factor"], b"20\n");
    let live = narf_memory::reclaim::watermark_scale_factor();
    let readback = sysctl_read(&["sys", "vm", "watermark_scale_factor"]);
    narf_memory::reclaim::set_watermark_scale_factor(saved);
    if !matches!(w, Some(Ok(_))) {
        return TestResult::Fail("vm/watermark_scale_factor write '20' failed");
    }
    if live != 20 {
        return TestResult::Fail(
            "vm/watermark_scale_factor write '20' did not update the live factor",
        );
    }
    match readback {
        Some(s) if s == "20\n" => TestResult::Pass,
        _ => TestResult::Fail(
            "vm/watermark_scale_factor read after write '20' did not return '20\\n'",
        ),
    }
}
kernel_test_in!(
    "filesystem/procfs/sys_vm",
    smoke_vm_watermark_scale_factor_roundtrip
);

fn smoke_vm_dirty_background_bytes_default() -> TestResult {
    ensure_registered();
    // Setting the ratio is what puts the byte count back to 0.
    let saved = dirty_throttle::__knobs_for_test();
    let set = dirty_throttle::set_dirty_background_ratio(10);
    let read = sysctl_read(&["sys", "vm", "dirty_background_bytes"]);
    dirty_throttle::__restore_knobs_for_test(saved);
    if set.is_err() {
        return TestResult::Fail("vm/dirty_background_ratio 10 was refused");
    }
    match read {
        Some(s) if s == "0\n" => TestResult::Pass,
        _ => TestResult::Fail("vm/dirty_background_bytes default should be '0\\n'"),
    }
}
kernel_test_in!(
    "filesystem/procfs/sys_vm",
    smoke_vm_dirty_background_bytes_default
);
