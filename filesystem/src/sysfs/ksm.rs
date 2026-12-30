// SPDX-License-Identifier: GPL-2.0-or-later
// SPDX-FileCopyrightText: NARF contributors
// Linux kernel credits: see LICENSES.md.

//! `/sys/kernel/mm/ksm/` (`mm/ksm.c` `ksm_attrs`) over `narf_memory::ksm`,
//! and ksmd (`ksm_scan_thread`): a kernel task that runs while `run` is 1,
//! scanning `pages_to_scan` pages and then sleeping `sleep_millisecs`.

use alloc::format;
use alloc::string::String;
use core::future::{poll_fn, Future};
use core::sync::atomic::{AtomicBool, AtomicU32, AtomicU64, Ordering};
use core::task::{Poll, Waker};

use narf_lib::sync::IrqSafeSpinLock;
use narf_memory::ksm::{self, KsmError, KsmStats};

use super::{
    get_or_create_child, kobject_add_attr, kobject_add_writable_attr, kstrtobool, sysfs_streq,
    Kobject,
};
use crate::fsopts::{kstrtoint, kstrtou64, kstrtouint};
use crate::FsError;
use narf_lib::tcb_arena::TcbArc;

fn utf8(buf: &[u8]) -> Result<&str, FsError> {
    core::str::from_utf8(buf).map_err(|_| FsError::InvalidData)
}

fn uint10(buf: &[u8]) -> Result<u32, FsError> {
    kstrtouint(utf8(buf)?, 10).ok_or(FsError::InvalidData)
}

fn ulong10(buf: &[u8]) -> Result<u64, FsError> {
    kstrtou64(utf8(buf)?, 10).ok_or(FsError::InvalidData)
}

/// What the two files say that hand on the error of `kstrtoul` or `kstrtoint`: `ERANGE` for a
/// number that does not fit. Only the second knows of one below 0.
fn number_error(buf: &[u8], signed: bool) -> FsError {
    let text = buf.strip_suffix(b"\n").unwrap_or(buf);
    let digits = text
        .strip_prefix(b"+")
        .or_else(|| text.strip_prefix(b"-").filter(|_| signed))
        .unwrap_or(text);
    if !digits.is_empty() && digits.iter().all(u8::is_ascii_digit) {
        FsError::OutOfRange
    } else {
        FsError::InvalidData
    }
}

fn errno(e: KsmError) -> FsError {
    match e {
        KsmError::Invalid => FsError::InvalidData,
        KsmError::Busy => FsError::Busy,
        KsmError::NoMemory => FsError::OutOfMemory,
    }
}

fn show_u32(a: &'static AtomicU32) -> impl Fn() -> String {
    move || format!("{}\n", a.load(Ordering::Relaxed))
}

fn show_u64(a: &'static AtomicU64) -> impl Fn() -> String {
    move || format!("{}\n", a.load(Ordering::Relaxed))
}

fn show_bool(a: &'static AtomicBool) -> impl Fn() -> String {
    move || format!("{}\n", u32::from(a.load(Ordering::Relaxed)))
}

fn store_u32(a: &'static AtomicU32) -> impl Fn(&[u8]) -> Result<(), FsError> {
    move |b| {
        a.store(uint10(b)?, Ordering::Relaxed);
        Ok(())
    }
}

fn store_u64(a: &'static AtomicU64) -> impl Fn(&[u8]) -> Result<(), FsError> {
    move |b| {
        a.store(ulong10(b)?, Ordering::Relaxed);
        Ok(())
    }
}

fn store_bool(a: &'static AtomicBool) -> impl Fn(&[u8]) -> Result<(), FsError> {
    move |b| {
        a.store(kstrtobool(b)?, Ordering::Relaxed);
        Ok(())
    }
}

/// Set while a ksmd task is alive.
static KSMD: AtomicBool = AtomicBool::new(false);

/// ksmd between two batches (`ksm_iter_wait`).
static ITER_WAIT: IrqSafeSpinLock<Option<Waker>> = IrqSafeSpinLock::new(None);

/// Wait `sleep_millisecs`, or until that is changed.
async fn wait_for_next_batch() {
    let ms = ksm::SLEEP_MILLISECS.load(Ordering::Relaxed);
    let mut sleep = core::pin::pin!(narf_time::sleep_ms(u64::from(ms.max(1))));
    poll_fn(|cx| {
        let before = ITER_WAIT.lock().replace(cx.waker().clone());
        drop(before);
        if ksm::SLEEP_MILLISECS.load(Ordering::Acquire) != ms {
            return Poll::Ready(());
        }
        sleep.as_mut().poll(cx)
    })
    .await;
}

/// `sleep_millisecs_store`
fn store_sleep(buf: &[u8]) -> Result<(), FsError> {
    ksm::SLEEP_MILLISECS.store(uint10(buf)?, Ordering::Release);
    let ksmd = ITER_WAIT.lock().take();
    if let Some(ksmd) = ksmd {
        ksmd.wake();
    }
    Ok(())
}

/// `ksm_scan_thread`: scan while `run` is 1, then exit. The next `run`
/// write of 1 starts it again.
fn ksmd_wake() {
    if KSMD.swap(true, Ordering::AcqRel) {
        return;
    }
    narf_scheduler::spawn_with_spec(
        async {
            loop {
                while ksm::run() & ksm::KSM_RUN_MERGE != 0 {
                    if ksm::ksmd_should_run() {
                        ksm::ksmd_scan(&narf_time::wall::monotonic_ns);
                    }
                    wait_for_next_batch().await;
                }
                KSMD.store(false, Ordering::Release);
                // A `run` write of 1 that saw this task still alive did not
                // start another one: carry on for it.
                if ksm::run() & ksm::KSM_RUN_MERGE == 0 || KSMD.swap(true, Ordering::AcqRel) {
                    return;
                }
            }
        },
        narf_scheduler::TaskSpec {
            // `set_user_nice(current, 5)`
            priority: narf_scheduler::Priority(5),
            ..narf_scheduler::TaskSpec::kernel_any()
        },
    );
}

/// `run_store`: 0 stops ksmd, 1 starts it, 2 unshares every KSM page.
fn store_run(buf: &[u8]) -> Result<(), FsError> {
    let flags = uint10(buf)?;
    if ksm::set_run(flags).map_err(errno)? {
        ksmd_wake();
    }
    Ok(())
}

fn stat(f: fn(&KsmStats) -> String) -> impl Fn() -> String {
    move || f(&ksm::stats())
}

/// `ksm_init` → `sysfs_create_group(mm_kobj, &ksm_attr_group)`.
pub(super) fn populate(mm: &TcbArc<Kobject>) {
    let dir = get_or_create_child(mm, "ksm");
    kobject_add_writable_attr(
        &dir,
        "sleep_millisecs",
        show_u32(&ksm::SLEEP_MILLISECS),
        store_sleep,
    );
    kobject_add_writable_attr(
        &dir,
        "pages_to_scan",
        || format!("{}\n", ksm::pages_to_scan()),
        |b| ksm::set_pages_to_scan(uint10(b)?).map_err(errno),
    );
    kobject_add_writable_attr(&dir, "run", || format!("{}\n", ksm::run()), store_run);
    kobject_add_attr(
        &dir,
        "pages_scanned",
        stat(|s| format!("{}\n", s.pages_scanned)),
    );
    kobject_add_attr(
        &dir,
        "pages_shared",
        stat(|s| format!("{}\n", s.pages_shared)),
    );
    kobject_add_attr(
        &dir,
        "pages_sharing",
        stat(|s| format!("{}\n", s.pages_sharing)),
    );
    kobject_add_attr(
        &dir,
        "pages_unshared",
        stat(|s| format!("{}\n", s.pages_unshared)),
    );
    kobject_add_attr(
        &dir,
        "pages_volatile",
        stat(|s| format!("{}\n", s.pages_volatile)),
    );
    kobject_add_attr(
        &dir,
        "pages_skipped",
        stat(|s| format!("{}\n", s.pages_skipped)),
    );
    kobject_add_attr(
        &dir,
        "ksm_zero_pages",
        stat(|s| format!("{}\n", s.ksm_zero_pages)),
    );
    kobject_add_attr(&dir, "full_scans", stat(|s| format!("{}\n", s.full_scans)));
    // `CONFIG_NUMA` (on in every distribution kernel).
    kobject_add_writable_attr(
        &dir,
        "merge_across_nodes",
        || format!("{}\n", ksm::merge_across_nodes()),
        |b| {
            let knob = kstrtou64(utf8(b)?, 10).ok_or_else(|| number_error(b, false))?;
            ksm::set_merge_across_nodes(knob).map_err(errno)
        },
    );
    kobject_add_writable_attr(
        &dir,
        "max_page_sharing",
        || format!("{}\n", ksm::max_page_sharing()),
        |b| {
            let knob = kstrtoint(utf8(b)?, 10).ok_or_else(|| number_error(b, true))?;
            ksm::set_max_page_sharing(knob).map_err(errno)
        },
    );
    kobject_add_attr(
        &dir,
        "stable_node_chains",
        stat(|s| format!("{}\n", s.stable_node_chains)),
    );
    kobject_add_attr(
        &dir,
        "stable_node_dups",
        stat(|s| format!("{}\n", s.stable_node_dups)),
    );
    kobject_add_writable_attr(
        &dir,
        "stable_node_chains_prune_millisecs",
        show_u32(&ksm::PRUNE_MILLISECS),
        store_u32(&ksm::PRUNE_MILLISECS),
    );
    kobject_add_writable_attr(
        &dir,
        "use_zero_pages",
        show_bool(&ksm::USE_ZERO_PAGES),
        store_bool(&ksm::USE_ZERO_PAGES),
    );
    kobject_add_attr(
        &dir,
        "general_profit",
        stat(|s| format!("{}\n", s.general_profit)),
    );
    kobject_add_writable_attr(
        &dir,
        "smart_scan",
        show_bool(&ksm::SMART_SCAN),
        store_bool(&ksm::SMART_SCAN),
    );
    kobject_add_writable_attr(
        &dir,
        "advisor_mode",
        || {
            String::from(if ksm::advisor_scan_time() {
                "none [scan-time]\n"
            } else {
                "[none] scan-time\n"
            })
        },
        |b| {
            if sysfs_streq(b, "scan-time") {
                ksm::set_advisor_scan_time(true);
            } else if sysfs_streq(b, "none") {
                ksm::set_advisor_scan_time(false);
            } else {
                return Err(FsError::InvalidData);
            }
            Ok(())
        },
    );
    kobject_add_writable_attr(
        &dir,
        "advisor_max_cpu",
        show_u32(&ksm::ADVISOR_MAX_CPU),
        // `kstrtoul` into an `unsigned int`: the low 32 bits.
        |b| {
            ksm::ADVISOR_MAX_CPU.store(ulong10(b)? as u32, Ordering::Relaxed);
            Ok(())
        },
    );
    kobject_add_writable_attr(
        &dir,
        "advisor_min_pages_to_scan",
        show_u64(&ksm::ADVISOR_MIN_PAGES),
        store_u64(&ksm::ADVISOR_MIN_PAGES),
    );
    kobject_add_writable_attr(
        &dir,
        "advisor_max_pages_to_scan",
        show_u64(&ksm::ADVISOR_MAX_PAGES),
        store_u64(&ksm::ADVISOR_MAX_PAGES),
    );
    kobject_add_writable_attr(
        &dir,
        "advisor_target_scan_time",
        show_u64(&ksm::ADVISOR_TARGET_SCAN_TIME),
        |b| {
            let v = ulong10(b)?;
            if v < 1 {
                return Err(FsError::InvalidData);
            }
            ksm::ADVISOR_TARGET_SCAN_TIME.store(v, Ordering::Relaxed);
            Ok(())
        },
    );
}

const ATTRS: [&str; 24] = [
    "run",
    "pages_to_scan",
    "sleep_millisecs",
    "pages_scanned",
    "pages_shared",
    "pages_sharing",
    "pages_unshared",
    "pages_volatile",
    "pages_skipped",
    "ksm_zero_pages",
    "full_scans",
    "merge_across_nodes",
    "max_page_sharing",
    "stable_node_chains",
    "stable_node_dups",
    "stable_node_chains_prune_millisecs",
    "use_zero_pages",
    "general_profit",
    "smart_scan",
    "advisor_mode",
    "advisor_max_cpu",
    "advisor_min_pages_to_scan",
    "advisor_max_pages_to_scan",
    "advisor_target_scan_time",
];

fn ksm_checks(dir: &Kobject) -> Result<(), &'static str> {
    let show = |n: &str| dir.attr_show(n).unwrap_or_default();
    if ATTRS.iter().any(|name| !show(name).ends_with('\n')) {
        return Err("a ksm attribute is missing");
    }
    if show("max_page_sharing") != "256\n"
        || show("smart_scan") != "1\n"
        || show("advisor_target_scan_time") != "200\n"
    {
        return Err("ksm defaults differ from mm/ksm.c");
    }
    if dir.attr_store("run", b"3") != Some(Err(FsError::InvalidData))
        || dir.attr_store("run", b"x") != Some(Err(FsError::InvalidData))
        || dir.attr_store("max_page_sharing", b"1") != Some(Err(FsError::InvalidData))
        || dir.attr_store("max_page_sharing", b"4294967296\n") != Some(Err(FsError::OutOfRange))
        || dir.attr_store("merge_across_nodes", b"2") != Some(Err(FsError::InvalidData))
        || dir.attr_store("merge_across_nodes", b"x") != Some(Err(FsError::InvalidData))
        || dir.attr_store("merge_across_nodes", b"-1") != Some(Err(FsError::InvalidData))
        || dir.attr_store("advisor_target_scan_time", b"0") != Some(Err(FsError::InvalidData))
    {
        return Err("range checks differ from mm/ksm.c");
    }
    // The scan-time advisor owns pages_to_scan.
    let before = show("pages_to_scan");
    if dir.attr_store("advisor_mode", b"scan-time\n") != Some(Ok(()))
        || show("advisor_mode") != "none [scan-time]\n"
        || show("pages_to_scan") != "500\n"
        || dir.attr_store("pages_to_scan", b"7") != Some(Err(FsError::InvalidData))
        || dir.attr_store("advisor_mode", b"none") != Some(Ok(()))
        || show("advisor_mode") != "[none] scan-time\n"
        || show("pages_to_scan") != "100\n"
        || dir.attr_store("pages_to_scan", before.trim_end().as_bytes()) != Some(Ok(()))
    {
        return Err("advisor_mode does not drive pages_to_scan");
    }
    Ok(())
}

fn smoke_sysfs_ksm_attrs() -> narf_kernel_test::TestResult {
    use narf_kernel_test::TestResult;
    let mm = get_or_create_child(&get_or_create_child(&super::get_root(), "kernel"), "mm");
    populate(&mm);
    let Some(dir) = mm.get_child("ksm") else {
        return TestResult::Fail("/sys/kernel/mm/ksm missing");
    };
    match ksm_checks(&dir) {
        Ok(()) => TestResult::Pass,
        Err(e) => TestResult::Fail(e),
    }
}
narf_kernel_test::kernel_test_in!("filesystem/sysfs/ksm", smoke_sysfs_ksm_attrs);
