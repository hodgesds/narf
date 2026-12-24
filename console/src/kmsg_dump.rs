// SPDX-License-Identifier: GPL-2.0-or-later
// SPDX-FileCopyrightText: NARF contributors
// Linux kernel credits: see LICENSES.md.
// Related Linux source: include/linux/kmsg_dump.h, kernel/printk/printk.c
// (kmsg_dump_register, kmsg_dump_desc).

//! `kmsg_dump`: hand the end of the kernel log to whoever can keep it past a
//! reboot.
//!
//! A dumper registers once. When the kernel panics, takes a fatal exception,
//! restarts in an emergency or shuts down, [`kmsg_dump`] calls it, and it
//! reads the log from the newest record back with
//! [`klog::kmsg_dump_rewind`](crate::klog::kmsg_dump_rewind) and
//! [`klog::kmsg_dump_get_buffer`](crate::klog::kmsg_dump_get_buffer).
//!
//! A dumper runs with every other CPU stopped and interrupts off, and the
//! kernel may have died anywhere: it must not allocate, and must not wait for
//! a lock.

use core::sync::atomic::{AtomicBool, AtomicPtr, Ordering};

/// Why the log is dumped (`enum kmsg_dump_reason`), in Linux's order of
/// importance.
#[derive(Copy, Clone, Debug, PartialEq, Eq, PartialOrd, Ord)]
pub enum KmsgDumpReason {
    /// `KMSG_DUMP_PANIC`
    Panic = 1,
    /// `KMSG_DUMP_OOPS`
    Oops,
    /// `KMSG_DUMP_EMERG`: a restart without a shutdown.
    Emergency,
    /// `KMSG_DUMP_SHUTDOWN`: an orderly restart or power-off.
    Shutdown,
}

impl KmsgDumpReason {
    /// `kmsg_dump_reason_str`.
    pub fn name(self) -> &'static str {
        match self {
            Self::Panic => "Panic",
            Self::Oops => "Oops",
            Self::Emergency => "Emergency",
            Self::Shutdown => "Shutdown",
        }
    }
}

/// A registered log saver (`struct kmsg_dumper`).
#[derive(Debug)]
pub struct KmsgDumper {
    pub dump: fn(KmsgDumpReason),
    /// The least important reason it wants. `None` is Linux's default: up to
    /// [`KmsgDumpReason::Oops`], or all of them with
    /// `printk.always_kmsg_dump`.
    pub max_reason: Option<KmsgDumpReason>,
}

/// `dump_list`. Null slots are free.
static DUMPERS: [AtomicPtr<KmsgDumper>; 4] = [const { AtomicPtr::new(core::ptr::null_mut()) }; 4];

/// `printk.always_kmsg_dump`.
static ALWAYS: AtomicBool = AtomicBool::new(false);

pub fn always_kmsg_dump() -> bool {
    ALWAYS.load(Ordering::Relaxed)
}

pub fn set_always_kmsg_dump(always: bool) {
    ALWAYS.store(always, Ordering::Relaxed);
}

/// `kmsg_dump_register`. `false` when it is registered already or the table is
/// full.
pub fn kmsg_dump_register(dumper: &'static KmsgDumper) -> bool {
    let new = core::ptr::from_ref(dumper).cast_mut();
    if DUMPERS.iter().any(|s| s.load(Ordering::Acquire) == new) {
        return false;
    }
    DUMPERS.iter().any(|slot| {
        slot.compare_exchange(
            core::ptr::null_mut(),
            new,
            Ordering::AcqRel,
            Ordering::Acquire,
        )
        .is_ok()
    })
}

/// `kmsg_dump_unregister`. `false` when it was not registered.
pub fn kmsg_dump_unregister(dumper: &'static KmsgDumper) -> bool {
    let old = core::ptr::from_ref(dumper).cast_mut();
    DUMPERS.iter().any(|slot| {
        slot.compare_exchange(
            old,
            core::ptr::null_mut(),
            Ordering::AcqRel,
            Ordering::Acquire,
        )
        .is_ok()
    })
}

/// Whether a dumper that asked for `max_reason` is called for `reason`.
fn wants(max_reason: Option<KmsgDumpReason>, reason: KmsgDumpReason, always: bool) -> bool {
    let max = max_reason.unwrap_or(if always {
        KmsgDumpReason::Shutdown
    } else {
        KmsgDumpReason::Oops
    });
    reason <= max
}

/// `kmsg_dump(reason)`: call every dumper that wants to know about `reason`.
pub fn kmsg_dump(reason: KmsgDumpReason) {
    for slot in &DUMPERS {
        // SAFETY: a slot holds null or a pointer made from the `&'static` that
        // `kmsg_dump_register` was given.
        let Some(dumper) = (unsafe { slot.load(Ordering::Acquire).as_ref() }) else {
            continue;
        };
        if wants(dumper.max_reason, reason, always_kmsg_dump()) {
            (dumper.dump)(reason);
        }
    }
}

mod tests {
    use super::*;
    use core::sync::atomic::AtomicU32;
    use narf_kernel_test::{kernel_test_in, TestResult};

    static CALLED: AtomicU32 = AtomicU32::new(0);

    static PROBE: KmsgDumper = KmsgDumper {
        dump: |reason| {
            CALLED.fetch_or(1 << reason as u32, Ordering::AcqRel);
        },
        max_reason: None,
    };

    /// Which reasons reach a dumper, and that registering twice or
    /// unregistering twice is refused.
    fn smoke_kmsg_dump_reasons() -> TestResult {
        use KmsgDumpReason::{Emergency, Oops, Panic, Shutdown};
        for (max, always, reason, expected) in [
            (None, false, Panic, true),
            (None, false, Oops, true),
            (None, false, Emergency, false),
            (None, false, Shutdown, false),
            (None, true, Emergency, true),
            (None, true, Shutdown, true),
            (Some(Panic), true, Oops, false),
            (Some(Emergency), false, Emergency, true),
            (Some(Emergency), false, Shutdown, false),
        ] {
            if wants(max, reason, always) != expected {
                return TestResult::Fail("a reason was filtered differently from Linux");
            }
        }
        if !kmsg_dump_register(&PROBE) || kmsg_dump_register(&PROBE) {
            return TestResult::Fail("a dumper registers exactly once");
        }
        // The live dumpers must not run: they ask for no more by default, and
        // the setting that makes them is off meanwhile.
        let always = always_kmsg_dump();
        set_always_kmsg_dump(false);
        kmsg_dump(Shutdown);
        set_always_kmsg_dump(always);
        let quiet = CALLED.load(Ordering::Acquire) == 0;
        (PROBE.dump)(Shutdown);
        if !kmsg_dump_unregister(&PROBE) || kmsg_dump_unregister(&PROBE) {
            return TestResult::Fail("a dumper unregisters exactly once");
        }
        if !quiet || CALLED.swap(0, Ordering::AcqRel) != 1 << Shutdown as u32 {
            return TestResult::Fail("a shutdown was dumped without always_kmsg_dump");
        }
        TestResult::Pass
    }
    kernel_test_in!("console/kmsg_dump", smoke_kmsg_dump_reasons);
}
