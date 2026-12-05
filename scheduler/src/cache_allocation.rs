// SPDX-License-Identifier: GPL-2.0-or-later
// SPDX-FileCopyrightText: NARF contributors
// NARF scheduler/src/cputime.rs (a6ab6bf18) supplies the pinned dispatch
// identity. Linux counterpart: arch/x86/include/asm/resctrl.h, resctrl_sched_in.

use core::sync::atomic::{AtomicBool, AtomicU16, AtomicU64, Ordering};

pub const MAX_CLASSES: usize = 128;
static ACTIVE: AtomicBool = AtomicBool::new(false);
static OWNED: AtomicBool = AtomicBool::new(false);
static FAULT: AtomicBool = AtomicBool::new(false);
static GROUPS: [AtomicU64; MAX_CLASSES] = [const { AtomicU64::new(0) }; MAX_CLASSES];
static CURRENT: [AtomicU16; narf_lib::smp::MAX_CPUS] =
    [const { AtomicU16::new(0) }; narf_lib::smp::MAX_CPUS];

pub fn active() -> bool {
    ACTIVE.load(Ordering::Acquire)
}
pub fn faulted() -> bool {
    FAULT.load(Ordering::Acquire)
}
pub fn own_registers() {
    OWNED.store(true, Ordering::Release);
}
pub fn release_restored_registers() {
    OWNED.store(false, Ordering::Release);
    FAULT.store(false, Ordering::Release);
}
/// INIT or real sleep can discard CAT MSRs. Invalidate assumptions before
/// scheduling on the returning CPU. The admin can unmount to restore the
/// original machine profiles and establish a new policy after resume.
pub fn cpu_state_lost() {
    if OWNED.load(Ordering::Acquire) {
        FAULT.store(true, Ordering::Release);
        let cpu = narf_lib::percpu::current_cpu();
        CURRENT[cpu].store(u16::MAX, Ordering::Relaxed);
        switch(cpu, 0);
    }
}
pub fn enable(enabled: bool) {
    ACTIVE.store(enabled, Ordering::Release);
}

pub fn publish(class: u16, token: u64) {
    GROUPS[class as usize].store(token, Ordering::Release);
}

pub fn effective_class(token: u64) -> u16 {
    let class = (token & 0xff) as usize;
    resolve(token, GROUPS.get(class))
}

fn resolve(token: u64, live: Option<&AtomicU64>) -> u16 {
    if live.is_some_and(|g| g.load(Ordering::Acquire) == token) {
        let class = token & 0xff;
        class as u16
    } else {
        0
    }
}

fn smoke_class_retirement() -> narf_kernel_test::TestResult {
    use narf_kernel_test::TestResult;
    let old = 0x103;
    let new = 0x203;
    let slot = AtomicU64::new(old);
    if resolve(old, Some(&slot)) != 3 {
        return TestResult::Fail("assigned class");
    }
    slot.store(0, Ordering::Release);
    if resolve(old, Some(&slot)) != 0 {
        return TestResult::Fail("retired class");
    }
    slot.store(new, Ordering::Release);
    if resolve(old, Some(&slot)) != 0 || resolve(new, Some(&slot)) != 3 || resolve(new, None) != 0 {
        return TestResult::Fail("stale inherited generation reused a hardware class");
    }
    TestResult::Pass
}
narf_kernel_test::kernel_test_in!("scheduler/cache_allocation", smoke_class_retirement);

/// Called only on the owning CPU with interrupts masked.
pub(crate) fn switch(cpu: usize, token: u64) -> bool {
    let class = if faulted() { 0 } else { effective_class(token) };
    if CURRENT[cpu].load(Ordering::Relaxed) != class {
        if narf_arch::x86_64::rdt::set_allocation_class(class) != Ok(true) {
            CURRENT[cpu].store(u16::MAX, Ordering::Relaxed);
            FAULT.store(true, Ordering::Release);
            return false;
        }
        CURRENT[cpu].store(class, Ordering::Relaxed);
    }
    true
}
