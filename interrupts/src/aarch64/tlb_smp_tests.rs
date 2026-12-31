// SPDX-License-Identifier: GPL-2.0-or-later
// SPDX-FileCopyrightText: NARF contributors
// Linux kernel credits: see LICENSES.md.

//! What lets one address space run on several CPUs, on real ones.
//!
//! - `interrupts/tlb_smp`: a translation removed on one CPU is not used again by
//!   another, whether that one runs the address space all along, or runs another
//!   in between and returns to what it had cached under its ASID. The x86_64
//!   half is in `ipi_smp_tests`; here the `TLBI` is a broadcast, and no
//!   interrupt helps.
//! - `interrupts/cpu_registers`: the control registers of EL1 that a task takes
//!   for granted are the same on every CPU.
//!
//! The other CPU's steps run in a kernel task pinned to it. This CPU drives the
//! phases and waits with a bound.

use alloc::sync::Arc;
use alloc::vec::Vec;
use core::sync::atomic::{AtomicBool, AtomicU64, AtomicUsize, Ordering};

use narf_arch::aarch64::sysreg;
use narf_kernel_test::{kernel_test_in, TestResult};
use narf_memory::aarch64::context;
use narf_memory::{AddressSpace, Region, RegionPerms, VirtAddr};
use narf_scheduler::{Affinity, CpuId, TaskSpec};

const USER_VA: u64 = 0x4000_0000;
/// Far more than any step takes, also under an emulator.
const PATIENCE_NS: u64 = 5_000_000_000;

fn wait_for(mut done: impl FnMut() -> bool) -> bool {
    let deadline = narf_time::monotonic_ns() + PATIENCE_NS;
    while !done() {
        if narf_time::monotonic_ns() >= deadline {
            return false;
        }
        core::hint::spin_loop();
    }
    true
}

/// Online CPUs other than this one that really came up.
fn peers() -> Vec<usize> {
    let me = narf_lib::percpu::current_cpu();
    let live = narf_lib::smp::ever_online_bitmap() & narf_lib::smp::online_bitmap();
    live.without(me).iter().collect()
}

/// Map a new page that holds `value` at [`USER_VA`].
fn map_page(space: &AddressSpace, value: u64) -> bool {
    let Ok(frame) = narf_memory::alloc_frame() else {
        return false;
    };
    let frame = frame.start_address();
    // SAFETY: a fresh frame through the direct map.
    unsafe { frame.kernel_mut_ptr::<u64>().write_volatile(value) };
    space
        .map_region(Region {
            base: VirtAddr::new(USER_VA),
            len: 0x1000,
            perms: RegionPerms::READ | RegionPerms::WRITE,
            phys: alloc::vec![frame].into(),
        })
        .is_ok()
        // SAFETY: fresh user root built by `new_for_user`.
        && unsafe { space.materialize() }.is_ok()
}

fn new_space(value: u64) -> Option<Arc<AddressSpace>> {
    // SAFETY: the MMU is on.
    let space = Arc::new(unsafe { AddressSpace::new_for_user() }.ok()?);
    map_page(&space, value).then_some(space)
}

/// Read the word at [`USER_VA`] through the loaded root.
fn read_word() -> u64 {
    // SAFETY: callers have loaded an address space that maps the page.
    unsafe { core::ptr::read_volatile(USER_VA as *const u64) }
}

static PHASE: AtomicUsize = AtomicUsize::new(0);
static FIRST: AtomicU64 = AtomicU64::new(0);
static SECOND: AtomicU64 = AtomicU64::new(0);
static DONE: AtomicBool = AtomicBool::new(false);

/// The peer reads the page and so caches it. This CPU replaces it by `munmap` and
/// a new mapping. The peer reads again, after a visit to another address space if
/// `switch_away`.
fn unmap_case(switch_away: bool) -> TestResult {
    let Some(&cpu) = peers().first() else {
        return TestResult::Skip("needs a second CPU");
    };
    let (Some(space), Some(other)) = (new_space(1), new_space(7)) else {
        return TestResult::Skip("could not build test address spaces");
    };
    PHASE.store(0, Ordering::SeqCst);
    FIRST.store(0, Ordering::SeqCst);
    SECOND.store(0, Ordering::SeqCst);
    DONE.store(false, Ordering::SeqCst);
    let (a, b) = (space.clone(), other.clone());
    narf_scheduler::spawn_with_spec(
        async move {
            // SAFETY: EL1. The task never waits below, so it stays on this CPU,
            // whose executor outlives it.
            let outer = unsafe { context::save() };
            if a.activate().is_ok() {
                FIRST.store(read_word(), Ordering::SeqCst);
                if switch_away {
                    let _ = b.activate();
                    // Cached at the same address, under another ASID.
                    if read_word() != 7 {
                        FIRST.store(0, Ordering::SeqCst);
                    }
                }
                PHASE.store(1, Ordering::SeqCst);
                let _ = wait_for(|| PHASE.load(Ordering::SeqCst) == 2);
                let _ = a.activate();
                SECOND.store(read_word(), Ordering::SeqCst);
            }
            // SAFETY: the root of this CPU before, which is still live.
            unsafe { context::restore(outer) };
            DONE.store(true, Ordering::SeqCst);
        },
        TaskSpec {
            affinity: Affinity::pinned(CpuId(cpu as u32)),
            ..TaskSpec::kernel_any()
        },
    );
    let read_first = wait_for(|| PHASE.load(Ordering::SeqCst) != 0);
    let asid = space.translation_tag();
    let replaced =
        read_first && space.unmap_region(VirtAddr::new(USER_VA)).is_ok() && map_page(&space, 2);
    PHASE.store(2, Ordering::SeqCst);
    if !wait_for(|| DONE.load(Ordering::SeqCst)) || !replaced {
        return TestResult::Fail("the test could not drive both CPUs through the change");
    }
    if FIRST.load(Ordering::SeqCst) != 1 {
        return TestResult::Fail("the other CPU did not read each address space's own page");
    }
    if SECOND.load(Ordering::SeqCst) != 2 {
        return TestResult::Fail("another CPU used a translation after munmap returned");
    }
    if asid == 0 || space.translation_tag() != asid || other.translation_tag() == asid {
        return TestResult::Fail("each address space must keep an ASID of its own");
    }
    TestResult::Pass
}

fn smoke_aarch64_unmap_reaches_a_thread_on_another_cpu() -> TestResult {
    unmap_case(false)
}
kernel_test_in!(
    "interrupts/tlb_smp",
    smoke_aarch64_unmap_reaches_a_thread_on_another_cpu
);

fn smoke_aarch64_unmap_reaches_an_inactive_asid() -> TestResult {
    unmap_case(true)
}
kernel_test_in!(
    "interrupts/tlb_smp",
    smoke_aarch64_unmap_reaches_an_inactive_asid
);

/// `SCTLR_EL1.TCF` and `TCF0`, which the exception vectors and a domain switch
/// change for a while.
const SCTLR_TCF: u64 = 0b1111 << 38;

fn control_register(which: u64) -> u64 {
    // SAFETY: reads of EL1's own control registers.
    unsafe {
        match which {
            0 => sysreg::read_sctlr_el1() & !SCTLR_TCF,
            1 => sysreg::read_tcr_el1(),
            _ => {
                let cpacr: u64;
                core::arch::asm!(
                    "mrs {v}, cpacr_el1",
                    v = out(reg) cpacr,
                    options(nomem, nostack, preserves_flags),
                );
                cpacr
            }
        }
    }
}

fn smoke_aarch64_cpus_have_the_same_control_registers() -> TestResult {
    let here = [0, 1, 2].map(control_register);
    if here[0] & sysreg::SCTLR_EL1_BOOT != sysreg::SCTLR_EL1_BOOT {
        return TestResult::Fail("SCTLR_EL1 is not what boot.S sets up");
    }
    for cpu in peers() {
        for (which, &mine) in here.iter().enumerate() {
            match narf_lib::smp_call::call_on_cpu(cpu as u32, control_register, which as u64) {
                Ok(theirs) if theirs == mine => {}
                Ok(_) => {
                    return TestResult::Fail(match which {
                        0 => "SCTLR_EL1 differs between CPUs",
                        1 => "TCR_EL1 differs between CPUs",
                        _ => "CPACR_EL1 differs between CPUs",
                    });
                }
                Err(_) => return TestResult::Skip("another CPU did not answer"),
            }
        }
    }
    TestResult::Pass
}
kernel_test_in!(
    "interrupts/cpu_registers",
    smoke_aarch64_cpus_have_the_same_control_registers
);
