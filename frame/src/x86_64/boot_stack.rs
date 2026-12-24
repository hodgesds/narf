// SPDX-License-Identifier: GPL-2.0-or-later
// SPDX-FileCopyrightText: NARF contributors
// Linux kernel credits: see LICENSES.md.

//! The x86_64 boot CPU's stack: how deep it has gone, and
//! whether it ran off the end (#4036).
//!
//! `boot.S` paints the 64 KiB stack and the 16 KiB guard region
//! below it with [`PAINT`] before first use (the aarch64
//! `boot_stack` shape). The stack grows down from `stack_top`,
//! so the lowest word that no longer holds the paint is its
//! high-water mark, and any changed word in the guard means a
//! frame reached past `stack_bottom` — previously that wrote
//! into the `reloc_*` scratch / page tables below with no
//! report. The stub's 2 MiB window mappings cannot leave a
//! single page unmapped as a hardware guard this early; a
//! painted guard checked after init is what the layout can
//! check. Long-lived entry stacks (rsp0/IST/hardirq) are
//! already guarded `KernelStack` allocations; this stack is
//! early-boot only and abandoned once those exist.

use narf_memory::PhysAddr;

/// Word `boot.S` fills the stack and its guard with ("ATSKATSK").
pub const PAINT: u64 = 0x4B53_5441_4B53_5441;

/// Measured use of the boot stack.
#[derive(Clone, Copy, Debug)]
pub struct Usage {
    /// Stack size in bytes (`stack_top - stack_bottom`).
    pub size: u64,
    /// Bytes below `stack_top` that have been written at least once.
    pub used: u64,
    /// Guard size in bytes.
    pub guard: u64,
    /// Guard words that no longer hold the paint.
    pub guard_written: u64,
    /// Lowest guard address written, when any was.
    pub lowest_written: Option<u64>,
}

/// Read the paint: high-water mark and guard state.
pub fn usage() -> Usage {
    unsafe extern "C" {
        static __boot_stack_bounds: [u64; 3];
    }
    // SAFETY: three linker-populated words in the image
    // (`.boot_stack_bounds` in build/linker/x86_64.ld),
    // read-only. Link-time physical values; the image may have
    // been relocated.
    let bounds = unsafe { core::ptr::addr_of!(__boot_stack_bounds).read() };
    let [guard, bottom, top] = bounds.map(narf_memory::kaslr::image_link_phys);
    let word = |phys: u64| -> u64 {
        // SAFETY: inside the kernel image, which the direct map
        // covers; the words are only read.
        unsafe { core::ptr::read_volatile(PhysAddr::new(phys).kernel_ptr::<u64>()) }
    };
    scan(guard, bottom, top, word)
}

/// Record the stack for walks of this CPU's frames: the boot CPU's executor
/// stays on it. Call on the boot CPU.
pub fn register() {
    unsafe extern "C" {
        static __boot_stack_bounds: [u64; 3];
    }
    // SAFETY: as in [`usage`].
    let [_, bottom, top] = unsafe { core::ptr::addr_of!(__boot_stack_bounds).read() };
    // `boot.S` runs Rust on the stack's address in the image window.
    let virt = |link_phys: u64| narf_memory::kaslr::kernel_virt_base() + link_phys;
    narf_memory::kstack::set_cpu_stack(
        narf_memory::kstack::CpuStack::Executor,
        0,
        virt(bottom),
        virt(top),
    );
}

/// Pure paint scan behind [`usage`] (#4036), fixture-testable
/// without boot memory. Bounds are trusted as the boot.S
/// contract states them (`guard <= bottom <= top`, 8-byte
/// aligned); degenerate bounds report zero use rather than
/// wrapping.
pub fn scan(guard: u64, bottom: u64, top: u64, word: impl Fn(u64) -> u64) -> Usage {
    if guard > bottom || bottom > top {
        return Usage {
            size: 0,
            used: 0,
            guard: 0,
            guard_written: 0,
            lowest_written: None,
        };
    }
    let mut guard_written = 0;
    let mut lowest_written = None;
    for phys in (guard..bottom).step_by(8) {
        if word(phys) != PAINT {
            guard_written += 1;
            lowest_written.get_or_insert(phys);
        }
    }
    let deepest = (bottom..top)
        .step_by(8)
        .find(|&phys| word(phys) != PAINT)
        .unwrap_or(top);
    Usage {
        size: top - bottom,
        used: top - deepest,
        guard: bottom - guard,
        guard_written,
        lowest_written,
    }
}

#[cfg(any(test, feature = "kernel-test"))]
mod tests {
    use super::*;
    use narf_kernel_test::{kernel_test_in, TestResult};

    /// #4036: paint scan — clean guard, high-water from the
    /// deepest written word, guard damage counted and located,
    /// degenerate bounds never wrap.
    fn smoke_x86_boot_stack_scan() -> TestResult {
        let clean = scan(0x1000, 0x5000, 0x15000, |phys| {
            if phys >= 0x14000 {
                0xdead
            } else {
                PAINT
            }
        });
        if clean.size != 0x10000 || clean.used != 0x1000 || clean.guard != 0x4000 {
            return TestResult::Fail("scan sizes");
        }
        if clean.guard_written != 0 || clean.lowest_written.is_some() {
            return TestResult::Fail("clean guard reported damaged");
        }
        let damaged = scan(0x1000, 0x5000, 0x15000, |phys| {
            if phys >= 0x4ff0 {
                0xdead
            } else {
                PAINT
            }
        });
        if damaged.guard_written != 2 || damaged.lowest_written != Some(0x4ff0) {
            return TestResult::Fail("guard damage not located");
        }
        if damaged.used != 0x10000 {
            return TestResult::Fail("full stack use");
        }
        let untouched = scan(0x1000, 0x5000, 0x15000, |_| PAINT);
        if untouched.used != 0 {
            return TestResult::Fail("untouched stack used");
        }
        let degenerate = scan(0x15000, 0x5000, 0x1000, |_| 0);
        if degenerate.size != 0 || degenerate.used != 0 || degenerate.guard_written != 0 {
            return TestResult::Fail("degenerate bounds wrapped");
        }
        TestResult::Pass
    }
    kernel_test_in!("frame/x86_64", smoke_x86_boot_stack_scan);
}
