// SPDX-License-Identifier: GPL-2.0-or-later
// SPDX-FileCopyrightText: NARF contributors
// Linux kernel credits: see LICENSES.md.

//! The boot CPU's stack: how deep it has gone, and whether it ran off the end.
//!
//! `boot.S` paints the stack and the guard region below it with
//! [`PAINT`] before first use. The stack grows down from `stack_top`, so the
//! lowest word that no longer holds the paint is its high-water mark, and
//! any changed word in the guard means a frame reached past `stack_bottom`.
//! The guard is checked after boot: the boot stack runs every initcall, and
//! it used to sit directly above the boot page tables, where an overflow
//! silently cleared kernel-image L2 descriptors.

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
    // SAFETY: three linker-populated words in the image (`.boot_stack_bounds`
    // in build/linker/aarch64.ld), read-only.
    let bounds = unsafe { core::ptr::addr_of!(__boot_stack_bounds).read() };
    // Link-time physical values; the image may have been relocated.
    let [guard, bottom, top] = bounds.map(narf_memory::kaslr::image_link_phys);
    let word = |phys: u64| -> u64 {
        // SAFETY: inside the kernel image, which the direct map covers; the
        // words are only read, and a racing write is just a newer value.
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
    // `boot.S` runs Rust on the stack's address in the linear map.
    let virt = |link_phys: u64| {
        PhysAddr::new(narf_memory::kaslr::image_link_phys(link_phys)).kernel_ptr::<u8>() as u64
    };
    narf_memory::kstack::set_cpu_stack(
        narf_memory::kstack::CpuStack::Executor,
        0,
        virt(bottom),
        virt(top),
    );
}

/// Pure paint scan behind [`usage`] (#4036): given the guard/stack
/// bounds and a word reader, compute high-water use and guard
/// damage. Split out so the audit logic is fixture-testable
/// without boot memory: an untouched stack reports `used == 0`, a
/// frame that reached into the guard is counted and located, and
/// a fully painted guard is clean. Bounds are trusted as the
/// linker/boot.S contract states them (`guard <= bottom <= top`,
/// 8-byte aligned); degenerate bounds report zero use rather than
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
    fn smoke_boot_stack_scan() -> TestResult {
        // Guard 0x1000..0x2000, stack 0x2000..0x6000; deepest
        // written stack word at 0x5000, guard clean.
        let clean = scan(0x1000, 0x2000, 0x6000, |phys| {
            if phys >= 0x5000 {
                0xdead
            } else {
                PAINT
            }
        });
        if clean.size != 0x4000 || clean.used != 0x1000 || clean.guard != 0x1000 {
            return TestResult::Fail("scan sizes");
        }
        if clean.guard_written != 0 || clean.lowest_written.is_some() {
            return TestResult::Fail("clean guard reported damaged");
        }
        // Overflow into the guard: two words written from 0x1ff0.
        let damaged = scan(0x1000, 0x2000, 0x6000, |phys| {
            if phys >= 0x1ff0 {
                0xdead
            } else {
                PAINT
            }
        });
        if damaged.guard_written != 2 || damaged.lowest_written != Some(0x1ff0) {
            return TestResult::Fail("guard damage not located");
        }
        if damaged.used != 0x4000 {
            return TestResult::Fail("full stack use");
        }
        // Untouched and degenerate.
        let untouched = scan(0x1000, 0x2000, 0x6000, |_| PAINT);
        if untouched.used != 0 {
            return TestResult::Fail("untouched stack used");
        }
        let degenerate = scan(0x6000, 0x2000, 0x1000, |_| 0);
        if degenerate.size != 0 || degenerate.used != 0 || degenerate.guard_written != 0 {
            return TestResult::Fail("degenerate bounds wrapped");
        }
        TestResult::Pass
    }
    kernel_test_in!("frame/aarch64", smoke_boot_stack_scan);
}
