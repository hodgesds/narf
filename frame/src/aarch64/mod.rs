// SPDX-License-Identifier: GPL-2.0-or-later
// SPDX-FileCopyrightText: NARF contributors
// Linux kernel credits: see LICENSES.md.

//! aarch64-specific bring-up. `boot.S` holds the EL1 entry and stack
//! setup; it then calls `_start_rust(magic, payload)` with magic set to
//! the DTB magic (0xd00dfeed) and payload set to X0 (the DTB phys addr).
//!
//! `vec.S` holds the EL1 exception vector table and the 5 Rust-facing
//! dispatch stubs (irq / sync_spx / sync_sp0 / serror / unimpl).

core::arch::global_asm!(include_str!("boot.S"));
// `narf_el2_to_el1`, which `boot.S` calls when the loader entered at EL2.
core::arch::global_asm!(include_str!("el2.S"));
core::arch::global_asm!(include_str!("vec.S"));
// `AP_STACKS` holds one entry per possible CPU: the table is sized from
// `MAX_CPUS` here rather than a count written into the assembly.
core::arch::global_asm!(
    include_str!("smp_entry.S"),
    max_cpus = const narf_lib::percpu::MAX_CPUS,
);

pub mod boot_stack;
pub mod psci;
mod signal;
pub mod smp;
pub mod trap;
pub mod user;

extern "C" {
    /// Linker symbol for the EL1 vector table base (from `vec.S`).
    static __narf_vector_table: u8;
}

/// Whether the loader placed the image below 1 GiB, which `boot.S` takes to
/// mean a board with RAM in the first GiB and its peripherals in the fourth
/// (the Raspberry Pi 4) rather than QEMU virt's MMIO-then-RAM layout. The
/// boot page tables follow it: Normal at PA `0..0x4000_0000`, Device at
/// `0xc000_0000..0x1_0000_0000`. Anything that picks an MMIO address before
/// `ioremap` exists has to stay inside the window that is Device here.
pub fn loaded_low() -> bool {
    unsafe extern "C" {
        static __boot_low_load: u64;
    }
    // SAFETY: a linker-populated word in the image (`.boot_load_syms` in
    // build/linker/aarch64.ld), read-only.
    let link = unsafe { core::ptr::addr_of!(__boot_low_load).read() };
    // The flag lives in `.boot.data`; the image may have been relocated.
    let phys = narf_memory::kaslr::image_link_phys(link);
    // SAFETY: inside the kernel image, which the direct map covers; written
    // once by `boot.S` before the MMU came up.
    unsafe { core::ptr::read_volatile(narf_memory::PhysAddr::new(phys).kernel_ptr::<u64>()) != 0 }
}

/// Install the EL1 vector table by writing VBAR_EL1. After this call,
/// synchronous exceptions, IRQs, FIQs, and SErrors route through
/// `vec.S`'s handlers instead of whatever state the bootloader left.
///
/// # Safety
/// Must be called exactly once, on the BSP, at EL1, with IRQs masked.
pub unsafe fn init_traps() {
    // TPIDR_EL1 is UNKNOWN at reset and entry code treats zero as
    // "per-CPU stacks not installed yet" (trap::init_percpu_stacks
    // publishes the real block later); zero it before the vector
    // table goes live so that check is sound from the first entry.
    // SAFETY: TPIDR_EL1 is an EL1 software register with no
    // architectural side effect.
    unsafe {
        core::arch::asm!("msr tpidr_el1, xzr", options(nomem, nostack));
    }
    let vbar = core::ptr::addr_of!(__narf_vector_table) as u64;
    // SAFETY: address is the linker-provided vector-table base; 2 KiB
    // aligned by the asm's `.align 11`.
    // SAFETY: Valid memory or trusted environment
    unsafe {
        narf_arch::aarch64::sysreg::write_vbar_el1(vbar);
    }
    // SAFETY: EL1 on the boot CPU, before any user task.
    unsafe { narf_arch::aarch64::el0_access::init_current_cpu() };
    // The boot CPU decides what the others are measured by.
    let _ = narf_arch::aarch64::cache::record_current_cpu();
    let _ = narf_memory::aarch64::cnp::start_cpu();
    narf_memory::aarch64::context::init();
}

#[cfg(feature = "kernel-test")]
mod tests {
    use narf_kernel_test::{kernel_test_in, TestResult};
    use narf_memory::{kaslr, kernel_ram_range_mapped, PhysAddr};

    /// Reaching Rust exercises the identity map of the running boot stub.
    /// Check its TTBR1 counterpart too. The physical relocation is already
    /// included in the image bounds, so each linear address must translate
    /// back to the same physical page without a second displacement.
    fn smoke_boot_image_linear_map() -> TestResult {
        const BLOCK: u64 = 1 << 21;
        let (start, end) = kaslr::image_phys_bounds();
        let mut page = start;
        while page < end {
            if !kernel_ram_range_mapped(PhysAddr::new(page), 1) {
                return TestResult::Fail("boot image page mapped to the wrong physical address");
            }
            page = (page & !(BLOCK - 1)) + BLOCK;
        }
        TestResult::Pass
    }
    kernel_test_in!("frame/aarch64", smoke_boot_image_linear_map);
}
