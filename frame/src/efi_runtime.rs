// SPDX-License-Identifier: GPL-2.0-or-later
// SPDX-FileCopyrightText: NARF contributors
// Linux kernel credits: see LICENSES.md.

//! EFI Runtime Services bring-up: `SetVirtualAddressMap` + window install.
//!
//! The boot path preserves the final EFI memory map (Multiboot2 tag 17
//! on x86_64, the `linux,uefi-*` `/chosen` properties on aarch64).
//! This module performs the one-shot `SetVirtualAddressMap` transition
//! and maps the firmware's runtime regions into a dedicated firmware
//! window, then installs the runtime-services table at its window
//! address — after which `get_variable` / `set_variable` (hence
//! efivarfs) work and the installer can create a UEFI boot entry
//! from within NARF.
//!
//! Sequencing (x86_64): `enter_virtual_mode` runs BEFORE `init_mmu`,
//! on boot.S's executable 0..4 GiB identity map — the SVAM call must
//! run while firmware code is executable. `install_runtime_window_and_table`
//! runs AFTER `init_mmu` (in the `Ok` arm, after
//! `release_early_ceiling`), mapping the runtime regions into the
//! window and installing the table at its window VA.
//!
//! Sequencing (aarch64): both run in the `init_mmu` `Ok` arm after
//! the GIC remap, before `start_aps`. `enter_virtual_mode` clears
//! PXN|UXN on the TTBR0 L2 blocks covering runtime CODE (the TTBR0
//! identity map is NX outside `.boot`) and calls SVAM through the
//! physical pointer, then `install_runtime_window_and_table` maps
//! the TTBR1 window and installs.
//!
//! Every failure is reported through `Err`; the caller logs it and
//! boot continues with the runtime unavailable, exactly as on a
//! non-EFI boot. The runtime is an optional service, never a boot
//! requirement.
//!
//! Known limitation: on aarch64 the final memory-map buffer is a
//! pool allocation at an arbitrary address; when it lands at or
//! above the TTBR1 window's end (PA 0x8000_0000, i.e. on machines
//! with more than 2 GiB of RAM) the kernel cannot read it at
//! `parse_raw` time and the runtime stays unavailable. The
//! standard QEMU virt guest (1 GiB RAM) is unaffected. A later
//! change could copy the map into a low allocation in the loader.

use core::fmt::Write;
use core::sync::atomic::{AtomicU64, Ordering};

use narf_boot::firmware as boot_firmware;
use narf_efi::runtime as efi_runtime;
use narf_memory::{PhysAddr, VirtAddr};

/// Physical address of the Runtime Services table, captured by
/// `enter_virtual_mode` (the table does not move across SVAM, only
/// its addressing changes). 0 = no transition performed.
static RT_PHYS: AtomicU64 = AtomicU64::new(0);

/// A bring-up failure. The caller logs it and continues booting
/// with the runtime unavailable.
#[derive(Copy, Clone, Debug, PartialEq, Eq)]
pub enum EfiRuntimeError {
    /// No EFI memory map was preserved by the boot path.
    NoEfiMap,
    /// No EFI system table in the firmware handoff.
    NoSystemTable,
    /// The RuntimeServices pointer could not be read.
    NoRuntimeServices,
    /// The table header failed validation.
    BadTable,
    /// `SetVirtualAddressMap` returned an error (or was refused).
    SvamFailed,
    /// A runtime region does not fit the firmware window.
    OutOfWindow,
    /// The window slot is already occupied.
    /// (x86_64 only: aarch64 installs into a fresh L1 range.)
    #[cfg(target_arch = "x86_64")]
    WindowBusy,
    /// A window mapping failed.
    MapFailed,
    /// A runtime code region is not executable through the
    /// pre-SVAM identity map (aarch64 only).
    #[cfg(target_arch = "aarch64")]
    CodeNotExecutable,
}

/// Log a bring-up failure on the console. Boot continues with the
/// runtime unavailable.
pub fn log_fail(step: &str, e: EfiRuntimeError) {
    let _ = writeln!(
        narf_console::Writer,
        "  efi: {step} failed ({e:?}) — runtime services unavailable"
    );
}

/// x86_64, before `init_mmu`: perform `SetVirtualAddressMap`
/// through boot.S's executable 0..4 GiB identity map.
///
/// The RT table and the SVAM function pointer must be below 4 GiB
/// (inside the identity map) or the transition is skipped.
#[cfg(target_arch = "x86_64")]
pub fn enter_virtual_mode() -> Result<(), EfiRuntimeError> {
    // SAFETY: single-threaded boot, before any reader runs.
    let Some(map) = (unsafe { boot_firmware::efi_memory_map_mut() }) else {
        return Err(EfiRuntimeError::NoEfiMap);
    };
    let handoff = boot_firmware::firmware_handoff();
    let Some(systab) = handoff.efi_system_table else {
        return Err(EfiRuntimeError::NoSystemTable);
    };
    // The identity map covers [0, 4 GiB); the system table must be
    // readable through it.
    if systab >= (4u64 << 30) {
        return Err(EfiRuntimeError::NoSystemTable);
    }
    let read = |phys: u64, out: &mut [u8]| -> bool {
        let Some(end) = phys.checked_add(out.len() as u64) else {
            return false;
        };
        if end > (4u64 << 30) {
            return false;
        }
        // SAFETY: phys < 4 GiB is identity-mapped by boot.S; the
        // range was bounds-checked above.
        unsafe {
            let src = core::slice::from_raw_parts(phys as *const u8, out.len());
            out.copy_from_slice(src);
        }
        true
    };
    let Some(rt_phys) = boot_firmware::runtime_services_table(systab, &read) else {
        return Err(EfiRuntimeError::NoRuntimeServices);
    };
    if rt_phys >= (4u64 << 30) {
        return Err(EfiRuntimeError::NoRuntimeServices);
    }
    // SAFETY: rt_phys < 4 GiB is identity-mapped.
    let rt = rt_phys as *const efi_runtime::EfiRuntimeServicesTable;
    // SAFETY: rt points at the firmware table in identity-mapped memory.
    unsafe { efi_runtime::validate_table(rt) }.map_err(|_| EfiRuntimeError::BadTable)?;
    // SAFETY: descriptors are the preserved final map; the SVAM
    // pointer is < 4 GiB, hence executable through the identity map.
    let status = unsafe {
        efi_runtime::set_virtual_address_map(
            rt,
            map,
            boot_firmware::efi_memory_map_descriptor_size(),
            boot_firmware::efi_memory_map_descriptor_version(),
            narf_memory::EFI_RUNTIME_WINDOW_BASE,
            narf_memory::EFI_RUNTIME_WINDOW_SIZE,
        )
    };
    if efi_runtime::efi_error(status) {
        return Err(EfiRuntimeError::SvamFailed);
    }
    RT_PHYS.store(rt_phys, Ordering::Release);
    Ok(())
}

/// aarch64, after `init_mmu`: perform `SetVirtualAddressMap`
/// through the TTBR0 identity map.
///
/// The TTBR0 identity map is NX outside `.boot`, so the L2 blocks
/// covering runtime CODE are made executable first (transient: the
/// identity map is dropped later in boot anyway). Runtime code
/// outside TTBR0's [0x40000000, 0x80000000) window cannot be
/// executed this way, so the transition is skipped.
#[cfg(target_arch = "aarch64")]
pub fn enter_virtual_mode() -> Result<(), EfiRuntimeError> {
    // SAFETY: single-threaded boot, before any reader runs.
    let Some(map) = (unsafe { boot_firmware::efi_memory_map_mut() }) else {
        return Err(EfiRuntimeError::NoEfiMap);
    };
    let handoff = boot_firmware::firmware_handoff();
    let Some(systab) = handoff.efi_system_table else {
        return Err(EfiRuntimeError::NoSystemTable);
    };
    // Reads go through the TTBR1 linear map (PA below
    // `direct_map_phys_end`); anything else is unreadable here.
    let read = |phys: u64, out: &mut [u8]| -> bool {
        let Some(end) = phys.checked_add(out.len() as u64) else {
            return false;
        };
        if end > narf_memory::direct_map_phys_end() {
            return false;
        }
        // SAFETY: phys is below the direct-map extent, hence
        // reachable through `kernel_ptr`; the range was
        // bounds-checked above.
        unsafe {
            let src = PhysAddr::new(phys).kernel_ptr::<u8>();
            let src = core::slice::from_raw_parts(src, out.len());
            out.copy_from_slice(src);
        }
        true
    };
    let Some(rt_phys) = boot_firmware::runtime_services_table(systab, &read) else {
        return Err(EfiRuntimeError::NoRuntimeServices);
    };
    // Runtime CODE must be executable through the TTBR0 identity
    // map before the SVAM call can run.
    for d in map.iter() {
        if !d.is_runtime_code() {
            continue;
        }
        let Some(end) = d.physical_start.checked_add(d.byte_len()) else {
            return Err(EfiRuntimeError::OutOfWindow);
        };
        if end > narf_memory::EFI_RUNTIME_WINDOW_SIZE {
            return Err(EfiRuntimeError::OutOfWindow);
        }
        clear_ttbr0_exec_block(d.physical_start, end)?;
    }
    // SAFETY: rt_phys is below the direct-map extent (the read
    // above succeeded through it), so it is identity-mapped in
    // TTBR0 as well.
    let rt = rt_phys as *const efi_runtime::EfiRuntimeServicesTable;
    // SAFETY: rt points at the firmware table in identity-mapped memory.
    unsafe { efi_runtime::validate_table(rt) }.map_err(|_| EfiRuntimeError::BadTable)?;
    // SAFETY: descriptors are the preserved final map; the SVAM
    // pointer is runtime code made executable above.
    let status = unsafe {
        efi_runtime::set_virtual_address_map(
            rt,
            map,
            boot_firmware::efi_memory_map_descriptor_size(),
            boot_firmware::efi_memory_map_descriptor_version(),
            narf_memory::EFI_RUNTIME_WINDOW_BASE,
            narf_memory::EFI_RUNTIME_WINDOW_SIZE,
        )
    };
    if efi_runtime::efi_error(status) {
        return Err(EfiRuntimeError::SvamFailed);
    }
    RT_PHYS.store(rt_phys, Ordering::Release);
    Ok(())
}

/// Clear PXN|UXN on the TTBR0 L2 blocks covering `[start, end)`
/// (physical), so firmware code there is executable through the
/// TTBR0 identity map. The range must lie inside TTBR0's
/// [0x40000000, 0x80000000) Normal window; anything else is
/// refused (the SVAM transition is skipped instead).
#[cfg(target_arch = "aarch64")]
fn clear_ttbr0_exec_block(start: u64, end: u64) -> Result<(), EfiRuntimeError> {
    use narf_memory::paging::{PageTable, PageTableEntry, PtFlags};
    const TTBR0_RAM_BASE: u64 = 0x4000_0000;
    const TTBR0_RAM_END: u64 = 0x8000_0000;
    const BLOCK: u64 = 2 * 1024 * 1024;
    if start < TTBR0_RAM_BASE || end > TTBR0_RAM_END || start >= end {
        return Err(EfiRuntimeError::CodeNotExecutable);
    }
    // SAFETY: EL1 register read is always legal.
    let ttbr0 = unsafe { narf_memory::paging::read_ttbr0_el1() };
    // SAFETY: TTBR0 is the live root; its tables are kernel-mapped.
    let l0 = unsafe { &mut *ttbr0.kernel_mut_ptr::<PageTable>() };
    let l0e = l0.entries[0];
    if !l0e.is_valid() || l0e.raw() & 0b11 != 0b11 {
        return Err(EfiRuntimeError::CodeNotExecutable);
    }
    // SAFETY: L0[0] is the table descriptor boot.S installed.
    let l1 = unsafe { &mut *l0e.addr().kernel_mut_ptr::<PageTable>() };
    let l1e = l1.entries[1];
    if !l1e.is_valid() || l1e.raw() & 0b11 != 0b11 {
        return Err(EfiRuntimeError::CodeNotExecutable);
    }
    // SAFETY: L1[1] is the table descriptor boot.S installed.
    let l2 = unsafe { &mut *l1e.addr().kernel_mut_ptr::<PageTable>() };
    let first = ((start - TTBR0_RAM_BASE) / BLOCK) as usize;
    let last = ((end - 1 - TTBR0_RAM_BASE) / BLOCK) as usize;
    for i in first..=last {
        let e = l2.entries[i];
        if !e.is_valid() || e.raw() & 0b11 != 0b01 {
            // Not a 2 MiB block (a table descriptor would mean a
            // further demotion boot.S never builds here).
            return Err(EfiRuntimeError::CodeNotExecutable);
        }
        let cleared = e.raw() & !(PtFlags::PXN.bits() | PtFlags::UXN.bits());
        l2.entries[i] = PageTableEntry::from_raw(cleared);
        // Invalidate the block's identity VA so the next fetch
        // sees the executable descriptor.
        let va = VirtAddr::new(TTBR0_RAM_BASE + (i as u64) * BLOCK);
        // SAFETY: TLBI at EL1 is always legal.
        unsafe {
            narf_memory::paging::tlb_invalidate_va_all_asids_inner_shareable(va);
        }
    }
    Ok(())
}

/// Map every runtime region into the firmware window under the
/// live kernel root and install the Runtime Services table at its
/// window address.
///
/// The root is read here (x86_64: CR3, the PML4 `init_mmu`
/// installed; aarch64: TTBR1). On x86_64 PML4[383] must be free;
/// the window is installed before any user/domain PML4 exists, so
/// the PML4[256..511] snapshot copy propagates it.
pub fn install_runtime_window_and_table() -> Result<(), EfiRuntimeError> {
    let Some(map) = boot_firmware::efi_memory_map() else {
        return Err(EfiRuntimeError::NoEfiMap);
    };
    let rt_phys = RT_PHYS.load(Ordering::Acquire);
    if rt_phys == 0 {
        return Err(EfiRuntimeError::NoRuntimeServices);
    }
    // SAFETY: CR3 / TTBR1 reads at EL1 are always legal.
    #[cfg(target_arch = "x86_64")]
    let root = unsafe { narf_memory::paging::read_cr3() };
    // SAFETY: TTBR1 read at EL1 is always legal.
    #[cfg(target_arch = "aarch64")]
    let root = unsafe { narf_memory::paging::read_ttbr1_el1() };
    #[cfg(target_arch = "x86_64")]
    {
        // PML4[383] must be free — the window slot.
        // SAFETY: root is the live kernel root; its tables are kernel-mapped.
        let pml4 = unsafe { &*root.kernel_ptr::<narf_memory::paging::PageTable>() };
        if pml4.entries[383].is_present() {
            return Err(EfiRuntimeError::WindowBusy);
        }
    }
    for d in map {
        if !d.is_runtime() {
            continue;
        }
        let len = d.byte_len();
        if len == 0 {
            continue;
        }
        if d.physical_start % 4096 != 0 {
            return Err(EfiRuntimeError::MapFailed);
        }
        let Some(end) = d.physical_start.checked_add(len) else {
            return Err(EfiRuntimeError::OutOfWindow);
        };
        if end > narf_memory::EFI_RUNTIME_WINDOW_SIZE {
            return Err(EfiRuntimeError::OutOfWindow);
        }
        #[cfg(target_arch = "x86_64")]
        let flags = if d.is_runtime_code() {
            narf_memory::paging::PtFlags::PRESENT
        } else {
            narf_memory::paging::PtFlags::WRITABLE | narf_memory::paging::PtFlags::NO_EXEC
        };
        #[cfg(target_arch = "aarch64")]
        let flags = if d.is_runtime_code() {
            narf_memory::paging::PtFlags::AP_RO_EL1
        } else {
            narf_memory::paging::PtFlags::PXN | narf_memory::paging::PtFlags::UXN
        };
        let mut phys = d.physical_start;
        while phys < end {
            let va = narf_memory::EFI_RUNTIME_WINDOW_BASE + phys;
            // SAFETY: root is the live kernel root; phys is a
            // firmware runtime page; the window slot was checked
            // free (x86_64) or is a fresh L1 range (aarch64).
            unsafe {
                narf_memory::paging::map_4kb(root, VirtAddr::new(va), PhysAddr::new(phys), flags)
            }
            .map_err(|_| EfiRuntimeError::MapFailed)?;
            phys += 4096;
        }
    }
    let rt_virt = (narf_memory::EFI_RUNTIME_WINDOW_BASE + rt_phys)
        as *const efi_runtime::EfiRuntimeServicesTable;
    // SAFETY: the window mapping above covers the table's region.
    unsafe { efi_runtime::install(rt_virt) }.map_err(|_| EfiRuntimeError::BadTable)?;
    Ok(())
}
