// SPDX-License-Identifier: GPL-2.0-or-later
// SPDX-FileCopyrightText: NARF contributors
// Linux kernel credits: see LICENSES.md.
// Related Linux source (v7.4-rc5): arch/x86/platform/efi/efi_64.c
// (__map_region, efi_update_mem_attr, arch_efi_call_virt_setup),
// arch/x86/platform/efi/quirks.c (efi_crash_gracefully_on_page_fault),
// drivers/firmware/efi/runtime-wrappers.c (efi_runtime_lock).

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
//! window and installing the table at its window VA. It must also
//! run BEFORE the first `new_user_pml4_on` (`setup_pcid_domains`):
//! PML4[256..512] is snapshot-copied by value into every per-domain
//! and user root, so PML4[383] has to exist in the kernel root by
//! then. A root missing it would fault on firmware entry; the guard
//! contains that, but the runtime would be disabled for the boot.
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
//! Window permissions follow Linux `__map_region` +
//! `efi_runtime_update_mappings` (`arch/x86/platform/efi/efi_64.c`):
//! runtime code RW+X (its PE images carry `.data`), everything else
//! RW+NX, uncached without `EFI_MEMORY_WB`, then tightened per page by
//! the firmware's Memory Attributes Table (`narf_efi::memattr`), which
//! the boot handoff finds before `SetVirtualAddressMap` and keeps out of
//! the page allocator (`narf_boot::memattr`).
//!
//! Every runtime call runs in the environment registered with
//! `narf_efi::runtime::set_call_env` (Linux `arch_efi_call_virt_setup`
//! / `_teardown`): serialised, preemption off and, on x86_64, with
//! the interrupted context's FPU state saved around the call and the
//! UEFI-mandated FCW/MXCSR loaded for it. On x86_64 a fault raised by
//! firmware code during a call (or during the SVAM transition) is
//! contained (Linux `efi_crash_gracefully_on_page_fault`): the trap
//! handler resumes the guarded-call trampoline, the call returns
//! `EFI_ABORTED` and the runtime is disabled for the rest of the boot.
//!
//! Kexec adoption (#4269): when the previous kernel already ran
//! `SetVirtualAddressMap`, the bzImage handoff records the
//! carried `efi_info`/`SETUP_EFI` state
//! (`narf_boot::kexec_firmware`) and the recorded memory map
//! carries each runtime region's Linux-chosen `virtual_start`.
//! `enter_virtual_mode` then adopts instead of transitioning:
//! it reads the system table at its physical address, takes the
//! already-converted `RuntimeServices` pointer from it, and
//! validates the region set with
//! `narf_boot::kexec_admission::plan_runtime_adoption`
//! (`rerun_svam = false`; a second SVAM is refused by name).
//! `install_runtime_window_and_table` maps every runtime region
//! at its recorded `virtual_start` — the addresses firmware's
//! converted pointers already name — registers the call
//! environment, and installs the table at the converted
//! address. From there efivarfs, the Secure Boot snapshot and
//! `/sys/firmware/efi` work through the same paths as a firmware
//! boot; the carried `secure_boot` byte is never trusted for
//! policy. Any malformed or colliding carryover fails closed:
//! runtime unavailable, efivars refusing, Secure Boot unknown.
//! ACPI `_OSC`/`_REG` state is inherited, not renegotiated:
//! NARF evaluates no `_OSC` on this path and claims no control
//! the previous kernel negotiated (the audit verdict is logged
//! at adoption).
//!
//! Known limitation: on aarch64 the final memory-map buffer is a
//! pool allocation at an arbitrary address; when it lands at or
//! above the TTBR1 window's end (PA 0x8000_0000, i.e. on machines
//! with more than 2 GiB of RAM) the kernel cannot read it at
//! `parse_raw` time and the runtime stays unavailable. The
//! standard QEMU virt guest (1 GiB RAM) is unaffected. A later
//! change could copy the map into a low allocation in the loader.

use core::fmt::Write;
use core::sync::atomic::{AtomicBool, AtomicU64, Ordering};

use narf_boot::firmware as boot_firmware;
use narf_boot::memattr::{MemAttr, Refused};
use narf_efi::memattr::{self, MemAttrTable, PagePerms, TableError};
use narf_efi::runtime as efi_runtime;
#[cfg(target_arch = "aarch64")]
use narf_memory::PhysAddr;
use narf_memory::VirtAddr;

/// Physical address of the Runtime Services table, captured by
/// `enter_virtual_mode` (the table does not move across SVAM, only
/// its addressing changes). 0 = no transition performed.
static RT_PHYS: AtomicU64 = AtomicU64::new(0);

/// Converted RuntimeServices virtual address adopted from a
/// kexec carryover (#4269). 0 = no adoption; the SVAM path above
/// is the only other way the runtime becomes live.
static RT_VIRT: AtomicU64 = AtomicU64::new(0);

/// True once `enter_virtual_mode` adopted a previous kernel's
/// virtual map; `install_runtime_window_and_table` then maps at
/// recorded `virtual_start`s instead of the firmware window.
static ADOPTED: AtomicBool = AtomicBool::new(false);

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
    /// `SetVirtualAddressMap` returned this error status (or the
    /// wrapper refused the call).
    SvamFailed(efi_runtime::EfiStatus),
    /// Firmware faulted inside `SetVirtualAddressMap`; the call was
    /// aborted (x86_64 only: the trampoline guard is x86_64's).
    #[cfg(target_arch = "x86_64")]
    SvamFaulted,
    /// A runtime region does not fit the firmware window.
    OutOfWindow,
    /// The window slot is already occupied.
    /// (x86_64 only: aarch64 installs into a fresh L1 range.)
    #[cfg(target_arch = "x86_64")]
    WindowBusy,
    /// A window mapping failed.
    MapFailed,
    /// Kexec carryover failed adoption validation (unmapped,
    /// overlapping or malformed runtime regions, converted
    /// pointers outside them, or a second SVAM would be needed).
    AdoptionRefused,
    /// A runtime code region is not executable through the
    /// pre-SVAM identity map (aarch64 only).
    #[cfg(target_arch = "aarch64")]
    CodeNotExecutable,
}

/// Log a bring-up failure on the console. Boot continues with the
/// runtime unavailable.
pub fn log_fail(step: &str, e: EfiRuntimeError) {
    match e {
        EfiRuntimeError::SvamFailed(status) => {
            let _ = writeln!(
                narf_console::Writer,
                "  efi: {step} failed (SvamFailed status={status:#x}) — runtime services unavailable"
            );
        }
        #[cfg(target_arch = "x86_64")]
        EfiRuntimeError::SvamFaulted => {
            let (vector, rip, addr) = guard::last_fault();
            let _ = writeln!(
                narf_console::Writer,
                "  efi: {step} failed (firmware fault: vector {vector} rip={rip:#x} addr={addr:#x}) — runtime services unavailable"
            );
        }
        _ => {
            let _ = writeln!(
                narf_console::Writer,
                "  efi: {step} failed ({e:?}) — runtime services unavailable"
            );
        }
    }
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
    // Kexec carryover (#4269): the previous kernel already ran
    // SVAM. Adopt its virtual map; never re-run the transition.
    if let Some(fw) = boot_firmware::kexec_firmware() {
        return adopt_prepare(fw.systab, map);
    }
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
    let version = boot_firmware::efi_memory_map_descriptor_version();
    let mut status = efi_runtime::EFI_ABORTED;
    // The transition runs inside the fault guard: firmware that
    // faults here (touching memory outside the 0..4 GiB identity map,
    // say) aborts SVAM instead of taking the boot down. The IDT is
    // live (`_start_rust` loads it first) and IRQs are masked.
    let completed = guard::run(|| {
        // SAFETY: descriptors are the preserved final map; the SVAM
        // pointer is < 4 GiB, hence executable through the identity
        // map.
        status = unsafe {
            efi_runtime::set_virtual_address_map(
                rt,
                map,
                version,
                narf_memory::EFI_RUNTIME_WINDOW_BASE,
                narf_memory::EFI_RUNTIME_WINDOW_SIZE,
            )
        };
    });
    if !completed {
        efi_runtime::disable_after_fault();
        return Err(EfiRuntimeError::SvamFaulted);
    }
    if efi_runtime::efi_error(status) {
        return Err(EfiRuntimeError::SvamFailed(status));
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
            boot_firmware::efi_memory_map_descriptor_version(),
            narf_memory::EFI_RUNTIME_WINDOW_BASE,
            narf_memory::EFI_RUNTIME_WINDOW_SIZE,
        )
    };
    if efi_runtime::efi_error(status) {
        return Err(EfiRuntimeError::SvamFailed(status));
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

/// Kexec adoption, prepare half (#4269), x86_64 before
/// `init_mmu`: read the system table at its physical address
/// through boot.S's identity map, take the already-converted
/// `RuntimeServices` pointer, and validate the recorded runtime
/// regions against the admission plan. Nothing is mapped here
/// and no firmware code runs; mapping happens in
/// `install_runtime_window_and_table` after `init_mmu`, at the
/// same point the SVAM path installs its window, so the
/// PML4[256..512] snapshot propagates the adopted mappings.
#[cfg(target_arch = "x86_64")]
fn adopt_prepare(
    systab: u64,
    map: &[efi_runtime::EfiMemoryDescriptor],
) -> Result<(), EfiRuntimeError> {
    use narf_boot::kexec_admission::{plan_runtime_adoption, RuntimeRegion};
    if systab == 0 || systab >= (4u64 << 30) {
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
    // On this path the field is already a virtual address: the
    // previous kernel's SVAM converted it. It must be a canonical
    // high-half address inside a recorded runtime region.
    let Some(rt_virt) = boot_firmware::runtime_services_table(systab, &read) else {
        return Err(EfiRuntimeError::NoRuntimeServices);
    };
    if rt_virt < 0xFFFF_8000_0000_0000 {
        return Err(EfiRuntimeError::AdoptionRefused);
    }
    let mut regions = [RuntimeRegion {
        phys_start: 0,
        virtual_start: 0,
        pages: 0,
    }; 128];
    let mut count = 0usize;
    for d in map {
        if !d.is_runtime() {
            continue;
        }
        if count >= regions.len() {
            return Err(EfiRuntimeError::AdoptionRefused);
        }
        regions[count] = RuntimeRegion {
            phys_start: d.physical_start,
            virtual_start: d.virtual_start,
            pages: d.number_of_pages,
        };
        count += 1;
    }
    let regions = &regions[..count];
    // The system table's own virtual address, translated through
    // the region that contains it physically; when the table
    // sits outside every runtime region (legal: only the
    // RuntimeServices table must be runtime), validate the
    // converted RuntimeServices pointer in its place.
    let systab_virt = regions
        .iter()
        .find(|r| systab >= r.phys_start && systab < r.phys_start.saturating_add(r.pages * 4096))
        .map(|r| r.virtual_start + (systab - r.phys_start))
        .unwrap_or(rt_virt);
    plan_runtime_adoption(regions, systab_virt, false)
        .map_err(|_| EfiRuntimeError::AdoptionRefused)?;
    plan_runtime_adoption(regions, rt_virt, false).map_err(|_| EfiRuntimeError::AdoptionRefused)?;
    RT_VIRT.store(rt_virt, Ordering::Release);
    ADOPTED.store(true, Ordering::Release);
    let _ = writeln!(
        narf_console::Writer,
        "  efi: kexec carryover — adopting previous kernel's runtime map ({count} regions, no SVAM rerun); ACPI _OSC/_REG inherited unnegotiated"
    );
    Ok(())
}

/// Kexec adoption, install half (#4269): map every runtime
/// region at its recorded `virtual_start` under the live kernel
/// root and install the table at the converted address. A
/// recorded VA that collides with an existing kernel mapping
/// fails the whole adoption (`MapFailed`) rather than
/// overwriting it — firmware stays unavailable, boot continues.
fn install_adopted(
    map: &[efi_runtime::EfiMemoryDescriptor],
    root: narf_memory::PhysAddr,
) -> Result<(), EfiRuntimeError> {
    let rt_virt = RT_VIRT.load(Ordering::Acquire);
    if rt_virt == 0 {
        return Err(EfiRuntimeError::NoRuntimeServices);
    }
    let attributes = memory_attributes_table();
    let mut regions = 0usize;
    for d in map {
        if !d.is_runtime() {
            continue;
        }
        let len = d.byte_len();
        if len == 0 {
            continue;
        }
        if d.physical_start % 4096 != 0 || d.virtual_start % 4096 != 0 {
            return Err(EfiRuntimeError::AdoptionRefused);
        }
        let Some(end) = d.physical_start.checked_add(len) else {
            return Err(EfiRuntimeError::AdoptionRefused);
        };
        regions += 1;
        let mut phys = d.physical_start;
        while phys < end {
            let flags = window_flags(memattr::page_perms(d, phys, attributes.as_ref()));
            let va = d.virtual_start + (phys - d.physical_start);
            // SAFETY: root is the live kernel root; phys is a
            // firmware runtime page; va is the address the
            // previous kernel's SVAM assigned it, validated by
            // `adopt_prepare`. Occupied leaves refuse in
            // `map_4kb`, so a collision cannot overwrite kernel
            // mappings.
            unsafe {
                narf_memory::paging::map_4kb(
                    root,
                    VirtAddr::new(va),
                    narf_memory::PhysAddr::new(phys),
                    flags,
                )
            }
            .map_err(|_| EfiRuntimeError::MapFailed)?;
            phys += 4096;
        }
    }
    efi_runtime::set_call_env(call_env);
    // SAFETY: the mappings above cover the table's region at the
    // converted address the previous kernel left in the system
    // table; `install` validates the table header before use.
    unsafe { efi_runtime::install(rt_virt as *const efi_runtime::EfiRuntimeServicesTable) }
        .map_err(|_| EfiRuntimeError::BadTable)?;
    let _ = writeln!(
        narf_console::Writer,
        "  efi: runtime services live — adopted {regions} runtime regions at previous kernel's virtual addresses"
    );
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
///
/// Page permissions follow Linux (module docs): runtime code RW+X,
/// other regions RW+NX, uncached without `EFI_MEMORY_WB`, each page
/// then narrowed by the Memory Attributes Table when firmware
/// publishes one. The call environment is registered before the
/// table is installed, so no runtime call can bypass it.
pub fn install_runtime_window_and_table() -> Result<(), EfiRuntimeError> {
    let Some(map) = boot_firmware::efi_memory_map() else {
        return Err(EfiRuntimeError::NoEfiMap);
    };
    if ADOPTED.load(Ordering::Acquire) {
        // SAFETY: CR3 / TTBR1 reads at EL1 are always legal.
        #[cfg(target_arch = "x86_64")]
        let root = unsafe { narf_memory::paging::read_cr3() };
        // SAFETY: TTBR1 read at EL1 is always legal.
        #[cfg(target_arch = "aarch64")]
        let root = unsafe { narf_memory::paging::read_ttbr1_el1() };
        return install_adopted(map, root);
    }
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
    let attributes = memory_attributes_table();
    let mut regions = 0usize;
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
        regions += 1;
        let mut phys = d.physical_start;
        while phys < end {
            let flags = window_flags(memattr::page_perms(d, phys, attributes.as_ref()));
            let va = narf_memory::EFI_RUNTIME_WINDOW_BASE + phys;
            // SAFETY: root is the live kernel root; phys is a
            // firmware runtime page; the window slot was checked
            // free (x86_64) or is a fresh L1 range (aarch64).
            unsafe {
                narf_memory::paging::map_4kb(
                    root,
                    VirtAddr::new(va),
                    narf_memory::PhysAddr::new(phys),
                    flags,
                )
            }
            .map_err(|_| EfiRuntimeError::MapFailed)?;
            phys += 4096;
        }
    }
    efi_runtime::set_call_env(call_env);
    let rt_virt = (narf_memory::EFI_RUNTIME_WINDOW_BASE + rt_phys)
        as *const efi_runtime::EfiRuntimeServicesTable;
    // SAFETY: the window mapping above covers the table's region.
    unsafe { efi_runtime::install(rt_virt) }.map_err(|_| EfiRuntimeError::BadTable)?;
    match attributes {
        Some(t) => {
            let valid = t.valid_entries(map).count();
            let _ = writeln!(
                narf_console::Writer,
                "  efi: runtime services live — {regions} runtime regions in the firmware window; memory attributes table v{} ({valid}/{} entries applied)",
                t.version,
                t.entry_count,
            );
        }
        None => {
            let _ = writeln!(
                narf_console::Writer,
                "  efi: runtime services live — {regions} runtime regions in the firmware window; no memory attributes table (runtime code mapped RW+X)"
            );
        }
    }
    Ok(())
}

/// Page-table flags for one window page.
#[cfg(target_arch = "x86_64")]
fn window_flags(p: PagePerms) -> narf_memory::paging::PtFlags {
    use narf_memory::paging::PtFlags;
    let mut flags = PtFlags::PRESENT;
    if p.writable {
        flags |= PtFlags::WRITABLE;
    }
    if !p.executable {
        flags |= PtFlags::NO_EXEC;
    }
    if !p.cacheable {
        // PCD, as Linux sets `_PAGE_PCD` without `EFI_MEMORY_WB`.
        flags |= PtFlags::NO_CACHE;
    }
    flags
}

/// Page-table flags for one window page. Never EL0-executable;
/// device memory without `EFI_MEMORY_WB`, as Linux maps EFI MMIO
/// regions `PROT_DEVICE_nGnRE`.
#[cfg(target_arch = "aarch64")]
fn window_flags(p: PagePerms) -> narf_memory::paging::PtFlags {
    use narf_memory::paging::PtFlags;
    let mut flags = PtFlags::UXN;
    if !p.writable {
        flags = flags | PtFlags::AP_RO_EL1;
    }
    if !p.executable {
        flags = flags | PtFlags::PXN;
    }
    if !p.cacheable {
        flags = flags | PtFlags::ATTR_DEVICE;
    }
    flags
}

/// The firmware's Memory Attributes Table, as the boot handoff found
/// and kept it ([`narf_boot::memattr`]). The handoff looks it up
/// before `SetVirtualAddressMap`, which converts the system table's
/// `ConfigurationTable` pointer to a runtime virtual address, and
/// keeps its pages out of the page allocator (Linux
/// `efi_config_parse_tables` + `efi_memattr_init`). `None` when
/// firmware publishes none or the table is not used, which is
/// reported as Linux reports it; the window then keeps the base
/// permissions.
fn memory_attributes_table() -> Option<MemAttrTable<'static>> {
    let stride = boot_firmware::efi_memory_map_descriptor_size();
    match narf_boot::memattr::handoff()? {
        Ok(table) => kept_table(table, stride),
        Err(refused) => {
            warn_refused(refused, stride);
            None
        }
    }
}

/// Read a table the handoff kept, in place through the kernel's
/// mapping of firmware memory (Linux `efi_memattr_apply_permissions`).
/// `stride` is the EFI memory map's descriptor size.
fn kept_table(table: MemAttr, stride: usize) -> Option<MemAttrTable<'static>> {
    let mapped = usize::try_from(table.size)
        .ok()
        .and_then(|len| Some((firmware_ptr(table.phys, len)?, len)));
    let Some((ptr, len)) = mapped else {
        warn_refused(Refused::Unreadable { phys: table.phys }, stride);
        return None;
    };
    // SAFETY: `firmware_ptr` checked `[phys, phys + len)` lies in
    // memory the kernel maps for its whole lifetime, and the boot
    // handoff kept the table's pages out of the page allocator, so
    // nothing reuses them.
    let bytes = unsafe { core::slice::from_raw_parts(ptr, len) };
    match MemAttrTable::parse(bytes, stride) {
        Ok(t) => Some(t),
        Err(error) => {
            let (version, entry_count, descriptor_size, _) =
                memattr::header(bytes).unwrap_or_default();
            warn_refused(
                Refused::Rejected {
                    phys: table.phys,
                    version,
                    descriptor_size,
                    entry_count,
                    error,
                },
                stride,
            );
            None
        }
    }
}

/// Report a published table that is not used, in the words of Linux
/// `efi_memattr_init` (`pr_fmt` "efi: memattr: ").
fn warn_refused(refused: Refused, stride: usize) {
    let mut w = narf_console::Writer;
    let _ = match refused {
        Refused::Unreadable { phys }
        | Refused::Rejected {
            phys,
            error: TableError::Short,
            ..
        } => writeln!(
            w,
            "  efi: memattr: Failed to map EFI Memory Attributes table @ {phys:#x}"
        ),
        Refused::Rejected {
            error: TableError::Version(version),
            ..
        } => writeln!(
            w,
            "  efi: memattr: Unexpected EFI Memory Attributes table version {version}"
        ),
        Refused::Rejected {
            error: TableError::DescriptorSize(size),
            ..
        } => writeln!(
            w,
            "  efi: memattr: Unexpected EFI Memory Attributes descriptor size {size} (expected: {stride})"
        ),
        Refused::Rejected {
            version,
            descriptor_size,
            entry_count,
            error: TableError::TooManyEntries(_),
            ..
        } => writeln!(
            w,
            "  efi: memattr: [Firmware Bug]: Corrupted EFI Memory Attributes Table detected! (version == {version}, desc_size == {descriptor_size}, num_entries == {entry_count})"
        ),
        Refused::NotKept(table) => writeln!(
            w,
            "  efi: memattr: no room in the memory map to reserve the EFI Memory Attributes table @ {:#x}; ignoring it",
            table.phys
        ),
    };
}

/// Kernel pointer to `len` bytes of firmware memory at `phys`, if
/// the kernel maps all of it: below `LOW_IDENTITY_LIMIT` on x86_64
/// (the same bound `measure.rs` uses for the TPM logs), below the
/// direct-map extent on aarch64.
fn firmware_ptr(phys: u64, len: usize) -> Option<*const u8> {
    let end = phys.checked_add(len as u64)?;
    #[cfg(target_arch = "x86_64")]
    let limit = narf_memory::addr::LOW_IDENTITY_LIMIT;
    #[cfg(target_arch = "aarch64")]
    let limit = narf_memory::direct_map_phys_end();
    if phys == 0 || end > limit {
        return None;
    }
    Some(narf_memory::PhysAddr::new(phys).kernel_ptr::<u8>())
}

// ── Runtime-call environment ──────────────────────────────────────

/// Serialises runtime calls (Linux `efi_runtime_lock`): UEFI runtime
/// services are not reentrant. Only task context takes it, never an
/// IRQ handler, and holders run with preemption off, so a plain
/// spin is enough.
static RT_LOCK: AtomicBool = AtomicBool::new(false);

/// Holds [`RT_LOCK`] until dropped.
struct RtLockGuard;

impl RtLockGuard {
    fn acquire() -> Self {
        while RT_LOCK
            .compare_exchange_weak(false, true, Ordering::Acquire, Ordering::Relaxed)
            .is_err()
        {
            narf_lib::sync::service_masked_spin();
            core::hint::spin_loop();
        }
        RtLockGuard
    }

    fn try_acquire() -> Option<Self> {
        // The guard may only exist once the lock is taken: dropping it frees
        // the lock.
        match RT_LOCK.compare_exchange(false, true, Ordering::Acquire, Ordering::Relaxed) {
            Ok(_) => Some(RtLockGuard),
            Err(_) => None,
        }
    }

    /// Wait for the lock, or only try it. After a panic its holder may be a
    /// CPU stopped inside firmware, or this one.
    fn take(wait: bool) -> Option<Self> {
        if wait {
            Some(Self::acquire())
        } else {
            Self::try_acquire()
        }
    }
}

impl Drop for RtLockGuard {
    fn drop(&mut self) {
        RT_LOCK.store(false, Ordering::Release);
    }
}

/// The environment every runtime call runs in (Linux
/// `arch_efi_call_virt_setup` / `_teardown`): preemption off so the
/// call stays on this CPU, serialised, the interrupted context's FPU
/// state saved and the UEFI-mandated FCW/MXCSR loaded (UEFI 2.10
/// §2.3.4.1; firmware may use SSE and the kernel never saves user
/// FPU state on syscall entry), and firmware faults contained.
#[cfg(target_arch = "x86_64")]
unsafe fn call_env(
    thunk: unsafe extern "C" fn(*mut u8),
    data: *mut u8,
    wait: bool,
) -> efi_runtime::CallEnd {
    let _preempt = narf_scheduler::preempt_disable();
    let Some(_serial) = RtLockGuard::take(wait) else {
        return efi_runtime::CallEnd::Busy;
    };
    // User FP/SIMD state is restored lazily under CR0.TS, and a
    // kernel-mode #NM is fatal: with TS armed, the XSAVE below (or the
    // firmware's first SSE instruction) would fault. The scheduler's
    // sanctioned boundary clears TS and makes the current task's image
    // live (crypto's `simd::section` does the same), so the save and
    // restore around the call preserve it. Preemption is off, so it
    // stays live on this CPU until the restore.
    let _ = narf_scheduler::stackful::materialize_current_user_fpu();
    let area = fpu::AREA.0.get().cast::<u8>();
    // SAFETY: `area` is the 64-byte-aligned save area, owned by the
    // `RT_LOCK` holder; OSXSAVE is enforced at boot; CR0.TS is clear.
    unsafe {
        fpu::save(area);
        fpu::load_uefi_controls();
    }
    let completed = guard::call(thunk, data);
    // SAFETY: restores what `save` wrote above.
    unsafe { fpu::restore(area) };
    if completed {
        return efi_runtime::CallEnd::Completed;
    }
    let (vector, rip, addr) = guard::last_fault();
    let _ = writeln!(
        narf_console::Writer,
        "efi: firmware fault during a runtime call (vector {vector} rip={rip:#x} addr={addr:#x}) — EFI runtime services disabled"
    );
    efi_runtime::CallEnd::Faulted
}

/// aarch64: serialised with preemption off. FP/SIMD preservation and
/// fault containment (Linux `__efi_fpsimd_begin`, the arm64
/// `efi_runtime_fixup_exception`) are not wired here yet.
#[cfg(target_arch = "aarch64")]
unsafe fn call_env(
    thunk: unsafe extern "C" fn(*mut u8),
    data: *mut u8,
    wait: bool,
) -> efi_runtime::CallEnd {
    let _preempt = narf_scheduler::preempt_disable();
    let Some(_serial) = RtLockGuard::take(wait) else {
        return efi_runtime::CallEnd::Busy;
    };
    // SAFETY: forwarded from `narf_efi::runtime::rt_call_env`.
    unsafe { thunk(data) };
    efi_runtime::CallEnd::Completed
}

/// FPU save area for runtime calls (Linux `efi_fpu_begin` /
/// `efi_fpu_end`).
#[cfg(target_arch = "x86_64")]
mod fpu {
    use core::cell::UnsafeCell;

    use narf_arch::x86_64::xsave;

    /// One area suffices: only the [`super::RT_LOCK`] holder uses it.
    #[repr(C, align(64))]
    pub(super) struct Area(pub(super) UnsafeCell<[u8; xsave::FPU_AREA_SIZE]>);

    // SAFETY: accessed only by the `RT_LOCK` holder.
    unsafe impl Sync for Area {}

    pub(super) static AREA: Area = Area(UnsafeCell::new([0; xsave::FPU_AREA_SIZE]));

    /// Save every XCR0-enabled component. Plain XSAVE, not XSAVEOPT:
    /// this one area is shared by all CPUs, and XSAVEOPT may skip
    /// components it believes unmodified since this CPU's last XRSTOR
    /// from the same address — whose contents another CPU has since
    /// overwritten. The header stays zero apart from XSTATE_BV (XSAVE
    /// writes nothing else there), as standard-form XRSTOR requires.
    ///
    /// # Safety
    /// `area` is [`AREA`], held by the caller; CR4.OSXSAVE is set.
    pub(super) unsafe fn save(area: *mut u8) {
        // SAFETY: caller contract; `mask` fits the area.
        unsafe { xsave::xsave(area, mask()) };
    }

    /// Restore what [`save`] wrote.
    ///
    /// # Safety
    /// `area` holds a matching [`save`] image.
    pub(super) unsafe fn restore(area: *const u8) {
        // SAFETY: caller contract; same mask as `save` (XCR0 does
        // not change after boot).
        unsafe { xsave::xrstor(area, mask()) };
    }

    /// State components a firmware call can disturb: x87, SSE, AVX,
    /// MPX, AVX-512 and PKRU (XCR0 bits 0–9). AMX tile state is left
    /// out: firmware does not use it, and it would not fit the area.
    const FIRMWARE_COMPONENTS: u64 = 0x3FF;

    /// The enabled subset of [`FIRMWARE_COMPONENTS`], falling back to
    /// x87/SSE/AVX should a CPU's layout ever overflow the area.
    fn mask() -> u64 {
        // SAFETY: CR4.OSXSAVE is enforced at boot.
        let m = unsafe { xsave::read_xcr0() } & FIRMWARE_COMPONENTS;
        if xsave::area_size_for_mask(m) <= xsave::FPU_AREA_SIZE {
            m
        } else {
            m & 0b111
        }
    }

    /// Load the control words UEFI requires on entry to a service:
    /// x87 FCW 0x037F (`fninit`) and MXCSR 0x1F80 (UEFI 2.10
    /// §2.3.4.1; Linux `kernel_fpu_begin_mask(KFPU_387 | KFPU_MXCSR)`).
    ///
    /// # Safety
    /// The interrupted context's FPU state was saved first.
    pub(super) unsafe fn load_uefi_controls() {
        let mxcsr: u32 = 0x1F80;
        // SAFETY: plain control-register loads; the prior state is
        // saved by the caller and restored after the call.
        unsafe {
            core::arch::asm!(
                "fninit",
                "ldmxcsr [{m}]",
                m = in(reg) &mxcsr,
                options(nostack, preserves_flags, readonly)
            );
        }
    }
}

/// Firmware-fault containment for x86_64 runtime calls (Linux
/// `efi_crash_gracefully_on_page_fault`).
///
/// `narf_efi_guarded_call` saves the callee-saved registers and
/// RFLAGS, publishes its stack pointer in [`RECOVERY_RSP`] and calls
/// the thunk that enters firmware. If firmware code faults, the
/// trap handler ([`recover`]) points the trap frame at
/// `narf_efi_guarded_call_recover` with that stack pointer, so
/// `iretq` lands back in the trampoline, which restores the saved
/// registers and RFLAGS and returns "aborted". The firmware frames
/// (and the thunk's) are abandoned without unwinding, which is why
/// `narf_efi::runtime::rt_call_env` closures may own nothing with a
/// destructor.
///
/// Linux only contains page faults, and leaves faults on page 0 to
/// the oops path because its EFI page table always maps page 0.
/// NARF maps nothing there, and any fault raised by firmware code
/// during a guarded call means the same thing, a firmware bug, so
/// both #PF and #GP are contained wherever they hit.
#[cfg(target_arch = "x86_64")]
mod guard {
    use core::sync::atomic::{AtomicU64, Ordering};

    use narf_boot::firmware as boot_firmware;

    /// Trampoline stack pointer while a guarded call is in flight, 0
    /// otherwise. One slot: runtime calls are serialised and the SVAM
    /// call runs single-threaded at boot.
    static RECOVERY_RSP: AtomicU64 = AtomicU64::new(0);

    /// The last contained fault, for the log line.
    static FAULT_VECTOR: AtomicU64 = AtomicU64::new(0);
    static FAULT_RIP: AtomicU64 = AtomicU64::new(0);
    static FAULT_ADDR: AtomicU64 = AtomicU64::new(0);

    // SysV: rdi = thunk, rsi = data, rdx = &RECOVERY_RSP. Returns 0
    // when the thunk returned, 1 when a contained fault resumed at
    // the recovery label. Entry rsp ≡ 8 (mod 16); the seven pushes
    // leave it 16-byte aligned for the call.
    core::arch::global_asm!(
        ".pushsection .text.narf_efi_guard, \"ax\", @progbits",
        ".global narf_efi_guarded_call",
        ".type narf_efi_guarded_call, @function",
        "narf_efi_guarded_call:",
        "push rbp",
        "push rbx",
        "push r12",
        "push r13",
        "push r14",
        "push r15",
        "pushfq",
        "mov rbx, rdx",
        "mov qword ptr [rbx], rsp",
        "mov rax, rdi",
        "mov rdi, rsi",
        "call rax",
        "mov qword ptr [rbx], 0",
        "xor eax, eax",
        "jmp 2f",
        ".global narf_efi_guarded_call_recover",
        "narf_efi_guarded_call_recover:",
        "mov eax, 1",
        "2:",
        "popfq",
        "pop r15",
        "pop r14",
        "pop r13",
        "pop r12",
        "pop rbx",
        "pop rbp",
        "ret",
        ".size narf_efi_guarded_call, . - narf_efi_guarded_call",
        ".popsection",
    );

    unsafe extern "C" {
        fn narf_efi_guarded_call(
            thunk: unsafe extern "C" fn(*mut u8),
            data: *mut u8,
            recovery_rsp: *mut u64,
        ) -> u64;
        static narf_efi_guarded_call_recover: u8;
    }

    /// Run `thunk(data)` under the guard. `false` = a firmware fault
    /// aborted it.
    pub(super) fn call(thunk: unsafe extern "C" fn(*mut u8), data: *mut u8) -> bool {
        // SAFETY: the trampoline preserves every callee-saved
        // register and RFLAGS on both exits; `thunk(data)` is the
        // caller's call.
        unsafe { narf_efi_guarded_call(thunk, data, RECOVERY_RSP.as_ptr()) == 0 }
    }

    /// Run `f` under the guard (the boot-time SVAM call). `f` must
    /// own nothing with a destructor.
    pub(super) fn run<F: FnOnce()>(f: F) -> bool {
        unsafe extern "C" fn thunk<F: FnOnce()>(data: *mut u8) {
            // SAFETY: `data` is the `Option<F>` owned by `run`.
            let f = unsafe { &mut *data.cast::<Option<F>>() };
            if let Some(f) = f.take() {
                f();
            }
        }
        let mut f = Some(f);
        call(thunk::<F>, core::ptr::addr_of_mut!(f).cast::<u8>())
    }

    /// The last contained fault: `(vector, rip, fault address)`.
    pub(super) fn last_fault() -> (u64, u64, u64) {
        (
            FAULT_VECTOR.load(Ordering::Acquire),
            FAULT_RIP.load(Ordering::Acquire),
            FAULT_ADDR.load(Ordering::Acquire),
        )
    }

    /// True iff `rip` is firmware code: inside the runtime window
    /// (after SVAM) or inside a runtime-code region's physical range
    /// (during SVAM, which runs on the boot identity map).
    fn is_firmware_rip(rip: u64) -> bool {
        let base = narf_memory::EFI_RUNTIME_WINDOW_BASE;
        if rip >= base && rip - base < narf_memory::EFI_RUNTIME_WINDOW_SIZE {
            return true;
        }
        boot_firmware::efi_memory_map().is_some_and(|map| {
            map.iter().any(|d| {
                d.is_runtime_code()
                    && rip >= d.physical_start
                    && rip - d.physical_start < d.byte_len()
            })
        })
    }

    /// Trap-handler hook for kernel-mode #PF/#GP. When firmware code
    /// faulted inside a guarded call, returns the `(rip, rsp)` to
    /// resume at; the caller writes both into the trap frame.
    pub fn recover(vector: u64, rip: u64, fault_addr: u64) -> Option<(u64, u64)> {
        if vector != 13 && vector != 14 {
            return None;
        }
        let rsp = RECOVERY_RSP.load(Ordering::Acquire);
        if rsp == 0 || !is_firmware_rip(rip) {
            return None;
        }
        if RECOVERY_RSP
            .compare_exchange(rsp, 0, Ordering::AcqRel, Ordering::Acquire)
            .is_err()
        {
            return None;
        }
        FAULT_VECTOR.store(vector, Ordering::Release);
        FAULT_RIP.store(rip, Ordering::Release);
        FAULT_ADDR.store(fault_addr, Ordering::Release);
        let resume = core::ptr::addr_of!(narf_efi_guarded_call_recover) as u64;
        Some((resume, rsp))
    }
}

/// Trap-handler entry for firmware-fault containment (x86_64): see
/// [`guard`]. Called for kernel-mode #PF/#GP after every other
/// recovery surface has declined.
#[cfg(target_arch = "x86_64")]
pub fn recover_firmware_fault(vector: u64, rip: u64, fault_addr: u64) -> Option<(u64, u64)> {
    guard::recover(vector, rip, fault_addr)
}

// ── Smokes ─────────────────────────────────────────────────────────
//
// A few bytes of fake "firmware" are mapped read-only + executable in
// the runtime window, which PVH-booted test kernels never use, and
// called the way the runtime wrappers call firmware. Faults raised
// there must be contained by the real trap handler.

#[cfg(target_arch = "x86_64")]
mod tests {
    use narf_kernel_test::{kernel_test_in, TestResult};
    use narf_memory::paging::PtFlags;
    use narf_memory::{PhysFrame, VirtAddr};

    use narf_efi::runtime::CallEnd;

    use super::{call_env, guard, RtLockGuard, RT_LOCK};

    /// `mov eax, 42; ret`.
    const RETURN_42: &[u8] = &[0xB8, 0x2A, 0x00, 0x00, 0x00, 0xC3];
    /// `pxor xmm0, xmm0; xor eax, eax; ret`: clobbers caller FPU state.
    const CLOBBER_XMM0: &[u8] = &[0x66, 0x0F, 0xEF, 0xC0, 0x31, 0xC0, 0xC3];

    /// `movabs rax, addr; mov rax, [rax]; ret`.
    fn load_from(addr: u64) -> [u8; 14] {
        let mut code = [0u8; 14];
        code[0] = 0x48;
        code[1] = 0xB8;
        code[2..10].copy_from_slice(&addr.to_le_bytes());
        code[10..14].copy_from_slice(&[0x48, 0x8B, 0x00, 0xC3]);
        code
    }

    /// One page of fake firmware code mapped at its window address.
    struct FakeFirmware {
        va: u64,
        frame: PhysFrame,
    }

    impl FakeFirmware {
        fn map(code: &[u8]) -> Result<Self, TestResult> {
            if narf_efi::runtime::is_available() {
                return Err(TestResult::Skip("real EFI runtime owns the window"));
            }
            let frame = narf_memory::alloc_frame().map_err(|_| TestResult::Fail("alloc_frame"))?;
            let phys = frame.start_address();
            // SAFETY: a fresh frame, reachable through the direct map.
            unsafe {
                let dst = phys.kernel_mut_ptr::<u8>();
                core::ptr::write_bytes(dst, 0xCC, 4096);
                core::ptr::copy_nonoverlapping(code.as_ptr(), dst, code.len());
            }
            let va = narf_memory::EFI_RUNTIME_WINDOW_BASE + phys.raw();
            // SAFETY: the window slot is unused on this boot (checked
            // above); the frame is ours.
            let mapped = unsafe {
                narf_memory::paging::map_4kb(
                    narf_memory::paging::read_cr3(),
                    VirtAddr::new(va),
                    phys,
                    PtFlags::PRESENT,
                )
            };
            if mapped.is_err() {
                narf_memory::free_frame(frame);
                return Err(TestResult::Fail("map fake firmware"));
            }
            Ok(Self { va, frame })
        }
    }

    impl Drop for FakeFirmware {
        fn drop(&mut self) {
            // SAFETY: mapped by `map` in this root; nothing else uses it.
            let _ = unsafe {
                narf_memory::paging::unmap_4kb(
                    narf_memory::paging::read_cr3(),
                    VirtAddr::new(self.va),
                )
            };
            narf_memory::free_frame(self.frame);
        }
    }

    struct Call {
        va: u64,
        ret: u64,
    }

    unsafe extern "C" fn call_fake(data: *mut u8) {
        // SAFETY: `data` is the test's `Call`.
        let call = unsafe { &mut *data.cast::<Call>() };
        // SAFETY: `va` holds the fake firmware routine.
        let f: unsafe extern "efiapi" fn() -> u64 = unsafe { core::mem::transmute(call.va) };
        // SAFETY: as above.
        call.ret = unsafe { f() };
    }

    fn interrupts_enabled() -> bool {
        let flags: u64;
        // SAFETY: reading RFLAGS has no side effects.
        unsafe { core::arch::asm!("pushfq", "pop {}", out(reg) flags, options(preserves_flags)) };
        flags & (1 << 9) != 0
    }

    /// A completed guarded call returns the firmware's result.
    fn smoke_efi_guard_completes() -> TestResult {
        let _cpu = narf_scheduler::preempt_disable();
        let fw = match FakeFirmware::map(RETURN_42) {
            Ok(fw) => fw,
            Err(r) => return r,
        };
        let mut call = Call { va: fw.va, ret: 0 };
        let completed = guard::call(call_fake, core::ptr::addr_of_mut!(call).cast::<u8>());
        if !completed || call.ret != 42 {
            return TestResult::Fail("guarded call did not return the firmware result");
        }
        TestResult::Pass
    }
    kernel_test_in!("efi/runtime", smoke_efi_guard_completes);

    /// A #PF raised by firmware code aborts the call through the real
    /// trap handler, restoring RFLAGS and the caller's registers.
    fn smoke_efi_guard_contains_page_fault() -> TestResult {
        let _cpu = narf_scheduler::preempt_disable();
        // The window base itself is never mapped (phys 0 is no frame).
        let target = narf_memory::EFI_RUNTIME_WINDOW_BASE + 0x1000;
        let fw = match FakeFirmware::map(&load_from(target)) {
            Ok(fw) => fw,
            Err(r) => return r,
        };
        let if_before = interrupts_enabled();
        let mut call = Call { va: fw.va, ret: 7 };
        let completed = guard::call(call_fake, core::ptr::addr_of_mut!(call).cast::<u8>());
        if completed {
            return TestResult::Fail("a firmware #PF was not contained");
        }
        let (vector, rip, addr) = guard::last_fault();
        if vector != 14 || rip != fw.va + 10 || addr != target {
            return TestResult::Fail("recorded fault does not match the firmware #PF");
        }
        if call.ret != 7 {
            return TestResult::Fail("aborted call wrote a result");
        }
        if interrupts_enabled() != if_before {
            return TestResult::Fail("RFLAGS.IF not restored after recovery");
        }
        TestResult::Pass
    }
    kernel_test_in!("efi/runtime", smoke_efi_guard_contains_page_fault);

    /// A #GP (non-canonical access) raised by firmware code is
    /// contained the same way.
    fn smoke_efi_guard_contains_general_protection() -> TestResult {
        let _cpu = narf_scheduler::preempt_disable();
        let fw = match FakeFirmware::map(&load_from(0x8000_0000_0000_0000)) {
            Ok(fw) => fw,
            Err(r) => return r,
        };
        let mut call = Call { va: fw.va, ret: 0 };
        if guard::call(call_fake, core::ptr::addr_of_mut!(call).cast::<u8>()) {
            return TestResult::Fail("a firmware #GP was not contained");
        }
        let (vector, rip, _) = guard::last_fault();
        if vector != 13 || rip != fw.va + 10 {
            return TestResult::Fail("recorded fault does not match the firmware #GP");
        }
        TestResult::Pass
    }
    kernel_test_in!("efi/runtime", smoke_efi_guard_contains_general_protection);

    /// The call environment restores FPU state firmware clobbered,
    /// and releases the serialising lock even when firmware faults.
    fn smoke_efi_call_env_preserves_fpu_and_lock() -> TestResult {
        let _cpu = narf_scheduler::preempt_disable();
        let fw = match FakeFirmware::map(CLOBBER_XMM0) {
            Ok(fw) => fw,
            Err(r) => return r,
        };
        const PATTERN: u64 = 0x5A5A_1234_8765_A5A5;
        let after: u64;
        let mut call = Call { va: fw.va, ret: 1 };
        // TS may be armed for a lazily restored user image; the test
        // touches xmm0 directly, so take the same boundary `call_env` does.
        let _ = narf_scheduler::stackful::materialize_current_user_fpu();
        // SAFETY: `movq xmm0, rax` / `movq rax, xmm0` (encoded as bytes:
        // the soft-float kernel target has no SSE register class). The
        // kernel itself never uses XMM registers.
        unsafe {
            core::arch::asm!(".byte 0x66, 0x48, 0x0f, 0x6e, 0xc0", in("rax") PATTERN,
                options(nomem, nostack, preserves_flags));
        }
        // SAFETY: the fake firmware is mapped; `call` outlives the call.
        let end = unsafe { call_env(call_fake, core::ptr::addr_of_mut!(call).cast::<u8>(), true) };
        // SAFETY: as above.
        unsafe {
            core::arch::asm!(".byte 0x66, 0x48, 0x0f, 0x7e, 0xc0", out("rax") after,
                options(nomem, nostack, preserves_flags));
        }
        if end != CallEnd::Completed || call.ret != 0 {
            return TestResult::Fail("call through the environment failed");
        }
        if after != PATTERN {
            return TestResult::Fail("firmware clobbered the caller's xmm0");
        }
        drop(fw);
        let target = narf_memory::EFI_RUNTIME_WINDOW_BASE + 0x1000;
        let fw = match FakeFirmware::map(&load_from(target)) {
            Ok(fw) => fw,
            Err(r) => return r,
        };
        let mut call = Call { va: fw.va, ret: 0 };
        let data = core::ptr::addr_of_mut!(call).cast::<u8>();
        // SAFETY: as above.
        if unsafe { call_env(call_fake, data, true) } != CallEnd::Faulted {
            return TestResult::Fail("a firmware fault was not reported");
        }
        if RT_LOCK.load(core::sync::atomic::Ordering::Acquire) {
            return TestResult::Fail("runtime lock still held after a contained fault");
        }
        TestResult::Pass
    }
    kernel_test_in!("efi/runtime", smoke_efi_call_env_preserves_fpu_and_lock);

    /// A call that may not wait gives up while another one is in progress, and
    /// does not enter firmware or take the lock from it.
    fn smoke_efi_call_env_does_not_wait() -> TestResult {
        let _cpu = narf_scheduler::preempt_disable();
        let fw = match FakeFirmware::map(RETURN_42) {
            Ok(fw) => fw,
            Err(r) => return r,
        };
        let mut call = Call { va: fw.va, ret: 0 };
        let data = core::ptr::addr_of_mut!(call).cast::<u8>();
        let held = RtLockGuard::acquire();
        // SAFETY: the fake firmware is mapped; `call` outlives the call.
        let busy = unsafe { call_env(call_fake, data, false) };
        let kept = RT_LOCK.load(core::sync::atomic::Ordering::Acquire);
        drop(held);
        if busy != CallEnd::Busy || call.ret != 0 || !kept {
            return TestResult::Fail("a nonblocking call must give up on a busy runtime");
        }
        // SAFETY: as above.
        let free = unsafe { call_env(call_fake, data, false) };
        if free != CallEnd::Completed || call.ret != 42 {
            return TestResult::Fail("a nonblocking call must run on a free runtime");
        }
        TestResult::Pass
    }
    kernel_test_in!("efi/runtime", smoke_efi_call_env_does_not_wait);
}

/// The Memory Attributes Table on real memory, in boot order: the
/// handoff finds it through the configuration table, firmware's
/// `SetVirtualAddressMap` rewrites the system table's
/// `ConfigurationTable` pointer to its runtime virtual address (EDK2
/// `RuntimeDriverSetVirtualAddressMap`; AMI firmware on a Gigabyte B650I
/// AORUS ULTRA lost its table this way), and the window mapping reads the
/// table the handoff recorded through the kernel's firmware reader.
mod memattr_tests {
    use narf_efi::memattr::{self, EFI_MEMORY_RO, EFI_MEMORY_WB, EFI_MEMORY_XP};
    use narf_efi::runtime::{EfiMemoryDescriptor, MEMORY_TYPE_RUNTIME_SERVICES_CODE};
    use narf_kernel_test::{kernel_test_in, TestResult};
    use narf_memory::{PhysAddr, PhysFrame};

    use super::{firmware_ptr, kept_table};

    const STRIDE: usize = 48;
    /// The runtime code image the table describes (never dereferenced).
    const CODE: u64 = 0x8000_0000;

    /// The test's frames, freed on every exit.
    struct Frames([PhysFrame; 2]);

    impl Drop for Frames {
        fn drop(&mut self) {
            for f in self.0 {
                narf_memory::free_frame(f);
            }
        }
    }

    /// Reads through [`firmware_ptr`], the kernel's view of firmware
    /// memory.
    fn read(phys: u64, out: &mut [u8]) -> bool {
        let Some(src) = firmware_ptr(phys, out.len()) else {
            return false;
        };
        // SAFETY: `firmware_ptr` bounds-checked the range.
        unsafe { core::ptr::copy_nonoverlapping(src, out.as_mut_ptr(), out.len()) };
        true
    }

    /// Store `bytes` at `phys`, inside one of the test's frames.
    fn put(phys: u64, bytes: &[u8]) {
        let dst = PhysAddr::new(phys).kernel_mut_ptr::<u8>();
        // SAFETY: the caller's range lies in a frame the test owns,
        // reachable through the direct map.
        unsafe { core::ptr::copy_nonoverlapping(bytes.as_ptr(), dst, bytes.len()) };
    }

    /// One 48-byte table entry over `pages` pages of [`CODE`] at `offset`.
    fn entry(offset: u64, pages: u64, attribute: u64) -> [u8; STRIDE] {
        let mut e = [0u8; STRIDE];
        e[0..4].copy_from_slice(&MEMORY_TYPE_RUNTIME_SERVICES_CODE.to_le_bytes());
        e[8..16].copy_from_slice(&(CODE + offset).to_le_bytes());
        e[24..32].copy_from_slice(&pages.to_le_bytes());
        e[32..40].copy_from_slice(&attribute.to_le_bytes());
        e
    }

    fn smoke_efi_memattr_applied_after_svam() -> TestResult {
        let Ok(a) = narf_memory::alloc_frame() else {
            return TestResult::Fail("alloc_frame");
        };
        let Ok(b) = narf_memory::alloc_frame() else {
            narf_memory::free_frame(a);
            return TestResult::Fail("alloc_frame");
        };
        let frames = Frames([a, b]);
        // Runtime data: the system table and, after it, the
        // configuration table. Boot-services pool: the MAT, past the
        // 0x18-byte pool header.
        let systab = frames.0[0].start_address().raw();
        let config = systab + 0x100;
        let mat = frames.0[1].start_address().raw() + 0x18;
        let mut st = [0u8; 120];
        st[0..8].copy_from_slice(&narf_boot::firmware::EFI_SYSTEM_TABLE_SIGNATURE.to_le_bytes());
        st[104..112].copy_from_slice(&2u64.to_le_bytes());
        st[112..120].copy_from_slice(&config.to_le_bytes());
        put(systab, &st);
        let mut cfg = [0u8; 48];
        cfg[0..16].copy_from_slice(&narf_boot::esrt::EFI_SYSTEM_RESOURCE_TABLE_GUID);
        cfg[16..24].copy_from_slice(&0x8647_2b98u64.to_le_bytes());
        cfg[24..40].copy_from_slice(&memattr::EFI_MEMORY_ATTRIBUTES_TABLE_GUID);
        cfg[40..48].copy_from_slice(&mat.to_le_bytes());
        put(config, &cfg);
        let mut head = [0u8; 16];
        for (i, v) in [2u32, 2, STRIDE as u32, 0].into_iter().enumerate() {
            head[i * 4..i * 4 + 4].copy_from_slice(&v.to_le_bytes());
        }
        put(mat, &head);
        put(mat + 16, &entry(0, 2, EFI_MEMORY_RO));
        put(mat + 16 + STRIDE as u64, &entry(0x2000, 2, EFI_MEMORY_XP));

        // Boot handoff, before SetVirtualAddressMap.
        let Some(Ok(kept)) = narf_boot::memattr::find(systab, STRIDE, &read) else {
            return TestResult::Fail("the handoff must find the table");
        };
        // SetVirtualAddressMap converts the pointer; a walk now misses
        // the table, as it did on the hardware.
        let converted = narf_memory::EFI_RUNTIME_WINDOW_BASE + config;
        put(systab + 112, &converted.to_le_bytes());
        if narf_boot::find_efi_config_table(
            systab,
            &memattr::EFI_MEMORY_ATTRIBUTES_TABLE_GUID,
            &read,
        )
        .is_some()
        {
            return TestResult::Fail("fixture: a walk after SVAM must miss the table");
        }
        // The window mapping uses what the handoff recorded.
        let Some(t) = kept_table(kept, STRIDE) else {
            return TestResult::Fail("the kept table must be used after SVAM");
        };
        let region = EfiMemoryDescriptor {
            memory_type: MEMORY_TYPE_RUNTIME_SERVICES_CODE,
            physical_start: CODE,
            virtual_start: 0,
            number_of_pages: 4,
            attribute: EfiMemoryDescriptor::ATTRIBUTE_RUNTIME | EFI_MEMORY_WB,
        };
        if t.version != 2 || t.valid_entries(&[region]).count() != 2 {
            return TestResult::Fail("table entries not read back");
        }
        let text = memattr::page_perms(&region, CODE + 0x1000, Some(&t));
        let data = memattr::page_perms(&region, CODE + 0x3000, Some(&t));
        if text.writable || !text.executable || !data.writable || data.executable {
            return TestResult::Fail("RO / XP not applied to the runtime code image");
        }
        TestResult::Pass
    }
    kernel_test_in!("efi/memattr", smoke_efi_memattr_applied_after_svam);
}

/// Smokes that need the real firmware runtime: they skip on PVH /
/// `-kernel` boots and run on an EFI boot (OVMF / AAVMF, hardware).
mod live_tests {
    use narf_kernel_test::{kernel_test_in, TestResult};

    /// With firmware runtime services live, the variable services
    /// work end to end through the window and the call environment:
    /// enumerate the store (GetNextVariableName) and read the first
    /// variable back (GetVariable), as efivarfs does when systemd
    /// mounts it.
    fn smoke_efi_runtime_live_variables() -> TestResult {
        if !narf_efi::runtime::is_available() {
            return TestResult::Skip("no EFI runtime services on this boot");
        }
        // SAFETY: the runtime is installed and its environment registered.
        let vars = match unsafe { narf_efi::runtime::list_variables(4096) } {
            Ok(vars) => vars,
            Err(_) => return TestResult::Fail("GetNextVariableName failed on live firmware"),
        };
        let Some(first) = vars.first() else {
            return TestResult::Fail("live firmware reported an empty variable store");
        };
        // SAFETY: as above.
        if unsafe { narf_efi::runtime::get_variable_with_attributes(&first.name, &first.vendor) }
            .is_err()
        {
            return TestResult::Fail("GetVariable failed for an enumerated variable");
        }
        if !narf_efi::runtime::is_available() {
            return TestResult::Fail("a live variable call disabled the runtime");
        }
        TestResult::Pass
    }
    kernel_test_in!("efi/runtime", smoke_efi_runtime_live_variables);
}
