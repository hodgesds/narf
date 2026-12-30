// SPDX-License-Identifier: GPL-2.0-or-later
// SPDX-FileCopyrightText: NARF contributors
// Linux kernel credits: see LICENSES.md.

//! aarch64 SMP bring-up via PSCI or a spin table.
//!
//! Each secondary is started the way its `/cpus` node's `enable-method`
//! says (`narf_firmware_fdt::cpus`): PSCI `CPU_ON`, or, for firmware that
//! parks its secondaries in a spin table (the Raspberry Pi 3 and 4), a
//! write of the entry address to its `cpu-release-addr` followed by `SEV`,
//! as Linux `smp_spin_table.c` does.
//!
//! `cpu_on(target_aff, entry, context)` issues a `CPU_ON` through
//! `narf_arch::aarch64::psci`, which dispatches on the conduit the
//! boot path selected from the DT `/psci` `method` property (HVC
//! when there is no DTB — the QEMU virt case). The arch module owns
//! the trap; this file owns the AP stacks, the entry trampoline
//! handoff, and the online spin.
//!
//! The AP entry path lives in `smp_entry.S`. Rust on the BSP side:
//!   1. Reserves a contiguous per-CPU stack for each AP via `alloc_pages_on`.
//!   2. Stores the stack-top phys in `AP_STACKS[logical_id]`.
//!   3. Calls `cpu_on(target_aff, _ap_start_phys, logical_id)`.
//!   4. Spins until the AP marks itself online via
//!      `narf_lib::smp::mark_online(logical_id)`.
//!   5. After the last one, settles what all CPUs have in common
//!      (`finalize_cpu_features`). Only then do the APs run tasks.

use core::sync::atomic::{compiler_fence, Ordering};

use core::fmt::Write;
use narf_console::Writer;

use narf_memory::alloc_pages_on;

use super::cpu_hotplug;

/// AP kernel stack order (64 KiB). An AP comes up on this stack and leaves it
/// for a guarded one as large as the boot CPU's
/// (`run_executor_on_guarded_stack`). Without memory for that it runs the full
/// executor and takes interrupts here, so it needs the same headroom as x86_64
/// APs. A single 4 KiB frame was observed to underflow by 0x3a0 bytes in
/// `drain_and_wake`, overwriting the adjacent live AArch64 page table.
///
/// The allocation must be one contiguous block: the entry trampoline receives
/// only a stack-top address and grows downward through the complete range.
const AP_STACK_ORDER: u8 = 4;
const AP_STACK_PAGES: u64 = 1 << AP_STACK_ORDER;

// Physical addresses of the AP trampoline entry and its stack table.
//
// `_ap_start` and `AP_STACKS` live in `.boot` / `.boot.data`, linked low so an
// AP can run them with the MMU off. Referencing them from here — kernel-half
// code — would emit a PC-relative page reference across ~512 GiB, which
// aarch64 ADRP cannot make; that is what pins this target to
// `code-model=large`. The linker puts the two VALUES in a kernel-half word
// instead, exactly as it does for the image bounds. Linux takes the same route
// in `psci.c`: `__pa_symbol(secondary_entry)`, never a physical symbol.
//
// See `.ap_boot_syms` in `build/linker/aarch64.ld`.
unsafe extern "C" {
    static __ap_boot_syms: [u64; 7];
}

/// Link-time physical address `index` of `.ap_boot_syms`, converted to
/// where the running image is: `_ap_start`, `AP_STACKS`, `_ap_spin_start`,
/// `ap_spin_logical`, `l0_lo`, `__boot_start`, `__boot_end`.
#[inline]
fn ap_boot_sym(index: usize) -> u64 {
    // SAFETY: a linker-populated word inside the image, read-only.
    let link_phys = unsafe { core::ptr::addr_of!(__ap_boot_syms).read()[index] };
    narf_memory::kaslr::image_link_phys(link_phys)
}

/// Physical address of the AP trampoline entry (`_ap_start`).
#[inline]
pub(super) fn ap_entry_phys() -> u64 {
    // The linker recorded where `_ap_start` was LINKED. If the image was
    // physically relocated, the copy is what runs and the original is still
    // sitting there looking valid, so an AP sent to the link-time address boots
    // against stale page tables and never checks in.
    ap_boot_sym(0)
}

/// Physical address of the per-CPU stack-top table (`AP_STACKS`,
/// `[u64; MAX_CPUS]` in `.boot.data`).
#[inline]
fn ap_stacks_phys() -> u64 {
    // Same conversion as the entry point, and it has to match: the BSP fills
    // this table through its kernel VA (so, the copy) while the AP reads it by
    // physical address. Converting only one of the two would have them
    // disagreeing about where the stacks are.
    ap_boot_sym(1)
}

/// Physical address of the spin-table entry (`_ap_spin_start`).
#[inline]
fn ap_spin_entry_phys() -> u64 {
    ap_boot_sym(2)
}

/// Physical address of `ap_spin_logical`, the id `_ap_spin_start` reads.
#[inline]
fn ap_spin_logical_phys() -> u64 {
    ap_boot_sym(3)
}

/// Physical address of `l0_lo`, the TTBR0 of the kernel. It maps nothing once
/// `drop_boot_identity_map` has run.
#[inline]
pub(super) fn kernel_ttbr0() -> u64 {
    ap_boot_sym(4)
}

/// Write back what the AP `logical` reads before its MMU and caches are on: the
/// `.boot` code and its slot of `AP_STACKS`.
pub(super) fn clean_ap_entry(logical: u32) {
    let slot = ap_stacks_phys() + u64::from(logical) * 8;
    for (start, end) in [(ap_boot_sym(5), ap_boot_sym(6)), (slot, slot + 8)] {
        let va = narf_memory::PhysAddr::new(start).kernel_ptr::<u8>() as usize;
        // SAFETY: inside the kernel image, which the direct map covers.
        unsafe { narf_arch::aarch64::cache::clean_inval_to_poc(va, (end - start) as usize) };
    }
}

/// The MPIDR of the CPU `logical` (`cpu_logical_map`), which discovery recorded
/// from the devicetree `/cpus` `reg` (QEMU virt with GICv3 numbers CPU n as
/// Aff1 = n / 16, Aff0 = n % 16, so CPU 16 is 0x100). Without one, the logical
/// id itself: right for Aff0-only layouts of up to 16 CPUs.
pub(super) fn mpidr_of(logical: u32) -> u64 {
    narf_arch::aarch64::cpu::mpidr_aff_of(logical)
        .map_or(u64::from(logical), narf_arch::aarch64::cpu::mpidr_of_aff)
}

#[derive(Copy, Clone, Debug, PartialEq, Eq)]
pub enum PsciError {
    NotSupported = -1,
    InvalidParams = -2,
    Denied = -3,
    AlreadyOn = -4,
    OnPending = -5,
    InternalFail = -6,
    NotPresent = -7,
    Disabled = -8,
    InvalidAddress = -9,
    Unknown = -100,
}

fn map_psci_status(s: i64) -> Result<(), PsciError> {
    match s {
        0 => Ok(()),
        -1 => Err(PsciError::NotSupported),
        -2 => Err(PsciError::InvalidParams),
        -3 => Err(PsciError::Denied),
        -4 => Err(PsciError::AlreadyOn),
        -5 => Err(PsciError::OnPending),
        -6 => Err(PsciError::InternalFail),
        -7 => Err(PsciError::NotPresent),
        -8 => Err(PsciError::Disabled),
        -9 => Err(PsciError::InvalidAddress),
        _ => Err(PsciError::Unknown),
    }
}

/// Issue a PSCI `CPU_ON` on the conduit the boot path selected
/// from the DT `/psci` `method` property. `target_aff` is the MPIDR
/// affinity pack of the target CPU. `entry` is a *physical* address
/// — APs start with the MMU off, so passing a virtual kernel-half
/// symbol would land in unmapped space.
///
/// # Safety
/// The platform exposes PSCI on the selected conduit (QEMU virt
/// does, via HVC). Caller must confirm the conduit was selected
/// before `start_aps` — `bare_main` runs `psci::init_from_dtb`
/// first.
pub unsafe fn cpu_on(target_aff: u64, entry: u64, context: u64) -> Result<(), PsciError> {
    // SAFETY: PSCI CPU_ON; arguments well-formed per PSCI 1.0
    // §5.1.4: x0=function id, x1=target, x2=entry, x3=context.
    // The arch dispatch owns the trap (SMCCC v1.1+ preserves
    // X4..X17, so no extra clobbers are needed here).
    let status = narf_arch::aarch64::psci::cpu_on(target_aff, entry, context);
    map_psci_status(status as i64)
}

/// Upper bound on the DTB read for the `/cpus` lookup (as `psci.rs`).
const MAX_DTB_BYTES: usize = 2 * 1024 * 1024;

/// How one secondary is started.
#[derive(Copy, Clone, Debug, PartialEq, Eq)]
enum StartMethod {
    /// PSCI `CPU_ON`.
    Psci,
    /// Write `_ap_spin_start` to this `cpu-release-addr` and `SEV`.
    SpinTable(u64),
}

/// The start method for the CPU with MPIDR `mpidr`, or why there is none.
///
/// A `spin-table` node is released through its table even when PSCI is
/// present; everything else uses PSCI when the firmware has it, which is
/// what every CPU did before spin tables were supported.
fn start_method(
    method: Option<narf_firmware_fdt::cpus::EnableMethod>,
    psci_present: bool,
) -> Result<StartMethod, &'static str> {
    use narf_firmware_fdt::cpus::EnableMethod;
    match method {
        Some(EnableMethod::SpinTable {
            release_addr: Some(addr),
        }) => Ok(StartMethod::SpinTable(addr)),
        Some(EnableMethod::SpinTable { release_addr: None }) => {
            Err("spin-table without a usable cpu-release-addr")
        }
        _ if psci_present => Ok(StartMethod::Psci),
        _ => Err("no PSCI and no spin table"),
    }
}

/// Release a CPU parked in a spin table: tell `_ap_spin_start` which
/// logical id it is, then write its entry address to `release_addr` and
/// send an event (Linux `smp_spin_table_cpu_prepare`).
///
/// # Safety
/// `release_addr` is the CPU's `cpu-release-addr` from the DT, inside the
/// direct map; the boot identity map is still live; the previous CPU has
/// already read `ap_spin_logical` (the caller waits for each AP in turn).
unsafe fn spin_table_release(logical: u32, release_addr: u64) {
    let id = ap_spin_logical_phys() as *mut u64;
    // SAFETY: `ap_spin_logical` is a u64 in `.boot.data`, identity-mapped
    // during bring-up, and only the BSP writes it.
    unsafe { id.write_volatile(u64::from(logical)) };
    // The released CPU reads it with its MMU, and so its caches, off.
    // SAFETY: the word just written is mapped.
    unsafe { narf_arch::aarch64::cache::clean_inval_to_poc(id as usize, 8) };

    let release = narf_lib::directmap::pv_ptr::<u64>(release_addr);
    // SAFETY: the caller's contract. The boot protocol defines the word as
    // little-endian, which is NARF's byte order.
    unsafe { release.write_volatile(ap_spin_entry_phys()) };
    // SAFETY: as above; the parked CPU polls it uncached.
    unsafe { narf_arch::aarch64::cache::clean_inval_to_poc(release as usize, 8) };
    // SAFETY: `SEV` only signals an event; the clean above ended in `DSB SY`.
    unsafe { core::arch::asm!("sev", options(nomem, nostack, preserves_flags)) };
}

/// Whether this kernel was started after a crash of the one before (Linux
/// `is_kdump_kernel`): that one's ELF core header is named in `/chosen` or on the command
/// line.
///
/// # Safety
/// `dtb_phys`, when given, is the DTB `boot::aarch64` validated, in the direct map.
pub unsafe fn is_kdump_kernel(dtb_phys: Option<u64>) -> bool {
    if narf_boot::args().value("elfcorehdr").is_some() {
        return true;
    }
    // SAFETY: the caller's contract; `discover` caps the read.
    let blob =
        dtb_phys.and_then(|p| unsafe { narf_firmware_fdt::discover(p as usize, MAX_DTB_BYTES) });
    let mut named = false;
    if let Some(blob) = blob {
        narf_firmware_fdt::walk_nodes(blob, |path, mut props| {
            if path.matches(&["chosen"]) {
                named |= props.any(|(name, _)| name == "linux,elfcorehdr");
            }
        });
    }
    named
}

/// Spin until `logical` marks itself online, or give up.
fn wait_online(logical: u32) -> bool {
    let mut spins = 0u32;
    while !narf_lib::smp::is_online(logical) {
        spins += 1;
        if spins > 10_000_000 {
            cpu_hotplug::report_no_show(logical);
            return false;
        }
        core::hint::spin_loop();
    }
    true
}

/// Bring up every AP advertised by `narf_lib::smp::cpu_count()`.
/// Each AP gets a freshly-allocated stack and is started the way its
/// `/cpus` node says: released from its spin table, or PSCI `CPU_ON` with
/// its logical id as the PSCI context when the firmware has PSCI.
///
/// Returns the number of APs that successfully marked themselves
/// online within the per-AP timeout.
///
/// # Safety
/// - `narf_memory::init_from_map` must have run.
/// - The kernel's TTBR0 / TTBR1 page tables (`l0_lo` / `l0_hi`) are
///   set up + reachable identity-mapped.
/// - GIC distributor is up.
/// - `dtb_phys`, when given, is the DTB `boot::aarch64` validated.
pub unsafe fn start_aps(psci_present: bool, dtb_phys: Option<u64>) -> u32 {
    let total = narf_lib::smp::cpu_count();
    if total <= 1 {
        finalize_cpu_features();
        return 0;
    }
    // SAFETY: the caller's contract; `discover` caps the read.
    let blob =
        dtb_phys.and_then(|p| unsafe { narf_firmware_fdt::discover(p as usize, MAX_DTB_BYTES) });

    let mut started = 0u32;
    for logical in 1..total {
        let target_aff = mpidr_of(logical);

        let method = blob.and_then(|b| narf_firmware_fdt::cpus::enable_method(b, target_aff));
        let start = match start_method(method, psci_present) {
            Ok(start) => start,
            Err(why) => {
                let _ = writeln!(
                    Writer,
                    "  smp: AP aff={:#x} left parked: {}",
                    target_aff, why
                );
                continue;
            }
        };

        // Map this AP's GIC redistributor from the BSP, before the AP runs.
        // The AP would otherwise have to `ioremap` its own frame inside
        // `gic::init_ap`, which means allocating and taking the vmalloc locks
        // on a CPU that is still mid-bring-up with interrupts masked. Doing it
        // here keeps that work on the BSP and bounds it to CPUs that actually
        // start, rather than pre-mapping all MAX_CPUS frames.
        narf_interrupts::aarch64::gic::remap_mmio(logical);

        if narf_interrupts::aarch64::gic::lacks_rdist(logical) {
            let _ = writeln!(
                Writer,
                "  smp: AP aff={:#x} kept offline: no GICR base address in its GICC entry",
                target_aff
            );
            continue;
        }

        // Allocate one contiguous stack block. The AP starts with the MMU off,
        // so AP_STACKS carries its physical top; smp_entry.S rebases the empty
        // stack to the high direct map immediately after enabling the MMU.
        let stack_top = match alloc_pages_on(0, AP_STACK_ORDER) {
            Ok(f) => f.start_address().raw() + AP_STACK_PAGES * 4096,
            Err(_) => {
                let _ = writeln!(Writer, "  smp: AP {}: stack alloc failed", logical);
                continue;
            }
        };

        // SAFETY: the table is `[u64; MAX_CPUS]` in `.boot.data`, still
        // identity-mapped at this point in bring-up, `logical < total <=
        // MAX_CPUS`, and the BSP inside this call is its only writer.
        let slot = unsafe { (ap_stacks_phys() as *mut u64).add(logical as usize) };
        // SAFETY: as above.
        unsafe { slot.write(stack_top) };
        // A spin-table CPU reads it with its caches off.
        // SAFETY: the slot just written is mapped.
        unsafe { narf_arch::aarch64::cache::clean_inval_to_poc(slot as usize, 8) };
        compiler_fence(Ordering::SeqCst);

        cpu_hotplug::begin_boot();
        let released = match start {
            StartMethod::Psci => {
                cpu_hotplug::note_psci_cpu(logical);
                // Entry address: physical pointer to _ap_start (which lives
                // in .text, identity-mapped at low PA).
                let entry = ap_entry_phys();
                // SAFETY: PSCI CPU_ON on the selected conduit; arguments
                // well-formed.
                match unsafe { cpu_on(target_aff, entry, logical as u64) } {
                    Ok(()) => {
                        let _ = writeln!(
                            Writer,
                            "  smp: PSCI CPU_ON aff={:#x} entry={:#x} ok",
                            target_aff, entry
                        );
                        true
                    }
                    Err(e) => {
                        let _ = writeln!(
                            Writer,
                            "  smp: PSCI CPU_ON aff={:#x} failed: {:?}",
                            target_aff, e
                        );
                        false
                    }
                }
            }
            StartMethod::SpinTable(release_addr) => {
                // SAFETY: `release_addr` came from this CPU's DT node, the
                // identity map is live, and the previous AP is online.
                unsafe { spin_table_release(logical, release_addr) };
                let _ = writeln!(
                    Writer,
                    "  smp: spin-table release aff={:#x} addr={:#x} entry={:#x}",
                    target_aff,
                    release_addr,
                    ap_spin_entry_phys()
                );
                true
            }
        };
        if released && wait_online(logical) {
            started += 1;
        }
    }
    finalize_cpu_features();
    // Hibernation and CPU hotplug stop APs and start them again through these.
    cpu_hotplug::install();
    started
}

/// All CPUs that boot with the machine have said what they can do: let them set
/// themselves up for the result, this one included (Linux `smp_cpus_done`).
fn finalize_cpu_features() {
    narf_arch::aarch64::cpufeature::finalize();
    // SAFETY: EL1 on the boot CPU, before the executor runs.
    unsafe { narf_arch::aarch64::cpufeature::apply_final() };
}

/// `check_local_cpu_capabilities`: whether this CPU, not online yet, can run what
/// the others run. One that cannot stays out (`cpu_hotplug::die_early`).
fn can_join() -> bool {
    let cpu = narf_lib::percpu::current_cpu();
    if narf_memory::aarch64::context::verify_cpu(cpu).is_err() {
        let _ = writeln!(Writer, "CPU{cpu}: smaller ASID size than boot CPU");
        return false;
    }
    if !narf_arch::aarch64::cpufeature::add_current_cpu() {
        let _ = writeln!(Writer, "CPU{cpu}: lacks a feature that programs rely on");
        return false;
    }
    true
}

#[cfg(any(test, feature = "kernel-test"))]
mod tests {
    use super::{start_method, StartMethod};
    use narf_firmware_fdt::cpus::EnableMethod;
    use narf_kernel_test::{kernel_test_in, TestResult};

    fn smoke_smp_start_method() -> TestResult {
        let spin = Some(EnableMethod::SpinTable {
            release_addr: Some(0xd8),
        });
        if start_method(spin, false) != Ok(StartMethod::SpinTable(0xd8)) {
            return TestResult::Fail("spin table without PSCI");
        }
        if start_method(spin, true) != Ok(StartMethod::SpinTable(0xd8)) {
            return TestResult::Fail("a spin-table node is released through its table");
        }
        let no_addr = Some(EnableMethod::SpinTable { release_addr: None });
        if start_method(no_addr, true).is_ok() {
            return TestResult::Fail("spin table without a release address");
        }
        for method in [Some(EnableMethod::Psci), Some(EnableMethod::Other), None] {
            if start_method(method, true) != Ok(StartMethod::Psci) {
                return TestResult::Fail("PSCI stays the method whenever it is present");
            }
            if start_method(method, false).is_ok() {
                return TestResult::Fail("no PSCI and no spin table");
            }
        }
        TestResult::Pass
    }
    kernel_test_in!("frame/smp", smoke_smp_start_method);
}

/// `cpu_uninstall_idmap`: leave the identity map that `_ap_start` runs on for the
/// kernel's own TTBR0.
///
/// # Safety
/// On an AP that has just entered the kernel half, where all it uses is.
unsafe fn uninstall_idmap() {
    // SAFETY: `l0_lo` is a translation table for good, and the caller uses
    // nothing below the kernel half.
    unsafe {
        core::arch::asm!(
            "msr ttbr0_el1, {root}",
            "isb",
            "tlbi vmalle1",
            "dsb nsh",
            "isb",
            root = in(reg) kernel_ttbr0(),
            options(nostack, preserves_flags)
        );
    }
}

/// Per-AP entry from `smp_entry.S`, each time that the CPU starts. Runs in EL1
/// with the MMU on + the TTBR1 the BSP installed. Stack is set; FP/SIMD
/// + ATA enabled.
#[unsafe(no_mangle)]
pub extern "C" fn _ap_start_rust(logical_id: u64) -> ! {
    // SAFETY: the first thing here, on a stack in the direct map.
    unsafe { uninstall_idmap() };
    // 1. Register MPIDR mapping so current_cpu() returns logical_id
    //    for this CPU.
    let aff = narf_arch::aarch64::cpu::mpidr_aff();
    // SAFETY: per-CPU registration on this CPU during bring-up.
    // SAFETY: Valid memory or trusted environment
    unsafe {
        narf_arch::aarch64::cpu::set_current_cpu(aff, logical_id as u32);
    }

    // PSTATE.SSBS is per-CPU. Apply the protected policy before this AP
    // becomes visible to the scheduler.
    // SAFETY: EL1, IRQs masked, and this AP is not yet online.
    let speculation_state = unsafe {
        narf_arch::speculation::configure_current_cpu(narf_arch::speculation::Policy::Protected)
    };
    if speculation_state == narf_arch::speculation::State::Failed {
        cpu_hotplug::die_early();
    }

    // Linux `verify_cpu_asid_bits` and `verify_local_cpu_caps`: this CPU could take two
    // address spaces for one, run older instructions than the others wrote, or lack CnP
    // where they use it.
    if let Err(why) = narf_memory::aarch64::context::verify_cpu(logical_id as usize)
        .and_then(|()| narf_arch::aarch64::cache::record_current_cpu())
        .and_then(|()| narf_memory::aarch64::cnp::start_cpu())
    {
        let _ = writeln!(Writer, "  smp: AP {logical_id}: {why}");
        narf_arch::halt_forever();
    }

    // 2. Zero TPIDR_EL1 (UNKNOWN at reset) so entry code's
    //    no-per-CPU-stacks fallback is sound from the first vector,
    //    then install the EL1 vector table — APs share the BSP's
    //    table in .text but each CPU writes its own VBAR_EL1.
    // SAFETY: TPIDR_EL1 is an EL1 software register; zeroing it
    // before the vector table is live has no architectural effect.
    unsafe {
        core::arch::asm!("msr tpidr_el1, xzr", options(nomem, nostack));
    }
    extern "C" {
        static __narf_vector_table: u8;
    }
    let vbar = core::ptr::addr_of!(__narf_vector_table) as u64;
    // SAFETY: vector-table base is the linker-provided symbol, valid
    // for every CPU's EL1 view.
    // SAFETY: Valid memory or trusted environment
    unsafe {
        narf_arch::aarch64::sysreg::write_vbar_el1(vbar);
    }
    // SAFETY: EL1, and this CPU is not online yet, so runs no user task.
    unsafe { narf_arch::aarch64::el0_access::init_current_cpu() };
    // Its breakpoint registers are unknown (`hw_breakpoint_reset`).
    // SAFETY: EL1 on this CPU, with interrupts masked.
    unsafe { narf_arch::aarch64::debug::restore(logical_id as usize) };
    // 2b. This CPU's overflow and IRQ stacks (TPIDR_EL1), before it can
    //     run a task on a guarded stack or unmask IRQs.
    crate::aarch64::trap::init_percpu_stacks();

    // 2c. Whether user tasks can run here as on the others.
    if !can_join() {
        cpu_hotplug::die_early();
    }

    // 3. Per-CPU GIC init (v2 or v3): cpu interface + SGI/PPI bank +
    //    timer-PPI enable.
    // SAFETY: distributor was already brought up by the BSP; this
    // CPU only touches its own redistributor + sysregs.
    // SAFETY: Valid memory or trusted environment
    unsafe {
        narf_interrupts::aarch64::gic::init_ap(logical_id as u32);
    }

    // 3b. Install framework-default SGI handlers (PANIC_HALT,
    //     RESCHED). Drivers can override after.
    narf_interrupts::aarch64::sgi::install_defaults();

    // 4. Mark online — the BSP's start_aps() spins on this.
    // SAFETY: per-CPU bookkeeping.
    unsafe {
        narf_lib::smp::mark_online(logical_id as u32);
    }
    // The boot CPU may have turned CnP on between `start_cpu` and here.
    narf_memory::aarch64::cnp::catch_up();

    // 5. Start this CPU's generic timer + unmask DAIF for IRQ
    //    delivery. With the timer firing the AP-side trap path
    //    drives the per-CPU tick counter.
    // SAFETY: GIC + vector table installed.
    unsafe {
        narf_interrupts::aarch64::timer::start_timer(crate::aarch64::trap::TIMER_TVAL_DEFAULT);
        narf_arch::enable_interrupts();
    }

    // 5b. Wait for the CPUs that come up after this one, because what they lack
    //     decides how EL0 is set up here too. No task has run yet, so none
    //     carries an older SCTLR_EL1 around.
    // SAFETY: EL1, before the executor.
    unsafe { narf_arch::aarch64::cpufeature::apply_final() };

    // 6. Enter the per-CPU scheduler run loop. `run_forever` drains
    //    this CPU's ready queue, attempts to steal from siblings,
    //    and halts on IRQ (WFI inside `halt_until_irq`) when there
    //    is nothing to run. Returns never.
    // On a guarded stack: the trampoline's direct-mapped block has no guard.
    super::super::kstack_overflow::run_executor_on_guarded_stack();
}
