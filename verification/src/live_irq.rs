// SPDX-License-Identifier: GPL-2.0-or-later
// SPDX-FileCopyrightText: NARF contributors
// Linux kernel credits: see LICENSES.md.
// Related Linux source (v7.4-rc5): arch/x86/kernel/apic/msi.c
//   (msi_set_affinity), arch/x86/kernel/apic/io_apic.c
//   (ioapic_ir_ack_level), drivers/iommu/intel/dmar.c (dmar_fault),
//   drivers/iommu/intel/irq_remapping.c (intel_ir_set_affinity),
//   drivers/iommu/amd/iommu.c (amd_iommu_int_thread_evtlog).
// Device models: QEMU `edu` (docs/specs/edu.rst), QEMU HPET
//   (hw/timer/hpet.c; IA-PC HPET 1.0a), QEMU amd-iommu
//   (hw/i386/amd_iommu.c: amdvi_page_fault, amdvi_log_event).

//! Live device interrupts through whatever interrupt remapping the boot
//! brought up (run with `NARF_QEMU_IOMMU=intel|amd` for the remapped
//! paths):
//!
//! - plain MSI from QEMU's `edu` device (the kernel-test fixture no driver
//!   binds, alone behind a PCIe root port) follows `irq_set_affinity` from
//!   CPU to CPU;
//! - a level-triggered IOAPIC line (an idle HPET comparator) delivers again
//!   after every EOI, which under AMD-Vi takes the IOAPIC EOI: the
//!   redirection entry carries a remapping index, not the vector;
//! - under VT-d, an `edu` MSI naming an entry that is not present raises
//!   the fault-event interrupt;
//! - under AMD-Vi, an `edu` DMA through an empty page table is logged
//!   through the event-log interrupt.

use core::sync::atomic::{AtomicBool, AtomicU32, AtomicU64, Ordering};

use narf_acpi::ioapic::{
    gsi_route, route_gsi_to_vector, set_gsi_masked, MASKED, POLARITY_LOW, TRIGGER_LEVEL,
};
use narf_bus::pci::{self, cmd};
use narf_bus::{BusDevice, BusDeviceCap, MmioRegion};
use narf_capabilities::{Cap, Write};
use narf_interrupts::dispatch::{self, IrqStatus};
use narf_kernel_test::{kernel_test_in, TestResult};
use narf_lib::cpumask::CpuMask;

const EDU: (u16, u16) = (0x1234, 0x11e8);
/// Interrupt status (read), raise (write: OR into status and signal), and
/// acknowledge (write: clear from status; INTx drops when it reaches 0).
const EDU_IRQ_STATUS: u64 = 0x24;
const EDU_IRQ_RAISE: u64 = 0x60;
const EDU_IRQ_ACK: u64 = 0x64;
/// DMA source, destination, count and command (bit 0 starts and stays set
/// while running; bit 1 clear: RAM to the device's buffer).
const EDU_DMA_SRC: u64 = 0x80;
const EDU_DMA_DST: u64 = 0x88;
const EDU_DMA_CNT: u64 = 0x90;
const EDU_DMA_CMD: u64 = 0x98;
/// The device's DMA buffer, in its own address space.
const EDU_DMA_BUF: u32 = 0x4_0000;
const EDU_NAME: &str = "edu-test";
const HPET_NAME: &str = "hpet-level-test";
/// `Tn_INT_ENB_CNF` and `Tn_FSB_EN_CNF` (IA-PC HPET 1.0a §2.3.8): a
/// comparator with both clear signals nothing, so no one is using it.
const HPET_TN_INT_ENB: u64 = 1 << 2;
const HPET_TN_FSB_EN: u64 = 1 << 14;
/// Far above an interrupt round trip under an emulator.
const DELIVERY_NS: u64 = 500_000_000;

/// The fixture's register window for [`edu_isr`] (0 outside a test).
static EDU_VA: AtomicU64 = AtomicU64::new(0);

/// Comparator and GSI [`hpet_level_isr`] serves (`u32::MAX`: none).
static HPET_N: AtomicU32 = AtomicU32::new(u32::MAX);
static HPET_GSI: AtomicU32 = AtomicU32::new(0);
/// One-shots the test armed and interrupts the handler took.
static HPET_ARMED: AtomicU32 = AtomicU32::new(0);
static HPET_TAKEN: AtomicU32 = AtomicU32::new(0);
/// More interrupts than one-shots: something else asserts the line.
static HPET_SHARED: AtomicBool = AtomicBool::new(false);

/// Acknowledge everything `edu` raised; `None` when it raised nothing.
fn edu_isr(_cookie: u64) -> IrqStatus {
    let va = EDU_VA.load(Ordering::Acquire);
    if va == 0 {
        return IrqStatus::None;
    }
    // SAFETY: the test mapped the window and clears EDU_VA before it goes.
    let status = unsafe { narf_arch::mmio::read32(va + EDU_IRQ_STATUS) };
    if status == 0 {
        return IrqStatus::None;
    }
    // SAFETY: as above.
    unsafe { narf_arch::mmio::write32(va + EDU_IRQ_ACK, status) };
    IrqStatus::Handled
}

/// The fixture, claimed, mapped, decoding memory and mastering the bus
/// (an MSI is a memory write) through its root port; its configuration is
/// restored on drop.
struct Edu {
    dev: BusDevice,
    cap: Cap<BusDeviceCap, Write>,
    mmio: MmioRegion,
    saved: pci::SavedPciConfig,
}

impl Edu {
    fn find() -> Result<Self, TestResult> {
        let Some(dev) = narf_bus::devices()
            .into_iter()
            .find(|d| (d.id.vendor, d.id.device) == EDU)
        else {
            return Err(TestResult::Skip("QEMU edu fixture unavailable"));
        };
        let authority = narf_bus::bootstrap_registry_authority();
        let Ok((_, cap)) = narf_bus::claim_device_cap(&authority, dev.addr) else {
            return Err(TestResult::Fail("could not claim edu"));
        };
        let Ok(saved) = pci::save_config(&cap, &dev) else {
            return Err(TestResult::Fail("could not save edu's configuration"));
        };
        // SAFETY: no driver binds edu; the test owns it while it runs.
        let Ok(mmio) = (unsafe { narf_bus::map_bar_control(&dev, 0) }) else {
            return Err(TestResult::Fail("could not map edu's registers"));
        };
        pci::enable_upstream_bridges(&dev);
        if pci::set_command(
            &cap,
            &dev,
            cmd::MEM_SPACE | cmd::BUS_MASTER | cmd::INTX_DISABLE,
        )
        .is_err()
        {
            return Err(TestResult::Fail("could not enable edu"));
        }
        // SAFETY: BAR0 offset 0 is edu's read-only identification register.
        if unsafe { mmio.read32(0) } & 0xff != 0xed {
            return Err(TestResult::Fail("edu's registers are unreachable"));
        }
        EDU_VA.store(mmio.virt, Ordering::Release);
        Ok(Self {
            dev,
            cap,
            mmio,
            saved,
        })
    }

    fn raise(&self) {
        // SAFETY: edu's interrupt-raise register.
        unsafe { self.mmio.write32(EDU_IRQ_RAISE, 1) };
    }
}

impl Drop for Edu {
    fn drop(&mut self) {
        EDU_VA.store(0, Ordering::Release);
        // SAFETY: edu's status and acknowledge registers.
        unsafe {
            let status = self.mmio.read32(EDU_IRQ_STATUS);
            self.mmio.write32(EDU_IRQ_ACK, status);
        }
        let _ = pci::set_command(&self.cap, &self.dev, cmd::INTX_DISABLE);
        let _ = pci::restore_config(&self.cap, &self.dev, &self.saved);
    }
}

/// A vector with a test handler on it, released on drop.
struct TestVector(u8, &'static str);

impl TestVector {
    fn new(name: &'static str, isr: fn(u64) -> IrqStatus) -> Result<Self, TestResult> {
        let v = narf_interrupts::vector::alloc().map_err(|_| TestResult::Fail("no free vector"))?;
        dispatch::install_handler_named(v, name, 0, isr);
        Ok(Self(v, name))
    }
}

impl Drop for TestVector {
    fn drop(&mut self) {
        dispatch::remove_handler(self.0, self.1, 0);
        dispatch::synchronize_irq(self.0);
        let _ = narf_interrupts::vector::free(self.0);
    }
}

/// Spin with interrupts on until `done` holds or `ns` pass.
fn wait_with_irqs(ns: u64, mut done: impl FnMut() -> bool) -> bool {
    let was = narf_arch::interrupts_enabled();
    // SAFETY: the interrupt controllers are up; restored below.
    unsafe { narf_arch::enable_interrupts() };
    let start = narf_time::Instant::now();
    let deadline = narf_time::ns_to_cycles(ns);
    while !done() && narf_time::Instant::now().cycles_since(start) < deadline {
        core::hint::spin_loop();
    }
    let ok = done();
    if !was {
        // SAFETY: restores the caller's mask.
        unsafe { narf_arch::disable_interrupts() };
    }
    ok
}

fn result(r: Result<(), &'static str>) -> TestResult {
    r.map_or_else(TestResult::Fail, |()| TestResult::Pass)
}

/// Plain MSI starts on the CPU the interrupt core chose and follows
/// `irq_set_affinity`: a single-message function's address names the new
/// CPU, or, under remapping, its entry does (Linux `msi_set_affinity`,
/// `intel_ir_set_affinity` / `amd_ir_set_affinity`).
fn edu_msi_follows_affinity() -> TestResult {
    let online = narf_interrupts::affinity::irq_online_mask();
    if online.count() < 2 {
        return TestResult::Skip("one CPU takes device interrupts");
    }
    let edu = match Edu::find() {
        Ok(e) => e,
        Err(r) => return r,
    };
    let Ok(mut cfg) = narf_bus::msi::enable_msi(&edu.cap, &edu.dev, 1) else {
        return TestResult::Fail("edu has no usable MSI capability");
    };
    let vector = match TestVector::new(EDU_NAME, edu_isr) {
        Ok(v) => v,
        Err(r) => return r,
    };
    // SAFETY: the test owns edu's configuration space.
    if unsafe { narf_bus::msi::activate_msi(&mut cfg, vector.0, None) }.is_err()
        // SAFETY: as above.
        || unsafe { narf_bus::msi::enable(&cfg) }.is_err()
    {
        return TestResult::Fail("edu's MSI would not program");
    }
    let run = || -> Result<(), &'static str> {
        // Where `irq_startup` placed it.
        let here = narf_interrupts::affinity::irq_effective_cpu(vector.0)
            .filter(|&c| online.contains(c))
            .ok_or("the MSI was placed on no CPU that takes device interrupts")?;
        let there = online
            .iter()
            .find(|&c| c != here)
            .ok_or("no second CPU takes device interrupts")?;
        for (round, cpu) in [here, there, here].into_iter().enumerate() {
            if round > 0 {
                narf_interrupts::affinity::irq_set_affinity(vector.0, &CpuMask::single(cpu))
                    .map_err(|_| "plain MSI refused an affinity change")?;
            }
            if narf_interrupts::affinity::irq_effective_cpu(vector.0) != Some(cpu) {
                return Err("the effective CPU is not the one the affinity names");
            }
            let before = dispatch::fire_count_on_cpu(vector.0, cpu);
            edu.raise();
            if !wait_with_irqs(DELIVERY_NS, || {
                dispatch::fire_count_on_cpu(vector.0, cpu) > before
            }) {
                return Err("the MSI did not arrive on the CPU its affinity names");
            }
        }
        Ok(())
    };
    let r = run();
    // SAFETY: as above.
    let _ = unsafe { narf_bus::msi::disable(&cfg) };
    result(r)
}
kernel_test_in!("io/irq_remap", edu_msi_follows_affinity);

/// Clear the comparator's level latch (the line drops before the EOI) and
/// count; mask the line when it takes more interrupts than were armed.
fn hpet_level_isr(_cookie: u64) -> IrqStatus {
    let n = HPET_N.load(Ordering::Acquire);
    if n == u32::MAX {
        return IrqStatus::None;
    }
    // SAFETY: the test owns comparator `n` while HPET_N names it.
    let _ = unsafe { narf_time::hpet::clear_status(n as u8) };
    let taken = HPET_TAKEN.fetch_add(1, Ordering::AcqRel) + 1;
    if taken > HPET_ARMED.load(Ordering::Acquire) {
        HPET_SHARED.store(true, Ordering::Release);
        // SAFETY: the test's route; hard-IRQ safe.
        unsafe { set_gsi_masked(HPET_GSI.load(Ordering::Acquire), true) };
    }
    IrqStatus::Handled
}

/// A level-triggered IOAPIC line delivers again after each EOI. Under
/// AMD-Vi the redirection entry's vector field is the remapping index, so
/// the local APIC's EOI broadcast matches nothing and only the IOAPIC EOI
/// clears Remote IRR (Linux `ioapic_ir_ack_level`); without it the second
/// interrupt never arrives. The source is an HPET comparator no one uses,
/// in one-shot level mode, on a GSI left masked at boot.
fn ioapic_level_line_delivers_after_each_eoi() -> TestResult {
    use narf_time::hpet;
    if !hpet::is_present() {
        return TestResult::Skip("no HPET");
    }
    // Comparator 0 is the timer pump's.
    let Some(n) = (1..hpet::num_comparators()).find(|&n| {
        hpet::read_timer_config(n).is_some_and(|cfg| cfg & (HPET_TN_INT_ENB | HPET_TN_FSB_EN) == 0)
    }) else {
        return TestResult::Skip("no idle HPET comparator");
    };
    let cap = hpet::timer_route_cap(n);
    let Some(gsi) = (16u32..32).find(|&g| {
        cap & (1 << g) != 0
            // SAFETY: kernel tests run after MADT/IOAPIC initialization.
            && matches!(unsafe { gsi_route(g) }, Some((_, _, low)) if low & MASKED != 0)
    }) else {
        return TestResult::Skip("no unused IOAPIC line the HPET can drive");
    };
    let vector = match TestVector::new(HPET_NAME, hpet_level_isr) {
        Ok(v) => v,
        Err(r) => return r,
    };
    HPET_ARMED.store(0, Ordering::Release);
    HPET_TAKEN.store(0, Ordering::Release);
    HPET_SHARED.store(false, Ordering::Release);
    HPET_GSI.store(gsi, Ordering::Release);
    HPET_N.store(u32::from(n), Ordering::Release);
    // `request_irq` → `irq_startup`: the interrupt core chooses the CPU
    // and the route is written for it. The handler is installed; the line
    // stays masked until the route reads back.
    let routed = narf_interrupts::affinity::irq_domain_alloc_desc(vector.0, None, None).is_ok()
        && narf_interrupts::affinity::irq_startup(vector.0, &mut |cpu, _masked| {
            let apic = narf_interrupts::apic_id_of_cpu(cpu)
                .ok_or(narf_interrupts::affinity::AffinityError::Chip)?;
            // SAFETY: kernel tests run after MADT/IOAPIC initialization;
            // the GSI is one boot left masked and the test owns it.
            if unsafe {
                route_gsi_to_vector(gsi, vector.0, apic, POLARITY_LOW | TRIGGER_LEVEL | MASKED)
            } {
                Ok(None)
            } else {
                Err(narf_interrupts::affinity::AffinityError::Chip)
            }
        })
        .is_ok();
    let run = || -> Result<(), TestResult> {
        if !routed {
            return Err(TestResult::Fail("the HPET's GSI would not route"));
        }
        // SAFETY: as above.
        match unsafe { gsi_route(gsi) } {
            Some((v, _, low)) if v == vector.0 && low & TRIGGER_LEVEL != 0 => {}
            _ => {
                return Err(TestResult::Fail(
                    "the route does not report its vector and trigger",
                ))
            }
        }
        // SAFETY: our route.
        unsafe { set_gsi_masked(gsi, false) };
        let ticks = (hpet::frequency_hz() / 1000).max(hpet::MIN_PROG_TICKS * 8);
        for round in 1..=3 {
            HPET_ARMED.fetch_add(1, Ordering::AcqRel);
            // `Expired` is the documented retryable outcome: the
            // counter reached the deadline while the comparator was
            // being programmed (several MMIO exits; under TCG that
            // can exceed the 1 ms horizon), and a comparator matches
            // on equality, so the arm must be retried further out —
            // the same re-arm the timer pump does. Any other error
            // is a real failure. Main CI 52852392234 failed here
            // with the arm error collapsed into one message.
            let mut horizon = ticks;
            let mut armed = false;
            for _ in 0..10 {
                let deadline = hpet::read_counter().wrapping_add(horizon);
                // SAFETY: the test owns comparator `n`; vector and
                // route are in place.
                match unsafe { hpet::arm_oneshot_checked(n, gsi as u8, deadline) } {
                    Ok(()) => {
                        armed = true;
                        break;
                    }
                    Err(hpet::ArmError::Expired) => horizon = horizon.saturating_mul(2),
                    Err(_) => break,
                }
            }
            if !armed {
                return Err(TestResult::Fail("could not arm the HPET comparator"));
            }
            let delivered = wait_with_irqs(DELIVERY_NS, || {
                HPET_TAKEN.load(Ordering::Acquire) >= round || HPET_SHARED.load(Ordering::Acquire)
            });
            if HPET_SHARED.load(Ordering::Acquire) {
                return Err(TestResult::Skip("another device asserts the HPET's GSI"));
            }
            if !delivered {
                return Err(TestResult::Fail(if round == 1 {
                    "the level-triggered HPET line was never delivered"
                } else {
                    "the level-triggered line went silent after an EOI (Remote IRR left set)"
                }));
            }
        }
        Ok(())
    };
    let r = run();
    // SAFETY: the test's comparator and route; the line goes back to
    // masked, as boot left it.
    unsafe {
        let _ = hpet::disarm(n);
        let _ = hpet::clear_status(n);
        set_gsi_masked(gsi, true);
    }
    HPET_N.store(u32::MAX, Ordering::Release);
    r.map_or_else(|r| r, |()| TestResult::Pass)
}
kernel_test_in!("io/irq_remap", ioapic_level_line_delivers_after_each_eoi);

/// Under VT-d, recorded faults raise the fault-event interrupt (Linux
/// `dmar_set_interrupt` / `dmar_fault`): `edu`'s MSI keeps naming an entry
/// that is then cleared, and its next message is logged by the handler
/// without anyone polling the unit.
fn vtd_fault_event_interrupt_fires() -> TestResult {
    use narf_interrupts::x86_64::remap;
    let Some(chip) = narf_io::irq_remap::vtd_chip() else {
        return TestResult::Skip("no VT-d interrupt remapping");
    };
    let Some([fectl, data, ..]) = chip.fault_event_regs(0) else {
        return TestResult::Fail("no unit");
    };
    let fault_vector = data as u8;
    if fectl & narf_io::irq_remap::vtd::DMA_FECTL_IM != 0
        || !dispatch::installed_handler_names(fault_vector)
            .contains(&narf_io::irq_remap::VTD_FAULT_IRQ_NAME)
    {
        return TestResult::Fail("fault events masked, or no handler on their vector");
    }
    let edu = match Edu::find() {
        Ok(e) => e,
        Err(r) => return r,
    };
    let Some(source) = narf_bus::msi::ir_source(&edu.dev) else {
        return TestResult::Fail("edu has no remapping source");
    };
    let Ok(mut cfg) = narf_bus::msi::enable_msi(&edu.cap, &edu.dev, 1) else {
        return TestResult::Fail("edu has no usable MSI capability");
    };
    let vector = match TestVector::new(EDU_NAME, edu_isr) {
        Ok(v) => v,
        Err(r) => return r,
    };
    // SAFETY: the test owns edu's configuration space.
    if unsafe { narf_bus::msi::activate_msi(&mut cfg, vector.0, None) }.is_err() {
        return TestResult::Fail("edu's MSI would not program");
    }
    // The entry goes; the device's message still names it.
    remap::release(source, narf_bus::msi::IR_MSI_SLOT);
    let (faults, events) = (chip.fault_count(), dispatch::fire_count(fault_vector));
    let delivered = dispatch::fire_count(vector.0);
    // SAFETY: as above.
    let _ = unsafe { narf_bus::msi::enable(&cfg) };
    edu.raise();
    let seen = wait_with_irqs(DELIVERY_NS, || {
        chip.fault_count() > faults && dispatch::fire_count(fault_vector) > events
    });
    // SAFETY: as above.
    let _ = unsafe { narf_bus::msi::disable(&cfg) };
    narf_io::irq_remap::note_provoked_faults(chip.fault_count() - faults);
    if !seen {
        return TestResult::Fail("a fault was not logged through the fault-event interrupt");
    }
    if dispatch::fire_count(vector.0) != delivered {
        return TestResult::Fail("the message through a missing entry was delivered");
    }
    TestResult::Pass
}
kernel_test_in!("io/irq_remap", vtd_fault_event_interrupt_fires);

/// Under AMD-Vi, a logged event raises the event-log interrupt (Linux
/// `amd_iommu_int_thread_evtlog`): `edu`, attached to a domain whose page
/// table maps nothing, DMAs from it, and the unit's `IO_PAGE_FAULT` is
/// drained by the `AMD-Vi` handler without anyone polling the log.
fn amdvi_event_interrupt_fires() -> TestResult {
    use narf_io::amd_vi::{self, EVENT_IRQ_NAME, EVENT_TYPE_IO_FAULT};
    use narf_io::iommu::{Bdf, IommuHw, IommuMode};
    /// A domain ID no translated domain uses.
    const DOMAIN: u16 = 0xfffe;
    /// An IOVA the empty table leaves unmapped, inside edu's 28-bit mask.
    const IOVA: u32 = 0x10_0000;

    let Some(hw) = amd_vi::active() else {
        return TestResult::Skip("no AMD-Vi");
    };
    if narf_io::iommu::mode() == IommuMode::PerDomain {
        return TestResult::Skip("per-domain translation owns the device entries");
    }
    let Some(irq) = hw.event_interrupt(0) else {
        return TestResult::Fail("no event-log interrupt");
    };
    if !dispatch::installed_handler_names(irq.vector).contains(&EVENT_IRQ_NAME) {
        return TestResult::Fail("no AMD-Vi handler on the event-log vector");
    }
    let edu = match Edu::find() {
        Ok(e) => e,
        Err(r) => return r,
    };
    let narf_bus::BusAddr::Pcie(a) = edu.dev.addr else {
        return TestResult::Fail("edu is not a PCI function");
    };
    let bdf = Bdf(u16::from(a.bus) << 8 | u16::from(a.device) << 3 | u16::from(a.function));
    if hw.unit_of(bdf.0).is_none() {
        return TestResult::Skip("no unit covers edu");
    }
    let Ok(root) = narf_memory::alloc_pages_on(0, 0) else {
        return TestResult::Fail("no page for the page table");
    };
    let root_phys = root.start_address().raw();
    // SAFETY: a freshly allocated page, owned here.
    unsafe {
        core::ptr::write_bytes(
            narf_memory::PhysAddr::new(root_phys).kernel_mut_ptr::<u8>(),
            0,
            4096,
        )
    };
    if hw.attach(bdf, DOMAIN, root_phys, 3).is_err() {
        narf_memory::free_pages(root, 0);
        return TestResult::Fail("could not attach edu to the empty table");
    }
    let (faults, events) = (
        hw.event_count(EVENT_TYPE_IO_FAULT),
        dispatch::fire_count(irq.vector),
    );
    // SAFETY: edu's DMA registers; the buffer range is inside edu's.
    unsafe {
        edu.mmio.write32(EDU_DMA_SRC, IOVA);
        edu.mmio.write32(EDU_DMA_DST, EDU_DMA_BUF);
        edu.mmio.write32(EDU_DMA_CNT, 8);
        edu.mmio.write32(EDU_DMA_CMD, 1);
    }
    let seen = wait_with_irqs(2 * DELIVERY_NS, || {
        hw.event_count(EVENT_TYPE_IO_FAULT) > faults && dispatch::fire_count(irq.vector) > events
    });
    let dma_running = || {
        // SAFETY: edu's DMA command register.
        let cmd = unsafe { edu.mmio.read32(EDU_DMA_CMD) };
        cmd & 1 != 0
    };
    let idle = wait_with_irqs(DELIVERY_NS, || !dma_running());
    let delivered = dispatch::fire_count(irq.vector) > events;
    let restored = hw.detach(bdf, DOMAIN).is_ok() && hw.attach_identity(bdf).is_ok();
    narf_memory::free_pages(root, 0);
    hw.poll_events();
    narf_io::irq_remap::note_provoked_faults(hw.event_count(EVENT_TYPE_IO_FAULT) - faults);
    if !restored {
        return TestResult::Fail("edu's device entry did not go back to pass-through");
    }
    if seen {
        return TestResult::Pass;
    }
    TestResult::Fail(if !idle {
        "edu's DMA never ran"
    } else if hw.event_count(EVENT_TYPE_IO_FAULT) == faults {
        "the DMA through an empty table logged no IO_PAGE_FAULT"
    } else if !delivered {
        "the event was logged, but no event-log interrupt arrived"
    } else {
        "the interrupt arrived, but its handler did not drain the event"
    })
}
kernel_test_in!("io/irq_remap", amdvi_event_interrupt_fires);

// QEMU docs/specs/edu.rst defines this engine.
fn edu_dma_round_trip(
    edu: &Edu,
    source: &mut narf_io::DmaBuffer,
    dest: &mut narf_io::DmaBuffer,
) -> bool {
    use narf_io::DmaDirection;
    let expected = *b"VTd DMA!";
    source.as_mut_slice()[..expected.len()].copy_from_slice(&expected);
    dest.as_mut_slice()[..expected.len()].fill(0);
    source.sync_for_device(0, expected.len(), DmaDirection::ToDevice);
    dest.sync_for_device(0, expected.len(), DmaDirection::FromDevice);
    let copy = |from: u32, to: u32, command: u32| {
        // SAFETY: addresses are either the device's local buffer or live
        // eight-byte ranges in edu's DMA address space.
        unsafe {
            edu.mmio.write32(EDU_DMA_SRC, from);
            edu.mmio.write32(EDU_DMA_DST, to);
            edu.mmio.write32(EDU_DMA_CNT, 8);
            edu.mmio.write32(EDU_DMA_CMD, command);
        }
        wait_with_irqs(2 * DELIVERY_NS, || {
            // SAFETY: edu's checked, test-owned DMA command window.
            unsafe { edu.mmio.read32(EDU_DMA_CMD) & 1 == 0 }
        })
    };
    let transferred = copy(source.dma_addr().raw() as u32, EDU_DMA_BUF, 1)
        && copy(EDU_DMA_BUF, dest.dma_addr().raw() as u32, 3);
    if !transferred {
        return false;
    }
    dest.sync_for_cpu(0, expected.len(), DmaDirection::FromDevice);
    dest.as_slice()[..expected.len()] == expected
}

// Exercise the legacy startup context first. After the driver attaches,
// the same requester uses IOVAs distinct from the backing physical address.
fn vtd_translated_dma_round_trip() -> TestResult {
    use narf_io::iommu::{self, Bdf, IommuMode, IommuVendor};
    use narf_io::{alloc_coherent_for, alloc_coherent_masked, DmaDevice};
    use narf_lib::id::DomainId;
    const EDU_MASK: u64 = (1 << 28) - 1;

    if iommu::vendor() != IommuVendor::IntelVtd
        || !iommu::per_domain_requested_in(narf_boot::cmdline())
    {
        return TestResult::Skip("requires Intel VT-d with iommu.passthrough=0");
    }
    if iommu::mode() != IommuMode::PerDomain {
        return TestResult::Fail("VT-d per-domain mode was requested but did not start");
    }
    let edu = match Edu::find() {
        Ok(edu) => edu,
        Err(result) => return result,
    };
    let narf_bus::BusAddr::Pcie(address) = edu.dev.addr else {
        return TestResult::Fail("edu is not a PCI function");
    };
    let requester = Bdf::new(address.bus, address.device, address.function);
    let physical = || alloc_coherent_masked(4096, DomainId::DRIVER_0, EDU_MASK);
    let (Ok(mut legacy_source), Ok(mut legacy_dest)) = (physical(), physical()) else {
        return TestResult::Fail("could not allocate physical DMA buffers under edu's mask");
    };
    if !edu_dma_round_trip(&edu, &mut legacy_source, &mut legacy_dest) {
        core::mem::forget(legacy_source);
        core::mem::forget(legacy_dest);
        return TestResult::Fail("the unclaimed requester could not use physical DMA addresses");
    }
    let Ok(domain) = iommu::default_domain(requester) else {
        return TestResult::Fail("could not bind edu's DMA domain");
    };
    // Keep these frames pinned through the translated round trip while
    // checking that the former passthrough context was invalidated.
    let dma = DmaDevice::coherent().with_iommu_domain(domain);
    let alloc = || alloc_coherent_for(&dma, 4096, DomainId::DRIVER_0, EDU_MASK);
    let (Ok(mut source), Ok(mut dest)) = (alloc(), alloc()) else {
        return TestResult::Fail("could not allocate DMA buffers under edu's 28-bit mask");
    };
    if source.dma_addr().raw() == source.phys_addr().raw()
        || dest.dma_addr().raw() == dest.phys_addr().raw()
    {
        return TestResult::Fail("edu's DMA buffers did not get distinct IOVAs");
    }
    let transferred = edu_dma_round_trip(&edu, &mut source, &mut dest);
    if iommu::block_device_dma(requester) != Ok(iommu::DmaBlock::Blocked) {
        core::mem::forget(source);
        core::mem::forget(dest);
        core::mem::forget(legacy_source);
        core::mem::forget(legacy_dest);
        return TestResult::Fail("could not block edu's DMA requester");
    }
    if !transferred {
        return TestResult::Fail("edu DMA data did not round trip through VT-d");
    }
    TestResult::Pass
}
kernel_test_in!("io/iommu/vtd", vtd_translated_dma_round_trip);
