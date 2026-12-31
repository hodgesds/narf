// SPDX-License-Identifier: GPL-2.0-or-later
// SPDX-FileCopyrightText: NARF contributors
// Linux kernel credits: see LICENSES.md.

//! PCIe port services — the `pcieport` driver (#3828 remainder).
//!
//! Linux binds every root / downstream port to `pcieport`
//! (`drivers/pci/pcie/portdrv_pci.c`), which allocates the port's
//! MSI vector(s) and registers the AER (`drivers/pci/pcie/aer.c`)
//! and native hot-plug (`drivers/pci/hotplug/pciehp_core.c`)
//! services on them. NARF had both services —
//! [`crate::pcie_aer::service_root_ports`] and
//! [`crate::hotplug::hotplug_isr`] — but nothing ever wired a
//! vector to them, enabled root-error reporting, or set the Slot
//! Control interrupt enables, so on the Alder Lake census machine
//! (root ports `8086:464d`/`51b0`/`51b1`, TB4 root ports
//! `466e`/`462f`) AER and presence-detect events could not fire.
//!
//! This module is that wiring, scoped to the services whose
//! ISRs exist:
//!
//! - the interrupt of the port, as `pcie_init_service_irqs`
//!   chooses it: one MSI (with a single message every service
//!   signals number 0), else the MSI-X entries that the services
//!   name, else the INTx line, which [`set_intx_request`]'s
//!   function finds. `pcie_pme=nomsi` puts a port with PME on
//!   INTx at once. Linux has a DMI entry for that too, of a
//!   machine with a 32-bit CPU, which NARF does not run on. A
//!   port without any interrupt has no services and keeps its
//!   link setup;
//! - AER: root ports only, `configure_aer_defaults` +
//!   `enable_root_error_reporting` (Linux `aer_enable_rootport`);
//! - hot-plug: ports whose Slot Capabilities report
//!   Hot-Plug Capable, Slot Control `HPIE | PDC` (Linux
//!   `pciehp` enables presence-detect plus, per slot caps,
//!   attention-button / MRL / power-fault (#1847;
//!   `hotplug::slot_control_enable`), which `hotplug_isr`
//!   counts and, for a power fault, answers by cutting slot
//!   power).
//!
//! Around a system sleep, [`suspend_services`], [`resume_noirq_services`] and
//! [`resume_services`] are the callbacks of these services
//! (`pcie_port_device_suspend`, `_resume_noirq`, `_resume`).
//!
//! DPC (#1845): root/downstream ports with a DPC extended
//! capability get `configure_dpc` (Fatal-only trigger, Linux
//! `dpc_enable` default) and `dpc_isr` service on the shared
//! vector (the DPC Capability Interrupt Message Number defaults
//! to vector 0). Recovery routing (#1845): the service drives
//! `do_recovery` over the source function with `reset_link` as
//! the reset arm, and clears TRIGGERED even when no driver
//! registered a callback, so a contained link comes back instead
//! of sitting dead until reboot. Widening the subtree walk past
//! the named source function is the remainder.
//!
//! PME: root ports and Root Complex Event Collectors, if the
//! firmware left it to the system ([`crate::pcie_pme`]).
//!
//! The interrupt takes the errors off the ports, which name one requester at a
//! time, and queues work. All three services call drivers,
//! reset their devices or wait for a link, which no interrupt
//! handler may; Linux threads them too. On an INTx line the handler
//! takes the events out of Slot Status and DPC Status as well, as the
//! line is asserted until they are gone.

extern crate alloc;

use alloc::vec::Vec;
use narf_capabilities::{Cap, Write};
use narf_interrupts::dispatch::{IrqStatus, SyncHandler};
use narf_lib::sync::IrqSafeSpinLock;
use narf_scheduler::workqueue::{work_future, WorkFn, WorkFuture, WorkRef, WorkStruct};

use crate::device::{BusDevice, BusKind};
use crate::driver_match::{MatchKind, PciMatch, ProbeError};
use crate::registry::BusDeviceCap;

/// PCI class 06:04 — PCI-to-PCI bridge (root and switch ports).
pub const BRIDGE_CLASS: u8 = 0x06;
/// Bridge subclass 04.
pub const BRIDGE_SUBCLASS: u8 = 0x04;
/// `PCI_CLASS_SYSTEM_RCEC`: Root Complex Event Collector.
const COLLECTOR_CLASS: u8 = 0x08;
const COLLECTOR_SUBCLASS: u8 = 0x07;

/// Which port services a port gets. Pure decision, fixture-tested.
#[derive(Copy, Clone, Debug, Default, PartialEq, Eq)]
pub struct PortServices {
    /// AER root-error reporting + ISR (root ports with an AER cap).
    pub aer: bool,
    /// Native hot-plug presence-detect interrupt.
    pub hotplug: bool,
    /// Downstream Port Containment trigger + interrupt (#1845).
    pub dpc: bool,
    /// Native power management events.
    pub pme: bool,
}

impl PortServices {
    pub fn any(self) -> bool {
        self.pme || self.beside_pme()
    }
    /// A service that [`port_isr`] looks after.
    const fn beside_pme(self) -> bool {
        self.aer || self.hotplug || self.dpc
    }
}

/// Linux `get_port_device_capability` distilled to the
/// services wired here: AER needs a root port (Root Error
/// registers exist only there / on RC event collectors, and the
/// census ports are root ports) with an AER extended capability;
/// hot-plug needs a root or downstream port whose Slot
/// Capabilities report Hot-Plug Capable (`PCI_EXP_SLTCAP_HPC`).
pub fn plan_services(
    port_type: u8,
    aer_cap_present: bool,
    slot_capabilities: Option<u32>,
    dpc_cap_present: bool,
) -> PortServices {
    use crate::pci_cfg::port_type;
    let aer = port_type == port_type::ROOT_PORT && aer_cap_present;
    let hotplug = matches!(port_type, port_type::ROOT_PORT | port_type::DOWNSTREAM)
        && slot_capabilities
            .map(|c| c & crate::hotplug::slot_cap::HOT_PLUG_CAPABLE != 0)
            .unwrap_or(false);
    // DPC exists only on root and switch downstream ports
    // (PCIe Base 6.0 section 7.9.14); Linux `dpc_probe` binds
    // the same port types.
    let dpc = matches!(port_type, port_type::ROOT_PORT | port_type::DOWNSTREAM) && dpc_cap_present;
    PortServices {
        aer,
        hotplug,
        dpc,
        pme: crate::pcie_pme::has_service(port_type),
    }
}

/// Narrow the hardware plan to what firmware granted through the
/// root's `_OSC` ([`crate::pci_osc`]), as Linux
/// `get_port_device_capability` does with the host bridge's
/// `native_*` flags:
///
/// - AER needs `native_aer` (the AER control bit);
/// - hot-plug needs `native_pcie_hotplug` (the native hot-plug bit);
/// - DPC needs `native_aer` too, on root and downstream ports alike,
///   unless `pcie_ports=dpc-native` (reported here as the DPC bit);
/// - PME needs `native_pme` (the PME bit).
pub fn gate_services(planned: PortServices, control: u32) -> PortServices {
    use crate::pci_osc::control as osc;
    let aer = planned.aer && control & osc::AER != 0;
    let hotplug = planned.hotplug && control & osc::NATIVE_HOTPLUG != 0;
    let dpc = planned.dpc && control & (osc::AER | osc::DPC) != 0;
    PortServices {
        aer,
        hotplug,
        dpc,
        pme: planned.pme && control & osc::PME != 0,
    }
}

/// Slot Control bits this driver sets for a slot with no
/// attention button, MRL sensor or power controller: master
/// hot-plug interrupt enable + presence-detect-changed enable
/// (`PCI_EXP_SLTCTL_HPIE | PCI_EXP_SLTCTL_PDC`). Slots with
/// those sources get their enables too, via
/// `hotplug::slot_control_enable` (#1847).
pub const SLOT_CONTROL_ENABLE: u16 = crate::hotplug::slot_bits::HOT_PLUG_INTERRUPT_ENABLE
    | crate::hotplug::slot_bits::PRESENCE_DETECT_CHANGED;

/// One wired port, for dedupe across `probe_all` re-runs (the
/// hot-plug dispatcher re-runs the walk on Attach; a port must
/// not allocate a second vector or re-enable its sources).
#[derive(Copy, Clone, Debug)]
pub struct WiredPort {
    pub addr: crate::BusAddr,
    /// The vector of the port's interrupt; `None` when firmware kept every
    /// service (`_OSC`) or the port has no interrupt, and it is bound for link
    /// setup only.
    pub vector: Option<u8>,
    pub services: PortServices,
    /// AER cap offset when the AER service is wired, so that the interrupt
    /// can take the port's errors off it.
    pub aer: Option<u16>,
    /// ECAM config base + DPC cap offset when the DPC service is
    /// wired, so `service_ports` can service `dpc_isr` per port.
    pub dpc: Option<(u64, u16)>,
    /// ECAM config base + PCIe cap offset + slot caps for
    /// the slot check after a sleep (#1847); `None` without
    /// hot-plug service.
    pub slot: Option<(u64, u8, crate::hotplug::SlotCaps)>,
    pub device: BusDevice,
}

static WIRED: IrqSafeSpinLock<narf_lib::tcb_arena::TcbVec<WiredPort>> =
    IrqSafeSpinLock::new(narf_lib::tcb_arena::TcbVec::new());

/// Ports that lost at least one service because the root's `_OSC`
/// left it with firmware or `pcie_ports=compat` turned it off.
pub static PORT_SERVICES_WITHHELD_COUNT: core::sync::atomic::AtomicU64 =
    core::sync::atomic::AtomicU64::new(0);

/// Ports wired so far (diagnostic / fixture surface).
pub fn wired_ports() -> Vec<WiredPort> {
    narf_lib::sync::tcb_vec_snapshot_pre_reserved(&WIRED)
}

/// DPC recovery outcomes driven from `service_ports` (#1845), by result.
pub static DPC_RECOVERY_RECOVERED_COUNT: core::sync::atomic::AtomicU64 =
    core::sync::atomic::AtomicU64::new(0);
pub static DPC_RECOVERY_NO_DRIVER_COUNT: core::sync::atomic::AtomicU64 =
    core::sync::atomic::AtomicU64::new(0);
pub static DPC_RECOVERY_FAILED_COUNT: core::sync::atomic::AtomicU64 =
    core::sync::atomic::AtomicU64::new(0);

/// Route one DPC event through `pcie_recovery::do_recovery` with
/// the link-reset callback at `pcie_dpc::reset_link` (Linux
/// `dpc_process_error` → `pcie_do_recovery` with `dpc_reset_link`).
/// The subtree is the source function plus every other
/// callback-registered function downstream of the port (#1845,
/// `pcie_recovery::recovery_subtree`), as on the AER path. A
/// DL-protocol event (`run_recovery == false`)
/// leaves the link down: the device is gone, not contained.
fn drive_dpc_recovery(
    port: &WiredPort,
    cfg_phys: u64,
    dpc_off: u16,
    event: crate::pcie_dpc::DpcEvent,
) {
    use crate::pcie_recovery::{
        do_recovery, PciChannelState, PciErrSeverity, RecoveryOutcome, ResetResult,
    };
    use core::sync::atomic::Ordering;
    if !event.run_recovery {
        return;
    }
    let segment = match port.addr {
        crate::BusAddr::Pcie(addr) => addr.segment,
        crate::BusAddr::Mmio(_) => 0,
    };
    let devices = crate::devices();
    let enumerated: Vec<crate::BusAddr> = devices.iter().map(|d| d.addr).collect();
    let bus_range = devices
        .iter()
        .find(|d| d.addr == port.addr)
        .and_then(|port_dev| {
            crate::pci_cfg::read8(port_dev, 0x19).and_then(|secondary| {
                crate::pci_cfg::read8(port_dev, 0x1a)
                    .filter(|subordinate| secondary != 0 && secondary <= *subordinate)
                    .map(|subordinate| (secondary, subordinate))
            })
        });
    let subtree = crate::pcie_recovery::recovery_subtree(
        crate::pcie_aer::source_id_to_addr(segment, event.source_id),
        segment,
        bus_range,
        &enumerated,
        &crate::pcie_recovery::registered_callback_addrs(),
    );
    let mut reset_done = false;
    let outcome = do_recovery(
        &subtree,
        PciErrSeverity::Fatal,
        PciChannelState::Frozen,
        &mut || {
            // SAFETY: cfg_phys/dpc_off captured at probe from the
            // enumerated ECAM window and the validated cap walk.
            unsafe {
                crate::pcie_dpc::reset_link(cfg_phys, dpc_off);
                // Secondary-bus wait (#1845): resume broadcast
                // must not replay driver config accesses into a
                // link still training. Bounded; expiry resumes
                // anyway.
                if let Some(off) = crate::hotplug::find_pcie_cap_offset(cfg_phys) {
                    let downstream_cfg = subtree.first().and_then(|addr| {
                        devices
                            .iter()
                            .find(|d| d.addr == *addr)
                            .and_then(|d| match d.kind {
                                crate::BusKind::Pcie { cfg_phys, .. } => Some(cfg_phys.raw()),
                                _ => None,
                            })
                    });
                    crate::pcie_dpc::wait_secondary_bus(cfg_phys, off, downstream_cfg);
                }
            };
            reset_done = true;
            ResetResult::Recovered
        },
    );
    // `do_recovery` returns NoDriver before the reset arm when no
    // driver registered a callback. The link is still contained:
    // clear TRIGGERED anyway or it stays dead until reboot, which
    // is the #1845 defect. Linux `dpc_reset_link` runs regardless
    // of driver participation.
    if !reset_done {
        // SAFETY: as above.
        unsafe { crate::pcie_dpc::reset_link(cfg_phys, dpc_off) };
    }
    // Re-arm DPC after recovery (#1845): reset_link clears
    // TRIGGERED, but the trigger/interrupt enables must be
    // re-asserted or the next containment is silent —
    // Linux `dpc_process_error` re-enables via
    // `dpc_enable` on the way out.
    // SAFETY: cfg_phys/dpc_off captured at probe.
    unsafe { crate::pcie_dpc::configure_dpc(cfg_phys, dpc_off) };
    match outcome {
        RecoveryOutcome::Recovered => {
            DPC_RECOVERY_RECOVERED_COUNT.fetch_add(1, Ordering::Relaxed);
        }
        RecoveryOutcome::NoDriver => {
            DPC_RECOVERY_NO_DRIVER_COUNT.fetch_add(1, Ordering::Relaxed);
        }
        RecoveryOutcome::ResetFailed | RecoveryOutcome::Disconnected => {
            DPC_RECOVERY_FAILED_COUNT.fetch_add(1, Ordering::Relaxed);
        }
    }
}

/// Held by [`service_ports`] for a pass, which calls drivers, to probe and
/// remove them and to reset their device. A pass may run on any CPU, and
/// another interrupt may ask for the next one meanwhile. Linux:
/// `pci_lock_rescan_remove`, and the `device_lock` that
/// `report_error_detected` takes.
pub(crate) static PORT_SERVICE_WORK: narf_lib::mutex::Mutex<()> = narf_lib::mutex::Mutex::new(());

/// The threaded half of [`port_isr`]. Linux requests all three services'
/// interrupts with a thread (`aer_isr`, `pciehp_ist`, `dpc_handler`).
static PORT_WORK: WorkStruct = WorkStruct::new(WorkFn::Async(port_work));

/// Passes over the ports made by [`service_ports`].
static PORT_PASSES: core::sync::atomic::AtomicU64 = core::sync::atomic::AtomicU64::new(0);

/// The handler of the messages of every wired port. Nothing has to be cleared
/// here for a message to end: what happened stays latched in the ports until
/// the work reads it. Errors are taken off the ports, since a port names the
/// requester of one only (Linux `aer_irq`).
fn port_isr(_cookie: u64) -> IrqStatus {
    for port in WIRED.lock().iter() {
        if let Some(aer) = port.aer {
            crate::pcie_aer_source::latch(&port.device, aer);
        }
    }
    queue_port_work();
    IrqStatus::Handled
}

/// Have the ports looked at. The work may be pending already; it then sees
/// this event too, since it is no longer pending once it begins to look.
fn queue_port_work() {
    // SAFETY: the work is a static.
    unsafe {
        narf_scheduler::workqueue::queue_work(
            narf_scheduler::workqueue::system_long_wq(),
            &PORT_WORK,
        )
    };
}

fn port_work(_: WorkRef) -> WorkFuture {
    work_future(async {
        let _work = PORT_SERVICE_WORK.lock().await;
        service_ports();
    })
}

/// Look at every port for errors, slot changes and contained links, and deal
/// with them: drivers are called to stop, their device is reset and the link
/// is trained again, which takes milliseconds to seconds. Not for an interrupt
/// handler. The caller holds [`PORT_SERVICE_WORK`].
fn service_ports() {
    crate::pcie_aer::service_root_ports();
    crate::hotplug::hotplug_isr();
    // DPC service (#1845): the shared vector carries every wired
    // port, so poll each DPC-armed port; `dpc_isr` returns None
    // (and touches nothing beyond the status read) when its port
    // did not trigger. Snapshot the wired list first: recovery
    // callbacks must not run under the WIRED lock.
    let ports = WIRED.lock().clone();
    for port in &ports {
        if let Some((cfg_phys, dpc_off)) = port.dpc {
            // SAFETY: cfg_phys/dpc_off captured at probe from the
            // enumerated ECAM window and the validated cap walk.
            if let Some(event) = unsafe { crate::pcie_dpc::dpc_isr(cfg_phys, dpc_off) } {
                drive_dpc_recovery(port, cfg_phys, dpc_off, event);
            }
        }
    }
    PORT_PASSES.fetch_add(1, core::sync::atomic::Ordering::Release);
}

/// The test of `aer_irq`: whether Root Error Status holds an error message.
const fn aer_raised(root_status: u32) -> bool {
    use crate::pcie_aer::root_sts as sts;
    // AER_ERR_STATUS_MASK.
    const ERRORS: u32 = sts::ERR_COR_RECEIVED
        | sts::MULTIPLE_ERR_COR_RECEIVED
        | sts::ERR_FATAL_NONFATAL_RECEIVED
        | sts::MULTIPLE_ERR_FATAL_NONFATAL_RECEIVED;
    root_status != u32::MAX && root_status & ERRORS != 0
}

/// The test of `dpc_irq`: whether DPC Status holds an interrupt.
const fn dpc_raised(status: u16) -> bool {
    status != u16::MAX && status & crate::pcie_dpc::sts::INTERRUPT != 0
}

/// The handler of a port on an INTx line. Other functions may share the line,
/// and it stays asserted until its cause is gone. So each source of this port
/// is looked at and cleared here (`aer_irq`, `pciehp_isr`, `dpc_irq`), and the
/// work does the rest. PME has a handler of its own.
fn port_intx(cookie: u64) -> IrqStatus {
    use crate::pci_cfg as cfg;
    let port = WIRED
        .lock()
        .iter()
        .find(|p| crate::pcie_pme::cookie(p.addr) == cookie)
        .copied();
    let Some(port) = port else {
        return IrqStatus::None;
    };
    let mut status = IrqStatus::None;
    if let Some(pos) = port.aer {
        let reg = u64::from(pos) + crate::pcie_aer::regs::ROOT_ERROR_STATUS as u64;
        if cfg::read32(&port.device, reg).is_some_and(aer_raised) {
            crate::pcie_aer_source::latch(&port.device, pos);
            status = IrqStatus::Handled;
        }
    }
    if port.slot.is_some() && crate::hotplug::take_slot_events(&port.device) {
        status = IrqStatus::Handled;
    }
    if let Some((_, pos)) = port.dpc {
        let reg = u64::from(pos + crate::pcie_dpc::regs::STATUS);
        if cfg::read16(&port.device, reg).is_some_and(dpc_raised) {
            // The trigger stays, for the work to find the port by.
            cfg::write16(&port.device, reg, crate::pcie_dpc::sts::INTERRUPT);
            status = IrqStatus::Handled;
        }
    }
    if status == IrqStatus::Handled {
        queue_port_work();
    }
    status
}

/// Route a port's INTx and run the handler with the cookie on every interrupt
/// of the line. Returns the vector, or `None` if the port has no line.
pub type IntxRequest = fn(&Cap<BusDeviceCap, Write>, &BusDevice, u64, SyncHandler) -> Option<u8>;

static INTX_REQUEST: IrqSafeSpinLock<Option<IntxRequest>> = IrqSafeSpinLock::new(None);

/// Set who knows the routes of the INTx lines, before the ports are probed.
pub fn set_intx_request(request: IntxRequest) {
    *INTX_REQUEST.lock() = Some(request);
}

/// `pcie_pme_setup`: whether `pcie_pme=` keeps ports with PME off MSI.
fn pme_msi_disabled<'a>(values: impl IntoIterator<Item = &'a str>) -> bool {
    values.into_iter().any(|v| v.starts_with("nomsi"))
}

/// `pcie_init_service_irqs`: messages if the port can send them, else INTx.
fn init_service_irqs<T>(
    services: PortServices,
    pme_msi_disabled: bool,
    messages: impl FnOnce() -> Option<T>,
    intx: impl FnOnce() -> Option<T>,
) -> Option<T> {
    if !services.any() {
        return None;
    }
    let found = if services.pme && pme_msi_disabled {
        None
    } else {
        messages()
    };
    found.or_else(intx)
}

/// `pcie_message_numbers`: the MSI-X entry of PME and hot-plug, the one of AER
/// and the one of DPC.
fn message_numbers(
    services: PortServices,
    flags: u16,
    root_status: u32,
    dpc_capability: u16,
) -> [Option<u8>; 3] {
    /// `PCI_EXP_FLAGS_IRQ`.
    const FLAGS_IRQ: u16 = 0x3e00;
    [
        (services.pme || services.hotplug).then_some(((flags & FLAGS_IRQ) >> 9) as u8),
        services
            .aer
            .then(|| crate::pcie_aer::aer_msi_number(root_status)),
        services
            .dpc
            .then_some((dpc_capability & crate::pcie_dpc::cap::IRQ_MASK) as u8),
    ]
}

/// How the interrupts of a port arrive.
#[derive(Debug)]
enum PortIrq {
    /// The message is programmed, and off until [`PortIrq::enable`].
    Msi(crate::msi::MsiConfig, u8),
    /// As before, with the vector of the first service.
    Msix(crate::msix::MsixTable, u8),
    Intx(u8),
}

impl PortIrq {
    const fn vector(&self) -> u8 {
        match self {
            Self::Msi(_, vector) | Self::Msix(_, vector) | Self::Intx(vector) => *vector,
        }
    }

    /// Turn the delivery on, for good: a port keeps its services.
    fn enable(self) {
        match self {
            Self::Msi(msi, _) => {
                // SAFETY: the probe owns the port's configuration space, the
                // handler is installed and the message is programmed.
                let _ = unsafe { crate::msi::enable(&msi) };
            }
            Self::Msix(mut table, _) => {
                // SAFETY: as above.
                let _ = unsafe { table.enable() };
                // Its record lets the PCI core write the table again after D3.
                core::mem::forget(table);
            }
            Self::Intx(_) => {}
        }
    }
}

/// A vector for a message, with the handler of the services beside PME.
fn message_vector(services: PortServices) -> Option<u8> {
    let vector = narf_interrupts::vector::alloc().ok()?;
    if services.beside_pme() {
        // FRAME: the port services are the bus core's own state.
        narf_interrupts::IrqAction {
            name: "pcieport",
            cookie: 0,
            handler: port_isr,
            domain: narf_lib::id::DomainId::FRAME,
        }
        .install(vector);
    }
    Some(vector)
}

fn free_message_vector(vector: u8) {
    let _ = narf_interrupts::remove_handler(vector, "pcieport", 0);
    let _ = narf_interrupts::vector::free(vector);
}

/// `pcie_port_enable_irq_vec`. No affinity is given, so the interrupt core
/// places the vectors.
fn port_messages(
    cap: &Cap<BusDeviceCap, Write>,
    device: &BusDevice,
    port: &WiredPort,
) -> Option<PortIrq> {
    use crate::pci::cmd;
    let irq = port_msi(cap, device, port).or_else(|| port_msix(cap, device, port))?;
    // A message is a write of the port to memory (pci_set_master).
    let _ = crate::pci::set_command(cap, device, cmd::BUS_MASTER);
    Some(irq)
}

fn port_msi(
    cap: &Cap<BusDeviceCap, Write>,
    device: &BusDevice,
    port: &WiredPort,
) -> Option<PortIrq> {
    let mut msi = crate::msi::enable_msi(cap, device, 1).ok()?;
    let vector = message_vector(port.services)?;
    // SAFETY: the probe owns this function's configuration space; the handler is
    // installed before the delivery is enabled.
    if unsafe { crate::msi::activate_msi(&mut msi, vector, None) }.is_err() {
        free_message_vector(vector);
        return None;
    }
    Some(PortIrq::Msi(msi, vector))
}

fn port_msix(
    cap: &Cap<BusDeviceCap, Write>,
    device: &BusDevice,
    port: &WiredPort,
) -> Option<PortIrq> {
    use crate::pci_cfg as cfg;
    let mut table = crate::msix::enable_msix(cap, device).ok()?;
    // The table is in a BAR of the port.
    crate::pci::set_command(cap, device, crate::pci::cmd::MEM_SPACE).ok()?;
    let root_status = port.aer.and_then(|pos| {
        let reg = u64::from(pos) + crate::pcie_aer::regs::ROOT_ERROR_STATUS as u64;
        cfg::read32(device, reg)
    });
    let dpc_capability = port.dpc.and_then(|(_, pos)| {
        let reg = pos + crate::pcie_dpc::regs::CAPABILITY;
        cfg::read16(device, reg.into())
    });
    let numbers = message_numbers(
        port.services,
        cfg::pcie_read16(device, cfg::exp::FLAGS)?,
        root_status.unwrap_or(0),
        dpc_capability.unwrap_or(0),
    );
    let mut vectors: Vec<(u8, u8)> = Vec::new();
    for number in numbers.into_iter().flatten() {
        if vectors.iter().any(|&(n, _)| n == number) {
            continue;
        }
        let vector = message_vector(port.services);
        if let Some(vector) = vector {
            vectors.push((number, vector));
        }
        let written = match vector {
            // SAFETY: the probe owns the port, and nothing else uses its table.
            Some(v) => unsafe { table.activate_vector(number.into(), v, None) }.is_ok(),
            None => false,
        };
        if !written {
            for (_, vector) in vectors {
                free_message_vector(vector);
            }
            return None;
        }
    }
    let &(_, first) = vectors.first()?;
    Some(PortIrq::Msix(table, first))
}

/// The port's INTx line. Its handler runs from here on.
fn port_line(cap: &Cap<BusDeviceCap, Write>, device: &BusDevice) -> Option<PortIrq> {
    let request = (*INTX_REQUEST.lock())?;
    let cookie = crate::pcie_pme::cookie(device.addr);
    request(cap, device, cookie, port_intx).map(PortIrq::Intx)
}

/// Probe entry — class 06:04:00 match; declines everything that
/// is not a root/downstream port with a wireable service, so
/// exact-match bridge drivers keep priority and non-PCIe bridges
/// stay unbound exactly as before.
pub fn probe(device: BusDevice, cap: Cap<BusDeviceCap, Write>) -> Result<(), ProbeError> {
    if WIRED.lock().iter().any(|w| w.addr == device.addr) {
        return Ok(());
    }
    let cfg_phys = match device.kind {
        BusKind::Pcie { cfg_phys, .. } => cfg_phys.raw(),
        _ => return Err(ProbeError::NotForThisDriver),
    };
    let Some(port_type) = crate::pci_cfg::pcie_type(&device) else {
        return Err(ProbeError::NotForThisDriver);
    };
    // SAFETY: cfg_phys is the enumerated ECAM window; bounded walks.
    let aer_off = unsafe { crate::pcie_aer::find_aer_cap_offset(cfg_phys) };
    // SAFETY: as above.
    let pcie_off = unsafe { crate::hotplug::find_pcie_cap_offset(cfg_phys) };
    let slot_caps = pcie_off.map(|off| {
        // SAFETY: cap offset just validated by the walker.
        unsafe { crate::hotplug::read_slot_capabilities(cfg_phys, off) }
    });
    // SAFETY: as above.
    let dpc_off = unsafe { crate::pcie_dpc::find_dpc_cap_offset(cfg_phys) };
    let planned = plan_services(port_type, aer_off.is_some(), slot_caps, dpc_off.is_some());
    if !planned.any() {
        return Err(ProbeError::NotForThisDriver);
    }
    // `_OSC` (Linux `negotiate_os_control` → `get_port_device_capability`):
    // only the services the root's firmware handed over. A port whose
    // firmware kept them all still binds, so the link retrain, ASPM and
    // LTR setup below keep running as before (Linux does those in the
    // PCI core, independent of the port services); it just gets no
    // vector.
    let mut services = gate_services(planned, crate::pci_osc::native_control(device.addr));
    if services != planned {
        PORT_SERVICES_WITHHELD_COUNT.fetch_add(1, core::sync::atomic::Ordering::Relaxed);
    }

    if services.pme {
        crate::pcie_pme::quiet(&device);
    }

    let mut port = WiredPort {
        addr: device.addr,
        vector: None,
        services,
        aer: aer_off.filter(|_| services.aer),
        dpc: dpc_off.filter(|_| services.dpc).map(|off| (cfg_phys, off)),
        slot: match (pcie_off, slot_caps) {
            (Some(off), Some(caps)) if services.hotplug => {
                Some((cfg_phys, off, crate::hotplug::SlotCaps::decode(caps)))
            }
            _ => None,
        },
        device,
    };
    // The handler of a line looks the port up here, and may run as soon as the
    // line is requested.
    WIRED.lock().push(port);
    let irq = init_service_irqs(
        services,
        pme_msi_disabled(narf_boot::args().values("pcie_pme")),
        || port_messages(&cap, &device, &port),
        || port_line(&cap, &device),
    );
    if irq.is_none() {
        services = PortServices::default();
        port.services = services;
        port.aer = None;
        port.dpc = None;
        port.slot = None;
    }
    port.vector = irq.as_ref().map(PortIrq::vector);
    if let Some(wired) = WIRED.lock().iter_mut().find(|w| w.addr == device.addr) {
        *wired = port;
    }

    // Clear stale latched status, then enable the sources, then
    // the delivery of messages last — no event can fire into a
    // half-wired port.
    if services.aer {
        if let Some(off) = aer_off {
            // SAFETY: AER cap offset validated above; ECAM window.
            unsafe {
                crate::pcie_aer::configure_aer_defaults(cfg_phys, off);
                let _ = crate::pcie_aer::read_and_clear_root_error_status(cfg_phys, off);
                crate::pcie_aer::enable_root_error_reporting(cfg_phys, off);
            }
        }
    }
    if services.hotplug {
        if let Some(off) = pcie_off {
            // SAFETY: PCIe cap offset validated above; ECAM window.
            unsafe {
                let _ = crate::hotplug::read_and_clear_slot_status(cfg_phys, off);
                let enable = slot_caps
                    .map(|caps| {
                        crate::hotplug::slot_control_enable(&crate::hotplug::SlotCaps::decode(caps))
                    })
                    .unwrap_or(SLOT_CONTROL_ENABLE);
                crate::hotplug::enable_slot_irqs(cfg_phys, off, enable);
            }
        }
    }
    if services.dpc {
        if let Some(off) = dpc_off {
            // SAFETY: DPC cap offset validated above; ECAM window.
            // Fatal-only trigger + interrupt enable (Linux
            // `dpc_enable`); the Interrupt Message Number field
            // defaults to vector 0, our shared vector.
            unsafe { crate::pcie_dpc::configure_dpc(cfg_phys, off) };
        }
    }
    // Boot slot scan (#1847): an occupied slot firmware left
    // unpowered gets power + Attach (rescan binds it) now that
    // the slot interrupt is armed.
    if services.hotplug {
        if let (Some(off), Some(caps)) = (pcie_off, slot_caps) {
            // SAFETY: PCIe cap offset validated above; ECAM window.
            unsafe {
                crate::hotplug::boot_scan_slot(
                    cfg_phys,
                    off,
                    &crate::hotplug::SlotCaps::decode(caps),
                    device.addr,
                    device.id,
                );
            }
        }
    }
    if let Some(irq) = irq {
        let vector = irq.vector();
        irq.enable();
        if services.pme {
            crate::pcie_pme::probe(&cap, &device, vector);
        }
    }

    // Link downgrade detection + one retrain (#1846): record
    // ports training below capability, then give the link a
    // single retrain before any downstream driver binds — a
    // marginal first training often recovers, and a second
    // failure is a property of the link (`retrain_worthwhile`).
    if let Some(down) = crate::pci_link::link_downgrade(&device) {
        if down.any() {
            crate::pci_link::LINK_DOWNGRADE_COUNT
                .fetch_add(1, core::sync::atomic::Ordering::Relaxed);
            if crate::pci_link::retrain_worthwhile(down, 0) {
                // Steer first (#1846): a speed-downgraded link
                // whose Target Link Speed firmware left low
                // retrains to the same downgrade. Program the
                // maximum supported speed into LNKCTL2 so the
                // one retrain below trains toward it. Width-only
                // downgrades have no speed target to steer.
                if down.speed {
                    let _ = crate::pci_link::steer_to_max_speed(&device);
                }
                if let Some(off) = pcie_off {
                    crate::pci_link::LINK_RETRAIN_COUNT
                        .fetch_add(1, core::sync::atomic::Ordering::Relaxed);
                    // ECAM is not identity-mapped; resolve the
                    // mapped window as `service_root_ports` does.
                    let cfg_va = crate::ecam::va_for(narf_memory::PhysAddr::new(cfg_phys))
                        .unwrap_or(cfg_phys);
                    // SAFETY: cfg_va is the mapped ECAM window for
                    // this port; `off` from the validated cap walk.
                    let up = unsafe {
                        crate::pcie_aer::retrain_link_live(
                            cfg_va,
                            u16::from(off),
                            &mut || core::hint::spin_loop(),
                            10_000,
                        )
                    };
                    if up && crate::pci_link::link_downgrade(&device).is_some_and(|d| !d.any()) {
                        crate::pci_link::LINK_RETRAIN_RECOVERED_COUNT
                            .fetch_add(1, core::sync::atomic::Ordering::Relaxed);
                    }
                }
            }
        }
    }
    // Platform ASPM policy (#1849): program every link below this
    // port from the policy in force, before downstream drivers
    // bind — Linux `pcie_aspm_init_link_state` runs at device
    // configuration for the same reason. `Default` (the boot
    // policy) touches nothing. Only functions on the secondary
    // bus are this port's links; deeper functions belong to the
    // switch ports above them, whose own probes program them.
    // Link power (#1848): then offer CLKREQ# + L1 substates to
    // every link below this port. Both decisions gate on ASPM L1
    // being programmed, so this touches nothing until the
    // platform ASPM policy enables L1; the programmers existed
    // with no probe-time caller, so clock power management and
    // the L1 substates could never turn on.
    if let Some((secondary, _)) = crate::pci::bridge_bus_range(&device) {
        let endpoints: Vec<BusDevice> = crate::pci_cfg::subordinates(&device)
            .into_iter()
            .filter(|d| matches!(d.addr, crate::BusAddr::Pcie(a) if a.bus == secondary))
            .collect();
        // `_OSC`: a root whose negotiation failed keeps the ASPM
        // configuration firmware left (Linux `no_aspm`), and LTR needs
        // the root's LTR grant (Linux `native_ltr`).
        if crate::pci_osc::aspm_allowed(device.addr) {
            crate::pci_express::apply_aspm_policy_downstream(&cap, &device, &endpoints);
            crate::pci_express::apply_link_power_downstream(&cap, &device, &endpoints);
        }
        // LTR (#1848): enable the mechanism on downstream
        // endpoints preserving firmware latency words;
        // program_ltr had no probe-time caller, so LTR
        // never turned on.
        if crate::pci_osc::native_control(device.addr) & crate::pci_osc::control::LTR != 0 {
            crate::pci_express::enable_ltr_downstream(&cap, &endpoints);
        }
    }
    Ok(())
}

/// What the sleep callbacks remember of a hot-plug port.
#[derive(Copy, Clone, Debug)]
struct SleepingSlot {
    addr: crate::BusAddr,
    /// `ctrl->dsn`: the serial number of the card.
    serial: Option<u64>,
    /// `pciehp_device_replaced`, found on the way up.
    replaced: bool,
}

static SLEEPING_SLOTS: IrqSafeSpinLock<narf_lib::tcb_arena::TcbVec<SleepingSlot>> =
    IrqSafeSpinLock::new(narf_lib::tcb_arena::TcbVec::new());

/// `PCI_EXT_CAP_ID_ERR`, `PCI_EXT_CAP_ID_DSN`.
const EXT_CAP_AER: u16 = 0x01;
const EXT_CAP_DSN: u16 = 0x03;
/// `SYSTEM_ERROR_INTR_ON_MESG_MASK`: the Root Control error bits.
const RTCTL_SERR: u16 = 0x0007;
/// `PCI_EXP_LNKSTA_DLLLA`.
const LNKSTA_DLL_ACTIVE: u16 = 0x2000;

fn wired(addr: crate::BusAddr) -> Option<(WiredPort, BusDevice)> {
    let port = WIRED.lock().iter().find(|w| w.addr == addr).copied()?;
    let device = crate::devices().into_iter().find(|d| d.addr == addr)?;
    Some((port, device))
}

/// Function 0 of the card below `port`, or any other function of it.
fn card(port: &BusDevice) -> Option<BusDevice> {
    let segment = crate::pci_cfg::pcie_addr(port)?.segment;
    let (secondary, _) = crate::pci::bridge_bus_range(port)?;
    crate::devices()
        .into_iter()
        .filter(|d| {
            crate::pci_cfg::pcie_addr(d).is_some_and(|a| a.segment == segment && a.bus == secondary)
        })
        .min_by_key(|d| crate::pci_cfg::pcie_addr(d).map(|a| (a.device, a.function)))
}

/// `pci_get_dsn`.
fn serial_number(device: &BusDevice) -> Option<u64> {
    let pos = crate::pci_cfg::find_ext_cap(device, EXT_CAP_DSN)?;
    let low = crate::pci_cfg::read32(device, pos + 4)?;
    let high = crate::pci_cfg::read32(device, pos + 8)?;
    Some(u64::from(high) << 32 | u64::from(low))
}

/// Whether `card` still answers as the function that was enumerated.
fn same_card(card: &BusDevice, serial: Option<u64>) -> bool {
    let id = card.id;
    let word = |reg| crate::pci_cfg::read32(card, reg).unwrap_or(u32::MAX);
    let endpoint = crate::pci_cfg::read8(card, 0x0e).is_some_and(|h| h & 0x7f == 0);
    word(0x00) == u32::from(id.vendor) | u32::from(id.device) << 16
        && word(0x08) >> 8 == id.class
        && (!endpoint
            || word(0x2c) == u32::from(id.subsystem_vendor) | u32::from(id.subsystem_id) << 16)
        && serial_number(card) == serial
}

/// `aer_disable_rootport`, `dpc_disable`, `pcie_pme_suspend` and
/// `pciehp_suspend`: `pcie_port_device_suspend` for the port at `addr`. Nothing
/// for a port without a service here.
///
/// The slot interrupt goes off only where the system owns PME, as in Linux:
/// elsewhere firmware expects it on.
pub fn suspend_services(addr: crate::BusAddr) {
    use crate::pci_cfg as cfg;
    let Some((port, device)) = wired(addr) else {
        return;
    };
    if port.services.aer {
        if let Some(pos) = cfg::find_ext_cap(&device, EXT_CAP_AER) {
            let command = pos + crate::pcie_aer::regs::ROOT_ERROR_COMMAND as u64;
            let status = pos + crate::pcie_aer::regs::ROOT_ERROR_STATUS as u64;
            if let Some(value) = cfg::read32(&device, command) {
                cfg::write32(&device, command, value & !0x7);
            }
            if let Some(value) = cfg::read32(&device, status) {
                cfg::write32(&device, status, value);
            }
        }
    }
    if let Some((_, pos)) = port.dpc {
        use crate::pcie_dpc::{ctrl, regs};
        let control = u64::from(pos) + regs::CONTROL as u64;
        if let Some(value) = cfg::read16(&device, control) {
            cfg::write16(&device, control, value & !(ctrl::EN_FATAL | ctrl::INT_EN));
        }
    }
    if port.services.pme {
        crate::pcie_pme::suspend(addr);
    }
    if port.slot.is_some() {
        let serial = card(&device).as_ref().and_then(serial_number);
        let mut slots = SLEEPING_SLOTS.lock();
        slots.retain(|s| s.addr != addr);
        slots.push(SleepingSlot {
            addr,
            serial,
            replaced: false,
        });
        drop(slots);
        if crate::pci_osc::native_control(addr) & crate::pci_osc::control::PME != 0 {
            use crate::hotplug::slot_bits;
            let off =
                slot_bits::HOT_PLUG_INTERRUPT_ENABLE | slot_bits::DATA_LINK_STATE_CHANGED_ENABLE;
            if let Some(value) = cfg::pcie_read16(&device, cfg::exp::SLTCTL) {
                cfg::pcie_write16(&device, cfg::exp::SLTCTL, value & !off);
            }
        }
    }
}

/// `pciehp_resume_noirq`: forget the slot events that the resume itself made,
/// and see whether another card is in an occupied slot. `false` means that the
/// functions below the port must not be used any more.
pub fn resume_noirq_services(addr: crate::BusAddr) -> bool {
    let Some((port, device)) = wired(addr) else {
        return true;
    };
    let Some((cfg_phys, off, _)) = port.slot else {
        return true;
    };
    let Some(card) = card(&device) else {
        return true;
    };
    // SAFETY: cfg_phys/off captured at probe from the enumerated ECAM window
    // and the cap walk.
    let _ = unsafe { crate::hotplug::read_and_clear_slot_status(cfg_phys, off) };
    let mut slots = SLEEPING_SLOTS.lock();
    let Some(slot) = slots.iter_mut().find(|s| s.addr == addr) else {
        return true;
    };
    slot.replaced = !same_card(&card, slot.serial);
    !slot.replaced
}

/// `aer_resume`, `dpc_resume`, `pcie_pme_resume` and `pciehp_resume`:
/// `pcie_port_device_resume` for the port at `addr`.
pub fn resume_services(addr: crate::BusAddr) {
    use crate::pci_cfg as cfg;
    let Some((port, device)) = wired(addr) else {
        return;
    };
    if port.services.aer {
        if let Some(pos) = cfg::find_ext_cap(&device, EXT_CAP_AER) {
            // aer_enable_rootport: old errors away before the interrupt.
            if let Some(status) = cfg::pcie_read16(&device, cfg::exp::DEVSTA) {
                cfg::pcie_write16(&device, cfg::exp::DEVSTA, status);
            }
            if let Some(control) = cfg::pcie_read16(&device, cfg::exp::RTCTL) {
                cfg::pcie_write16(&device, cfg::exp::RTCTL, control & !RTCTL_SERR);
            }
            for reg in [
                crate::pcie_aer::regs::ROOT_ERROR_STATUS,
                crate::pcie_aer::regs::CORRECTABLE_ERROR_STATUS,
                crate::pcie_aer::regs::UNCORRECTABLE_ERROR_STATUS,
            ] {
                if let Some(status) = cfg::read32(&device, pos + reg as u64) {
                    cfg::write32(&device, pos + reg as u64, status);
                }
            }
            let command = pos + crate::pcie_aer::regs::ROOT_ERROR_COMMAND as u64;
            if let Some(value) = cfg::read32(&device, command) {
                cfg::write32(&device, command, value | 0x7);
            }
        }
    }
    if let Some((cfg_phys, off)) = port.dpc {
        // SAFETY: cfg_phys/off captured at probe from the enumerated ECAM
        // window and the validated cap walk.
        unsafe { crate::pcie_dpc::configure_dpc(cfg_phys, off) };
    }
    if port.services.pme {
        crate::pcie_pme::resume(addr);
    }
    if let Some((cfg_phys, off, caps)) = port.slot {
        // SAFETY: as above.
        unsafe {
            crate::hotplug::enable_slot_irqs(
                cfg_phys,
                off,
                crate::hotplug::slot_control_enable(&caps),
            );
        }
        check_presence(port, &device);
    }
}

/// What a slot needs after a sleep.
#[derive(Copy, Clone, Debug, PartialEq, Eq)]
enum SlotChange {
    None,
    Insert,
    Remove,
    Replace,
}

/// `pciehp_check_presence`, with the replaced card of `pciehp_resume_noirq`.
const fn slot_change(occupied: bool, enumerated: bool, replaced: bool) -> SlotChange {
    match (occupied, enumerated) {
        (true, false) => SlotChange::Insert,
        (false, true) => SlotChange::Remove,
        (true, true) if replaced => SlotChange::Replace,
        _ => SlotChange::None,
    }
}

/// Bring up a slot that was filled in the sleep and bring down one that was
/// emptied. A task does the work: it probes and removes drivers.
fn check_presence(port: WiredPort, device: &BusDevice) {
    use crate::pci_cfg as cfg;
    let Some((cfg_phys, off, caps)) = port.slot else {
        return;
    };
    // `pciehp_card_present_or_link_active`.
    let present = cfg::pcie_read16(device, cfg::exp::SLTSTA)
        .is_some_and(|s| s & crate::hotplug::SLOT_STATUS_PRESENCE_DETECT_STATE != 0);
    let linked = cfg::pcie_read16(device, cfg::exp::LNKSTA)
        .is_some_and(|s| s != u16::MAX && s & LNKSTA_DLL_ACTIVE != 0);
    let replaced = SLEEPING_SLOTS
        .lock()
        .iter()
        .any(|s| s.addr == port.addr && s.replaced);
    let change = slot_change(present || linked, card(device).is_some(), replaced);
    if change == SlotChange::None {
        return;
    }
    narf_scheduler::spawn(async move {
        let _work = PORT_SERVICE_WORK.lock().await;
        let policy = crate::hotplug::SlotPolicy::from_caps(cfg_phys, off, &caps);
        // SAFETY: cfg_phys/off captured at probe from the enumerated ECAM
        // window and the cap walk.
        unsafe {
            if matches!(change, SlotChange::Remove | SlotChange::Replace) {
                policy.on_remove(port.addr);
            }
            if matches!(change, SlotChange::Insert | SlotChange::Replace) {
                policy.on_insert(port.addr, port.device.id);
            }
        }
    });
}

/// Register the class match. Exact-match drivers still win by
/// specificity; this is the `pcieport` backstop for root and
/// downstream ports nobody else claims.
pub fn register_pci_driver() {
    // `pcie_ports=` applies on every platform, not only where ACPI
    // negotiated `_OSC`.
    crate::pci_osc::apply_cmdline_override();
    for (class, subclass) in [
        (BRIDGE_CLASS, BRIDGE_SUBCLASS),
        (COLLECTOR_CLASS, COLLECTOR_SUBCLASS),
    ] {
        crate::driver_match::register(PciMatch {
            name: "pcieport",
            kind: MatchKind::ClassFull {
                class,
                subclass,
                prog_if: 0,
            },
            probe,
        });
    }
}

#[cfg(any(test, feature = "kernel-test"))]
mod tests {
    use narf_kernel_test::{kernel_test_in, TestResult};

    use super::*;
    use crate::pci_cfg::port_type;

    fn smoke_pcie_port_service_plan() -> TestResult {
        // Census root port (464d/51b0/51b1 shape): AER cap present,
        // hot-plug-capable slot -> both services.
        let both = plan_services(
            port_type::ROOT_PORT,
            true,
            Some(crate::hotplug::slot_cap::HOT_PLUG_CAPABLE),
            true,
        );
        if !both.aer || !both.hotplug || !both.dpc {
            return TestResult::Fail("root port with AER+HP+DPC must get all services");
        }
        // Root port without a slot: AER only.
        let aer_only = plan_services(port_type::ROOT_PORT, true, None, false);
        if !aer_only.aer || aer_only.hotplug {
            return TestResult::Fail("slotless root port must get AER only");
        }
        // Downstream switch port: hot-plug only, never AER root
        // reporting (no Root Error registers downstream).
        let hp_only = plan_services(
            port_type::DOWNSTREAM,
            true,
            Some(crate::hotplug::slot_cap::HOT_PLUG_CAPABLE),
            true,
        );
        if hp_only.aer || !hp_only.hotplug || !hp_only.dpc {
            return TestResult::Fail("downstream port must get hot-plug + DPC, never AER");
        }
        // DPC alone is a wireable service (root port, no AER cap,
        // no slot): the port must not decline.
        let dpc_only = plan_services(port_type::ROOT_PORT, false, None, true);
        if dpc_only.aer || dpc_only.hotplug || !dpc_only.dpc || !dpc_only.any() {
            return TestResult::Fail("DPC-only root port must get DPC service");
        }
        // Endpoint / upstream / legacy bridge: nothing, even with
        // caps present — declined, stays unbound as before.
        for ty in [
            port_type::ENDPOINT,
            port_type::UPSTREAM,
            port_type::PCI_BRIDGE,
            port_type::RC_END,
        ] {
            let none = plan_services(
                ty,
                true,
                Some(crate::hotplug::slot_cap::HOT_PLUG_CAPABLE),
                true,
            );
            if none.any() {
                return TestResult::Fail("non-port type must get no port services");
            }
        }
        // Slot present but not hot-plug capable, no AER cap: PME alone.
        let pme_only = plan_services(port_type::ROOT_PORT, false, Some(0), false);
        if !pme_only.pme || pme_only.beside_pme() {
            return TestResult::Fail("root port with no AER and no HP slot must get PME alone");
        }
        // An event collector signals PME for its integrated endpoints.
        if !plan_services(port_type::RC_EC, false, None, false).pme || hp_only.pme {
            return TestResult::Fail("PME belongs to root ports and event collectors");
        }
        // Slot Control enable is exactly HPIE|PDC (bits 5 and 3).
        if SLOT_CONTROL_ENABLE != 0x0028 {
            return TestResult::Fail("slot control enable drifted from HPIE|PDC");
        }
        TestResult::Pass
    }
    kernel_test_in!("bus/pcie_port", smoke_pcie_port_service_plan);

    /// A slot after a sleep: `pciehp_check_presence`.
    fn smoke_pcie_port_slot_after_sleep() -> TestResult {
        for (occupied, enumerated, replaced, want) in [
            (true, true, false, SlotChange::None),
            (false, false, false, SlotChange::None),
            (true, false, false, SlotChange::Insert),
            (false, true, false, SlotChange::Remove),
            (false, true, true, SlotChange::Remove),
            (true, true, true, SlotChange::Replace),
        ] {
            if slot_change(occupied, enumerated, replaced) != want {
                return TestResult::Fail("the slot state after a sleep was misread");
            }
        }
        TestResult::Pass
    }
    kernel_test_in!("bus/pcie_port", smoke_pcie_port_slot_after_sleep);

    fn smoke_pcie_port_osc_gate() -> TestResult {
        use crate::pci_osc::control as osc;
        let all = PortServices {
            aer: true,
            hotplug: true,
            dpc: true,
            pme: true,
        };
        // No negotiation or pcie_ports=native: nothing withheld.
        if gate_services(all, osc::ALL) != all {
            return TestResult::Fail("a full grant must keep every service");
        }
        // Firmware grants hot-plug, PME, AER and PCIe Capability control
        // (no DPC bit: NARF doesn't request it).
        let granted = gate_services(
            all,
            osc::NATIVE_HOTPLUG | osc::PME | osc::AER | osc::PCIE_CAPABILITY,
        );
        if granted != all {
            return TestResult::Fail("DPC must follow the root's AER grant");
        }
        // Firmware keeps AER: DPC goes with it, hot-plug stays.
        let no_aer = gate_services(all, osc::NATIVE_HOTPLUG | osc::PCIE_CAPABILITY);
        if no_aer.pme {
            return TestResult::Fail("PME without the PME grant");
        }
        if no_aer.aer || no_aer.dpc || !no_aer.hotplug {
            return TestResult::Fail("refused AER must drop AER and DPC, keep hot-plug");
        }
        // Firmware keeps hot-plug (QEMU q35 with ACPI PCI hot-plug).
        let no_hp = gate_services(all, osc::AER | osc::PCIE_CAPABILITY);
        if !no_hp.aer || no_hp.hotplug || !no_hp.dpc {
            return TestResult::Fail("refused hot-plug must drop only hot-plug");
        }
        // Refusal, error or no _OSC: zero mask, nothing native.
        if gate_services(all, 0).any() {
            return TestResult::Fail("a zero grant must withhold every service");
        }
        // A downstream switch port has no AER service, but its DPC
        // still follows the root's AER grant (Linux `native_aer`).
        let downstream = PortServices {
            aer: false,
            hotplug: true,
            dpc: true,
            pme: false,
        };
        if !gate_services(downstream, osc::AER).dpc {
            return TestResult::Fail("downstream DPC must follow the root's AER grant");
        }
        if gate_services(downstream, osc::NATIVE_HOTPLUG).dpc {
            return TestResult::Fail("downstream DPC without AER control must stay off");
        }
        // pcie_ports=dpc-native: DPC without AER control.
        if !gate_services(downstream, osc::DPC).dpc {
            return TestResult::Fail("dpc-native must allow DPC without AER control");
        }
        TestResult::Pass
    }
    kernel_test_in!("bus/pcie_port", smoke_pcie_port_osc_gate);

    /// `pcie_init_service_irqs`.
    fn smoke_pcie_port_interrupt_choice() -> TestResult {
        let none = PortServices::default();
        let aer = PortServices { aer: true, ..none };
        let pme = PortServices { pme: true, ..none };
        let choose = |services, nomsi, messages: Option<u8>, line: Option<u8>| {
            init_service_irqs(services, nomsi, || messages, || line)
        };
        if choose(aer, false, Some(1), Some(2)) != Some(1) {
            return TestResult::Fail("a port that has MSI uses it");
        }
        if choose(aer, false, None, Some(2)) != Some(2) {
            return TestResult::Fail("a port without MSI uses INTx");
        }
        if choose(pme, true, Some(1), Some(2)) != Some(2)
            || choose(aer, true, Some(1), Some(2)) != Some(1)
        {
            return TestResult::Fail("pcie_pme=nomsi is for the ports with PME");
        }
        if choose(pme, true, Some(1), None).is_some()
            || choose(none, false, Some(1), None).is_some()
        {
            return TestResult::Fail("an interrupt where there is none, or no service");
        }
        if !pme_msi_disabled(["nomsi"]) || pme_msi_disabled(["force"]) || pme_msi_disabled([]) {
            return TestResult::Fail("pcie_pme= was misread");
        }
        TestResult::Pass
    }
    kernel_test_in!("bus/pcie_port", smoke_pcie_port_interrupt_choice);

    /// `pcie_message_numbers`, and what an INTx handler answers for.
    fn smoke_pcie_port_interrupt_sources() -> TestResult {
        let all = PortServices {
            aer: true,
            hotplug: true,
            dpc: true,
            pme: true,
        };
        // Interrupt Message Numbers 3, 5 and 7, among other bits.
        let numbers = |services| message_numbers(services, 3 << 9 | 0x42, 5 << 27 | 1, 0x20 | 7);
        if numbers(all) != [Some(3), Some(5), Some(7)] {
            return TestResult::Fail("the Interrupt Message Numbers were misread");
        }
        let dpc = PortServices {
            dpc: true,
            ..PortServices::default()
        };
        if numbers(dpc) != [None, None, Some(7)] {
            return TestResult::Fail("a message for a service that the port lacks");
        }
        if !aer_raised(0x1) || !aer_raised(0x8) || aer_raised(5 << 27 | 0x70) || aer_raised(!0) {
            return TestResult::Fail("Root Error Status was misread");
        }
        if !dpc_raised(0x9) || dpc_raised(0x1) || dpc_raised(!0) {
            return TestResult::Fail("DPC Status was misread");
        }
        TestResult::Pass
    }
    kernel_test_in!("bus/pcie_port", smoke_pcie_port_interrupt_sources);

    /// A port's interrupt leaves errors, slots and contained links to a worker:
    /// recovery calls drivers and waits for links. A contained link used to be
    /// recovered in the interrupt itself, and so was an error with the queue
    /// full.
    fn smoke_pcie_port_interrupt_only_queues() -> TestResult {
        use super::{port_isr, PORT_PASSES, PORT_SERVICE_WORK};
        use core::sync::atomic::Ordering;
        // No pass can run meanwhile, on this CPU or another.
        let Some(hold) = PORT_SERVICE_WORK.try_lock() else {
            return TestResult::Skip("a pass is running");
        };
        let before = PORT_PASSES.load(Ordering::Acquire);
        let _ = port_isr(0);
        let in_interrupt = PORT_PASSES.load(Ordering::Acquire) != before;
        drop(hold);
        let end = narf_time::monotonic_ns() + 1_000_000_000;
        while PORT_PASSES.load(Ordering::Acquire) == before && narf_time::monotonic_ns() < end {
            let _ = narf_scheduler::poll_one_round();
            core::hint::spin_loop();
        }
        if in_interrupt {
            return TestResult::Fail("the interrupt handler serviced the ports itself");
        }
        if PORT_PASSES.load(Ordering::Acquire) == before {
            return TestResult::Fail("nobody serviced the ports after the interrupt");
        }
        TestResult::Pass
    }
    kernel_test_in!("bus/pcie_port", smoke_pcie_port_interrupt_only_queues);
}
