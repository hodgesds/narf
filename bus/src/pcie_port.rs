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
//! - one MSI vector per port (Linux may allocate one per service;
//!   the AER Root Error Status MSI-number field and the slot
//!   interrupt both default to vector 0, so one shared vector is
//!   the Linux single-vector configuration, `pcie_portdrv` with
//!   `PCIE_PORT_SERVICE_*` on one IRQ);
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
//! The interrupt takes the errors off the ports, which name one requester at a
//! time, and queues work. All three services call drivers,
//! reset their devices or wait for a link, which no interrupt
//! handler may; Linux threads them too.
//!
//! Not wired, deliberately: PME port service (no platform wake
//! route yet, #1851), and INTx fallback for ports without MSI
//! (declined when a service needs the vector).

extern crate alloc;

use alloc::vec::Vec;
use narf_capabilities::{Cap, Write};
use narf_lib::sync::IrqSafeSpinLock;
use narf_scheduler::workqueue::{work_future, WorkFn, WorkFuture, WorkRef, WorkStruct};

use crate::device::{BusDevice, BusKind};
use crate::driver_match::{MatchKind, PciMatch, ProbeError};
use crate::registry::BusDeviceCap;

/// PCI class 06:04 — PCI-to-PCI bridge (root and switch ports).
pub const BRIDGE_CLASS: u8 = 0x06;
/// Bridge subclass 04.
pub const BRIDGE_SUBCLASS: u8 = 0x04;

/// Which port services a port gets. Pure decision, fixture-tested.
#[derive(Copy, Clone, Debug, Default, PartialEq, Eq)]
pub struct PortServices {
    /// AER root-error reporting + ISR (root ports with an AER cap).
    pub aer: bool,
    /// Native hot-plug presence-detect interrupt.
    pub hotplug: bool,
    /// Downstream Port Containment trigger + interrupt (#1845).
    pub dpc: bool,
}

impl PortServices {
    pub fn any(self) -> bool {
        self.aer || self.hotplug || self.dpc
    }
}

/// Linux `get_port_device_capability` distilled to the two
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
    PortServices { aer, hotplug, dpc }
}

/// Narrow the hardware plan to what firmware granted through the
/// root's `_OSC` ([`crate::pci_osc`]), as Linux
/// `get_port_device_capability` does with the host bridge's
/// `native_*` flags:
///
/// - AER needs `native_aer` (the AER control bit);
/// - hot-plug needs `native_pcie_hotplug` (the native hot-plug bit);
/// - DPC needs `native_aer` too, on root and downstream ports alike,
///   unless `pcie_ports=dpc-native` (reported here as the DPC bit).
pub fn gate_services(planned: PortServices, control: u32) -> PortServices {
    use crate::pci_osc::control as osc;
    let aer = planned.aer && control & osc::AER != 0;
    let hotplug = planned.hotplug && control & osc::NATIVE_HOTPLUG != 0;
    let dpc = planned.dpc && control & (osc::AER | osc::DPC) != 0;
    PortServices { aer, hotplug, dpc }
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
    /// The port's MSI vector; `None` when firmware kept every service
    /// (`_OSC`) and the port is bound for link setup only.
    pub vector: Option<u8>,
    pub services: PortServices,
    /// ECAM config base + DPC cap offset when the DPC service is
    /// wired, so `service_ports` can service `dpc_isr` per port.
    pub dpc: Option<(u64, u16)>,
    /// The port and its AER cap offset when the AER service is wired,
    /// so `port_isr` can take its errors off it.
    pub aer: Option<(BusDevice, u16)>,
    /// ECAM config base + PCIe cap offset + slot caps for
    /// the resume slot rescan (#1847); `None` without
    /// hot-plug service.
    pub slot: Option<(u64, u8, crate::hotplug::SlotCaps)>,
    /// Device id for the rescan insert policy.
    pub device_id: crate::device::DeviceId,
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

/// The interrupt of every wired port. It is an MSI, so nothing has to be
/// cleared here for it to end: what happened stays latched in the ports until
/// the work reads it. Errors are taken off the ports, since a port names the
/// requester of one only (Linux `aer_irq`). The work may be pending already; it
/// then sees this event too, since it is no longer pending once it begins to
/// look.
fn port_isr(_cookie: u64) -> narf_interrupts::dispatch::IrqStatus {
    for (port, aer) in WIRED.lock().iter().filter_map(|port| port.aer) {
        crate::pcie_aer_source::latch(&port, aer);
    }
    // SAFETY: the work is a static.
    unsafe {
        narf_scheduler::workqueue::queue_work(
            narf_scheduler::workqueue::system_long_wq(),
            &PORT_WORK,
        )
    };
    narf_interrupts::dispatch::IrqStatus::Handled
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
    let services = gate_services(planned, crate::pci_osc::native_control(device.addr));
    if services != planned {
        PORT_SERVICES_WITHHELD_COUNT.fetch_add(1, core::sync::atomic::Ordering::Relaxed);
    }

    // MSI first: a port with services but no MSI capability is
    // declined before any source is enabled (INTx fallback is
    // remainder).
    let wired = if services.any() {
        let mut msi =
            crate::msi::enable_msi(&cap, &device, 1).map_err(|_| ProbeError::NotForThisDriver)?;
        let vector = narf_interrupts::vector::alloc().map_err(|_| ProbeError::NoMemory)?;
        // FRAME: the port services are the bus core's own state.
        narf_interrupts::IrqAction {
            name: "pcieport",
            cookie: 0,
            handler: port_isr,
            domain: narf_lib::id::DomainId::FRAME,
        }
        .install(vector);
        // Linux `pcie_port_enable_irq_vec`: `pci_alloc_irq_vectors` with no
        // affinity, so the interrupt core places the vector.
        // SAFETY: probe owns this function's config space; handler is
        // installed before delivery is enabled below.
        let programmed = unsafe { crate::msi::activate_msi(&mut msi, vector, None) };
        if programmed.is_err() {
            let _ = narf_interrupts::remove_handler(vector, "pcieport", 0);
            let _ = narf_interrupts::vector::free(vector);
            return Err(ProbeError::BadDevice);
        }
        Some((msi, vector))
    } else {
        None
    };

    // Clear stale latched status, then enable the sources, then
    // MSI delivery last — no event can fire into a half-wired port.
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
    let vector = match wired {
        Some((msi, vector)) => {
            // SAFETY: sources enabled, handler installed, message programmed.
            if unsafe { crate::msi::enable(&msi) }.is_err() {
                let _ = narf_interrupts::remove_handler(vector, "pcieport", 0);
                let _ = narf_interrupts::vector::free(vector);
                return Err(ProbeError::BadDevice);
            }
            Some(vector)
        }
        None => None,
    };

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
    WIRED.lock().push(WiredPort {
        addr: device.addr,
        vector,
        services,
        aer: aer_off.filter(|_| services.aer).map(|off| (device, off)),
        dpc: if services.dpc {
            dpc_off.map(|off| (cfg_phys, off))
        } else {
            None
        },
        slot: if services.hotplug {
            match (pcie_off, slot_caps) {
                (Some(off), Some(caps)) => {
                    Some((cfg_phys, off, crate::hotplug::SlotCaps::decode(caps)))
                }
                _ => None,
            }
        } else {
            None
        },
        device_id: device.id,
    });
    Ok(())
}

/// Resume slot rescan (#1847): re-run the boot slot scan
/// on every wired hot-plug port — a card inserted while
/// suspended (or powered off by firmware across S3) is
/// powered and attached instead of waiting for a presence
/// transition that already happened. Returns slots
/// powered. The PM resume hook calls this; it is also
/// safe to call from a periodic supervisor pass.
pub fn rescan_wired_slots() -> usize {
    let ports = WIRED.lock().clone();
    let mut powered = 0;
    for port in &ports {
        if let Some((cfg_phys, off, caps)) = port.slot {
            // SAFETY: cfg_phys/off/caps captured at probe
            // from the enumerated ECAM window and cap walk.
            if unsafe {
                crate::hotplug::boot_scan_slot(cfg_phys, off, &caps, port.addr, port.device_id)
            } {
                powered += 1;
            }
        }
    }
    powered
}

/// Register the class match. Exact-match drivers still win by
/// specificity; this is the `pcieport` backstop for root and
/// downstream ports nobody else claims.
pub fn register_pci_driver() {
    // `pcie_ports=` applies on every platform, not only where ACPI
    // negotiated `_OSC`.
    crate::pci_osc::apply_cmdline_override();
    crate::driver_match::register(PciMatch {
        name: "pcieport",
        kind: MatchKind::ClassFull {
            class: BRIDGE_CLASS,
            subclass: BRIDGE_SUBCLASS,
            prog_if: 0,
        },
        probe,
    });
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
        // Slot present but not hot-plug capable, no AER cap: none.
        if plan_services(port_type::ROOT_PORT, false, Some(0), false).any() {
            return TestResult::Fail("root port with no AER and no HP slot must decline");
        }
        // Slot Control enable is exactly HPIE|PDC (bits 5 and 3).
        if SLOT_CONTROL_ENABLE != 0x0028 {
            return TestResult::Fail("slot control enable drifted from HPIE|PDC");
        }
        TestResult::Pass
    }
    kernel_test_in!("bus/pcie_port", smoke_pcie_port_service_plan);

    fn smoke_pcie_port_osc_gate() -> TestResult {
        use crate::pci_osc::control as osc;
        let all = PortServices {
            aer: true,
            hotplug: true,
            dpc: true,
        };
        // No negotiation or pcie_ports=native: nothing withheld.
        if gate_services(all, osc::ALL) != all {
            return TestResult::Fail("a full grant must keep every service");
        }
        // Firmware grants hot-plug, AER and PCIe Capability control
        // (no DPC bit: NARF doesn't request it).
        let granted = gate_services(all, osc::NATIVE_HOTPLUG | osc::AER | osc::PCIE_CAPABILITY);
        if granted != all {
            return TestResult::Fail("DPC must follow the root's AER grant");
        }
        // Firmware keeps AER: DPC goes with it, hot-plug stays.
        let no_aer = gate_services(all, osc::NATIVE_HOTPLUG | osc::PCIE_CAPABILITY);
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
