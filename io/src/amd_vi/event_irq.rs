// SPDX-License-Identifier: GPL-2.0-or-later
// Copyright (C) 2026 Daniel Hodges
// Related Linux source (v7.4-rc5): drivers/iommu/amd/init.c
//   (iommu_init_irq, iommu_setup_msi, intcapxt_unmask_irq,
//   amd_iommu_restart_log), drivers/iommu/amd/iommu.c
//   (amd_iommu_handle_irq, amd_iommu_int_thread_evtlog),
//   drivers/pci/msi/msi.c (msi_capability_init, __pci_write_msi_msg).
//   https://github.com/torvalds/linux/blob/v7.4-rc5/drivers/iommu/amd/init.c

//! The AMD-Vi event-log interrupt (Linux `iommu_init_irq`).
//!
//! A unit raises it through its own PCI function's MSI capability (Linux
//! `iommu_setup_msi`). The IOMMU's own interrupts are not remapped, so the
//! message is in compatibility format, with an 8-bit destination. A
//! destination above 255 takes the XT interrupt-control register instead
//! (Linux `intcapxt`, with `CONTROL_INTCAPXT_EN`), which needs x2APIC-mode
//! remapping (`XTEn`). Linux uses `intcapxt` for every unit in that mode;
//! NARF keeps the MSI while the destination fits, since every
//! implementation has it (QEMU's amd-iommu has no XT registers).
//!
//! The handler acknowledges `EVT_INT`, drains the log (restarting it after
//! an overflow), and looks at the status again while it still shows an
//! event, for erratum ERBT1312 (Linux `amd_iommu_handle_irq`).

use core::sync::atomic::Ordering;

use narf_interrupts::dispatch::IrqStatus;

use super::{
    feature_set, AmdVi, IrMode, Unit, CONTROL_EVT_INT_EN, CONTROL_INTCAPXT_EN, FEATURE_X2APIC,
    MMIO_INTCAPXT_EVT, MMIO_STATUS, MMIO_STATUS_EVT_INT, MMIO_STATUS_EVT_OVERFLOW,
};
use crate::pci_cfg::ConfigSpace;

/// Name of the event-log interrupt's handler (Linux's `request_irq` name).
pub const EVENT_IRQ_NAME: &str = "AMD-Vi";

const PCI_STATUS: u8 = 0x06;
const PCI_STATUS_CAP_LIST: u16 = 1 << 4;
const PCI_CAPABILITY_LIST: u8 = 0x34;
const PCI_CAP_ID_MSI: u8 = 0x05;
/// Largest MSI capability: 64-bit address with per-vector masking.
const PCI_MSI_CAP_MAX: u8 = 24;
const PCI_MSI_FLAGS: u8 = 2;
const PCI_MSI_FLAGS_ENABLE: u16 = 1 << 0;
const PCI_MSI_FLAGS_QSIZE: u16 = 0x70;
const PCI_MSI_FLAGS_64BIT: u16 = 1 << 7;
const PCI_MSI_FLAGS_MASKBIT: u16 = 1 << 8;
const PCI_MSI_ADDRESS_LO: u8 = 4;
const PCI_MSI_ADDRESS_HI: u8 = 8;
const PCI_MSI_DATA_32: u8 = 8;
const PCI_MSI_DATA_64: u8 = 12;
const PCI_MSI_MASK_32: u8 = 12;
const PCI_MSI_MASK_64: u8 = 16;

/// Acknowledge-and-drain passes per unit and interrupt.
const ACK_ROUNDS: usize = 4;

/// How a unit signals its event log.
#[derive(Copy, Clone, Debug, PartialEq, Eq)]
pub enum EventIrqRoute {
    /// The unit's PCI MSI, in compatibility format.
    Msi,
    /// [`super::MMIO_INTCAPXT_EVT`], with `CONTROL_INTCAPXT_EN`.
    IntCapXt,
}

/// A unit's event-log interrupt.
#[derive(Copy, Clone, Debug, PartialEq, Eq)]
pub struct EventIrq {
    pub route: EventIrqRoute,
    pub vector: u8,
    /// Physical APIC ID.
    pub dest: u32,
}

// `Unit::evt_irq`: bit 63 set, bit 62 the XT route, bits 39:8 the
// destination, bits 7:0 the vector; 0 is none.
const PACK_SET: u64 = 1 << 63;
const PACK_XT: u64 = 1 << 62;

fn pack(e: EventIrq) -> u64 {
    let xt = if e.route == EventIrqRoute::IntCapXt {
        PACK_XT
    } else {
        0
    };
    PACK_SET | xt | (u64::from(e.dest) << 8) | u64::from(e.vector)
}

fn unpack(v: u64) -> Option<EventIrq> {
    (v & PACK_SET != 0).then_some(EventIrq {
        route: if v & PACK_XT != 0 {
            EventIrqRoute::IntCapXt
        } else {
            EventIrqRoute::Msi
        },
        vector: v as u8,
        dest: (v >> 8) as u32,
    })
}

/// Linux `union intcapxt` for a fixed, physical, edge interrupt.
pub const fn intcapxt(vector: u8, dest: u32) -> u64 {
    ((dest as u64 & 0xff_ffff) << 8) | ((vector as u64) << 32) | (((dest >> 24) as u64) << 56)
}

/// Offset of the function's MSI capability (Linux `pci_find_capability`).
fn find_msi(cfg: &dyn ConfigSpace, bus: u8, devfn: u8) -> Option<u8> {
    if cfg.read16(bus, devfn, PCI_STATUS) & PCI_STATUS_CAP_LIST == 0 {
        return None;
    }
    let mut pos = cfg.read8(bus, devfn, PCI_CAPABILITY_LIST) & 0xfc;
    for _ in 0..48 {
        if pos < 0x40 {
            return None;
        }
        if cfg.read8(bus, devfn, pos) == PCI_CAP_ID_MSI {
            return (pos <= u8::MAX - PCI_MSI_CAP_MAX).then_some(pos);
        }
        pos = cfg.read8(bus, devfn, pos + 1) & 0xfc;
    }
    None
}

/// Turn the function's MSI off, then, with `msg`, write that message and
/// enable one vector, unmasked (Linux `msi_capability_init` +
/// `__pci_write_msi_msg`). `false`: `msg` given but the function has no
/// MSI capability.
fn program_msi(cfg: &dyn ConfigSpace, devid: u16, msg: Option<(u32, u16)>) -> bool {
    let (bus, devfn) = ((devid >> 8) as u8, devid as u8);
    let Some(cap) = find_msi(cfg, bus, devfn) else {
        return msg.is_none();
    };
    let flags = cfg.read16(bus, devfn, cap + PCI_MSI_FLAGS);
    let off = flags & !(PCI_MSI_FLAGS_ENABLE | PCI_MSI_FLAGS_QSIZE);
    cfg.write16(bus, devfn, cap + PCI_MSI_FLAGS, off);
    let Some((addr, data)) = msg else {
        return true;
    };
    let wide = flags & PCI_MSI_FLAGS_64BIT != 0;
    cfg.write32(bus, devfn, cap + PCI_MSI_ADDRESS_LO, addr);
    if wide {
        cfg.write32(bus, devfn, cap + PCI_MSI_ADDRESS_HI, 0);
        cfg.write16(bus, devfn, cap + PCI_MSI_DATA_64, data);
    } else {
        cfg.write16(bus, devfn, cap + PCI_MSI_DATA_32, data);
    }
    if flags & PCI_MSI_FLAGS_MASKBIT != 0 {
        let mask = cap
            + if wide {
                PCI_MSI_MASK_64
            } else {
                PCI_MSI_MASK_32
            };
        let bits = cfg.read32(bus, devfn, mask);
        cfg.write32(bus, devfn, mask, bits & !1);
    }
    cfg.write16(bus, devfn, cap + PCI_MSI_FLAGS, off | PCI_MSI_FLAGS_ENABLE);
    true
}

impl AmdVi {
    /// Linux `iommu_init_irq` for every unit: event-log interrupts go to
    /// `vector` on APIC `dest` and `EVT_INT_EN` is set. `cfg` reaches the
    /// units' PCI functions, now and on resume. Returns how many units
    /// took it; the others (no MSI capability, or a destination above 255
    /// without x2APIC-mode remapping) keep a log that is only polled.
    pub fn set_event_interrupt(
        &self,
        cfg: &'static dyn ConfigSpace,
        vector: u8,
        dest: u32,
    ) -> usize {
        *self.evt_cfg.lock() = Some(cfg);
        let xt = self.ir == IrMode::Ga { xt: true };
        let mut taken = 0;
        for u in &self.units {
            let route = if dest <= 0xff {
                Some(EventIrqRoute::Msi)
            } else if xt && u.efr & FEATURE_X2APIC != 0 {
                Some(EventIrqRoute::IntCapXt)
            } else {
                None
            };
            let packed = route.map_or(0, |route| {
                pack(EventIrq {
                    route,
                    vector,
                    dest,
                })
            });
            u.evt_irq.store(packed, Ordering::Release);
            if self.program_event_irq(u, cfg) {
                taken += 1;
            } else {
                u.evt_irq.store(0, Ordering::Release);
            }
        }
        // Whatever was logged before the interrupt existed.
        self.handle_event_interrupt();
        taken
    }

    /// Program unit `u`'s stored event-log interrupt, or turn it off;
    /// `false` when the unit cannot raise it.
    pub(super) fn program_event_irq(&self, u: &Unit, cfg: &dyn ConfigSpace) -> bool {
        let r = u.regs();
        feature_set(r, CONTROL_EVT_INT_EN, false);
        let Some(e) = unpack(u.evt_irq.load(Ordering::Acquire)) else {
            feature_set(r, CONTROL_INTCAPXT_EN, false);
            program_msi(cfg, u.devid, None);
            return false;
        };
        match e.route {
            EventIrqRoute::Msi => {
                feature_set(r, CONTROL_INTCAPXT_EN, false);
                let msg = (0xFEE0_0000 | (e.dest << 12), u16::from(e.vector));
                if !program_msi(cfg, u.devid, Some(msg)) {
                    return false;
                }
            }
            EventIrqRoute::IntCapXt => {
                program_msi(cfg, u.devid, None);
                r.write64(MMIO_INTCAPXT_EVT, intcapxt(e.vector, e.dest));
                feature_set(r, CONTROL_INTCAPXT_EN, true);
            }
        }
        feature_set(r, CONTROL_EVT_INT_EN, true);
        true
    }

    /// Unit `unit`'s event-log interrupt, if it has one.
    pub fn event_interrupt(&self, unit: usize) -> Option<EventIrq> {
        unpack(self.units.get(unit)?.evt_irq.load(Ordering::Acquire))
    }

    /// Linux `amd_iommu_int_thread_evtlog` for every unit: acknowledge
    /// `EVT_INT`, drain the log (restarting it after an overflow), and
    /// look again while the status still shows an event (erratum
    /// ERBT1312). Returns the entries drained.
    pub fn handle_event_interrupt(&self) -> usize {
        let mut drained = 0;
        for u in &self.units {
            let r = u.regs();
            for _ in 0..ACK_ROUNDS {
                if r.read64(MMIO_STATUS) & (MMIO_STATUS_EVT_INT | MMIO_STATUS_EVT_OVERFLOW) == 0 {
                    break;
                }
                r.write64(MMIO_STATUS, MMIO_STATUS_EVT_INT);
                drained += self.poll_unit(u);
            }
        }
        drained
    }
}

/// Give the live backend its event-log interrupt: a vector of its own on
/// this CPU, named [`EVENT_IRQ_NAME`]. When no unit can raise it the
/// vector goes back and the logs stay polled.
pub(super) fn install(hw: &'static AmdVi) {
    let Ok(vector) = narf_interrupts::vector::alloc() else {
        return;
    };
    narf_interrupts::dispatch::install_handler_named(vector, EVENT_IRQ_NAME, 0, event_isr);
    // SAFETY: the local APIC is up (the IOMMU comes up after it).
    let dest = unsafe { narf_interrupts::current_cpu_target_id() };
    if hw.set_event_interrupt(&crate::pci_cfg::PortConfig, vector, dest) == 0 {
        narf_interrupts::dispatch::remove_handler(vector, EVENT_IRQ_NAME, 0);
        let _ = narf_interrupts::vector::free(vector);
    }
}

fn event_isr(_cookie: u64) -> IrqStatus {
    if let Some(hw) = super::active() {
        hw.handle_event_interrupt();
    }
    IrqStatus::Handled
}
