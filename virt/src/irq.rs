// SPDX-License-Identifier: GPL-2.0-or-later
// SPDX-FileCopyrightText: NARF contributors
// Linux kernel credits: see LICENSES.md.

//! Interrupt injection foundations (P3a: userspace irqchip).
//!
//! With no in-kernel irqchip, the VMM owns the LAPIC/IOAPIC/PIC
//! emulation and injects through three doors, all modelled here:
//!
//! - `KVM_INTERRUPT` on a vCPU fd: queue a vector for delivery
//!   at the next entry (or wake a halted vCPU).
//! - `KVM_IRQFD` on a VM fd: bind an eventfd to a GSI; when the
//!   eventfd is signalled the GSI is asserted through the
//!   routing table. Resample mode (level-triggered) is recorded
//!   but not advertised (`KVM_CAP_IRQFD_RESAMPLE` = 0) until the
//!   eventfd subsystem hookup lands.
//! - `KVM_IOEVENTFD`: bind an eventfd to a PIO/MMIO address so a
//!   guest write there signals the VMM without a `KVM_RUN` exit
//!   (virtio notify queues are the canonical user).
//! - `KVM_SET_GSI_ROUTING` / `KVM_IRQ_LINE` / `KVM_SIGNAL_MSI`:
//!   the routing table maps GSIs to irqchip pins or MSI
//!   messages. Without an in-kernel irqchip an irqchip route
//!   cannot deliver yet — asserting one queues a pending GSI
//!   the VMM-visible state records, and `KVM_CAP_IRQ_ROUTING`
//!   stays 0. An MSI route resolves to a vector from the MSI
//!   data word, queued on the target vCPU the VMM selected by
//!   destination — destination decoding needs the LAPIC model,
//!   so MSI routes queue on vCPU 0's pending list as a recorded
//!   foundation, not a delivery claim.
//!
//! Eventfds are identified by the VMM's fd number. The real
//! wiring (poll/wait-queue registration in the userspace
//! personality) calls [`IrqState::signal_irqfd`] /
//! [`IrqState::match_ioeventfd`] from its eventfd and exit
//! paths; this module owns the tables and the matching rules.

use alloc::vec::Vec;

use crate::abi::{
    Errno, KvmIoeventfd, KvmIrqRoutingEntry, KvmIrqfd, KvmMsi, KvmResult,
    KVM_IOEVENTFD_FLAG_DATAMATCH, KVM_IOEVENTFD_FLAG_DEASSIGN, KVM_IOEVENTFD_FLAG_FAST_MMIO,
    KVM_IOEVENTFD_FLAG_PIO, KVM_IOEVENTFD_FLAG_VIRTIO_CCW_NOTIFY, KVM_IRQFD_FLAG_DEASSIGN,
    KVM_IRQFD_FLAG_RESAMPLE, KVM_IRQ_ROUTING_IRQCHIP, KVM_IRQ_ROUTING_MSI,
};

/// Vectors are 8-bit; 0..32 are CPU exceptions, but Linux
/// accepts any vector < 256 through KVM_INTERRUPT and lets the
/// guest IDT sort it out. We match that bound exactly.
pub const MAX_VECTOR: u32 = 255;

/// One queued interrupt for a vCPU.
#[derive(Copy, Clone, Debug, PartialEq, Eq)]
pub enum PendingIrq {
    Vector(u8),
    Nmi,
    /// MSI message queued via routing/SIGNAL_MSI; `data` low
    /// byte is the vector, the rest is delivery mode etc. for
    /// the LAPIC model to decode.
    Msi {
        address_lo: u32,
        address_hi: u32,
        data: u32,
    },
}

/// Decoded GSI routing entry.
#[derive(Copy, Clone, Debug, PartialEq, Eq)]
pub enum RoutingEntry {
    Irqchip {
        gsi: u32,
        irqchip: u32,
        pin: u32,
    },
    Msi {
        gsi: u32,
        address_lo: u32,
        address_hi: u32,
        data: u32,
    },
}

impl RoutingEntry {
    pub fn gsi(&self) -> u32 {
        match *self {
            RoutingEntry::Irqchip { gsi, .. } => gsi,
            RoutingEntry::Msi { gsi, .. } => gsi,
        }
    }

    /// Decode the 48-byte wire entry. Union layout (linux/kvm.h):
    /// irqchip { irqchip u32, pin u32 }; msi { address_lo,
    /// address_hi, data, pad/devid }.
    pub fn from_wire(w: &KvmIrqRoutingEntry) -> KvmResult<Self> {
        if w.flags != 0 {
            return Err(Errno::Einval);
        }
        match w.type_ {
            KVM_IRQ_ROUTING_IRQCHIP => Ok(RoutingEntry::Irqchip {
                gsi: w.gsi,
                irqchip: w.u[0],
                pin: w.u[1],
            }),
            KVM_IRQ_ROUTING_MSI => Ok(RoutingEntry::Msi {
                gsi: w.gsi,
                address_lo: w.u[0],
                address_hi: w.u[1],
                data: w.u[2],
            }),
            // s390 adapter / HV sint / Xen evtchn routes are not
            // x86 concepts; refusing beats storing a route that
            // can never deliver.
            _ => Err(Errno::Einval),
        }
    }
}

#[derive(Copy, Clone, Debug, PartialEq, Eq)]
struct IrqfdBinding {
    fd: u32,
    gsi: u32,
    resample_fd: Option<u32>,
}

#[derive(Copy, Clone, Debug, PartialEq, Eq)]
struct IoeventfdBinding {
    fd: i32,
    addr: u64,
    len: u32,
    pio: bool,
    datamatch: Option<u64>,
}

/// Per-VM interrupt state: routing table + irqfd/ioeventfd
/// bindings + GSIs asserted with nowhere to deliver yet.
#[derive(Clone, Debug, Default)]
pub struct IrqState {
    routing: Vec<RoutingEntry>,
    irqfds: Vec<IrqfdBinding>,
    ioeventfds: Vec<IoeventfdBinding>,
    /// Level state per GSI asserted via IRQ_LINE/irqfd while no
    /// in-kernel irqchip exists. Recorded so the state is
    /// inspectable and a later irqchip can replay it.
    asserted_gsis: Vec<u32>,
}

impl IrqState {
    pub fn new() -> Self {
        Self::default()
    }

    pub fn routing_len(&self) -> usize {
        self.routing.len()
    }

    pub fn asserted_gsis(&self) -> &[u32] {
        &self.asserted_gsis
    }

    /// Replace the whole routing table (`KVM_SET_GSI_ROUTING`
    /// semantics). Duplicate GSIs are rejected: Linux takes the
    /// last entry, but a VMM sending duplicates has a bug we
    /// would rather surface than silently pick a winner.
    /// (Deviation noted in the spec; revisit if a real VMM
    /// depends on last-wins.)
    pub fn set_routing(&mut self, entries: Vec<RoutingEntry>) -> KvmResult<()> {
        for (i, e) in entries.iter().enumerate() {
            if entries[..i].iter().any(|o| o.gsi() == e.gsi()) {
                return Err(Errno::Einval);
            }
        }
        self.routing = entries;
        Ok(())
    }

    pub fn route(&self, gsi: u32) -> Option<&RoutingEntry> {
        self.routing.iter().find(|e| e.gsi() == gsi)
    }

    /// Assert/deassert a GSI (`KVM_IRQ_LINE`, irqfd signal).
    /// Returns the interrupt to queue on a vCPU when the route
    /// resolves to MSI; irqchip/unrouted GSIs only record level
    /// state (userspace irqchip: the VMM is the delivery path).
    pub fn set_gsi_level(&mut self, gsi: u32, level: bool) -> Option<PendingIrq> {
        if level {
            if !self.asserted_gsis.contains(&gsi) {
                self.asserted_gsis.push(gsi);
            }
        } else {
            self.asserted_gsis.retain(|&g| g != gsi);
        }
        if !level {
            return None;
        }
        match self.route(gsi) {
            Some(RoutingEntry::Msi {
                address_lo,
                address_hi,
                data,
                ..
            }) => Some(PendingIrq::Msi {
                address_lo: *address_lo,
                address_hi: *address_hi,
                data: *data,
            }),
            _ => None,
        }
    }

    /// `KVM_SIGNAL_MSI`: queue the message directly.
    pub fn signal_msi(&self, msi: &KvmMsi) -> PendingIrq {
        PendingIrq::Msi {
            address_lo: msi.address_lo,
            address_hi: msi.address_hi,
            data: msi.data,
        }
    }

    /// Validate a `KVM_IRQFD` request without recording it.
    /// The dispatch layer runs this before answering `ENOSYS`
    /// for an assign (no eventfd wiring exists yet, so a
    /// recorded binding could never fire), so a malformed
    /// request still gets Linux's `EINVAL` rather than the
    /// not-implemented answer.
    pub fn validate_irqfd(req: &KvmIrqfd) -> KvmResult<()> {
        let known = KVM_IRQFD_FLAG_DEASSIGN | KVM_IRQFD_FLAG_RESAMPLE;
        if req.flags & !known != 0 {
            return Err(Errno::Einval);
        }
        Ok(())
    }

    /// `KVM_IRQFD` assign/deassign (the binding table; the
    /// ioctl itself is refused at dispatch until the eventfd
    /// hookup lands — see `validate_irqfd`).
    pub fn irqfd(&mut self, req: &KvmIrqfd) -> KvmResult<()> {
        Self::validate_irqfd(req)?;
        if req.flags & KVM_IRQFD_FLAG_DEASSIGN != 0 {
            let before = self.irqfds.len();
            self.irqfds
                .retain(|b| !(b.fd == req.fd && b.gsi == req.gsi));
            if self.irqfds.len() == before {
                return Err(Errno::Enodev);
            }
            return Ok(());
        }
        if self
            .irqfds
            .iter()
            .any(|b| b.fd == req.fd && b.gsi == req.gsi)
        {
            return Err(Errno::Eexist);
        }
        self.irqfds.push(IrqfdBinding {
            fd: req.fd,
            gsi: req.gsi,
            resample_fd: if req.flags & KVM_IRQFD_FLAG_RESAMPLE != 0 {
                Some(req.resamplefd)
            } else {
                None
            },
        });
        Ok(())
    }

    /// Eventfd `fd` was signalled: assert every GSI bound to it.
    /// Returns interrupts to queue (MSI routes) — the caller
    /// wakes halted vCPUs when this is non-empty or a GSI was
    /// asserted.
    pub fn signal_irqfd(&mut self, fd: u32) -> Vec<PendingIrq> {
        let gsis: Vec<u32> = self
            .irqfds
            .iter()
            .filter(|b| b.fd == fd)
            .map(|b| b.gsi)
            .collect();
        let mut out = Vec::new();
        for gsi in gsis {
            if let Some(irq) = self.set_gsi_level(gsi, true) {
                out.push(irq);
            }
        }
        out
    }

    /// Validate a `KVM_IOEVENTFD` request without recording
    /// it; see [`Self::validate_irqfd`] for why dispatch
    /// validates before refusing an assign with `ENOSYS`.
    pub fn validate_ioeventfd(req: &KvmIoeventfd) -> KvmResult<()> {
        let known = KVM_IOEVENTFD_FLAG_DATAMATCH
            | KVM_IOEVENTFD_FLAG_PIO
            | KVM_IOEVENTFD_FLAG_DEASSIGN
            | KVM_IOEVENTFD_FLAG_VIRTIO_CCW_NOTIFY
            | KVM_IOEVENTFD_FLAG_FAST_MMIO;
        if req.flags & !known != 0 {
            return Err(Errno::Einval);
        }
        // s390 virtio-ccw notify is not an x86 concept.
        if req.flags & KVM_IOEVENTFD_FLAG_VIRTIO_CCW_NOTIFY != 0 {
            return Err(Errno::Einval);
        }
        if !matches!(req.len, 0 | 1 | 2 | 4 | 8) {
            return Err(Errno::Einval);
        }
        Ok(())
    }

    /// `KVM_IOEVENTFD` assign/deassign (the binding table;
    /// the ioctl itself is refused at dispatch until the
    /// eventfd hookup lands — see `validate_ioeventfd`).
    pub fn ioeventfd(&mut self, req: &KvmIoeventfd) -> KvmResult<()> {
        Self::validate_ioeventfd(req)?;
        // Length 0 means "any length" and needs
        // KVM_CAP_IOEVENTFD_NO_LENGTH, which we do not
        // advertise; accept the binding anyway (matching treats
        // 0 as wildcard) so a VMM that ignores the capability
        // still works — the cap answer stays honest.
        let pio = req.flags & KVM_IOEVENTFD_FLAG_PIO != 0;
        if req.flags & KVM_IOEVENTFD_FLAG_DEASSIGN != 0 {
            let before = self.ioeventfds.len();
            self.ioeventfds
                .retain(|b| !(b.fd == req.fd && b.addr == req.addr && b.pio == pio));
            if self.ioeventfds.len() == before {
                return Err(Errno::Enodev);
            }
            return Ok(());
        }
        self.ioeventfds.push(IoeventfdBinding {
            fd: req.fd,
            addr: req.addr,
            len: req.len,
            pio,
            datamatch: if req.flags & KVM_IOEVENTFD_FLAG_DATAMATCH != 0 {
                Some(req.datamatch)
            } else {
                None
            },
        });
        Ok(())
    }

    /// A guest PIO/MMIO write happened: return the eventfds to
    /// signal instead of exiting to userspace. Empty means the
    /// exit goes to the VMM as `KVM_EXIT_IO`/`KVM_EXIT_MMIO`.
    pub fn match_ioeventfd(&self, pio: bool, addr: u64, len: u32, data: u64) -> Vec<i32> {
        self.ioeventfds
            .iter()
            .filter(|b| {
                b.pio == pio
                    && b.addr == addr
                    && (b.len == 0 || b.len == len)
                    && b.datamatch.is_none_or(|want| {
                        // Compare only the bytes the access covers.
                        let mask = if len >= 8 {
                            u64::MAX
                        } else {
                            (1u64 << (len * 8)) - 1
                        };
                        data & mask == want & mask
                    })
            })
            .map(|b| b.fd)
            .collect()
    }
}

/// Validate a `KVM_INTERRUPT` vector.
pub fn validate_vector(irq: u32) -> KvmResult<u8> {
    if irq > MAX_VECTOR {
        Err(Errno::Einval)
    } else {
        Ok(irq as u8)
    }
}

#[cfg(test)]
mod tests {
    use super::*;
    use alloc::vec;

    fn wire(gsi: u32, type_: u32, u: [u32; 8]) -> KvmIrqRoutingEntry {
        KvmIrqRoutingEntry {
            gsi,
            type_,
            flags: 0,
            pad: 0,
            u,
        }
    }

    #[test]
    fn routing_decode_and_duplicate_rejection() {
        let mut irq = IrqState::new();
        let msi = RoutingEntry::from_wire(&wire(
            24,
            KVM_IRQ_ROUTING_MSI,
            [0xfee0_0000, 0, 0x41, 0, 0, 0, 0, 0],
        ))
        .unwrap();
        let pin =
            RoutingEntry::from_wire(&wire(4, KVM_IRQ_ROUTING_IRQCHIP, [1, 4, 0, 0, 0, 0, 0, 0]))
                .unwrap();
        irq.set_routing(vec![msi, pin]).unwrap();
        assert_eq!(irq.routing_len(), 2);
        // MSI route resolves to a queued message; irqchip route
        // only records level (userspace irqchip).
        assert_eq!(
            irq.set_gsi_level(24, true),
            Some(PendingIrq::Msi {
                address_lo: 0xfee0_0000,
                address_hi: 0,
                data: 0x41
            })
        );
        assert_eq!(irq.set_gsi_level(4, true), None);
        assert_eq!(irq.asserted_gsis(), &[24, 4]);
        irq.set_gsi_level(4, false);
        assert_eq!(irq.asserted_gsis(), &[24]);
        // Duplicate GSI refused, table unchanged.
        assert_eq!(irq.set_routing(vec![msi, msi]), Err(Errno::Einval));
        assert_eq!(irq.routing_len(), 2);
        // Unknown route type refused.
        assert_eq!(
            RoutingEntry::from_wire(&wire(1, 99, [0; 8])),
            Err(Errno::Einval)
        );
    }

    #[test]
    fn irqfd_assign_signal_deassign() {
        let mut irq = IrqState::new();
        let req = KvmIrqfd {
            fd: 7,
            gsi: 24,
            flags: 0,
            resamplefd: 0,
            pad: [0; 16],
        };
        irq.irqfd(&req).unwrap();
        assert_eq!(irq.irqfd(&req), Err(Errno::Eexist));
        // Unrouted GSI: asserted, nothing queued.
        assert!(irq.signal_irqfd(7).is_empty());
        assert_eq!(irq.asserted_gsis(), &[24]);
        let mut deassign = req;
        deassign.flags = KVM_IRQFD_FLAG_DEASSIGN;
        irq.irqfd(&deassign).unwrap();
        assert_eq!(irq.irqfd(&deassign), Err(Errno::Enodev));
        let mut bad = req;
        bad.flags = 1 << 9;
        assert_eq!(irq.irqfd(&bad), Err(Errno::Einval));
    }

    #[test]
    fn ioeventfd_matching_rules() {
        let mut irq = IrqState::new();
        let req = KvmIoeventfd {
            datamatch: 0x42,
            addr: 0xfed0_0000,
            len: 4,
            fd: 9,
            flags: KVM_IOEVENTFD_FLAG_DATAMATCH,
            pad: [0; 36],
        };
        irq.ioeventfd(&req).unwrap();
        assert_eq!(irq.match_ioeventfd(false, 0xfed0_0000, 4, 0x42), vec![9]);
        // Wrong data, wrong length, PIO-vs-MMIO mismatch: no match.
        assert!(irq.match_ioeventfd(false, 0xfed0_0000, 4, 0x43).is_empty());
        assert!(irq.match_ioeventfd(false, 0xfed0_0000, 2, 0x42).is_empty());
        assert!(irq.match_ioeventfd(true, 0xfed0_0000, 4, 0x42).is_empty());
        let mut bad = req;
        bad.len = 3;
        assert_eq!(irq.ioeventfd(&bad), Err(Errno::Einval));
        let mut deassign = req;
        deassign.flags = KVM_IOEVENTFD_FLAG_DEASSIGN;
        irq.ioeventfd(&deassign).unwrap();
        assert!(irq.match_ioeventfd(false, 0xfed0_0000, 4, 0x42).is_empty());
    }

    #[test]
    fn vector_bounds() {
        assert_eq!(validate_vector(0x41), Ok(0x41));
        assert_eq!(validate_vector(255), Ok(255));
        assert_eq!(validate_vector(256), Err(Errno::Einval));
    }
}
