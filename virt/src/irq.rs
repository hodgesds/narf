// SPDX-License-Identifier: GPL-2.0-or-later
// SPDX-FileCopyrightText: NARF contributors
// Linux kernel credits: see LICENSES.md.

//! Interrupt injection foundations (P3a: userspace irqchip).
//!
//! With no in-kernel irqchip, the VMM owns the LAPIC/IOAPIC/PIC
//! emulation and injects through three doors, all modelled here:
//!
//! - `KVM_INTERRUPT` on a vCPU fd: queue a vector for delivery
//!   at the next entry (or wake a halted vCPU). One waits at a
//!   time: the VMM is the interrupt controller. What comes
//!   through the other doors is a bit per vector
//!   ([`PendingIrqs`]).
//! - `KVM_IRQFD` on a VM fd: bind an eventfd to a GSI; when the
//!   eventfd is signalled the GSI is asserted through the
//!   routing table. Resample mode (level-triggered) is recorded
//!   but not advertised (`KVM_CAP_IRQFD_RESAMPLE` = 0) until the
//!   eventfd subsystem hookup lands.
//! - `KVM_IOEVENTFD`: bind an eventfd to a PIO/MMIO address so a
//!   guest write there signals the VMM without a `KVM_RUN` exit
//!   (virtio notify queues are the canonical user).
//! - `KVM_SET_GSI_ROUTING` / `KVM_IRQ_LINE` / `KVM_SIGNAL_MSI`:
//!   the routing table maps GSIs to MSI messages. An MSI is
//!   decoded here — destination APIC ID and delivery mode from
//!   the address/data words (Intel SDM Vol. 3, MSI address and
//!   data register formats) — and queued only on the vCPU it
//!   addresses (physical destination; `0xff` broadcasts).
//!   Anything this layer cannot deliver honestly is refused,
//!   never recorded-and-reported-success: irqchip-pin routes
//!   and unrouted GSIs are `ENXIO` (no in-kernel irqchip
//!   exists to deliver them — Linux answers the same for
//!   `KVM_IRQ_LINE` without an irqchip), logical-destination
//!   and lowest-priority/SMI/INIT/SIPI/ExtINT modes are
//!   `ENOSYS` (they need per-vCPU LAPIC state the userspace
//!   VMM owns), and a destination naming no vCPU is `ENXIO`
//!   at signal time. `KVM_CAP_IRQ_ROUTING`/`KVM_CAP_SIGNAL_MSI`
//!   still answer 0: MSI delivery works for the modes above,
//!   but the full Linux routing surface (irqchip routes,
//!   default routing) does not, so the caps are not claimed.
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
    KVM_IRQFD_FLAG_RESAMPLE, KVM_IRQ_ROUTING_IRQCHIP, KVM_IRQ_ROUTING_MSI, KVM_MSI_VALID_DEVID,
};

/// Vectors are 8-bit; 0..32 are CPU exceptions, but Linux
/// accepts any vector < 256 through KVM_INTERRUPT and lets the
/// guest IDT sort it out. We match that bound exactly.
pub const MAX_VECTOR: u32 = 255;

/// One interrupt for a vCPU.
#[derive(Copy, Clone, Debug, PartialEq, Eq)]
pub enum PendingIrq {
    Vector(u8),
    /// The vector of a `KVM_INTERRUPT`.
    External(u8),
    Nmi,
    /// Raw MSI message, for a future in-kernel LAPIC model
    /// to decode at delivery. The userspace-irqchip path
    /// decodes at signal time (`decode_msi`) and queues
    /// `Vector`/`Nmi` instead, so nothing constructs this
    /// today; backends still handle it as `data`'s vector.
    Msi {
        address_lo: u32,
        address_hi: u32,
        data: u32,
    },
}

/// The interrupts waiting for one vCPU: a bit per vector, as in
/// a local APIC's IRR, the one vector of `KVM_INTERRUPT`, and a
/// count of NMIs. Signalling a vector that is already waiting
/// merges with it, so what waits never grows, however often it
/// is signalled and whether or not the vCPU runs.
///
/// The vector of `KVM_INTERRUPT` goes first where the guest can
/// take one: the VMM's interrupt controller chose it. An NMI is
/// next and then the highest other vector
/// (`apic_find_highest_irr`), as in Linux
/// `kvm_check_and_inject_events`.
#[derive(Clone, Debug, Default, PartialEq, Eq)]
pub struct PendingIrqs {
    /// Bit `v % 64` of word `v / 64` is vector `v`.
    vectors: [u64; 4],
    external: Option<u8>,
    nmis: u8,
}

impl PendingIrqs {
    /// NMIs that can wait: one to deliver and one behind it
    /// (Linux `process_nmi`).
    pub const MAX_NMIS: u8 = 2;

    pub fn push(&mut self, irq: PendingIrq) {
        let vector = match irq {
            PendingIrq::Nmi => {
                self.nmis = (self.nmis + 1).min(Self::MAX_NMIS);
                return;
            }
            // It takes the place of one that was not delivered
            // yet (Linux `kvm_queue_interrupt`).
            PendingIrq::External(vector) => {
                self.external = Some(vector);
                return;
            }
            PendingIrq::Vector(vector) => vector,
            PendingIrq::Msi { data, .. } => (data & 0xff) as u8,
        };
        self.vectors[usize::from(vector / 64)] |= 1 << (vector % 64);
    }

    pub fn is_empty(&self) -> bool {
        self.nmis == 0 && self.vector().is_none()
    }

    /// NMIs and vectors waiting.
    pub fn len(&self) -> usize {
        usize::from(self.nmis)
            + usize::from(self.external.is_some())
            + self
                .vectors
                .iter()
                .map(|word| word.count_ones() as usize)
                .sum::<usize>()
    }

    /// Whether the vector of a `KVM_INTERRUPT` waits.
    pub fn external(&self) -> bool {
        self.external.is_some()
    }

    /// Whether an NMI waits.
    pub fn nmi(&self) -> bool {
        self.nmis != 0
    }

    /// While the guest is in its NMI handler one more waits, not
    /// [`Self::MAX_NMIS`] (Linux `process_nmi`).
    pub fn nmi_in_progress(&mut self) {
        self.nmis = self.nmis.min(1);
    }

    /// The vector to deliver next.
    pub fn vector(&self) -> Option<u8> {
        self.external.or_else(|| self.highest_vector())
    }

    fn highest_vector(&self) -> Option<u8> {
        self.vectors
            .iter()
            .enumerate()
            .rev()
            .find(|(_, word)| **word != 0)
            .map(|(i, word)| (i * 64 + 63 - word.leading_zeros() as usize) as u8)
    }

    /// One NMI was delivered.
    pub fn take_nmi(&mut self) {
        self.nmis = self.nmis.saturating_sub(1);
    }

    /// `vector`, the next one, was delivered.
    pub fn take_vector(&mut self, vector: u8) {
        if self.external.take().is_some() {
            return;
        }
        self.vectors[usize::from(vector / 64)] &= !(1 << (vector % 64));
    }

    pub fn clear(&mut self) {
        *self = Self::default();
    }
}

/// Where a decoded MSI goes: the vCPU whose APIC ID the
/// address word names (vCPU ids are the APIC IDs in this
/// host — the VMM creates vCPU `n` for APIC ID `n`, the
/// QEMU/firecracker convention), or every vCPU for the
/// physical broadcast destination `0xff`.
#[derive(Copy, Clone, Debug, PartialEq, Eq)]
pub enum MsiDest {
    Vcpu(u32),
    Broadcast,
}

/// One decoded MSI ready to queue: destination plus the
/// pending interrupt it becomes.
#[derive(Copy, Clone, Debug, PartialEq, Eq)]
pub struct MsiDelivery {
    pub dest: MsiDest,
    pub irq: PendingIrq,
}

/// Decode an MSI address/data pair into a delivery.
///
/// Address word (SDM MSI address register): bits 31:20 are
/// the fixed `0xfee` prefix, bits 19:12 the destination ID,
/// bit 3 the redirection hint, bit 2 the destination mode
/// (0 physical, 1 logical). Data word: bits 7:0 vector,
/// bits 10:8 delivery mode, bit 12 level, bit 13 trigger
/// mode (1 = level-triggered; a level-triggered deassert,
/// trigger=1/level=0, delivers nothing and answers `None`).
///
/// Only fixed delivery (vector) and NMI are modelled — the
/// modes a userspace-irqchip VMM can mean without in-kernel
/// LAPIC state. Lowest-priority needs LAPIC arbitration,
/// INIT/SIPI need the MP-state/reset model, SMI/ExtINT have
/// no model at all, and logical destination needs the
/// LDR/DFR the VMM's LAPIC emulation owns: all `ENOSYS`,
/// never silently delivered as a plain vector to the wrong
/// vCPU. `address_hi` nonzero is the x2APIC extended
/// destination, also unmodelled (`ENOSYS`).
pub fn decode_msi(address_lo: u32, address_hi: u32, data: u32) -> KvmResult<Option<MsiDelivery>> {
    if address_lo >> 20 != 0xfee {
        return Err(Errno::Einval);
    }
    if address_hi != 0 {
        return Err(Errno::Enosys);
    }
    // Destination mode logical, or redirection hint set:
    // both select through LAPIC state we do not own.
    if address_lo & 0b1100 != 0 {
        return Err(Errno::Enosys);
    }
    let dest_id = (address_lo >> 12) & 0xff;
    let dest = if dest_id == 0xff {
        MsiDest::Broadcast
    } else {
        MsiDest::Vcpu(dest_id)
    };
    // Level-triggered deassert: nothing to queue. (Level
    // state itself is not tracked here; reassertion after
    // EOI is the VMM's, exactly as it re-signals an irqfd.)
    if data & (1 << 13) != 0 && data & (1 << 12) == 0 {
        return Ok(None);
    }
    let irq = match (data >> 8) & 0b111 {
        0 => {
            // Fixed: vectors 0..16 are CPU exceptions, not
            // deliverable interrupt vectors.
            let vector = (data & 0xff) as u8;
            if vector < 16 {
                return Err(Errno::Einval);
            }
            PendingIrq::Vector(vector)
        }
        4 => PendingIrq::Nmi,
        _ => return Err(Errno::Enosys),
    };
    Ok(Some(MsiDelivery { dest, irq }))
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
            match *e {
                // No in-kernel irqchip exists to deliver to
                // a PIC/IOAPIC pin; storing the route would
                // make a later IRQ_LINE fake-succeed.
                RoutingEntry::Irqchip { .. } => return Err(Errno::Enxio),
                // Fail at install time, not first signal, for
                // an MSI this layer cannot decode/deliver.
                // Destination existence is checked at signal
                // time (the vCPU may be created later).
                RoutingEntry::Msi {
                    address_lo,
                    address_hi,
                    data,
                    ..
                } => {
                    decode_msi(address_lo, address_hi, data)?;
                }
            }
        }
        self.routing = entries;
        Ok(())
    }

    pub fn route(&self, gsi: u32) -> Option<&RoutingEntry> {
        self.routing.iter().find(|e| e.gsi() == gsi)
    }

    /// Assert/deassert a GSI (`KVM_IRQ_LINE`, irqfd signal).
    /// An MSI route decodes to the delivery to queue on the
    /// addressed vCPU. An unrouted GSI (or, defensively, an
    /// irqchip route, which `set_routing` refuses to store)
    /// is `ENXIO`: with no in-kernel irqchip there is nothing
    /// to assert, and recording the level while answering
    /// success would tell the VMM an interrupt was delivered
    /// that no guest will ever see. Deasserting an MSI route
    /// is a no-op success (MSI is edge-delivered here; the
    /// level bit lives in the data word, see `decode_msi`).
    pub fn set_gsi_level(&mut self, gsi: u32, level: bool) -> KvmResult<Option<MsiDelivery>> {
        let route = self.route(gsi).copied();
        match route {
            Some(RoutingEntry::Msi {
                address_lo,
                address_hi,
                data,
                ..
            }) => {
                if level {
                    if !self.asserted_gsis.contains(&gsi) {
                        self.asserted_gsis.push(gsi);
                    }
                    decode_msi(address_lo, address_hi, data)
                } else {
                    self.asserted_gsis.retain(|&g| g != gsi);
                    Ok(None)
                }
            }
            _ => Err(Errno::Enxio),
        }
    }

    /// `KVM_SIGNAL_MSI`: decode the message for delivery to
    /// the vCPU it addresses. Unknown flag bits are `EINVAL`
    /// (Linux); `KVM_MSI_VALID_DEVID` is accepted and the
    /// devid ignored (no interrupt-remapping unit modelled,
    /// so it cannot change the destination).
    pub fn signal_msi(&self, msi: &KvmMsi) -> KvmResult<Option<MsiDelivery>> {
        if msi.flags & !KVM_MSI_VALID_DEVID != 0 {
            return Err(Errno::Einval);
        }
        decode_msi(msi.address_lo, msi.address_hi, msi.data)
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
    pub fn signal_irqfd(&mut self, fd: u32) -> Vec<MsiDelivery> {
        let gsis: Vec<u32> = self
            .irqfds
            .iter()
            .filter(|b| b.fd == fd)
            .map(|b| b.gsi)
            .collect();
        let mut out = Vec::new();
        for gsi in gsis {
            // An irqfd bound to an unrouted GSI delivers
            // nowhere; assign is refused at dispatch today,
            // so this only guards the internal table.
            if let Ok(Some(delivery)) = self.set_gsi_level(gsi, true) {
                out.push(delivery);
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
    fn pending_merges_and_orders() {
        let mut pending = PendingIrqs::default();
        assert!(pending.is_empty());
        for _ in 0..1000 {
            pending.push(PendingIrq::Vector(0x41));
            pending.push(PendingIrq::Vector(0xff));
            pending.push(PendingIrq::Nmi);
        }
        pending.push(PendingIrq::Msi {
            address_lo: 0xfee0_0000,
            address_hi: 0,
            data: 0x40,
        });
        // KVM_INTERRUPT: one waits, the last.
        pending.push(PendingIrq::External(0x60));
        pending.push(PendingIrq::External(0x30));
        assert_eq!(pending.len(), 6);
        assert!(pending.nmi());
        pending.nmi_in_progress();
        pending.take_nmi();
        assert!(!pending.nmi());
        for want in [0x30, 0xff, 0x41, 0x40] {
            assert_eq!(pending.vector(), Some(want));
            pending.take_vector(want);
        }
        assert_eq!(pending.vector(), None);
        assert!(pending.is_empty());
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
        // An irqchip-pin route cannot deliver without an
        // in-kernel irqchip: refused at install, table empty.
        assert_eq!(irq.set_routing(vec![msi, pin]), Err(Errno::Enxio));
        assert_eq!(irq.routing_len(), 0);
        irq.set_routing(vec![msi]).unwrap();
        assert_eq!(irq.routing_len(), 1);
        // MSI route decodes to the addressed vCPU (dest 0).
        assert_eq!(
            irq.set_gsi_level(24, true),
            Ok(Some(MsiDelivery {
                dest: MsiDest::Vcpu(0),
                irq: PendingIrq::Vector(0x41),
            }))
        );
        // Unrouted GSI: ENXIO, not recorded success.
        assert_eq!(irq.set_gsi_level(4, true), Err(Errno::Enxio));
        assert_eq!(irq.set_gsi_level(4, false), Err(Errno::Enxio));
        assert_eq!(irq.asserted_gsis(), &[24]);
        assert_eq!(irq.set_gsi_level(24, false), Ok(None));
        assert!(irq.asserted_gsis().is_empty());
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
        // Unrouted GSI: nothing queued, nothing recorded.
        assert!(irq.signal_irqfd(7).is_empty());
        assert!(irq.asserted_gsis().is_empty());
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
    fn msi_decode_destination_and_modes() {
        // Physical dest 3, fixed vector 0x41.
        assert_eq!(
            decode_msi(0xfee0_3000, 0, 0x41),
            Ok(Some(MsiDelivery {
                dest: MsiDest::Vcpu(3),
                irq: PendingIrq::Vector(0x41),
            }))
        );
        // Broadcast dest, NMI delivery mode (4 << 8).
        assert_eq!(
            decode_msi(0xfee0_ff00, 0, 4 << 8),
            Ok(Some(MsiDelivery {
                dest: MsiDest::Broadcast,
                irq: PendingIrq::Nmi,
            }))
        );
        // Level-triggered deassert delivers nothing; assert does.
        assert_eq!(decode_msi(0xfee0_0000, 0, 0x41 | (1 << 13)), Ok(None));
        assert!(decode_msi(0xfee0_0000, 0, 0x41 | (1 << 13) | (1 << 12))
            .unwrap()
            .is_some());
        // Bad prefix and exception-range vector: EINVAL.
        assert_eq!(decode_msi(0x1234_0000, 0, 0x41), Err(Errno::Einval));
        assert_eq!(decode_msi(0xfee0_0000, 0, 0x05), Err(Errno::Einval));
        // Logical dest, redirection hint, x2APIC extended dest,
        // lowest-priority/INIT/SIPI modes: ENOSYS, never a
        // plain vector to the wrong vCPU.
        assert_eq!(decode_msi(0xfee0_0004, 0, 0x41), Err(Errno::Enosys));
        assert_eq!(decode_msi(0xfee0_0008, 0, 0x41), Err(Errno::Enosys));
        assert_eq!(decode_msi(0xfee0_0000, 1, 0x41), Err(Errno::Enosys));
        for mode in [1u32, 2, 5, 6, 7] {
            assert_eq!(
                decode_msi(0xfee0_0000, 0, 0x41 | (mode << 8)),
                Err(Errno::Enosys)
            );
        }
        // SIGNAL_MSI flag validation.
        let mut msi = KvmMsi {
            address_lo: 0xfee0_0000,
            data: 0x41,
            flags: 1 << 3,
            ..Default::default()
        };
        let irq = IrqState::new();
        assert_eq!(irq.signal_msi(&msi), Err(Errno::Einval));
        msi.flags = KVM_MSI_VALID_DEVID;
        msi.devid = 9;
        assert!(irq.signal_msi(&msi).unwrap().is_some());
    }

    #[test]
    fn vector_bounds() {
        assert_eq!(validate_vector(0x41), Ok(0x41));
        assert_eq!(validate_vector(255), Ok(255));
        assert_eq!(validate_vector(256), Err(Errno::Einval));
    }
}

/// KVM IRQ routing entry validation (#3436; Linux
/// `kvm_set_irq_routing` / `kvm_irq_routing_entry`, virt/kvm/
/// irqchip.c): each GSI routes to an irqchip pin or an MSI; entries
/// are validated as a table (duplicate GSIs, pin ranges, MSI address
/// shape) before the routing table is swapped in, so a bad table
/// never partially replaces a good one.
pub const KVM_IRQ_ROUTING_S390_ADAPTER: u32 = 3;
pub const KVM_IRQ_ROUTING_HV_SINT: u32 = 4;
pub const KVM_IRQ_ROUTING_XEN_EVTCHN: u32 = 5;
pub const KVM_IRQ_ROUTING_GUEST_MSI: u32 = 6;

pub const KVM_IRQCHIP_PIC_MASTER: u32 = 0;
pub const KVM_IRQCHIP_PIC_SLAVE: u32 = 1;
pub const KVM_IRQCHIP_IOAPIC: u32 = 2;
pub const KVM_IOAPIC_NUM_PINS: u32 = 24;
pub const KVM_PIC_NUM_PINS: u32 = 8;
pub const KVM_MAX_IRQ_ROUTES: u32 = 4096;

#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub struct KvmIrqRoutingEntryModel {
    pub gsi: u32,
    pub entry_type: u32,
    /// irqchip id (IRQCHIP type) or MSI address low bits carrier.
    pub chip_or_addr_lo: u32,
    /// pin (IRQCHIP) or MSI data.
    pub pin_or_data: u32,
    pub msi_addr_hi: u32,
    pub flags: u32,
}

#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub enum KvmIrqRoutingVerdict {
    Admit,
    RefuseTooManyRoutes,
    RefuseDuplicateGsi(u32),
    RefuseUnknownType(u32),
    RefuseBadChip(u32),
    RefuseBadPin(u32),
    RefuseBadMsiAddress,
    RefuseUnknownFlags(u32),
}

pub fn kvm_irq_routing_entry_verdict(entry: KvmIrqRoutingEntryModel) -> KvmIrqRoutingVerdict {
    if entry.flags != 0 {
        return KvmIrqRoutingVerdict::RefuseUnknownFlags(entry.flags);
    }
    match entry.entry_type {
        KVM_IRQ_ROUTING_IRQCHIP => {
            let pins = match entry.chip_or_addr_lo {
                KVM_IRQCHIP_PIC_MASTER | KVM_IRQCHIP_PIC_SLAVE => KVM_PIC_NUM_PINS,
                KVM_IRQCHIP_IOAPIC => KVM_IOAPIC_NUM_PINS,
                other => return KvmIrqRoutingVerdict::RefuseBadChip(other),
            };
            if entry.pin_or_data >= pins {
                return KvmIrqRoutingVerdict::RefuseBadPin(entry.pin_or_data);
            }
            KvmIrqRoutingVerdict::Admit
        }
        KVM_IRQ_ROUTING_MSI => {
            // MSI address must be in the 0xFEE0_0000 window shape.
            let addr = (u64::from(entry.msi_addr_hi) << 32) | u64::from(entry.chip_or_addr_lo);
            if addr & 0xFFF0_0000 != 0xFEE0_0000 {
                return KvmIrqRoutingVerdict::RefuseBadMsiAddress;
            }
            KvmIrqRoutingVerdict::Admit
        }
        other => KvmIrqRoutingVerdict::RefuseUnknownType(other),
    }
}

/// Whole-table validation: every entry valid and GSIs unique.
/// Linux swaps the table atomically only after full validation.
pub fn kvm_irq_routing_table_verdict(entries: &[KvmIrqRoutingEntryModel]) -> KvmIrqRoutingVerdict {
    if entries.len() > KVM_MAX_IRQ_ROUTES as usize {
        return KvmIrqRoutingVerdict::RefuseTooManyRoutes;
    }
    for (i, entry) in entries.iter().enumerate() {
        let verdict = kvm_irq_routing_entry_verdict(*entry);
        if verdict != KvmIrqRoutingVerdict::Admit {
            return verdict;
        }
        if entries[..i].iter().any(|e| e.gsi == entry.gsi) {
            return KvmIrqRoutingVerdict::RefuseDuplicateGsi(entry.gsi);
        }
    }
    KvmIrqRoutingVerdict::Admit
}

/// KVM_IRQ_LINE / KVM_IRQ_LINE_STATUS level decision: asserting a
/// level-triggered line that is already asserted is a no-op;
/// edge-triggered lines pulse. The status ioctl reports whether
/// the line is currently asserted at the irqchip.
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub enum KvmIrqLineAction {
    Assert,
    Deassert,
    Pulse,
    NoOpAlreadyAsserted,
    NoOpAlreadyDeasserted,
}

pub fn kvm_irq_line_action(
    level_triggered: bool,
    currently_asserted: bool,
    requested_level: u32,
) -> KvmIrqLineAction {
    if !level_triggered {
        return if requested_level > 0 {
            KvmIrqLineAction::Pulse
        } else {
            KvmIrqLineAction::NoOpAlreadyDeasserted
        };
    }
    match (currently_asserted, requested_level > 0) {
        (false, true) => KvmIrqLineAction::Assert,
        (true, false) => KvmIrqLineAction::Deassert,
        (true, true) => KvmIrqLineAction::NoOpAlreadyAsserted,
        (false, false) => KvmIrqLineAction::NoOpAlreadyDeasserted,
    }
}

#[cfg(test)]
mod wave3_kvm_irq_routing_tests {
    use super::*;

    fn ioapic_entry(gsi: u32, pin: u32) -> KvmIrqRoutingEntryModel {
        KvmIrqRoutingEntryModel {
            gsi,
            entry_type: KVM_IRQ_ROUTING_IRQCHIP,
            chip_or_addr_lo: KVM_IRQCHIP_IOAPIC,
            pin_or_data: pin,
            msi_addr_hi: 0,
            flags: 0,
        }
    }

    #[test]
    fn entry_validation() {
        assert_eq!(
            kvm_irq_routing_entry_verdict(ioapic_entry(5, 5)),
            KvmIrqRoutingVerdict::Admit
        );
        assert_eq!(
            kvm_irq_routing_entry_verdict(ioapic_entry(5, 24)),
            KvmIrqRoutingVerdict::RefuseBadPin(24)
        );
        let msi = KvmIrqRoutingEntryModel {
            gsi: 64,
            entry_type: KVM_IRQ_ROUTING_MSI,
            chip_or_addr_lo: 0xFEE0_0000,
            pin_or_data: 0x41,
            msi_addr_hi: 0,
            flags: 0,
        };
        assert_eq!(
            kvm_irq_routing_entry_verdict(msi),
            KvmIrqRoutingVerdict::Admit
        );
        let bad_msi = KvmIrqRoutingEntryModel {
            chip_or_addr_lo: 0x1234_0000,
            ..msi
        };
        assert_eq!(
            kvm_irq_routing_entry_verdict(bad_msi),
            KvmIrqRoutingVerdict::RefuseBadMsiAddress
        );
    }

    #[test]
    fn table_atomicity() {
        let table = [ioapic_entry(1, 1), ioapic_entry(2, 2)];
        assert_eq!(
            kvm_irq_routing_table_verdict(&table),
            KvmIrqRoutingVerdict::Admit
        );
        let dup = [ioapic_entry(1, 1), ioapic_entry(1, 2)];
        assert_eq!(
            kvm_irq_routing_table_verdict(&dup),
            KvmIrqRoutingVerdict::RefuseDuplicateGsi(1)
        );
    }

    #[test]
    fn line_actions() {
        assert_eq!(
            kvm_irq_line_action(true, false, 1),
            KvmIrqLineAction::Assert
        );
        assert_eq!(
            kvm_irq_line_action(true, true, 1),
            KvmIrqLineAction::NoOpAlreadyAsserted
        );
        assert_eq!(
            kvm_irq_line_action(false, false, 1),
            KvmIrqLineAction::Pulse
        );
    }
}
