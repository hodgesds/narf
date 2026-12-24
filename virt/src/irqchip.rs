// SPDX-License-Identifier: GPL-2.0-or-later
// SPDX-FileCopyrightText: NARF contributors
// Linux kernel credits: see LICENSES.md.

//! In-kernel irqchip foundations (P3b): `KVM_CREATE_IRQCHIP`
//! semantics and fixture-validated LAPIC / IOAPIC / 8259 PIC /
//! 8254 PIT register models.
//!
//! Spec: `virt/specification/irqchip-p3b.md`. Programme
//! tracker #3436, this slice #3547. P3a (userspace irqchip)
//! is #3544: `CREATE_IRQCHIP` there is honest `ENOSYS` and
//! `KVM_CAP_IRQCHIP`/`KVM_CAP_PIT` answer 0. **Landing these
//! models flips neither** — caps flip only when guest-visible
//! delivery works end to end (exit-path MMIO/PIO routing into
//! the models, then APICv/AVIC or exit-based injection).
//! Hardware untested; no guest has run against this code.
//!
//! Provenance, nothing invented:
//!
//! - Ioctl numbers, capability ids and wire layouts
//!   (`kvm_irqchip` 520 B, `kvm_pic_state` 16 B,
//!   `kvm_ioapic_state` 216 B, `kvm_lapic_state` 1024 B,
//!   `kvm_pit_config` 64 B, `kvm_pit_state2` 112 B) verified
//!   against the system UAPI headers (`linux/kvm.h`,
//!   `asm/kvm.h`) with a C `sizeof`/`offsetof` probe,
//!   2026-12-12, same method as #3544's `abi.rs`.
//! - LAPIC register offsets and bit meanings: Intel SDM
//!   Vol. 3, Ch. 12 (APIC). xAPIC MMIO base `0xFEE0_0000`,
//!   registers 16-byte spaced, 32-bit accesses.
//! - IOAPIC: Intel 82093AA datasheet register map
//!   (IOREGSEL `0x00`, IOWIN `0x10`, ID/VER/ARB,
//!   redirection table at `0x10 + 2*pin`), MMIO base
//!   `0xFEC0_0000`, 24 pins (`KVM_IOAPIC_NUM_PINS`).
//! - PIC: Intel 8259A datasheet (ICW1-4, OCW1-3, cascade on
//!   IRQ2, ELCR at `0x4D0/0x4D1` per PIIX).
//! - PIT: Intel 8254 datasheet (ports `0x40..0x43`, input
//!   clock 1.193182 MHz — the same constant the host PIT
//!   driver in `arch/src/x86_64/pit.rs` uses).

use crate::abi::{Errno, KvmResult};

// ── ABI numbers (probe-verified, see header) ─────────────────

/// `KVM_CREATE_IRQCHIP` = `_IO(KVMIO, 0x60)` (already named
/// in #3544's abi.rs; restated in the const fixtures below).
/// `KVM_GET_IRQCHIP` = `_IOWR(KVMIO, 0x62, kvm_irqchip)`.
pub const KVM_GET_IRQCHIP: u32 = 0xC208_AE62;
/// `KVM_SET_IRQCHIP` = `_IOR(KVMIO, 0x63, kvm_irqchip)` —
/// the direction bit is a historical Linux quirk (it is a
/// write in effect); transcribed as-is, do not "fix".
pub const KVM_SET_IRQCHIP: u32 = 0x8208_AE63;
/// `KVM_CREATE_PIT2` = `_IOW(KVMIO, 0x77, kvm_pit_config)`.
pub const KVM_CREATE_PIT2: u32 = 0x4040_AE77;
/// `KVM_GET_PIT2` = `_IOR(KVMIO, 0x9f, kvm_pit_state2)`.
pub const KVM_GET_PIT2: u32 = 0x8070_AE9F;
/// `KVM_SET_PIT2` = `_IOW(KVMIO, 0xa0, kvm_pit_state2)`.
pub const KVM_SET_PIT2: u32 = 0x4070_AEA0;
/// `KVM_GET_LAPIC` = `_IOR(KVMIO, 0x8e, kvm_lapic_state)`.
pub const KVM_GET_LAPIC: u32 = 0x8400_AE8E;
/// `KVM_SET_LAPIC` = `_IOW(KVMIO, 0x8f, kvm_lapic_state)`.
pub const KVM_SET_LAPIC: u32 = 0x4400_AE8F;

/// Capability ids. All answer 0 in dispatch until delivery
/// is wired (see header); named here so the flip is one
/// reviewed change, not a search-and-replace.
pub const KVM_CAP_PIT2: u32 = 33;
pub const KVM_CAP_SPLIT_IRQCHIP: u32 = 121;

/// `kvm_pit_config.flags`: the only defined bit. A dummy
/// speaker PIT (channel 2 gate readable, no audible output).
pub const KVM_PIT_SPEAKER_DUMMY: u32 = 1;

/// Chip ids for GET/SET_IRQCHIP (`asm/kvm.h`).
pub const KVM_IRQCHIP_PIC_MASTER: u32 = 0;
pub const KVM_IRQCHIP_PIC_SLAVE: u32 = 1;
pub const KVM_IRQCHIP_IOAPIC: u32 = 2;
pub const KVM_NR_IRQCHIPS: u32 = 3;

/// Wire sizes (probe-verified).
pub const KVM_IRQCHIP_SIZE: usize = 520;
pub const KVM_PIC_STATE_SIZE: usize = 16;
pub const KVM_IOAPIC_STATE_SIZE: usize = 216;
pub const KVM_LAPIC_STATE_SIZE: usize = 1024;
pub const KVM_PIT_CONFIG_SIZE: usize = 64;
pub const KVM_PIT_STATE2_SIZE: usize = 112;

const _: () = {
    // _IOC encoding cross-checks against the probe values.
    assert!(KVM_GET_IRQCHIP == (3 << 30) | (520 << 16) | (0xAE << 8) | 0x62);
    assert!(KVM_SET_IRQCHIP == (2 << 30) | (520 << 16) | (0xAE << 8) | 0x63);
    assert!(KVM_CREATE_PIT2 == (1 << 30) | (64 << 16) | (0xAE << 8) | 0x77);
    assert!(KVM_GET_LAPIC == (2 << 30) | (1024 << 16) | (0xAE << 8) | 0x8e);
    assert!(KVM_SET_LAPIC == (1 << 30) | (1024 << 16) | (0xAE << 8) | 0x8f);
};

// ── CREATE_IRQCHIP state machine ─────────────────────────────

/// Per-VM irqchip existence. Linux semantics modelled:
/// creation is once-only (second `KVM_CREATE_IRQCHIP` is
/// `EEXIST`), it instantiates PIC master + slave + IOAPIC
/// and a LAPIC per vCPU (existing and future), and it is
/// the point after which GSI routing entries naming irqchip
/// pins can deliver. Split irqchip (`KVM_CAP_SPLIT_IRQCHIP`,
/// userspace IOAPIC/PIC + in-kernel LAPIC) is not modelled
/// and stays unadvertised.
#[derive(Copy, Clone, Debug, Default, PartialEq, Eq)]
pub enum IrqchipState {
    #[default]
    Absent,
    Created,
}

/// One default GSI route. Linux
/// `kvm_setup_default_irq_routing` installs, for each GSI,
/// routes to the IOAPIC pin and (for the low GSIs) the PIC
/// pin, so a VMM that never calls `KVM_SET_GSI_ROUTING`
/// still gets legacy delivery. Multiple entries may share a
/// GSI in Linux — note this conflicts with #3544's
/// `IrqState::set_routing`, which rejects duplicate GSIs as
/// a deliberate deviation; integration must relax that for
/// irqchip routes or default routing cannot be represented.
/// Recorded here, not silently resolved.
#[derive(Copy, Clone, Debug, PartialEq, Eq)]
pub struct DefaultRoute {
    pub gsi: u32,
    pub chip: u32,
    pub pin: u32,
}

/// The default routing table CREATE_IRQCHIP installs:
/// GSI 0..24 to IOAPIC pins 0..24; GSI 0..8 also to PIC
/// master pins 0..8 except the cascade line; GSI 8..16 also
/// to PIC slave pins 0..8. (GSI 2 is the cascade input on
/// the master, not a device line, so no PIC route for it —
/// the classic IRQ2/IRQ9 redirection is the VMM's routing
/// choice, not a default we invent.)
pub fn default_routing() -> [DefaultRoute; 24 + 7 + 8] {
    let mut routes = [DefaultRoute {
        gsi: 0,
        chip: 0,
        pin: 0,
    }; 39];
    let mut i = 0;
    let mut gsi = 0;
    while gsi < 24 {
        routes[i] = DefaultRoute {
            gsi,
            chip: KVM_IRQCHIP_IOAPIC,
            pin: gsi,
        };
        i += 1;
        gsi += 1;
    }
    gsi = 0;
    while gsi < 8 {
        if gsi != 2 {
            routes[i] = DefaultRoute {
                gsi,
                chip: KVM_IRQCHIP_PIC_MASTER,
                pin: gsi,
            };
            i += 1;
        }
        gsi += 1;
    }
    gsi = 8;
    while gsi < 16 {
        routes[i] = DefaultRoute {
            gsi,
            chip: KVM_IRQCHIP_PIC_SLAVE,
            pin: gsi - 8,
        };
        i += 1;
        gsi += 1;
    }
    routes
}

// ── LAPIC ────────────────────────────────────────────────────

pub const LAPIC_MMIO_BASE: u64 = 0xFEE0_0000;
pub const IOAPIC_MMIO_BASE: u64 = 0xFEC0_0000;

/// LAPIC register offsets (SDM Table 12-1). Registers are
/// 32-bit, 16-byte spaced; unlisted offsets in the page are
/// reserved (read 0, write ignored — SDM: reserved bits/
/// registers must not fault the guest into a triple fault
/// for a stray access; Linux KVM likewise ignores).
pub mod lapic_reg {
    pub const ID: u32 = 0x020;
    pub const VERSION: u32 = 0x030;
    pub const TPR: u32 = 0x080;
    pub const APR: u32 = 0x090;
    pub const PPR: u32 = 0x0A0;
    pub const EOI: u32 = 0x0B0;
    pub const LDR: u32 = 0x0D0;
    pub const DFR: u32 = 0x0E0;
    pub const SVR: u32 = 0x0F0;
    pub const ISR_BASE: u32 = 0x100;
    pub const TMR_BASE: u32 = 0x180;
    pub const IRR_BASE: u32 = 0x200;
    pub const ESR: u32 = 0x280;
    pub const ICR_LO: u32 = 0x300;
    pub const ICR_HI: u32 = 0x310;
    pub const LVT_TIMER: u32 = 0x320;
    pub const LVT_THERMAL: u32 = 0x330;
    pub const LVT_PERF: u32 = 0x340;
    pub const LVT_LINT0: u32 = 0x350;
    pub const LVT_LINT1: u32 = 0x360;
    pub const LVT_ERROR: u32 = 0x370;
    pub const TIMER_INIT: u32 = 0x380;
    pub const TIMER_CURRENT: u32 = 0x390;
    pub const TIMER_DIVIDE: u32 = 0x3E0;
}

/// Delivery modes (ICR / redirection entry bits 10:8).
#[derive(Copy, Clone, Debug, PartialEq, Eq)]
pub enum DeliveryMode {
    Fixed = 0,
    LowestPriority = 1,
    Smi = 2,
    Nmi = 4,
    Init = 5,
    StartUp = 6,
    ExtInt = 7,
}

impl DeliveryMode {
    pub fn from_bits(bits: u32) -> Option<Self> {
        Some(match bits & 7 {
            0 => Self::Fixed,
            1 => Self::LowestPriority,
            2 => Self::Smi,
            4 => Self::Nmi,
            5 => Self::Init,
            6 => Self::StartUp,
            7 => Self::ExtInt,
            _ => return None,
        })
    }
}

/// What accepting an interrupt did. NMI/INIT/SIPI/SMI are
/// events for the vCPU backend, not IRR bits; ExtInt means
/// "ask the PIC" (the INTA cycle), modelled as an event so
/// the caller can run [`PicPair::inta`].
#[derive(Copy, Clone, Debug, PartialEq, Eq)]
pub enum LapicEvent {
    /// Vector queued in IRR.
    Queued(u8),
    Nmi,
    Init,
    /// SIPI with its startup page vector.
    Sipi(u8),
    Smi,
    ExtInt,
    /// Masked, disabled, wrong destination, or reserved
    /// vector: dropped, as hardware drops it.
    Dropped,
}

/// One vCPU's local APIC. State is the register file;
/// delivery *timing* (when IRR becomes ISR — interrupt
/// acceptance at guest entry, IF/STI shadow, etc.) belongs
/// to the execution backend, which calls
/// [`Lapic::accept_next`] when it can inject.
#[derive(Clone, Debug)]
pub struct Lapic {
    pub id: u8,
    /// Version register low byte. 0x14 is a common xAPIC
    /// version (SDM example); it is a model default the
    /// backend may override to match the host, not a claim
    /// about silicon. Max LVT entry (bits 23:16) is 5
    /// (timer/thermal/perf/LINT0/LINT1/error).
    pub version: u8,
    tpr: u8,
    ldr: u32,
    dfr: u32,
    svr: u32,
    isr: [u32; 8],
    tmr: [u32; 8],
    irr: [u32; 8],
    esr: u32,
    icr_lo: u32,
    icr_hi: u32,
    lvt: [u32; 6],
    timer_init: u32,
    timer_current: u32,
    timer_divide: u32,
}

impl Lapic {
    /// Reset state (SDM Table 12-4-ish): SVR vector 0xFF,
    /// APIC software-disabled until the guest sets SVR bit
    /// 8; DFR all-ones (flat model); LVT entries masked;
    /// TPR 0. IA32_APIC_BASE enable is the backend's MSR
    /// state, not modelled here.
    pub fn new(id: u8) -> Self {
        Self {
            id,
            version: 0x14,
            tpr: 0,
            ldr: 0,
            dfr: 0xFFFF_FFFF,
            svr: 0xFF,
            isr: [0; 8],
            tmr: [0; 8],
            irr: [0; 8],
            esr: 0,
            icr_lo: 0,
            icr_hi: 0,
            // Mask bit (16) set on every LVT entry at reset.
            lvt: [1 << 16; 6],
            timer_init: 0,
            timer_current: 0,
            timer_divide: 0,
        }
    }

    pub fn software_enabled(&self) -> bool {
        self.svr & (1 << 8) != 0
    }

    fn highest_set(bits: &[u32; 8]) -> Option<u8> {
        (0..8).rev().find_map(|word| {
            let w = bits[word];
            (w != 0).then(|| (word as u8) * 32 + (31 - w.leading_zeros() as u8))
        })
    }

    /// Processor priority: max(TPR class, highest ISR
    /// class), SDM §12.8.3.1. Classes are vector >> 4; PPR
    /// reads back class << 4.
    pub fn ppr(&self) -> u8 {
        let isr_class = Self::highest_set(&self.isr).map_or(0, |v| v >> 4);
        let tpr_class = self.tpr >> 4;
        isr_class.max(tpr_class) << 4
    }

    /// Destination match for a physical/logical destination
    /// field. Physical: id or broadcast 0xFF. Logical flat
    /// (DFR all-ones): LDR bits 31:24 are the logical id
    /// bitmap. Cluster model is not modelled (DFR != all
    /// ones answers no-match rather than guessing) —
    /// recorded limitation; guests on flat model are the
    /// overwhelming case and Linux KVM's logical delivery
    /// can be mirrored when a guest needs cluster.
    pub fn dest_matches(&self, dest: u8, logical: bool) -> bool {
        if !logical {
            dest == self.id || dest == 0xFF
        } else if self.dfr == 0xFFFF_FFFF {
            let logical_id = (self.ldr >> 24) as u8;
            logical_id & dest != 0
        } else {
            false
        }
    }

    /// Accept an interrupt message (from IOAPIC, PIC via
    /// ExtInt/INTA, MSI, or another LAPIC's ICR). Fixed /
    /// lowest-priority queue the vector in IRR if the APIC
    /// is software-enabled and the vector is deliverable
    /// (>= 16; vectors 0..16 are reserved and dropped, SDM
    /// §12.5). Lowest-priority destination *selection*
    /// among LAPICs is the caller's job (it owns the set);
    /// here it queues like fixed once selected.
    pub fn accept(&mut self, mode: DeliveryMode, vector: u8, level_triggered: bool) -> LapicEvent {
        match mode {
            DeliveryMode::Nmi => LapicEvent::Nmi,
            DeliveryMode::Init => LapicEvent::Init,
            DeliveryMode::StartUp => LapicEvent::Sipi(vector),
            DeliveryMode::Smi => LapicEvent::Smi,
            DeliveryMode::ExtInt => LapicEvent::ExtInt,
            DeliveryMode::Fixed | DeliveryMode::LowestPriority => {
                if !self.software_enabled() || vector < 16 {
                    return LapicEvent::Dropped;
                }
                let (word, bit) = ((vector / 32) as usize, vector % 32);
                self.irr[word] |= 1 << bit;
                if level_triggered {
                    self.tmr[word] |= 1 << bit;
                } else {
                    self.tmr[word] &= !(1 << bit);
                }
                LapicEvent::Queued(vector)
            }
        }
    }

    /// Highest IRR vector that outranks PPR, i.e. what the
    /// backend may inject at the next entry. Does not
    /// mutate; [`Self::accept_next`] commits IRR -> ISR.
    pub fn pending_vector(&self) -> Option<u8> {
        if !self.software_enabled() {
            return None;
        }
        let v = Self::highest_set(&self.irr)?;
        ((v >> 4) > (self.ppr() >> 4)).then_some(v)
    }

    /// Commit injection: move the pending vector IRR -> ISR.
    /// Returns the vector and whether it was level-triggered
    /// (TMR bit) — level vectors need an IOAPIC EOI
    /// broadcast when the guest writes EOI, edge do not.
    pub fn accept_next(&mut self) -> Option<(u8, bool)> {
        let v = self.pending_vector()?;
        let (word, bit) = ((v / 32) as usize, v % 32);
        self.irr[word] &= !(1 << bit);
        self.isr[word] |= 1 << bit;
        Some((v, self.tmr[word] & (1 << bit) != 0))
    }

    /// EOI write: clear the highest ISR bit. Returns the
    /// vector cleared and its trigger mode so the caller can
    /// broadcast EOI to the IOAPIC for level-triggered
    /// vectors (SDM §12.8.5; the IOAPIC matches by vector).
    pub fn eoi(&mut self) -> Option<(u8, bool)> {
        let v = Self::highest_set(&self.isr)?;
        let (word, bit) = ((v / 32) as usize, v % 32);
        self.isr[word] &= !(1 << bit);
        Some((v, self.tmr[word] & (1 << bit) != 0))
    }

    /// MMIO read. `offset` is page-relative; non-16-aligned
    /// or reserved offsets read 0.
    pub fn read(&self, offset: u32) -> u32 {
        use lapic_reg::*;
        match offset {
            ID => (self.id as u32) << 24,
            VERSION => (5 << 16) | self.version as u32,
            TPR => self.tpr as u32,
            APR => self.ppr() as u32,
            PPR => self.ppr() as u32,
            LDR => self.ldr,
            DFR => self.dfr,
            SVR => self.svr,
            ESR => self.esr,
            ICR_LO => self.icr_lo,
            ICR_HI => self.icr_hi,
            TIMER_INIT => self.timer_init,
            TIMER_CURRENT => self.timer_current,
            TIMER_DIVIDE => self.timer_divide,
            o if (ISR_BASE..ISR_BASE + 0x80).contains(&o) && o % 16 == 0 => {
                self.isr[((o - ISR_BASE) / 16) as usize]
            }
            o if (TMR_BASE..TMR_BASE + 0x80).contains(&o) && o % 16 == 0 => {
                self.tmr[((o - TMR_BASE) / 16) as usize]
            }
            o if (IRR_BASE..IRR_BASE + 0x80).contains(&o) && o % 16 == 0 => {
                self.irr[((o - IRR_BASE) / 16) as usize]
            }
            o if (LVT_TIMER..=LVT_ERROR).contains(&o) && o % 16 == 0 => {
                self.lvt[((o - LVT_TIMER) / 16) as usize]
            }
            _ => 0,
        }
    }

    /// MMIO write. Returns an event when the write itself
    /// generates one: EOI (with the cleared vector/trigger),
    /// or an ICR send the caller must route to destination
    /// LAPICs. ICR destination/shorthand decoding is
    /// returned raw for the caller, which owns the LAPIC set.
    pub fn write(&mut self, offset: u32, value: u32) -> LapicWrite {
        use lapic_reg::*;
        match offset {
            TPR => self.tpr = value as u8,
            EOI => {
                return match self.eoi() {
                    Some((vector, level)) => LapicWrite::Eoi { vector, level },
                    None => LapicWrite::None,
                }
            }
            LDR => self.ldr = value & 0xFF00_0000,
            DFR => self.dfr = value | 0x0FFF_FFFF,
            SVR => self.svr = value & 0x1FF,
            ESR => self.esr = 0,
            ICR_HI => self.icr_hi = value & 0xFF00_0000,
            ICR_LO => {
                self.icr_lo = value;
                return LapicWrite::IcrSend {
                    dest: (self.icr_hi >> 24) as u8,
                    vector: value as u8,
                    mode: DeliveryMode::from_bits(value >> 8).unwrap_or(DeliveryMode::Fixed),
                    logical: value & (1 << 11) != 0,
                    level_assert: value & (1 << 14) != 0,
                    level_triggered: value & (1 << 15) != 0,
                    shorthand: ((value >> 18) & 3) as u8,
                };
            }
            TIMER_INIT => {
                self.timer_init = value;
                self.timer_current = value;
            }
            TIMER_DIVIDE => self.timer_divide = value & 0xB,
            o if (LVT_TIMER..=LVT_ERROR).contains(&o) && o % 16 == 0 => {
                self.lvt[((o - LVT_TIMER) / 16) as usize] = value;
            }
            // ID/VERSION/PPR/ISR/TMR/IRR/TIMER_CURRENT and
            // reserved offsets: read-only or reserved,
            // writes ignored (SDM).
            _ => {}
        }
        LapicWrite::None
    }

    /// `kvm_lapic_state` image: the 1024-byte register page
    /// at 16-byte spacing, exactly the MMIO layout. GET
    /// serialises through `read`, SET restores through the
    /// writable subset (ISR/IRR/TMR restored directly —
    /// migration state must be exact, unlike guest writes).
    pub fn save(&self) -> [u8; KVM_LAPIC_STATE_SIZE] {
        let mut out = [0u8; KVM_LAPIC_STATE_SIZE];
        let mut offset = 0u32;
        while (offset as usize) < KVM_LAPIC_STATE_SIZE {
            let v = self.read(offset).to_le_bytes();
            out[offset as usize..offset as usize + 4].copy_from_slice(&v);
            offset += 16;
        }
        out
    }

    pub fn restore(&mut self, image: &[u8]) -> KvmResult<()> {
        if image.len() < KVM_LAPIC_STATE_SIZE {
            return Err(Errno::Einval);
        }
        let word = |offset: usize| {
            u32::from_le_bytes([
                image[offset],
                image[offset + 1],
                image[offset + 2],
                image[offset + 3],
            ])
        };
        use lapic_reg::*;
        self.tpr = word(TPR as usize) as u8;
        self.ldr = word(LDR as usize);
        self.dfr = word(DFR as usize);
        self.svr = word(SVR as usize);
        for i in 0..8 {
            self.isr[i] = word(ISR_BASE as usize + i * 16);
            self.tmr[i] = word(TMR_BASE as usize + i * 16);
            self.irr[i] = word(IRR_BASE as usize + i * 16);
        }
        self.esr = word(ESR as usize);
        self.icr_lo = word(ICR_LO as usize);
        self.icr_hi = word(ICR_HI as usize);
        for i in 0..6 {
            self.lvt[i] = word(LVT_TIMER as usize + i * 16);
        }
        self.timer_init = word(TIMER_INIT as usize);
        self.timer_current = word(TIMER_CURRENT as usize);
        self.timer_divide = word(TIMER_DIVIDE as usize);
        Ok(())
    }
}

/// Side effect of a LAPIC MMIO write (see [`Lapic::write`]).
#[derive(Copy, Clone, Debug, PartialEq, Eq)]
pub enum LapicWrite {
    None,
    Eoi {
        vector: u8,
        level: bool,
    },
    IcrSend {
        dest: u8,
        vector: u8,
        mode: DeliveryMode,
        logical: bool,
        level_assert: bool,
        level_triggered: bool,
        /// 0 = destination field, 1 = self, 2 = all incl.
        /// self, 3 = all excl. self (SDM ICR bits 19:18).
        shorthand: u8,
    },
}

// ── IOAPIC ───────────────────────────────────────────────────

pub const IOAPIC_PINS: usize = 24;

/// One redirection table entry, decoded. Bit layout per
/// 82093AA: vector 7:0, delivery mode 10:8, dest mode 11,
/// delivery status 12 (read-only), polarity 13, remote IRR
/// 14 (read-only, level only), trigger mode 15, mask 16,
/// destination 63:56.
#[derive(Copy, Clone, Debug, PartialEq, Eq)]
pub struct RedirEntry {
    pub vector: u8,
    pub mode: DeliveryMode,
    pub logical_dest: bool,
    pub active_low: bool,
    pub remote_irr: bool,
    pub level_triggered: bool,
    pub masked: bool,
    pub dest: u8,
}

impl Default for RedirEntry {
    /// Reset: masked, vector 0 (82093AA reset state).
    fn default() -> Self {
        Self {
            vector: 0,
            mode: DeliveryMode::Fixed,
            logical_dest: false,
            active_low: false,
            remote_irr: false,
            level_triggered: false,
            masked: true,
            dest: 0,
        }
    }
}

impl RedirEntry {
    pub fn bits(&self) -> u64 {
        (self.vector as u64)
            | ((self.mode as u64) << 8)
            | ((self.logical_dest as u64) << 11)
            | ((self.active_low as u64) << 13)
            | ((self.remote_irr as u64) << 14)
            | ((self.level_triggered as u64) << 15)
            | ((self.masked as u64) << 16)
            | ((self.dest as u64) << 56)
    }

    pub fn from_bits(bits: u64) -> Self {
        Self {
            vector: bits as u8,
            mode: DeliveryMode::from_bits((bits >> 8) as u32).unwrap_or(DeliveryMode::Fixed),
            logical_dest: bits & (1 << 11) != 0,
            active_low: bits & (1 << 13) != 0,
            remote_irr: bits & (1 << 14) != 0,
            level_triggered: bits & (1 << 15) != 0,
            masked: bits & (1 << 16) != 0,
            dest: (bits >> 56) as u8,
        }
    }
}

/// A delivery the IOAPIC wants made to a LAPIC (or LAPIC
/// set, for logical/lowest-priority). The caller routes it.
#[derive(Copy, Clone, Debug, PartialEq, Eq)]
pub struct Delivery {
    pub pin: u8,
    pub dest: u8,
    pub logical_dest: bool,
    pub mode: DeliveryMode,
    pub vector: u8,
    pub level_triggered: bool,
}

#[derive(Clone, Debug)]
pub struct Ioapic {
    pub id: u8,
    /// Version byte. 0x11 is the 82093AA version; newer
    /// chipsets report 0x20. Model default, backend may
    /// override — not a silicon claim.
    pub version: u8,
    ioregsel: u32,
    /// Raw pin input levels (before polarity).
    pin_level: [bool; IOAPIC_PINS],
    entries: [RedirEntry; IOAPIC_PINS],
}

impl Default for Ioapic {
    fn default() -> Self {
        Self::new()
    }
}

impl Ioapic {
    pub fn new() -> Self {
        Self {
            id: 0,
            version: 0x11,
            ioregsel: 0,
            pin_level: [false; IOAPIC_PINS],
            entries: [RedirEntry::default(); IOAPIC_PINS],
        }
    }

    pub fn entry(&self, pin: usize) -> Option<RedirEntry> {
        self.entries.get(pin).copied()
    }

    fn pin_asserted(&self, pin: usize) -> bool {
        // Polarity: active-low inverts the raw level.
        self.pin_level[pin] != self.entries[pin].active_low
    }

    /// Drive a pin to `level` (raw electrical level). Edge
    /// entries deliver on the asserted transition; level
    /// entries deliver while asserted and unmasked and not
    /// already in service (remote IRR). Returns the delivery
    /// to make, if any. Masked pins record level (so
    /// unmasking a still-asserted level pin delivers, as
    /// hardware does) but do not deliver.
    pub fn set_pin(&mut self, pin: usize, level: bool) -> Option<Delivery> {
        if pin >= IOAPIC_PINS {
            return None;
        }
        let was = self.pin_asserted(pin);
        self.pin_level[pin] = level;
        let now = self.pin_asserted(pin);
        let entry = self.entries[pin];
        if entry.masked || !now {
            return None;
        }
        if entry.level_triggered {
            if entry.remote_irr {
                return None;
            }
            self.entries[pin].remote_irr = true;
        } else if was {
            return None; // no edge
        }
        Some(Delivery {
            pin: pin as u8,
            dest: entry.dest,
            logical_dest: entry.logical_dest,
            mode: entry.mode,
            vector: entry.vector,
            level_triggered: entry.level_triggered,
        })
    }

    /// LAPIC EOI broadcast for `vector`: clear remote IRR on
    /// every level entry with that vector; if the pin is
    /// still asserted, redeliver (the level-triggered
    /// contract — this is what stops interrupt storms from
    /// becoming lost interrupts).
    pub fn eoi(&mut self, vector: u8) -> Option<Delivery> {
        let mut redeliver = None;
        for pin in 0..IOAPIC_PINS {
            let entry = self.entries[pin];
            if entry.level_triggered && entry.remote_irr && entry.vector == vector {
                self.entries[pin].remote_irr = false;
                if !entry.masked && self.pin_asserted(pin) && redeliver.is_none() {
                    self.entries[pin].remote_irr = true;
                    redeliver = Some(Delivery {
                        pin: pin as u8,
                        dest: entry.dest,
                        logical_dest: entry.logical_dest,
                        mode: entry.mode,
                        vector: entry.vector,
                        level_triggered: true,
                    });
                }
            }
        }
        redeliver
    }

    /// MMIO read: offset 0x00 = IOREGSEL, 0x10 = IOWIN.
    pub fn mmio_read(&self, offset: u32) -> u32 {
        match offset {
            0x00 => self.ioregsel,
            0x10 => self.reg_read(self.ioregsel),
            _ => 0,
        }
    }

    /// MMIO write. Writing a redirection entry that unmasks
    /// a still-asserted level pin delivers immediately;
    /// the delivery is returned for the caller to route.
    pub fn mmio_write(&mut self, offset: u32, value: u32) -> Option<Delivery> {
        match offset {
            0x00 => {
                self.ioregsel = value & 0xFF;
                None
            }
            0x10 => self.reg_write(self.ioregsel, value),
            _ => None,
        }
    }

    fn reg_read(&self, reg: u32) -> u32 {
        match reg {
            0x00 => (self.id as u32) << 24,
            // VER: max redirection entry (23) in bits 23:16.
            0x01 => ((IOAPIC_PINS as u32 - 1) << 16) | self.version as u32,
            0x02 => (self.id as u32) << 24, // ARB id mirrors ID
            0x10..=0x3F => {
                let pin = ((reg - 0x10) / 2) as usize;
                let bits = self.entries[pin].bits();
                if reg % 2 == 0 {
                    bits as u32
                } else {
                    (bits >> 32) as u32
                }
            }
            _ => 0,
        }
    }

    fn reg_write(&mut self, reg: u32, value: u32) -> Option<Delivery> {
        match reg {
            0x00 => {
                self.id = (value >> 24) as u8;
                None
            }
            0x10..=0x3F => {
                let pin = ((reg - 0x10) / 2) as usize;
                let mut bits = self.entries[pin].bits();
                if reg % 2 == 0 {
                    // Remote IRR / delivery status are
                    // read-only; preserve remote IRR.
                    let remote = bits & (1 << 14);
                    bits = (bits & 0xFFFF_FFFF_0000_0000) | value as u64;
                    bits = (bits & !(1 << 14)) | remote;
                } else {
                    bits = (bits & 0xFFFF_FFFF) | ((value as u64) << 32);
                }
                self.entries[pin] = RedirEntry::from_bits(bits);
                // Unmasking an asserted level pin delivers.
                let entry = self.entries[pin];
                if entry.level_triggered
                    && !entry.masked
                    && !entry.remote_irr
                    && self.pin_asserted(pin)
                {
                    self.entries[pin].remote_irr = true;
                    return Some(Delivery {
                        pin: pin as u8,
                        dest: entry.dest,
                        logical_dest: entry.logical_dest,
                        mode: entry.mode,
                        vector: entry.vector,
                        level_triggered: true,
                    });
                }
                None
            }
            _ => None,
        }
    }

    /// `kvm_ioapic_state` image (216 B): base_address u64,
    /// ioregsel u32, id u32, irr u32, pad u32, then 24
    /// redirection entries as u64 (offsets probe-verified:
    /// irr at 16, redirtbl at 24). `irr` is the raw pin
    /// level bitmap.
    pub fn save(&self) -> [u8; KVM_IOAPIC_STATE_SIZE] {
        let mut out = [0u8; KVM_IOAPIC_STATE_SIZE];
        out[0..8].copy_from_slice(&IOAPIC_MMIO_BASE.to_le_bytes());
        out[8..12].copy_from_slice(&self.ioregsel.to_le_bytes());
        out[12..16].copy_from_slice(&(self.id as u32).to_le_bytes());
        let mut irr = 0u32;
        for (pin, &level) in self.pin_level.iter().enumerate() {
            if level {
                irr |= 1 << pin;
            }
        }
        out[16..20].copy_from_slice(&irr.to_le_bytes());
        for (pin, entry) in self.entries.iter().enumerate() {
            out[24 + pin * 8..32 + pin * 8].copy_from_slice(&entry.bits().to_le_bytes());
        }
        out
    }

    pub fn restore(&mut self, image: &[u8]) -> KvmResult<()> {
        if image.len() < KVM_IOAPIC_STATE_SIZE {
            return Err(Errno::Einval);
        }
        let word32 =
            |o: usize| u32::from_le_bytes([image[o], image[o + 1], image[o + 2], image[o + 3]]);
        self.ioregsel = word32(8);
        self.id = word32(12) as u8;
        let irr = word32(16);
        for pin in 0..IOAPIC_PINS {
            self.pin_level[pin] = irr & (1 << pin) != 0;
            let mut b = [0u8; 8];
            b.copy_from_slice(&image[24 + pin * 8..32 + pin * 8]);
            self.entries[pin] = RedirEntry::from_bits(u64::from_le_bytes(b));
        }
        Ok(())
    }
}

// ── 8259 PIC pair ────────────────────────────────────────────

/// One 8259A. Ports: command/status and data (master
/// 0x20/0x21, slave 0xA0/0xA1), ELCR (0x4D0/0x4D1).
/// Initialisation is the ICW1..ICW4 sequence; after it,
/// command writes are OCW2/OCW3 and data writes are OCW1
/// (mask). Priority: IRQ0 highest .. IRQ7 lowest, rotated
/// by `priority_add` (specific rotation / rotate-on-EOI).
#[derive(Clone, Debug)]
pub struct Pic {
    pub irr: u8,
    pub imr: u8,
    pub isr: u8,
    last_irr: u8,
    pub irq_base: u8,
    read_isr: bool,
    special_mask: bool,
    init_state: u8,
    auto_eoi: bool,
    rotate_on_auto_eoi: bool,
    special_fully_nested: bool,
    init4: bool,
    pub elcr: u8,
    pub elcr_mask: u8,
    priority_add: u8,
    /// Cascade identity: slave id expected on IRQ2 (master)
    /// / own id (slave), from ICW3.
    cascade: u8,
}

impl Default for Pic {
    fn default() -> Self {
        Self::new()
    }
}

impl Pic {
    pub fn new() -> Self {
        Self {
            irr: 0,
            imr: 0xFF,
            isr: 0,
            last_irr: 0,
            irq_base: 0,
            read_isr: false,
            special_mask: false,
            init_state: 0,
            auto_eoi: false,
            rotate_on_auto_eoi: false,
            special_fully_nested: false,
            init4: false,
            elcr: 0,
            elcr_mask: 0,
            priority_add: 0,
            cascade: 0,
        }
    }

    fn priority(&self, irq: u8) -> u8 {
        (irq + 8 - self.priority_add) & 7
    }

    /// Highest-priority unmasked IRR line that outranks
    /// everything in service (fully-nested rule; special
    /// mask mode lets same/lower priority through for lines
    /// not masked — modelled via the mask check only, the
    /// SFNM slave-priority refinement is recorded as a
    /// limitation in the spec).
    pub fn pending(&self) -> Option<u8> {
        let candidates = self.irr & !self.imr;
        let mut best: Option<u8> = None;
        for irq in 0..8u8 {
            if candidates & (1 << irq) == 0 {
                continue;
            }
            if !self.special_mask {
                let in_service_higher = (0..8u8)
                    .any(|s| self.isr & (1 << s) != 0 && self.priority(s) <= self.priority(irq));
                if in_service_higher {
                    continue;
                }
            }
            if best.is_none_or(|b| self.priority(irq) < self.priority(b)) {
                best = Some(irq);
            }
        }
        best
    }

    /// Drive an input line. Edge lines (ELCR bit clear)
    /// latch IRR on the rising edge; level lines follow the
    /// level. `last_irr` is the edge detector state, as in
    /// `kvm_pic_state`.
    pub fn set_line(&mut self, irq: u8, level: bool) {
        if irq >= 8 {
            return;
        }
        let bit = 1 << irq;
        if self.elcr & bit != 0 {
            if level {
                self.irr |= bit;
            } else {
                self.irr &= !bit;
            }
        } else if level && self.last_irr & bit == 0 {
            self.irr |= bit;
        }
        if level {
            self.last_irr |= bit;
        } else {
            self.last_irr &= !bit;
        }
    }

    /// INTA cycle: acknowledge the pending line, move it
    /// IRR -> ISR (or auto-EOI), return its vector.
    pub fn inta(&mut self) -> Option<u8> {
        let irq = self.pending()?;
        self.irr &= !(1 << irq);
        if self.auto_eoi {
            if self.rotate_on_auto_eoi {
                self.priority_add = (irq + 1) & 7;
            }
        } else {
            self.isr |= 1 << irq;
        }
        Some(self.irq_base + irq)
    }

    /// Command port write (0x20/0xA0): ICW1 starts init,
    /// otherwise OCW2 (EOI/rotation) / OCW3 (read select,
    /// special mask).
    pub fn write_command(&mut self, value: u8) {
        if value & 0x10 != 0 {
            // ICW1: bit0 = ICW4 needed, bit1 = single,
            // bit3 = level-triggered (all lines; ELCR is
            // the per-line refinement and wins per line).
            self.init_state = 1;
            self.init4 = value & 1 != 0;
            self.imr = 0;
            self.isr = 0;
            self.irr = 0;
            self.priority_add = 0;
            self.read_isr = false;
            if value & 0x08 != 0 {
                self.elcr = 0xFF;
            }
            return;
        }
        if value & 0x08 != 0 {
            // OCW3: bit1 = read select enable, bit0 = ISR,
            // bit5/6 = special mask set/reset.
            if value & 0x02 != 0 {
                self.read_isr = value & 1 != 0;
            }
            if value & 0x40 != 0 {
                self.special_mask = value & 0x20 != 0;
            }
            return;
        }
        // OCW2: bits 7:5 = command, bits 2:0 = level.
        let level = value & 7;
        match value >> 5 {
            0b001 => {
                // Non-specific EOI: clear highest-priority ISR.
                if let Some(irq) = (0..8u8)
                    .filter(|&i| self.isr & (1 << i) != 0)
                    .min_by_key(|&i| self.priority(i))
                {
                    self.isr &= !(1 << irq);
                }
            }
            0b011 => self.isr &= !(1 << level), // specific EOI
            0b101 => {
                // Rotate on non-specific EOI.
                if let Some(irq) = (0..8u8)
                    .filter(|&i| self.isr & (1 << i) != 0)
                    .min_by_key(|&i| self.priority(i))
                {
                    self.isr &= !(1 << irq);
                    self.priority_add = (irq + 1) & 7;
                }
            }
            0b111 => {
                // Rotate on specific EOI.
                self.isr &= !(1 << level);
                self.priority_add = (level + 1) & 7;
            }
            0b110 => self.priority_add = (level + 1) & 7, // set priority
            0b100 => self.rotate_on_auto_eoi = false,
            0b000 => self.rotate_on_auto_eoi = true,
            _ => {}
        }
    }

    /// Data port write (0x21/0xA1): ICW2 (vector base),
    /// ICW3 (cascade), ICW4 (mode), then OCW1 (mask).
    pub fn write_data(&mut self, value: u8) {
        match self.init_state {
            1 => {
                self.irq_base = value & 0xF8;
                self.init_state = 2;
            }
            2 => {
                self.cascade = value;
                self.init_state = if self.init4 { 3 } else { 0 };
            }
            3 => {
                self.auto_eoi = value & 0x02 != 0;
                self.special_fully_nested = value & 0x10 != 0;
                self.init_state = 0;
            }
            _ => self.imr = value,
        }
    }

    /// Command port read: IRR or ISR per OCW3 select.
    pub fn read_command(&self) -> u8 {
        if self.read_isr {
            self.isr
        } else {
            self.irr
        }
    }

    pub fn read_data(&self) -> u8 {
        self.imr
    }

    /// `kvm_pic_state` image (16 B, field order probe-
    /// verified against `asm/kvm.h`).
    pub fn save(&self) -> [u8; KVM_PIC_STATE_SIZE] {
        [
            self.last_irr,
            self.irr,
            self.imr,
            self.isr,
            self.priority_add,
            self.irq_base,
            self.read_isr as u8,
            0, // poll: not modelled (poll mode reads are a
            // recorded limitation; state round-trips as 0)
            self.special_mask as u8,
            self.init_state,
            self.auto_eoi as u8,
            self.rotate_on_auto_eoi as u8,
            self.special_fully_nested as u8,
            self.init4 as u8,
            self.elcr,
            self.elcr_mask,
        ]
    }

    pub fn restore(&mut self, image: &[u8]) -> KvmResult<()> {
        if image.len() < KVM_PIC_STATE_SIZE {
            return Err(Errno::Einval);
        }
        self.last_irr = image[0];
        self.irr = image[1];
        self.imr = image[2];
        self.isr = image[3];
        self.priority_add = image[4] & 7;
        self.irq_base = image[5];
        self.read_isr = image[6] != 0;
        self.special_mask = image[8] != 0;
        self.init_state = image[9];
        self.auto_eoi = image[10] != 0;
        self.rotate_on_auto_eoi = image[11] != 0;
        self.special_fully_nested = image[12] != 0;
        self.init4 = image[13] != 0;
        self.elcr = image[14];
        self.elcr_mask = image[15];
        Ok(())
    }
}

/// Master + slave with cascade: slave INT drives master
/// IRQ2. `inta` on the pair resolves the cascade — if the
/// master's pending line is IRQ2, the vector comes from the
/// slave.
#[derive(Clone, Debug, Default)]
pub struct PicPair {
    pub master: Pic,
    pub slave: Pic,
}

impl PicPair {
    pub fn new() -> Self {
        Self::default()
    }

    /// Drive GSI 0..16 (0..8 master, 8..16 slave).
    pub fn set_gsi(&mut self, gsi: u8, level: bool) {
        if gsi < 8 {
            self.master.set_line(gsi, level);
        } else if gsi < 16 {
            self.slave.set_line(gsi - 8, level);
            let slave_pending = self.slave.pending().is_some();
            self.master.set_line(2, slave_pending);
        }
    }

    pub fn pending_vector(&self) -> Option<u8> {
        match self.master.pending()? {
            2 => self.slave.pending().map(|irq| self.slave.irq_base + irq),
            irq => Some(self.master.irq_base + irq),
        }
    }

    /// INTA: acknowledge through the cascade.
    pub fn inta(&mut self) -> Option<u8> {
        match self.master.pending()? {
            2 => {
                let vector = self.slave.inta()?;
                // Master IRQ2 also enters service.
                self.master.irr &= !(1 << 2);
                if !self.master.auto_eoi {
                    self.master.isr |= 1 << 2;
                }
                Some(vector)
            }
            _ => self.master.inta(),
        }
    }

    /// PIO access by port. Returns `Some(value)` for reads,
    /// `None` for writes / unclaimed ports. ELCR writes are
    /// masked by `elcr_mask` (which lines are level-capable
    /// is chipset wiring; default mask 0 = all edge until
    /// the VMM/machine model sets it — QEMU sets the PIIX
    /// mask, integration must do the same).
    pub fn pio_read(&self, port: u16) -> Option<u8> {
        Some(match port {
            0x20 => self.master.read_command(),
            0x21 => self.master.read_data(),
            0xA0 => self.slave.read_command(),
            0xA1 => self.slave.read_data(),
            0x4D0 => self.master.elcr,
            0x4D1 => self.slave.elcr,
            _ => return None,
        })
    }

    pub fn pio_write(&mut self, port: u16, value: u8) -> bool {
        match port {
            0x20 => self.master.write_command(value),
            0x21 => self.master.write_data(value),
            0xA0 => self.slave.write_command(value),
            0xA1 => self.slave.write_data(value),
            0x4D0 => self.master.elcr = value & self.master.elcr_mask,
            0x4D1 => self.slave.elcr = value & self.slave.elcr_mask,
            _ => return false,
        }
        true
    }
}

// ── 8254 PIT ─────────────────────────────────────────────────

/// PIT input clock (8254 datasheet; PC = 14.31818 MHz / 12).
pub const PIT_INPUT_HZ: u64 = 1_193_182;

#[derive(Copy, Clone, Debug, Default)]
struct PitChannel {
    mode: u8,
    /// Access mode: 1 = lo only, 2 = hi only, 3 = lo/hi.
    access: u8,
    bcd: bool,
    /// Reload value; 0 encodes 65536 (or 10000 BCD).
    count: u16,
    /// Current counter value.
    current: u32,
    /// Latched read value, if a latch command is pending.
    latched: Option<u16>,
    /// Next byte expected on write (lo/hi flip-flop).
    write_hi_next: bool,
    read_hi_next: bool,
    /// OUT pin level.
    out: bool,
    /// Gate input (channel 2 speaker gate via port 0x61 in
    /// a real machine; modelled as a field the machine
    /// layer drives).
    gate: bool,
    /// Counting has started (first count loaded).
    active: bool,
}

impl PitChannel {
    fn reload(&self) -> u32 {
        if self.count == 0 {
            if self.bcd {
                10_000
            } else {
                65_536
            }
        } else if self.bcd {
            // BCD decode: each nibble a decimal digit.
            let c = self.count;
            ((c >> 12) as u32) * 1000
                + (((c >> 8) & 0xF) as u32) * 100
                + (((c >> 4) & 0xF) as u32) * 10
                + ((c & 0xF) as u32)
        } else {
            self.count as u32
        }
    }
}

/// The PIT. Time advances by explicit `tick` calls from the
/// backend's timer (the model owns no clock — a model that
/// read a host clock could not be fixture-tested, and the
/// backend owns TSC/clock policy per #3544's `clock.rs`).
/// Channel 0 OUT is IRQ0; channel 2 OUT is the speaker gate
/// readback (port 0x61 bit 5 in a real machine).
#[derive(Clone, Debug)]
pub struct Pit {
    channels: [PitChannel; 3],
    pub speaker_dummy: bool,
}

impl Default for Pit {
    fn default() -> Self {
        Self::new(false)
    }
}

impl Pit {
    pub fn new(speaker_dummy: bool) -> Self {
        let mut channels = [PitChannel::default(); 3];
        for ch in &mut channels {
            ch.gate = true;
            ch.out = true;
        }
        Self {
            channels,
            speaker_dummy,
        }
    }

    /// `KVM_CREATE_PIT2` flag validation: only
    /// `KVM_PIT_SPEAKER_DUMMY` is defined; unknown flag bits
    /// are `EINVAL`. Pad words must be zero (Linux checks
    /// the reserved pad; a VMM setting them is buggy and
    /// refusing beats ignoring future-flag collisions).
    pub fn validate_config(flags: u32, pad: &[u32; 15]) -> KvmResult<bool> {
        if flags & !KVM_PIT_SPEAKER_DUMMY != 0 || pad.iter().any(|&p| p != 0) {
            return Err(Errno::Einval);
        }
        Ok(flags & KVM_PIT_SPEAKER_DUMMY != 0)
    }

    pub fn out(&self, channel: usize) -> bool {
        self.channels.get(channel).is_some_and(|c| c.out)
    }

    pub fn set_gate(&mut self, channel: usize, gate: bool) {
        if let Some(ch) = self.channels.get_mut(channel) {
            ch.gate = gate;
        }
    }

    /// Control port (0x43) write: channel select (bits
    /// 7:6; 3 = read-back command), access (5:4), mode
    /// (3:1), BCD (0). Access 0 = counter latch command.
    pub fn write_control(&mut self, value: u8) {
        let select = value >> 6;
        if select == 3 {
            // Read-back: bit5 = latch count, bit4 = latch
            // status (status latch not modelled — count
            // latch only, recorded limitation), bits 3:1 =
            // channel mask.
            if value & 0x20 == 0 {
                for ch in 0..3 {
                    if value & (1 << (ch + 1)) != 0 {
                        self.channels[ch].latched = Some(self.channels[ch].current as u16);
                        self.channels[ch].read_hi_next = false;
                    }
                }
            }
            return;
        }
        let ch = &mut self.channels[select as usize];
        let access = (value >> 4) & 3;
        if access == 0 {
            ch.latched = Some(ch.current as u16);
            ch.read_hi_next = false;
            return;
        }
        ch.access = access;
        // Modes 6/7 alias 2/3 on the 8254.
        ch.mode = match (value >> 1) & 7 {
            6 => 2,
            7 => 3,
            m => m,
        };
        ch.bcd = value & 1 != 0;
        ch.write_hi_next = false;
        ch.read_hi_next = false;
        ch.latched = None;
        // Mode write drives OUT to its initial level: high
        // except mode 0 (low until terminal count).
        ch.out = ch.mode != 0;
        ch.active = false;
    }

    /// Channel data port (0x40..0x42) write.
    pub fn write_count(&mut self, channel: usize, value: u8) {
        let Some(ch) = self.channels.get_mut(channel) else {
            return;
        };
        match ch.access {
            1 => ch.count = value as u16,
            2 => ch.count = (value as u16) << 8,
            _ => {
                if ch.write_hi_next {
                    ch.count = (ch.count & 0x00FF) | ((value as u16) << 8);
                    ch.write_hi_next = false;
                } else {
                    ch.count = (ch.count & 0xFF00) | value as u16;
                    ch.write_hi_next = true;
                    // First byte of a lo/hi load stops the
                    // count in modes 0/1/4/5 until complete;
                    // modelled by not activating until the
                    // high byte lands.
                    return;
                }
            }
        }
        ch.current = ch.reload();
        ch.active = true;
        if ch.mode == 0 {
            ch.out = false;
        }
    }

    /// Channel data port read: latched value if a latch is
    /// pending, else live count, honouring access mode and
    /// the lo/hi flip-flop.
    pub fn read_count(&mut self, channel: usize) -> u8 {
        let Some(ch) = self.channels.get_mut(channel) else {
            return 0;
        };
        let value = ch.latched.unwrap_or(ch.current as u16);
        match ch.access {
            1 => {
                ch.latched = None;
                value as u8
            }
            2 => {
                ch.latched = None;
                (value >> 8) as u8
            }
            _ => {
                if ch.read_hi_next {
                    ch.read_hi_next = false;
                    ch.latched = None;
                    (value >> 8) as u8
                } else {
                    ch.read_hi_next = true;
                    value as u8
                }
            }
        }
    }

    /// Advance time by `input_ticks` PIT input clocks.
    /// Returns how many rising OUT edges channel 0 produced
    /// (IRQ0 assertions). Modes: 0 interrupt on terminal
    /// count (one-shot), 2 rate generator (OUT low one tick
    /// per period), 3 square wave (OUT high/low halves),
    /// 1/4/5 one-shot/strobe variants counted like mode 0
    /// for OUT purposes (gate-triggered retrigger nuances
    /// are a recorded limitation). Gate low freezes
    /// counting (modes 0/2/3/4).
    pub fn tick(&mut self, input_ticks: u64) -> u64 {
        let mut irq0_edges = 0u64;
        for (index, ch) in self.channels.iter_mut().enumerate() {
            if !ch.active || !ch.gate {
                continue;
            }
            let reload = ch.reload().max(1) as u64;
            let mut remaining = input_ticks;
            while remaining > 0 {
                let step = remaining.min(ch.current.max(1) as u64);
                ch.current -= step as u32;
                remaining -= step;
                if ch.current > 0 {
                    break;
                }
                // Terminal count reached.
                match ch.mode {
                    2 | 3 => {
                        if index == 0 {
                            irq0_edges += 1;
                        }
                        ch.out = true;
                        ch.current = reload as u32;
                        if remaining == 0 {
                            break;
                        }
                    }
                    _ => {
                        if !ch.out && index == 0 {
                            irq0_edges += 1;
                        }
                        ch.out = true;
                        // One-shot: counter wraps and keeps
                        // counting on real hardware, OUT
                        // stays high; no further edges.
                        ch.current = reload as u32;
                        ch.active = false;
                        break;
                    }
                }
            }
            // Square-wave OUT level within the period.
            if ch.mode == 3 && ch.active {
                ch.out = (ch.current as u64) > reload / 2;
            }
        }
        irq0_edges
    }

    /// Period of a periodic channel in nanoseconds, for the
    /// backend timer: count / 1.193182 MHz. Rational math,
    /// no float in the kernel model.
    pub fn period_ns(&self, channel: usize) -> Option<u64> {
        let ch = self.channels.get(channel)?;
        if !ch.active || !matches!(ch.mode, 2 | 3) {
            return None;
        }
        Some((ch.reload() as u64) * 1_000_000_000 / PIT_INPUT_HZ)
    }
}

// ── The assembled irqchip ────────────────────────────────────

/// PIC pair + IOAPIC + optional PIT, with CREATE_IRQCHIP /
/// CREATE_PIT2 state. LAPICs are per-vCPU and live with
/// the vCPU (the backend owns the set); this type routes
/// pin assertions to [`Delivery`]s / PIC vectors for the
/// caller to inject.
#[derive(Clone, Debug, Default)]
pub struct Irqchip {
    state: IrqchipState,
    pub pic: PicPair,
    pub ioapic: Ioapic,
    pub pit: Option<Pit>,
}

impl Irqchip {
    pub fn new() -> Self {
        Self::default()
    }

    pub fn created(&self) -> bool {
        self.state == IrqchipState::Created
    }

    /// `KVM_CREATE_IRQCHIP`. Once-only; second call is
    /// `EEXIST`. Returns the default routing table the
    /// caller installs into the GSI routing state.
    pub fn create(&mut self) -> KvmResult<[DefaultRoute; 39]> {
        if self.created() {
            return Err(Errno::Eexist);
        }
        self.state = IrqchipState::Created;
        Ok(default_routing())
    }

    /// `KVM_CREATE_PIT2`. Linux creates the PIT as its own
    /// device; without an irqchip its IRQ0 output has
    /// nowhere to go, which this model records (output
    /// edges counted, not delivered) rather than refusing —
    /// QEMU's order is irqchip-then-PIT, but the ABI does
    /// not require it and inventing a refusal would break
    /// VMMs that probe PIT first. Second creation is
    /// `EEXIST`.
    pub fn create_pit(&mut self, flags: u32, pad: &[u32; 15]) -> KvmResult<()> {
        let speaker_dummy = Pit::validate_config(flags, pad)?;
        if self.pit.is_some() {
            return Err(Errno::Eexist);
        }
        self.pit = Some(Pit::new(speaker_dummy));
        Ok(())
    }

    /// Assert/deassert a GSI through the default routing
    /// shape: IOAPIC pin delivery (if any) is returned; the
    /// PIC line is driven in parallel for GSI < 16. With a
    /// VMM-installed routing table the caller routes per
    /// entry instead — this is the default-route fast path
    /// and the fixture surface.
    pub fn set_gsi(&mut self, gsi: u32, level: bool) -> Option<Delivery> {
        if !self.created() {
            return None;
        }
        if gsi < 16 {
            self.pic.set_gsi(gsi as u8, level);
        }
        if (gsi as usize) < IOAPIC_PINS {
            return self.ioapic.set_pin(gsi as usize, level);
        }
        None
    }

    /// GET_IRQCHIP: serialise one chip's state into the
    /// 512-byte union area of `kvm_irqchip` (chip_id/pad
    /// header is the caller's marshalling). Unknown chip id
    /// is `EINVAL`.
    pub fn get_chip(&self, chip_id: u32, out: &mut [u8]) -> KvmResult<()> {
        if out.len() < 512 {
            return Err(Errno::Einval);
        }
        for b in &mut out[..512] {
            *b = 0;
        }
        match chip_id {
            KVM_IRQCHIP_PIC_MASTER => {
                out[..KVM_PIC_STATE_SIZE].copy_from_slice(&self.pic.master.save())
            }
            KVM_IRQCHIP_PIC_SLAVE => {
                out[..KVM_PIC_STATE_SIZE].copy_from_slice(&self.pic.slave.save())
            }
            KVM_IRQCHIP_IOAPIC => out[..KVM_IOAPIC_STATE_SIZE].copy_from_slice(&self.ioapic.save()),
            _ => return Err(Errno::Einval),
        }
        Ok(())
    }

    /// SET_IRQCHIP: restore one chip. Requires the irqchip
    /// to exist (`EINVAL` before CREATE_IRQCHIP — there is
    /// no state to set, and silently creating one would
    /// flip delivery semantics under the VMM).
    pub fn set_chip(&mut self, chip_id: u32, image: &[u8]) -> KvmResult<()> {
        if !self.created() {
            return Err(Errno::Einval);
        }
        match chip_id {
            KVM_IRQCHIP_PIC_MASTER => self.pic.master.restore(image),
            KVM_IRQCHIP_PIC_SLAVE => self.pic.slave.restore(image),
            KVM_IRQCHIP_IOAPIC => self.ioapic.restore(image),
            _ => Err(Errno::Einval),
        }
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    fn enabled_lapic(id: u8) -> Lapic {
        let mut l = Lapic::new(id);
        l.write(lapic_reg::SVR, 0x100 | 0xFF);
        l
    }

    #[test]
    fn create_irqchip_once_only_with_default_routing() {
        let mut chip = Irqchip::new();
        let routes = chip.create().unwrap();
        assert_eq!(chip.create(), Err(Errno::Eexist));
        // 24 IOAPIC + 7 PIC master (no cascade) + 8 slave.
        assert_eq!(routes.len(), 39);
        assert!(routes
            .iter()
            .any(|r| r.gsi == 0 && r.chip == KVM_IRQCHIP_IOAPIC && r.pin == 0));
        assert!(routes
            .iter()
            .any(|r| r.gsi == 0 && r.chip == KVM_IRQCHIP_PIC_MASTER && r.pin == 0));
        assert!(!routes
            .iter()
            .any(|r| r.gsi == 2 && r.chip == KVM_IRQCHIP_PIC_MASTER));
        assert!(routes
            .iter()
            .any(|r| r.gsi == 14 && r.chip == KVM_IRQCHIP_PIC_SLAVE && r.pin == 6));
    }

    #[test]
    fn lapic_reset_and_svr_gate() {
        let mut l = Lapic::new(3);
        assert_eq!(l.read(lapic_reg::ID), 3 << 24);
        assert!(!l.software_enabled());
        // Disabled APIC drops fixed interrupts.
        assert_eq!(
            l.accept(DeliveryMode::Fixed, 0x40, false),
            LapicEvent::Dropped
        );
        l.write(lapic_reg::SVR, 0x100 | 0xFF);
        assert!(l.software_enabled());
        assert_eq!(
            l.accept(DeliveryMode::Fixed, 0x40, false),
            LapicEvent::Queued(0x40)
        );
        // Reserved vectors drop even when enabled.
        assert_eq!(
            l.accept(DeliveryMode::Fixed, 0x0F, false),
            LapicEvent::Dropped
        );
    }

    #[test]
    fn lapic_priority_ppr_and_eoi() {
        let mut l = enabled_lapic(0);
        l.accept(DeliveryMode::Fixed, 0x40, false);
        l.accept(DeliveryMode::Fixed, 0x90, true);
        // Highest vector first.
        assert_eq!(l.pending_vector(), Some(0x90));
        assert_eq!(l.accept_next(), Some((0x90, true)));
        // PPR now class 9; 0x40 (class 4) cannot preempt.
        assert_eq!(l.ppr(), 0x90);
        assert_eq!(l.pending_vector(), None);
        // EOI clears ISR, reports level for IOAPIC broadcast.
        let w = l.write(lapic_reg::EOI, 0);
        assert_eq!(
            w,
            LapicWrite::Eoi {
                vector: 0x90,
                level: true
            }
        );
        assert_eq!(l.pending_vector(), Some(0x40));
        // TPR raises the bar too.
        l.write(lapic_reg::TPR, 0x50);
        assert_eq!(l.pending_vector(), None);
    }

    #[test]
    fn lapic_icr_decode_and_dest_match() {
        let mut l = enabled_lapic(2);
        l.write(lapic_reg::ICR_HI, 2 << 24);
        let w = l.write(lapic_reg::ICR_LO, 0x41 | (0 << 8) | (1 << 14));
        assert_eq!(
            w,
            LapicWrite::IcrSend {
                dest: 2,
                vector: 0x41,
                mode: DeliveryMode::Fixed,
                logical: false,
                level_assert: true,
                level_triggered: false,
                shorthand: 0,
            }
        );
        assert!(l.dest_matches(2, false));
        assert!(l.dest_matches(0xFF, false));
        assert!(!l.dest_matches(3, false));
        // Logical flat via LDR.
        l.write(lapic_reg::LDR, 0b0100 << 24);
        assert!(l.dest_matches(0b0100, true));
        assert!(!l.dest_matches(0b0010, true));
    }

    #[test]
    fn lapic_state_round_trip() {
        let mut l = enabled_lapic(1);
        l.accept(DeliveryMode::Fixed, 0x55, true);
        l.write(lapic_reg::TPR, 0x20);
        let image = l.save();
        let mut m = Lapic::new(1);
        m.restore(&image).unwrap();
        assert_eq!(
            m.read(lapic_reg::IRR_BASE + 0x20),
            l.read(lapic_reg::IRR_BASE + 0x20)
        );
        assert_eq!(m.read(lapic_reg::TPR), 0x20);
        assert!(m.software_enabled());
        assert_eq!(m.restore(&image[..100]), Err(Errno::Einval));
    }

    fn ioapic_with_pin(pin: u32, entry_bits: u64) -> Ioapic {
        let mut io = Ioapic::new();
        io.mmio_write(0x00, 0x10 + pin * 2);
        io.mmio_write(0x10, entry_bits as u32);
        io.mmio_write(0x00, 0x11 + pin * 2);
        io.mmio_write(0x10, (entry_bits >> 32) as u32);
        io
    }

    #[test]
    fn ioapic_version_and_redir_programming() {
        let mut io = Ioapic::new();
        io.mmio_write(0x00, 0x01);
        assert_eq!(io.mmio_read(0x10), (23 << 16) | 0x11);
        // Pin 4: vector 0x44, fixed, edge, unmasked, dest 1.
        let bits = 0x44u64 | (1u64 << 56);
        let mut io = ioapic_with_pin(4, bits);
        let d = io.set_pin(4, true).unwrap();
        assert_eq!((d.vector, d.dest, d.level_triggered), (0x44, 1, false));
        // Edge: holding the line does not redeliver.
        assert_eq!(io.set_pin(4, true), None);
        assert_eq!(io.set_pin(4, false), None);
        assert!(io.set_pin(4, true).is_some());
    }

    #[test]
    fn ioapic_level_remote_irr_and_eoi_redelivery() {
        // Pin 9: vector 0x59, level-triggered, unmasked.
        let bits = 0x59u64 | (1 << 15);
        let mut io = ioapic_with_pin(9, bits);
        assert!(io.set_pin(9, true).is_some());
        // In service: no redelivery until EOI.
        assert_eq!(io.set_pin(9, true), None);
        assert!(io.entry(9).unwrap().remote_irr);
        // EOI while still asserted redelivers.
        let d = io.eoi(0x59).unwrap();
        assert_eq!(d.pin, 9);
        // Deassert, EOI: no redelivery, remote IRR clear.
        io.set_pin(9, false);
        assert_eq!(io.eoi(0x59), None);
        assert!(!io.entry(9).unwrap().remote_irr);
    }

    #[test]
    fn ioapic_masked_pin_records_level() {
        // Masked level pin asserted, then unmasked: delivers.
        let bits = 0x60u64 | (1 << 15) | (1 << 16);
        let mut io = ioapic_with_pin(3, bits);
        assert_eq!(io.set_pin(3, true), None);
        io.mmio_write(0x00, 0x10 + 3 * 2);
        let d = io.mmio_write(0x10, 0x60 | (1 << 15)).unwrap();
        assert_eq!(d.vector, 0x60);
    }

    #[test]
    fn ioapic_state_round_trip() {
        let bits = 0x44u64 | (1u64 << 56) | (1 << 15);
        let mut io = ioapic_with_pin(4, bits);
        io.set_pin(4, true);
        let image = io.save();
        let mut m = Ioapic::new();
        m.restore(&image).unwrap();
        assert_eq!(m.entry(4), io.entry(4));
        assert!(m.entry(4).unwrap().remote_irr);
    }

    fn programmed_pic_pair() -> PicPair {
        let mut pair = PicPair::new();
        // Master: ICW1 (init, ICW4), ICW2 base 0x20, ICW3
        // slave on IRQ2, ICW4 8086 mode; mask all but
        // cascade + IRQ0/1.
        pair.pio_write(0x20, 0x11);
        pair.pio_write(0x21, 0x20);
        pair.pio_write(0x21, 0x04);
        pair.pio_write(0x21, 0x01);
        pair.pio_write(0x21, 0b1111_1000);
        // Slave: base 0x28, cascade id 2, 8086 mode, unmask
        // IRQ14 (slave pin 6).
        pair.pio_write(0xA0, 0x11);
        pair.pio_write(0xA1, 0x28);
        pair.pio_write(0xA1, 0x02);
        pair.pio_write(0xA1, 0x01);
        pair.pio_write(0xA1, 0b1011_1111);
        pair
    }

    #[test]
    fn pic_init_mask_and_inta() {
        let mut pair = programmed_pic_pair();
        pair.set_gsi(0, true);
        assert_eq!(pair.pending_vector(), Some(0x20));
        assert_eq!(pair.inta(), Some(0x20));
        // In service blocks same/lower priority.
        pair.set_gsi(1, true);
        assert_eq!(pair.pending_vector(), None);
        // Non-specific EOI releases IRQ1.
        pair.pio_write(0x20, 0x20);
        assert_eq!(pair.inta(), Some(0x21));
    }

    #[test]
    fn pic_cascade_slave_vector() {
        let mut pair = programmed_pic_pair();
        pair.set_gsi(14, true);
        assert_eq!(pair.pending_vector(), Some(0x28 + 6));
        assert_eq!(pair.inta(), Some(0x2E));
        // Both slave pin and master cascade in service.
        assert_ne!(pair.slave.isr & (1 << 6), 0);
        assert_ne!(pair.master.isr & (1 << 2), 0);
    }

    #[test]
    fn pic_elcr_level_vs_edge() {
        let mut pair = programmed_pic_pair();
        pair.master.elcr_mask = 0xFF;
        pair.pio_write(0x4D0, 0b0000_0010); // IRQ1 level
        pair.set_gsi(1, true);
        assert_eq!(pair.pending_vector(), Some(0x21));
        pair.set_gsi(1, false);
        assert_eq!(pair.pending_vector(), None, "level follows line");
        // Edge IRQ0 latches until INTA even if line drops.
        pair.set_gsi(0, true);
        pair.set_gsi(0, false);
        assert_eq!(pair.pending_vector(), Some(0x20));
    }

    #[test]
    fn pic_state_round_trip() {
        let mut pair = programmed_pic_pair();
        pair.set_gsi(0, true);
        let image = pair.master.save();
        let mut m = Pic::new();
        m.restore(&image).unwrap();
        assert_eq!(m.irq_base, 0x20);
        assert_eq!(m.irr, pair.master.irr);
        assert_eq!(m.imr, pair.master.imr);
    }

    #[test]
    fn pit_periodic_irq0_and_period() {
        let mut pit = Pit::new(false);
        // Channel 0, lo/hi, mode 2, count 11932 (~100 Hz).
        pit.write_control(0b00_11_010_0);
        pit.write_count(0, (11932 & 0xFF) as u8);
        pit.write_count(0, (11932 >> 8) as u8);
        let period = pit.period_ns(0).unwrap();
        assert!((9_900_000..10_100_000).contains(&period), "{period}");
        assert_eq!(pit.tick(11932), 1);
        assert_eq!(pit.tick(11932 * 3), 3);
    }

    #[test]
    fn pit_mode0_oneshot_and_latch_read() {
        let mut pit = Pit::new(false);
        // Channel 0, lo/hi, mode 0, count 100.
        pit.write_control(0b00_11_000_0);
        pit.write_count(0, 100);
        pit.write_count(0, 0);
        assert!(!pit.out(0));
        assert_eq!(pit.tick(50), 0);
        // Latch and read back the live count (50 left).
        pit.write_control(0b00_00_000_0);
        assert_eq!(pit.read_count(0), 50);
        assert_eq!(pit.read_count(0), 0);
        assert_eq!(pit.tick(50), 1);
        assert!(pit.out(0));
        // One-shot: no further edges.
        assert_eq!(pit.tick(10_000), 0);
    }

    #[test]
    fn pit_create_validation() {
        assert_eq!(Pit::validate_config(0, &[0; 15]), Ok(false));
        assert_eq!(
            Pit::validate_config(KVM_PIT_SPEAKER_DUMMY, &[0; 15]),
            Ok(true)
        );
        assert_eq!(Pit::validate_config(2, &[0; 15]), Err(Errno::Einval));
        let mut pad = [0u32; 15];
        pad[3] = 1;
        assert_eq!(Pit::validate_config(0, &pad), Err(Errno::Einval));

        let mut chip = Irqchip::new();
        chip.create_pit(0, &[0; 15]).unwrap();
        assert_eq!(chip.create_pit(0, &[0; 15]), Err(Errno::Eexist));
    }

    #[test]
    fn get_set_chip_requires_creation_and_round_trips() {
        let mut chip = Irqchip::new();
        let mut buf = [0u8; 512];
        assert_eq!(chip.set_chip(KVM_IRQCHIP_IOAPIC, &buf), Err(Errno::Einval));
        chip.create().unwrap();
        chip.get_chip(KVM_IRQCHIP_IOAPIC, &mut buf).unwrap();
        chip.set_chip(KVM_IRQCHIP_IOAPIC, &buf).unwrap();
        assert_eq!(chip.get_chip(99, &mut buf), Err(Errno::Einval));
        assert_eq!(
            chip.get_chip(KVM_IRQCHIP_PIC_MASTER, &mut buf[..100]),
            Err(Errno::Einval)
        );
    }

    #[test]
    fn gsi_assertion_drives_pic_and_ioapic() {
        let mut chip = Irqchip::new();
        // Before creation: nothing delivers.
        assert_eq!(chip.set_gsi(4, true), None);
        chip.create().unwrap();
        // Program IOAPIC pin 4 unmasked vector 0x44.
        chip.ioapic.mmio_write(0x00, 0x10 + 4 * 2);
        chip.ioapic.mmio_write(0x10, 0x44);
        let d = chip.set_gsi(4, true).unwrap();
        assert_eq!(d.vector, 0x44);
    }
}

/// IOAPIC redirection-table entry codec (#3436; Intel IOAPIC
/// datasheet RTE format + Linux `kvm_ioapic`): each pin's RTE is a
/// 64-bit value — vector, delivery mode, destination mode, polarity,
/// trigger mode, mask, destination. Decoding must be exact or
/// interrupts land on the wrong CPU with the wrong polarity.
pub const IOAPIC_RTE_VECTOR_MASK: u64 = 0xFF;
pub const IOAPIC_RTE_DELIVERY_SHIFT: u64 = 8;
pub const IOAPIC_RTE_DEST_MODE_LOGICAL: u64 = 1 << 11;
pub const IOAPIC_RTE_DELIVERY_STATUS: u64 = 1 << 12;
pub const IOAPIC_RTE_POLARITY_LOW: u64 = 1 << 13;
pub const IOAPIC_RTE_REMOTE_IRR: u64 = 1 << 14;
pub const IOAPIC_RTE_TRIGGER_LEVEL: u64 = 1 << 15;
pub const IOAPIC_RTE_MASKED: u64 = 1 << 16;
pub const IOAPIC_RTE_DEST_SHIFT: u64 = 56;

#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub enum IoapicDeliveryMode {
    Fixed,
    LowestPriority,
    Smi,
    Nmi,
    Init,
    ExtInt,
}

#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub struct IoapicRte {
    pub vector: u8,
    pub delivery: IoapicDeliveryMode,
    pub logical_destination: bool,
    pub active_low: bool,
    pub level_triggered: bool,
    pub masked: bool,
    pub destination: u8,
}

pub fn ioapic_rte_decode(rte: u64) -> Option<IoapicRte> {
    let delivery = match (rte >> IOAPIC_RTE_DELIVERY_SHIFT) & 0x7 {
        0 => IoapicDeliveryMode::Fixed,
        1 => IoapicDeliveryMode::LowestPriority,
        2 => IoapicDeliveryMode::Smi,
        4 => IoapicDeliveryMode::Nmi,
        5 => IoapicDeliveryMode::Init,
        7 => IoapicDeliveryMode::ExtInt,
        _ => return None,
    };
    Some(IoapicRte {
        vector: (rte & IOAPIC_RTE_VECTOR_MASK) as u8,
        delivery,
        logical_destination: rte & IOAPIC_RTE_DEST_MODE_LOGICAL != 0,
        active_low: rte & IOAPIC_RTE_POLARITY_LOW != 0,
        level_triggered: rte & IOAPIC_RTE_TRIGGER_LEVEL != 0,
        masked: rte & IOAPIC_RTE_MASKED != 0,
        destination: (rte >> IOAPIC_RTE_DEST_SHIFT) as u8,
    })
}

pub fn ioapic_rte_encode(rte: IoapicRte) -> u64 {
    let delivery: u64 = match rte.delivery {
        IoapicDeliveryMode::Fixed => 0,
        IoapicDeliveryMode::LowestPriority => 1,
        IoapicDeliveryMode::Smi => 2,
        IoapicDeliveryMode::Nmi => 4,
        IoapicDeliveryMode::Init => 5,
        IoapicDeliveryMode::ExtInt => 7,
    };
    u64::from(rte.vector)
        | (delivery << IOAPIC_RTE_DELIVERY_SHIFT)
        | if rte.logical_destination {
            IOAPIC_RTE_DEST_MODE_LOGICAL
        } else {
            0
        }
        | if rte.active_low {
            IOAPIC_RTE_POLARITY_LOW
        } else {
            0
        }
        | if rte.level_triggered {
            IOAPIC_RTE_TRIGGER_LEVEL
        } else {
            0
        }
        | if rte.masked { IOAPIC_RTE_MASKED } else { 0 }
        | (u64::from(rte.destination) << IOAPIC_RTE_DEST_SHIFT)
}

/// Whether an RTE may deliver: unmasked, vector in the usable range
/// (0x10..=0xFE; 0xFF is spurious), and for fixed/lowest delivery a
/// destination must be present. Masked entries hold the interrupt
/// pending at the pin.
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub enum IoapicDeliverVerdict {
    Deliver,
    HeldMasked,
    RefuseBadVector,
}

pub fn ioapic_deliver_verdict(rte: IoapicRte) -> IoapicDeliverVerdict {
    if rte.masked {
        return IoapicDeliverVerdict::HeldMasked;
    }
    if !(0x10..=0xFE).contains(&rte.vector)
        && matches!(
            rte.delivery,
            IoapicDeliveryMode::Fixed | IoapicDeliveryMode::LowestPriority
        )
    {
        return IoapicDeliverVerdict::RefuseBadVector;
    }
    IoapicDeliverVerdict::Deliver
}

/// EOI decision: level-triggered entries need an EOI broadcast to
/// clear remote-IRR; edge-triggered entries do not. A guest EOI for
/// a vector with no level entry is spurious.
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub enum IoapicEoiVerdict {
    ClearRemoteIrr,
    SpuriousEoi,
}

pub fn ioapic_eoi_verdict(entries: &[IoapicRte], vector: u8) -> IoapicEoiVerdict {
    if entries
        .iter()
        .any(|e| e.vector == vector && e.level_triggered && !e.masked)
    {
        IoapicEoiVerdict::ClearRemoteIrr
    } else {
        IoapicEoiVerdict::SpuriousEoi
    }
}

/// IOAPIC register window: IOREGSEL/IOWIN at IOAPIC_MMIO_BASE, RTEs
/// start at register 0x10, two registers per pin.
pub const IOAPIC_REG_RTE_BASE: u32 = 0x10;

pub const fn ioapic_rte_register(pin: u32, high: bool) -> u32 {
    IOAPIC_REG_RTE_BASE + pin * 2 + high as u32
}

#[cfg(test)]
mod wave3_kvm_ioapic_rte_tests {
    use super::*;

    #[test]
    fn rte_round_trip() {
        let rte = IoapicRte {
            vector: 0x41,
            delivery: IoapicDeliveryMode::Fixed,
            logical_destination: false,
            active_low: true,
            level_triggered: true,
            masked: false,
            destination: 2,
        };
        let encoded = ioapic_rte_encode(rte);
        assert_eq!(ioapic_rte_decode(encoded), Some(rte));
    }

    #[test]
    fn reserved_delivery_mode_refused() {
        assert_eq!(ioapic_rte_decode(3 << IOAPIC_RTE_DELIVERY_SHIFT), None);
        assert_eq!(ioapic_rte_decode(6 << IOAPIC_RTE_DELIVERY_SHIFT), None);
    }

    #[test]
    fn deliver_and_eoi() {
        let mut rte = ioapic_rte_decode(ioapic_rte_encode(IoapicRte {
            vector: 0x41,
            delivery: IoapicDeliveryMode::Fixed,
            logical_destination: false,
            active_low: false,
            level_triggered: true,
            masked: false,
            destination: 0,
        }))
        .unwrap();
        assert_eq!(ioapic_deliver_verdict(rte), IoapicDeliverVerdict::Deliver);
        rte.masked = true;
        assert_eq!(
            ioapic_deliver_verdict(rte),
            IoapicDeliverVerdict::HeldMasked
        );
        rte.masked = false;
        assert_eq!(
            ioapic_eoi_verdict(&[rte], 0x41),
            IoapicEoiVerdict::ClearRemoteIrr
        );
        assert_eq!(
            ioapic_eoi_verdict(&[rte], 0x42),
            IoapicEoiVerdict::SpuriousEoi
        );
    }

    #[test]
    fn register_layout() {
        assert_eq!(ioapic_rte_register(0, false), 0x10);
        assert_eq!(ioapic_rte_register(0, true), 0x11);
        assert_eq!(ioapic_rte_register(23, true), 0x10 + 47);
    }
}

// ── PV_EOI / dirty-log remainder (#3436, #3542) ─────────────────────
// Linux KVM: PV_EOI is advertised only with a per-vCPU EOI flag page
// the guest can test-and-clear, and dirty logging requires the
// memslot flag plus a bitmap the host can snapshot-and-clear
// atomically. Hardware/nested guest validation remains owed
// (Daniel-side silicon), named in the PR, not claimed here.
pub mod pv_eoi_dirty {
    #[derive(Copy, Clone, Debug, PartialEq, Eq)]
    pub enum PvEoiRoute {
        /// Guest tests the flag; host suppresses the EOI exit.
        SuppressExit,
        /// No flag page: every EOI exits to the host.
        ExitToHost,
    }

    pub fn pv_eoi_route(flag_page_registered: bool, lapic_in_kernel: bool) -> PvEoiRoute {
        if flag_page_registered && lapic_in_kernel {
            PvEoiRoute::SuppressExit
        } else {
            PvEoiRoute::ExitToHost
        }
    }

    /// Dirty-log snapshot is admissible only for a memslot created
    /// with logging enabled; enabling later requires slot recreation
    /// (Linux KVM_SET_USER_MEMORY_REGION semantics).
    pub fn dirty_log_admissible(slot_logging_enabled: bool, bitmap_pages: usize) -> bool {
        slot_logging_enabled && bitmap_pages > 0
    }

    /// Pages for a dirty bitmap covering `guest_pages` (1 bit/page).
    pub fn dirty_bitmap_pages(guest_pages: u64) -> u64 {
        guest_pages.div_ceil(4096 * 8)
    }

    #[cfg(test)]
    mod tests {
        use super::*;
        #[test]
        fn eoi_and_dirty_rules() {
            assert_eq!(pv_eoi_route(true, true), PvEoiRoute::SuppressExit);
            assert_eq!(pv_eoi_route(true, false), PvEoiRoute::ExitToHost);
            assert!(dirty_log_admissible(true, 1));
            assert!(!dirty_log_admissible(false, 1));
            assert_eq!(dirty_bitmap_pages(32768), 1);
            assert_eq!(dirty_bitmap_pages(32769), 2);
        }
    }
}

/// Dirty-log production + PV_EOI flag page + irqchip delivery
/// routing (#3436 P3b/P5, #3542, #4171 item 6). The bitmap is
/// snapshot-and-clear: `take_dirty` returns the accumulated
/// words and clears them atomically from the caller's view,
/// so a page dirtied during the copy is never lost. The EOI
/// flag page is test-and-clear, as Linux KVM's PV_EOI flag.
/// Delivery routing names which in-kernel chip owns a vector
/// source; userspace-irqchip VMs route everything to the VMM.
pub mod delivery {
    #[derive(Clone, Copy, Debug, PartialEq, Eq)]
    pub enum IrqSource {
        LapicTimer,
        IoapicPin(u8),
        PicIrq(u8),
        PitChannel0,
        Msi,
    }

    #[derive(Clone, Copy, Debug, PartialEq, Eq)]
    pub enum IrqRoute {
        InKernelLapic,
        InKernelIoapic,
        InKernelPic,
        InKernelPit,
        ToVmm,
    }

    pub const fn irq_route(source: IrqSource, in_kernel_irqchip: bool) -> IrqRoute {
        if !in_kernel_irqchip {
            return IrqRoute::ToVmm;
        }
        match source {
            IrqSource::LapicTimer | IrqSource::Msi => IrqRoute::InKernelLapic,
            IrqSource::IoapicPin(_) => IrqRoute::InKernelIoapic,
            IrqSource::PicIrq(_) => IrqRoute::InKernelPic,
            IrqSource::PitChannel0 => IrqRoute::InKernelPit,
        }
    }

    /// One memslot's dirty bitmap (words supplied by the caller;
    /// sizing is `pv_eoi_dirty::dirty_bitmap_pages`).
    #[derive(Debug, PartialEq, Eq)]
    pub struct DirtyLog<'a> {
        pub words: &'a mut [u64],
        pub logging_enabled: bool,
    }

    impl DirtyLog<'_> {
        /// Mark guest page `page` dirty; refused (false) when
        /// logging is off or the page is outside the slot.
        pub fn mark(&mut self, page: u64) -> bool {
            if !self.logging_enabled {
                return false;
            }
            let word = (page / 64) as usize;
            if word >= self.words.len() {
                return false;
            }
            self.words[word] |= 1u64 << (page % 64);
            true
        }
        /// Snapshot-and-clear into `out`; returns words copied.
        pub fn take_dirty(&mut self, out: &mut [u64]) -> usize {
            let n = self.words.len().min(out.len());
            out[..n].copy_from_slice(&self.words[..n]);
            for w in &mut self.words[..n] {
                *w = 0;
            }
            n
        }
        pub fn any_dirty(&self) -> bool {
            self.words.iter().any(|&w| w != 0)
        }
    }

    /// PV_EOI flag page state for one vCPU.
    #[derive(Clone, Copy, Debug, Default, PartialEq, Eq)]
    pub struct PvEoiFlag {
        pub registered: bool,
        pending: bool,
    }

    impl PvEoiFlag {
        pub fn register(&mut self) {
            self.registered = true;
        }
        /// Host posts an EOI the guest must perform.
        pub fn post(&mut self) {
            if self.registered {
                self.pending = true;
            }
        }
        /// Guest test-and-clear: true means it owes the EOI
        /// write and the exit stays suppressed.
        pub fn test_and_clear(&mut self) -> bool {
            let was = self.pending;
            self.pending = false;
            was && self.registered
        }
    }

    #[cfg(test)]
    mod tests {
        use super::*;
        #[test]
        fn dirty_snapshot_clears_and_eoi_flag() {
            let mut words = [0u64; 2];
            let mut log = DirtyLog {
                words: &mut words,
                logging_enabled: true,
            };
            assert!(log.mark(65));
            assert!(!log.mark(10_000));
            let mut out = [0u64; 2];
            assert_eq!(log.take_dirty(&mut out), 2);
            assert_eq!(out[1], 1 << 1);
            assert!(!log.any_dirty());
            let mut flag = PvEoiFlag::default();
            flag.post();
            assert!(!flag.test_and_clear());
            flag.register();
            flag.post();
            assert!(flag.test_and_clear());
            assert!(!flag.test_and_clear());
            assert_eq!(
                irq_route(IrqSource::IoapicPin(9), true),
                IrqRoute::InKernelIoapic
            );
            assert_eq!(irq_route(IrqSource::Msi, false), IrqRoute::ToVmm);
        }
    }
}
