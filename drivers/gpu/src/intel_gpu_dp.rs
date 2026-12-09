// SPDX-License-Identifier: GPL-2.0-or-later
// SPDX-FileCopyrightText: NARF contributors
// Linux kernel credits: see LICENSES.md.

//! Intel external DisplayPort — full single-stream path (#1092).
//!
//! Everything an external DP sink needs that the eDP-shaped
//! Stage-2 modeset did not have: DPCD capability discovery,
//! negotiated link training, full-EDID read (base + extension
//! blocks), HPD connect/disconnect handling, and DP audio
//! publication. The register sequence itself still runs through
//! [`Modeset`](crate::intel_gpu_modeset::Modeset) — this module
//! is the session layer around it.
//!
//! ## The two seams this lane builds (named for their consumers)
//!
//! 1. **Shared link-training core** —
//!    `dp_link_training::{read_caps, negotiate, train_negotiated}`
//!    (vendor-neutral, over `dp_aux::AuxChannel`).
//!    **Thunderbolt lane 3 (#1095) consumes this seam** over a
//!    tunnelled AUX channel; it must not re-implement caps or
//!    negotiation. This module is the seam's first consumer.
//! 2. **Shared display-audio sink** —
//!    `narf_drivers_sound::display_audio::{build_eld,
//!    publish_display_audio, clear_display_audio}`.
//!    **HDMI-full (#1019) consumes this seam** as its second
//!    publisher; it must not build a second sink. The DP side of
//!    the codec programming (AUD_CONFIG / AUD_PIN_ELD_CP_VLD)
//!    lives in [`crate::intel_gpu_audio`].
//!
//! ## HPD
//!
//! Exact TGL/ADL-P/N combo B uses the TGP/ADP PCH SDE interrupt block and
//! SHOTPLUG_CTL_DDI after observed ISA-bridge identity qualification. A GPU
//! generation alone is insufficient. Source latches are enabled but remain
//! masked: probe/runtime poll owns no display IRQ consumer. The shared 250us
//! filter must already read F8; this partial owner never rewrites it.
//! SDEIIR is retained/acknowledged before owned SHOTPLUG W1C status. Foreign
//! W1C latches and RW fields are preserved. Lost authority/changed identity
//! after capture makes the retained monitor uncertain instead of no-event.
//! Latched events coalesce; no per-physical-pulse counting is promised.
//!
//! ## Shape
//!
//! The session is split so production glue can interleave its
//! scanout allocation: [`probe_sink`] runs the AUX conversation
//! (caps + full EDID + negotiation) and reports the mode;
//! [`activate`] runs the modeset at the negotiated plan and
//! publishes audio. [`connect`] composes the two for callers
//! (and fixtures) that already hold a framebuffer.

use narf_drivers_sound::display_audio::{
    build_eld, clear_display_audio, publish_display_audio, DisplayConnector, DisplaySinkId,
};
use narf_lib::sync::IrqSafeSpinLock;

use crate::dp_aux::{AuxChannel as _, AuxError};
use crate::dp_edid::{read_full_edid, EdidReadError};
use crate::dp_link_training::{
    negotiate, read_caps, DpcdCaps, LinkError, LinkRate, NegotiatedLink, SourceCaps, TrainedLink,
};
use crate::intel_gpu_audio;
use crate::intel_gpu_aux::{IntelAux, MmioWindow};
use crate::intel_gpu_ddi::Ddi;
use crate::intel_gpu_modeset::{Framebuffer, LinkPlan, Mode, Modeset, ModesetError};
use crate::intel_gpu_pipes::Pipe;

/// PCH south-display HPD registers, ICP/TGP/ADP source profile.
pub const SDE_ISR: u64 = 0xc4000;
pub const SDE_IMR: u64 = 0xc4004;
pub const SDE_IIR: u64 = 0xc4008;
pub const SDE_IER: u64 = 0xc400c;
const SHOTPLUG: u64 = 0xc4030;
const FILTER: u64 = 0xc4038;

/// The south-display hotplug bank's layout for the one port the monitor
/// owns (combo B; A may be internal). ICP-class south displays (ICP, MCC,
/// JSP, TGP, ADP) put B at `SDE_DDI_HOTPLUG_ICP` bit 17 and its nibble in
/// `SHOTPLUG_CTL_DDI` bits 7:4; SPT-class ones (SPT, KBP, CNP, CMP: Linux
/// runs `spt_hpd_irq_setup` for every PCH from SPT to ICP) put it at
/// `SDE_PORTB_HOTPLUG_CPT` bit 21 and `PCH_PORT_HOTPLUG` bits 4 and 1:0,
/// at the same 0xC4030, with no hotplug filter register.
#[derive(Copy, Clone, Debug, PartialEq, Eq)]
enum HpdBank {
    Icp,
    Spt,
    /// Gen9 LP, which has no PCH: `PCH_PORT_HOTPLUG` at the same 0xC4030
    /// with the SPT layout, but the hotplug interrupts are the display
    /// engine's `GEN8_DE_PORT_*` bits 3-5 (`hpd_bxt`, `bxt_hpd_irq_handler`).
    Bxt,
}

/// `GEN8_DE_PORT_ISR` / `_IMR` / `_IIR` / `_IER`.
const DE_PORT_ISR: u64 = 0x44440;
const DE_PORT_IMR: u64 = 0x44444;
const DE_PORT_IIR: u64 = 0x44448;
const DE_PORT_IER: u64 = 0x4444c;

/// `SHOTPLUG_CTL_TC` (ICP class): the Type-C hotplug pins' nibbles.
const SHOTPLUG_TC: u64 = 0xc4034;

/// One owned port's bits in its south-display hotplug bank: the SDE
/// ISR/IMR/IER/IIR bit, the control register holding its nibble, and in it
/// the enable, the status field and the field's long-pulse value.
#[derive(Copy, Clone, Debug, PartialEq, Eq)]
struct HpdPort {
    ddi: Ddi,
    owned: u32,
    ctl: u64,
    enable: u32,
    status: u32,
    long: u32,
    /// The port's sense-inversion bit in `ctl` (Gen9 LP's
    /// `BXT_DDI*_HPD_INVERT`; 0 elsewhere).
    invert: u32,
}

/// ICP class, combo B: `SDE_DDI_HOTPLUG_ICP(HPD_PORT_B)`, `SHOTPLUG_CTL_DDI`
/// bits 7:4.
const ICP_B: HpdPort = HpdPort {
    ddi: Ddi::B,
    owned: 1 << 17,
    ctl: SHOTPLUG,
    enable: 0x80,
    status: 0x30,
    long: 0x20,
    invert: 0,
};
/// ICP class, Rocket Lake TC1 (DDI D) with TGP (`tgl_hpd_pin`):
/// `SDE_TC_HOTPLUG_ICP(HPD_PORT_TC1)`, `SHOTPLUG_CTL_TC` bits 3:0.
const ICP_TC1: HpdPort = HpdPort {
    ddi: Ddi::D,
    owned: 1 << 24,
    ctl: SHOTPLUG_TC,
    enable: 0x8,
    status: 0x3,
    long: 0x2,
    invert: 0,
};
/// ICP class, Rocket Lake TC2 (DDI E): `SHOTPLUG_CTL_TC` bits 7:4.
const ICP_TC2: HpdPort = HpdPort {
    ddi: Ddi::E,
    owned: 1 << 25,
    ctl: SHOTPLUG_TC,
    enable: 0x80,
    status: 0x30,
    long: 0x20,
    invert: 0,
};
/// SPT class, port B: `SDE_PORTB_HOTPLUG_CPT`, `PCH_PORT_HOTPLUG` bits 4
/// and 1:0.
const SPT_B: HpdPort = HpdPort {
    ddi: Ddi::B,
    owned: 1 << 21,
    ctl: SHOTPLUG,
    enable: 1 << 4,
    status: 0x3,
    long: 0x2,
    invert: 0,
};
/// SPT class, Rocket Lake TC1 (DDI D) with CMP (`rkl_hpd_pin`:
/// `HPD_PORT_C`): `SDE_PORTC_HOTPLUG_CPT`, bits 12 and 9:8.
const SPT_C: HpdPort = HpdPort {
    ddi: Ddi::D,
    owned: 1 << 22,
    ctl: SHOTPLUG,
    enable: 1 << 12,
    status: 0x300,
    long: 0x200,
    invert: 0,
};
/// SPT class, Rocket Lake TC2 (DDI E) with CMP (`HPD_PORT_D`):
/// `SDE_PORTD_HOTPLUG_CPT`, bits 20 and 17:16.
const SPT_D: HpdPort = HpdPort {
    ddi: Ddi::E,
    owned: 1 << 23,
    ctl: SHOTPLUG,
    enable: 1 << 20,
    status: 0x3_0000,
    long: 0x2_0000,
    invert: 0,
};

/// Gen9 LP, port B: `GEN8_DE_PORT_HOTPLUG(HPD_PORT_B)` (bit 4),
/// `PCH_PORT_HOTPLUG` bits 4 and 1:0.
const BXT_B: HpdPort = HpdPort {
    ddi: Ddi::B,
    owned: 1 << 4,
    ctl: SHOTPLUG,
    enable: 1 << 4,
    status: 0x3,
    long: 0x2,
    invert: 1 << 3,
};
/// Gen9 LP, port C: DE port bit 5, `PCH_PORT_HOTPLUG` bits 12 and 9:8.
const BXT_C: HpdPort = HpdPort {
    ddi: Ddi::C,
    owned: 1 << 5,
    ctl: SHOTPLUG,
    enable: 1 << 12,
    status: 0x300,
    long: 0x200,
    invert: 1 << 11,
};

impl HpdBank {
    /// Every port's write-1-to-clear status bits in control register
    /// `ctl`, kept zero on a write so other ports' events survive.
    const fn all_status(self, ctl: u64) -> u32 {
        match (self, ctl) {
            // TC1..TC6, one nibble each.
            (Self::Icp, SHOTPLUG_TC) => 0x0033_3333,
            (Self::Icp, _) => 0x3333,
            // PORTB 1:0, PORTC 9:8, PORTD 17:16, PORTA 25:24.
            (Self::Spt | Self::Bxt, _) => 0x0303_0303,
        }
    }

    /// The interrupt registers carrying the owned bits: (ISR, IMR, IIR, IER).
    const fn irq(self) -> (u64, u64, u64, u64) {
        match self {
            Self::Icp | Self::Spt => (SDE_ISR, SDE_IMR, SDE_IIR, SDE_IER),
            Self::Bxt => (DE_PORT_ISR, DE_PORT_IMR, DE_PORT_IIR, DE_PORT_IER),
        }
    }
}
#[derive(Copy, Clone, Debug, PartialEq, Eq)]
pub struct HpdProfile {
    family: crate::intel_gpu_aux::SourceFamily,
    device: u16,
    address: u32,
    config: u64,
    subsystem: (u16, u16),
}
impl HpdProfile {
    #[cfg(any(test, feature = "kernel-test"))]
    pub(crate) fn from_identity(
        family: crate::intel_gpu_gt::Gen12Platform,
        vendor: u16,
        device: u16,
        class: u32,
    ) -> Option<Self> {
        Self::for_source(
            crate::intel_gpu_aux::SourceFamily::Gen12(family),
            vendor,
            device,
            class,
        )
    }
    /// [`Self::from_identity`] for any source family. Gen11 pairs with an
    /// ICP-class south display, the same `SHOTPLUG_CTL_DDI` / filter /
    /// `SDE_DDI_HOTPLUG_ICP` bank (`icp_hpd_irq_setup`): Ice Lake with
    /// ICP (`INTEL_PCH_ICP_DEVICE_ID_TYPE` 0x3480, `_ICP2_` 0x3880), EHL/JSL
    /// with MCC (0x4B00, TGP-compatible) or JSP (0x4D80, ICP-compatible).
    /// Gen9 pairs with an SPT-class PCH (SPT, KBP, CNP, CMP), whose bank is
    /// the SPT layout ([`HpdBank::Spt`]). Rocket Lake pairs with TGP (the
    /// ICP-class bank) or with CMP/CMP2, which `intel_pch_type` reports as
    /// CNP ("CometPoint is CNP Compatible", `hpd_spt`); `rkl_hpd_pin` puts
    /// DDI B on `HPD_PORT_B` with either.
    pub(crate) fn for_source(
        family: crate::intel_gpu_aux::SourceFamily,
        vendor: u16,
        device: u16,
        class: u32,
    ) -> Option<Self> {
        use crate::intel_gpu_aux::SourceFamily::{Gen11, Gen12, Gen9};
        use crate::intel_gpu_gt::Gen11Platform::{ElkhartLake, IceLake, JasperLake};
        use crate::intel_gpu_gt::Gen12Platform::*;
        if vendor != 0x8086 || class != 0x060100 {
            return None;
        }
        let allowed = matches!(
            (family, device & 0xff80),
            (Gen12(TigerLake), 0xa080 | 0x4380)
                | (Gen12(RocketLake), 0xa080 | 0x4380 | 0x0280 | 0x0680)
                | (
                    Gen12(AlderLakeP | AlderLakeN),
                    0x7a80 | 0x5180 | 0x7a00 | 0x5480
                )
                | (Gen11(IceLake), 0x3480 | 0x3880)
                | (Gen11(ElkhartLake | JasperLake), 0x4b00 | 0x4d80)
                // SPT/SPT-LP, KBP, CNP/CNP-LP, CMP/CMP2/CMP-V.
                | (
                    Gen9 { .. },
                    0xa100 | 0x9d00 | 0xa280 | 0xa300 | 0x9d80 | 0x0280 | 0x0680 | 0xa380
                )
        );
        allowed.then_some(Self {
            family,
            device,
            address: 0,
            config: 0,
            subsystem: (0, 0),
        })
    }
    /// Observed PCI policy fact only. GPU MMIO still needs its own current
    /// capability/D0 check at every access; this grants no PCH config authority.
    #[cfg(any(test, feature = "kernel-test"))]
    pub(crate) fn from_observed(
        family: crate::intel_gpu_gt::Gen12Platform,
        segment: u16,
        devices: &[narf_bus::BusDevice],
    ) -> Option<Self> {
        Self::observed_for_source(
            crate::intel_gpu_aux::SourceFamily::Gen12(family),
            segment,
            devices,
        )
    }
    /// The GMBUS pin table of a Gen9 source's observed PCH (`intel_pch.c`):
    /// SPT, KBP and CMP-V (KBP-based, "SPT compatible") take `gmbus_pins_spt`,
    /// CNP and CMP the CNP pins. `None` for every other family.
    pub(crate) fn gen9_gmbus_table(&self) -> Option<crate::intel_gpu_gmbus::GmbusPinTable> {
        use crate::intel_gpu_gmbus::GmbusPinTable;
        if !matches!(self.family, crate::intel_gpu_aux::SourceFamily::Gen9 { .. }) {
            return None;
        }
        if self.bank() == HpdBank::Bxt {
            return Some(GmbusPinTable::Bxt);
        }
        match self.device & 0xff80 {
            0xa100 | 0x9d00 | 0xa280 | 0xa380 => Some(GmbusPinTable::Spt),
            0xa300 | 0x9d80 | 0x0280 | 0x0680 => Some(GmbusPinTable::Cnp),
            _ => None,
        }
    }
    /// `intel_pps_get_registers`: whether the panel power sequencer still
    /// has `PP_DIVISOR` — a display-9 source on a pre-CNP south display
    /// (SPT, SPT-LP, KBP, and CMP-V, which `intel_pch_type` reports as SPT:
    /// "CMP-V is based on KBP"). Gen9 LP and every CNP-or-later PCH keep
    /// the power-cycle delay in `PP_CONTROL`.
    pub(crate) fn has_pp_divisor(&self) -> bool {
        matches!(self.family, crate::intel_gpu_aux::SourceFamily::Gen9 { .. })
            && self.bank() == HpdBank::Spt
            && matches!(self.device & 0xff80, 0xa100 | 0x9d00 | 0xa280 | 0xa380)
    }
    /// The GMBUS pin table of a Rocket Lake source's observed PCH:
    /// `gmbus_pins_icp` with TGP, `gmbus_pins_cnp` with CMP/CMP2 (CNP
    /// compatible). `None` for every other family.
    pub(crate) fn rkl_gmbus_table(&self) -> Option<crate::intel_gpu_gmbus::GmbusPinTable> {
        use crate::intel_gpu_gmbus::GmbusPinTable;
        if self.family
            != crate::intel_gpu_aux::SourceFamily::Gen12(
                crate::intel_gpu_gt::Gen12Platform::RocketLake,
            )
        {
            return None;
        }
        Some(match self.bank() {
            HpdBank::Icp => GmbusPinTable::Icp,
            HpdBank::Spt | HpdBank::Bxt => GmbusPinTable::Cnp,
        })
    }
    /// The bank this profile's south display uses: the SPT layout for an
    /// SPT-class PCH (every Gen9 pairing, and Rocket Lake on CMP), the ICP
    /// layout otherwise.
    const fn bank(&self) -> HpdBank {
        if let crate::intel_gpu_aux::SourceFamily::Gen9 { platform, .. } = self.family {
            if platform.is_lp() {
                return HpdBank::Bxt;
            }
        }
        match self.device & 0xff80 {
            0xa100 | 0x9d00 | 0xa280 | 0xa300 | 0x9d80 | 0x0280 | 0x0680 | 0xa380 => HpdBank::Spt,
            _ => HpdBank::Icp,
        }
    }
    /// The ports this profile's monitor owns: combo B, and on Rocket Lake
    /// also its TC1/TC2 combo ports (DDI D/E) on the PCH's pins for them.
    const fn ports(&self) -> &'static [HpdPort] {
        let rkl = matches!(
            self.family,
            crate::intel_gpu_aux::SourceFamily::Gen12(
                crate::intel_gpu_gt::Gen12Platform::RocketLake
            )
        );
        match (self.bank(), rkl) {
            (HpdBank::Icp, false) => &[ICP_B],
            (HpdBank::Icp, true) => &[ICP_B, ICP_TC1, ICP_TC2],
            (HpdBank::Spt, false) => &[SPT_B],
            (HpdBank::Spt, true) => &[SPT_B, SPT_C, SPT_D],
            // Both of Gen9 LP's external DDIs.
            (HpdBank::Bxt, _) => &[BXT_B, BXT_C],
        }
    }
    /// [`Self::from_observed`] for any source family ([`Self::for_source`]).
    pub(crate) fn observed_for_source(
        family: crate::intel_gpu_aux::SourceFamily,
        segment: u16,
        devices: &[narf_bus::BusDevice],
    ) -> Option<Self> {
        use narf_bus::{BusAddr, BusKind};
        // Gen9 LP has no PCH: the display engine is the hotplug source.
        if matches!(
            family,
            crate::intel_gpu_aux::SourceFamily::Gen9 { platform, .. } if platform.is_lp()
        ) {
            return Some(Self {
                family,
                device: 0,
                address: 0,
                config: 0,
                subsystem: (0, 0),
            });
        }
        let mut found = None;
        for pch in devices {
            let BusAddr::Pcie(addr) = pch.addr else {
                continue;
            };
            if addr.segment != segment || addr.bus != 0 || pch.id.class != 0x060100 {
                continue;
            }
            if found.is_some() {
                return None;
            }
            let profile = Self::for_source(family, pch.id.vendor, pch.id.device, pch.id.class)
                .and_then(|mut profile| {
                    let BusKind::Pcie {
                        addr: actual,
                        cfg_phys,
                    } = pch.kind
                    else {
                        return None;
                    };
                    if actual != addr {
                        return None;
                    }
                    profile.address = (u32::from(addr.segment) << 16)
                        | (u32::from(addr.bus) << 8)
                        | (u32::from(addr.device) << 3)
                        | u32::from(addr.function);
                    profile.config = cfg_phys.raw();
                    profile.subsystem = (pch.id.subsystem_vendor, pch.id.subsystem_id);
                    Some(profile)
                });
            found = Some(profile);
        }
        found.flatten()
    }
    #[cfg(any(test, feature = "kernel-test"))]
    pub(crate) fn at(mut self, address: u32) -> Self {
        self.address = address;
        self
    }
}
/// PCH bank bit positions only. A bit does not prove a platform exposes that
/// combo port: this monitor owns B only on source-exposed TGL/ADL-P/N.
pub fn hotplug_bit(ddi: Ddi) -> Option<u32> {
    match ddi {
        Ddi::B => Some(1 << 17),
        Ddi::C => Some(1 << 18),
        _ => None,
    }
}

/// A hotplug transition on a combo DDI, as classified by
/// [`HpdMonitor::poll`].
#[derive(Copy, Clone, Debug, PartialEq, Eq)]
pub enum HpdEvent {
    /// Level rose: a sink is now connected.
    Connected(Ddi),
    /// Level fell: the sink went away.
    Disconnected(Ddi),
    /// Short pulse (IRQ_HPD) on a live connection: re-check
    /// link status; retrain if the link lost lock.
    RetrainRequired(Ddi),
}

/// Most ports one profile owns ([`HpdProfile::ports`]).
const MAX_PORTS: usize = 3;

/// The control registers a bank's ports live in.
const CTL_REGS: [u64; 2] = [SHOTPLUG, SHOTPLUG_TC];

/// Retained source-exposed combo latch monitor. Probe and the existing runtime actor poll it;
/// owned interrupt sources remain masked until a display IRQ owner exists.
#[derive(Debug, Default)]
pub struct HpdMonitor {
    level: [bool; MAX_PORTS],
    pending: u32,
    long: u32,
    /// Owned bits whose live level a connector `->detect` sensed against
    /// `level` ([`HpdMonitor::live`]); the next poll confirms them.
    reprobe: u32,
    profile: Option<HpdProfile>,
    uncertain: bool,
    initialized: bool,
}
impl HpdMonitor {
    pub const fn new() -> Self {
        Self {
            level: [false; MAX_PORTS],
            pending: 0,
            long: 0,
            reprobe: 0,
            profile: None,
            uncertain: false,
            initialized: false,
        }
    }
    pub fn uncertain(&self) -> bool {
        self.uncertain
    }
    fn bank(&self) -> HpdBank {
        self.profile.map_or(HpdBank::Icp, |p| p.bank())
    }
    fn ports(&self) -> &'static [HpdPort] {
        self.profile.map_or(&[ICP_B], |p| p.ports())
    }
    /// The owned SDE bits, and per control register the owned enables and
    /// status fields (`(reg, enable, status)`, registers no port uses
    /// skipped).
    fn owned(&self) -> (u32, [(u64, u32, u32); 2]) {
        let mut sde = 0;
        let mut regs = CTL_REGS.map(|reg| (reg, 0, 0));
        for port in self.ports() {
            sde |= port.owned;
            for (reg, enable, status) in regs.iter_mut() {
                if *reg == port.ctl {
                    *enable |= port.enable;
                    *status |= port.status;
                }
            }
        }
        (sde, regs)
    }
    /// The owned ports' invert bits in `reg` and the VBT's choice of them
    /// (`bxt_hotplug_enables`), as (mask, value). Only Gen9 LP has any.
    fn invert(&self, reg: u64) -> (u32, u32) {
        let vbt = crate::intel_gpu_vbt::gen9_lp();
        let mut mask = 0;
        let mut value = 0;
        for port in self.ports().iter().filter(|p| p.ctl == reg) {
            mask |= port.invert;
            let set = match port.ddi {
                Ddi::B => vbt.hpd_invert_b,
                Ddi::C => vbt.hpd_invert_c,
                _ => false,
            };
            if set {
                value |= port.invert;
            }
        }
        (mask, value)
    }
    fn qualify<M: MmioWindow + ?Sized>(&mut self, io: &M) -> bool {
        let Some(profile) = io.gen12_hpd_profile() else {
            if self.profile.is_some() {
                self.uncertain = true;
            }
            return false;
        };
        if self.profile.is_some_and(|old| old != profile) || !io.display_access_ok() {
            self.uncertain = true;
            return false;
        }
        if profile.bank() == HpdBank::Icp && io.read32(FILTER) != 0xf8 {
            if self.profile.is_some() {
                self.uncertain = true;
            }
            return false;
        } // shared source250us filter (ICP-class only); never seize it
        self.profile = Some(profile);
        true
    }
    pub fn enable_interrupts<M: MmioWindow + ?Sized>(&mut self, io: &M) {
        if !self.qualify(io) || self.uncertain || self.initialized {
            return;
        }
        let bank = self.bank();
        let (_, sde_imr, sde_iir, sde_ier) = bank.irq();
        let (owned, regs) = self.owned();
        let ier = io.read32(sde_ier);
        let imr = io.read32(sde_imr);
        if !io.display_access_ok() {
            self.uncertain = true;
            return;
        }
        // Mask/readback first: inherited IMR may have this source unmasked
        // while its IER latch was disabled. Never transiently enable an IRQ.
        io.write32(sde_imr, imr | owned);
        let masked = io.read32(sde_imr);
        if !io.display_access_ok() || masked & owned != owned {
            self.uncertain = true;
            return;
        }
        io.write32(sde_ier, ier | owned);
        // Establish the first owned status incarnation. A stale orphan LONG
        // without IIR must not contaminate the first later SHORT. The source
        // setup RMW clears observed owned W1C status while enabling detection.
        // Preserve raw captured IIR before ACK so any partial setup is uncertain.
        let inherited = io.read32(sde_iir);
        if inherited == u32::MAX || !io.display_access_ok() {
            self.uncertain = true;
            return;
        }
        let captured = inherited & owned;
        self.pending |= captured;
        if captured != 0 {
            io.write32(sde_iir, captured);
        }
        for (reg, enable, status) in regs {
            if enable == 0 {
                continue;
            }
            let ctl = io.read32(reg);
            if ctl == u32::MAX || !io.display_access_ok() {
                self.uncertain = true;
                return;
            }
            // bxt_hpd_detection_setup: each owned port's invert bit is the
            // VBT's (`intel_hpd_hotplug_mask` clears it with the enable).
            let (invert_mask, invert) = self.invert(reg);
            io.write32(
                reg,
                (ctl & !bank.all_status(reg) & !invert_mask) | (ctl & status) | enable | invert,
            );
        }
        let observed_ier = io.read32(sde_ier);
        let observed_imr = io.read32(sde_imr);
        let mut ok = io.display_access_ok()
            && observed_ier & owned == owned
            && observed_imr & owned == owned;
        for (reg, enable, status) in regs {
            if enable == 0 {
                continue;
            }
            let observed_ctl = io.read32(reg);
            let (invert_mask, invert) = self.invert(reg);
            ok &= observed_ctl != u32::MAX
                && observed_ctl & enable == enable
                && observed_ctl & invert_mask == invert
                && observed_ctl & status == 0;
        }
        if !ok || !io.display_access_ok() {
            self.uncertain = true;
        } else {
            self.pending &= !captured;
            self.long &= !owned;
            self.initialized = true;
        }
    }
    pub fn poll<M: MmioWindow + ?Sized>(&mut self, io: &M) -> Option<HpdEvent> {
        if !self.qualify(io) || self.uncertain {
            return None;
        }
        let bank = self.bank();
        let (sde_isr, _, sde_iir, _) = bank.irq();
        let ports = self.ports();
        let (owned, _) = self.owned();
        if !self.initialized {
            self.enable_interrupts(io);
            if !self.initialized || self.uncertain {
                return None;
            }
        }
        let levels = io.read32(sde_isr);
        let edges = io.read32(sde_iir);
        if levels == u32::MAX || edges == u32::MAX || !io.display_access_ok() {
            self.uncertain = true;
            return None;
        }
        let captured = edges & owned;
        self.pending |= captured; // retain before the first owned W1C
        if captured != 0 {
            io.write32(sde_iir, captured); // source ACK order: IIR before SHOTPLUG
            if !self.latch(io, captured) {
                return None;
            }
        }
        for (index, port) in ports.iter().enumerate() {
            let (ddi, bit) = (port.ddi, port.owned);
            let now = levels & bit != 0;
            // Live ISR may be low during a legal short pulse. Source long
            // detection gates removal; no single low sample proves unplug.
            if now && !self.level[index] {
                self.level[index] = true;
                self.pending &= !bit;
                self.long &= !bit;
                return Some(HpdEvent::Connected(ddi));
            }
            if self.pending & bit != 0 {
                let long = self.long & bit != 0;
                self.pending &= !bit;
                self.long &= !bit;
                if self.level[index] {
                    if long && !now {
                        self.level[index] = false;
                        return Some(HpdEvent::Disconnected(ddi));
                    }
                    return Some(HpdEvent::RetrainRequired(ddi));
                }
            }
            // A fall a connector `->detect` sensed (`Self::live`) and this
            // pass's sample confirms: two low samples, a pass apart, stand
            // in for the long-pulse latch the removal did not leave.
            if self.reprobe & bit != 0 {
                self.reprobe &= !bit;
                if !now && self.level[index] {
                    self.level[index] = false;
                    return Some(HpdEvent::Disconnected(ddi));
                }
            }
        }
        None
    }

    /// `intel_digital_port_connected`'s live-status read for `ddi` (the
    /// bank's ISR, as [`Self::poll`] samples it), touching no latch: a
    /// connector `->detect`. A level other than the one this monitor last
    /// acted on flags the port, so the next poll reports the change (a
    /// rise it reports anyway; a fall once that poll's sample agrees).
    /// `None` for a port this monitor does not own, before its sources are
    /// set up and trusted, or on a failed read.
    pub fn live<M: MmioWindow + ?Sized>(&mut self, io: &M, ddi: Ddi) -> Option<bool> {
        if !self.ready(io) {
            return None;
        }
        let (sde_isr, _, _, _) = self.bank().irq();
        let (index, port) = self
            .ports()
            .iter()
            .enumerate()
            .find(|(_, p)| p.ddi == ddi)?;
        let levels = io.read32(sde_isr);
        if levels == u32::MAX || !io.display_access_ok() {
            return None;
        }
        let now = levels & port.owned != 0;
        if now != self.level[index] {
            self.reprobe |= port.owned;
        }
        Some(now)
    }
}

impl HpdMonitor {
    /// The pins' long/short decode for the `captured` owned IIR bits
    /// (`intel_get_hpd_pins` over `spt_port_hotplug_long_detect` /
    /// `bxt_port_hotplug_long_detect`): read each control register the
    /// pins live in, latch their long-pulse bits and write back only their
    /// own status (`intel_de_rmw(PCH_PORT_HOTPLUG, 0, 0)` restricted to the
    /// owned fields). `false` (uncertain) on lost access.
    fn latch<M: MmioWindow + ?Sized>(&mut self, io: &M, captured: u32) -> bool {
        let bank = self.bank();
        let ports = self.ports();
        for reg in CTL_REGS {
            let in_reg = || {
                ports
                    .iter()
                    .filter(|p| p.ctl == reg && captured & p.owned != 0)
            };
            if in_reg().next().is_none() {
                continue;
            }
            let ctl = io.read32(reg);
            if ctl == u32::MAX || !io.display_access_ok() {
                self.uncertain = true;
                return false;
            }
            let mut status = 0;
            for port in in_reg() {
                let own = ctl & port.status;
                if own & port.long == port.long {
                    self.long |= port.owned;
                }
                status |= own;
            }
            // Never carry another owner's read-one status into a W1C write.
            io.write32(reg, (ctl & !bank.all_status(reg)) | status);
            if !io.display_access_ok() {
                self.uncertain = true;
                return false;
            }
        }
        true
    }

    /// Whether the monitor's owned sources are set up and trusted.
    fn ready<M: MmioWindow + ?Sized>(&mut self, io: &M) -> bool {
        self.qualify(io) && !self.uncertain && self.initialized
    }

    /// The Gen9 interrupt owner's half of a hotplug interrupt
    /// (`gen8_read_and_ack_pch_irqs` + `spt_irq_handler`, or on Gen9 LP the
    /// DE port IIR of `gen8_de_irq_handler` + `bxt_hpd_irq_handler`): read
    /// `iir_reg`, acknowledge every set bit (the interrupt owner owns the
    /// whole register, as Linux does), and latch the owned pins' long/short
    /// status for the next [`Self::poll`]. Returns the IIR read and whether
    /// an owned pin triggered; `None` for an all-ones read.
    pub fn irq_ack<M: MmioWindow + ?Sized>(&mut self, io: &M, iir_reg: u64) -> Option<(u32, bool)> {
        let iir = io.read32(iir_reg);
        if iir == u32::MAX || !io.display_access_ok() {
            if self.initialized {
                self.uncertain = true;
            }
            return None;
        }
        if iir == 0 {
            return Some((0, false));
        }
        let ready = self.ready(io) && self.bank().irq().2 == iir_reg;
        let captured = if ready { iir & self.owned().0 } else { 0 };
        self.pending |= captured; // retain before the W1C
        io.write32(iir_reg, iir);
        if captured != 0 && !self.latch(io, captured) {
            return Some((iir, false));
        }
        Some((iir, captured != 0))
    }

    /// `ibx_display_interrupt_update` / `bdw_update_port_irq` for the
    /// owned pins (`spt_hpd_irq_setup`, `bxt_hpd_irq_setup`): with the Gen9
    /// interrupt owner installed, clear (`unmask`) or set the owned bits in
    /// the bank's IMR and read them back. `false` when the monitor is not
    /// set up or the readback disagrees; nothing is written then.
    pub fn irq_unmask<M: MmioWindow + ?Sized>(&mut self, io: &M, unmask: bool) -> bool {
        if !self.ready(io) {
            return false;
        }
        let (_, imr, _, _) = self.bank().irq();
        let owned = self.owned().0;
        let current = io.read32(imr);
        if current == u32::MAX || !io.display_access_ok() {
            self.uncertain = true;
            return false;
        }
        let want = if unmask {
            current & !owned
        } else {
            current | owned
        };
        io.write32(imr, want);
        let observed = io.read32(imr);
        observed != u32::MAX && observed & owned == want & owned && io.display_access_ok()
    }

    /// `intel_hpd_init` after a power loss: set the owned sources up again
    /// ([`Self::enable_interrupts`]); `true` when they are.
    pub fn irq_reinit<M: MmioWindow + ?Sized>(&mut self, io: &M) -> bool {
        if self.uncertain {
            return false;
        }
        self.initialized = false;
        self.enable_interrupts(io);
        self.initialized && !self.uncertain
    }
}

static HPD_MONITOR: IrqSafeSpinLock<HpdMonitor> = IrqSafeSpinLock::new(HpdMonitor::new());

/// [`HpdMonitor::irq_ack`] on the shared monitor, for the Gen9 interrupt
/// owner (`narf.intel.gen9_irq=1`). It runs under the owner's display
/// `DC_off` reference, so it takes none of its own.
pub(crate) fn hpd_irq_ack<M: MmioWindow + ?Sized>(mmio: &M, iir_reg: u64) -> Option<(u32, bool)> {
    HPD_MONITOR.lock().irq_ack(mmio, iir_reg)
}

/// [`HpdMonitor::irq_unmask`] on the shared monitor.
pub(crate) fn hpd_irq_unmask<M: MmioWindow + ?Sized>(mmio: &M, unmask: bool) -> bool {
    HPD_MONITOR.lock().irq_unmask(mmio, unmask)
}

/// [`HpdMonitor::irq_reinit`] on the shared monitor, with DC states exited
/// as for [`enable_hpd_interrupts`].
pub(crate) fn hpd_irq_reinit<M: MmioWindow + ?Sized>(mmio: &M) -> bool {
    let Ok(dc) =
        crate::intel_gpu_gen9_dc_states::acquire(crate::intel_gpu_gen9_dc_states::Gen9DcUser::Hpd)
    else {
        return false;
    };
    let ok = HPD_MONITOR.lock().irq_reinit(mmio);
    drop(dc);
    ok
}

/// Poll the shared HPD monitor once (production entry point;
/// see `intel_gpu::poll_dp_hpd_events`).
pub fn poll_hpd_event<M: MmioWindow + ?Sized>(mmio: &M) -> Option<HpdEvent> {
    // Gen9: the hotplug poll runs with DC states exited (stricter than
    // Linux, whose hotplug handler takes no power domain); a refused exit
    // reports no event. Inert elsewhere.
    let dc =
        crate::intel_gpu_gen9_dc_states::acquire(crate::intel_gpu_gen9_dc_states::Gen9DcUser::Hpd)
            .ok()?;
    let event = HPD_MONITOR.lock().poll(mmio);
    drop(dc);
    event
}
pub(crate) fn hpd_uncertain() -> bool {
    HPD_MONITOR.lock().uncertain()
}

/// [`HpdMonitor::live`] on the shared monitor, for a connector
/// `->detect`: the live HPD level of `ddi`, read as [`poll_hpd_event`]
/// reads it (Gen9: with DC states exited; a refused exit senses nothing),
/// leaving the hotplug pass to act on it.
pub fn hpd_live<M: MmioWindow + ?Sized>(mmio: &M, ddi: Ddi) -> Option<bool> {
    let dc =
        crate::intel_gpu_gen9_dc_states::acquire(crate::intel_gpu_gen9_dc_states::Gen9DcUser::Hpd)
            .ok()?;
    let live = HPD_MONITOR.lock().live(mmio, ddi);
    drop(dc);
    live
}

/// Enable the shared monitor's source latches while keeping its owned SDE
/// sources masked. This poll-only owner does not claim an IRQ consumer.
pub fn enable_hpd_interrupts<M: MmioWindow + ?Sized>(mmio: &M) {
    // Gen9: as `poll_hpd_event`; a refused DC exit enables nothing.
    let Ok(dc) =
        crate::intel_gpu_gen9_dc_states::acquire(crate::intel_gpu_gen9_dc_states::Gen9DcUser::Hpd)
    else {
        return;
    };
    HPD_MONITOR.lock().enable_interrupts(mmio);
    drop(dc);
}

/// The Intel Gen12 source envelope negotiation runs against:
/// HBR3 over 4 lanes (the combo PHY's documented ceiling).
pub const INTEL_SOURCE_CAPS: SourceCaps = SourceCaps {
    max_rate: LinkRate::Hbr3,
    max_lanes: 4,
};

/// The source envelope for `family` on `ddi`, as
/// `intel_dp_set_source_rates` limits it below display 12: display 9 tops
/// out at HBR2 (`skl_rates`), Ice Lake's combo PHYs at HBR2 for an external
/// sink and its Type-C ports at HBR3 (`icl_max_source_rate`), and
/// Elkhart/Jasper Lake external ports at HBR3 (`ehl_max_source_rate`).
/// Gen12 keeps [`INTEL_SOURCE_CAPS`] on every port. That is a deliberate
/// divergence: Linux's `icl_max_source_rate` also caps Tiger Lake's combo
/// ports at HBR2 for a non-eDP sink, and this source offers HBR3 there.
/// Negotiation still settles on the sink's rate, and the training fallback
/// steps down from HBR3 when a link will not hold it.
pub fn source_caps(family: Option<crate::intel_gpu_aux::SourceFamily>, ddi: Ddi) -> SourceCaps {
    use crate::intel_gpu_aux::SourceFamily;
    use crate::intel_gpu_gt::Gen11Platform;
    let max_rate = match family {
        Some(SourceFamily::Gen9 { .. }) => LinkRate::Hbr2,
        Some(SourceFamily::Gen11(Gen11Platform::IceLake)) => {
            match crate::intel_gpu_gen11_ddi::phy_for_port(Gen11Platform::IceLake, ddi) {
                Some(crate::intel_gpu_gen11_ddi::Gen11Phy::Mg { .. }) => LinkRate::Hbr3,
                _ => LinkRate::Hbr2,
            }
        }
        _ => INTEL_SOURCE_CAPS.max_rate,
    };
    SourceCaps {
        max_rate,
        max_lanes: INTEL_SOURCE_CAPS.max_lanes,
    }
}

/// `ICL_PWR_WELL_CTL_AUX2`: the driver's request register for the per-port
/// AUX wells (`ICL_PW_CTL_IDX_AUX_*`, `TGL_PW_CTL_IDX_AUX_TC*`).
pub(crate) const PWR_WELL_CTL_AUX2: u64 = 0x4_5444;
/// `ICL_PWR_WELL_CTL_DDI2`: the driver's request register for the per-port
/// DDI IO wells (`ICL_PW_CTL_IDX_DDI_*`, `TGL_PW_CTL_IDX_DDI_TC*`).
pub(crate) const PWR_WELL_CTL_DDI2: u64 = 0x4_5454;

/// The AUX and DDI IO well index of a display-12 combo port, in the
/// platform's power-well map: A and B are `ICL_PW_CTL_IDX_{AUX,DDI}_A/B`
/// (0/1) on Tiger, Rocket and Alder Lake P/N; Rocket Lake's TC1/TC2 combo
/// ports (DDI D/E, PHY C/D) take `TGL_PW_CTL_IDX_*_TC1/TC2` (3/4,
/// `rkl_power_wells_ddi_aux`). Type-C ports own their wells through the
/// Type-C PHY ([`crate::intel_gpu_gen12_tc`]); Alder Lake S's map is its
/// own and is not owned here.
pub(crate) const fn combo_port_well(
    family: crate::intel_gpu_gt::Gen12Platform,
    ddi: Ddi,
) -> Option<u32> {
    use crate::intel_gpu_gt::Gen12Platform;
    match (family, ddi) {
        (Gen12Platform::AlderLakeS, _) => None,
        (_, Ddi::A) => Some(0),
        (_, Ddi::B) => Some(1),
        (Gen12Platform::RocketLake, Ddi::D) => Some(3),
        (Gen12Platform::RocketLake, Ddi::E) => Some(4),
        _ => None,
    }
}

/// The well request bits this driver set (and so may clear) in
/// [`PWR_WELL_CTL_AUX2`] and [`PWR_WELL_CTL_DDI2`].
#[derive(Copy, Clone, Debug, Default, PartialEq, Eq)]
pub(crate) struct PortWells {
    pub(crate) aux: u32,
    pub(crate) ddi: u32,
}

/// Power a display-12 combo port's DDI IO and AUX wells for a connected
/// sink, as Linux takes the port's `ddi_io_power_domain`
/// (`intel_ddi_pre_enable`) and its AUX domain (`intel_dp_aux_xfer`):
/// `hsw_power_well_enable` sets the driver REQUEST bit and waits 1 ms for
/// STATE. Like `hsw_wait_for_power_well_enable` a timeout does not fail
/// (the AUX transfer or the modeset that needs the well reports it). A
/// request already set (another owner, or BIOS state in the driver
/// register) is left alone and not returned, so [`release_port_wells`]
/// never drops a well this call did not raise.
pub(crate) fn request_port_wells<M: MmioWindow + ?Sized>(
    mmio: &M,
    family: crate::intel_gpu_gt::Gen12Platform,
    ddi: Ddi,
) -> PortWells {
    let Some(idx) = combo_port_well(family, ddi) else {
        return PortWells::default();
    };
    let raise = |reg: u64, idx: u32| {
        let (req, state) = (2u32 << (idx * 2), 1u32 << (idx * 2));
        let cur = mmio.read32(reg);
        if cur == u32::MAX || !mmio.display_access_ok() || cur & req != 0 {
            return 0;
        }
        mmio.write32(reg, cur | req);
        let _ = narf_scheduler::responsive_spin_until(
            || mmio.read32(reg) & state != 0,
            narf_time::Deadline::after_us(1_000),
        );
        req
    };
    // Rocket Lake's TC1/TC2 lanes and AUX sit in PW_3's domains
    // (`RKL_PW_3_POWER_DOMAINS`). PW_3 is also Pipe B's well, which the
    // modeset raises and never drops, so it is raised here and not held.
    if family == crate::intel_gpu_gt::Gen12Platform::RocketLake && matches!(ddi, Ddi::D | Ddi::E) {
        let _ = raise(crate::intel_gpu_modeset::PWR_WELL_CTL2, 2);
    }
    let ddi_bit = raise(PWR_WELL_CTL_DDI2, idx);
    let aux_bit = raise(PWR_WELL_CTL_AUX2, idx);
    PortWells {
        aux: aux_bit,
        ddi: ddi_bit,
    }
}

/// `hsw_power_well_disable` for the requests in `held`: clear them (AUX
/// first, the reverse of [`request_port_wells`]). Another requester keeps
/// its well on.
pub(crate) fn release_port_wells<M: MmioWindow + ?Sized>(mmio: &M, held: PortWells) {
    for (reg, bits) in [(PWR_WELL_CTL_AUX2, held.aux), (PWR_WELL_CTL_DDI2, held.ddi)] {
        if bits == 0 {
            continue;
        }
        let cur = mmio.read32(reg);
        if cur == u32::MAX || !mmio.display_access_ok() {
            continue;
        }
        mmio.write32(reg, cur & !bits);
    }
}

/// Errors the DP session can return. Each variant names the
/// layer that failed so callers log precisely.
#[derive(Clone, Debug, PartialEq, Eq)]
pub enum DpError {
    /// Capability read / training failed in the shared core.
    Link(LinkError),
    /// EDID read or parse failed.
    Edid(EdidReadError),
    /// The modeset orchestrator failed.
    Modeset(ModesetError),
}

impl From<LinkError> for DpError {
    fn from(e: LinkError) -> Self {
        DpError::Link(e)
    }
}

impl From<EdidReadError> for DpError {
    fn from(e: EdidReadError) -> Self {
        DpError::Edid(e)
    }
}

impl From<ModesetError> for DpError {
    fn from(e: ModesetError) -> Self {
        DpError::Modeset(e)
    }
}

impl From<AuxError> for DpError {
    fn from(e: AuxError) -> Self {
        DpError::Link(LinkError::AuxFailure(e))
    }
}

/// Largest EDID this session buffers: base + 3 extensions.
/// The CTA block the audio path needs is extension 1; three
/// extension slots cover every real panel the driver targets.
pub const EDID_CAPACITY: usize = 512;

/// The result of the AUX-side sink probe: everything
/// [`activate`] needs, plus the raw EDID for the caller's own
/// inspection.
#[derive(Clone, Debug)]
pub struct DpSinkProbe {
    /// The DDI the sink hangs off.
    pub ddi: Ddi,
    /// Decoded DPCD receiver capabilities.
    pub caps: DpcdCaps,
    /// The sink's preferred mode (first detailed timing).
    pub mode: Mode,
    /// The negotiated link configuration for that mode.
    pub negotiated: NegotiatedLink,
    /// The sink's VRR range when it is VRR-capable (Linux
    /// `intel_vrr_is_capable`: DPCD Ignore-MSA bit + EDID range
    /// spread > 10 Hz); `None` otherwise. Published to the VRR
    /// state on activation so the per-modeset compute uses the
    /// sink's real range.
    pub vrr_range: Option<crate::intel_gpu_vrr::VrrRange>,
    /// The complete EDID bytes (`edid_len` valid).
    pub edid: [u8; EDID_CAPACITY],
    /// Valid byte count in `edid`.
    pub edid_len: usize,
}

/// A live external DP connection: the trained link plus the
/// bookkeeping disconnect/retrain need.
#[derive(Clone, Debug)]
pub struct DpConnection {
    /// Exact source family retained through retrain/disconnect.
    pub family: crate::intel_gpu_aux::SourceFamily,
    /// The DDI the sink hangs off.
    pub ddi: Ddi,
    /// The pipe scanning this connection out, claimed from
    /// `intel_gpu_multipipe` by the glue. Connections made
    /// through the original single-pipe entry points sit on
    /// Pipe A, as they always did (#1017).
    pub pipe: Pipe,
    /// The mode being scanned out.
    pub mode: Mode,
    /// The link as actually trained (post-fallback).
    pub trained: TrainedLink,
    /// The sink capabilities read at connect time.
    pub caps: DpcdCaps,
    /// Whether an ELD was published for this connection.
    pub audio_published: bool,
    /// What a DP-to-HDMI 2.1 PCON's HDMI side runs
    /// ([`crate::dp_pcon::check_frl_training`]).
    pub pcon: crate::dp_pcon::PconLink,
}

/// `intel_dp_check_frl_training` for the sink behind `ddi`: a
/// source-control PCON driving an HDMI 2.1 sink (the EDID read through it
/// carries the HDMI VSDB and a max FRL rate) trains FRL, falling back to
/// TMDS. Anything else is left untouched, as is a PCON whose caps cannot
/// be read.
pub fn pcon_frl_training<M: MmioWindow + ?Sized>(
    mmio: &M,
    ddi: Ddi,
    dpcd_rev: u8,
    edid: &[u8],
) -> crate::dp_pcon::PconLink {
    use crate::dp_pcon::{check_frl_training, read_pcon_caps, sink_max_frl_gbps, PconLink};
    let mut aux = IntelAux::new(mmio, ddi);
    let Ok(Some(pcon)) = read_pcon_caps(&mut aux, dpcd_rev) else {
        return PconLink::Untouched;
    };
    let hf = crate::intel_gpu_hdmi::parse_hf_vsdb(edid);
    let sink_max = sink_max_frl_gbps(hf.max_frl_gbps, hf.dsc_max_frl_gbps, &pcon);
    check_frl_training(
        &mut aux,
        &pcon,
        crate::intel_gpu_hdmi::is_hdmi_sink(edid),
        sink_max,
        |us| {
            let _ = narf_scheduler::responsive_spin_until(
                || false,
                narf_time::Deadline::after_ns(u64::from(us) * 1000),
            );
        },
    )
}

/// The display-audio sink id for a DDI: DDI index + 1 (0 is
/// reserved). The HDMI lane (#1019) uses the same id for the
/// same physical connector.
pub fn sink_id_for(ddi: Ddi) -> DisplaySinkId {
    DisplaySinkId((ddi as u32) + 1)
}

/// Convert the EDID's preferred detailed timing into the
/// modeset's `Mode` shape (same field mapping the modeset's own
/// EDID path uses). Shared with the MST session layer (#1017),
/// whose per-sink EDIDs arrive over sideband messages instead
/// of the native I²C-over-AUX channel — the conversion must not
/// fork.
pub(crate) fn mode_from_edid(edid_raw: &[u8]) -> Result<Mode, DpError> {
    let edid = narf_graphics::edid::Edid::parse(&edid_raw[..128])
        .map_err(|e| DpError::Edid(EdidReadError::Parse(e)))?;
    let d = edid
        .preferred_timing()
        .map_err(|e| DpError::Edid(EdidReadError::Parse(e)))?;
    Ok(Mode {
        pixel_clock_khz: d.pixel_clock_khz,
        h_active: d.h_active,
        h_total: d.h_active + d.h_blanking,
        h_sync_start: d.h_active + d.h_sync_offset,
        h_sync_end: d.h_active + d.h_sync_offset + d.h_sync_width,
        v_active: d.v_active,
        v_total: d.v_active + d.v_blanking,
        v_sync_start: d.v_active + d.v_sync_offset,
        v_sync_end: d.v_active + d.v_sync_offset + d.v_sync_width,
        h_sync_positive: d.h_sync_positive,
        v_sync_positive: d.v_sync_positive,
    })
}

/// Phase 1 of a connect: run the AUX conversation — read the
/// sink's DPCD capabilities, read the complete EDID, and
/// negotiate the link for the sink's preferred mode. No display
/// registers are touched beyond the AUX block.
pub fn probe_sink<M: MmioWindow + ?Sized>(mmio: &M, ddi: Ddi) -> Result<DpSinkProbe, DpError> {
    let mut aux = IntelAux::new(mmio, ddi);
    let caps = read_caps(&mut aux)?;
    let mut edid = [0u8; EDID_CAPACITY];
    let edid_len = read_full_edid(&mut aux, &mut edid)?;
    let mode = mode_from_edid(&edid[..edid_len])?;
    // 24 bpp uncompressed SST — the stream shape the modeset
    // programs today.
    let demand = crate::dp_link_training::stream_demand_kbps(mode.pixel_clock_khz, 24);
    let source = source_caps(crate::intel_gpu_aux::SourceFamily::of(mmio), ddi);
    let negotiated = negotiate(&source, &caps, demand);
    // VRR capability is decided here, at discovery, from the same
    // DPCD caps + EDID the probe already read (Linux
    // `intel_vrr_is_capable`). `HAS_VRR` holds for every display IP
    // this driver supports (Gen12 through display 30); the VBT gate
    // does not apply to external DP, only to eDP.
    let vrr_range = crate::intel_gpu_vrr::sink_vrr_range(
        &edid[..edid_len],
        Some(&caps),
        crate::intel_gpu_vrr::VrrConnectorKind::DisplayPort,
        true,
    );
    Ok(DpSinkProbe {
        ddi,
        caps,
        mode,
        negotiated,
        vrr_range,
        edid,
        edid_len,
    })
}

/// The sink's VRR range from a fresh AUX read (DPCD caps + full
/// EDID), for callers that modeset without a [`DpSinkProbe`] — the
/// DP-Alt bridge, whose legacy modeset path owns EDID itself.
/// Best-effort: `None` when AUX is unreachable or the sink is not
/// VRR-capable.
pub fn vrr_range_from_aux<M: MmioWindow + ?Sized>(
    mmio: &M,
    ddi: Ddi,
) -> Option<crate::intel_gpu_vrr::VrrRange> {
    let mut aux = IntelAux::new(mmio, ddi);
    let caps = read_caps(&mut aux).ok()?;
    let mut edid = [0u8; EDID_CAPACITY];
    let edid_len = read_full_edid(&mut aux, &mut edid).ok()?;
    crate::intel_gpu_vrr::sink_vrr_range(
        &edid[..edid_len],
        Some(&caps),
        crate::intel_gpu_vrr::VrrConnectorKind::DisplayPort,
        true,
    )
}

/// DPCD `DP_DOWNSPREAD_CTRL` (0x107): the sink's downspread/MSA
/// control byte (DP 1.4a §2.5.3 / Linux `drm_dp.h`
/// `DP_DOWNSPREAD_CTRL`).
const DP_DOWNSPREAD_CTRL: u32 = 0x107;

/// `DP_MSA_TIMING_PAR_IGNORE_EN` (bit 7 of `DP_DOWNSPREAD_CTRL`):
/// "source may send invalid data for MSA Timing Params" (Linux
/// `drm_dp.h`). Distinct from the capability bit the sink reports
/// (`DP_MSA_TIMING_PAR_IGNORED`, bit 6 of DPCD 0x007, read by
/// `sink_vrr_range`): this is the bit the *source* writes to tell
/// the sink to ignore MSA timing.
const DP_MSA_TIMING_PAR_IGNORE_EN: u8 = 1 << 7;

/// Program the sink's DPCD MSA-timing-par-ignore bit for VRR
/// (Linux `intel_dp_sink_set_msa_timing_par_ignore_state` /
/// `intel_dp_update_downspread_ctrl`, 2021 i915 VRR series): set
/// it when VRR runs at a variable rate on this connector so the
/// sink ignores MSA timing parameters, clear it on disable and for
/// fixed refresh rate.
///
/// Read-modify-write of the single byte: NARF's Intel link
/// training never programs `DP_DOWNSPREAD_CTRL`, so the byte holds
/// whatever the sink/firmware left there — notably the spread
/// spectrum bit (bit 4) — and a fresh write of just this bit would
/// clobber it. Linux builds the byte from its own link config
/// (MSA bit + SSC); NARF tracks no SSC state, so the RMW is the
/// faithful equivalent. Callers gate on the sink advertising
/// MSA-ignore (see `intel_gpu_vrr::msa_timing_par_ignore_wanted`).
/// A write is skipped when the bit is already in the wanted
/// state, so a modeset with VRR off costs one AUX read, not a
/// write.
pub fn set_msa_timing_par_ignore<M: MmioWindow + ?Sized>(
    mmio: &M,
    ddi: Ddi,
    enable: bool,
) -> Result<(), AuxError> {
    let mut aux = IntelAux::new(mmio, ddi);
    let mut current = [0u8; 1];
    aux.dpcd_read(DP_DOWNSPREAD_CTRL, &mut current)?;
    let next = if enable {
        current[0] | DP_MSA_TIMING_PAR_IGNORE_EN
    } else {
        current[0] & !DP_MSA_TIMING_PAR_IGNORE_EN
    };
    if next != current[0] {
        aux.dpcd_write(DP_DOWNSPREAD_CTRL, &[next])?;
    }
    Ok(())
}

/// Phase 2 of a connect: modeset at the negotiated plan, then
/// publish display audio if the sink's EDID carries audio.
/// Audio publication order matters: the ELD lands in the
/// shared sink *first*, then the codec path enables and
/// ELD_VALID rises — a codec acting on ELD_VALID always finds
/// the bytes already published.
pub fn activate<M: MmioWindow + ?Sized>(
    mmio: &M,
    probe: &DpSinkProbe,
    fb: &Framebuffer,
) -> Result<DpConnection, DpError> {
    activate_on_pipe(mmio, probe, fb, Pipe::A, None)
}

/// [`activate`] on a caller-claimed pipe (#1017): the modeset
/// binds `pipe` (and its same-index transcoder, which the audio
/// path also keys on), and `dbuf_share` carries the pipe's
/// DBUF share when the multi-pipe coordinator computed one.
/// Pipe ownership itself is the caller's business
/// (`intel_gpu_multipipe`); this layer only records the pipe
/// on the connection so disconnect/retrain return to it.
pub fn activate_on_pipe<M: MmioWindow + ?Sized>(
    mmio: &M,
    probe: &DpSinkProbe,
    fb: &Framebuffer,
    pipe: Pipe,
    dbuf_share: Option<(u16, u16)>,
) -> Result<DpConnection, DpError> {
    let family = crate::intel_gpu_aux::SourceFamily::of(mmio)
        .ok_or(DpError::Modeset(ModesetError::UnsupportedGeneration))?;
    let plan = LinkPlan {
        rate: probe.negotiated.rate,
        lanes: probe.negotiated.lanes,
    };
    // A PCON trains its HDMI side before the DP link trains
    // (`intel_ddi_pre_enable_dp` → `intel_dp_check_frl_training`).
    let pcon = pcon_frl_training(
        mmio,
        probe.ddi,
        probe.caps.dpcd_rev,
        &probe.edid[..probe.edid_len],
    );
    let mut modeset = Modeset::for_pipe(mmio, probe.ddi, pipe);
    modeset.set_source_family(family);
    if let Some((start, end)) = dbuf_share {
        modeset.set_dbuf_share(start, end);
        modeset.set_shared_cdclk(true);
    }
    let (mode, trained) = modeset.modeset_with_plan(fb, &probe.mode, plan)?;

    let mut audio_published = false;
    if let Some(publication) = build_eld(
        &probe.edid[..probe.edid_len],
        DisplayConnector::DisplayPort,
        (probe.ddi as u64) + 1,
    ) {
        publish_display_audio(sink_id_for(probe.ddi), publication);
        intel_gpu_audio::audio_codec_enable(mmio, pipe.transcoder());
        intel_gpu_audio::set_eld_valid(mmio, pipe.transcoder(), true);
        audio_published = true;
    }

    // Per-modeset VRR compute (Pipe A only): the timings are
    // recomputed from the mode this modeset actually committed and
    // the range discovery published for the sink, instead of reusing
    // install-time timings. AS SDP is not yet resolved from DPCD
    // (UNVERIFIED), so VSYNC stays off; see `VrrComputeOpts`.
    // VRR readback/sanitize at modeset setup (#1772): reconcile
    // any GOP-left VRR state on Pipe A before the per-modeset
    // compute publishes fresh timings. The atomic-path surface
    // (Card::vrr_enabled) is the install hook's job — this path
    // has no card index in scope — and the sequencing lane (#1769)
    // owns publishing modeset results to the card.
    // VRR is modelled for the Gen12 display IPs only; Gen11 and Gen9
    // sessions scan out at a fixed rate.
    if let (Pipe::A, Some(gen12)) = (pipe, family.gen12()) {
        let ip = crate::intel_gpu_vrr::DisplayVrrIp::from_gen12_platform(gen12);
        crate::intel_gpu_vrr::reconcile_vrr_at_setup(
            mmio,
            crate::intel_gpu_vrr::VrrTranscoder::A,
            ip,
            1,
        );
        crate::intel_gpu_vrr::recompute_timings_for_modeset(
            1,
            &mode,
            probe.vrr_range,
            ip,
            crate::intel_gpu_vrr::VrrComputeOpts::default(),
            crate::intel_gpu_vrr::VrrConnectorKind::DisplayPort,
        );
        // The sink's MSA-ignore bit follows the VRR state at every
        // modeset: set when VRR runs variable-rate on this
        // connector, cleared otherwise (fresh sink, VRR off,
        // fixed-RR). Best-effort: an AUX failure must not fail
        // the modeset; the VRR toggle path re-syncs it too.
        let _ = set_msa_timing_par_ignore(
            mmio,
            probe.ddi,
            crate::intel_gpu_vrr::msa_timing_par_ignore_wanted(1),
        );
    }

    Ok(DpConnection {
        family,
        ddi: probe.ddi,
        pipe,
        mode,
        trained,
        caps: probe.caps,
        audio_published,
        pcon,
    })
}

/// Full connect: [`probe_sink`] + [`activate`] composed, for
/// callers that already hold a framebuffer.
pub fn connect<M: MmioWindow + ?Sized>(
    mmio: &M,
    ddi: Ddi,
    fb: &Framebuffer,
) -> Result<DpConnection, DpError> {
    connect_on_pipe(mmio, ddi, fb, Pipe::A)
}

/// [`connect`] on a caller-claimed pipe (#1017).
pub fn connect_on_pipe<M: MmioWindow + ?Sized>(
    mmio: &M,
    ddi: Ddi,
    fb: &Framebuffer,
    pipe: Pipe,
) -> Result<DpConnection, DpError> {
    crate::intel_gpu_aux::SourceFamily::of(mmio)
        .ok_or(DpError::Modeset(ModesetError::UnsupportedGeneration))?;
    let probe = probe_sink(mmio, ddi)?;
    activate_on_pipe(mmio, &probe, fb, pipe, None)
}

/// Disconnect: silence audio (codec disable + sink clear)
/// before the pipeline comes down, so no consumer can act on
/// an ELD whose display is already gone. False means source refusal or an
/// unobserved/partial local stop; the caller must retain the session graph.
pub fn disconnect<M: MmioWindow + ?Sized>(mmio: &M, conn: &DpConnection) -> bool {
    if crate::intel_gpu_aux::SourceFamily::of(mmio) != Some(conn.family) {
        return false;
    }
    if conn.audio_published {
        intel_gpu_audio::audio_codec_disable(mmio, conn.pipe.transcoder());
        clear_display_audio(sink_id_for(conn.ddi));
    }
    let mut modeset = Modeset::for_pipe(mmio, conn.ddi, conn.pipe);
    modeset.set_source_family(conn.family);
    modeset.try_teardown().is_ok()
}

/// Respond to a short pulse (IRQ_HPD): re-read link status. If
/// every trained lane still reports CR_DONE the link never
/// lost lock — the pulse was informational and the connection
/// stands. Otherwise the link is gone: run a fresh connect
/// (caps, negotiation and modeset all re-derive; the modeset's
/// own disable-first step makes re-entry safe).
pub fn retrain<M: MmioWindow + ?Sized>(
    mmio: &M,
    conn: &DpConnection,
    fb: &Framebuffer,
) -> Result<DpConnection, DpError> {
    if crate::intel_gpu_aux::SourceFamily::of(mmio) != Some(conn.family) {
        return Err(DpError::Modeset(ModesetError::UnsupportedGeneration));
    }
    let mut aux = IntelAux::new(mmio, conn.ddi);
    let mut status01 = [0u8; 1];
    let mut status23 = [0u8; 1];
    aux.dpcd_read(0x202, &mut status01)?;
    aux.dpcd_read(0x203, &mut status23)?;
    let status = [status01[0], status23[0]];
    let lanes = conn.trained.lanes as usize;
    let cr_alive = (0..lanes).all(|lane| {
        let byte = status[lane / 2];
        let nibble = if lane & 1 == 0 {
            byte & 0x0F
        } else {
            (byte >> 4) & 0x0F
        };
        nibble & 0x01 != 0
    });
    if cr_alive {
        return Ok(conn.clone());
    }
    // The reconnect lands on the connection's own pipe: the
    // session's claim and scanout window are keyed to it.
    connect_on_pipe(mmio, conn.ddi, fb, conn.pipe)
}

#[cfg(any(test, feature = "kernel-test"))]
pub mod tests {
    //! Sink-side fixtures for the DP-full lane (#1092).
    //!
    //! `SinkMmio` is a register-level model of the Gen12 display
    //! block the session touches: writes are stored (and logged),
    //! status bits follow the documented hardware behaviour
    //! (power-well STATE mirrors REQUEST, PIPECONF STATE mirrors
    //! ENABLE, DDI_BUF IDLE mirrors !ENABLE, PLL status reads
    //! locked), and the DDI AUX block runs real transactions
    //! against `DpSink` — a DPCD state machine + EDID store that
    //! decodes the AUX wire frames itself.
    //!
    //! Every protocol constant the sink speaks (DPCD addresses,
    //! status nibbles, adjust-request layout, the AUX frame
    //! shape) is written here from the DP 1.4a spec text, not
    //! copied from the production side — the production code and
    //! the sink are independent parties to the same
    //! conversation, and the byte-for-byte wire pins below fail
    //! if either side drifts from the spec shape.

    extern crate alloc;

    use super::*;
    use crate::intel_gpu_aux::{
        AUX_CTL_DONE, AUX_CTL_MSGSIZE_MASK, AUX_CTL_MSGSIZE_SHIFT, AUX_CTL_SEND_BUSY,
        DDI_AUX_CTL_OFFSET, DDI_AUX_DATA_OFFSET,
    };
    use crate::intel_gpu_ddi::DDI_BUF_CTL_OFFSET;
    use crate::intel_gpu_modeset::PixelFormat;
    use crate::intel_gpu_pipes::{Pipe as PipeIdx, Transcoder as Trans, PIPECONF_OFFSET};
    use alloc::collections::BTreeMap;
    use alloc::vec::Vec;
    use core::cell::RefCell;
    use narf_kernel_test::{kernel_test_in, TestResult};

    // ── The sink ────────────────────────────────────────────────

    /// Rate codes on the wire (LINK_BW_SET values, DP §2.7).
    /// (RBR's 0x06 appears in the wire log assertions via the
    /// negotiation matrix's decode path, not as a sink cap.)
    const BW_HBR: u8 = 0x0A;
    const BW_HBR2: u8 = 0x14;
    const BW_HBR3: u8 = 0x1E;

    #[derive(Debug)]
    struct DpSink {
        /// DPCD receiver-capability field (0x000..0x00F),
        /// served verbatim.
        caps: [u8; 16],
        /// Complete EDID bytes the I²C side serves.
        edid: Vec<u8>,
        /// EDID read pointer (set by the I²C offset write).
        i2c_ptr: usize,
        link_bw_set: u8,
        pattern: u8,
        /// Clock recovery has locked at the current rate. Sticky
        /// across the TPS1 → TPS2/3 pattern switch and across
        /// training-pattern-off (a real sink holds the lane
        /// status bits through equalization and into normal
        /// operation); cleared by a new LINK_BW_SET or power-down.
        cr_locked: bool,
        /// Status reads since the training pattern last changed.
        polls: u32,
        /// Polls a healthy rate needs before CR_DONE appears.
        cr_rounds: u32,
        powered: bool,
        /// Rate codes at which CR never locks (the HBR3-failure
        /// sink sets this to {BW_HBR3}).
        fail_bw: [u8; 2],
        /// Tamper switch: NACK every transaction.
        nack_all: bool,
        /// `DP_DOWNSPREAD_CTRL` (0x107): the sink's downspread/MSA
        /// control byte, served verbatim so the VRR MSA-ignore
        /// write/read-modify-write is observable.
        downspread_ctrl: u8,
        /// ADJUST_REQUEST byte served at 0x206/0x207 on a healthy
        /// rate (default 0x00: level 0 on every lane). A test
        /// that needs the source to program a discriminating
        /// level sets this — e.g. 0x11 asks swing 1, pre-emphasis
        /// 0 on lanes 0/1 (preset 4, where the UY and standard
        /// HBR2 tables differ).
        adjust_request: u8,
        /// Every request frame, verbatim, in order.
        wire_log: Vec<Vec<u8>>,
        /// I²C transaction shape: (command nibble, data length)
        /// for every I²C-over-AUX request, in order; length 0 is
        /// an address-only request.
        i2c_log: Vec<(u8, usize)>,
    }

    impl DpSink {
        fn new(caps: [u8; 16], edid: Vec<u8>) -> Self {
            Self {
                caps,
                edid,
                i2c_ptr: 0,
                link_bw_set: 0,
                pattern: 0,
                cr_locked: false,
                polls: 0,
                cr_rounds: 1,
                powered: false,
                fail_bw: [0, 0],
                nack_all: false,
                downspread_ctrl: 0,
                adjust_request: 0,
                wire_log: Vec::new(),
                i2c_log: Vec::new(),
            }
        }

        fn rate_fails(&self) -> bool {
            self.fail_bw.contains(&self.link_bw_set)
        }

        /// Whether channel equalization has completed at the
        /// current pattern: CR locked, TPS2/3 showing, and at
        /// least one status poll since the pattern was set.
        fn eq_done(&self) -> bool {
            self.pattern >= 2 && self.polls >= 1 && self.cr_locked
        }

        /// One lane-status byte for a lane pair (both pairs
        /// report the same state in this model: the source
        /// drives all active lanes identically).
        fn lane_status_byte(&self, _first_lane: usize) -> u8 {
            let mut nibble = 0u8;
            if self.cr_locked {
                nibble |= 0x1; // CR_DONE
            }
            if self.eq_done() {
                nibble |= 0x2 | 0x4; // CHANNEL_EQ_DONE | SYMBOL_LOCKED
            }
            // Both lanes of the pair report the same state in
            // this model (the source drives them identically).
            nibble | (nibble << 4)
        }

        fn read_dpcd(&mut self, addr: u32, len: usize) -> Vec<u8> {
            let mut out = Vec::new();
            for i in 0..len {
                let a = addr + i as u32;
                let b = match a {
                    0x000..=0x00F => self.caps[a as usize],
                    0x202 => {
                        self.polls += 1;
                        // CR locks once a healthy rate has been
                        // polled past its settle rounds under TPS1.
                        if self.powered
                            && !self.rate_fails()
                            && self.pattern == 1
                            && self.polls > self.cr_rounds
                        {
                            self.cr_locked = true;
                        }
                        self.lane_status_byte(0)
                    }
                    0x203 => self.lane_status_byte(2),
                    0x204 => {
                        if self.eq_done() {
                            0x01 // INTERLANE_ALIGN_DONE
                        } else {
                            0x00
                        }
                    }
                    // ADJUST_REQUEST: a failing rate demands MAX
                    // swing on every lane (drives the source's
                    // same-MAX-twice rule); a healthy sink asks
                    // for `adjust_request` (level 0 by default).
                    0x206 | 0x207 => {
                        if self.rate_fails() {
                            0x33
                        } else {
                            self.adjust_request
                        }
                    }
                    0x107 => self.downspread_ctrl,
                    _ => 0,
                };
                out.push(b);
            }
            out
        }

        fn write_dpcd(&mut self, addr: u32, data: &[u8]) {
            if data.is_empty() {
                return;
            }
            match addr {
                0x100 => {
                    self.link_bw_set = data[0];
                    self.cr_locked = false;
                    self.polls = 0;
                }
                0x102 => {
                    self.pattern = data[0] & 0x7;
                    // Pattern-off at the end of training does NOT
                    // clear the lock: the lane-status bits report
                    // the live link, and a trained sink keeps
                    // CR/EQ/symbol-lock asserted in normal
                    // operation (that's what the retrain path
                    // revalidates against).
                    self.polls = 0;
                }
                0x600 => {
                    self.powered = data[0] & 0x1 != 0;
                    if !self.powered {
                        self.cr_locked = false;
                    }
                }
                0x107 => {
                    self.downspread_ctrl = data[0];
                }
                _ => {}
            }
        }

        /// Run one AUX transaction: decode the wire frame,
        /// apply it, return the reply bytes (status byte +
        /// payload). The frame decode is written from DP 1.4a
        /// §2.7.4: byte 0 = command nibble + address[19:16],
        /// bytes 1–2 = address[15:0], byte 3 = LEN − 1.
        fn transact(&mut self, wire: &[u8]) -> Vec<u8> {
            self.wire_log.push(wire.to_vec());
            if self.nack_all {
                return alloc::vec![0x10]; // AUX_NACK
            }
            let cmd = wire[0] >> 4;
            let addr = (((wire[0] & 0x0F) as u32) << 16) | ((wire[1] as u32) << 8) | wire[2] as u32;
            // I²C requests carry the 7-bit slave address; only
            // the EDID EEPROM at 0x50 answers (I2C_NACK else).
            if cmd & 0x8 == 0 && addr != 0x50 {
                return alloc::vec![0x40];
            }
            // An I²C address-only request is the bare 3-byte
            // header (no LEN byte); with MOT clear it is the STOP.
            if wire.len() == 3 {
                if cmd & 0x8 != 0 {
                    return alloc::vec![0x10];
                }
                self.i2c_log.push((cmd, 0));
                return alloc::vec![0x00];
            }
            let len = wire[3] as usize + 1;
            match cmd {
                // NATIVE_WRITE
                0x8 => {
                    self.write_dpcd(addr, &wire[4..4 + len]);
                    alloc::vec![0x00]
                }
                // NATIVE_READ
                0x9 => {
                    let mut reply = alloc::vec![0x00];
                    reply.extend_from_slice(&self.read_dpcd(addr, len));
                    reply
                }
                // I2C_WRITE (MOT clear) / I2C_WRITE_MOT: set the
                // EDID offset pointer.
                0x0 | 0x4 => {
                    self.i2c_log.push((cmd, len));
                    self.i2c_ptr = wire[4] as usize;
                    alloc::vec![0x00]
                }
                // I2C_READ (MOT clear) / I2C_READ_MOT.
                0x1 | 0x5 => {
                    self.i2c_log.push((cmd, len));
                    let mut reply = alloc::vec![0x00];
                    for i in 0..len {
                        let b = self.edid.get(self.i2c_ptr + i).copied().unwrap_or(0);
                        reply.push(b);
                    }
                    self.i2c_ptr += len;
                    reply
                }
                _ => alloc::vec![0x10],
            }
        }
    }

    // ── The MMIO register model ─────────────────────────────────

    const PWR_WELL_CTL2: u64 = 0x4_5404;
    /// DPLL0/1/2_ENABLE: combo DDIs A/B/C each lock their own PLL.
    const DPLL_ENABLES: [u64; 3] = [0x4_6010, 0x4_6014, 0x4_6018];
    const PLL_ENABLE: u32 = 1 << 31;
    const PLL_POWER_STATE: u32 = 1 << 26;
    const PLL_LOCK: u32 = 1 << 30;
    const PLL_POWER_ENABLE: u32 = 1 << 27;

    #[derive(Debug)]
    pub struct SinkMmio {
        family: RefCell<Option<crate::intel_gpu_gt::Gen12Platform>>,
        /// Tiger Lake UY (GT2) part: when true the window
        /// reports `tgl_uy`, so a `Modeset` built over it
        /// selects the UY HBR2 table. Default false.
        tgl_uy: RefCell<bool>,
        regs: RefCell<BTreeMap<u64, u32>>,
        pub writes: RefCell<Vec<(u64, u32)>>,
        sink: RefCell<DpSink>,
        ddi: Ddi,
        /// Staged AUX reply bytes (status + payload).
        aux_reply: RefCell<Vec<u8>>,
        /// Staged AUX request bytes as written via AUX_DATA.
        aux_data: RefCell<[u8; 20]>,
        /// AUX_CTL value reads return once a transaction lands.
        aux_ctl_state: RefCell<u32>,
        /// PCH SDE live levels / latched edges (test-driven).
        pub hpd_level: RefCell<u32>,
        pub hpd_iir: RefCell<u32>,
    }

    impl SinkMmio {
        fn new(ddi: Ddi, sink: DpSink) -> Self {
            Self {
                family: RefCell::new(Some(crate::intel_gpu_gt::Gen12Platform::TigerLake)),
                tgl_uy: RefCell::new(false),
                regs: RefCell::new(BTreeMap::new()),
                writes: RefCell::new(Vec::new()),
                sink: RefCell::new(sink),
                ddi,
                aux_reply: RefCell::new(Vec::new()),
                aux_data: RefCell::new([0u8; 20]),
                aux_ctl_state: RefCell::new(0),
                hpd_level: RefCell::new(0),
                hpd_iir: RefCell::new(0),
            }
        }

        fn stored(&self, off: u64) -> u32 {
            self.regs.borrow().get(&off).copied().unwrap_or(0)
        }

        pub fn writes_to(&self, off: u64) -> Vec<u32> {
            self.writes
                .borrow()
                .iter()
                .filter(|(o, _)| *o == off)
                .map(|(_, v)| *v)
                .collect()
        }

        fn aux_ctl_off(&self) -> u64 {
            self.ddi.base() + DDI_AUX_CTL_OFFSET
        }

        fn is_aux_data(&self, off: u64) -> Option<usize> {
            let base = self.ddi.base() + DDI_AUX_DATA_OFFSET;
            if off >= base && off < base + 20 && (off - base) % 4 == 0 {
                Some(((off - base) / 4) as usize)
            } else {
                None
            }
        }
    }

    impl MmioWindow for SinkMmio {
        fn gen12_display_family(&self) -> Option<crate::intel_gpu_gt::Gen12Platform> {
            *self.family.borrow()
        }
        fn tgl_uy(&self) -> bool {
            *self.tgl_uy.borrow()
        }
        fn gen12_hpd_profile(&self) -> Option<HpdProfile> {
            self.gen12_display_family().and_then(|family| {
                HpdProfile::from_identity(
                    family,
                    0x8086,
                    if family == crate::intel_gpu_gt::Gen12Platform::TigerLake {
                        0xa080
                    } else {
                        0x7a80
                    },
                    0x060100,
                )
            })
        }
        fn read32(&self, off: u64) -> u32 {
            if off == FILTER {
                return 0xf8;
            }
            if off == self.aux_ctl_off() {
                return *self.aux_ctl_state.borrow();
            }
            if let Some(idx) = self.is_aux_data(off) {
                // Serve the staged reply, big-endian packed like
                // the real block.
                let reply = self.aux_reply.borrow();
                let mut v: u32 = 0;
                for b in 0..4 {
                    let byte = reply.get(idx * 4 + b).copied().unwrap_or(0);
                    v |= (byte as u32) << (24 - 8 * b);
                }
                return v;
            }
            if off == SDE_ISR {
                return *self.hpd_level.borrow();
            }
            if off == SDE_IIR {
                return *self.hpd_iir.borrow();
            }
            let v = self.stored(off);
            if off == PWR_WELL_CTL2 {
                // STATE(idx) mirrors REQUEST(idx): REQ bits sit
                // at 0x2 << 2i, STATE at 0x1 << 2i.
                return v | ((v & 0xAAAA_AAAA) >> 1);
            }
            if DPLL_ENABLES.contains(&off) {
                // LOCK / POWER_STATE are read-only status
                // derived from the enables: LOCK follows
                // ENABLE, POWER_STATE follows POWER_ENABLE —
                // the shape `ScriptedSinkMmio` and the
                // combo-phy `Model` serve. An unconditional OR
                // can never clear, so the #2358 mid-training
                // retune's wait-for-clear times out and the
                // HBR3→HBR2 fallback fails.
                let lock = if v & PLL_ENABLE != 0 { PLL_LOCK } else { 0 };
                let power = if v & PLL_POWER_ENABLE != 0 {
                    PLL_POWER_STATE
                } else {
                    0
                };
                return (v & !(PLL_LOCK | PLL_POWER_STATE)) | lock | power;
            }
            // DBUF slices grant power when requested.
            {
                use crate::intel_gpu_wm::{
                    DBUF_CTL_S1, DBUF_CTL_S2, DBUF_POWER_REQUEST, DBUF_POWER_STATE,
                };
                if (off == DBUF_CTL_S1 || off == DBUF_CTL_S2) && v & DBUF_POWER_REQUEST != 0 {
                    return v | DBUF_POWER_STATE;
                }
            }
            // PIPECONF (pipe + transcoder A): STATE follows ENABLE.
            let pipeconf_offs = [
                PipeIdx::A.base() + PIPECONF_OFFSET,
                Trans::A.conf_base() + PIPECONF_OFFSET,
            ];
            if pipeconf_offs.contains(&off) {
                use crate::intel_gpu_pipes::{PIPECONF_ENABLE, PIPECONF_STATE};
                let state = if v & PIPECONF_ENABLE != 0 {
                    PIPECONF_STATE
                } else {
                    0
                };
                return (v & !PIPECONF_STATE) | state;
            }
            if off == self.ddi.base() + DDI_BUF_CTL_OFFSET {
                use crate::intel_gpu_ddi::{DDI_BUF_CTL_ENABLE, DDI_BUF_CTL_IDLE_STATUS};
                let idle = if v & DDI_BUF_CTL_ENABLE != 0 {
                    0
                } else {
                    DDI_BUF_CTL_IDLE_STATUS
                };
                return (v & !DDI_BUF_CTL_IDLE_STATUS) | idle;
            }
            v
        }

        fn write32(&self, off: u64, val: u32) {
            self.writes.borrow_mut().push((off, val));
            self.regs.borrow_mut().insert(off, val);
            if let Some(idx) = self.is_aux_data(off) {
                let mut data = self.aux_data.borrow_mut();
                for b in 0..4 {
                    data[idx * 4 + b] = (val >> (24 - 8 * b)) as u8;
                }
            }
            if off == self.aux_ctl_off() {
                if val & AUX_CTL_SEND_BUSY != 0 {
                    let msgsize = ((val & AUX_CTL_MSGSIZE_MASK) >> AUX_CTL_MSGSIZE_SHIFT) as usize;
                    let wire = self.aux_data.borrow()[..msgsize].to_vec();
                    let reply = self.sink.borrow_mut().transact(&wire);
                    let total = reply.len() as u32;
                    *self.aux_reply.borrow_mut() = reply;
                    *self.aux_ctl_state.borrow_mut() =
                        AUX_CTL_DONE | (total << AUX_CTL_MSGSIZE_SHIFT);
                } else {
                    // The RW1C clear write before each transaction.
                    *self.aux_ctl_state.borrow_mut() = 0;
                }
            }
            if off == SDE_IIR {
                let mut iir = self.hpd_iir.borrow_mut();
                *iir &= !val;
            }
        }
    }

    // ── EDID fixtures ───────────────────────────────────────────

    /// Encode one detailed-timing descriptor per E-EDID §3.10
    /// (the layout the production parser decodes). The
    /// parameter-per-field shape is deliberate: it mirrors the
    /// descriptor's field list so a transcription slip is visible.
    #[allow(clippy::too_many_arguments)]
    fn detailed_timing(
        out: &mut [u8],
        pclk_khz: u32,
        h_active: u16,
        h_blank: u16,
        h_sync_off: u16,
        h_sync_w: u16,
        v_active: u16,
        v_blank: u16,
        v_sync_off: u16,
        v_sync_w: u16,
    ) {
        let pclk_10k = (pclk_khz / 10) as u16;
        out[0] = pclk_10k as u8;
        out[1] = (pclk_10k >> 8) as u8;
        out[2] = h_active as u8;
        out[3] = h_blank as u8;
        out[4] = (((h_active >> 8) as u8 & 0xF) << 4) | ((h_blank >> 8) as u8 & 0xF);
        out[5] = v_active as u8;
        out[6] = v_blank as u8;
        out[7] = (((v_active >> 8) as u8 & 0xF) << 4) | ((v_blank >> 8) as u8 & 0xF);
        out[8] = h_sync_off as u8;
        out[9] = h_sync_w as u8;
        out[10] = ((v_sync_off as u8 & 0xF) << 4) | (v_sync_w as u8 & 0xF);
        out[11] = (((h_sync_off >> 8) as u8 & 0x3) << 6)
            | (((h_sync_w >> 8) as u8 & 0x3) << 4)
            | (((v_sync_off >> 4) as u8 & 0x3) << 2)
            | ((v_sync_w >> 4) as u8 & 0x3);
        out[12] = 52; // ~520 mm wide
        out[13] = 29; // ~290 mm tall
        out[17] = 0x1E; // digital separate sync, +H +V
    }

    /// Build a complete EDID (base + CTA extension with the
    /// same audio blocks the sound-sink fixture carries),
    /// checksummed per block.
    fn fixture_edid(pclk_khz: u32, h_active: u16, v_active: u16, name: &[u8]) -> Vec<u8> {
        let mut e = alloc::vec![0u8; 256];
        e[0..8].copy_from_slice(&[0x00, 0xFF, 0xFF, 0xFF, 0xFF, 0xFF, 0xFF, 0x00]);
        let mfr: u16 = (14 << 10) | (1 << 5) | 18; // "NAR"
        e[8] = (mfr >> 8) as u8;
        e[9] = mfr as u8;
        e[10] = 0x34;
        e[11] = 0x12;
        e[18] = 1;
        e[19] = 4;
        e[126] = 1;
        // Preferred timing in the first descriptor slot (0x36).
        // Blanking/sync numbers are plausible for the class;
        // the parser round-trip in the smoke pins them.
        detailed_timing(
            &mut e[0x36..0x36 + 18],
            pclk_khz,
            h_active,
            280,
            88,
            44,
            v_active,
            45,
            4,
            5,
        );
        // Monitor-name descriptor in the second slot.
        let desc = 0x48;
        e[desc + 3] = 0xFC;
        let n = name.len().min(12);
        e[desc + 5..desc + 5 + n].copy_from_slice(&name[..n]);
        e[desc + 5 + n] = 0x0A;
        for b in &mut e[desc + 5 + n + 1..desc + 18] {
            *b = 0x20;
        }
        // CTA-861 extension: LPCM + AC-3 SADs, speaker block.
        let cta = 128usize;
        e[cta] = 0x02;
        e[cta + 1] = 3;
        e[cta + 3] = 0x40; // basic audio
        let mut p = cta + 4;
        e[p] = (1 << 5) | 6;
        p += 1;
        e[p] = (1 << 3) | 1; // LPCM 2ch
        e[p + 1] = 0x7F;
        e[p + 2] = 0x07;
        p += 3;
        e[p] = (2 << 3) | 5; // AC-3 6ch
        e[p + 1] = 0x07;
        e[p + 2] = 0x00;
        p += 3;
        p += 1;
        e[p] = (4 << 5) | 3; // speaker allocation
        e[p + 1] = 0x01;
        p += 1 + 3;
        e[cta + 2] = (p - cta) as u8;
        // Per-block checksums.
        for block in 0..2 {
            let start = block * 128;
            let sum: u32 = e[start..start + 127].iter().map(|&b| b as u32).sum();
            e[start + 127] = ((256 - (sum % 256)) % 256) as u8;
        }
        e
    }

    /// DPCD caps field for a sink: rev 1.4, given max rate code
    /// and lane count, TPS3 + enhanced framing advertised.
    fn fixture_caps(max_bw: u8, max_lanes: u8) -> [u8; 16] {
        let mut caps = [0u8; 16];
        caps[0] = 0x14; // DPCD_REV 1.4
        caps[1] = max_bw; // MAX_LINK_RATE
        caps[2] = (max_lanes & 0x1F) | 0x40 | 0x80; // lanes | TPS3 | ENHANCED_FRAME
        caps[0xE] = 0; // TRAINING_AUX_RD_INTERVAL = 100 µs
        caps
    }

    fn test_fb() -> Framebuffer {
        Framebuffer {
            phys_addr: 0x40_0000,
            // The conversation suite includes a 3840-pixel 32-bpp mode.
            stride_bytes: 15360,
            format: PixelFormat::Xrgb8888,
        }
    }

    // ── Smokes ──────────────────────────────────────────────────

    fn smoke_dp_full_conversation_hbr2_sink() -> TestResult {
        // 3840x2160@60 (594 MHz, 14.26 Gbps demand): RBR x4
        // (5.18) and HBR x4 (8.64) cannot carry it, HBR2 x4
        // (17.28) can — negotiation must land exactly there.
        let caps = fixture_caps(BW_HBR2, 4);
        let edid = fixture_edid(594_000, 3840, 2160, b"TEST DP MON");
        let mmio = SinkMmio::new(Ddi::B, DpSink::new(caps, edid));
        let conn = match connect(&mmio, Ddi::B, &test_fb()) {
            Ok(c) => c,
            Err(e) => {
                let _ = e;
                return TestResult::Fail("connect over the sink model must succeed");
            }
        };
        if conn.mode.h_active != 3840 || conn.mode.v_active != 2160 {
            return TestResult::Fail("mode must come from the sink EDID");
        }
        if conn.trained.rate != LinkRate::Hbr2 || conn.trained.lanes != 4 {
            return TestResult::Fail("4K60 over an HBR2 sink must train HBR2 x4");
        }
        // Byte-for-byte wire pin: the first frame on the wire is
        // the caps burst read — NATIVE_READ (0x9) at DPCD 0x0000
        // with LEN = 16 − 1 (DP 1.4a §2.7.4 frame shape).
        let sink = mmio.sink.borrow();
        if sink.wire_log.is_empty() || sink.wire_log[0] != alloc::vec![0x90, 0x00, 0x00, 0x0F] {
            return TestResult::Fail("first wire frame must be the 16-byte caps read");
        }
        // Training wrote LINK_BW_SET = 0x14 (HBR2) — and only
        // that rate (no fallback was needed).
        let bw_writes: Vec<u8> = sink
            .wire_log
            .iter()
            .filter(|w| w.len() >= 5 && w[0] >> 4 == 0x8 && w[1] == 0x01 && w[2] == 0x00)
            .map(|w| w[4])
            .collect();
        if bw_writes != alloc::vec![BW_HBR2] {
            return TestResult::Fail("LINK_BW_SET must be written exactly once, at HBR2");
        }
        drop(sink);
        // Audio: ELD published for DDI B's sink id, and the codec
        // path shows OUTPUT_ENABLE + ELD_VALID raised.
        let published =
            narf_drivers_sound::display_audio::current_display_audio(sink_id_for(Ddi::B));
        match published {
            Some(p) => {
                if p.lpcm_max_channels != 2 || p.sad_count != 2 {
                    return TestResult::Fail("published ELD must carry the fixture SADs");
                }
            }
            None => return TestResult::Fail("connect must publish the ELD"),
        }
        if !conn.audio_published {
            return TestResult::Fail("connection must record audio publication");
        }
        let pin_eld = mmio.writes_to(intel_gpu_audio::HSW_AUD_PIN_ELD_CP_VLD);
        let want =
            intel_gpu_audio::aud_output_enable(Trans::A) | intel_gpu_audio::aud_eld_valid(Trans::A);
        if !pin_eld.iter().any(|w| w & want == want) {
            return TestResult::Fail("PIN_ELD must end with OUTPUT_ENABLE + ELD_VALID set");
        }
        clear_display_audio(sink_id_for(Ddi::B));
        TestResult::Pass
    }
    kernel_test_in!(
        "drivers/gpu/intel_gpu_dp",
        smoke_dp_full_conversation_hbr2_sink
    );

    fn smoke_dp_external_uy_selects_uy_hbr2_table() -> TestResult {
        // External DP on DDI B, HBR2 x4, sink asking swing 1 /
        // pre-emphasis 0 (preset 4): the UY HBR2 table's preset
        // 4 carries swing select 0xC where the standard TGL
        // HBR2 table carries 0xA, so the programmed DW2 lane-0
        // word differs (0xA098 vs 0x9098) while DW7 (N-scalar
        // 0x47) and DW4 (cursor 0x3F) agree. The `tgl_uy` flag
        // reaches the training through the window alone —
        // `activate_on_pipe` builds its `Modeset` over the
        // `ModeWindow`, and `Modeset::for_pipe` derives the flag
        // from it; no call site passes it explicitly.
        // PHY_B (DDI B, 0x6C000) TX DW2/DW4/DW7 lane-0 offsets.
        const DW2_LN0: u64 = 0x6C888;
        const DW4_LN0: u64 = 0x6C890;
        const DW7_LN0: u64 = 0x6C89C;
        fn run(uy: bool) -> Option<(u32, u32, u32)> {
            let caps = fixture_caps(BW_HBR2, 4);
            let edid = fixture_edid(594_000, 3840, 2160, b"TEST DP MON");
            let mut sink = DpSink::new(caps, edid);
            sink.adjust_request = 0x11;
            let mmio = SinkMmio::new(Ddi::B, sink);
            *mmio.tgl_uy.borrow_mut() = uy;
            let conn = connect(&mmio, Ddi::B, &test_fb()).ok()?;
            if conn.trained.rate != LinkRate::Hbr2 || conn.trained.lanes != 4 {
                return None;
            }
            let out = (
                mmio.writes_to(DW2_LN0).last().copied()?,
                mmio.writes_to(DW4_LN0).last().copied()?,
                mmio.writes_to(DW7_LN0).last().copied()?,
            );
            clear_display_audio(sink_id_for(Ddi::B));
            Some(out)
        }
        match run(true) {
            Some((dw2, dw4, dw7)) => {
                if dw2 != 0xA098 || dw4 != 0x3F || dw7 != 0x4700_0000 {
                    return TestResult::Fail("UY window must program the UY preset-4 levels");
                }
            }
            None => return TestResult::Fail("UY HBR2 connect must succeed"),
        }
        match run(false) {
            Some((dw2, dw4, dw7)) => {
                if dw2 != 0x9098 || dw4 != 0x3F || dw7 != 0x4700_0000 {
                    return TestResult::Fail(
                        "non-UY window must program the standard preset-4 levels",
                    );
                }
            }
            None => return TestResult::Fail("non-UY HBR2 connect must succeed"),
        }
        TestResult::Pass
    }
    kernel_test_in!(
        "drivers/gpu/intel_gpu_dp",
        smoke_dp_external_uy_selects_uy_hbr2_table
    );

    fn smoke_dp_hbr3_sink_trains_hbr3() -> TestResult {
        // A 1-lane HBR3 sink (a legal MAX_LANE_COUNT = 1
        // advertisement — long-cable / hub sinks do this):
        // 2560x1440@60 demand is 5.80 Gbps; per-lane payloads
        // are RBR 1.30 / HBR 2.16 / HBR2 4.32 / HBR3 6.48, so
        // only HBR3 carries it. (At 4 lanes no EDID-encodable
        // mode can force HBR3: detailed timings cap the pixel
        // clock at 655.35 MHz = 15.7 Gbps < HBR2 x4 payload.)
        let caps = fixture_caps(BW_HBR3, 1);
        let edid = fixture_edid(241_500, 2560, 1440, b"QHD DP");
        let mmio = SinkMmio::new(Ddi::B, DpSink::new(caps, edid));
        let conn = match connect(&mmio, Ddi::B, &test_fb()) {
            Ok(c) => c,
            Err(_) => return TestResult::Fail("HBR3 connect must succeed"),
        };
        if conn.trained.rate != LinkRate::Hbr3 || conn.trained.lanes != 1 {
            return TestResult::Fail("the QHD mode on a 1-lane sink must train HBR3 x1");
        }
        clear_display_audio(sink_id_for(Ddi::B));
        TestResult::Pass
    }
    kernel_test_in!("drivers/gpu/intel_gpu_dp", smoke_dp_hbr3_sink_trains_hbr3);

    /// `intel_dp_set_source_rates` below display 12: Gen9 stops at HBR2, Ice
    /// Lake combo ports at HBR2 and its Type-C ports at HBR3, EHL/JSL and
    /// Gen12 at HBR3.
    fn smoke_dp_source_caps_follow_the_source() -> TestResult {
        use crate::intel_gpu_aux::SourceFamily;
        use crate::intel_gpu_gt::{Gen11Platform, Gen12Platform, Gen9Platform};
        let gen9 = SourceFamily::Gen9 {
            platform: Gen9Platform::Skylake,
            sku: crate::intel_gpu_gen9_ddi::SkuFamily::Desktop,
        };
        for (family, ddi, want) in [
            (Some(gen9), Ddi::B, LinkRate::Hbr2),
            (Some(gen9), Ddi::E, LinkRate::Hbr2),
            (
                Some(SourceFamily::Gen11(Gen11Platform::IceLake)),
                Ddi::B,
                LinkRate::Hbr2,
            ),
            (
                Some(SourceFamily::Gen11(Gen11Platform::IceLake)),
                Ddi::C,
                LinkRate::Hbr3,
            ),
            (
                Some(SourceFamily::Gen11(Gen11Platform::ElkhartLake)),
                Ddi::B,
                LinkRate::Hbr3,
            ),
            (
                Some(SourceFamily::Gen12(Gen12Platform::TigerLake)),
                Ddi::B,
                LinkRate::Hbr3,
            ),
            (None, Ddi::B, LinkRate::Hbr3),
        ] {
            let caps = source_caps(family, ddi);
            if caps.max_rate != want || caps.max_lanes != 4 {
                return TestResult::Fail("the source rate cap must follow the platform and port");
            }
        }
        TestResult::Pass
    }
    kernel_test_in!(
        "drivers/gpu/intel_gpu_dp",
        smoke_dp_source_caps_follow_the_source
    );

    fn smoke_dp_hbr3_failure_falls_back() -> TestResult {
        // The sink advertises HBR3 but never locks CR at HBR3 —
        // training must fall back to HBR2 and the modeset must
        // reprogram the DPLL to the HBR2 row (CFGCR1 with the
        // P/3 divider field) after the HBR3 attempt. Same
        // 1-lane QHD shape as the HBR3 success smoke: that is
        // the configuration whose negotiation starts at HBR3.
        let caps = fixture_caps(BW_HBR3, 1);
        let edid = fixture_edid(241_500, 2560, 1440, b"QHD DP");
        let mut sink = DpSink::new(caps, edid);
        sink.fail_bw = [BW_HBR3, 0];
        let mmio = SinkMmio::new(Ddi::B, sink);
        let conn = match connect(&mmio, Ddi::B, &test_fb()) {
            Ok(c) => c,
            Err(_) => return TestResult::Fail("fallback connect must succeed at HBR2"),
        };
        if conn.trained.rate != LinkRate::Hbr2 {
            return TestResult::Fail("HBR3 failure must fall back to HBR2");
        }
        // The wire shows LINK_BW_SET attempts at HBR3 then HBR2.
        let sink = mmio.sink.borrow();
        let bw_writes: Vec<u8> = sink
            .wire_log
            .iter()
            .filter(|w| w.len() >= 5 && w[0] >> 4 == 0x8 && w[1] == 0x01 && w[2] == 0x00)
            .map(|w| w[4])
            .collect();
        if bw_writes.first() != Some(&BW_HBR3) || !bw_writes.contains(&BW_HBR2) {
            return TestResult::Fail("wire must show HBR3 attempted before HBR2");
        }
        drop(sink);
        // The DPLL was reprogrammed after training settled: a
        // CFGCR1 write carrying the HBR2 row (K/1, P/3) must
        // appear after a CFGCR1 write carrying the HBR3 row
        // (K/1, P/2).
        use crate::intel_gpu_pll::{COMBO_HBR2, COMBO_HBR3, DPLL_CFGCR0_DPLL1};
        let cfgcr1_off = crate::intel_gpu_pll::dpll_cfgcr1(DPLL_CFGCR0_DPLL1);
        let cfgcr1_writes = mmio.writes_to(cfgcr1_off);
        let pos_hbr3 = cfgcr1_writes.iter().position(|w| *w == COMBO_HBR3.cfgcr1);
        let pos_hbr2 = cfgcr1_writes.iter().position(|w| *w == COMBO_HBR2.cfgcr1);
        match (pos_hbr3, pos_hbr2) {
            (Some(a), Some(b)) if b > a => {}
            _ => {
                return TestResult::Fail(
                    "DPLL must be programmed HBR3 first, then reprogrammed to HBR2",
                )
            }
        }
        clear_display_audio(sink_id_for(Ddi::B));
        TestResult::Pass
    }
    kernel_test_in!("drivers/gpu/intel_gpu_dp", smoke_dp_hbr3_failure_falls_back);

    fn smoke_dp_edid_over_aux_i2c_shape() -> TestResult {
        let caps = fixture_caps(BW_HBR2, 4);
        let edid = fixture_edid(148_500, 1920, 1080, b"SHAPE MON");
        let mmio = SinkMmio::new(Ddi::B, DpSink::new(caps, edid.clone()));
        let probe = match probe_sink(&mmio, Ddi::B) {
            Ok(p) => p,
            Err(_) => return TestResult::Fail("probe_sink must succeed"),
        };
        if probe.edid_len != 256 {
            return TestResult::Fail("full EDID must be base + 1 extension = 256 bytes");
        }
        if probe.edid[..256] != edid[..] {
            return TestResult::Fail("EDID bytes must arrive verbatim");
        }
        // I²C shape per block, as Linux `drm_dp_i2c_xfer` drives
        // it: the offset write and 8 read bursts of 16 bytes all
        // carry MOT (0x4 / 0x5 — no STOP, one I²C transaction),
        // then an address-only I2C_READ with MOT clear is the
        // STOP. Two blocks = 2 x (1 + 8 + 1) requests.
        let sink = mmio.sink.borrow();
        if sink.i2c_log.len() != 20 {
            return TestResult::Fail("EDID read must be 2 x (write + 8 bursts + stop)");
        }
        for (i, (cmd, len)) in sink.i2c_log.iter().enumerate() {
            let ok = match i % 10 {
                0 => *cmd == 0x4 && *len == 1,
                9 => *cmd == 0x1 && *len == 0,
                _ => *cmd == 0x5 && *len == 16,
            };
            if !ok {
                return TestResult::Fail(
                    "block read must be WRITE_MOT, 8 x READ_MOT, then an address-only STOP",
                );
            }
        }
        TestResult::Pass
    }
    kernel_test_in!("drivers/gpu/intel_gpu_dp", smoke_dp_edid_over_aux_i2c_shape);

    fn smoke_dp_msa_timing_par_ignore_write_and_clear() -> TestResult {
        let caps = fixture_caps(BW_HBR2, 4);
        let edid = fixture_edid(148_500, 1920, 1080, b"MSA IGNORE");
        let mmio = SinkMmio::new(Ddi::B, DpSink::new(caps, edid));
        // The sink powers up with spread-spectrum on (bit 4) and
        // MSA-ignore clear: the write is a read-modify-write that
        // preserves the SSC bit (DP 1.4a §2.5.3; Linux
        // `DP_DOWNSPREAD_CTRL` 0x107, `DP_MSA_TIMING_PAR_IGNORE_EN`
        // bit 7).
        mmio.sink.borrow_mut().downspread_ctrl = 0x10;
        if set_msa_timing_par_ignore(&mmio, Ddi::B, true).is_err() {
            return TestResult::Fail("enable write must succeed");
        }
        if mmio.sink.borrow().downspread_ctrl != 0x90 {
            return TestResult::Fail("enable must set bit 7 and keep bit 4 (SSC)");
        }
        // Enable is one read + one write on the wire.
        if mmio.sink.borrow().wire_log.len() != 2 {
            return TestResult::Fail("enable must be a read-modify-write (2 AUX frames)");
        }
        // Re-enabling is a read with no write: the bit is already
        // in the wanted state, so the byte is left alone.
        if set_msa_timing_par_ignore(&mmio, Ddi::B, true).is_err() {
            return TestResult::Fail("re-enable must succeed");
        }
        if mmio.sink.borrow().downspread_ctrl != 0x90 {
            return TestResult::Fail("re-enable must leave the byte alone");
        }
        if mmio.sink.borrow().wire_log.len() != 3 {
            return TestResult::Fail("re-enable must be a read with no write (1 AUX frame)");
        }
        // Disable clears only bit 7.
        if set_msa_timing_par_ignore(&mmio, Ddi::B, false).is_err() {
            return TestResult::Fail("disable write must succeed");
        }
        if mmio.sink.borrow().downspread_ctrl != 0x10 {
            return TestResult::Fail("disable must clear bit 7 and keep bit 4 (SSC)");
        }
        // A NACKed AUX transaction fails instead of programming.
        mmio.sink.borrow_mut().nack_all = true;
        if set_msa_timing_par_ignore(&mmio, Ddi::B, true).is_ok() {
            return TestResult::Fail("a NACKed AUX write must fail");
        }
        TestResult::Pass
    }
    kernel_test_in!(
        "drivers/gpu/intel_gpu_dp",
        smoke_dp_msa_timing_par_ignore_write_and_clear
    );

    fn smoke_dp_disconnect_tears_down() -> TestResult {
        let caps = fixture_caps(BW_HBR2, 4);
        let edid = fixture_edid(148_500, 1920, 1080, b"TEST DP MON");
        let mmio = SinkMmio::new(Ddi::B, DpSink::new(caps, edid));
        // HPD: level rises → Connected.
        let mut monitor = HpdMonitor::new();
        *mmio.hpd_level.borrow_mut() = hotplug_bit(Ddi::B).unwrap_or(0);
        match monitor.poll(&mmio) {
            Some(HpdEvent::Connected(Ddi::B)) => {}
            _ => return TestResult::Fail("level rise must report Connected(DDI B)"),
        }
        let conn = match connect(&mmio, Ddi::B, &test_fb()) {
            Ok(c) => c,
            Err(_) => return TestResult::Fail("connect must succeed"),
        };
        if narf_drivers_sound::display_audio::current_display_audio(sink_id_for(Ddi::B)).is_none() {
            return TestResult::Fail("ELD must be published while connected");
        }
        // HPD: level falls → Disconnected → teardown.
        *mmio.hpd_level.borrow_mut() = 0;
        *mmio.hpd_iir.borrow_mut() = 0x20000;
        mmio.regs.borrow_mut().insert(0xc4030, 0x20);
        match monitor.poll(&mmio) {
            Some(HpdEvent::Disconnected(Ddi::B)) => {}
            _ => return TestResult::Fail("level fall must report Disconnected(DDI B)"),
        }
        disconnect(&mmio, &conn);
        if narf_drivers_sound::display_audio::current_display_audio(sink_id_for(Ddi::B)).is_some() {
            return TestResult::Fail("disconnect must clear the ELD");
        }
        // DDI buffer was disabled by the teardown (an ENABLE-
        // clearing write to DDI_BUF_CTL after the enabling one).
        let buf_writes = mmio.writes_to(Ddi::B.base() + DDI_BUF_CTL_OFFSET);
        use crate::intel_gpu_ddi::DDI_BUF_CTL_ENABLE;
        let last = buf_writes[buf_writes.len() - 1];
        if last & DDI_BUF_CTL_ENABLE != 0 {
            return TestResult::Fail("teardown must clear DDI_BUF_CTL ENABLE last");
        }
        TestResult::Pass
    }
    kernel_test_in!("drivers/gpu/intel_gpu_dp", smoke_dp_disconnect_tears_down);

    fn smoke_dp_hpd_short_pulse_retrain() -> TestResult {
        let caps = fixture_caps(BW_HBR2, 4);
        let edid = fixture_edid(148_500, 1920, 1080, b"TEST DP MON");
        let mmio = SinkMmio::new(Ddi::B, DpSink::new(caps, edid));
        let mut monitor = HpdMonitor::new();
        let bit = hotplug_bit(Ddi::B).unwrap_or(0);
        *mmio.hpd_level.borrow_mut() = bit;
        let _ = monitor.poll(&mmio); // Connected
        let conn = match connect(&mmio, Ddi::B, &test_fb()) {
            Ok(c) => c,
            Err(_) => return TestResult::Fail("connect must succeed"),
        };
        // Short pulse: level stays high, IIR latches the bit.
        *mmio.hpd_iir.borrow_mut() = bit;
        match monitor.poll(&mmio) {
            Some(HpdEvent::RetrainRequired(Ddi::B)) => {}
            _ => return TestResult::Fail("latched IIR on a live level must be RetrainRequired"),
        }
        // The pulse is consumed exactly once.
        if monitor.poll(&mmio).is_some() {
            return TestResult::Fail("a consumed short pulse must not repeat");
        }
        // Link still locked → retrain is a no-op success.
        match retrain(&mmio, &conn, &test_fb()) {
            Ok(c) if c.trained == conn.trained => {}
            _ => return TestResult::Fail("retrain with a live link must keep the connection"),
        }
        clear_display_audio(sink_id_for(Ddi::B));
        TestResult::Pass
    }
    kernel_test_in!("drivers/gpu/intel_gpu_dp", smoke_dp_hpd_short_pulse_retrain);

    fn smoke_hpd_runtime_drain_observes_late_plug() -> TestResult {
        // The runtime drain is a periodic re-poll of the
        // level-based monitor: a sink attached after boot (level
        // low at the first pass, high at the next) must surface as
        // Connected on the second pass — the probe-time drain
        // alone never sees it.
        let caps = fixture_caps(BW_HBR2, 4);
        let edid = fixture_edid(148_500, 1920, 1080, b"TEST DP MON");
        let mmio = SinkMmio::new(Ddi::B, DpSink::new(caps, edid));
        let mut monitor = HpdMonitor::new();
        // Boot-time pass: nothing attached.
        if monitor.poll(&mmio).is_some() {
            return TestResult::Fail("first poll with no sink must report nothing");
        }
        // Plug after boot: level rises between passes.
        let bit = hotplug_bit(Ddi::B).unwrap_or(0);
        *mmio.hpd_level.borrow_mut() = bit;
        match monitor.poll(&mmio) {
            Some(HpdEvent::Connected(Ddi::B)) => {}
            _ => return TestResult::Fail("second poll after a late plug must be Connected"),
        }
        TestResult::Pass
    }
    kernel_test_in!(
        "drivers/gpu/intel_gpu_dp",
        smoke_hpd_runtime_drain_observes_late_plug
    );

    fn smoke_hpd_live_sense_flags_reprobe() -> TestResult {
        // A connector ->detect reads the live level without consuming a
        // latch; the next pass reports what it sensed: a rise as before,
        // a fall once that pass's own sample agrees.
        let caps = fixture_caps(BW_HBR2, 4);
        let edid = fixture_edid(148_500, 1920, 1080, b"TEST DP MON");
        let mmio = SinkMmio::new(Ddi::B, DpSink::new(caps, edid));
        let mut monitor = HpdMonitor::new();
        let bit = hotplug_bit(Ddi::B).unwrap_or(0);
        if monitor.live(&mmio, Ddi::B).is_some() {
            return TestResult::Fail("live sense before the sources are set up");
        }
        if monitor.poll(&mmio).is_some() {
            return TestResult::Fail("first poll with no sink must report nothing");
        }
        *mmio.hpd_level.borrow_mut() = bit;
        if monitor.live(&mmio, Ddi::B) != Some(true)
            || monitor.poll(&mmio) != Some(HpdEvent::Connected(Ddi::B))
            || monitor.poll(&mmio).is_some()
        {
            return TestResult::Fail("sensed plug not reported once by the next pass");
        }
        // A low level without a long-pulse latch is no unplug on its own...
        *mmio.hpd_level.borrow_mut() = 0;
        if monitor.poll(&mmio).is_some() {
            return TestResult::Fail("a single low sample reported an unplug");
        }
        // ...until a ->detect sense agrees: the next pass reports it once.
        if monitor.live(&mmio, Ddi::B) != Some(false)
            || monitor.poll(&mmio) != Some(HpdEvent::Disconnected(Ddi::B))
            || monitor.poll(&mmio).is_some()
        {
            return TestResult::Fail("sensed unplug not reported once by the next pass");
        }
        // A sense that agrees flags nothing; a port not owned senses nothing.
        if monitor.live(&mmio, Ddi::B) != Some(false)
            || monitor.poll(&mmio).is_some()
            || monitor.live(&mmio, Ddi::A).is_some()
        {
            return TestResult::Fail("agreeing or unowned sense");
        }
        TestResult::Pass
    }
    kernel_test_in!(
        "drivers/gpu/intel_gpu_dp",
        smoke_hpd_live_sense_flags_reprobe
    );

    fn smoke_dp_caps_negotiation_matrix() -> TestResult {
        use crate::dp_link_training::{negotiate, stream_demand_kbps, SourceCaps};
        let source = SourceCaps {
            max_rate: LinkRate::Hbr3,
            max_lanes: 4,
        };
        // (sink max bw, sink lanes, pclk khz, want rate, want lanes, want over_budget)
        // Payload reference (Gbps): x4 — RBR 5.18, HBR 8.64,
        // HBR2 17.28, HBR3 25.92; x2 halves those. Demand is
        // pclk x 24 bpp.
        let cases: [(u8, u8, u32, LinkRate, u8, bool); 6] = [
            (BW_HBR2, 4, 148_500, LinkRate::Rbr, 4, false), // 3.56 Gbps fits RBR x4
            (BW_HBR3, 4, 65_000, LinkRate::Rbr, 4, false),  // small mode, big sink → floor rate
            (BW_HBR3, 2, 148_500, LinkRate::Hbr, 2, false), // lane-capped: HBR x2 = 4.32
            (BW_HBR, 4, 148_500, LinkRate::Rbr, 4, false),  // rate-capped sink still fits at RBR
            (BW_HBR3, 4, 950_000, LinkRate::Hbr3, 4, false), // 22.8 Gbps needs HBR3 x4
            (BW_HBR3, 4, 1_400_000, LinkRate::Hbr3, 4, true), // beyond HBR3 x4 payload
        ];
        for (bw, lanes, pclk, want_rate, want_lanes, want_over) in cases {
            let caps = DpcdCaps::decode(&fixture_caps(bw, lanes));
            let n = negotiate(&source, &caps, stream_demand_kbps(pclk, 24));
            if n.rate != want_rate || n.lanes != want_lanes || n.over_budget != want_over {
                return TestResult::Fail("negotiation matrix case mismatch");
            }
        }
        // Garbage MAX_LINK_RATE byte decodes to the RBR floor,
        // and TRAINING_AUX_RD_INTERVAL maps per the spec table.
        let mut raw = fixture_caps(0xFF, 4);
        raw[0xE] = 3;
        let caps = DpcdCaps::decode(&raw);
        if caps.max_rate != LinkRate::Rbr {
            return TestResult::Fail("unknown MAX_LINK_RATE must floor at RBR");
        }
        if caps.aux_rd_interval_us() != 12_000 {
            return TestResult::Fail("AUX_RD_INTERVAL 3 must mean 12 ms");
        }
        TestResult::Pass
    }
    kernel_test_in!("drivers/gpu/intel_gpu_dp", smoke_dp_caps_negotiation_matrix);

    fn smoke_dp_mn_follows_trained_link() -> TestResult {
        // After an HBR2 x4 connect at 1080p, the M/N registers
        // must carry the values the PRM formula gives for the
        // *trained* link. The expected values are computed here
        // from the formula text (data M/N = strm*bpp / ls*lanes,
        // link M/N = strm / ls, N = 2^23, M rounded up) — an
        // independent party from `intel_gpu_pipes::dp_mn`.
        let caps = fixture_caps(BW_HBR2, 4);
        let edid = fixture_edid(148_500, 1920, 1080, b"TEST DP MON");
        let mmio = SinkMmio::new(Ddi::B, DpSink::new(caps, edid));
        let conn = match connect(&mmio, Ddi::B, &test_fb()) {
            Ok(c) => c,
            Err(_) => return TestResult::Fail("connect must succeed"),
        };
        // 1080p over 4 lanes negotiates RBR (its 5.18 Gbps
        // payload covers the 3.56 Gbps demand) — the M/N must
        // follow the *trained* link, not the sink's maximum.
        // Symbol clocks written from the DP rate table here.
        let ls: u64 = match conn.trained.rate {
            LinkRate::Rbr => 162_000,
            LinkRate::Hbr => 270_000,
            LinkRate::Hbr2 => 540_000,
            LinkRate::Hbr3 => 810_000,
        };
        if conn.trained.rate != LinkRate::Rbr || conn.trained.lanes != 4 {
            return TestResult::Fail("1080p x4 must negotiate RBR x4 for this pin");
        }
        let strm: u64 = 148_500;
        let n: u64 = 0x80_0000;
        let link_m = (strm * n).div_ceil(ls);
        // Data M/N uses bytes per pixel (3 for 24 bpp), per the
        // PRM formula the pipes module implements.
        let data_m = (strm * 3 * n).div_ceil(ls * 4);
        use crate::intel_gpu_pipes::{
            PIPE_DATA_M1_OFFSET, PIPE_DATA_N1_OFFSET, PIPE_LINK_M1_OFFSET, PIPE_LINK_N1_OFFSET,
        };
        let base = Trans::A.base();
        let dm = mmio.writes_to(base + PIPE_DATA_M1_OFFSET);
        let dn = mmio.writes_to(base + PIPE_DATA_N1_OFFSET);
        let lm = mmio.writes_to(base + PIPE_LINK_M1_OFFSET);
        let ln = mmio.writes_to(base + PIPE_LINK_N1_OFFSET);
        if dm.last() != Some(&(data_m as u32))
            || dn.last() != Some(&(n as u32))
            || lm.last() != Some(&(link_m as u32))
            || ln.last() != Some(&(n as u32))
        {
            return TestResult::Fail(
                "M/N registers must match the PRM formula for the trained link",
            );
        }
        let _ = conn;
        clear_display_audio(sink_id_for(Ddi::B));
        TestResult::Pass
    }
    kernel_test_in!("drivers/gpu/intel_gpu_dp", smoke_dp_mn_follows_trained_link);

    fn smoke_dp_nacking_sink_fails_clean() -> TestResult {
        // Tamper case: a sink that NACKs everything must fail
        // the connect at the caps read, before any modeset
        // register is written (the DDI buffer never enables).
        let caps = fixture_caps(BW_HBR2, 4);
        let edid = fixture_edid(148_500, 1920, 1080, b"TEST DP MON");
        let mut sink = DpSink::new(caps, edid);
        sink.nack_all = true;
        let mmio = SinkMmio::new(Ddi::B, sink);
        match connect(&mmio, Ddi::B, &test_fb()) {
            Err(DpError::Link(_)) => {}
            _ => return TestResult::Fail("NACKing sink must fail with a link error"),
        }
        use crate::intel_gpu_ddi::DDI_BUF_CTL_ENABLE;
        let buf_writes = mmio.writes_to(Ddi::B.base() + DDI_BUF_CTL_OFFSET);
        if buf_writes.iter().any(|w| w & DDI_BUF_CTL_ENABLE != 0) {
            return TestResult::Fail("no modeset may happen against a dead sink");
        }
        TestResult::Pass
    }
    kernel_test_in!(
        "drivers/gpu/intel_gpu_dp",
        smoke_dp_nacking_sink_fails_clean
    );

    fn smoke_dp_source_family_arb_slots_and_missing_foreign_metadata_refusal() -> TestResult {
        use crate::intel_gpu_gt::Gen12Platform;
        for (family, expected) in [
            (Gen12Platform::TigerLake, 0x84000000),
            (Gen12Platform::AlderLakeS, 0x84000000),
            (Gen12Platform::AlderLakeP, 0x94000000),
            (Gen12Platform::AlderLakeN, 0x94000000),
        ] {
            let mmio = SinkMmio::new(
                Ddi::B,
                DpSink::new(
                    fixture_caps(BW_HBR2, 4),
                    fixture_edid(148_500, 1920, 1080, b"FAMILY DP"),
                ),
            );
            *mmio.family.borrow_mut() = Some(family);
            let conn = connect_on_pipe(&mmio, Ddi::B, &test_fb(), Pipe::B).unwrap();
            assert_eq!(
                conn.family,
                crate::intel_gpu_aux::SourceFamily::Gen12(family)
            );
            assert_eq!(mmio.writes_to(0x71180).last(), Some(&expected));
            let before = mmio.writes.borrow().len();
            let other = if family == Gen12Platform::AlderLakeP {
                Gen12Platform::AlderLakeN
            } else {
                Gen12Platform::AlderLakeP
            };
            *mmio.family.borrow_mut() = Some(other);
            assert!(matches!(
                retrain(&mmio, &conn, &test_fb()),
                Err(DpError::Modeset(ModesetError::UnsupportedGeneration))
            ));
            assert!(!disconnect(&mmio, &conn));
            assert_eq!(mmio.writes.borrow().len(), before);
            *mmio.family.borrow_mut() = None;
            assert!(!disconnect(&mmio, &conn));
            assert_eq!(mmio.writes.borrow().len(), before);
            *mmio.family.borrow_mut() = Some(family);
            assert!(disconnect(&mmio, &conn));
            assert_eq!(
                mmio.writes_to(0x71180).last().unwrap() & 0x70000000,
                expected & 0x70000000
            );
        }
        let mmio = SinkMmio::new(
            Ddi::B,
            DpSink::new(
                fixture_caps(BW_HBR2, 4),
                fixture_edid(148_500, 1920, 1080, b"UNKNOWN DP"),
            ),
        );
        *mmio.family.borrow_mut() = None;
        assert!(matches!(
            connect(&mmio, Ddi::B, &test_fb()),
            Err(DpError::Modeset(ModesetError::UnsupportedGeneration))
        ));
        assert!(mmio.writes.borrow().is_empty());
        assert!(mmio.sink.borrow().wire_log.is_empty());
        TestResult::Pass
    }
    kernel_test_in!(
        "drivers/gpu/intel_gpu_dp",
        smoke_dp_source_family_arb_slots_and_missing_foreign_metadata_refusal
    );

    /// Gen11 sources get the ICP-class hotplug bank for their own PCHs
    /// only, Gen9 the SPT bank for SPT-class PCHs, and a PCH of another
    /// generation never qualifies a GPU.
    fn smoke_hpd_profile_gen11_icp_pchs() -> TestResult {
        use crate::intel_gpu_aux::SourceFamily;
        use crate::intel_gpu_gen9_ddi::SkuFamily;
        use crate::intel_gpu_gt::{Gen11Platform, Gen9Platform};
        let icl = SourceFamily::Gen11(Gen11Platform::IceLake);
        let jsl = SourceFamily::Gen11(Gen11Platform::JasperLake);
        let isa = 0x060100;
        for (family, did, ok) in [
            (icl, 0x3482, true),  // ICP-LP
            (icl, 0x3882, true),  // ICP2
            (jsl, 0x4b00, true),  // MCC
            (jsl, 0x4d87, true),  // JSP
            (icl, 0x4d87, false), // a JSL PCH on an ICL GPU
            (jsl, 0x3482, false),
            (icl, 0xa082, false), // TGP belongs to TGL
        ] {
            if HpdProfile::for_source(family, 0x8086, did, isa).is_some() != ok {
                return TestResult::Fail("Gen11 HPD rows must follow intel_pch.c");
            }
        }
        let skl = SourceFamily::Gen9 {
            platform: Gen9Platform::Skylake,
            sku: SkuFamily::Ult,
        };
        // Gen9 takes its SPT-class PCHs with the SPT bank; an ICP-class
        // PCH never qualifies it.
        for (did, ok) in [
            (0x9d48, true),
            (0xa282, true),
            (0x0284, true),
            (0x3482, false),
        ] {
            let profile = HpdProfile::for_source(skl, 0x8086, did, isa);
            if profile.is_some() != ok || profile.is_some_and(|p| p.bank() != HpdBank::Spt) {
                return TestResult::Fail("Gen9 HPD rows must follow intel_pch.c's SPT-class PCHs");
            }
        }
        if HpdProfile::for_source(icl, 0x8086, 0x3482, isa).map(|p| p.bank()) != Some(HpdBank::Icp)
        {
            return TestResult::Fail("Gen11 keeps the ICP bank");
        }
        // Rocket Lake pairs with TGP (ICP bank) or CMP/CMP2 (CNP-compatible,
        // the SPT bank); ADP and CMP-V do not qualify it.
        let rkl = SourceFamily::Gen12(crate::intel_gpu_gt::Gen12Platform::RocketLake);
        for (did, bank) in [
            (0x4388, Some(HpdBank::Icp)), // TGP-H
            (0xa082, Some(HpdBank::Icp)), // TGP-LP
            (0x0284, Some(HpdBank::Spt)), // CMP
            (0x0687, Some(HpdBank::Spt)), // CMP2
            (0xa3c8, None),               // CMP-V (KBP-based)
            (0x7a84, None),               // ADP-S
        ] {
            if HpdProfile::for_source(rkl, 0x8086, did, isa).map(|p| p.bank()) != bank {
                return TestResult::Fail("RKL HPD rows must follow intel_pch.c and rkl_hpd_pin");
            }
        }
        // SPT's PORTB: ISR bit 21, enable bit 4, status 1:0 (long 2).
        let spt = super::SPT_B;
        if spt.owned != 1 << 21
            || spt.enable != 1 << 4
            || spt.status != 3
            || spt.long != 2
            || HpdBank::Spt.all_status(super::SHOTPLUG) & spt.status != spt.status
        {
            return TestResult::Fail("the SPT bank must follow PCH_PORT_HOTPLUG");
        }
        TestResult::Pass
    }
    kernel_test_in!("drivers/gpu/intel_gpu_dp", smoke_hpd_profile_gen11_icp_pchs);

    /// A south display alone: a fixed PCH profile, ISR levels, IIR latches
    /// cleared by their write-1 ACK, and write-1-to-clear status in both
    /// hotplug control registers.
    struct SouthHpd {
        profile: HpdProfile,
        level: core::cell::Cell<u32>,
        iir: core::cell::Cell<u32>,
        regs: core::cell::RefCell<alloc::collections::BTreeMap<u64, u32>>,
        writes: core::cell::RefCell<Vec<(u64, u32)>>,
    }
    impl SouthHpd {
        fn new(family: crate::intel_gpu_gt::Gen12Platform, pch: u16) -> Self {
            Self {
                profile: HpdProfile::from_identity(family, 0x8086, pch, 0x060100)
                    .expect("a qualified PCH"),
                level: Default::default(),
                iir: Default::default(),
                regs: Default::default(),
                writes: Default::default(),
            }
        }
        fn reg(&self, off: u64) -> u32 {
            *self.regs.borrow().get(&off).unwrap_or(&0)
        }
        fn writes_to(&self, off: u64) -> Vec<u32> {
            self.writes
                .borrow()
                .iter()
                .filter(|(o, _)| *o == off)
                .map(|(_, v)| *v)
                .collect()
        }
    }
    impl MmioWindow for SouthHpd {
        fn gen12_hpd_profile(&self) -> Option<HpdProfile> {
            Some(self.profile)
        }
        fn read32(&self, off: u64) -> u32 {
            match off {
                SDE_ISR => self.level.get(),
                SDE_IIR => self.iir.get(),
                super::FILTER => 0xf8,
                _ => self.reg(off),
            }
        }
        fn write32(&self, off: u64, val: u32) {
            self.writes.borrow_mut().push((off, val));
            match off {
                SDE_IIR => self.iir.set(self.iir.get() & !val),
                super::SHOTPLUG | super::SHOTPLUG_TC => {
                    let w1c = self.profile.bank().all_status(off);
                    let old = self.reg(off);
                    self.regs
                        .borrow_mut()
                        .insert(off, (val & !w1c) | (old & w1c & !val));
                }
                _ => {
                    self.regs.borrow_mut().insert(off, val);
                }
            }
        }
    }

    /// Rocket Lake's monitor owns TC1/TC2 beside combo B: with TGP on the
    /// Type-C pins (`SDE_TC_HOTPLUG_ICP` bits 24/25, `SHOTPLUG_CTL_TC`
    /// nibbles 3:0 and 7:4), with CMP as SPT ports C/D (bits 22/23,
    /// `PCH_PORT_HOTPLUG` enables 12/20). A TC1 plug reports DDI D, its
    /// long-pulse unplug clears only its own TC nibble. Tiger Lake keeps
    /// combo B alone and never touches `SHOTPLUG_CTL_TC`.
    fn smoke_hpd_rkl_owns_tc1_tc2_on_either_pch() -> TestResult {
        use crate::intel_gpu_gt::Gen12Platform::{RocketLake, TigerLake};
        let tgp = SouthHpd::new(RocketLake, 0x4388);
        let mut monitor = HpdMonitor::new();
        if monitor.poll(&tgp).is_some()
            || tgp.read32(SDE_IMR) & 0x0302_0000 != 0x0302_0000
            || tgp.read32(SDE_IER) & 0x0302_0000 != 0x0302_0000
            || tgp.reg(super::SHOTPLUG) & 0x80 == 0
            || tgp.reg(super::SHOTPLUG_TC) & 0x88 != 0x88
        {
            return TestResult::Fail("RKL+TGP must arm B and the TC1/TC2 pins");
        }
        tgp.level.set(1 << 24);
        if monitor.poll(&tgp) != Some(HpdEvent::Connected(Ddi::D)) {
            return TestResult::Fail("a TC1 level must connect DDI D");
        }
        // Unplug: level low, IIR latched, TC1's long pulse in SHOTPLUG_CTL_TC
        // beside TC2's (foreign) short pulse.
        tgp.level.set(0);
        tgp.iir.set(1 << 24);
        tgp.regs
            .borrow_mut()
            .insert(super::SHOTPLUG_TC, 0x88 | 0x2 | 0x10);
        tgp.writes.borrow_mut().clear();
        if monitor.poll(&tgp) != Some(HpdEvent::Disconnected(Ddi::D)) {
            return TestResult::Fail("TC1's long-pulse unplug must disconnect DDI D");
        }
        if tgp.writes_to(super::SHOTPLUG_TC) != [0x88 | 0x2]
            || tgp.reg(super::SHOTPLUG_TC) != 0x88 | 0x10
        {
            return TestResult::Fail("the ACK must clear TC1's status and keep TC2's");
        }
        let cmp = SouthHpd::new(RocketLake, 0x0687);
        let mut monitor = HpdMonitor::new();
        let _ = monitor.poll(&cmp);
        let enables = (1 << 4) | (1 << 12) | (1 << 20);
        if cmp.read32(SDE_IMR) & 0x00E0_0000 != 0x00E0_0000
            || cmp.reg(super::SHOTPLUG) & enables != enables
            || !cmp.writes_to(super::SHOTPLUG_TC).is_empty()
        {
            return TestResult::Fail("RKL+CMP must arm SPT ports B, C and D");
        }
        cmp.level.set(1 << 23);
        if monitor.poll(&cmp) != Some(HpdEvent::Connected(Ddi::E)) {
            return TestResult::Fail("SPT port D must connect RKL's DDI E");
        }
        let tgl = SouthHpd::new(TigerLake, 0xa082);
        let mut monitor = HpdMonitor::new();
        let _ = monitor.poll(&tgl);
        if tgl.read32(SDE_IMR) != 1 << 17 || !tgl.writes_to(super::SHOTPLUG_TC).is_empty() {
            return TestResult::Fail("Tiger Lake must keep combo B alone");
        }
        TestResult::Pass
    }
    kernel_test_in!(
        "drivers/gpu/intel_gpu_dp",
        smoke_hpd_rkl_owns_tc1_tc2_on_either_pch
    );

    /// Gen9 LP hotplug in the display engine: `GEN8_DE_PORT_*` bits 4/5,
    /// `PCH_PORT_HOTPLUG`'s SPT fields for ports B and C, no south display
    /// registers touched.
    struct DePortHpd {
        profile: HpdProfile,
        level: core::cell::Cell<u32>,
        iir: core::cell::Cell<u32>,
        regs: core::cell::RefCell<alloc::collections::BTreeMap<u64, u32>>,
        writes: core::cell::RefCell<Vec<(u64, u32)>>,
    }
    impl MmioWindow for DePortHpd {
        fn gen12_hpd_profile(&self) -> Option<HpdProfile> {
            Some(self.profile)
        }
        fn read32(&self, off: u64) -> u32 {
            match off {
                super::DE_PORT_ISR => self.level.get(),
                super::DE_PORT_IIR => self.iir.get(),
                _ => *self.regs.borrow().get(&off).unwrap_or(&0),
            }
        }
        fn write32(&self, off: u64, val: u32) {
            self.writes.borrow_mut().push((off, val));
            match off {
                super::DE_PORT_IIR => self.iir.set(self.iir.get() & !val),
                super::SHOTPLUG => {
                    let w1c = HpdBank::Bxt.all_status(off);
                    let old = *self.regs.borrow().get(&off).unwrap_or(&0);
                    self.regs
                        .borrow_mut()
                        .insert(off, (val & !w1c) | (old & w1c & !val));
                }
                _ => {
                    self.regs.borrow_mut().insert(off, val);
                }
            }
        }
    }

    /// `intel_pps_get_registers`' `PP_DIVISOR` rule over `intel_pch_type`:
    /// display 9 on SPT (0xA100), SPT-LP (0x9D00), KBP (0xA280) and CMP-V
    /// (0xA380, "based on KBP, which is SPT compatible") keeps the divisor;
    /// CNP, CNP-LP and CMP (CNP compatible), Gen9 LP and Rocket Lake on CMP
    /// do not.
    fn smoke_hpd_profile_pp_divisor_pchs() -> TestResult {
        use crate::intel_gpu_aux::SourceFamily;
        use crate::intel_gpu_gt::Gen9Platform;
        let gen9 = SourceFamily::Gen9 {
            platform: Gen9Platform::KabyLake,
            sku: crate::intel_gpu_gen9_ddi::SkuFamily::Ult,
        };
        for (device, want) in [
            (0xA143u16, true),
            (0x9D4E, true),
            (0xA2C8, true),
            (0xA3C8, true),
            (0xA305, false),
            (0x9D84, false),
            (0x0284, false),
            (0x0687, false),
        ] {
            let Some(profile) = HpdProfile::for_source(gen9, 0x8086, device, 0x060100) else {
                return TestResult::Fail("every SPT-class PCH pairs with display 9");
            };
            if profile.has_pp_divisor() != want {
                return TestResult::Fail("PP_DIVISOR exists below PCH_CNP only");
            }
        }
        let lp = SourceFamily::Gen9 {
            platform: Gen9Platform::Broxton,
            sku: crate::intel_gpu_gen9_ddi::SkuFamily::Ult,
        };
        let rkl = SourceFamily::Gen12(crate::intel_gpu_gt::Gen12Platform::RocketLake);
        if HpdProfile::observed_for_source(lp, 0, &[]).is_none_or(|p| p.has_pp_divisor())
            || HpdProfile::for_source(rkl, 0x8086, 0x0284, 0x060100)
                .is_none_or(|p| p.has_pp_divisor())
        {
            return TestResult::Fail("Gen9 LP and Rocket Lake have no PP_DIVISOR");
        }
        TestResult::Pass
    }
    kernel_test_in!(
        "drivers/gpu/intel_gpu_dp",
        smoke_hpd_profile_pp_divisor_pchs
    );

    fn smoke_hpd_gen9_lp_de_port_bank() -> TestResult {
        use crate::intel_gpu_aux::SourceFamily;
        use crate::intel_gpu_gmbus::{gen9_ddc_pin, GmbusPinTable, PinPair};
        use crate::intel_gpu_gt::Gen9Platform;
        let family = SourceFamily::Gen9 {
            platform: Gen9Platform::Broxton,
            sku: crate::intel_gpu_gen9_ddi::SkuFamily::Ult,
        };
        let Some(profile) = HpdProfile::observed_for_source(family, 0, &[]) else {
            return TestResult::Fail("Gen9 LP needs no PCH for its hotplug profile");
        };
        if profile.bank() != HpdBank::Bxt
            || profile.gen9_gmbus_table() != Some(GmbusPinTable::Bxt)
            || gen9_ddc_pin(GmbusPinTable::Bxt, Ddi::B) != Some(PinPair::Pin1Bxt)
            || gen9_ddc_pin(GmbusPinTable::Bxt, Ddi::C) != Some(PinPair::Pin2Bxt)
            || gen9_ddc_pin(GmbusPinTable::Bxt, Ddi::A).is_some()
        {
            return TestResult::Fail("Gen9 LP bank and bxt_port_to_ddc_pin");
        }
        let io = DePortHpd {
            profile,
            level: Default::default(),
            iir: Default::default(),
            regs: Default::default(),
            writes: Default::default(),
        };
        let mut monitor = HpdMonitor::new();
        let enables = 1 << 4 | 1 << 12;
        if monitor.poll(&io).is_some()
            || io.read32(super::DE_PORT_IMR) & 0x30 != 0x30
            || io.read32(super::DE_PORT_IER) & 0x30 != 0x30
            || io.read32(super::SHOTPLUG) & enables != enables
            || io
                .writes
                .borrow()
                .iter()
                .any(|(o, _)| (SDE_ISR..=SDE_IER).contains(o))
        {
            return TestResult::Fail("Gen9 LP arms DE port bits 4/5 and ports B/C");
        }
        io.level.set(1 << 5);
        if monitor.poll(&io) != Some(HpdEvent::Connected(Ddi::C)) {
            return TestResult::Fail("DE port bit 5 connects DDI C");
        }
        // Unplug C (long pulse) beside a foreign short pulse on B.
        io.level.set(0);
        io.iir.set(1 << 5);
        io.regs
            .borrow_mut()
            .insert(super::SHOTPLUG, enables | 0x200 | 0x1);
        io.writes.borrow_mut().clear();
        if monitor.poll(&io) != Some(HpdEvent::Disconnected(Ddi::C)) {
            return TestResult::Fail("port C's long pulse disconnects DDI C");
        }
        let acks: Vec<u32> = io
            .writes
            .borrow()
            .iter()
            .filter(|(o, _)| *o == super::SHOTPLUG)
            .map(|(_, v)| *v)
            .collect();
        if acks != [enables | 0x200]
            || io.read32(super::SHOTPLUG) != enables | 0x1
            || io.iir.get() != 0
        {
            return TestResult::Fail("the ACK clears C's status and keeps B's");
        }
        TestResult::Pass
    }
    kernel_test_in!("drivers/gpu/intel_gpu_dp", smoke_hpd_gen9_lp_de_port_bank);

    /// The Gen9 interrupt owner's half of a Gen9 LP hotplug interrupt
    /// (`gen8_de_irq_handler`'s DE port IIR + `bxt_hpd_irq_handler`): before
    /// the monitor is set up nothing is unmasked and an IIR is still
    /// acknowledged without a latch; once set up, the owned DE port bits are
    /// unmasked, the owner acknowledges the whole IIR (AUX A beside port C's
    /// hotplug), the monitor latches C's long pulse and clears only its own
    /// status, and the next poll reports the unplug from the latch alone.
    fn smoke_hpd_gen9_lp_interrupt_owner_half() -> TestResult {
        use crate::intel_gpu_aux::SourceFamily;
        use crate::intel_gpu_gt::Gen9Platform;
        let family = SourceFamily::Gen9 {
            platform: Gen9Platform::Broxton,
            sku: crate::intel_gpu_gen9_ddi::SkuFamily::Ult,
        };
        let Some(profile) = HpdProfile::observed_for_source(family, 0, &[]) else {
            return TestResult::Fail("Gen9 LP hotplug profile");
        };
        let io = DePortHpd {
            profile,
            level: Default::default(),
            iir: Default::default(),
            regs: Default::default(),
            writes: Default::default(),
        };
        let mut monitor = HpdMonitor::new();
        io.iir.set(1);
        if monitor.irq_unmask(&io, true)
            || monitor.irq_ack(&io, super::DE_PORT_IIR) != Some((1, false))
            || io.iir.get() != 0
        {
            return TestResult::Fail("an unready monitor unmasks nothing and latches nothing");
        }
        let _ = monitor.poll(&io);
        io.level.set(1 << 5);
        if monitor.poll(&io) != Some(HpdEvent::Connected(Ddi::C)) {
            return TestResult::Fail("DE port bit 5 connects DDI C");
        }
        if !monitor.irq_unmask(&io, true) || io.read32(super::DE_PORT_IMR) & 0x30 != 0 {
            return TestResult::Fail("the owned DE port bits are unmasked");
        }
        let enables = io.read32(super::SHOTPLUG) & !0x0303_0303;
        io.level.set(0);
        io.iir.set((1 << 5) | 1);
        io.regs
            .borrow_mut()
            .insert(super::SHOTPLUG, enables | 0x200 | 0x1);
        if monitor.irq_ack(&io, super::DE_PORT_IIR) != Some(((1 << 5) | 1, true))
            || io.iir.get() != 0
            || io.read32(super::SHOTPLUG) != enables | 0x1
        {
            return TestResult::Fail("one IIR ack, C's status cleared, B's kept");
        }
        if monitor.poll(&io) != Some(HpdEvent::Disconnected(Ddi::C)) {
            return TestResult::Fail("the latched long pulse disconnects DDI C");
        }
        if !monitor.irq_unmask(&io, false) || io.read32(super::DE_PORT_IMR) & 0x30 != 0x30 {
            return TestResult::Fail("the owned bits mask again");
        }
        TestResult::Pass
    }
    kernel_test_in!(
        "drivers/gpu/intel_gpu_dp",
        smoke_hpd_gen9_lp_interrupt_owner_half
    );

    /// `bxt_hpd_detection_setup`: the VBT's invert bits replace firmware's.
    /// Firmware left DDI B inverted; the VBT inverts only DDI C.
    fn smoke_hpd_gen9_lp_vbt_invert() -> TestResult {
        use crate::intel_gpu_aux::SourceFamily;
        use crate::intel_gpu_gt::Gen9Platform;
        use crate::intel_gpu_vbt::{install_gen9_lp_for_test, Gen9LpVbt};
        let family = SourceFamily::Gen9 {
            platform: Gen9Platform::GeminiLake,
            sku: crate::intel_gpu_gen9_ddi::SkuFamily::Ult,
        };
        let Some(profile) = HpdProfile::observed_for_source(family, 0, &[]) else {
            return TestResult::Fail("Gemini Lake hotplug profile");
        };
        let io = DePortHpd {
            profile,
            level: Default::default(),
            iir: Default::default(),
            regs: Default::default(),
            writes: Default::default(),
        };
        io.regs.borrow_mut().insert(super::SHOTPLUG, 1 << 3);
        install_gen9_lp_for_test(Gen9LpVbt {
            hpd_invert_b: false,
            hpd_invert_c: true,
            backlight_controller: 0,
        });
        let mut monitor = HpdMonitor::new();
        let _ = monitor.poll(&io);
        install_gen9_lp_for_test(Gen9LpVbt::default());
        let ctl = io.read32(super::SHOTPLUG);
        if monitor.uncertain()
            || ctl & ((1 << 3) | (1 << 11)) != 1 << 11
            || ctl & ((1 << 4) | (1 << 12)) != (1 << 4) | (1 << 12)
        {
            return TestResult::Fail("VBT invert bits replace firmware's");
        }
        TestResult::Pass
    }
    kernel_test_in!("drivers/gpu/intel_gpu_dp", smoke_hpd_gen9_lp_vbt_invert);

    /// A power-well block whose STATE bits follow REQUEST in the driver
    /// AUX and DDI request registers.
    struct Wells {
        regs: core::cell::RefCell<alloc::collections::BTreeMap<u64, u32>>,
        grant: bool,
    }
    impl MmioWindow for Wells {
        fn read32(&self, off: u64) -> u32 {
            let raw = *self.regs.borrow().get(&off).unwrap_or(&0);
            if self.grant && (off == super::PWR_WELL_CTL_AUX2 || off == super::PWR_WELL_CTL_DDI2) {
                raw | ((raw & 0xAAAA_AAAA) >> 1)
            } else {
                raw
            }
        }
        fn write32(&self, off: u64, val: u32) {
            self.regs.borrow_mut().insert(off, val & 0xAAAA_AAAA);
        }
    }

    /// Display-12 combo ports raise their DDI IO and AUX wells for a
    /// connected sink (`intel_ddi_pre_enable`'s `ddi_io_power_domain`,
    /// `intel_dp_aux_xfer`'s AUX domain): DDI B is index 1 on Tiger Lake,
    /// Rocket Lake's TC1 combo port index 3. Only bits this driver raised
    /// are dropped, a pre-set request survives, Type-C and ADL-S ports own
    /// nothing here, and a well that never grants does not fail.
    fn smoke_dp_combo_port_wells_follow_the_sink() -> TestResult {
        use super::{release_port_wells, request_port_wells, PortWells};
        use crate::intel_gpu_gt::Gen12Platform::{AlderLakeS, RocketLake, TigerLake};
        let (aux2, ddi2) = (super::PWR_WELL_CTL_AUX2, super::PWR_WELL_CTL_DDI2);
        let io = Wells {
            regs: Default::default(),
            grant: true,
        };
        let held = request_port_wells(&io, TigerLake, Ddi::B);
        if held != (PortWells { aux: 0x8, ddi: 0x8 })
            || io.read32(aux2) & 0xC != 0xC
            || io.read32(ddi2) & 0xC != 0xC
        {
            return TestResult::Fail("TGL DDI B must raise and see AUX_B and DDI_IO_B");
        }
        release_port_wells(&io, held);
        if io.read32(aux2) != 0 || io.read32(ddi2) != 0 {
            return TestResult::Fail("releasing must drop the bits this driver raised");
        }
        // Another owner's AUX_B request is not ours to drop.
        io.write32(aux2, 0x8);
        let held = request_port_wells(&io, TigerLake, Ddi::B);
        release_port_wells(&io, held);
        if held.aux != 0 || io.read32(aux2) & 0x8 == 0 {
            return TestResult::Fail("a pre-set request must survive the release");
        }
        io.regs.borrow_mut().clear();
        if request_port_wells(&io, RocketLake, Ddi::D)
            != (PortWells {
                aux: 0x80,
                ddi: 0x80,
            })
            || request_port_wells(&io, TigerLake, Ddi::D) != PortWells::default()
            || request_port_wells(&io, AlderLakeS, Ddi::B) != PortWells::default()
        {
            return TestResult::Fail("only display-12 combo ports own these wells");
        }
        let dead = Wells {
            regs: Default::default(),
            grant: false,
        };
        if request_port_wells(&dead, TigerLake, Ddi::B) != (PortWells { aux: 0x8, ddi: 0x8 }) {
            return TestResult::Fail("a timed-out grant still holds the request, as Linux does");
        }
        TestResult::Pass
    }
    kernel_test_in!(
        "drivers/gpu/intel_gpu_dp",
        smoke_dp_combo_port_wells_follow_the_sink
    );
}
