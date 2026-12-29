// SPDX-License-Identifier: GPL-2.0-or-later
// SPDX-FileCopyrightText: NARF contributors
// Linux kernel credits: see LICENSES.md.

//! Intel PCH GPIO controllers in the ACPI GPIO number space (Linux
//! `drivers/pinctrl/intel/pinctrl-intel.c` with the per-SoC tables in
//! [`crate::intel_pinctrl_tables`]).
//!
//! Firmware names an Intel GPIO in `_AEI`, `_CRS` `GpioInt` / `GpioIo`
//! and GPIO OpRegions by its number in the controller's GPIO space, not
//! by community and pad. That space is made of pad groups, each starting
//! at a fixed `gpio_base` that usually leaves gaps (Tiger Lake-LP's
//! 26-pad GPP_B is GPIOs 0-25, and GPP_T starts at 32). Linux registers
//! one gpiochip per ACPI device and translates with `intel_gpio_to_pin`.
//!
//! This module does the same: one controller per ACPI device, named by
//! its ACPI path so `_AEI` events, `GpioInt` consumers and GPIO OpRegions
//! find it, with every pin argument an ACPI GPIO number:
//!
//! - GPIO number → community, pad group and pad (`intel_gpio_to_pin`);
//! - pad config at `PADBAR + pad * stride`, the stride 16 bytes from
//!   REVID 0x92 on (`PINCTRL_FEATURE_DEBOUNCE`), else 8;
//! - interrupt status and enable at `GPI_IS` / `GPI_IE` plus the pad
//!   group's register number (`intel_gpio_irq_ack`, `_mask_unmask`),
//!   with the bit the pad's offset inside its group;
//! - a pad another agent owns (`PAD_OWN`, three bits per pad from REVID
//!   0x110) is refused (`intel_pad_owned_by_host`), and a pad left in
//!   ACPI mode (`HOSTSW_OWN` clear) can't interrupt the OS, so
//!   requesting its interrupt fails (`intel_gpio_irq_type`);
//! - reads return the driven value for an output pad and the input
//!   value otherwise, and writes to an input pad are refused
//!   (`intel_gpio_get` / `intel_gpio_set`);
//! - trigger programming as `intel_gpio_irq_type`: falling edge is the
//!   edge setting plus `RXINV`, both edges its own setting;
//! - level pins are masked when they fire and unmasked by `rearm_irq`
//!   after the consumer has run (`handle_level_irq`), edge pins are
//!   acknowledged before their handler runs (`handle_edge_irq`).
//!
//! SoCs without a table keep the per-community driver in
//! [`crate::intel_pch`].

extern crate alloc;

use alloc::collections::BTreeMap;
use alloc::string::String;
use alloc::sync::Arc;
use alloc::vec::Vec;
use core::fmt::Write as _;
use core::sync::atomic::{AtomicPtr, AtomicU32, AtomicU8, Ordering};

use narf_interrupts::IrqStatus;
use narf_lib::sync::IrqSafeSpinLock;

use crate::{GpioController, GpioError, GpioIrqConfig, GpioIrqHandler, GpioPull};

/// One pad group (Linux `struct intel_padgroup`).
#[derive(Copy, Clone, Debug, PartialEq, Eq)]
pub struct IntelPadGroup {
    /// Index of the group's `GPI_IS` / `GPI_IE` / `HOSTSW_OWN` register.
    pub reg_num: u8,
    /// First pin of the group, in the SoC's pin numbering.
    pub base: u16,
    /// Pads in the group, at most 32.
    pub size: u8,
    /// First ACPI GPIO number of the group; `None` = not a GPIO.
    pub gpio_base: Option<u16>,
    /// First `PAD_OWN` register of the group (Linux `padown_num`).
    pub padown_num: u8,
}

/// One community (Linux `struct intel_community`).
#[derive(Copy, Clone, Debug, PartialEq, Eq)]
pub struct IntelCommunityDesc {
    /// Index of the community's memory resource in `_CRS`.
    pub barno: u8,
    pub pin_base: u16,
    pub npins: u16,
    /// `PAD_OWN` offset; 0 = no pad-ownership registers.
    pub padown_offset: u16,
    /// `HOSTSW_OWN` offset; 0 = no host-ownership registers.
    pub hostown_offset: u16,
    pub is_offset: u16,
    pub ie_offset: u16,
    pub groups: &'static [IntelPadGroup],
}

/// One SoC's pin controller (Linux `struct intel_pinctrl_soc_data`).
#[derive(Copy, Clone, Debug, PartialEq, Eq)]
pub struct IntelSocDesc {
    pub name: &'static str,
    pub communities: &'static [IntelCommunityDesc],
}

/// Where an ACPI GPIO number lives.
#[derive(Copy, Clone, Debug, PartialEq, Eq)]
pub struct PadRef {
    /// Index into [`IntelSocDesc::communities`].
    pub community: usize,
    /// Index into that community's groups.
    pub group: usize,
    /// SoC pin number.
    pub pin: u16,
    /// Pad index inside the community (`pin_to_padno`).
    pub padno: u16,
    /// Bit in the group's interrupt and ownership registers.
    pub bit: u8,
}

impl IntelSocDesc {
    /// Linux `intel_gpio_to_pin`: the pad behind ACPI GPIO `gpio`.
    pub fn gpio_to_pad(&self, gpio: u16) -> Option<PadRef> {
        for (ci, c) in self.communities.iter().enumerate() {
            for (gi, g) in c.groups.iter().enumerate() {
                let Some(gpio_base) = g.gpio_base else {
                    continue;
                };
                if gpio >= gpio_base && gpio < gpio_base + u16::from(g.size) {
                    let bit = gpio - gpio_base;
                    let pin = g.base + bit;
                    return Some(PadRef {
                        community: ci,
                        group: gi,
                        pin,
                        padno: pin - c.pin_base,
                        bit: bit as u8,
                    });
                }
            }
        }
        None
    }

    /// Size of the GPIO number space: one past the highest GPIO.
    pub fn gpio_count(&self) -> u16 {
        self.communities
            .iter()
            .flat_map(|c| c.groups.iter())
            .filter_map(|g| g.gpio_base.map(|b| b + u16::from(g.size)))
            .max()
            .unwrap_or(0)
    }

    /// The table for an ACPI `_HID`, if NARF has one.
    pub fn for_hid(hid: &str) -> Option<&'static IntelSocDesc> {
        crate::intel_pinctrl_tables::BY_HID
            .iter()
            .find(|(h, _)| *h == hid)
            .map(|(_, soc)| *soc)
    }
}

// ── Registers ──────────────────────────────────────────────────────

const REG_REVID: u64 = 0x000;
const REG_PADBAR: u64 = 0x00c;
/// Linux: `revision >= 0x092` adds `PINCTRL_FEATURE_DEBOUNCE`, which
/// makes each pad four registers instead of two.
const REVID_DEBOUNCE: u16 = 0x92;
/// Linux: `revision >= 0x110` adds `PINCTRL_FEATURE_3BIT_PAD_OWN`.
const REVID_3BIT_PAD_OWN: u16 = 0x110;

const PADCFG0_GPIOTXSTATE: u32 = 1 << 0;
const PADCFG0_GPIORXSTATE: u32 = 1 << 1;
const PADCFG0_GPIOTXDIS: u32 = 1 << 8;
const PADCFG0_GPIORXDIS: u32 = 1 << 9;
const PADCFG0_PMODE_MASK: u32 = 0xf << 10;
const PADCFG0_GPIROUTNMI: u32 = 1 << 17;
const PADCFG0_GPIROUTSMI: u32 = 1 << 18;
const PADCFG0_GPIROUTSCI: u32 = 1 << 19;
const PADCFG0_GPIROUTIOXAPIC: u32 = 1 << 20;
const PADCFG0_RXINV: u32 = 1 << 23;
const PADCFG0_RXEVCFG_MASK: u32 = 0x3 << 25;
const PADCFG0_RXEVCFG_LEVEL: u32 = 0 << 25;
const PADCFG0_RXEVCFG_EDGE: u32 = 1 << 25;
const PADCFG0_RXEVCFG_EDGE_BOTH: u32 = 3 << 25;

const PADCFG1_TERM_MASK: u32 = 0xf << 10;
const PADCFG1_TERM_UP_20K: u32 = (1 << 13) | (0b100 << 10);
const PADCFG1_TERM_DOWN_20K: u32 = 0b100 << 10;

/// `PADCFG0` for an interrupt input, as `intel_gpio_set_gpio_mode`
/// followed by `intel_gpio_irq_type`: GPIO mode, RX on and TX off, no
/// SCI/SMI/NMI/IOxAPIC routing, then the trigger. Polarity follows
/// [`GpioIrqConfig`]: 0 high/rising, 1 low/falling, 2 both edges (or
/// low, for a level pin).
pub fn padcfg0_for_irq(old: u32, irq: GpioIrqConfig) -> Option<u32> {
    let mut v = old & !PADCFG0_PMODE_MASK;
    v = (v & !PADCFG0_GPIORXDIS) | PADCFG0_GPIOTXDIS;
    v &= !(PADCFG0_GPIROUTIOXAPIC | PADCFG0_GPIROUTSCI | PADCFG0_GPIROUTSMI | PADCFG0_GPIROUTNMI);
    let (rxevcfg, rxinv) = match (irq.level_triggered, irq.polarity) {
        (true, 0) => (PADCFG0_RXEVCFG_LEVEL, false),
        // Level ActiveBoth: gpiolib-acpi treats it as active-low.
        (true, 1 | 2) => (PADCFG0_RXEVCFG_LEVEL, true),
        (false, 0) => (PADCFG0_RXEVCFG_EDGE, false),
        (false, 1) => (PADCFG0_RXEVCFG_EDGE, true),
        (false, 2) => (PADCFG0_RXEVCFG_EDGE_BOTH, false),
        _ => return None,
    };
    v = (v & !PADCFG0_RXEVCFG_MASK) | rxevcfg;
    v = if rxinv {
        v | PADCFG0_RXINV
    } else {
        v & !PADCFG0_RXINV
    };
    Some(v)
}

/// A community's mapped register window.
#[derive(Copy, Clone, Debug)]
pub struct CommunityRegs {
    /// Virtual address of the window (an `ioremap` mapping).
    pub base: u64,
    pub mmio_len: u64,
    pub padbar: u32,
    /// Pad register stride: 16 with debounce registers, else 8.
    pub stride: u64,
    /// REVID revision field.
    pub revision: u16,
}

/// Probe a community window: REVID and PADBAR (Linux
/// `intel_pinctrl_probe`). `None` when the window is too small, reads
/// back all ones (absent), or PADBAR points outside it.
///
/// # Safety
/// `base .. base + mmio_len` must be mapped, readable MMIO (or memory
/// standing in for it).
pub unsafe fn probe_regs(base: u64, mmio_len: u64) -> Option<CommunityRegs> {
    if mmio_len < 0x10 {
        return None;
    }
    // SAFETY: REVID at 0x0, inside the window (len >= 0x10).
    let revid = unsafe { narf_arch::mmio::read32(base + REG_REVID) };
    if revid == u32::MAX {
        return None;
    }
    // SAFETY: PADBAR at 0xc, inside the window.
    let padbar = unsafe { narf_arch::mmio::read32(base + REG_PADBAR) };
    if padbar < 0x10 || u64::from(padbar) >= mmio_len {
        return None;
    }
    let revision = (revid >> 16) as u16;
    let stride = if revision >= REVID_DEBOUNCE { 16 } else { 8 };
    Some(CommunityRegs {
        base,
        mmio_len,
        padbar,
        stride,
        revision,
    })
}

#[derive(Copy, Clone)]
struct Handler {
    handler: GpioIrqHandler,
    level: bool,
}

/// One Intel GPIO controller (all communities of one ACPI device).
pub struct IntelPinctrl {
    name: String,
    soc: &'static IntelSocDesc,
    /// Per community, `None` when its window could not be probed.
    regs: Vec<Option<CommunityRegs>>,
    handlers: IrqSafeSpinLock<BTreeMap<u16, Handler>>,
    /// Serializes read-modify-write of shared group registers.
    lock: IrqSafeSpinLock<()>,
}

impl core::fmt::Debug for IntelPinctrl {
    fn fmt(&self, f: &mut core::fmt::Formatter<'_>) -> core::fmt::Result {
        f.debug_struct("IntelPinctrl")
            .field("name", &self.name)
            .field("soc", &self.soc.name)
            .finish()
    }
}

impl IntelPinctrl {
    /// A controller over already probed community windows, one entry
    /// per [`IntelSocDesc::communities`] entry.
    pub fn new(name: String, soc: &'static IntelSocDesc, regs: Vec<Option<CommunityRegs>>) -> Self {
        Self {
            name,
            soc,
            regs,
            handlers: IrqSafeSpinLock::new(BTreeMap::new()),
            lock: IrqSafeSpinLock::new(()),
        }
    }

    pub fn soc(&self) -> &'static IntelSocDesc {
        self.soc
    }

    fn community_regs(&self, community: usize) -> Option<CommunityRegs> {
        self.regs.get(community).copied().flatten()
    }

    /// Absolute address of a 32-bit register at `off` in `community`,
    /// if the whole dword lies inside the window.
    fn reg(&self, community: usize, off: u64) -> Option<u64> {
        let r = self.community_regs(community)?;
        (off + 4 <= r.mmio_len).then(|| r.base + off)
    }

    fn padcfg(&self, pad: PadRef, which: u64) -> Option<u64> {
        let r = self.community_regs(pad.community)?;
        let off = u64::from(r.padbar) + u64::from(pad.padno) * r.stride + which * 4;
        self.reg(pad.community, off)
    }

    fn group_reg(&self, pad: PadRef, base: u16) -> Option<u64> {
        let g = self.soc.communities[pad.community].groups[pad.group];
        self.reg(pad.community, u64::from(base) + u64::from(g.reg_num) * 4)
    }

    fn ie_reg(&self, pad: PadRef) -> Option<u64> {
        self.group_reg(pad, self.soc.communities[pad.community].ie_offset)
    }

    fn is_reg(&self, pad: PadRef) -> Option<u64> {
        self.group_reg(pad, self.soc.communities[pad.community].is_offset)
    }

    /// Linux `intel_pad_owned_by_host`: no other agent (ISH, CSME, ...)
    /// owns the pad.
    fn owned_by_host(&self, pad: PadRef) -> bool {
        let c = self.soc.communities[pad.community];
        if c.padown_offset == 0 {
            return true;
        }
        let Some(r) = self.community_regs(pad.community) else {
            return false;
        };
        let padown = u64::from(c.padown_offset);
        let (off, mask) = if r.revision >= REVID_3BIT_PAD_OWN {
            (padown + u64::from(pad.padno) * 4, 0x7)
        } else {
            let g = c.groups[pad.group];
            let gpp = u64::from(pad.bit / 8);
            (
                padown + u64::from(g.padown_num) * 4 + gpp * 4,
                0xf << (u32::from(pad.bit % 8) * 4),
            )
        };
        let Some(addr) = self.reg(pad.community, off) else {
            return false;
        };
        // SAFETY: `reg` bounded the dword to the community window.
        unsafe { narf_arch::mmio::read32(addr) & mask == 0 }
    }

    /// Linux `intel_pad_acpi_mode`: the pad's interrupt goes to the
    /// ACPI GPE path, not to `GPI_IS`.
    fn acpi_mode(&self, pad: PadRef) -> bool {
        let hostown = self.soc.communities[pad.community].hostown_offset;
        if hostown == 0 {
            return false;
        }
        let Some(addr) = self.group_reg(pad, hostown) else {
            return true;
        };
        // SAFETY: `reg` bounded the dword to the community window.
        let v = unsafe { narf_arch::mmio::read32(addr) };
        v & (1 << pad.bit) == 0
    }

    fn pad(&self, gpio: u16) -> Result<PadRef, GpioError> {
        let pad = self.soc.gpio_to_pad(gpio).ok_or(GpioError::InvalidPin)?;
        if self.community_regs(pad.community).is_none() {
            return Err(GpioError::InvalidPin);
        }
        Ok(pad)
    }

    /// [`Self::pad`] for a request: the pad must also be the host's
    /// (Linux `intel_gpio_request_enable`).
    fn owned_pad(&self, gpio: u16) -> Result<PadRef, GpioError> {
        let pad = self.pad(gpio)?;
        if !self.owned_by_host(pad) {
            return Err(GpioError::Unsupported);
        }
        Ok(pad)
    }

    fn set_ie(&self, pad: PadRef, enable: bool) {
        let (Some(ie), Some(is)) = (self.ie_reg(pad), self.is_reg(pad)) else {
            return;
        };
        let _g = self.lock.lock();
        // SAFETY: both dwords bounded to the community window by `reg`.
        unsafe {
            // Clear status first to avoid a stale interrupt
            // (`intel_gpio_irq_mask_unmask`).
            narf_arch::mmio::write32(is, 1 << pad.bit);
            let v = narf_arch::mmio::read32(ie);
            let v = if enable {
                v | (1 << pad.bit)
            } else {
                v & !(1 << pad.bit)
            };
            narf_arch::mmio::write32(ie, v);
        }
    }

    /// Mask and clear every group's interrupts (Linux
    /// `intel_gpio_irq_init`), before any handler is installed.
    pub fn mask_all(&self) {
        let _g = self.lock.lock();
        for (ci, c) in self.soc.communities.iter().enumerate() {
            for g in c.groups {
                let ie = self.reg(ci, u64::from(c.ie_offset) + u64::from(g.reg_num) * 4);
                let is = self.reg(ci, u64::from(c.is_offset) + u64::from(g.reg_num) * 4);
                if let (Some(ie), Some(is)) = (ie, is) {
                    // SAFETY: both dwords bounded to the window by `reg`.
                    unsafe {
                        narf_arch::mmio::write32(ie, 0);
                        narf_arch::mmio::write32(is, u32::MAX);
                    }
                }
            }
        }
    }

    /// Interrupt dispatch for the controller's shared line (Linux
    /// `intel_gpio_irq` plus `handle_edge_irq` / `handle_level_irq`).
    pub fn dispatch_irq(&self) -> IrqStatus {
        let mut handled = IrqStatus::None;
        for (ci, c) in self.soc.communities.iter().enumerate() {
            for g in c.groups {
                let ie = self.reg(ci, u64::from(c.ie_offset) + u64::from(g.reg_num) * 4);
                let is = self.reg(ci, u64::from(c.is_offset) + u64::from(g.reg_num) * 4);
                let (Some(ie), Some(is)) = (ie, is) else {
                    continue;
                };
                // SAFETY: both dwords bounded to the window by `reg`.
                let pending = unsafe { narf_arch::mmio::read32(is) & narf_arch::mmio::read32(ie) };
                let mask = if g.size >= 32 {
                    u32::MAX
                } else {
                    (1u32 << g.size) - 1
                };
                let mut pending = pending & mask;
                while pending != 0 {
                    let bit = pending.trailing_zeros();
                    pending &= pending - 1;
                    // A pad group without GPIO numbers has no handler;
                    // an enable firmware left there is masked like an
                    // unclaimed pin so it can't hold the line.
                    let gpio = g.gpio_base.map(|b| b + bit as u16);
                    let entry = gpio.and_then(|gpio| self.handlers.lock().get(&gpio).copied());
                    {
                        let _g = self.lock.lock();
                        // SAFETY: as above.
                        unsafe {
                            if entry.is_none_or(|h| h.level) {
                                // Level (or unclaimed): mask until rearmed.
                                let v = narf_arch::mmio::read32(ie);
                                narf_arch::mmio::write32(ie, v & !(1 << bit));
                            }
                            narf_arch::mmio::write32(is, 1 << bit);
                        }
                    }
                    if let (Some(h), Some(gpio)) = (entry, gpio) {
                        (h.handler)(gpio);
                        handled = IrqStatus::Handled;
                    }
                }
            }
        }
        handled
    }
}

impl GpioController for IntelPinctrl {
    fn name(&self) -> &str {
        &self.name
    }

    fn pin_count(&self) -> u16 {
        self.soc.gpio_count()
    }

    fn read_pin(&self, gpio: u16) -> Result<bool, GpioError> {
        // Linux fails the request (and so the OpRegion read) for a pad
        // another agent owns.
        let pad = self.owned_pad(gpio)?;
        let addr = self.padcfg(pad, 0).ok_or(GpioError::InvalidPin)?;
        // SAFETY: PADCFG0 bounded to the community window by `reg`.
        let v = unsafe { narf_arch::mmio::read32(addr) };
        // Linux `intel_gpio_get`: an output reads back what it drives.
        if v & PADCFG0_GPIOTXDIS == 0 {
            Ok(v & PADCFG0_GPIOTXSTATE != 0)
        } else {
            Ok(v & PADCFG0_GPIORXSTATE != 0)
        }
    }

    fn set_pin(&self, gpio: u16, value: bool) -> Result<(), GpioError> {
        let pad = self.owned_pad(gpio)?;
        let addr = self.padcfg(pad, 0).ok_or(GpioError::InvalidPin)?;
        let _g = self.lock.lock();
        // SAFETY: PADCFG0 bounded to the community window by `reg`.
        unsafe {
            let v = narf_arch::mmio::read32(addr);
            // Linux `intel_gpio_set` only sets the TX state; it never
            // turns an input pad into a driven output.
            if v & PADCFG0_GPIOTXDIS != 0 {
                return Err(GpioError::WrongDirection);
            }
            let v = if value {
                v | PADCFG0_GPIOTXSTATE
            } else {
                v & !PADCFG0_GPIOTXSTATE
            };
            narf_arch::mmio::write32(addr, v);
        }
        Ok(())
    }

    fn register_irq(
        &self,
        gpio: u16,
        pull: GpioPull,
        irq: GpioIrqConfig,
        handler: GpioIrqHandler,
    ) -> Result<(), GpioError> {
        let pad = self.owned_pad(gpio)?;
        if let Some(existing) = self.handlers.lock().get(&gpio) {
            return if core::ptr::fn_addr_eq(existing.handler, handler) {
                Ok(())
            } else {
                Err(GpioError::AlreadyRegistered)
            };
        }
        if self.acpi_mode(pad) {
            let _ = writeln!(
                narf_console::Writer,
                "  intel-pinctrl: {} GPIO {gpio} is in ACPI mode and can't interrupt",
                self.name
            );
            return Err(GpioError::Unsupported);
        }
        let cfg0 = self.padcfg(pad, 0).ok_or(GpioError::InvalidPin)?;
        let cfg1 = self.padcfg(pad, 1).ok_or(GpioError::InvalidPin)?;
        {
            let _g = self.lock.lock();
            // SAFETY: PADCFG0/1 bounded to the community window by `reg`.
            unsafe {
                let old = narf_arch::mmio::read32(cfg0);
                let new = padcfg0_for_irq(old, irq).ok_or(GpioError::Unsupported)?;
                narf_arch::mmio::write32(cfg0, new);
                let term = match pull {
                    GpioPull::Up => Some(PADCFG1_TERM_UP_20K),
                    GpioPull::Down => Some(PADCFG1_TERM_DOWN_20K),
                    GpioPull::None => Some(0),
                    GpioPull::Default => None,
                };
                if let Some(term) = term {
                    let v = narf_arch::mmio::read32(cfg1);
                    narf_arch::mmio::write32(cfg1, (v & !PADCFG1_TERM_MASK) | term);
                }
            }
        }
        self.handlers.lock().insert(
            gpio,
            Handler {
                handler,
                level: irq.level_triggered,
            },
        );
        self.set_ie(pad, true);
        Ok(())
    }

    fn rearm_irq(&self, gpio: u16) -> Result<(), GpioError> {
        let pad = self.pad(gpio)?;
        let Some(h) = self.handlers.lock().get(&gpio).copied() else {
            return Err(GpioError::InvalidPin);
        };
        // Edge pins are never masked on dispatch; re-enabling would
        // clear a latched edge that hasn't been dispatched yet.
        if h.level {
            self.set_ie(pad, true);
        }
        Ok(())
    }

    fn irq_vector(&self) -> Option<u8> {
        let me = self as *const IntelPinctrl;
        SLOTS.iter().find_map(|slot| {
            let ctrl = slot.ctrl.load(Ordering::Acquire);
            (!ctrl.is_null() && core::ptr::eq(ctrl, me))
                .then(|| slot.vector.load(Ordering::Acquire))
        })
    }

    fn unregister_irq(&self, gpio: u16) {
        if let Ok(pad) = self.pad(gpio) {
            self.set_ie(pad, false);
        }
        self.handlers.lock().remove(&gpio);
    }
}

// ── Probe ──────────────────────────────────────────────────────────

/// Most Intel GPIO devices with a routed interrupt line.
const MAX_ROUTED: usize = 4;

/// A routed controller, found without a lock so the interrupt path
/// never waits on task context. (`dispatch_irq` itself takes the
/// controller's IRQ-safe register lock briefly, as Linux's raw spinlock,
/// and calls consumer handlers with no lock held.)
struct RoutedSlot {
    /// Leaked `Arc<IntelPinctrl>` (`Arc::into_raw`), null = free.
    ctrl: AtomicPtr<IntelPinctrl>,
    /// Vector the slot answers on; 0 when the slot is free (slots are
    /// only filled on x86_64, where allocated vectors start at 48).
    vector: AtomicU8,
    /// Only read when routing (x86_64) to refuse a second device on the
    /// same GSI.
    #[cfg_attr(not(target_arch = "x86_64"), allow(dead_code))]
    gsi: AtomicU32,
}

static SLOTS: [RoutedSlot; MAX_ROUTED] = [const {
    RoutedSlot {
        ctrl: AtomicPtr::new(core::ptr::null_mut()),
        vector: AtomicU8::new(0),
        gsi: AtomicU32::new(0),
    }
}; MAX_ROUTED];

/// Probe the Intel GPIO device at `path` with the SoC table `soc`:
/// map each community from its `_CRS` memory resource, register one
/// controller under the ACPI path and route its interrupt. Returns 1
/// when a controller was registered.
pub fn probe(hid: &str, path: &str, soc: &'static IntelSocDesc) -> usize {
    // Present or functional (Linux `acpi_device_is_present`).
    if narf_aml::device_status(path).is_ok_and(|sta| sta & 0b1001 == 0) {
        return 0;
    }
    let Some(res) = crate::intel_pch::decode_ctrl_crs(path) else {
        let _ = writeln!(
            narf_console::Writer,
            "  intel-pinctrl: {path} ({hid}): _CRS missing or empty"
        );
        return 0;
    };
    // Linux numbers the device's memory resources (`barno`) without
    // the empty ones.
    let windows: Vec<_> = res.communities.iter().filter(|w| w.mmio_len > 0).collect();
    let mut regs = Vec::with_capacity(soc.communities.len());
    // Given back when no controller comes of it.
    let mut claims = Vec::with_capacity(soc.communities.len());
    for c in soc.communities {
        let Some(w) = windows.get(usize::from(c.barno)) else {
            regs.push(None);
            continue;
        };
        // SAFETY: firmware-declared MMIO for this GPIO community from the
        // device's `_CRS`, owned by this serialized probe. Device mappings
        // persist for the controller's lifetime.
        let claim = match unsafe { narf_bus::claim_mmio(w.mmio_base, w.mmio_len, path) } {
            Ok(claim) => claim,
            Err(error) => {
                let _ = writeln!(
                    narf_console::Writer,
                    "  intel-pinctrl: {path} community {} mapping failed: {error:?}",
                    c.barno
                );
                regs.push(None);
                continue;
            }
        };
        // SAFETY: the claim covers `mmio_len` bytes of device memory.
        regs.push(unsafe { probe_regs(claim.region().virt, w.mmio_len) });
        claims.push(claim);
    }
    let live = regs.iter().filter(|r| r.is_some()).count();
    if live == 0 {
        let _ = writeln!(
            narf_console::Writer,
            "  intel-pinctrl: {path} ({hid}): no community answered"
        );
        return 0;
    }
    let ctrl = Arc::new(IntelPinctrl::new(String::from(path), soc, regs));
    let registered: Arc<dyn GpioController> = ctrl.clone();
    let kept = crate::registry::register_unique(registered.clone());
    if !Arc::ptr_eq(&kept, &registered) {
        let _ = writeln!(
            narf_console::Writer,
            "  intel-pinctrl: {path}: a GPIO controller is already registered under this name"
        );
        return 0;
    }
    for claim in claims {
        claim.keep();
    }
    ctrl.mask_all();
    let _ = writeln!(
        narf_console::Writer,
        "  intel-pinctrl: {path} ({hid}, {}): {live}/{} communities, {} GPIOs",
        soc.name,
        soc.communities.len(),
        soc.gpio_count()
    );
    if let Some(gsi) = res.gsi {
        route_gsi(path, gsi, res.irq_flags, ctrl);
    }
    1
}

/// IOAPIC flags from an ACPI Extended Interrupt descriptor's flags
/// byte: bit 1 = edge-triggered, bit 2 = active-low (ACPICA `rsirq.c`).
#[cfg(target_arch = "x86_64")]
pub(crate) fn ioapic_flags(acpi_flags: u8) -> u32 {
    let polarity = if acpi_flags & (1 << 2) != 0 {
        narf_acpi::ioapic::POLARITY_LOW
    } else {
        narf_acpi::ioapic::POLARITY_HIGH
    };
    let trigger = if acpi_flags & (1 << 1) != 0 {
        narf_acpi::ioapic::TRIGGER_EDGE
    } else {
        narf_acpi::ioapic::TRIGGER_LEVEL
    };
    polarity | trigger
}

#[cfg(target_arch = "x86_64")]
fn route_gsi(path: &str, gsi: u32, flags: u8, ctrl: Arc<IntelPinctrl>) {
    // One IOAPIC entry per GSI: a second device on the same line would
    // take the first one's entry over.
    if SLOTS
        .iter()
        .any(|s| !s.ctrl.load(Ordering::Acquire).is_null() && s.gsi.load(Ordering::Acquire) == gsi)
    {
        let _ = writeln!(
            narf_console::Writer,
            "  intel-pinctrl: {path}: GSI {gsi} already routed to another GPIO device"
        );
        return;
    }
    let Ok(vector) = narf_interrupts::vector::alloc() else {
        let _ = writeln!(
            narf_console::Writer,
            "  intel-pinctrl: {path}: no interrupt vector free"
        );
        return;
    };
    let raw = Arc::into_raw(ctrl).cast_mut();
    let Some(slot) = SLOTS.iter().find(|s| {
        s.ctrl
            .compare_exchange(
                core::ptr::null_mut(),
                raw,
                Ordering::AcqRel,
                Ordering::Acquire,
            )
            .is_ok()
    }) else {
        let _ = narf_interrupts::vector::free(vector);
        // SAFETY: `raw` came from `Arc::into_raw` above and no slot took it.
        drop(unsafe { Arc::from_raw(raw) });
        let _ = writeln!(
            narf_console::Writer,
            "  intel-pinctrl: {path}: more than {MAX_ROUTED} routed controllers"
        );
        return;
    };
    // A free slot's vector is 0, below every allocatable vector, so
    // nothing matches this slot until its vector is stored here.
    slot.vector.store(vector, Ordering::Release);
    slot.gsi.store(gsi, Ordering::Release);
    let action = narf_interrupts::IrqAction {
        name: "intel-pinctrl",
        cookie: u64::from(vector),
        handler: on_vector,
        domain: narf_lib::id::DomainId::DRIVER_3,
    };
    action.install(vector);
    // SAFETY: `vector` is freshly allocated and its handler installed
    // above, before the GSI is routed and unmasked.
    let routed =
        unsafe { narf_acpi::ioapic::route_gsi_to_vector(gsi, vector, 0, ioapic_flags(flags)) };
    if !routed {
        slot.vector.store(0, Ordering::Release);
        slot.ctrl.store(core::ptr::null_mut(), Ordering::Release);
        action.remove(vector);
        let _ = narf_interrupts::vector::free(vector);
        // SAFETY: `raw` came from `Arc::into_raw` above and was taken
        // back out of the slot, which the handler no longer reaches.
        drop(unsafe { Arc::from_raw(raw) });
        let _ = writeln!(
            narf_console::Writer,
            "  intel-pinctrl: {path}: GSI {gsi} routing failed"
        );
    }
}

#[cfg(not(target_arch = "x86_64"))]
fn route_gsi(_path: &str, _gsi: u32, _flags: u8, _ctrl: Arc<IntelPinctrl>) {}

#[cfg_attr(not(target_arch = "x86_64"), allow(dead_code))]
fn on_vector(cookie: u64) -> IrqStatus {
    // IRQ context: no allocation; slots are found without a lock.
    let mut handled = IrqStatus::None;
    for slot in &SLOTS {
        let ctrl = slot.ctrl.load(Ordering::Acquire);
        if ctrl.is_null() || u64::from(slot.vector.load(Ordering::Acquire)) != cookie {
            continue;
        }
        // SAFETY: a non-null slot holds a leaked `Arc`. The only path that
        // releases it (a failed route) does so after clearing the slot, and
        // the controller registry keeps its own strong reference for the
        // kernel's lifetime, so the pointee outlives any racing reader.
        if unsafe { &*ctrl }.dispatch_irq() == IrqStatus::Handled {
            handled = IrqStatus::Handled;
        }
    }
    handled
}

#[cfg(any(test, feature = "kernel-test"))]
#[path = "intel_pinctrl_tests.rs"]
mod tests;
