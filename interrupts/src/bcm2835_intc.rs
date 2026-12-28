// SPDX-License-Identifier: GPL-2.0-or-later
// SPDX-FileCopyrightText: NARF contributors
// Linux sources for portions of this file:
// - drivers/irqchip/irq-bcm2835.c (GPL-2.0+)
//   Derived work from Linux: https://github.com/torvalds/linux/blob/master/drivers/irqchip/irq-bcm2835.c
//   Original authors: Broadcom, Simon Arlott, Chris Boot, Stephen Warren
// - Documentation/devicetree/bindings/interrupt-controller/brcm,bcm2835-armctrl-ic.yaml (GPL-2.0)
//   Node shapes and bank/source numbering.
// Modified for NARF. Attribution updated 2026-12-13.

//! BCM2835/BCM2836 ARMCTRL legacy interrupt controller
//! (`brcm,bcm2835-armctrl-ic` / `brcm,bcm2836-armctrl-ic`, Pi
//! tracker #3565): the two-cell cascaded controller #3664 refused
//! (the Arasan SDHCI host's `<2 30>`).
//!
//! Linux `irq-bcm2835.c` model: 3 banks (8 + 32 + 32 sources),
//! `hwirq = bank << 5 | irq`, per-bank pending/enable/disable
//! register triples, and the shortcut quirks — some bank 1/2
//! sources appear as bits 10..20 of the bank-0 pending register
//! instead of setting their bank pending bit, and the bank 1/2
//! summary bits (8/9) cannot be masked. Mask/unmask writes the
//! source's bit to its own bank's disable/enable register
//! (`armctrl_mask_irq`/`armctrl_unmask_irq`).
//!
//! Cascade: when the DT node describes a parent interrupt that
//! resolves to a GIC SPI (the BCM2836 second-level shape), probe
//! binds it unmasked with a chained demux handler. When it does
//! not — the BCM2711 DT shape, where the legacy block has no
//! parent interrupt described and sources are dual-wired to the
//! GIC individually — children can still be requested (masked,
//! `IRQF_NO_AUTOEN` style) and demuxed via [`handle_pending`],
//! but no parent line is unmasked and none is invented. That
//! parent wiring on Pi 4 hardware is unresolved; see #3565.
//!
//! Probe is lazy, on first [`request_child`], so no initcall
//! ordering is needed beyond the GIC preceding device probes.

extern crate alloc;

use narf_firmware_fdt as fdt;

/// Compatibles this driver claims (`IRQCHIP_DECLARE` rows).
pub const DT_COMPATIBLE: [&str; 2] = ["brcm,bcm2835-armctrl-ic", "brcm,bcm2836-armctrl-ic"];

const NR_BANKS: usize = 3;
const IRQS_PER_BANK: u32 = 32;
const NR_IRQS_BANK0: u32 = 8;
const BANK_IRQS: [u32; NR_BANKS] = [8, 32, 32];
/// `reg_pending` / `reg_enable` / `reg_disable` (bank order).
const REG_PENDING: [u64; NR_BANKS] = [0x00, 0x04, 0x08];
const REG_ENABLE: [u64; NR_BANKS] = [0x18, 0x10, 0x14];
const REG_DISABLE: [u64; NR_BANKS] = [0x24, 0x1c, 0x20];
const BANK0_HWIRQ_MASK: u32 = 0xff;
const SHORTCUT1_MASK: u32 = 0x0000_7c00;
const SHORTCUT2_MASK: u32 = 0x001f_8000;
const SHORTCUT_SHIFT: u32 = 10;
const BANK1_HWIRQ: u32 = 1 << 8;
const BANK2_HWIRQ: u32 = 1 << 9;
const BANK0_VALID_MASK: u32 =
    BANK0_HWIRQ_MASK | BANK1_HWIRQ | BANK2_HWIRQ | SHORTCUT1_MASK | SHORTCUT2_MASK;
/// Shortcut sources in bank-0 pending bit order: bank 1 first.
const SHORTCUTS: [u32; 11] = [7, 9, 10, 18, 19, 21, 22, 23, 24, 25, 30];

/// Register block access; fixtures substitute a recording model.
pub trait Regs {
    fn read32(&mut self, offset: u64) -> u32;
    fn write32(&mut self, offset: u64, value: u32);
}

/// Live MMIO register block at a mapped VA.
#[derive(Debug)]
pub struct MmioRegs {
    pub va: u64,
}

impl Regs for MmioRegs {
    fn read32(&mut self, offset: u64) -> u32 {
        // SAFETY: `va` is the ioremap of the DT-described register
        // block; offsets are the documented register offsets.
        unsafe { narf_arch::mmio::read32(self.va + offset) }
    }
    fn write32(&mut self, offset: u64, value: u32) {
        // SAFETY: same register block.
        unsafe { narf_arch::mmio::write32(self.va + offset, value) }
    }
}

/// `armctrl_xlate`: two-cell specifier `<bank irq>` to hwirq,
/// with Linux's range checks.
pub fn xlate(bank: u32, irq: u32) -> Option<u32> {
    if bank as usize >= NR_BANKS || irq >= IRQS_PER_BANK {
        return None;
    }
    if bank == 0 && irq >= NR_IRQS_BANK0 {
        return None;
    }
    Some((bank << 5) | irq)
}

fn bank_of(hwirq: u32) -> Option<usize> {
    let bank = (hwirq >> 5) as usize;
    (bank < NR_BANKS && (hwirq & 0x1f) < BANK_IRQS[bank]).then_some(bank)
}

/// `armctrl_mask_irq`.
pub fn mask<R: Regs>(regs: &mut R, hwirq: u32) {
    if let Some(bank) = bank_of(hwirq) {
        regs.write32(REG_DISABLE[bank], 1u32 << (hwirq & 0x1f));
    }
}

/// `armctrl_unmask_irq`.
pub fn unmask<R: Regs>(regs: &mut R, hwirq: u32) {
    if let Some(bank) = bank_of(hwirq) {
        regs.write32(REG_ENABLE[bank], 1u32 << (hwirq & 0x1f));
    }
}

fn translate_shortcut(bank: u32, stat: u32) -> u32 {
    let index = (stat >> SHORTCUT_SHIFT).trailing_zeros() as usize;
    (bank << 5) | SHORTCUTS[index]
}

/// `get_next_armctrl_hwirq`: highest-priority pending hwirq —
/// bank 0, then bank-1 shortcuts, bank-2 shortcuts, then the
/// bank 1 and bank 2 pending registers.
pub fn next_pending<R: Regs>(regs: &mut R) -> Option<u32> {
    let stat = regs.read32(REG_PENDING[0]) & BANK0_VALID_MASK;
    if stat == 0 {
        None
    } else if stat & BANK0_HWIRQ_MASK != 0 {
        Some((stat & BANK0_HWIRQ_MASK).trailing_zeros())
    } else if stat & SHORTCUT1_MASK != 0 {
        Some(translate_shortcut(1, stat & SHORTCUT1_MASK))
    } else if stat & SHORTCUT2_MASK != 0 {
        Some(translate_shortcut(2, stat & SHORTCUT2_MASK))
    } else if stat & BANK1_HWIRQ != 0 {
        let bank = regs.read32(REG_PENDING[1]);
        (bank != 0).then(|| (1 << 5) | bank.trailing_zeros())
    } else if stat & BANK2_HWIRQ != 0 {
        let bank = regs.read32(REG_PENDING[2]);
        (bank != 0).then(|| (2 << 5) | bank.trailing_zeros())
    } else {
        None
    }
}

/// Every pending hwirq in one snapshot (bank 0, shortcuts, then
/// bank 1/2 pending bits), deduplicated. The demux dispatches
/// this set once per parent delivery; a still-asserted level
/// source re-fires the parent.
pub fn pending_hwirqs<R: Regs>(regs: &mut R) -> ([u32; 72], usize) {
    let mut out = [0u32; 72];
    let mut n = 0usize;
    let push = |hwirq: u32, out: &mut [u32; 72], n: &mut usize| {
        if !out[..*n].contains(&hwirq) && *n < out.len() {
            out[*n] = hwirq;
            *n += 1;
        }
    };
    let stat = regs.read32(REG_PENDING[0]) & BANK0_VALID_MASK;
    for irq in 0..NR_IRQS_BANK0 {
        if stat & (1 << irq) != 0 {
            push(irq, &mut out, &mut n);
        }
    }
    for (i, &irq) in SHORTCUTS.iter().enumerate() {
        if stat & (1u32 << (SHORTCUT_SHIFT + i as u32)) != 0 {
            let bank = if i < 5 { 1 } else { 2 };
            push((bank << 5) | irq, &mut out, &mut n);
        }
    }
    for (bank, &pending_reg) in REG_PENDING.iter().enumerate().skip(1) {
        let summary = if bank == 1 { BANK1_HWIRQ } else { BANK2_HWIRQ };
        if stat & summary == 0 {
            continue;
        }
        let pending = regs.read32(pending_reg);
        for irq in 0..IRQS_PER_BANK {
            if pending & (1 << irq) != 0 {
                push(((bank as u32) << 5) | irq, &mut out, &mut n);
            }
        }
    }
    (out, n)
}

#[derive(Debug)]
struct Child {
    hwirq: u32,
    vector: u8,
}

#[derive(Debug)]
struct State {
    va: u64,
    /// Arena-backed: child lines are requested from driver
    /// probe (possibly in a domain) and walked by the chained
    /// handler in FRAME; the buffer must not key to the probe.
    children: narf_lib::tcb_arena::TcbVec<Child>,
    /// Bound parent GIC line, when the DT describes one.
    parent: Option<crate::shared_intx::SharedLine>,
}

static STATE: narf_lib::sync::IrqSafeSpinLock<Option<State>> =
    narf_lib::sync::IrqSafeSpinLock::new(None);

/// A requested child line. Keep it for the binding's lifetime.
#[derive(Debug)]
pub struct ChildLine {
    hwirq: u32,
    vector: u8,
}

impl ChildLine {
    pub fn hwirq(&self) -> u32 {
        self.hwirq
    }
    pub fn vector(&self) -> u8 {
        self.vector
    }
    /// `enable_irq`: unmask at the ARMCTRL bank register.
    pub fn enable(&self) {
        if let Some(state) = STATE.lock().as_ref() {
            unmask(&mut MmioRegs { va: state.va }, self.hwirq);
        }
    }
    /// `disable_irq`: mask at the ARMCTRL bank register.
    pub fn disable(&self) {
        if let Some(state) = STATE.lock().as_ref() {
            mask(&mut MmioRegs { va: state.va }, self.hwirq);
        }
    }
}

/// Chained demux (`bcm2836_chained_handle_irq`): dispatch every
/// pending child with a handler; mask pending sources nobody
/// requested so they cannot storm the parent line.
pub fn handle_pending() -> crate::dispatch::IrqStatus {
    let mut vectors = [None; 72];
    let mut any = false;
    {
        let guard = STATE.lock();
        let Some(state) = guard.as_ref() else {
            return crate::dispatch::IrqStatus::None;
        };
        let mut regs = MmioRegs { va: state.va };
        let (pending, n) = pending_hwirqs(&mut regs);
        for (slot, &hwirq) in vectors.iter_mut().zip(&pending[..n]) {
            any = true;
            match state.children.iter().find(|c| c.hwirq == hwirq) {
                Some(child) => *slot = Some(child.vector),
                None => mask(&mut regs, hwirq),
            }
        }
    }
    for vector in vectors.into_iter().flatten() {
        crate::dispatch::on_irq(vector);
    }
    if any {
        crate::dispatch::IrqStatus::Handled
    } else {
        crate::dispatch::IrqStatus::None
    }
}

/// Demultiplexing touches only this module's state; each child's handler
/// runs in its own declared domain.
const CHAINED_ACTION: crate::dispatch::IrqAction = crate::dispatch::IrqAction {
    name: "bcm2835-armctrl-ic",
    cookie: 0,
    handler: chained_irq,
    domain: narf_lib::id::DomainId::FRAME,
};

fn chained_irq(_cookie: u64) -> crate::dispatch::IrqStatus {
    handle_pending()
}

/// Find and probe the ARMCTRL node in `blob` once: ioremap its
/// registers and, when its own interrupt resolves to a GIC SPI,
/// bind that parent line unmasked with the chained handler.
/// Returns whether a controller is live afterwards.
fn probe_dt(blob: &'static [u8]) -> bool {
    if STATE.lock().is_some() {
        return true;
    }
    let mut found: Option<(alloc::string::String, u64, u64)> = None;
    fdt::walk_with_translation(blob, |node_path, props, cells, translator| {
        if found.is_some() || fdt::node_status(props) != fdt::Status::Okay {
            return;
        }
        let mut ours = false;
        let mut reg = None;
        let mut interrupt_cells = None;
        for (name, value) in props {
            match name {
                "compatible" => {
                    ours = DT_COMPATIBLE
                        .iter()
                        .any(|c| fdt::compatible_matches(value, c));
                }
                "reg" => reg = translator.translate_reg(cells, value, 0),
                "#interrupt-cells" if value.len() >= 4 => {
                    interrupt_cells =
                        Some(u32::from_be_bytes([value[0], value[1], value[2], value[3]]));
                }
                _ => {}
            }
        }
        if !ours || interrupt_cells != Some(2) {
            return;
        }
        let Some((reg, size)) = reg.filter(|(_, size)| *size >= REG_DISABLE[0] + 4) else {
            return;
        };
        let mut full = alloc::string::String::new();
        for i in 0..node_path.depth() as usize {
            full.push('/');
            full.push_str(node_path.segment(i).unwrap_or(""));
        }
        found = Some((full, reg, size));
    });
    let Some((path, reg, size)) = found else {
        return false;
    };
    // SAFETY: the DT node is this driver's claim (probe is
    // once-only under STATE) and `reg` is its register window.
    let Ok(mapping) = (unsafe {
        narf_memory::ioremap::ioremap(reg, size, narf_memory::ioremap::MmioAttrs::Device)
    }) else {
        return false;
    };
    narf_memory::iomem::note_fixed(reg, size, &path);
    let mut state = State {
        va: mapping.va(),
        children: narf_lib::tcb_arena::TcbVec::new(),
        parent: None,
    };
    // Parent cascade, only when the DT describes it (see module
    // docs).
    if let Some((intid, level)) = crate::of_irq::resolve_gic_spi_by_path(blob, &path, 0) {
        // SAFETY: GIC init precedes device probes; the chained
        // handler demuxes through STATE, installed below before the
        // line can be unmasked by request_irq.
        let parent = unsafe {
            crate::shared_intx::SharedLine::get_spi(
                intid,
                crate::shared_intx::Trigger {
                    level,
                    active_low: false,
                },
            )
        };
        if let Ok(line) = parent {
            *STATE.lock() = Some(State {
                va: state.va,
                children: narf_lib::tcb_arena::TcbVec::new(),
                parent: None,
            });
            if line.request_irq(CHAINED_ACTION).is_ok() {
                state.parent = Some(line);
            }
        }
    }
    let mut guard = STATE.lock();
    if guard.is_none() {
        *guard = Some(state);
    } else if let Some(existing) = guard.as_mut() {
        if existing.parent.is_none() {
            existing.parent = state.parent.take();
        }
    }
    true
}

/// Request interrupt `index` of the DT node at `path` through the
/// ARMCTRL cascade: resolve its two-cell specifier, probe the
/// controller, reserve a dispatch vector and install `action`;
/// unmask the child unless `no_autoen` (Linux
/// `IRQF_NO_AUTOEN`). One handler per hwirq (the Linux chip is
/// not shared); a second request refuses.
///
/// # Safety
/// The GIC is initialized (parent cascade), and
/// the action's cookie stays valid while the returned line lives;
/// with `no_autoen == false` the handler quiesces its device
/// before returning `Handled`.
pub unsafe fn request_child(
    blob: &'static [u8],
    path: &str,
    index: usize,
    action: crate::dispatch::IrqAction,
    no_autoen: bool,
) -> Result<ChildLine, crate::of_irq::RequestError> {
    use crate::of_irq::RequestError;
    let hwirq =
        crate::of_irq::resolve_armctrl_by_path(blob, path, index).ok_or(RequestError::NoIrq)?;
    if !probe_dt(blob) {
        return Err(RequestError::NoIrq);
    }
    let vector = crate::vector::alloc()
        .map_err(|_| RequestError::Line(crate::shared_intx::Error::NoVector))?;
    {
        let mut guard = STATE.lock();
        let state = guard.as_mut().ok_or(RequestError::NoIrq)?;
        if state.children.iter().any(|c| c.hwirq == hwirq) {
            let _ = crate::vector::free(vector);
            return Err(RequestError::Line(crate::shared_intx::Error::Busy));
        }
        // Mask first: a source left enabled by firmware must not
        // fire into a half-installed binding.
        mask(&mut MmioRegs { va: state.va }, hwirq);
        state.children.push(Child { hwirq, vector });
    }
    action.install(vector);
    let line = ChildLine { hwirq, vector };
    if !no_autoen {
        line.enable();
    }
    Ok(line)
}

#[path = "bcm2835_intc_tests.rs"]
mod tests;
