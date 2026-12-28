// SPDX-License-Identifier: GPL-2.0-or-later
// SPDX-FileCopyrightText: NARF contributors
// Linux sources for portions of this file:
// - drivers/irqchip/irq-bcm2835-aux.c (GPL-2.0)
//   The nested AUX interrupt controller: `AUX_IRQ`
//   status bits demultiplexed to the mini-UART, SPI1
//   and SPI2 child lines, one-cell specifiers, and
//   dummy hardware mask/unmask (the block has no mask
//   register; masking lives in each peripheral).
// - include/dt-bindings/interrupt-controller/
//   bcm2835-aux-intc.h (GPL-2.0)
//   Child numbering 0/1/2 below.
// - Documentation/devicetree/bindings/
//   interrupt-controller/brcm,bcm2835-aux-intc.yaml
//   (GPL-2.0-only OR BSD-2-Clause) and
//   arch/arm/boot/dts/broadcom/bcm283x.dtsi /
//   bcm2711.dtsi (GPL-2.0): the dedicated
//   `aux-intc@7e215000` node beside the aux clock
//   node, `#interrupt-cells = <1>`.
// Modified for NARF. Attribution updated 2026-12-16.

//! BCM2835/BCM2711 AUX interrupt controller
//! (`brcm,bcm2835-aux-intc`, Pi tracker #3565): the
//! mini-UART, SPI1 and SPI2 share one parent interrupt
//! and report through the `AUX_IRQ` status register
//! (bit 0/1/2). Linux hangs a nested controller off
//! that register so the three consumers get separate
//! lines instead of sharing one; this is that
//! controller, following the ARMCTRL cascade
//! ([`crate::bcm2835_intc`]) shape: lazy probe on
//! first [`request_child`], one handler per child,
//! chained demux dispatching every pending enabled
//! child once per parent delivery.
//!
//! Parent cascade: whichever controller the DT
//! describes for the aux-intc node — a GIC SPI on
//! BCM2711, an ARMCTRL child on BCM283x — bound
//! unmasked with the chained handler. When neither
//! resolves, children can still be requested and
//! demuxed via [`handle_pending`], but no parent line
//! is unmasked and none is invented.
//!
//! Masking: the hardware has no mask register (Linux
//! `irq-bcm2835-aux.c` mask/unmask are dummies; each
//! peripheral masks its own source, e.g. the
//! mini-UART's IER). [`ChildLine::enable`]/`disable`
//! therefore toggle a software enable mask the demux
//! honours — the model Linux's original
//! `clk-bcm2835-aux` auxirq used — so a disabled or
//! unrequested child is never dispatched. A source
//! left asserting by firmware still holds the level
//! parent asserted until its peripheral is quiesced;
//! that is the device driver's job, as on Linux.
//!
//! First consumer: the mini-UART's interrupt-driven
//! RX. AUX SPI1/SPI2 stay polled until their slice
//! binds children 1/2. Hardware validation is owed
//! (no Pi on this lane); validation is fixture-only.

extern crate alloc;

use narf_firmware_fdt as fdt;

/// Compatible this driver claims (`IRQCHIP_DECLARE`).
pub const DT_COMPATIBLE: &str = "brcm,bcm2835-aux-intc";
/// `BCM2835_AUX_IRQ_UART`.
pub const IRQ_UART: u32 = 0;
/// `BCM2835_AUX_IRQ_SPI1`.
pub const IRQ_SPI1: u32 = 1;
/// `BCM2835_AUX_IRQ_SPI2`.
pub const IRQ_SPI2: u32 = 2;
/// Child lines in the block.
pub const NR_IRQS: u32 = 3;
/// `AUX_IRQ` offset in the aux-intc `reg` window.
const REG_IRQ: u64 = 0x00;
/// Status bits that name a child.
const ALL_MASK: u32 = 0b111;

/// Register block access; fixtures substitute a model.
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
        // SAFETY: `va` is the ioremap of the DT-described
        // register block; offsets are the documented
        // register offsets.
        unsafe { narf_arch::mmio::read32(self.va + offset) }
    }
    fn write32(&mut self, offset: u64, value: u32) {
        // SAFETY: same register block.
        unsafe { narf_arch::mmio::write32(self.va + offset, value) }
    }
}

/// `bcm2835_aux_irq_xlate`: one-cell specifier to
/// hwirq, with Linux's range check.
pub fn xlate(cell: u32) -> Option<u32> {
    (cell < NR_IRQS).then_some(cell)
}

/// Pending child hwirqs in an `AUX_IRQ` status word,
/// in child order; unknown bits are ignored, as
/// Linux's `ALL_MASK` return check ignores them.
pub fn pending_hwirqs(status: u32) -> ([u32; 3], usize) {
    let mut out = [0u32; 3];
    let mut n = 0usize;
    for hwirq in 0..NR_IRQS {
        if status & (1 << hwirq) != 0 {
            out[n] = hwirq;
            n += 1;
        }
    }
    (out, n)
}

/// Read `AUX_IRQ` and decode it ([`pending_hwirqs`]).
pub fn pending<R: Regs>(regs: &mut R) -> ([u32; 3], usize) {
    pending_hwirqs(regs.read32(REG_IRQ) & ALL_MASK)
}

#[derive(Debug)]
struct Child {
    hwirq: u32,
    vector: u8,
    enabled: bool,
}

/// Bound parent line, in whichever cascade the DT
/// described (module docs). The payload is retained,
/// never read after binding: dropping the line would
/// unregister the chained handler (`SharedLine`'s
/// `Drop`) / release the ARMCTRL child, so `State`
/// holds it for the controller's lifetime.
#[derive(Debug)]
#[allow(dead_code)]
enum Parent {
    Gic(crate::shared_intx::SharedLine),
    Armctrl(crate::bcm2835_intc::ChildLine),
}

#[derive(Debug)]
struct State {
    va: u64,
    /// Arena-backed: child lines are requested from driver
    /// probe (possibly in a domain) and walked by the chained
    /// handler in FRAME; the buffer must not key to the probe.
    children: narf_lib::tcb_arena::TcbVec<Child>,
    parent: Option<Parent>,
}

static STATE: narf_lib::sync::IrqSafeSpinLock<Option<State>> =
    narf_lib::sync::IrqSafeSpinLock::new(None);

/// A requested child line. Keep it for the binding's
/// lifetime.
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
    /// `enable_irq`: set the software enable mask
    /// (module docs; no hardware mask exists). Arm
    /// the peripheral's own source first.
    pub fn enable(&self) {
        self.set_enabled(true);
    }
    /// `disable_irq`: clear the software enable mask.
    /// The peripheral must also mask its own source,
    /// or the level parent stays asserted.
    pub fn disable(&self) {
        self.set_enabled(false);
    }
    fn set_enabled(&self, enabled: bool) {
        if let Some(state) = STATE.lock().as_mut() {
            if let Some(child) = state.children.iter_mut().find(|c| c.hwirq == self.hwirq) {
                child.enabled = enabled;
            }
        }
    }
}

/// Chained demux (`bcm2835_aux_irq_handler`): dispatch
/// every pending child that is requested and enabled;
/// `Handled` when any child bit was pending, `None`
/// for a spurious parent delivery with no AUX source.
pub fn handle_pending() -> crate::dispatch::IrqStatus {
    let mut vectors = [None; 3];
    let mut any = false;
    {
        let guard = STATE.lock();
        let Some(state) = guard.as_ref() else {
            return crate::dispatch::IrqStatus::None;
        };
        let (pending, n) = pending(&mut MmioRegs { va: state.va });
        for (slot, &hwirq) in vectors.iter_mut().zip(&pending[..n]) {
            any = true;
            if let Some(child) = state
                .children
                .iter()
                .find(|c| c.hwirq == hwirq && c.enabled)
            {
                *slot = Some(child.vector);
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

fn chained_irq(_cookie: u64) -> crate::dispatch::IrqStatus {
    handle_pending()
}

/// Find and probe the aux-intc node in `blob` once:
/// ioremap `AUX_IRQ`, install state, then bind the
/// parent cascade the DT describes (module docs).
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
                    ours = fdt::compatible_matches(value, DT_COMPATIBLE);
                }
                "reg" => reg = translator.translate_reg(cells, value, 0),
                "#interrupt-cells" if value.len() >= 4 => {
                    interrupt_cells =
                        Some(u32::from_be_bytes([value[0], value[1], value[2], value[3]]));
                }
                _ => {}
            }
        }
        if !ours || interrupt_cells != Some(1) {
            return;
        }
        let Some((reg, size)) = reg.filter(|(_, size)| *size >= REG_IRQ + 4) else {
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
    // SAFETY: the DT node is this driver's claim (probe
    // is once-only under STATE) and `reg` is its
    // register window. The aux clock node maps the
    // same window for `AUX_ENABLES`; this mapping only
    // reads `AUX_IRQ`, so the overlap is read-only.
    let Ok(mapping) = (unsafe {
        narf_memory::ioremap::ioremap(reg, size, narf_memory::ioremap::MmioAttrs::Device)
    }) else {
        return false;
    };
    {
        let mut guard = STATE.lock();
        if guard.is_some() {
            return true;
        }
        *guard = Some(State {
            va: mapping.va(),
            children: narf_lib::tcb_arena::TcbVec::new(),
            parent: None,
        });
    }
    // Parent cascade, installed after STATE so a parent
    // delivery demuxes through live state. GIC first
    // (BCM2711), then ARMCTRL (BCM283x); a tree
    // describing neither leaves the parent unbound.
    let parent =
        if let Some((intid, level)) = crate::of_irq::resolve_gic_spi_by_path(blob, &path, 0) {
            // SAFETY: GIC init precedes device probes; the
            // chained handler demuxes through STATE,
            // installed above before the line can unmask.
            let line = unsafe {
                crate::shared_intx::SharedLine::get_spi(
                    intid,
                    crate::shared_intx::Trigger {
                        level,
                        active_low: false,
                    },
                )
            };
            match line {
                Ok(line) if line.request_irq("bcm2835-aux-intc", 0, chained_irq).is_ok() => {
                    Some(Parent::Gic(line))
                }
                _ => None,
            }
        } else {
            // SAFETY: same cascade contract as the GIC arm;
            // the ARMCTRL child unmasks into the chained
            // handler only after STATE is live.
            match unsafe {
                crate::bcm2835_intc::request_child(
                    blob,
                    &path,
                    0,
                    "bcm2835-aux-intc",
                    0,
                    chained_irq,
                    false,
                )
            } {
                Ok(line) => Some(Parent::Armctrl(line)),
                Err(_) => None,
            }
        };
    if let Some(state) = STATE.lock().as_mut() {
        if state.parent.is_none() {
            state.parent = parent;
        }
    }
    true
}

/// Request interrupt `index` of the DT node at `path`
/// through the AUX cascade: resolve its one-cell
/// specifier, probe the controller, reserve a dispatch
/// vector and install `handler`; enable the child
/// unless `no_autoen` (Linux `IRQF_NO_AUTOEN`). One
/// handler per hwirq (the Linux chip is not shared);
/// a second request refuses.
///
/// # Safety
/// The parent controller is initialized and
/// `handler`/`cookie` stay valid while the returned
/// line lives; with `no_autoen == false` the handler
/// quiesces its device before returning `Handled`.
pub unsafe fn request_child(
    blob: &'static [u8],
    path: &str,
    index: usize,
    name: &'static str,
    cookie: u64,
    handler: crate::dispatch::SyncHandler,
    no_autoen: bool,
) -> Result<ChildLine, crate::of_irq::RequestError> {
    use crate::of_irq::RequestError;
    let hwirq = crate::of_irq::resolve_aux_by_path(blob, path, index).ok_or(RequestError::NoIrq)?;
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
        // Disabled first: a source left enabled by
        // firmware must not dispatch into a
        // half-installed binding.
        state.children.push(Child {
            hwirq,
            vector,
            enabled: false,
        });
    }
    crate::dispatch::install_handler_named(vector, name, cookie, handler);
    let line = ChildLine { hwirq, vector };
    if !no_autoen {
        line.enable();
    }
    Ok(line)
}

#[path = "bcm2835_aux_intc_tests.rs"]
mod tests;
