// SPDX-License-Identifier: GPL-2.0-or-later
// SPDX-FileCopyrightText: NARF contributors
// Linux sources for portions of this file:
// - drivers/clk/samsung/clk-gs101.c (GPL-2.0): CMU_TOP/APM/MISC
//   register offsets and PLL/mux/divider/gate tables for the
//   GS101-family clock controllers, adapted below.
// - drivers/clk/samsung/clk-pll.c (GPL-2.0): pll_0517x/pll_0518x
//   rate formula and CON3 field layout (shared with pll_0822x).
// - drivers/clk/clk-divider.c (GPL-2.0): divider field semantics
//   (divisor = field + 1, rate = ceiling(parent / divisor)).
// - include/dt-bindings/clock/google,gs101.h (GPL-2.0): clock
//   specifier ids for CMU_TOP/APM/MISC.
// - Documentation/devicetree/bindings/clock/google,gs101-clock.yaml
//   (GPL-2.0-only OR BSD-2-Clause): node shapes (#clock-cells = 1,
//   oscclk parent) mirrored in the DT parser and fixture tests.
// Modified for NARF. Attribution updated 2026-12-30.

//! GS201 clock providers (Pixel 7 desktop programme Wave A,
//! #5677, tracker #5676): CMU_TOP / CMU_APM / CMU_MISC bound
//! from devicetree, plus the stock vendor clock node.
//!
//! Two DT shapes bind here, generically (nothing is
//! panther-hardcoded; bases, phandles and parents all come
//! from the tree):
//!
//! - Mainline-shaped nodes: `google,gs101-cmu-top`,
//!   `google,gs101-cmu-apm`, `google,gs101-cmu-misc`, and the
//!   NARF-defined GS201 aliases `google,gs201-cmu-top/apm/misc`
//!   (no upstream GS201 compatibles exist yet; the alias lets a
//!   future panther tree name the same tables without claiming
//!   upstream sanction). The tables are the Linux GS101-family
//!   ones: the stock panther DT's only clock controller sits
//!   at `0x1e080000` with a `0x8000` window, exactly Linux's
//!   CMU_TOP base/window, which is the evidence the family
//!   layout applies; silicon verification that every GS201
//!   offset matches is still owed (no device interaction in
//!   this lane). Specifier ids are `google,gs101.h` ids.
//! - The stock vendor node `samsung,gs201-clock`
//!   (`/clock-controller@1e080000`, `acpm-ipc-channel = <0>` in
//!   the panther DTB). Its 85 consumer ids are vendor ids with
//!   no published mapping to CMU gates — interpreting them as
//!   GS101 ids would be inventing registers — so this provider
//!   resolves every id as an unknown clock: rate is
//!   [`narf_clk::ClockError::RateUnknown`], prepare/enable
//!   succeed without touching hardware, and disable/unprepare
//!   never gate. That is the `clk_ignore_unused` contract the
//!   stock bootargs already request: whatever the bootloader
//!   and ACPM firmware left running stays running, and
//!   consumers resolve instead of deferring forever. The
//!   ACPM DVFS interface behind `acpm-ipc-channel` is
//!   documented here only; DVFS itself belongs to the
//!   thermal/cpufreq issue, not this lane.
//!
//! `clk_ignore_unused` equivalent: every provider defaults to
//! [`UnusedPolicy::IgnoreUnused`] — `disable`/`unprepare`
//! never clear a gate bit. Even under the explicit
//! [`UnusedPolicy::GateKnownUnused`] opt-in, only a known,
//! non-critical gate that this provider itself enabled may be
//! gated off; unknown clocks and Linux `CLK_IS_CRITICAL`
//! clocks are never gated under any policy. Enabling a known
//! gate sets its bit (bit 21 in every GS101-family gate
//! register) and first enables its parent chain, as Linux's
//! clock framework propagates enables to parents; disabling
//! never propagates.
//!
//! Rates are recalculated from registers, never invented: PLL
//! rates from CON3 (`fin * mdiv / (pdiv << sdiv)` for
//! pll_0517x/0518x), muxes decode their field, dividers divide
//! by `field + 1`, fixed-factor and APM fixed-rate clocks use
//! the Linux table values. A parent this provider cannot
//! state a rate for (an unstated `oscclk`, `pad_clk_apm`, a
//! cross-CMU parent the tree did not wire, the three MISC
//! gates Linux lists no parent for) is `RateUnknown`.
//! `is_running` reads the same evidence back (gate bit 21,
//! PLL CON3 enable, selected parent chain) so the clock
//! framework can see bootloader-left-on clocks; it writes
//! nothing, and an unstated parent answers "cannot tell"
//! (`false`), never a guessed state. Vendor/leaf ids keep
//! the default `false`: their state is ACPM/unknown-owned.
//!
//! Divider `set_rate`/`round_rate` pick the closest divisor
//! for the current parent and preserve unrelated register
//! bits; PLL/mux/gate `set_rate` is refused (no parent
//! switching in the framework, DVFS is ACPM's). Hardware
//! auto-clock-gating (HWACG, `samsung,sysreg`) is not
//! programmed: manual gating only, and the ignore-unused
//! default means manual gating is enable-only in practice.
//!
//! Leaf CMUs (PERIC0/1, HSI0/2, DPU, #5730) bind through
//! [`LeafProvider`]: DT-generic, parents by binding name,
//! `samsung,sysreg` modelled by the fail-closed
//! [`HwacgSeam`], every id unknown and never gated until
//! GS201 leaf register evidence exists. The stock tree
//! states no leaf nodes, so on panther nothing extra binds.
//!
//! Descriptor evidence hunt (2026-12-31, recorded in
//! [`leaf_descriptor_evidence`]): upstream mainline *does*
//! carry GS101 leaf tables and DT nodes for all five leaf
//! CMUs (`clk-gs101.c`, `gs101.dtsi` — PERIC0 `0x10800000`,
//! PERIC1 `0x10c00000`, HSI0 `0x11000000`, HSI2
//! `0x14400000`, DPU `0x1c000000`, each with a sysreg block
//! `+0x20000`), including critical/ignore-unused marks on
//! clocks whose gating hangs the SoC. Upstream carries
//! *no* GS201 clock compatibles, `gs201.dtsi`, or leaf
//! descriptor table, and the stock panther DT states no
//! leaf nodes at all. GS101 bases/tables are therefore
//! evidence for GS101 only: transferring ids, offsets or
//! critical sets to GS201 would be inventing constants,
//! so leaf ids stay unknown and never gated here until
//! GS201 datasheet/silicon evidence exists.
//!
//! Hardware validation: none yet. Fixture/model tests only;
//! the first silicon run should compare reported rates
//! against a known-good tree before trusting a divisor
//! derived from them, and must not enable
//! `GateKnownUnused` until gate ownership is proven.

use alloc::string::String;
use alloc::vec::Vec;
use core::fmt::Write as _;

use narf_clk::ClockError;
use narf_firmware_fdt as fdt;
use narf_lib::sync::IrqSafeSpinLock;

/// Mainline CMU_TOP compatible.
pub const COMPATIBLE_GS101_CMU_TOP: &str = "google,gs101-cmu-top";
/// Mainline CMU_APM compatible.
pub const COMPATIBLE_GS101_CMU_APM: &str = "google,gs101-cmu-apm";
/// Mainline CMU_MISC compatible.
pub const COMPATIBLE_GS101_CMU_MISC: &str = "google,gs101-cmu-misc";
/// NARF-defined GS201 alias for the CMU_TOP tables.
pub const COMPATIBLE_GS201_CMU_TOP: &str = "google,gs201-cmu-top";
/// NARF-defined GS201 alias for the CMU_APM tables.
pub const COMPATIBLE_GS201_CMU_APM: &str = "google,gs201-cmu-apm";
/// NARF-defined GS201 alias for the CMU_MISC tables.
pub const COMPATIBLE_GS201_CMU_MISC: &str = "google,gs201-cmu-misc";
/// Stock vendor clock-controller compatible (panther DTB).
pub const COMPATIBLE_VENDOR: &str = "samsung,gs201-clock";
/// Mainline CMU_PERIC0 compatible.
pub const COMPATIBLE_GS101_CMU_PERIC0: &str = "google,gs101-cmu-peric0";
/// Mainline CMU_PERIC1 compatible.
pub const COMPATIBLE_GS101_CMU_PERIC1: &str = "google,gs101-cmu-peric1";
/// Mainline CMU_HSI0 compatible.
pub const COMPATIBLE_GS101_CMU_HSI0: &str = "google,gs101-cmu-hsi0";
/// Mainline CMU_HSI2 compatible.
pub const COMPATIBLE_GS101_CMU_HSI2: &str = "google,gs101-cmu-hsi2";
/// Mainline CMU_DPU compatible.
pub const COMPATIBLE_GS101_CMU_DPU: &str = "google,gs101-cmu-dpu";
/// NARF-defined GS201 alias for CMU_PERIC0.
pub const COMPATIBLE_GS201_CMU_PERIC0: &str = "google,gs201-cmu-peric0";
/// NARF-defined GS201 alias for CMU_PERIC1.
pub const COMPATIBLE_GS201_CMU_PERIC1: &str = "google,gs201-cmu-peric1";
/// NARF-defined GS201 alias for CMU_HSI0.
pub const COMPATIBLE_GS201_CMU_HSI0: &str = "google,gs201-cmu-hsi0";
/// NARF-defined GS201 alias for CMU_HSI2.
pub const COMPATIBLE_GS201_CMU_HSI2: &str = "google,gs201-cmu-hsi2";
/// NARF-defined GS201 alias for CMU_DPU.
pub const COMPATIBLE_GS201_CMU_DPU: &str = "google,gs201-cmu-dpu";

/// Gate enable bit in every GS101-family gate register
/// (Linux gate tables pass `21` for all three CMUs here).
pub const GATE_BIT: u32 = 21;
/// PLL enable bit in CON3 (`PLL0822X_ENABLE_SHIFT`, shared by
/// pll_0517x/pll_0518x).
pub const PLL_ENABLE_BIT: u32 = 31;
/// Smallest `reg` window a mainline-shaped CMU node may
/// state: covers every register this driver touches (gate
/// registers end at `0x211c`; Linux states `0x8000`, later
/// `0x10000` for HWACG debug registers we do not touch).
pub const REG_WINDOW_MIN: u64 = 0x4000;

/// What `disable` may do to a gate nobody is using: the
/// `clk_ignore_unused` equivalent.
#[derive(Copy, Clone, Debug, PartialEq, Eq)]
pub enum UnusedPolicy {
    /// Never gate anything off (default). Clocks the
    /// bootloader/firmware left on stay on.
    IgnoreUnused,
    /// Gate off only known, non-critical gates this provider
    /// itself enabled. Unknown and critical clocks are still
    /// never gated.
    GateKnownUnused,
}

/// Which clock controller a DT node describes.
#[derive(Copy, Clone, Debug, PartialEq, Eq)]
pub enum CmuKind {
    /// CMU_TOP: PLLs, bus muxes/dividers/gates.
    Top,
    /// CMU_APM: always-on domain clocks.
    Apm,
    /// CMU_MISC: GIC/watchdog/MCT-adjacent clocks.
    Misc,
    /// CMU_PERIC0: USI/I3C peripheral clocks (leaf CMU).
    Peric0,
    /// CMU_PERIC1: USI peripheral clocks (leaf CMU).
    Peric1,
    /// CMU_HSI0: USB/DisplayPort clocks (leaf CMU).
    Hsi0,
    /// CMU_HSI2: PCIe/UFS/MMC clocks (leaf CMU).
    Hsi2,
    /// CMU_DPU: display clocks (leaf CMU).
    Dpu,
    /// Stock `samsung,gs201-clock`: vendor ids, ACPM-owned.
    Vendor,
}

impl CmuKind {
    /// Descriptor table for mainline-shaped kinds.
    fn clocks(self) -> &'static [ClockDesc] {
        match self {
            CmuKind::Top => TOP_CLOCKS,
            CmuKind::Apm => APM_CLOCKS,
            CmuKind::Misc => MISC_CLOCKS,
            // Leaf CMUs have no descriptor table yet: see
            // `LeafProvider` for the evidence argument.
            CmuKind::Peric0
            | CmuKind::Peric1
            | CmuKind::Hsi0
            | CmuKind::Hsi2
            | CmuKind::Dpu
            | CmuKind::Vendor => &[],
        }
    }

    /// Leaf CMUs derive from CMU_TOP and carry a
    /// `samsung,sysreg` HWACG block in the binding.
    pub fn is_leaf(self) -> bool {
        matches!(
            self,
            CmuKind::Peric0 | CmuKind::Peric1 | CmuKind::Hsi0 | CmuKind::Hsi2 | CmuKind::Dpu
        )
    }

    /// Parent `clock-names` the binding states for this
    /// kind, in order. Empty for the vendor node.
    pub fn binding_parent_names(self) -> &'static [&'static str] {
        match self {
            CmuKind::Top | CmuKind::Apm => &["oscclk"],
            CmuKind::Misc => &["bus", "sss"],
            CmuKind::Peric0 | CmuKind::Peric1 => &["oscclk", "bus", "ip"],
            CmuKind::Hsi0 => &["oscclk", "bus", "dpgtc", "usb31drd", "usbdpdbg"],
            CmuKind::Hsi2 => &["oscclk", "bus", "pcie", "ufs", "mmc"],
            CmuKind::Dpu => &["oscclk", "bus"],
            CmuKind::Vendor => &[],
        }
    }
}

/// 32-bit register access to a CMU window (MMIO in
/// production, a register model in the smokes).
pub trait CmuIo: Send + Sync {
    /// `readl(base + off)`.
    fn read32(&self, off: usize) -> u32;
    /// `writel(val, base + off)`.
    fn write32(&self, off: usize, val: u32);
}

/// The ioremapped window.
struct Mmio {
    va: usize,
}

impl CmuIo for Mmio {
    fn read32(&self, off: usize) -> u32 {
        // SAFETY: `va` maps the node's whole `reg` window as
        // Device memory for the kernel's lifetime; every
        // offset used is inside the validated window and
        // 4-byte aligned.
        unsafe { core::ptr::read_volatile((self.va + off) as *const u32) }
    }

    fn write32(&self, off: usize, val: u32) {
        // SAFETY: as in `read32`.
        unsafe { core::ptr::write_volatile((self.va + off) as *mut u32, val) }
    }
}

/// One clock in a CMU table. Names are Linux's clock names;
/// parent resolution is by name within the table first, then
/// by the DT-wired external parents.
#[derive(Copy, Clone, Debug)]
struct ClockDesc {
    id: u32,
    name: &'static str,
    kind: ClockKind,
}

#[derive(Copy, Clone, Debug)]
enum ClockKind {
    /// pll_0517x/pll_0518x; rate from CON3, parent `oscclk`.
    Pll {
        con3: usize,
    },
    Mux {
        reg: usize,
        shift: u32,
        width: u32,
        parents: &'static [&'static str],
    },
    Div {
        reg: usize,
        shift: u32,
        width: u32,
        parent: &'static str,
    },
    Gate {
        reg: usize,
        parent: &'static str,
        critical: bool,
    },
    FixedFactor {
        parent: &'static str,
        mult: u64,
        div: u64,
    },
    FixedRate {
        hz: u64,
    },
}

const fn pll(id: u32, name: &'static str, con3: usize) -> ClockDesc {
    ClockDesc {
        id,
        name,
        kind: ClockKind::Pll { con3 },
    }
}

const fn mux(
    id: u32,
    name: &'static str,
    reg: usize,
    shift: u32,
    width: u32,
    parents: &'static [&'static str],
) -> ClockDesc {
    ClockDesc {
        id,
        name,
        kind: ClockKind::Mux {
            reg,
            shift,
            width,
            parents,
        },
    }
}

const fn div(
    id: u32,
    name: &'static str,
    parent: &'static str,
    reg: usize,
    shift: u32,
    width: u32,
) -> ClockDesc {
    ClockDesc {
        id,
        name,
        kind: ClockKind::Div {
            reg,
            shift,
            width,
            parent,
        },
    }
}

const fn gate(id: u32, name: &'static str, parent: &'static str, reg: usize) -> ClockDesc {
    ClockDesc {
        id,
        name,
        kind: ClockKind::Gate {
            reg,
            parent,
            critical: false,
        },
    }
}

const fn gate_critical(id: u32, name: &'static str, parent: &'static str, reg: usize) -> ClockDesc {
    ClockDesc {
        id,
        name,
        kind: ClockKind::Gate {
            reg,
            parent,
            critical: true,
        },
    }
}

const fn ffactor(
    id: u32,
    name: &'static str,
    parent: &'static str,
    mult: u64,
    div: u64,
) -> ClockDesc {
    ClockDesc {
        id,
        name,
        kind: ClockKind::FixedFactor { parent, mult, div },
    }
}

const fn fixed(id: u32, name: &'static str, hz: u64) -> ClockDesc {
    ClockDesc {
        id,
        name,
        kind: ClockKind::FixedRate { hz },
    }
}

/// An external parent clock wired from DT (`clocks` /
/// `clock-names`), resolved lazily by phandle so CMU probe
/// order does not matter, or a fixed rate stated by a test.
#[derive(Clone, Debug, PartialEq, Eq)]
pub struct ParentClock {
    /// Internal Linux clock name this parent feeds
    /// (e.g. `oscclk`, `dout_cmu_misc_bus`).
    pub name: String,
    source: ParentSource,
}

#[derive(Clone, Debug, PartialEq, Eq)]
enum ParentSource {
    Fixed(u64),
    Dt { phandle: u32, cells: Vec<u32> },
}

impl ParentClock {
    /// A parent whose rate the caller states (fixtures).
    pub fn fixed(name: &str, hz: u64) -> Self {
        Self {
            name: String::from(name),
            source: ParentSource::Fixed(hz),
        }
    }

    /// A parent named by a DT `clocks` entry.
    pub fn dt(name: String, phandle: u32, cells: Vec<u32>) -> Self {
        Self {
            name,
            source: ParentSource::Dt { phandle, cells },
        }
    }

    fn rate(&self) -> Result<u64, ClockError> {
        match &self.source {
            ParentSource::Fixed(hz) if *hz != 0 => Ok(*hz),
            ParentSource::Fixed(_) => Err(ClockError::RateUnknown),
            ParentSource::Dt { phandle, cells } => narf_clk::lookup(*phandle, cells)?.rate(),
        }
    }
}

/// A CMU clock provider over one register window.
pub struct CmuProvider<I: CmuIo> {
    io: I,
    kind: CmuKind,
    parents: Vec<ParentClock>,
    policy: UnusedPolicy,
    /// Gate ids this provider has enabled, for
    /// `GateKnownUnused` bookkeeping.
    enabled: IrqSafeSpinLock<Vec<u32>>,
}

impl<I: CmuIo> core::fmt::Debug for CmuProvider<I> {
    fn fmt(&self, f: &mut core::fmt::Formatter<'_>) -> core::fmt::Result {
        f.debug_struct("CmuProvider")
            .field("kind", &self.kind)
            .field("policy", &self.policy)
            .finish_non_exhaustive()
    }
}

impl<I: CmuIo> CmuProvider<I> {
    /// A provider with the ignore-unused default policy.
    pub fn new(io: I, kind: CmuKind, parents: Vec<ParentClock>) -> Self {
        Self {
            io,
            kind,
            parents,
            policy: UnusedPolicy::IgnoreUnused,
            enabled: IrqSafeSpinLock::new(Vec::new()),
        }
    }

    /// Override the unused-clock policy. Production probe
    /// never does; the opt-in exists for the day gate
    /// ownership is proven on silicon.
    pub fn with_policy(mut self, policy: UnusedPolicy) -> Self {
        self.policy = policy;
        self
    }

    fn desc(&self, id: u32) -> Option<&'static ClockDesc> {
        self.kind.clocks().iter().find(|d| d.id == id)
    }

    fn desc_by_name(&self, name: &str) -> Option<&'static ClockDesc> {
        self.kind.clocks().iter().find(|d| d.name == name)
    }

    fn spec_id(specifier: &[u32]) -> Result<u32, ClockError> {
        match specifier {
            [id] => Ok(*id),
            _ => Err(ClockError::InvalidSpecifier),
        }
    }

    /// Rate of a named clock: table first, then DT parents.
    fn rate_by_name(&self, name: &str, depth: u32) -> Result<u64, ClockError> {
        if name.is_empty() || depth > 32 {
            return Err(ClockError::RateUnknown);
        }
        if let Some(desc) = self.desc_by_name(name) {
            return self.rate_desc(desc, depth + 1);
        }
        self.parents
            .iter()
            .find(|p| p.name == name)
            .ok_or(ClockError::RateUnknown)?
            .rate()
    }

    fn rate_desc(&self, desc: &ClockDesc, depth: u32) -> Result<u64, ClockError> {
        if depth > 32 {
            return Err(ClockError::RateUnknown);
        }
        match desc.kind {
            ClockKind::Pll { con3 } => {
                let fin = self.rate_by_name("oscclk", depth)?;
                let val = self.io.read32(con3);
                // pll_0822x field layout, shared by
                // pll_0517x/pll_0518x (clk-pll.c).
                let mdiv = u64::from((val >> 16) & 0x3ff);
                let pdiv = u64::from((val >> 8) & 0x3f);
                let sdiv = val & 0x7;
                if mdiv == 0 || pdiv == 0 {
                    return Err(ClockError::RateUnknown);
                }
                // FOUT = (MDIV * FIN) / (PDIV * 2^SDIV)
                Ok(fin * mdiv / (pdiv << sdiv))
            }
            ClockKind::Mux {
                reg,
                shift,
                width,
                parents,
            } => {
                let mask = if width == 0 { 0 } else { (1u32 << width) - 1 };
                let index = ((self.io.read32(reg) >> shift) & mask) as usize;
                let parent = parents.get(index).ok_or(ClockError::RateUnknown)?;
                self.rate_by_name(parent, depth)
            }
            ClockKind::Div {
                reg,
                shift,
                width,
                parent,
            } => {
                let parent_rate = self.rate_by_name(parent, depth)?;
                let field = (self.io.read32(reg) >> shift) & ((1u32 << width) - 1);
                Ok(ceil_div(parent_rate, u64::from(field) + 1))
            }
            ClockKind::Gate { parent, .. } => self.rate_by_name(parent, depth),
            ClockKind::FixedFactor { parent, mult, div } => {
                Ok(self.rate_by_name(parent, depth)? * mult / div)
            }
            ClockKind::FixedRate { hz } => Ok(hz),
        }
    }

    /// Enable a clock and its parent chain (gates and PLLs
    /// only; muxes/dividers have no enable bit here).
    fn enable_desc(&self, desc: &ClockDesc, depth: u32) -> Result<(), ClockError> {
        if depth > 32 {
            return Err(ClockError::RateUnknown);
        }
        match desc.kind {
            ClockKind::Pll { con3 } => {
                let val = self.io.read32(con3);
                if val & (1 << PLL_ENABLE_BIT) == 0 {
                    self.io.write32(con3, val | (1 << PLL_ENABLE_BIT));
                }
                Ok(())
            }
            ClockKind::Mux {
                reg,
                shift,
                width,
                parents,
            } => {
                let mask = if width == 0 { 0 } else { (1u32 << width) - 1 };
                let index = ((self.io.read32(reg) >> shift) & mask) as usize;
                match parents.get(index) {
                    Some(parent) => self.enable_by_name(parent, depth),
                    None => Ok(()),
                }
            }
            ClockKind::Div { parent, .. }
            | ClockKind::Gate { parent, .. }
            | ClockKind::FixedFactor { parent, .. } => {
                self.enable_by_name(parent, depth)?;
                if let ClockKind::Gate { reg, .. } = desc.kind {
                    let val = self.io.read32(reg);
                    if val & (1 << GATE_BIT) == 0 {
                        self.io.write32(reg, val | (1 << GATE_BIT));
                    }
                    let mut enabled = self.enabled.lock();
                    if !enabled.contains(&desc.id) {
                        enabled.push(desc.id);
                    }
                }
                Ok(())
            }
            ClockKind::FixedRate { .. } => Ok(()),
        }
    }

    /// Whether hardware runs `desc`, from the same register
    /// evidence `enable_desc` writes: a gate's bit 21, a PLL's
    /// CON3 enable bit, and for mux/divider/fixed-factor the
    /// selected parent chain. A parent outside this CMU's
    /// table (oscclk, a cross-CMU feed) cannot be stated from
    /// here, so the answer is `false` — "cannot tell", never
    /// a claim the clock is off. Fixed-rate clocks state
    /// their rate unconditionally and report running.
    /// Read-only: this never writes, so the framework's
    /// `disable_unused` sees bootloader-left-on gates while
    /// `disable` itself still refuses to gate them under the
    /// ignore-unused default.
    fn running_desc(&self, desc: &ClockDesc, depth: u32) -> bool {
        if depth > 32 {
            return false;
        }
        match desc.kind {
            ClockKind::Pll { con3 } => self.io.read32(con3) & (1 << PLL_ENABLE_BIT) != 0,
            ClockKind::Mux {
                reg,
                shift,
                width,
                parents,
            } => {
                let mask = if width == 0 { 0 } else { (1u32 << width) - 1 };
                let index = ((self.io.read32(reg) >> shift) & mask) as usize;
                match parents.get(index) {
                    Some(parent) => self.running_by_name(parent, depth),
                    None => false,
                }
            }
            ClockKind::Gate { reg, parent, .. } => {
                self.io.read32(reg) & (1 << GATE_BIT) != 0 && self.running_by_name(parent, depth)
            }
            ClockKind::Div { parent, .. } | ClockKind::FixedFactor { parent, .. } => {
                self.running_by_name(parent, depth)
            }
            ClockKind::FixedRate { .. } => true,
        }
    }

    fn running_by_name(&self, name: &str, depth: u32) -> bool {
        match self.desc_by_name(name) {
            Some(desc) => self.running_desc(desc, depth + 1),
            // External parent: not this provider's register
            // evidence. A fixed parent rate is stated data
            // (oscclk), so it counts as running; a DT parent
            // owned by another provider cannot be stated.
            None => self
                .parents
                .iter()
                .any(|p| p.name == name && matches!(p.source, ParentSource::Fixed(hz) if hz != 0)),
        }
    }

    fn enable_by_name(&self, name: &str, depth: u32) -> Result<(), ClockError> {
        // External parents (oscclk, cross-CMU feeds) are owned
        // by their own provider; enabling them is that
        // provider's consumer contract, not ours to drive
        // from inside a gate enable.
        match self.desc_by_name(name) {
            Some(desc) => self.enable_desc(desc, depth + 1),
            None => Ok(()),
        }
    }

    /// Closest achievable divider rate for `target`, and the
    /// divisor that achieves it.
    fn best_divisor(
        &self,
        parent: &str,
        width: u32,
        target: u64,
    ) -> Result<(u64, u64), ClockError> {
        if target == 0 {
            return Err(ClockError::Unsupported);
        }
        let parent_rate = self.rate_by_name(parent, 0)?;
        let max_div = 1u64 << width;
        let mut best = (ceil_div(parent_rate, 1), 1u64);
        for divisor in 1..=max_div {
            let rate = ceil_div(parent_rate, divisor);
            if rate.abs_diff(target) < best.0.abs_diff(target) {
                best = (rate, divisor);
            }
        }
        Ok(best)
    }
}

fn ceil_div(value: u64, divisor: u64) -> u64 {
    value.div_ceil(divisor)
}

impl<I: CmuIo> narf_clk::ClockProvider for CmuProvider<I> {
    fn rate(&self, specifier: &[u32]) -> Result<u64, ClockError> {
        let id = Self::spec_id(specifier)?;
        let desc = self.desc(id).ok_or(ClockError::InvalidSpecifier)?;
        self.rate_desc(desc, 0)
    }

    fn set_rate(&self, specifier: &[u32], rate_hz: u64) -> Result<u64, ClockError> {
        let id = Self::spec_id(specifier)?;
        let desc = self.desc(id).ok_or(ClockError::InvalidSpecifier)?;
        match desc.kind {
            ClockKind::Div {
                reg,
                shift,
                width,
                parent,
            } => {
                let (achieved, divisor) = self.best_divisor(parent, width, rate_hz)?;
                let mask = ((1u32 << width) - 1) << shift;
                let val = self.io.read32(reg);
                self.io
                    .write32(reg, (val & !mask) | (((divisor - 1) as u32) << shift));
                Ok(achieved)
            }
            _ => Err(ClockError::Unsupported),
        }
    }

    fn round_rate(&self, specifier: &[u32], rate_hz: u64) -> Result<u64, ClockError> {
        let id = Self::spec_id(specifier)?;
        let desc = self.desc(id).ok_or(ClockError::InvalidSpecifier)?;
        match desc.kind {
            ClockKind::Div { width, parent, .. } => {
                Ok(self.best_divisor(parent, width, rate_hz)?.0)
            }
            _ => self.rate_desc(desc, 0),
        }
    }

    fn prepare(&self, specifier: &[u32]) -> Result<(), ClockError> {
        let id = Self::spec_id(specifier)?;
        if self.desc(id).is_none() {
            return Err(ClockError::InvalidSpecifier);
        }
        Ok(())
    }

    fn unprepare(&self, _specifier: &[u32]) {
        // Ignore-unused: unprepare never gates. (Even under
        // GateKnownUnused, gating is disable's job, matching
        // Linux's enable/disable split for gate clocks.)
    }

    fn enable(&self, specifier: &[u32]) -> Result<(), ClockError> {
        let id = Self::spec_id(specifier)?;
        let desc = self.desc(id).ok_or(ClockError::InvalidSpecifier)?;
        self.enable_desc(desc, 0)
    }

    fn disable(&self, specifier: &[u32]) {
        if self.policy != UnusedPolicy::GateKnownUnused {
            return;
        }
        let Ok(id) = Self::spec_id(specifier) else {
            return;
        };
        let Some(desc) = self.desc(id) else {
            return; // unknown clock: never gate
        };
        let ClockKind::Gate { reg, critical, .. } = desc.kind else {
            return;
        };
        if critical {
            return;
        }
        let mut enabled = self.enabled.lock();
        let Some(pos) = enabled.iter().position(|e| *e == id) else {
            return; // not enabled by us: not ours to gate
        };
        enabled.remove(pos);
        drop(enabled);
        let val = self.io.read32(reg);
        self.io.write32(reg, val & !(1 << GATE_BIT));
    }

    fn is_running(&self, specifier: &[u32]) -> bool {
        let Ok(id) = Self::spec_id(specifier) else {
            return false;
        };
        match self.desc(id) {
            Some(desc) => self.running_desc(desc, 0),
            None => false,
        }
    }
}

/// The stock vendor clock provider: every id is an unknown,
/// ACPM-owned clock. Resolves, never gates, states no rate.
#[derive(Debug)]
pub struct VendorProvider {
    /// `acpm-ipc-channel` from the node, when stated. The
    /// ACPM DVFS protocol behind it is a separate issue.
    pub acpm_ipc_channel: Option<u32>,
}

impl narf_clk::ClockProvider for VendorProvider {
    fn rate(&self, specifier: &[u32]) -> Result<u64, ClockError> {
        match specifier {
            [_] => Err(ClockError::RateUnknown),
            _ => Err(ClockError::InvalidSpecifier),
        }
    }

    fn prepare(&self, specifier: &[u32]) -> Result<(), ClockError> {
        match specifier {
            [_] => Ok(()),
            _ => Err(ClockError::InvalidSpecifier),
        }
    }

    fn enable(&self, specifier: &[u32]) -> Result<(), ClockError> {
        self.prepare(specifier)
    }

    // set_rate/round_rate default to Unsupported / rate;
    // disable/unprepare default to no-ops: never gate an
    // unknown clock.
}

/// Why a HWACG request was refused.
#[derive(Copy, Clone, Debug, PartialEq, Eq)]
pub enum HwacgError {
    /// The node stated no `samsung,sysreg` phandle.
    MissingSysreg,
    /// A sysreg phandle is not register evidence: no QCH /
    /// bus-component register layout for GS201 is evidenced
    /// in-tree, so programming auto-gating would be guessing
    /// constants. Bootloader state stays untouched.
    NoRegisterEvidence,
}

/// Hardware automatic clock gating seam for a leaf CMU.
///
/// The binding requires `samsung,sysreg` on every non-TOP
/// CMU and upstream GS101 later grew HWACG programming
/// against it, but the stock panther tree states no leaf
/// CMU nodes at all (only sysreg blocks, e.g.
/// `google,gs201-sysreg-hsi2`), and no GS201 QCH register
/// layout is evidenced here. So the seam models exactly
/// what is known — the sysreg phandle, bootloader state
/// left alone — and refuses every request to change it.
/// The day a register layout is evidenced on silicon, this
/// is the one place that learns to program it.
#[derive(Clone, Debug, PartialEq, Eq)]
pub struct HwacgSeam {
    /// `samsung,sysreg` phandle from the CMU node.
    pub sysreg_phandle: Option<u32>,
}

impl HwacgSeam {
    /// Ask to enable hardware auto-gating. Always refused
    /// today; see [`HwacgError`].
    pub fn request_auto(&self) -> Result<(), HwacgError> {
        match self.sysreg_phandle {
            None => Err(HwacgError::MissingSysreg),
            Some(_) => Err(HwacgError::NoRegisterEvidence),
        }
    }

    /// Ask to disable hardware auto-gating (force manual).
    /// Also refused: clearing bits whose layout is unknown
    /// is the same guess with the opposite sign.
    pub fn request_manual(&self) -> Result<(), HwacgError> {
        self.request_auto()
    }
}

/// What the descriptor evidence hunt found for one leaf
/// CMU. The GS101 bases are upstream `gs101.dtsi` facts;
/// they are recorded so a future GS201 readout has
/// something concrete to confirm or refute, and for no
/// other purpose: nothing in this driver dereferences
/// them, and `may_gate` is false for every leaf kind.
#[derive(Copy, Clone, Debug, PartialEq, Eq)]
pub struct LeafDescriptorEvidence {
    /// Which leaf CMU.
    pub kind: CmuKind,
    /// Upstream GS101 CMU base (`gs101.dtsi`).
    pub gs101_cmu_base: u64,
    /// Upstream GS101 sysreg base (`gs101.dtsi`).
    pub gs101_sysreg_base: u64,
    /// A GS201 descriptor table (ids/offsets/critical set)
    /// is evidenced. False for every leaf kind today: no
    /// upstream GS201 clock binding/table exists and the
    /// stock panther DT states no leaf nodes.
    pub gs201_descriptor_proven: bool,
    /// This provider may gate a leaf clock. False until a
    /// descriptor table *and* its critical set are
    /// evidenced for the silicon the tree describes.
    pub may_gate: bool,
}

/// Leaf descriptor evidence by kind; `None` for non-leaf
/// kinds (TOP/APM/MISC have transcribed tables, the vendor
/// node is ACPM-owned).
pub fn leaf_descriptor_evidence(kind: CmuKind) -> Option<LeafDescriptorEvidence> {
    let (cmu, sysreg) = match kind {
        CmuKind::Peric0 => (0x1080_0000, 0x1082_0000),
        CmuKind::Peric1 => (0x10c0_0000, 0x10c2_0000),
        CmuKind::Hsi0 => (0x1100_0000, 0x1102_0000),
        CmuKind::Hsi2 => (0x1440_0000, 0x1442_0000),
        CmuKind::Dpu => (0x1c00_0000, 0x1c02_0000),
        CmuKind::Top | CmuKind::Apm | CmuKind::Misc | CmuKind::Vendor => return None,
    };
    Some(LeafDescriptorEvidence {
        kind,
        gs101_cmu_base: cmu,
        gs101_sysreg_base: sysreg,
        gs201_descriptor_proven: false,
        may_gate: false,
    })
}

/// A leaf-CMU provider (PERIC0/1, HSI0/2, DPU, #5730).
///
/// Evidence discipline, same as the vendor node: the stock
/// panther DT contains no leaf-CMU nodes — consumers name
/// the single vendor clock-controller — so there is no
/// in-tree evidence that GS101 leaf register offsets, gate
/// ids, or critical-clock sets carry over to GS201, and
/// upstream marks several leaf clocks critical /
/// ignore-unused precisely because gating them hangs the
/// SoC. Inventing a descriptor table from the GS101 one
/// would risk exactly that hang on silicon we cannot test.
///
/// So this provider binds the DT node generically
/// (compatible, `reg`, parents by binding name,
/// `samsung,sysreg`), resolves every specifier id as an
/// unknown clock — prepare/enable succeed without touching
/// hardware, rate is `RateUnknown`, disable/unprepare
/// never gate (`clk_ignore_unused` is not just the default
/// here, it is the only policy) — and records the parents
/// so a consumer can still state e.g. its bus rate via
/// [`LeafProvider::parent_rate`]. No MMIO window is claimed.
/// The remainder is explicit: leaf descriptor tables land
/// when GS201 register evidence (datasheet or silicon
/// readout) supports them, behind this same binding.
#[derive(Debug)]
pub struct LeafProvider {
    /// Which leaf CMU this node describes.
    pub kind: CmuKind,
    /// External parents from DT, binding names preserved.
    pub parents: Vec<ParentClock>,
    /// HWACG seam for this CMU's sysreg block.
    pub hwacg: HwacgSeam,
}

impl LeafProvider {
    /// Descriptor evidence for this leaf kind: GS101
    /// bases on record, GS201 table unproven, gating
    /// refused. See [`leaf_descriptor_evidence`].
    pub fn descriptor_evidence(&self) -> Option<LeafDescriptorEvidence> {
        leaf_descriptor_evidence(self.kind)
    }

    /// Rate of a named DT parent (`oscclk`, `bus`, `ip`,
    /// ...), when the tree wired it and its provider can
    /// state a rate.
    pub fn parent_rate(&self, name: &str) -> Result<u64, ClockError> {
        self.parents
            .iter()
            .find(|parent| parent.name == name)
            .ok_or(ClockError::RateUnknown)?
            .rate()
    }
}

impl narf_clk::ClockProvider for LeafProvider {
    fn rate(&self, specifier: &[u32]) -> Result<u64, ClockError> {
        match specifier {
            // Unknown id: no evidenced id->gate mapping, so
            // no rate is stated rather than a guessed one.
            [_] => Err(ClockError::RateUnknown),
            _ => Err(ClockError::InvalidSpecifier),
        }
    }

    fn prepare(&self, specifier: &[u32]) -> Result<(), ClockError> {
        match specifier {
            [_] => Ok(()),
            _ => Err(ClockError::InvalidSpecifier),
        }
    }

    fn enable(&self, specifier: &[u32]) -> Result<(), ClockError> {
        self.prepare(specifier)
    }

    // set_rate defaults to Unsupported; disable/unprepare
    // default to no-ops: an unknown (possibly critical)
    // leaf clock is never gated.
}

/// CMU_TOP descriptors, ids 1..=223 (`google,gs101.h`).
static TOP_CLOCKS: &[ClockDesc] = &[
    pll(1, "fout_shared0_pll", 0x010c),
    pll(2, "fout_shared1_pll", 0x014c),
    pll(3, "fout_shared2_pll", 0x018c),
    pll(4, "fout_shared3_pll", 0x01cc),
    pll(5, "fout_spare_pll", 0x020c),
    mux(
        6,
        "mout_pll_shared0",
        0x0100,
        4,
        1,
        &["oscclk", "fout_shared0_pll"],
    ),
    mux(
        7,
        "mout_pll_shared1",
        0x0140,
        4,
        1,
        &["oscclk", "fout_shared1_pll"],
    ),
    mux(
        8,
        "mout_pll_shared2",
        0x0180,
        4,
        1,
        &["oscclk", "fout_shared2_pll"],
    ),
    mux(
        9,
        "mout_pll_shared3",
        0x01c0,
        4,
        1,
        &["oscclk", "fout_shared3_pll"],
    ),
    mux(
        10,
        "mout_pll_spare",
        0x0200,
        4,
        1,
        &["oscclk", "fout_spare_pll"],
    ),
    mux(
        11,
        "mout_cmu_bo_bus",
        0x1000,
        0,
        3,
        &[
            "fout_shared2_pll",
            "dout_cmu_shared0_div3",
            "fout_shared3_pll",
            "dout_cmu_shared1_div3",
            "dout_cmu_shared0_div4",
            "dout_cmu_shared1_div4",
            "fout_spare_pll",
            "oscclk",
        ],
    ),
    mux(
        12,
        "mout_cmu_bus0_bus",
        0x1004,
        0,
        3,
        &[
            "dout_cmu_shared0_div4",
            "dout_cmu_shared1_div4",
            "dout_cmu_shared2_div2",
            "dout_cmu_shared3_div2",
            "fout_spare_pll",
            "oscclk",
            "oscclk",
            "oscclk",
        ],
    ),
    mux(
        13,
        "mout_cmu_bus1_bus",
        0x1008,
        0,
        3,
        &[
            "dout_cmu_shared0_div3",
            "fout_shared3_pll",
            "dout_cmu_shared1_div3",
            "dout_cmu_shared0_div4",
            "dout_cmu_shared1_div4",
            "dout_cmu_shared2_div2",
            "fout_spare_pll",
            "oscclk",
        ],
    ),
    mux(
        14,
        "mout_cmu_bus2_bus",
        0x100c,
        0,
        3,
        &[
            "dout_cmu_shared0_div2",
            "dout_cmu_shared1_div2",
            "fout_shared2_pll",
            "fout_shared3_pll",
            "dout_cmu_shared0_div3",
            "dout_cmu_shared1_div3",
            "dout_cmu_shared0_div5",
            "fout_spare_pll",
        ],
    ),
    mux(
        15,
        "mout_cmu_cis_clk0",
        0x1010,
        0,
        3,
        &[
            "oscclk",
            "dout_cmu_shared0_div3",
            "dout_cmu_shared1_div3",
            "dout_cmu_shared2_div2",
            "dout_cmu_shared3_div2",
            "fout_spare_pll",
            "oscclk",
            "oscclk",
        ],
    ),
    mux(
        16,
        "mout_cmu_cis_clk1",
        0x1014,
        0,
        3,
        &[
            "oscclk",
            "dout_cmu_shared0_div3",
            "dout_cmu_shared1_div3",
            "dout_cmu_shared2_div2",
            "dout_cmu_shared3_div2",
            "fout_spare_pll",
            "oscclk",
            "oscclk",
        ],
    ),
    mux(
        17,
        "mout_cmu_cis_clk2",
        0x1018,
        0,
        3,
        &[
            "oscclk",
            "dout_cmu_shared0_div3",
            "dout_cmu_shared1_div3",
            "dout_cmu_shared2_div2",
            "dout_cmu_shared3_div2",
            "fout_spare_pll",
            "oscclk",
            "oscclk",
        ],
    ),
    mux(
        18,
        "mout_cmu_cis_clk3",
        0x101c,
        0,
        3,
        &[
            "oscclk",
            "dout_cmu_shared0_div3",
            "dout_cmu_shared1_div3",
            "dout_cmu_shared2_div2",
            "dout_cmu_shared3_div2",
            "fout_spare_pll",
            "oscclk",
            "oscclk",
        ],
    ),
    mux(
        19,
        "mout_cmu_cis_clk4",
        0x1020,
        0,
        3,
        &[
            "oscclk",
            "dout_cmu_shared0_div3",
            "dout_cmu_shared1_div3",
            "dout_cmu_shared2_div2",
            "dout_cmu_shared3_div2",
            "fout_spare_pll",
            "oscclk",
            "oscclk",
        ],
    ),
    mux(
        20,
        "mout_cmu_cis_clk5",
        0x1024,
        0,
        3,
        &[
            "oscclk",
            "dout_cmu_shared0_div3",
            "dout_cmu_shared1_div3",
            "dout_cmu_shared2_div2",
            "dout_cmu_shared3_div2",
            "fout_spare_pll",
            "oscclk",
            "oscclk",
        ],
    ),
    mux(
        21,
        "mout_cmu_cis_clk6",
        0x1028,
        0,
        3,
        &[
            "oscclk",
            "dout_cmu_shared0_div3",
            "dout_cmu_shared1_div3",
            "dout_cmu_shared2_div2",
            "dout_cmu_shared3_div2",
            "fout_spare_pll",
            "oscclk",
            "oscclk",
        ],
    ),
    mux(
        22,
        "mout_cmu_cis_clk7",
        0x102c,
        0,
        3,
        &[
            "oscclk",
            "dout_cmu_shared0_div3",
            "dout_cmu_shared1_div3",
            "dout_cmu_shared2_div2",
            "dout_cmu_shared3_div2",
            "fout_spare_pll",
            "oscclk",
            "oscclk",
        ],
    ),
    mux(
        23,
        "mout_cmu_cmu_boost",
        0x1030,
        0,
        2,
        &[
            "dout_cmu_shared0_div4",
            "dout_cmu_shared1_div4",
            "dout_cmu_shared2_div2",
            "dout_cmu_shared3_div2",
        ],
    ),
    mux(
        24,
        "mout_cmu_boost_option1",
        0x1034,
        0,
        1,
        &["dout_cmu_cmu_boost", "gout_cmu_boost_option1"],
    ),
    mux(
        25,
        "mout_cmu_core_bus",
        0x1038,
        0,
        3,
        &[
            "dout_cmu_shared0_div2",
            "dout_cmu_shared1_div2",
            "fout_shared2_pll",
            "fout_shared3_pll",
            "dout_cmu_shared0_div3",
            "dout_cmu_shared1_div3",
            "dout_cmu_shared0_div5",
            "fout_spare_pll",
        ],
    ),
    mux(
        26,
        "mout_cmu_cpucl0_dbg",
        0x1834,
        0,
        3,
        &[
            "fout_shared2_pll",
            "fout_shared3_pll",
            "dout_cmu_shared0_div4",
            "dout_cmu_shared1_div4",
            "dout_cmu_shared2_div2",
            "fout_spare_pll",
            "oscclk",
            "oscclk",
        ],
    ),
    mux(
        27,
        "mout_cmu_cpucl0_switch",
        0x1040,
        0,
        3,
        &[
            "fout_shared1_pll",
            "dout_cmu_shared0_div2",
            "dout_cmu_shared1_div2",
            "fout_shared2_pll",
            "fout_shared3_pll",
            "dout_cmu_shared0_div3",
            "dout_cmu_shared1_div3",
            "fout_spare_pll",
        ],
    ),
    mux(
        28,
        "mout_cmu_cpucl1_switch",
        0x1044,
        0,
        3,
        &[
            "fout_shared1_pll",
            "dout_cmu_shared0_div2",
            "dout_cmu_shared1_div2",
            "fout_shared2_pll",
            "fout_shared3_pll",
            "dout_cmu_shared0_div3",
            "dout_cmu_shared1_div3",
            "fout_spare_pll",
        ],
    ),
    mux(
        29,
        "mout_cmu_cpucl2_switch",
        0x1048,
        0,
        3,
        &[
            "fout_shared1_pll",
            "dout_cmu_shared0_div2",
            "dout_cmu_shared1_div2",
            "fout_shared2_pll",
            "fout_shared3_pll",
            "dout_cmu_shared0_div3",
            "dout_cmu_shared1_div3",
            "fout_spare_pll",
        ],
    ),
    mux(
        30,
        "mout_cmu_csis_bus",
        0x104c,
        0,
        3,
        &[
            "dout_cmu_shared0_div3",
            "fout_shared3_pll",
            "dout_cmu_shared1_div3",
            "dout_cmu_shared0_div4",
            "dout_cmu_shared1_div4",
            "dout_cmu_shared2_div2",
            "fout_spare_pll",
            "oscclk",
        ],
    ),
    mux(
        31,
        "mout_cmu_disp_bus",
        0x1050,
        0,
        3,
        &[
            "dout_cmu_shared0_div3",
            "fout_shared3_pll",
            "dout_cmu_shared1_div3",
            "dout_cmu_shared0_div4",
            "dout_cmu_shared1_div4",
            "dout_cmu_shared2_div2",
            "fout_spare_pll",
            "oscclk",
        ],
    ),
    mux(
        32,
        "mout_cmu_dns_bus",
        0x1054,
        0,
        3,
        &[
            "dout_cmu_shared0_div3",
            "fout_shared3_pll",
            "dout_cmu_shared1_div3",
            "dout_cmu_shared0_div4",
            "dout_cmu_shared1_div4",
            "dout_cmu_shared2_div2",
            "fout_spare_pll",
            "oscclk",
        ],
    ),
    mux(
        33,
        "mout_cmu_dpu_bus",
        0x1058,
        0,
        3,
        &[
            "dout_cmu_shared0_div3",
            "fout_shared3_pll",
            "dout_cmu_shared1_div3",
            "dout_cmu_shared0_div4",
            "dout_cmu_shared1_div4",
            "dout_cmu_shared2_div2",
            "fout_spare_pll",
            "oscclk",
        ],
    ),
    mux(
        34,
        "mout_cmu_eh_bus",
        0x105c,
        0,
        3,
        &[
            "dout_cmu_shared0_div2",
            "dout_cmu_shared1_div2",
            "fout_shared2_pll",
            "fout_shared3_pll",
            "dout_cmu_shared0_div3",
            "dout_cmu_shared1_div3",
            "dout_cmu_shared0_div5",
            "fout_spare_pll",
        ],
    ),
    mux(
        35,
        "mout_cmu_g2d_g2d",
        0x1060,
        0,
        3,
        &[
            "dout_cmu_shared0_div3",
            "fout_shared3_pll",
            "dout_cmu_shared1_div3",
            "dout_cmu_shared0_div4",
            "dout_cmu_shared1_div4",
            "dout_cmu_shared2_div2",
            "fout_spare_pll",
            "oscclk",
        ],
    ),
    mux(
        36,
        "mout_cmu_g2d_mscl",
        0x1064,
        0,
        3,
        &[
            "dout_cmu_shared0_div4",
            "dout_cmu_shared1_div4",
            "dout_cmu_shared2_div2",
            "dout_cmu_shared3_div2",
            "fout_spare_pll",
            "oscclk",
            "oscclk",
            "oscclk",
        ],
    ),
    mux(
        37,
        "mout_cmu_g3aa_g3aa",
        0x1068,
        0,
        3,
        &[
            "dout_cmu_shared0_div3",
            "fout_shared3_pll",
            "dout_cmu_shared1_div3",
            "dout_cmu_shared0_div4",
            "dout_cmu_shared1_div4",
            "dout_cmu_shared2_div2",
            "fout_spare_pll",
            "oscclk",
        ],
    ),
    mux(
        38,
        "mout_cmu_g3d_busd",
        0x106c,
        0,
        3,
        &[
            "dout_cmu_shared0_div2",
            "dout_cmu_shared1_div2",
            "fout_shared2_pll",
            "fout_shared3_pll",
            "dout_cmu_shared0_div3",
            "dout_cmu_shared1_div3",
            "dout_cmu_shared0_div4",
            "fout_spare_pll",
        ],
    ),
    mux(
        39,
        "mout_cmu_g3d_glb",
        0x1070,
        0,
        3,
        &[
            "dout_cmu_shared0_div2",
            "dout_cmu_shared1_div2",
            "fout_shared2_pll",
            "fout_shared3_pll",
            "dout_cmu_shared0_div3",
            "dout_cmu_shared1_div3",
            "dout_cmu_shared0_div4",
            "fout_spare_pll",
        ],
    ),
    mux(
        40,
        "mout_cmu_g3d_switch",
        0x1074,
        0,
        3,
        &[
            "fout_shared2_pll",
            "dout_cmu_shared0_div3",
            "fout_shared3_pll",
            "dout_cmu_shared1_div3",
            "dout_cmu_shared0_div4",
            "dout_cmu_shared1_div4",
            "fout_spare_pll",
            "fout_spare_pll",
        ],
    ),
    mux(
        41,
        "mout_cmu_gdc_gdc0",
        0x1078,
        0,
        3,
        &[
            "dout_cmu_shared0_div3",
            "fout_shared3_pll",
            "dout_cmu_shared1_div3",
            "dout_cmu_shared0_div4",
            "dout_cmu_shared1_div4",
            "dout_cmu_shared2_div2",
            "fout_spare_pll",
            "oscclk",
        ],
    ),
    mux(
        42,
        "mout_cmu_gdc_gdc1",
        0x107c,
        0,
        3,
        &[
            "dout_cmu_shared0_div3",
            "fout_shared3_pll",
            "dout_cmu_shared1_div3",
            "dout_cmu_shared0_div4",
            "dout_cmu_shared1_div4",
            "dout_cmu_shared2_div2",
            "fout_spare_pll",
            "oscclk",
        ],
    ),
    mux(
        43,
        "mout_cmu_gdc_scsc",
        0x1080,
        0,
        3,
        &[
            "dout_cmu_shared0_div3",
            "fout_shared3_pll",
            "dout_cmu_shared1_div3",
            "dout_cmu_shared0_div4",
            "dout_cmu_shared1_div4",
            "dout_cmu_shared2_div2",
            "fout_spare_pll",
            "oscclk",
        ],
    ),
    mux(
        44,
        "mout_cmu_hpm",
        0x1084,
        0,
        2,
        &[
            "oscclk",
            "dout_cmu_shared1_div3",
            "dout_cmu_shared0_div4",
            "dout_cmu_shared2_div2",
        ],
    ),
    mux(
        45,
        "mout_cmu_hsi0_bus",
        0x1088,
        0,
        3,
        &[
            "dout_cmu_shared0_div4",
            "dout_cmu_shared1_div4",
            "dout_cmu_shared2_div2",
            "dout_cmu_shared3_div2",
            "fout_spare_pll",
            "oscclk",
            "oscclk",
            "oscclk",
        ],
    ),
    mux(
        46,
        "mout_cmu_hsi0_dpgtc",
        0x108c,
        0,
        2,
        &[
            "oscclk",
            "dout_cmu_shared0_div4",
            "dout_cmu_shared2_div2",
            "fout_spare_pll",
        ],
    ),
    mux(
        47,
        "mout_cmu_hsi0_usb31drd",
        0x1090,
        0,
        1,
        &["oscclk", "dout_cmu_shared2_div2"],
    ),
    mux(
        48,
        "mout_cmu_hsi0_usbdpdbg",
        0x1094,
        0,
        1,
        &["oscclk", "dout_cmu_shared2_div2"],
    ),
    mux(
        49,
        "mout_cmu_hsi1_bus",
        0x1098,
        0,
        3,
        &[
            "dout_cmu_shared0_div4",
            "dout_cmu_shared1_div4",
            "dout_cmu_shared2_div2",
            "dout_cmu_shared3_div2",
            "fout_spare_pll",
        ],
    ),
    mux(
        50,
        "mout_cmu_hsi1_pcie",
        0x109c,
        0,
        1,
        &["oscclk", "dout_cmu_shared2_div2"],
    ),
    mux(
        51,
        "mout_cmu_hsi2_bus",
        0x10a0,
        0,
        3,
        &[
            "dout_cmu_shared0_div4",
            "dout_cmu_shared1_div4",
            "dout_cmu_shared2_div2",
            "dout_cmu_shared3_div2",
            "fout_spare_pll",
            "oscclk",
            "oscclk",
            "oscclk",
        ],
    ),
    mux(
        52,
        "mout_cmu_hsi2_mmc_card",
        0x10a4,
        0,
        2,
        &[
            "fout_shared2_pll",
            "fout_shared3_pll",
            "dout_cmu_shared0_div4",
            "fout_spare_pll",
        ],
    ),
    mux(
        53,
        "mout_cmu_hsi2_pcie",
        0x10a8,
        0,
        1,
        &["oscclk", "dout_cmu_shared2_div2"],
    ),
    mux(
        54,
        "mout_cmu_hsi2_ufs_embd",
        0x10ac,
        0,
        2,
        &[
            "oscclk",
            "dout_cmu_shared0_div4",
            "dout_cmu_shared2_div2",
            "fout_spare_pll",
        ],
    ),
    mux(
        55,
        "mout_cmu_ipp_bus",
        0x10b0,
        0,
        3,
        &[
            "dout_cmu_shared0_div3",
            "fout_shared3_pll",
            "dout_cmu_shared1_div3",
            "dout_cmu_shared0_div4",
            "dout_cmu_shared1_div4",
            "dout_cmu_shared2_div2",
            "fout_spare_pll",
            "oscclk",
        ],
    ),
    mux(
        56,
        "mout_cmu_itp_bus",
        0x10b4,
        0,
        3,
        &[
            "dout_cmu_shared0_div3",
            "fout_shared3_pll",
            "dout_cmu_shared1_div3",
            "dout_cmu_shared0_div4",
            "dout_cmu_shared1_div4",
            "dout_cmu_shared2_div2",
            "fout_spare_pll",
            "oscclk",
        ],
    ),
    mux(
        57,
        "mout_cmu_mcsc_itsc",
        0x10b8,
        0,
        3,
        &[
            "dout_cmu_shared0_div3",
            "fout_shared3_pll",
            "dout_cmu_shared1_div3",
            "dout_cmu_shared0_div4",
            "dout_cmu_shared1_div4",
            "dout_cmu_shared2_div2",
            "fout_spare_pll",
            "oscclk",
        ],
    ),
    mux(
        58,
        "mout_cmu_mcsc_mcsc",
        0x10bc,
        0,
        3,
        &[
            "dout_cmu_shared0_div3",
            "fout_shared3_pll",
            "dout_cmu_shared1_div3",
            "dout_cmu_shared0_div4",
            "dout_cmu_shared1_div4",
            "dout_cmu_shared2_div2",
            "fout_spare_pll",
            "oscclk",
        ],
    ),
    mux(
        59,
        "mout_cmu_mfc_mfc",
        0x10c0,
        0,
        3,
        &[
            "dout_cmu_shared0_div3",
            "fout_shared3_pll",
            "dout_cmu_shared0_div4",
            "dout_cmu_shared1_div4",
            "dout_cmu_shared2_div2",
            "fout_spare_pll",
            "oscclk",
            "oscclk",
        ],
    ),
    mux(
        60,
        "mout_cmu_mif_busp",
        0x10c4,
        0,
        2,
        &[
            "dout_cmu_shared0_div4",
            "dout_cmu_shared1_div4",
            "dout_cmu_shared0_div5",
            "fout_spare_pll",
        ],
    ),
    mux(
        61,
        "mout_cmu_mif_switch",
        0x10c8,
        0,
        3,
        &[
            "fout_shared0_pll",
            "fout_shared1_pll",
            "dout_cmu_shared0_div2",
            "dout_cmu_shared1_div2",
            "fout_shared2_pll",
            "dout_cmu_shared0_div3",
            "fout_shared3_pll",
            "fout_spare_pll",
        ],
    ),
    mux(
        62,
        "mout_cmu_misc_bus",
        0x10cc,
        0,
        2,
        &[
            "dout_cmu_shared0_div4",
            "dout_cmu_shared2_div2",
            "dout_cmu_shared3_div2",
            "fout_spare_pll",
        ],
    ),
    mux(
        63,
        "mout_cmu_misc_sss",
        0x10d0,
        0,
        2,
        &[
            "dout_cmu_shared0_div4",
            "dout_cmu_shared2_div2",
            "dout_cmu_shared3_div2",
            "fout_spare_pll",
        ],
    ),
    mux(
        64,
        "mout_cmu_pdp_bus",
        0x10d4,
        0,
        3,
        &[
            "dout_cmu_shared0_div3",
            "fout_shared3_pll",
            "dout_cmu_shared1_div3",
            "dout_cmu_shared0_div4",
            "dout_cmu_shared1_div4",
            "dout_cmu_shared2_div2",
            "fout_spare_pll",
            "oscclk",
        ],
    ),
    mux(
        65,
        "mout_cmu_pdp_vra",
        0x10d8,
        0,
        3,
        &[
            "fout_shared2_pll",
            "dout_cmu_shared0_div3",
            "fout_shared3_pll",
            "dout_cmu_shared1_div3",
            "dout_cmu_shared0_div4",
            "dout_cmu_shared1_div4",
            "fout_spare_pll",
            "oscclk",
        ],
    ),
    mux(
        66,
        "mout_cmu_peric0_bus",
        0x10dc,
        0,
        2,
        &[
            "dout_cmu_shared0_div4",
            "dout_cmu_shared2_div2",
            "dout_cmu_shared3_div2",
            "fout_spare_pll",
        ],
    ),
    mux(
        67,
        "mout_cmu_peric0_ip",
        0x10e0,
        0,
        2,
        &[
            "dout_cmu_shared0_div4",
            "dout_cmu_shared2_div2",
            "dout_cmu_shared3_div2",
            "fout_spare_pll",
        ],
    ),
    mux(
        68,
        "mout_cmu_peric1_bus",
        0x10e4,
        0,
        2,
        &[
            "dout_cmu_shared0_div4",
            "dout_cmu_shared2_div2",
            "dout_cmu_shared3_div2",
            "fout_spare_pll",
        ],
    ),
    mux(
        69,
        "mout_cmu_peric1_ip",
        0x10e8,
        0,
        2,
        &[
            "dout_cmu_shared0_div4",
            "dout_cmu_shared2_div2",
            "dout_cmu_shared3_div2",
            "fout_spare_pll",
        ],
    ),
    mux(
        70,
        "mout_cmu_tnr_bus",
        0x10ec,
        0,
        3,
        &[
            "dout_cmu_shared0_div3",
            "fout_shared3_pll",
            "dout_cmu_shared1_div3",
            "dout_cmu_shared0_div4",
            "dout_cmu_shared1_div4",
            "dout_cmu_shared2_div2",
            "fout_spare_pll",
            "oscclk",
        ],
    ),
    mux(
        71,
        "mout_cmu_top_boost_option1",
        0x10f0,
        0,
        1,
        &["oscclk", "gout_cmu_boost_option1"],
    ),
    mux(
        72,
        "mout_cmu_top_cmuref",
        0x10f4,
        0,
        2,
        &[
            "dout_cmu_shared0_div4",
            "dout_cmu_shared1_div4",
            "dout_cmu_shared2_div2",
            "dout_cmu_shared3_div2",
        ],
    ),
    mux(
        73,
        "mout_cmu_tpu_bus",
        0x10f8,
        0,
        3,
        &[
            "dout_cmu_shared0_div2",
            "dout_cmu_shared1_div2",
            "fout_shared2_pll",
            "fout_shared3_pll",
            "dout_cmu_shared0_div3",
            "dout_cmu_shared1_div3",
            "dout_cmu_shared0_div4",
            "fout_spare_pll",
        ],
    ),
    mux(
        74,
        "mout_cmu_tpu_tpu",
        0x10fc,
        0,
        3,
        &[
            "dout_cmu_shared0_div2",
            "dout_cmu_shared1_div2",
            "fout_shared2_pll",
            "fout_shared3_pll",
            "dout_cmu_shared0_div3",
            "dout_cmu_shared1_div3",
            "dout_cmu_shared0_div4",
            "fout_spare_pll",
        ],
    ),
    mux(
        75,
        "mout_cmu_tpu_tpuctl",
        0x1100,
        0,
        3,
        &[
            "dout_cmu_shared0_div2",
            "dout_cmu_shared1_div2",
            "fout_shared2_pll",
            "fout_shared3_pll",
            "dout_cmu_shared0_div3",
            "dout_cmu_shared1_div3",
            "dout_cmu_shared0_div4",
            "fout_spare_pll",
        ],
    ),
    mux(
        76,
        "mout_cmu_tpu_uart",
        0x1104,
        0,
        2,
        &[
            "dout_cmu_shared0_div4",
            "dout_cmu_shared2_div2",
            "dout_cmu_shared3_div2",
            "fout_spare_pll",
        ],
    ),
    mux(
        77,
        "mout_cmu_cmuref",
        0x1108,
        0,
        1,
        &["mout_cmu_top_boost_option1", "dout_cmu_cmuref"],
    ),
    div(78, "dout_cmu_bo_bus", "gout_cmu_bo_bus", 0x1800, 0, 4),
    div(79, "dout_cmu_bus0_bus", "gout_cmu_bus0_bus", 0x1804, 0, 4),
    div(80, "dout_cmu_bus1_bus", "gout_cmu_bus1_bus", 0x1808, 0, 4),
    div(81, "dout_cmu_bus2_bus", "gout_cmu_bus2_bus", 0x180c, 0, 4),
    div(82, "dout_cmu_cis_clk0", "gout_cmu_cis_clk0", 0x1810, 0, 5),
    div(83, "dout_cmu_cis_clk1", "gout_cmu_cis_clk1", 0x1814, 0, 5),
    div(84, "dout_cmu_cis_clk2", "gout_cmu_cis_clk2", 0x1818, 0, 5),
    div(85, "dout_cmu_cis_clk3", "gout_cmu_cis_clk3", 0x181c, 0, 5),
    div(86, "dout_cmu_cis_clk4", "gout_cmu_cis_clk4", 0x1820, 0, 5),
    div(87, "dout_cmu_cis_clk5", "gout_cmu_cis_clk5", 0x1824, 0, 5),
    div(88, "dout_cmu_cis_clk6", "gout_cmu_cis_clk6", 0x1828, 0, 5),
    div(89, "dout_cmu_cis_clk7", "gout_cmu_cis_clk7", 0x182c, 0, 5),
    div(90, "dout_cmu_core_bus", "gout_cmu_core_bus", 0x1830, 0, 4),
    div(
        91,
        "dout_cmu_cpucl0_dbg",
        "gout_cmu_cpucl0_dbg",
        0x1834,
        0,
        4,
    ),
    div(
        92,
        "dout_cmu_cpucl0_switch",
        "gout_cmu_cpucl0_switch",
        0x1838,
        0,
        3,
    ),
    div(
        93,
        "dout_cmu_cpucl1_switch",
        "gout_cmu_cpucl1_switch",
        0x183c,
        0,
        3,
    ),
    div(
        94,
        "dout_cmu_cpucl2_switch",
        "gout_cmu_cpucl2_switch",
        0x1840,
        0,
        3,
    ),
    div(95, "dout_cmu_csis_bus", "gout_cmu_csis_bus", 0x1844, 0, 4),
    div(96, "dout_cmu_disp_bus", "gout_cmu_disp_bus", 0x1848, 0, 4),
    div(97, "dout_cmu_dns_bus", "gout_cmu_dns_bus", 0x184c, 0, 4),
    div(98, "dout_cmu_dpu_bus", "gout_cmu_dpu_bus", 0x1850, 0, 4),
    div(99, "dout_cmu_eh_bus", "gout_cmu_eh_bus", 0x1854, 0, 4),
    div(100, "dout_cmu_g2d_g2d", "gout_cmu_g2d_g2d", 0x1858, 0, 4),
    div(101, "dout_cmu_g2d_mscl", "gout_cmu_g2d_mscl", 0x185c, 0, 4),
    div(
        102,
        "dout_cmu_g3aa_g3aa",
        "gout_cmu_g3aa_g3aa",
        0x1860,
        0,
        4,
    ),
    div(103, "dout_cmu_g3d_busd", "gout_cmu_g3d_busd", 0x1864, 0, 4),
    div(104, "dout_cmu_g3d_glb", "gout_cmu_g3d_glb", 0x1868, 0, 4),
    div(
        105,
        "dout_cmu_g3d_switch",
        "gout_cmu_g3d_switch",
        0x186c,
        0,
        3,
    ),
    div(106, "dout_cmu_gdc_gdc0", "gout_cmu_gdc_gdc0", 0x1870, 0, 4),
    div(107, "dout_cmu_gdc_gdc1", "gout_cmu_gdc_gdc1", 0x1874, 0, 4),
    div(108, "dout_cmu_gdc_scsc", "gout_cmu_gdc_scsc", 0x1878, 0, 4),
    div(109, "dout_cmu_hpm", "gout_cmu_hpm", 0x187c, 0, 2),
    div(110, "dout_cmu_hsi0_bus", "gout_cmu_hsi0_bus", 0x1880, 0, 4),
    div(
        111,
        "dout_cmu_hsi0_dpgtc",
        "gout_cmu_hsi0_dpgtc",
        0x1884,
        0,
        4,
    ),
    div(
        112,
        "dout_cmu_hsi0_usb31drd",
        "gout_cmu_hsi0_usb31drd",
        0x1888,
        0,
        5,
    ),
    ffactor(
        113,
        "dout_cmu_hsi0_usbdpdbg",
        "gout_cmu_hsi0_usbdpdbg",
        1,
        4,
    ),
    div(114, "dout_cmu_hsi1_bus", "gout_cmu_hsi1_bus", 0x1890, 0, 4),
    div(
        115,
        "dout_cmu_hsi1_pcie",
        "gout_cmu_hsi1_pcie",
        0x1894,
        0,
        3,
    ),
    div(116, "dout_cmu_hsi2_bus", "gout_cmu_hsi2_bus", 0x1898, 0, 4),
    div(
        117,
        "dout_cmu_hsi2_mmc_card",
        "gout_cmu_hsi2_mmc_card",
        0x189c,
        0,
        9,
    ),
    div(
        118,
        "dout_cmu_hsi2_pcie",
        "gout_cmu_hsi2_pcie",
        0x18a0,
        0,
        3,
    ),
    div(
        119,
        "dout_cmu_hsi2_ufs_embd",
        "gout_cmu_hsi2_ufs_embd",
        0x18a4,
        0,
        4,
    ),
    div(120, "dout_cmu_ipp_bus", "gout_cmu_ipp_bus", 0x18a8, 0, 4),
    div(121, "dout_cmu_itp_bus", "gout_cmu_itp_bus", 0x18ac, 0, 4),
    div(
        122,
        "dout_cmu_mcsc_itsc",
        "gout_cmu_mcsc_itsc",
        0x18b0,
        0,
        4,
    ),
    div(
        123,
        "dout_cmu_mcsc_mcsc",
        "gout_cmu_mcsc_mcsc",
        0x18b4,
        0,
        4,
    ),
    div(124, "dout_cmu_mfc_mfc", "gout_cmu_mfc_mfc", 0x18b8, 0, 4),
    div(125, "dout_cmu_mif_busp", "gout_cmu_mif_busp", 0x18bc, 0, 4),
    div(126, "dout_cmu_misc_bus", "gout_cmu_misc_bus", 0x18c0, 0, 4),
    div(127, "dout_cmu_misc_sss", "gout_cmu_misc_sss", 0x18c4, 0, 4),
    ffactor(128, "dout_cmu_otp", "oscclk", 1, 8),
    div(129, "dout_cmu_pdp_bus", "gout_cmu_pdp_bus", 0x18cc, 0, 4),
    div(130, "dout_cmu_pdp_vra", "gout_cmu_pdp_vra", 0x18d0, 0, 4),
    div(
        131,
        "dout_cmu_peric0_bus",
        "gout_cmu_peric0_bus",
        0x18d4,
        0,
        4,
    ),
    div(
        132,
        "dout_cmu_peric0_ip",
        "gout_cmu_peric0_ip",
        0x18d8,
        0,
        4,
    ),
    div(
        133,
        "dout_cmu_peric1_bus",
        "gout_cmu_peric1_bus",
        0x18dc,
        0,
        4,
    ),
    div(
        134,
        "dout_cmu_peric1_ip",
        "gout_cmu_peric1_ip",
        0x18e0,
        0,
        4,
    ),
    div(135, "dout_cmu_tnr_bus", "gout_cmu_tnr_bus", 0x18e4, 0, 4),
    div(136, "dout_cmu_tpu_bus", "gout_cmu_tpu_bus", 0x18e8, 0, 4),
    div(137, "dout_cmu_tpu_tpu", "gout_cmu_tpu_tpu", 0x18ec, 0, 4),
    div(
        138,
        "dout_cmu_tpu_tpuctl",
        "gout_cmu_tpu_tpuctl",
        0x18f0,
        0,
        4,
    ),
    div(139, "dout_cmu_tpu_uart", "gout_cmu_tpu_uart", 0x18f4, 0, 4),
    div(
        140,
        "dout_cmu_cmu_boost",
        "gout_cmu_cmu_boost",
        0x18f8,
        0,
        2,
    ),
    div(141, "dout_cmu_cmuref", "gout_cmu_cmuref", 0x18fc, 0, 2),
    div(
        142,
        "dout_cmu_shared0_div2",
        "mout_pll_shared0",
        0x1900,
        0,
        1,
    ),
    div(
        143,
        "dout_cmu_shared0_div3",
        "mout_pll_shared0",
        0x1904,
        0,
        2,
    ),
    div(
        144,
        "dout_cmu_shared0_div4",
        "dout_cmu_shared0_div2",
        0x1908,
        0,
        1,
    ),
    div(
        145,
        "dout_cmu_shared0_div5",
        "mout_pll_shared0",
        0x190c,
        0,
        3,
    ),
    div(
        146,
        "dout_cmu_shared1_div2",
        "mout_pll_shared1",
        0x1910,
        0,
        1,
    ),
    div(
        147,
        "dout_cmu_shared1_div3",
        "mout_pll_shared1",
        0x1914,
        0,
        2,
    ),
    div(
        148,
        "dout_cmu_shared1_div4",
        "mout_pll_shared1",
        0x1918,
        0,
        1,
    ),
    div(
        149,
        "dout_cmu_shared2_div2",
        "mout_pll_shared2",
        0x191c,
        0,
        1,
    ),
    div(
        150,
        "dout_cmu_shared3_div2",
        "mout_pll_shared3",
        0x1920,
        0,
        1,
    ),
    gate(151, "gout_cmu_bus0_boost", "mout_cmu_boost_option1", 0x2000),
    gate(152, "gout_cmu_bus1_boost", "mout_cmu_boost_option1", 0x2004),
    gate(153, "gout_cmu_bus2_boost", "mout_cmu_boost_option1", 0x2008),
    gate(154, "gout_cmu_core_boost", "mout_cmu_boost_option1", 0x200c),
    gate(
        155,
        "gout_cmu_cpucl0_boost",
        "mout_cmu_boost_option1",
        0x2010,
    ),
    gate(
        156,
        "gout_cmu_cpucl1_boost",
        "mout_cmu_boost_option1",
        0x2014,
    ),
    gate(
        157,
        "gout_cmu_cpucl2_boost",
        "mout_cmu_boost_option1",
        0x2018,
    ),
    gate(158, "gout_cmu_mif_boost", "mout_cmu_boost_option1", 0x201c),
    gate(159, "gout_cmu_mif_switch", "mout_cmu_mif_switch", 0x2020),
    gate(160, "gout_cmu_bo_bus", "mout_cmu_bo_bus", 0x2024),
    gate(161, "gout_cmu_bus0_bus", "mout_cmu_bus0_bus", 0x2028),
    gate(162, "gout_cmu_bus1_bus", "mout_cmu_bus1_bus", 0x202c),
    gate(163, "gout_cmu_bus2_bus", "mout_cmu_bus2_bus", 0x2030),
    gate(164, "gout_cmu_cis_clk0", "mout_cmu_cis_clk0", 0x2034),
    gate(165, "gout_cmu_cis_clk1", "mout_cmu_cis_clk1", 0x2038),
    gate(166, "gout_cmu_cis_clk2", "mout_cmu_cis_clk2", 0x203c),
    gate(167, "gout_cmu_cis_clk3", "mout_cmu_cis_clk3", 0x2040),
    gate(168, "gout_cmu_cis_clk4", "mout_cmu_cis_clk4", 0x2044),
    gate(169, "gout_cmu_cis_clk5", "mout_cmu_cis_clk5", 0x2048),
    gate(170, "gout_cmu_cis_clk6", "mout_cmu_cis_clk6", 0x204c),
    gate(171, "gout_cmu_cis_clk7", "mout_cmu_cis_clk7", 0x2050),
    gate(172, "gout_cmu_cmu_boost", "mout_cmu_cmu_boost", 0x2054),
    gate(173, "gout_cmu_core_bus", "mout_cmu_core_bus", 0x2058),
    gate(174, "gout_cmu_cpucl0_dbg", "mout_cmu_cpucl0_dbg", 0x205c),
    gate(
        175,
        "gout_cmu_cpucl0_switch",
        "mout_cmu_cpucl0_switch",
        0x2060,
    ),
    gate(
        176,
        "gout_cmu_cpucl1_switch",
        "mout_cmu_cpucl1_switch",
        0x2064,
    ),
    gate(
        177,
        "gout_cmu_cpucl2_switch",
        "mout_cmu_cpucl2_switch",
        0x2068,
    ),
    gate(178, "gout_cmu_csis_bus", "mout_cmu_csis_bus", 0x206c),
    gate(179, "gout_cmu_disp_bus", "mout_cmu_disp_bus", 0x2070),
    gate(180, "gout_cmu_dns_bus", "mout_cmu_dns_bus", 0x2074),
    gate(181, "gout_cmu_dpu_bus", "mout_cmu_dpu_bus", 0x2078),
    gate(182, "gout_cmu_eh_bus", "mout_cmu_eh_bus", 0x207c),
    gate(183, "gout_cmu_g2d_g2d", "mout_cmu_g2d_g2d", 0x2080),
    gate(184, "gout_cmu_g2d_mscl", "mout_cmu_g2d_mscl", 0x2084),
    gate(185, "gout_cmu_g3aa_g3aa", "mout_cmu_g3aa_g3aa", 0x2088),
    gate(186, "gout_cmu_g3d_busd", "mout_cmu_g3d_busd", 0x208c),
    gate(187, "gout_cmu_g3d_glb", "mout_cmu_g3d_glb", 0x2090),
    gate(188, "gout_cmu_g3d_switch", "mout_cmu_g3d_switch", 0x2094),
    gate(189, "gout_cmu_gdc_gdc0", "mout_cmu_gdc_gdc0", 0x2098),
    gate(190, "gout_cmu_gdc_gdc1", "mout_cmu_gdc_gdc1", 0x209c),
    gate(191, "gout_cmu_gdc_scsc", "mout_cmu_gdc_scsc", 0x20a0),
    gate(192, "gout_cmu_hpm", "mout_cmu_hpm", 0x20a4),
    gate(193, "gout_cmu_hsi0_bus", "mout_cmu_hsi0_bus", 0x20a8),
    gate(194, "gout_cmu_hsi0_dpgtc", "mout_cmu_hsi0_dpgtc", 0x20ac),
    gate(
        195,
        "gout_cmu_hsi0_usb31drd",
        "mout_cmu_hsi0_usb31drd",
        0x20b0,
    ),
    gate(
        196,
        "gout_cmu_hsi0_usbdpdbg",
        "mout_cmu_hsi0_usbdpdbg",
        0x20b4,
    ),
    gate(197, "gout_cmu_hsi1_bus", "mout_cmu_hsi1_bus", 0x20b8),
    gate(198, "gout_cmu_hsi1_pcie", "mout_cmu_hsi1_pcie", 0x20bc),
    gate(199, "gout_cmu_hsi2_bus", "mout_cmu_hsi2_bus", 0x20c0),
    gate(
        200,
        "gout_cmu_hsi2_mmc_card",
        "mout_cmu_hsi2_mmc_card",
        0x20c4,
    ),
    gate(201, "gout_cmu_hsi2_pcie", "mout_cmu_hsi2_pcie", 0x20c8),
    gate(
        202,
        "gout_cmu_hsi2_ufs_embd",
        "mout_cmu_hsi2_ufs_embd",
        0x20cc,
    ),
    gate(203, "gout_cmu_ipp_bus", "mout_cmu_ipp_bus", 0x20d0),
    gate(204, "gout_cmu_itp_bus", "mout_cmu_itp_bus", 0x20d4),
    gate(205, "gout_cmu_mcsc_itsc", "mout_cmu_mcsc_itsc", 0x20d8),
    gate(206, "gout_cmu_mcsc_mcsc", "mout_cmu_mcsc_mcsc", 0x20dc),
    gate(207, "gout_cmu_mfc_mfc", "mout_cmu_mfc_mfc", 0x20e0),
    gate(208, "gout_cmu_mif_busp", "mout_cmu_mif_busp", 0x20e4),
    gate(209, "gout_cmu_misc_bus", "mout_cmu_misc_bus", 0x20e8),
    gate(210, "gout_cmu_misc_sss", "mout_cmu_misc_sss", 0x20ec),
    gate(211, "gout_cmu_pdp_bus", "mout_cmu_pdp_bus", 0x20f0),
    gate(212, "gout_cmu_pdp_vra", "mout_cmu_pdp_vra", 0x20f4),
    gate(213, "gout_cmu_g3aa", "mout_cmu_g3aa_g3aa", 0x2088),
    gate(214, "gout_cmu_peric0_bus", "mout_cmu_peric0_bus", 0x20f8),
    gate(215, "gout_cmu_peric0_ip", "mout_cmu_peric0_ip", 0x20fc),
    gate(216, "gout_cmu_peric1_bus", "mout_cmu_peric1_bus", 0x2100),
    gate(217, "gout_cmu_peric1_ip", "mout_cmu_peric1_ip", 0x2104),
    gate(218, "gout_cmu_tnr_bus", "mout_cmu_tnr_bus", 0x2108),
    gate(219, "gout_cmu_top_cmuref", "mout_cmu_top_cmuref", 0x210c),
    gate(220, "gout_cmu_tpu_bus", "mout_cmu_tpu_bus", 0x2110),
    gate(221, "gout_cmu_tpu_tpu", "mout_cmu_tpu_tpu", 0x2114),
    gate(222, "gout_cmu_tpu_tpuctl", "mout_cmu_tpu_tpuctl", 0x2118),
    gate(223, "gout_cmu_tpu_uart", "mout_cmu_tpu_uart", 0x211c),
];

/// CMU_APM descriptors, ids 1..=71 (`google,gs101.h`).
static APM_CLOCKS: &[ClockDesc] = &[
    mux(
        1,
        "mout_apm_func",
        0x1000,
        4,
        1,
        &["oscclk", "mout_apm_funcsrc", "pad_clk_apm", "oscclk"],
    ),
    mux(
        2,
        "mout_apm_funcsrc",
        0x1004,
        3,
        1,
        &["pll_alv_div2_apm", "pll_alv_div4_apm", "pll_alv_div16_apm"],
    ),
    div(3, "dout_apm_boost", "gout_apm_func", 0x1800, 0, 1),
    div(4, "dout_apm_usi0_uart", "gout_apm_func", 0x1804, 0, 7),
    div(5, "dout_apm_usi0_usi", "gout_apm_func", 0x1808, 0, 7),
    div(6, "dout_apm_usi1_uart", "gout_apm_func", 0x180c, 0, 7),
    gate(7, "gout_apm_apm_cmu_apm_pclk", "mout_apm_func", 0x2000),
    gate(8, "gout_bus0_boost_option1", "dout_apm_boost", 0x2004),
    gate(9, "gout_cmu_boost_option1", "dout_apm_boost", 0x2008),
    gate(10, "gout_core_boost_option1", "dout_apm_boost", 0x200c),
    gate(11, "gout_apm_func", "mout_apm_func", 0x2010),
    gate(
        12,
        "gout_apm_apbif_gpio_alive_pclk",
        "gout_apm_func",
        0x2014,
    ),
    gate(
        13,
        "gout_apm_apbif_gpio_far_alive_pclk",
        "gout_apm_func",
        0x2018,
    ),
    gate(14, "gout_apm_apbif_pmu_alive_pclk", "gout_apm_func", 0x201c),
    gate(15, "gout_apm_apbif_rtc_pclk", "gout_apm_func", 0x2020),
    gate(16, "gout_apm_apbif_trtc_pclk", "gout_apm_func", 0x2024),
    gate(
        17,
        "gout_apm_apm_usi0_uart_ipclk",
        "dout_apm_usi0_uart",
        0x2028,
    ),
    gate(18, "gout_apm_apm_usi0_uart_pclk", "gout_apm_func", 0x202c),
    gate(
        19,
        "gout_apm_apm_usi0_usi_ipclk",
        "dout_apm_usi0_usi",
        0x2030,
    ),
    gate(20, "gout_apm_apm_usi0_usi_pclk", "gout_apm_func", 0x2034),
    gate(
        21,
        "gout_apm_apm_usi1_uart_ipclk",
        "dout_apm_usi1_uart",
        0x2038,
    ),
    gate(22, "gout_apm_apm_usi1_uart_pclk", "gout_apm_func", 0x203c),
    gate(23, "gout_apm_d_tzpc_apm_pclk", "gout_apm_func", 0x2040),
    gate(24, "gout_apm_gpc_apm_pclk", "gout_apm_func", 0x2044),
    gate(
        25,
        "gout_apm_grebeintegration_hclk",
        "gout_apm_func",
        0x2048,
    ),
    gate(26, "gout_apm_intmem_aclk", "gout_apm_func", 0x204c),
    gate(27, "gout_apm_intmem_pclk", "gout_apm_func", 0x2050),
    gate(28, "gout_apm_lhm_axi_g_swd_i_clk", "gout_apm_func", 0x2054),
    gate(
        29,
        "gout_apm_lhm_axi_p_aocapm_i_clk",
        "gout_apm_func",
        0x2058,
    ),
    gate(30, "gout_apm_lhm_axi_p_apm_i_clk", "gout_apm_func", 0x205c),
    gate(31, "gout_apm_lhs_axi_d_apm_i_clk", "gout_apm_func", 0x2060),
    gate(
        32,
        "gout_apm_lhs_axi_g_dbgcore_i_clk",
        "gout_apm_func",
        0x2064,
    ),
    gate(
        33,
        "gout_apm_lhs_axi_g_scan2dram_i_clk",
        "gout_apm_func",
        0x2068,
    ),
    gate(34, "gout_apm_mailbox_apm_aoc_pclk", "gout_apm_func", 0x206c),
    gate(35, "gout_apm_mailbox_apm_ap_pclk", "gout_apm_func", 0x2070),
    gate(36, "gout_apm_mailbox_apm_gsa_pclk", "gout_apm_func", 0x2074),
    gate(37, "gout_apm_mailbox_apm_swd_pclk", "gout_apm_func", 0x207c),
    gate(38, "gout_apm_mailbox_apm_tpu_pclk", "gout_apm_func", 0x2080),
    gate(39, "gout_apm_mailbox_ap_aoc_pclk", "gout_apm_func", 0x2084),
    gate(
        40,
        "gout_apm_mailbox_ap_dbgcore_pclk",
        "gout_apm_func",
        0x2088,
    ),
    gate(41, "gout_apm_pmu_intr_gen_pclk", "gout_apm_func", 0x208c),
    gate(42, "gout_apm_rom_crc32_host_aclk", "gout_apm_func", 0x2090),
    gate(43, "gout_apm_rom_crc32_host_pclk", "gout_apm_func", 0x2094),
    gate(44, "gout_apm_clk_apm_bus_clk", "gout_apm_func", 0x2098),
    gate(
        45,
        "gout_apm_clk_apm_usi0_uart_clk",
        "dout_apm_usi0_uart",
        0x209c,
    ),
    gate(
        46,
        "gout_apm_clk_apm_usi0_usi_clk",
        "dout_apm_usi0_usi",
        0x20a0,
    ),
    gate(
        47,
        "gout_apm_clk_apm_usi1_uart_clk",
        "dout_apm_usi1_uart",
        0x20a4,
    ),
    gate(48, "gout_apm_speedy_apm_pclk", "gout_apm_func", 0x20a8),
    gate(49, "gout_apm_speedy_sub_apm_pclk", "gout_apm_func", 0x20ac),
    gate(50, "gout_apm_ssmt_d_apm_aclk", "gout_apm_func", 0x20b0),
    gate(51, "gout_apm_ssmt_d_apm_pclk", "gout_apm_func", 0x20b4),
    gate(52, "gout_apm_ssmt_g_dbgcore_aclk", "gout_apm_func", 0x20b8),
    gate(53, "gout_apm_ssmt_g_dbgcore_pclk", "gout_apm_func", 0x20bc),
    gate(
        54,
        "gout_apm_ss_dbgcore_ss_dbgcore_hclk",
        "gout_apm_func",
        0x20c0,
    ),
    gate(55, "gout_apm_sysmmu_d_apm_clk_s2", "gout_apm_func", 0x20c4),
    gate(56, "gout_apm_sysreg_apm_pclk", "gout_apm_func", 0x20cc),
    gate(57, "gout_apm_uasc_apm_aclk", "gout_apm_func", 0x20d0),
    gate(58, "gout_apm_uasc_apm_pclk", "gout_apm_func", 0x20d4),
    gate(59, "gout_apm_uasc_dbgcore_aclk", "gout_apm_func", 0x20d8),
    gate(60, "gout_apm_uasc_dbgcore_pclk", "gout_apm_func", 0x20dc),
    gate(61, "gout_apm_uasc_g_swd_aclk", "gout_apm_func", 0x20e0),
    gate(62, "gout_apm_uasc_g_swd_pclk", "gout_apm_func", 0x20e4),
    gate(63, "gout_apm_uasc_p_aocapm_aclk", "gout_apm_func", 0x20e8),
    gate(64, "gout_apm_uasc_p_aocapm_pclk", "gout_apm_func", 0x20ec),
    gate_critical(65, "gout_apm_uasc_p_apm_aclk", "gout_apm_func", 0x20f0),
    gate_critical(66, "gout_apm_uasc_p_apm_pclk", "gout_apm_func", 0x20f4),
    gate(67, "gout_apm_wdt_apm_pclk", "gout_apm_func", 0x20f8),
    gate_critical(68, "gout_apm_xiu_dp_apm_aclk", "gout_apm_func", 0x20fc),
    fixed(69, "pll_alv_div2_apm", 393_216_000),
    fixed(70, "pll_alv_div4_apm", 196_608_000),
    fixed(71, "pll_alv_div16_apm", 49_152_000),
];

/// CMU_MISC descriptors, ids 1..=74 (`google,gs101.h`).
/// Ids 13, 14 and 30 have gate registers in the Linux
/// register map but no gate-table entry (hence no stated
/// parent): their parent is empty, so their rate is
/// `RateUnknown` while the known gate bit still works.
static MISC_CLOCKS: &[ClockDesc] = &[
    mux(
        1,
        "mout_misc_bus_user",
        0x0600,
        4,
        1,
        &["oscclk", "dout_cmu_misc_bus"],
    ),
    mux(
        2,
        "mout_misc_sss_user",
        0x0610,
        4,
        1,
        &["oscclk", "dout_cmu_misc_sss"],
    ),
    mux(
        3,
        "mout_misc_gic",
        0x1000,
        0,
        0,
        &["dout_misc_gic", "oscclk"],
    ),
    div(4, "dout_misc_busp", "mout_misc_bus_user", 0x1800, 0, 3),
    div(5, "dout_misc_gic", "mout_misc_bus_user", 0x1804, 0, 3),
    gate(6, "gout_misc_misc_cmu_misc_pclk", "dout_misc_busp", 0x2000),
    gate(7, "gout_misc_otp_con_bira_i_oscclk", "oscclk", 0x2004),
    gate(8, "gout_misc_otp_con_bisr_i_oscclk", "oscclk", 0x2008),
    gate(9, "gout_misc_otp_con_top_i_oscclk", "oscclk", 0x200c),
    gate(10, "gout_misc_clk_misc_oscclk_clk", "oscclk", 0x2010),
    gate(
        11,
        "gout_misc_adm_ahb_sss_hclkm",
        "mout_misc_sss_user",
        0x2014,
    ),
    gate(
        12,
        "gout_misc_ad_apb_dit_pclkm",
        "mout_misc_bus_user",
        0x2018,
    ),
    gate(13, "gout_misc_ad_apb_puf_pclkm", "", 0x201c),
    gate(14, "gout_misc_dit_iclkl2a", "", 0x2020),
    gate(15, "gout_misc_d_tzpc_misc_pclk", "dout_misc_busp", 0x2024),
    gate(16, "gout_misc_gic_gicclk", "mout_misc_gic", 0x2028),
    gate(17, "gout_misc_gpc_misc_pclk", "dout_misc_busp", 0x202c),
    gate(
        18,
        "gout_misc_lhm_ast_icc_cpugic_i_clk",
        "mout_misc_gic",
        0x2030,
    ),
    gate(
        19,
        "gout_misc_lhm_axi_d_sss_i_clk",
        "mout_misc_bus_user",
        0x2034,
    ),
    gate(20, "gout_misc_lhm_axi_p_gic_i_clk", "mout_misc_gic", 0x2038),
    gate(
        21,
        "gout_misc_lhm_axi_p_misc_i_clk",
        "dout_misc_busp",
        0x203c,
    ),
    gate(
        22,
        "gout_misc_lhs_acel_d_misc_i_clk",
        "mout_misc_bus_user",
        0x2040,
    ),
    gate(
        23,
        "gout_misc_lhs_ast_iri_giccpu_i_clk",
        "mout_misc_gic",
        0x2044,
    ),
    gate(
        24,
        "gout_misc_lhs_axi_d_sss_i_clk",
        "mout_misc_sss_user",
        0x2048,
    ),
    gate(25, "gout_misc_mct_pclk", "dout_misc_busp", 0x204c),
    gate(26, "gout_misc_otp_con_bira_pclk", "dout_misc_busp", 0x2050),
    gate(27, "gout_misc_otp_con_bisr_pclk", "dout_misc_busp", 0x2054),
    gate(28, "gout_misc_otp_con_top_pclk", "dout_misc_busp", 0x2058),
    gate(29, "gout_misc_pdma_aclk", "mout_misc_bus_user", 0x205c),
    gate(30, "gout_misc_ppmu_dma_aclk", "", 0x2060),
    gate(31, "gout_misc_ppmu_misc_aclk", "mout_misc_bus_user", 0x2064),
    gate(32, "gout_misc_ppmu_misc_pclk", "dout_misc_busp", 0x2068),
    gate(33, "gout_misc_puf_i_clk", "mout_misc_sss_user", 0x206c),
    gate(34, "gout_misc_qe_dit_aclk", "mout_misc_bus_user", 0x2070),
    gate(35, "gout_misc_qe_dit_pclk", "dout_misc_busp", 0x2074),
    gate(36, "gout_misc_qe_pdma_aclk", "mout_misc_bus_user", 0x2078),
    gate(37, "gout_misc_qe_pdma_pclk", "dout_misc_busp", 0x207c),
    gate(
        38,
        "gout_misc_qe_ppmu_dma_aclk",
        "mout_misc_bus_user",
        0x2080,
    ),
    gate(39, "gout_misc_qe_ppmu_dma_pclk", "dout_misc_busp", 0x2084),
    gate(40, "gout_misc_qe_rtic_aclk", "mout_misc_bus_user", 0x2088),
    gate(41, "gout_misc_qe_rtic_pclk", "dout_misc_busp", 0x208c),
    gate(42, "gout_misc_qe_spdma_aclk", "mout_misc_bus_user", 0x2090),
    gate(43, "gout_misc_qe_spdma_pclk", "dout_misc_busp", 0x2094),
    gate(44, "gout_misc_qe_sss_aclk", "mout_misc_sss_user", 0x2098),
    gate(45, "gout_misc_qe_sss_pclk", "dout_misc_busp", 0x209c),
    gate(
        46,
        "gout_misc_clk_misc_busd_clk",
        "mout_misc_bus_user",
        0x20a0,
    ),
    gate(47, "gout_misc_clk_misc_busp_clk", "dout_misc_busp", 0x20a4),
    gate(48, "gout_misc_clk_misc_gic_clk", "mout_misc_gic", 0x20a8),
    gate(
        49,
        "gout_misc_clk_misc_sss_clk",
        "mout_misc_sss_user",
        0x20ac,
    ),
    gate(50, "gout_misc_rtic_i_aclk", "mout_misc_bus_user", 0x20b0),
    gate(51, "gout_misc_rtic_i_pclk", "dout_misc_busp", 0x20b4),
    gate(52, "gout_misc_spdma_aclk", "mout_misc_bus_user", 0x20b8),
    gate(53, "gout_misc_ssmt_dit_aclk", "mout_misc_bus_user", 0x20bc),
    gate(54, "gout_misc_ssmt_dit_pclk", "dout_misc_busp", 0x20c0),
    gate(55, "gout_misc_ssmt_pdma_aclk", "mout_misc_bus_user", 0x20c4),
    gate(56, "gout_misc_ssmt_pdma_pclk", "dout_misc_busp", 0x20c8),
    gate(
        57,
        "gout_misc_ssmt_ppmu_dma_aclk",
        "mout_misc_bus_user",
        0x20cc,
    ),
    gate(58, "gout_misc_ssmt_ppmu_dma_pclk", "dout_misc_busp", 0x20d0),
    gate(59, "gout_misc_ssmt_rtic_aclk", "mout_misc_bus_user", 0x20d4),
    gate(60, "gout_misc_ssmt_rtic_pclk", "dout_misc_busp", 0x20d8),
    gate(
        61,
        "gout_misc_ssmt_spdma_aclk",
        "mout_misc_bus_user",
        0x20dc,
    ),
    gate(62, "gout_misc_ssmt_spdma_pclk", "dout_misc_busp", 0x20e0),
    gate(63, "gout_misc_ssmt_sss_aclk", "mout_misc_bus_user", 0x20e4),
    gate(64, "gout_misc_ssmt_sss_pclk", "dout_misc_busp", 0x20e8),
    gate(65, "gout_misc_sss_i_aclk", "mout_misc_bus_user", 0x20ec),
    gate(66, "gout_misc_sss_i_pclk", "dout_misc_busp", 0x20f0),
    gate(
        67,
        "gout_misc_sysmmu_misc_clk_s2",
        "mout_misc_bus_user",
        0x20f4,
    ),
    gate(
        68,
        "gout_misc_sysmmu_sss_clk_s1",
        "mout_misc_sss_user",
        0x20f8,
    ),
    gate(69, "gout_misc_sysreg_misc_pclk", "dout_misc_busp", 0x20fc),
    gate(70, "gout_misc_tmu_sub_pclk", "dout_misc_busp", 0x2100),
    gate(71, "gout_misc_tmu_top_pclk", "dout_misc_busp", 0x2104),
    gate(72, "gout_misc_wdt_cluster0_pclk", "dout_misc_busp", 0x2108),
    gate(73, "gout_misc_wdt_cluster1_pclk", "dout_misc_busp", 0x210c),
    gate(
        74,
        "gout_misc_xiu_d_misc_aclk",
        "mout_misc_bus_user",
        0x2110,
    ),
];

// ── Devicetree discovery and probe ────────────────────────────────

/// One parsed DT clock-controller node, `reg` translated
/// through ancestor `ranges`.
#[derive(Clone, Debug, PartialEq, Eq)]
pub struct DtGs201 {
    /// Full node path, e.g. `/clock-controller@1e080000`.
    pub path: String,
    /// Translated register base.
    pub reg: u64,
    /// Register window size.
    pub reg_size: u64,
    /// The node's phandle: the provider registry key every
    /// consumer's `clocks` entry names.
    pub phandle: u32,
    /// Which controller the compatible selects.
    pub kind: CmuKind,
    /// Vendor node only: `acpm-ipc-channel`, when stated.
    pub acpm_ipc_channel: Option<u32>,
    /// `samsung,sysreg` phandle (HWACG block), when stated.
    pub sysreg_phandle: Option<u32>,
    /// External parents from `clocks`/`clock-names`, already
    /// mapped to internal Linux clock names.
    pub parents: Vec<ParentClock>,
}

/// Why DT discovery declined a node.
#[derive(Copy, Clone, Debug, PartialEq, Eq)]
pub enum DtError {
    /// `reg` missing, untranslatable, or smaller than the
    /// window this driver touches.
    BadReg,
    /// `#clock-cells` missing or not 1 (the binding's const).
    BadClockCells,
    /// No `phandle`: consumers could never name this provider.
    NoPhandle,
    /// Leaf CMU without the binding-required
    /// `samsung,sysreg` phandle.
    MissingSysreg,
}

fn kind_of(props: fdt::PropIter<'_>) -> Option<CmuKind> {
    for (name, value) in props {
        if name != "compatible" {
            continue;
        }
        for (compat, kind) in [
            (COMPATIBLE_GS101_CMU_TOP, CmuKind::Top),
            (COMPATIBLE_GS201_CMU_TOP, CmuKind::Top),
            (COMPATIBLE_GS101_CMU_APM, CmuKind::Apm),
            (COMPATIBLE_GS201_CMU_APM, CmuKind::Apm),
            (COMPATIBLE_GS101_CMU_MISC, CmuKind::Misc),
            (COMPATIBLE_GS201_CMU_MISC, CmuKind::Misc),
            (COMPATIBLE_GS101_CMU_PERIC0, CmuKind::Peric0),
            (COMPATIBLE_GS201_CMU_PERIC0, CmuKind::Peric0),
            (COMPATIBLE_GS101_CMU_PERIC1, CmuKind::Peric1),
            (COMPATIBLE_GS201_CMU_PERIC1, CmuKind::Peric1),
            (COMPATIBLE_GS101_CMU_HSI0, CmuKind::Hsi0),
            (COMPATIBLE_GS201_CMU_HSI0, CmuKind::Hsi0),
            (COMPATIBLE_GS101_CMU_HSI2, CmuKind::Hsi2),
            (COMPATIBLE_GS201_CMU_HSI2, CmuKind::Hsi2),
            (COMPATIBLE_GS101_CMU_DPU, CmuKind::Dpu),
            (COMPATIBLE_GS201_CMU_DPU, CmuKind::Dpu),
            (COMPATIBLE_VENDOR, CmuKind::Vendor),
        ] {
            if fdt::compatible_matches(value, compat) {
                return Some(kind);
            }
        }
    }
    None
}

/// Map a DT `clock-names` entry to the internal Linux clock
/// name it feeds. Unmapped names keep their DT spelling, so
/// a tree that names parents by their Linux names also works.
fn parent_name(kind: CmuKind, dt_name: &str) -> String {
    let mapped = match (kind, dt_name) {
        (_, "oscclk") => "oscclk",
        (CmuKind::Top, "boost-option1") => "gout_cmu_boost_option1",
        (CmuKind::Misc, "bus") => "dout_cmu_misc_bus",
        (CmuKind::Misc, "sss") => "dout_cmu_misc_sss",
        _ => dt_name,
    };
    String::from(mapped)
}

/// Find and parse every enabled GS201/GS101 clock-controller
/// node in `blob`, in tree order. Nodes that match a
/// compatible but are malformed come back as `Err` entries so
/// the probe can refuse them loudly instead of binding a
/// guessed window.
pub fn find_dt(blob: &[u8]) -> Vec<(String, Result<DtGs201, DtError>)> {
    let mut found = Vec::new();
    fdt::walk_with_translation(blob, |path, props, cells, translator| {
        if fdt::node_status(props) != fdt::Status::Okay {
            return;
        }
        let Some(kind) = kind_of(props) else {
            return;
        };
        let mut reg = None;
        let mut clock_cells = None;
        let mut clocks = None;
        let mut clock_names = None;
        let mut acpm_ipc_channel = None;
        let mut sysreg_phandle = None;
        for (name, value) in props {
            match name {
                "reg" => reg = translator.translate_reg(cells, value, 0),
                "#clock-cells" => {
                    clock_cells = value
                        .get(..4)
                        .map(|c| u32::from_be_bytes([c[0], c[1], c[2], c[3]]));
                }
                "clocks" => clocks = Some(Vec::from(value)),
                "clock-names" => clock_names = Some(Vec::from(value)),
                "acpm-ipc-channel" => {
                    acpm_ipc_channel = value
                        .get(..4)
                        .map(|c| u32::from_be_bytes([c[0], c[1], c[2], c[3]]));
                }
                "samsung,sysreg" => {
                    sysreg_phandle = value
                        .get(..4)
                        .map(|c| u32::from_be_bytes([c[0], c[1], c[2], c[3]]));
                }
                _ => {}
            }
        }
        let mut full = String::new();
        for i in 0..path.depth() as usize {
            full.push('/');
            full.push_str(path.segment(i).unwrap_or(""));
        }
        // External parents: decode `clocks` generically; a
        // malformed parent list leaves parents unwired (rates
        // that need them are RateUnknown), it does not block
        // registration — gating still works.
        let parents = clocks
            .and_then(|raw| {
                narf_clk::parse_dt_clocks(&raw, clock_names.as_deref(), |phandle| {
                    narf_clk::dt_provider_cells(blob, phandle).or(Some(0))
                })
                .ok()
            })
            .map(|specs| {
                specs
                    .into_iter()
                    .enumerate()
                    .map(|(index, spec)| {
                        let name = match spec.name.as_deref() {
                            Some(dt_name) => parent_name(kind, dt_name),
                            // Linux's parent order puts oscclk
                            // first for CMU_TOP/APM; MISC parents
                            // must be named to be trusted.
                            None if index == 0 && kind != CmuKind::Misc => String::from("oscclk"),
                            // Leaf parents keep binding order
                            // when unnamed: oscclk, bus, ...
                            None if kind.is_leaf() => kind
                                .binding_parent_names()
                                .get(index)
                                .map(|name| String::from(*name))
                                .unwrap_or_default(),
                            None => String::new(),
                        };
                        ParentClock::dt(name, spec.phandle, spec.cells)
                    })
                    .collect()
            })
            .unwrap_or_default();
        let entry = parse_dt_node(RawDtNode {
            path: full.clone(),
            reg,
            clock_cells,
            phandle: fdt::prop_phandle(props),
            kind,
            acpm_ipc_channel,
            sysreg_phandle,
            parents,
        });
        found.push((full, entry));
    });
    found
}

/// Unvalidated DT node fields, as walked.
struct RawDtNode {
    path: String,
    reg: Option<(u64, u64)>,
    clock_cells: Option<u32>,
    phandle: Option<u32>,
    kind: CmuKind,
    acpm_ipc_channel: Option<u32>,
    sysreg_phandle: Option<u32>,
    parents: Vec<ParentClock>,
}

fn parse_dt_node(raw: RawDtNode) -> Result<DtGs201, DtError> {
    let RawDtNode {
        path,
        reg,
        clock_cells,
        phandle,
        kind,
        acpm_ipc_channel,
        sysreg_phandle,
        parents,
    } = raw;
    // The vendor and leaf providers never touch registers,
    // so their windows only have to exist; table-driven
    // CMUs must cover every register the tables name.
    let min_window = if kind == CmuKind::Vendor || kind.is_leaf() {
        4
    } else {
        REG_WINDOW_MIN
    };
    // The binding requires `samsung,sysreg` on leaf CMUs;
    // without it the HWACG seam has nothing to model and
    // the node is refused rather than half-bound.
    if kind.is_leaf() && sysreg_phandle.is_none() {
        return Err(DtError::MissingSysreg);
    }
    let (reg, reg_size) = reg
        .filter(|(_, size)| *size >= min_window)
        .ok_or(DtError::BadReg)?;
    if clock_cells != Some(1) {
        return Err(DtError::BadClockCells);
    }
    let phandle = phandle.ok_or(DtError::NoPhandle)?;
    Ok(DtGs201 {
        path,
        reg,
        reg_size,
        phandle,
        kind,
        acpm_ipc_channel,
        sysreg_phandle,
        parents,
    })
}

static BOUND: IrqSafeSpinLock<Vec<DtGs201>> = IrqSafeSpinLock::new(Vec::new());

/// Bound clock-controller nodes, in probe order.
pub fn bound() -> Vec<DtGs201> {
    BOUND.lock().clone()
}

/// Register the DT matches. The Stage::Device `probe_all_dt`
/// walk binds enabled nodes in tree order; parent rates
/// resolve lazily by phandle, so a CMU_MISC that probes
/// before CMU_TOP still rates correctly once both exist. On
/// a tree without these nodes nothing binds.
pub fn register_dt_driver() {
    narf_bus::register_dt_driver(narf_bus::DtMatch {
        name: "gs201-clk",
        compatible: &[
            COMPATIBLE_GS101_CMU_TOP,
            COMPATIBLE_GS101_CMU_APM,
            COMPATIBLE_GS101_CMU_MISC,
            COMPATIBLE_GS201_CMU_TOP,
            COMPATIBLE_GS201_CMU_APM,
            COMPATIBLE_GS201_CMU_MISC,
            COMPATIBLE_GS101_CMU_PERIC0,
            COMPATIBLE_GS101_CMU_PERIC1,
            COMPATIBLE_GS101_CMU_HSI0,
            COMPATIBLE_GS101_CMU_HSI2,
            COMPATIBLE_GS101_CMU_DPU,
            COMPATIBLE_GS201_CMU_PERIC0,
            COMPATIBLE_GS201_CMU_PERIC1,
            COMPATIBLE_GS201_CMU_HSI0,
            COMPATIBLE_GS201_CMU_HSI2,
            COMPATIBLE_GS201_CMU_DPU,
            COMPATIBLE_VENDOR,
        ],
        probe: dt_probe,
    });
}

fn dt_probe(blob: &'static [u8], path: &str) -> Result<(), narf_bus::ProbeError> {
    let node = find_dt(blob)
        .into_iter()
        .find(|(node_path, _)| node_path == path)
        .map(|(_, entry)| entry)
        .ok_or(narf_bus::ProbeError::NotForThisDriver)?
        .map_err(|_| narf_bus::ProbeError::BadDevice)?;
    if BOUND.lock().iter().any(|bound| bound.path == node.path) {
        return Ok(());
    }
    // Fixed clocks first, so oscclk parents resolve.
    narf_clk::register_dt_fixed_clocks(blob);
    if node.kind == CmuKind::Vendor {
        // No MMIO claim: the vendor block is ACPM-shared and
        // this provider never touches it.
        let provider = VendorProvider {
            acpm_ipc_channel: node.acpm_ipc_channel,
        };
        let _ = writeln!(
            narf_console::Writer,
            "  gs201-clk {}: vendor clock node bound (ACPM channel {:?}), \
             unknown ids never gated",
            node.path,
            node.acpm_ipc_channel,
        );
        narf_clk::register_provider(node.phandle, narf_lib::sync::shared_arc(provider));
        BOUND.lock().push(node);
        return Ok(());
    }
    if node.kind.is_leaf() {
        // No MMIO claim: leaf tables are not evidenced for
        // GS201 yet (see LeafProvider), so nothing here may
        // touch the window or the sysreg block.
        let provider = LeafProvider {
            kind: node.kind,
            parents: node.parents.clone(),
            hwacg: HwacgSeam {
                sysreg_phandle: node.sysreg_phandle,
            },
        };
        let _ = writeln!(
            narf_console::Writer,
            "  gs201-clk {}: {:?} leaf CMU bound ({} parents, sysreg {:?}, \
             unknown ids never gated, HWACG bootloader-left)",
            node.path,
            node.kind,
            node.parents.len(),
            node.sysreg_phandle,
        );
        narf_clk::register_provider(node.phandle, narf_lib::sync::shared_arc(provider));
        BOUND.lock().push(node);
        return Ok(());
    }
    // SAFETY: the DT node is this driver's exclusive claim
    // (the bus DT-match registry binds a node at most once)
    // and `reg` is the firmware-described register window,
    // at least REG_WINDOW_MIN bytes.
    let region = unsafe { narf_bus::claim_mmio(node.reg, node.reg_size, path) }
        .map_err(|_| narf_bus::ProbeError::BadDevice)?
        .keep();
    let provider = CmuProvider::new(
        Mmio {
            va: region.virt as usize,
        },
        node.kind,
        node.parents.clone(),
    );
    let _ = writeln!(
        narf_console::Writer,
        "  gs201-clk {}: {:?} bound at {:#x} ({} clocks, ignore-unused)",
        node.path,
        node.kind,
        node.reg,
        node.kind.clocks().len(),
    );
    narf_clk::register_provider(node.phandle, narf_lib::sync::shared_arc(provider));
    BOUND.lock().push(node);
    Ok(())
}

#[cfg(feature = "kernel-test")]
#[path = "gs201_clk_tests.rs"]
mod tests;
