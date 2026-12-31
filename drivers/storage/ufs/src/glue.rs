// SPDX-License-Identifier: GPL-2.0-or-later
// SPDX-FileCopyrightText: NARF contributors
// Linux kernel credits: see LICENSES.md.

//! GS201 UFS glue: DT decode + modelled PHY/clocks/power-domain
//! bring-up over the generic UFSHCI codecs in
//! `narf-drivers-storage-core` (#5687).
//!
//! What is real here: the devicetree binding decode (`samsung,
//! exynos-ufs`, `reg`, `clock-names`, `power-domains`, `iommus`,
//! `resets` presence) and the bring-up *sequence* with its ordering
//! invariants enforced in code. What is modelled: every hardware
//! touch goes through the [`GlueOps`] seam, and the only
//! implementations in this slice are fixtures. Silicon is unrun; the
//! DT probe records the node and touches no MMIO.
//!
//! Ordering invariants, each enforced rather than documented:
//!
//! - **HCI registers only while the core clock runs.** Exynos UFSHCI
//!   vendor registers (`HCI_CLKSTOP_CTRL` 0xb0, `HCI_MISC` 0xb4) sit
//!   behind the core clock gate; touching them unclocked can hang or
//!   fault the bus. [`BringUp::hci_write`] refuses before the core
//!   clock is enabled and after it is disabled.
//! - **Power domain on, never off; regulator rails left as the
//!   bootloader left them** (#5679). The ops seam has no
//!   power-off/regulator-disable operation at all — the type makes
//!   the mistake unrepresentable until the regulator lane lands
//!   evidence for a rail.
//! - **DMA is fail-closed on SysMMU state** (#5680). The bootloader
//!   leaves the UFS S2MPU/SysMMU open (pass-through), which is how
//!   the device works at all before a driver attaches — but
//!   pass-through is not isolation, and NARF's posture is mandatory
//!   IOMMU. [`SysMmu::BootloaderOpen`] therefore authorizes *no*
//!   DMA, read or write; only [`SysMmu::Attached`] (the #5680 lane's
//!   domain attached) does. There is no bypass constructor.
//! - **Read-only first.** Even with SysMMU attached, write-class DMA
//!   additionally requires the partition policy's authorization
//!   (see `policy`); the glue never widens that.

use alloc::string::String;
use alloc::vec::Vec;

/// The DT compatible this driver binds.
pub const COMPATIBLE: &str = "samsung,exynos-ufs";

/// Panther's UFSHCI base from the M0 audit. Recorded for fixture
/// cross-checking only: the driver is DT-generic and trusts the
/// node's `reg`, never this constant.
pub const PANTHER_HCI_BASE: u64 = 0x1470_0000;

/// Exynos UFSHCI vendor register offsets (within the HCI window).
/// Bit layouts are deliberately not modelled in this slice: values
/// are supplied by the platform configuration once silicon evidence
/// exists, and the fixture records them opaquely. Inventing bit
/// meanings here would be worse than omitting them.
pub mod vendor_regs {
    /// Clock-stop control.
    pub const HCI_CLKSTOP_CTRL: usize = 0xb0;
    /// Miscellaneous control.
    pub const HCI_MISC: usize = 0xb4;
}

/// The clock name the HCI register file is gated by. A node without
/// it cannot be brought up safely and is refused at decode time.
pub const CORE_CLOCK: &str = "core";

/// Decoded `samsung,exynos-ufs` node description. DT-generic: every
/// field comes from the blob; nothing is assumed from the board.
#[derive(Clone, Debug, PartialEq, Eq)]
pub struct NodeDesc {
    /// All `reg` windows, in DT order. The first is the UFSHCI
    /// window; GS201 carries several more (PHY/UniPro/vendor blocks
    /// at 0x14701100, 0x14704000, 0x14708000, 0x14780000, 0x14600000
    /// per the M0 audit) whose roles are not yet evidenced, so they
    /// are recorded opaquely rather than labelled.
    pub windows: Vec<(u64, u64)>,
    /// `clock-names`, in DT order.
    pub clock_names: Vec<String>,
    /// `power-domains` present (the HSI2/UFS domain on GS201).
    pub has_power_domains: bool,
    /// `iommus` present. Stock panther DT has **none** for UFS: the
    /// node carries `dma-coherent`, `fmp-id`, `smu-id`, and
    /// `gsa-device` instead — a secure-side storage-protection path
    /// whose semantics are unknown (M0 audit, #5680 policy doc).
    /// Either way DMA is fail-closed until a translation path is
    /// established and attached.
    pub has_iommus: bool,
    /// `fmp-id` present: the secure-side inline-crypto (FMP) unit
    /// this host is associated with. See `crypto_boundary`.
    pub has_fmp: bool,
    /// `resets` present (PHY/host reset lines to sequence).
    pub has_resets: bool,
}

/// Why a node was refused.
#[derive(Copy, Clone, Debug, PartialEq, Eq)]
pub enum DecodeError {
    /// No node at the path, or its compatible does not carry
    /// [`COMPATIBLE`].
    NotUfsNode,
    /// `reg` missing, empty, or the HCI window is zero-sized.
    BadReg,
    /// `clock-names` missing or lacks the core clock: HCI access
    /// ordering could not be enforced.
    NoCoreClock,
}

/// Decode the node at `path` in `blob` into a [`NodeDesc`].
pub fn decode_node(blob: &[u8], path: &str) -> Result<NodeDesc, DecodeError> {
    let mut found: Option<Result<NodeDesc, DecodeError>> = None;
    narf_firmware_fdt::walk_with_cells(blob, |node_path, props, cells| {
        if found.is_some() {
            return;
        }
        // Render the walk path the same way the bus DT walk does.
        let mut rendered = String::new();
        for i in 0..node_path.depth() as usize {
            rendered.push('/');
            rendered.push_str(node_path.segment(i).unwrap_or(""));
        }
        if rendered != path {
            return;
        }
        found = Some(decode_props(props, cells));
    });
    found.unwrap_or(Err(DecodeError::NotUfsNode))
}

fn decode_props(
    props: narf_firmware_fdt::PropIter<'_>,
    cells: narf_firmware_fdt::Cells,
) -> Result<NodeDesc, DecodeError> {
    let mut compatible_ok = false;
    let mut reg: Option<&[u8]> = None;
    let mut clock_names: Vec<String> = Vec::new();
    let mut has_power_domains = false;
    let mut has_iommus = false;
    let mut has_resets = false;
    let mut has_fmp = false;
    for (name, value) in props {
        match name {
            "compatible" => {
                compatible_ok = narf_firmware_fdt::compatible_matches(value, COMPATIBLE);
            }
            "reg" => reg = Some(value),
            "clock-names" => {
                // Re-walk via the string-list helper on a fresh
                // iterator is not possible here; split the raw
                // NUL-separated list directly.
                for part in value.split(|b| *b == 0) {
                    if part.is_empty() {
                        continue;
                    }
                    if let Ok(s) = core::str::from_utf8(part) {
                        clock_names.push(String::from(s));
                    }
                }
            }
            "power-domains" => has_power_domains = !value.is_empty(),
            "iommus" => has_iommus = !value.is_empty(),
            "resets" => has_resets = !value.is_empty(),
            "fmp-id" => has_fmp = !value.is_empty(),
            _ => {}
        }
    }
    if !compatible_ok {
        return Err(DecodeError::NotUfsNode);
    }
    let reg = reg.ok_or(DecodeError::BadReg)?;
    let mut windows = Vec::new();
    let mut off = 0;
    while let Some(window) = cells.read_one_reg(reg, off) {
        if window.1 == 0 {
            return Err(DecodeError::BadReg);
        }
        windows.push(window);
        off += cells.entry_bytes();
    }
    if windows.is_empty() {
        return Err(DecodeError::BadReg);
    }
    if !clock_names.iter().any(|n| n == CORE_CLOCK) {
        return Err(DecodeError::NoCoreClock);
    }
    Ok(NodeDesc {
        windows,
        clock_names,
        has_power_domains,
        has_iommus,
        has_fmp,
        has_resets,
    })
}

/// DMA-translation state for the UFS master (#5680).
///
/// Stock panther DT gives UFS no `iommus` at all; the secure-side
/// FMP/SMU/GSA path is not an AP-programmable IOMMU on current
/// evidence, so "mandatory SysMMU" for UFS writes is an open Daniel
/// call (#5680 call 2: investigate the secure path, a labelled
/// restricted-pool exception with write gating, or read-only rootfs).
/// This type encodes the fail-closed default until that call lands.
#[derive(Copy, Clone, Debug, PartialEq, Eq)]
pub enum SysMmu {
    /// As the bootloader/stock DT leaves it: no AP-visible
    /// translation attached. DMA is unisolated: authorizes nothing,
    /// read or write.
    BootloaderOpen,
    /// A translation path (SysMMU domain, or whatever #5680's call
    /// establishes) is attached for this master. The only state
    /// that authorizes DMA.
    Attached,
}

impl SysMmu {
    /// Whether DMA (either direction) may be issued.
    pub const fn dma_authorized(self) -> bool {
        matches!(self, SysMmu::Attached)
    }
}

/// Hardware operations the bring-up sequence drives. Fixture-only in
/// this slice; the silicon implementation binds these to the clock
/// (#5677), power-domain/regulator (#5679), and SysMMU (#5680)
/// providers when they land.
///
/// Note the absences, which are the policy: no power-domain-off, no
/// regulator disable/voltage change, no SysMMU bypass. Rails stay as
/// the bootloader left them until #5679 produces evidence.
pub trait GlueOps {
    /// Ensure the UFS power domain is on. Never called to turn off.
    fn power_domain_on(&mut self) -> Result<(), GlueError>;
    /// Record that regulator rails are intentionally left untouched
    /// (bootloader state). A no-op on hardware by design.
    fn leave_regulators(&mut self);
    /// Enable a named clock from the node's `clock-names`.
    fn clock_enable(&mut self, name: &str) -> Result<(), GlueError>;
    /// Disable a named clock (teardown only; core clock last-off
    /// ordering is enforced by [`BringUp`]).
    fn clock_disable(&mut self, name: &str) -> Result<(), GlueError>;
    /// Assert then deassert the PHY/host resets, when the node has
    /// them.
    fn phy_reset_pulse(&mut self) -> Result<(), GlueError>;
    /// PHY initialisation (M-PHY lane setup). Modelled as one step;
    /// register-level PHY programming needs silicon evidence.
    fn phy_init(&mut self) -> Result<(), GlueError>;
    /// Write an HCI register (offset within the HCI window). Only
    /// ever called with the core clock running.
    fn hci_write(&mut self, offset: usize, value: u32) -> Result<(), GlueError>;
    /// UIC link startup (DME link-startup sequence) once the host
    /// controller is enabled.
    fn link_startup(&mut self) -> Result<(), GlueError>;
}

/// Bring-up failure.
#[derive(Copy, Clone, Debug, PartialEq, Eq)]
pub enum GlueError {
    /// An ops-seam step failed on hardware (fixture-injected here).
    OpsFailed,
    /// HCI access attempted with the core clock gated. Refused
    /// before touching hardware.
    HciUnclocked,
    /// DMA attempted without an attached SysMMU domain.
    SysMmuNotAttached,
    /// Sequence called out of order (e.g. link startup before PHY).
    OutOfOrder,
}

/// Bring-up phase.
#[derive(Copy, Clone, Debug, PartialEq, Eq)]
pub enum Phase {
    /// Nothing done.
    Cold,
    /// Power domain on, rails left, clocks running.
    Clocked,
    /// PHY reset/init done, host controller enabled.
    PhyReady,
    /// Link up; read-only enumeration may proceed (DMA still gated
    /// on SysMMU attach).
    LinkUp,
}

/// The modelled GS201 UFS bring-up sequence over a [`GlueOps`] seam.
#[derive(Debug)]
pub struct BringUp {
    desc: NodeDesc,
    phase: Phase,
    core_clock_on: bool,
    sysmmu: SysMmu,
}

impl BringUp {
    /// Start cold from a decoded node. SysMMU starts
    /// [`SysMmu::BootloaderOpen`]: the state the bootloader leaves,
    /// authorizing no DMA.
    pub fn new(desc: NodeDesc) -> Self {
        Self {
            desc,
            phase: Phase::Cold,
            core_clock_on: false,
            sysmmu: SysMmu::BootloaderOpen,
        }
    }

    /// The decoded node.
    pub fn desc(&self) -> &NodeDesc {
        &self.desc
    }

    /// Current phase.
    pub fn phase(&self) -> Phase {
        self.phase
    }

    /// Current SysMMU state.
    pub fn sysmmu(&self) -> SysMmu {
        self.sysmmu
    }

    /// Record a translation path attaching for this master
    /// (#5680/#5735). The only transition that authorizes DMA;
    /// there is no detach-to-bypass and no bare setter: the caller
    /// must present an attached translating domain plus cited
    /// evidence that the secure-side path translates for the AP
    /// ([`narf_io::sysmmu::authorize_consumer`]). Without evidence
    /// this refuses and DMA stays unauthorized, read and write.
    pub fn sysmmu_attached(
        &mut self,
        domain: &narf_io::sysmmu::Domain,
        evidence: Option<narf_io::sysmmu::UfsTranslationEvidence>,
    ) -> Result<(), GlueError> {
        narf_io::sysmmu::authorize_consumer(
            narf_io::sysmmu::Consumer::Ufs { write: true },
            narf_io::sysmmu::Tier::D2,
            narf_io::sysmmu::DmaPolicy::Translated,
            Some(domain),
            evidence,
        )
        .map_err(|_| GlueError::SysMmuNotAttached)?;
        self.sysmmu = SysMmu::Attached;
        Ok(())
    }

    /// Phase 1: power domain on, rails left, clocks enabled in DT
    /// order with the core clock's enable recorded for HCI gating.
    pub fn power_and_clocks(&mut self, ops: &mut dyn GlueOps) -> Result<(), GlueError> {
        if self.phase != Phase::Cold {
            return Err(GlueError::OutOfOrder);
        }
        if self.desc.has_power_domains {
            ops.power_domain_on()?;
        }
        ops.leave_regulators();
        for name in &self.desc.clock_names {
            ops.clock_enable(name)?;
            if name == CORE_CLOCK {
                self.core_clock_on = true;
            }
        }
        self.phase = Phase::Clocked;
        Ok(())
    }

    /// Write an HCI register, refusing while the core clock is gated.
    pub fn hci_write(
        &mut self,
        ops: &mut dyn GlueOps,
        offset: usize,
        value: u32,
    ) -> Result<(), GlueError> {
        if !self.core_clock_on {
            return Err(GlueError::HciUnclocked);
        }
        ops.hci_write(offset, value)
    }

    /// Phase 2: PHY reset/init, vendor HCI registers (opaque values
    /// from platform config), host-controller enable (HCE, UFSHCI
    /// §5.2.7 — generic, via the storage-core register map).
    pub fn phy_and_host(
        &mut self,
        ops: &mut dyn GlueOps,
        vendor: &[(usize, u32)],
    ) -> Result<(), GlueError> {
        if self.phase != Phase::Clocked {
            return Err(GlueError::OutOfOrder);
        }
        if self.desc.has_resets {
            ops.phy_reset_pulse()?;
        }
        ops.phy_init()?;
        for &(offset, value) in vendor {
            self.hci_write(ops, offset, value)?;
        }
        self.hci_write(ops, narf_drivers_storage_core::ufs::regs::HCE, 1)?;
        self.phase = Phase::PhyReady;
        Ok(())
    }

    /// Phase 3: UIC link startup.
    pub fn link_startup(&mut self, ops: &mut dyn GlueOps) -> Result<(), GlueError> {
        if self.phase != Phase::PhyReady {
            return Err(GlueError::OutOfOrder);
        }
        ops.link_startup()?;
        self.phase = Phase::LinkUp;
        Ok(())
    }

    /// Gate every DMA submission (read or write) on link state and
    /// SysMMU attach. Write-class ops must *also* pass the partition
    /// policy; this gate never substitutes for it.
    pub fn authorize_dma(&self) -> Result<(), GlueError> {
        if self.phase != Phase::LinkUp {
            return Err(GlueError::OutOfOrder);
        }
        if !self.sysmmu.dma_authorized() {
            return Err(GlueError::SysMmuNotAttached);
        }
        Ok(())
    }

    /// Teardown: clocks off in reverse DT order, core clock last
    /// among equals so HCI stays accessible until the end. The power
    /// domain and rails are left on/as-is (see [`GlueOps`]).
    pub fn clocks_off(&mut self, ops: &mut dyn GlueOps) -> Result<(), GlueError> {
        for name in self.desc.clock_names.iter().rev() {
            if name == CORE_CLOCK {
                continue;
            }
            ops.clock_disable(name)?;
        }
        if self.core_clock_on {
            ops.clock_disable(CORE_CLOCK)?;
            self.core_clock_on = false;
        }
        self.phase = Phase::Cold;
        Ok(())
    }
}
