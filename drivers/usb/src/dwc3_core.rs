// SPDX-License-Identifier: GPL-2.0-or-later
// SPDX-FileCopyrightText: NARF contributors
// Linux sources for portions of this file:
// - drivers/usb/dwc3/core.h, drivers/usb/dwc3/core.c (GPL-2.0)
//   Register offsets/bitfields, GCTL mode selection and core
//   soft-reset sequencing (`dwc3_core_soft_reset`,
//   `dwc3_set_prtcap`), and the `snps,dwc3` DT match.
// - drivers/usb/dwc3/gadget.c (GPL-2.0)
//   Endpoint command programming (`dwc3_send_gadget_ep_cmd`,
//   DEPCFG/DEPXFERCFG/DEPSTRTXFER parameter layout) and the
//   device-mode RUN_STOP start (`dwc3_gadget_run_stop`).
// - drivers/usb/dwc3/dwc3-generic-plat.c (GPL-2.0)
//   Generic platform glue shape: clocks + VBUS regulator
//   enabled before core init, host mode fronts xHCI.
// - include/uapi/linux/usb/ch9.h (GPL-2.0)
//   CDC-ACM descriptor/interface numbering via
//   [`super::gadget_cdc_acm`].
// Modified for NARF. Attribution updated 2026-12-19.

//! DesignWare DWC3 USB3 SoC controller (`snps,dwc3`, issue
//! #1061): the live driver over the pure modules that landed
//! first — identification/mode decode ([`super::dwc3`]), the
//! glue bring-up sequence ([`super::dwc3_glue`]), the UDC
//! endpoint lifecycle ([`super::dwc3_gadget`]), and the
//! CDC-ACM gadget function shape ([`super::gadget_cdc_acm`]).
//!
//! What binds here, end to end:
//! - **DT probe.** The enabled `snps,dwc3` node is claimed
//!   through the bus DT-match registry (the [`super::dwc2`]
//!   pattern), its `reg` window mapped, and the core verified
//!   by `GSNPSID` before anything is programmed. `dr_mode`
//!   selects host / peripheral / OTG; OTG follows the tree's
//!   stated role, defaulting to host (the bring-up console
//!   case is an explicit `peripheral` tree).
//! - **Glue execution.** Declared `clocks` resolve through the
//!   clock framework (#1052) and are prepare-enabled; a
//!   declared `vbus-supply` resolves through the regulator
//!   framework (#1053) and is enabled. A declared resource
//!   that cannot resolve fails the probe rather than binding
//!   a dark port. `resets`/`phys` phandles are recorded: the
//!   tree has no reset/PHY framework yet, so — as with DWC2 —
//!   firmware state is kept and no rate or reset timing is
//!   invented. The core soft reset (`GCTL.CORESOFTRESET`,
//!   polled clear with a bound) and `GCTL.PrtCapDir` mode
//!   selection execute in [`super::dwc3_glue`] order.
//! - **Host mode** fronts the existing xHCI stack: the DWC3
//!   window's xHCI register file is handed to
//!   [`super::xhci::probe_platform`], which registers a normal
//!   controller the USB supervisor enumerates. DT interrupt
//!   binding for the platform controller is not claimed; the
//!   controller runs its polling IRQ mode.
//! - **Device mode** is the UDC half: `DCFG` speed, event
//!   enables, endpoint command programming
//!   (DEPSTARTCFG/DEPCFG/DEPXFERCFG/DEPSTRTXFER/DEPSETSTALL)
//!   over a register-access trait, and `DCTL.RUN_STOP`. The
//!   gadget framework ([`Udc`]) owns endpoint state through
//!   the landed lifecycle machine and composes one function;
//!   the first function is CDC-ACM ([`CdcAcmFunction`]), whose
//!   bulk pair carries a byte-queue serial surface
//!   ([`console_write`]/[`console_read`]) — the headless-board
//!   console path. TRB encoding for endpoint transfers is
//!   [`GadgetTrb`].
//!
//! Exynos/GS201 glue (#5682) lives in [`super::dwc3_exynos`]:
//! the `samsung,exynos9-dwusb` wrapper + `synopsys,dwc3` core
//! shape binds here, gadget-only under the #5680 restricted-
//! pool exception, composing CDC-ACM + CDC-NCM
//! ([`super::gadget_cdc_ncm`]) with a Type-C role switch that
//! refuses host mode. Generic `snps,dwc3` trees are unchanged.
//!
//! Hardware validation: no DWC3 board is attached to this
//! lane; validation is fixture-only (register model + DT
//! shapes), silicon untested, exactly the endpoint bar the
//! embedded audit set. The first hardware run should confirm
//! the logged `GSNPSID`/mode before trusting endpoint
//! programming.

extern crate alloc;

use alloc::boxed::Box;
use alloc::string::String;
use alloc::vec::Vec;
use core::fmt::Write as _;

use narf_firmware_fdt as fdt;
use narf_lib::sync::IrqSafeSpinLock;

use super::dwc3::{self, DeviceSpeed, PortCapability};
use super::dwc3_exynos::{
    enumerate, is_exynos_wrapper, plan as exynos_plan, role_action, DtRoleSource, EnumerationEvent,
    EnumerationState, GluePlan, RoleAction, TypecDataRole, TypecRoleSource, SUNSET as POOL_SUNSET,
};
use super::dwc3_gadget::{transition, EndpointEvent, EndpointState};
use super::dwc3_glue::{validate_sequence, GlueStep, HOST_BRINGUP};
use super::gadget_cdc_acm::{CdcAcmLayout, ControlLines, LineCoding};
use super::gadget_cdc_ncm::CdcNcmFunction;

/// The devicetree compatibles for the DWC3 core node: Linux
/// `snps,dwc3` (`dwc3-of-simple`/core match) and the Samsung
/// downstream spelling `synopsys,dwc3` the GS201 tree carries
/// under its `samsung,exynos9-dwusb` wrapper (#5682). SoC glue
/// compatibles name the wrapper; this driver claims the core
/// node and reads the wrapper as data — it cannot steal a
/// wrapper it does not understand.
pub const COMPATIBLES: &[&str] = &["snps,dwc3", "synopsys,dwc3"];
/// Back-compat singular spelling.
pub const COMPATIBLE: &str = COMPATIBLES[0];

/// Register offsets (Linux `drivers/usb/dwc3/core.h`).
pub mod regs {
    /// `GSBUSCFG0`.
    pub const GSBUSCFG0: usize = 0xc100;
    /// `GCTL`.
    pub const GCTL: usize = 0xc110;
    /// `GSNPSID`.
    pub const GSNPSID: usize = 0xc120;
    /// `GHWPARAMS0`.
    pub const GHWPARAMS0: usize = 0xc140;
    /// `GUSB2PHYCFG(0)`.
    pub const GUSB2PHYCFG0: usize = 0xc200;
    /// `GUSB3PIPECTL(0)`.
    pub const GUSB3PIPECTL0: usize = 0xc2c0;
    /// `GEVNTADRLO`.
    pub const GEVNTADRLO: usize = 0xc600;
    /// `GEVNTADRHI`.
    pub const GEVNTADRHI: usize = 0xc604;
    /// `GEVNTADR` size (`GEVNTSIZ`).
    pub const GEVNTSIZ: usize = 0xc608;
    /// `GEVNTCOUNT`.
    pub const GEVNTCOUNT: usize = 0xc60c;
    /// `DCFG`.
    pub const DCFG: usize = 0xc700;
    /// `DCTL`.
    pub const DCTL: usize = 0xc704;
    /// `DEVTEN`.
    pub const DEVTEN: usize = 0xc708;
    /// `DSTS`.
    pub const DSTS: usize = 0xc70c;
    /// `DGCMD`.
    pub const DGCMD: usize = 0xc714;
    /// `DALEPENA`.
    pub const DALEPENA: usize = 0xc720;
    /// First endpoint command block (`DEPCMDPAR2` of EP0);
    /// endpoints stride `0x20`, physical endpoint numbering
    /// (EP0 OUT = 0, EP0 IN = 1, EP1 OUT = 2, …).
    pub const DEPCMD_BASE: usize = 0xc800;
    /// Endpoint command block stride.
    pub const DEPCMD_STRIDE: usize = 0x20;

    /// Absolute offset of physical endpoint `ep`'s command
    /// register at block-relative `off` (PAR2 +0x00, PAR1
    /// +0x04, PAR0 +0x08, DEPCMD +0x0c).
    pub const fn depcmd(ep: u8, off: usize) -> usize {
        DEPCMD_BASE + ep as usize * DEPCMD_STRIDE + off
    }
    /// `DEPCMDPAR2` block offset.
    pub const PAR2: usize = 0x00;
    /// `DEPCMDPAR1` block offset.
    pub const PAR1: usize = 0x04;
    /// `DEPCMDPAR0` block offset.
    pub const PAR0: usize = 0x08;
    /// `DEPCMD` block offset.
    pub const CMD: usize = 0x0c;
}

/// `GCTL.CORESOFTRESET` (Linux `core.h`).
pub const GCTL_CORESOFTRESET: u32 = 1 << 11;
/// `GCTL.PrtCapDir` field mask (bits 13:12).
pub const GCTL_PRTCAPDIR_MASK: u32 = 0x3 << 12;
/// `DCTL.RUN_STOP` (Linux `core.h`).
pub const DCTL_RUN_STOP: u32 = 1 << 31;
/// `DCFG.DevSpd` field mask (bits 2:0).
pub const DCFG_DEVSPD_MASK: u32 = 0x7;
/// `DCFG.DevAddr` shift (bits 10:4).
pub const DCFG_DEVADDR_SHIFT: u32 = 4;
/// `DCFG.DevAddr` field mask.
pub const DCFG_DEVADDR_MASK: u32 = 0x7f << DCFG_DEVADDR_SHIFT;

/// `DEVTEN` event enables this driver arms in device mode:
/// disconnect, USB reset, connect-done (Linux
/// `DWC3_DEVTEN_*` bits 0..2).
pub const DEVTEN_ARMED: u32 = 0x7;

/// Endpoint command types (`DEPCMD` bits 3:0, Linux
/// `DWC3_DEPCMD_*`).
pub mod depcmd {
    /// `DEPCFG`: configure endpoint parameters.
    pub const DEPCFG: u32 = 1;
    /// `DEPXFERCFG`: set transfer resource count.
    pub const DEPXFERCFG: u32 = 2;
    /// `DEPGETDSEQ`: get data sequence number.
    pub const DEPGETDSEQ: u32 = 3;
    /// `DEPSETSTALL`: stall the endpoint.
    pub const DEPSETSTALL: u32 = 4;
    /// `DEPCSTALL`: clear stall.
    pub const DEPCSTALL: u32 = 5;
    /// `DEPSTRTXFER`: start a transfer (PAR0 = TRB address).
    pub const DEPSTRTXFER: u32 = 6;
    /// `DEPENDXFER`: end a transfer.
    pub const DEPENDXFER: u32 = 7;
    /// `DEPSTARTCFG`: start endpoint configuration.
    pub const DEPSTARTCFG: u32 = 9;
    /// `DEPCMD.CmdAct`: set by software, cleared by hardware
    /// on completion.
    pub const CMDACT: u32 = 1 << 10;
    /// `DEPCMD.CmdIOC`: interrupt on completion.
    pub const CMDIOC: u32 = 1 << 8;
}

/// Smallest `reg` window accepted: through the endpoint
/// command blocks for 32 physical endpoints
/// (`0xc800 + 32 * 0x20 = 0xcc00`), rounded up. Real nodes
/// describe `0x10000` or more.
const REG_WINDOW: u64 = 0xd000;
/// Bounded polls for soft-reset clear / command completion.
/// A core that does not answer fails the probe/command rather
/// than spinning forever.
const POLL_BOUND: u32 = 100_000;

/// 32-bit register access to the core window (MMIO in
/// production, a register model in the fixtures).
pub trait Dwc3Io: Send + Sync {
    /// `readl(base + off)`.
    fn read32(&self, off: usize) -> u32;
    /// `writel(val, base + off)`.
    fn write32(&self, off: usize, val: u32);
}

/// Where the registers of the core begin in the node's window (Linux
/// `DWC3_GLOBALS_REGS_START`). The registers of its xHCI come before.
const GLOBALS_REGS_START: u64 = 0xc100;
/// The part of the window that is the xHCI's (`DWC3_XHCI_REGS_END` + 1).
const XHCI_REGS_LEN: u64 = 0x8000;

/// The ioremapped window. Register offsets count from its start, but only
/// the part from [`GLOBALS_REGS_START`] on is mapped here.
#[derive(Copy, Clone, Debug)]
pub struct Mmio {
    /// Where the start of the window would be.
    va: usize,
}

impl Mmio {
    /// `globals` is where [`GLOBALS_REGS_START`] is mapped.
    fn over_globals(globals: u64) -> Self {
        Self {
            va: (globals - GLOBALS_REGS_START) as usize,
        }
    }
}

impl Dwc3Io for Mmio {
    fn read32(&self, off: usize) -> u32 {
        // SAFETY: the node's `reg` window is mapped from the
        // globals on as Device memory for the kernel's
        // lifetime; every offset in `regs` is at least
        // `GLOBALS_REGS_START`, inside the accepted
        // `REG_WINDOW` minimum and 4-byte aligned.
        unsafe { core::ptr::read_volatile((self.va + off) as *const u32) }
    }

    fn write32(&self, off: usize, val: u32) {
        // SAFETY: as in `read32`.
        unsafe { core::ptr::write_volatile((self.va + off) as *mut u32, val) }
    }
}

/// The tree's `dr_mode` (Linux `usb_dr_mode`).
#[derive(Copy, Clone, Debug, PartialEq, Eq)]
pub enum DrMode {
    /// `dr_mode = "host"`.
    Host,
    /// `dr_mode = "peripheral"`: the UDC/gadget half.
    Peripheral,
    /// `dr_mode = "otg"`, or absent (the binding default).
    Otg,
}

impl DrMode {
    /// The role this driver brings up: OTG defaults to host
    /// until a role-switch provider exists; a console gadget
    /// is an explicit `peripheral` tree.
    pub const fn role(self) -> PortCapability {
        match self {
            DrMode::Peripheral => PortCapability::Device,
            DrMode::Host | DrMode::Otg => PortCapability::Host,
        }
    }
}

/// `snps,*` quirk properties as stated in the tree (Linux
/// `dwc3` core quirks). Recorded verbatim: which of them the
/// core programming must honour on GS201 silicon is a silicon
/// lane question, and dropping them silently would hide it.
#[derive(Copy, Clone, Debug, Default, PartialEq, Eq)]
pub struct Dwc3Quirks {
    /// `snps,dis-u1-entry-quirk`.
    pub dis_u1_entry: bool,
    /// `snps,dis-u2-entry-quirk`.
    pub dis_u2_entry: bool,
    /// `snps,dis-u2-freeclk-exists-quirk`.
    pub dis_u2_freeclk_exists: bool,
    /// `snps,usb2-gadget-lpm-disable`.
    pub usb2_gadget_lpm_disable: bool,
    /// `snps,has-lpm-erratum`.
    pub has_lpm_erratum: bool,
    /// `snps,lpm-nyet-threshold`, if stated.
    pub lpm_nyet_threshold: Option<u32>,
    /// `snps,quirk-frame-length-adjustment`, if stated.
    pub frame_length_adjustment: Option<u32>,
}

/// One parsed DT node, `reg` already translated to a CPU
/// physical address through ancestor `ranges`.
#[derive(Clone, Debug, PartialEq, Eq)]
pub struct DtUsb {
    /// Full node path, for the bus probe contract.
    pub path: String,
    /// CPU physical base of the register window.
    pub reg: u64,
    /// Register window size.
    pub reg_size: u64,
    /// Raw `interrupts` specifier cells (first specifier).
    pub interrupts: [u32; 3],
    /// Total `interrupts` cells stated.
    pub interrupt_cells: usize,
    /// The tree's `dr_mode`.
    pub dr_mode: DrMode,
    /// `maximum-speed` as a device speed, if stated and known.
    pub maximum_speed: Option<DeviceSpeed>,
    /// `vbus-supply` regulator phandle, if declared.
    pub vbus_supply: Option<u32>,
    /// Raw `clocks` property bytes, if declared.
    pub clocks: Option<Vec<u8>>,
    /// Raw `clock-names` property bytes, if declared.
    pub clock_names: Option<Vec<u8>>,
    /// First `resets` provider phandle, if declared (recorded;
    /// no reset framework in tree yet).
    pub reset_phandle: Option<u32>,
    /// First `phys` provider phandle, if declared (recorded;
    /// no PHY framework in tree yet).
    pub phy_phandle: Option<u32>,
    /// All `phys` specifiers `(provider phandle, specifier
    /// cell)`, in `phy-names` order. Inherited from the wrapper
    /// node when the core node does not state them.
    pub phys: Vec<(u32, u32)>,
    /// `phy-names` entries, in order.
    pub phy_names: Vec<String>,
    /// `memory-region[0]` phandle (the restricted DMA pool on
    /// GS201), if declared.
    pub memory_region: Option<u32>,
    /// An `iommus` property is present. Its presence matters
    /// even unparsed: an available translation unit must never
    /// be bypassed (#5680).
    pub has_iommus: bool,
    /// `dma-coherent` present on the node.
    pub dma_coherent: bool,
    /// First `power-domains` phandle (core or wrapper),
    /// recorded only: bootloader-owned, never toggled (#5679).
    pub power_domain: Option<u32>,
    /// `snps,*` quirks as stated.
    pub quirks: Dwc3Quirks,
    /// Parent wrapper node path, if the core sits under one.
    pub wrapper_path: Option<String>,
    /// Parent wrapper's first compatible, if any.
    pub wrapper_compatible: Option<String>,
    /// `snps,usb3_lpm_capable`: USB 3 links may go into U1 and U2.
    pub usb3_lpm_capable: bool,
}

/// Probe/bring-up failures.
#[derive(Copy, Clone, Debug, PartialEq, Eq)]
pub enum Dwc3Error {
    /// No enabled `snps,dwc3` node in the tree.
    NotFound,
    /// `reg` missing or smaller than the accepted window.
    BadReg,
    /// `dr_mode` is not host/peripheral/otg.
    BadDrMode,
    /// `GSNPSID` does not identify a DWC3 core.
    NotDwc3,
    /// Core soft reset never cleared.
    ResetTimeout,
    /// An endpoint command never completed.
    CommandTimeout,
    /// Endpoint number/state refuses the operation.
    BadEndpoint,
    /// A declared clock/regulator could not resolve or enable.
    GlueFailed,
    /// The xHCI host handoff refused the window.
    HostHandoffFailed,
}

fn first_cell(value: &[u8]) -> Option<u32> {
    let bytes: [u8; 4] = value.get(..4)?.try_into().ok()?;
    Some(u32::from_be_bytes(bytes))
}

fn parse_maximum_speed(value: &[u8]) -> Option<DeviceSpeed> {
    match value.split(|&b| b == 0).next()? {
        b"low-speed" => Some(DeviceSpeed::Low),
        b"full-speed" => Some(DeviceSpeed::Full),
        b"high-speed" => Some(DeviceSpeed::High),
        b"super-speed" => Some(DeviceSpeed::Super),
        b"super-speed-plus" => Some(DeviceSpeed::SuperPlus),
        _ => None,
    }
}

/// One captured node during the `find_dt` walk: owned props so
/// the core node and its wrapper parent can be merged after.
#[derive(Debug)]
struct Captured {
    path: String,
    props: Vec<(String, Vec<u8>)>,
    reg: Option<(u64, u64)>,
}

impl Captured {
    fn prop(&self, name: &str) -> Option<&[u8]> {
        self.props
            .iter()
            .find(|(n, _)| n == name)
            .map(|(_, v)| v.as_slice())
    }
    fn compatible(&self) -> Option<&str> {
        let value = self.prop("compatible")?;
        let first = value.split(|&b| b == 0).next()?;
        core::str::from_utf8(first).ok()
    }
    fn matches(&self, compat: &str) -> bool {
        self.prop("compatible")
            .is_some_and(|v| fdt::compatible_matches(v, compat))
    }
}

fn prop_string_list(value: &[u8]) -> Vec<String> {
    value
        .split(|&b| b == 0)
        .filter(|s| !s.is_empty())
        .filter_map(|s| core::str::from_utf8(s).ok().map(String::from))
        .collect()
}

/// `phys` specifiers: `(phandle, cell)` pairs when the cell
/// count matches `phy-names` (the `#phy-cells=1` shape GS201
/// carries), bare phandles otherwise.
fn parse_phys(value: &[u8], names: &[String]) -> Vec<(u32, u32)> {
    let cells: Vec<u32> = value.chunks_exact(4).filter_map(first_cell).collect();
    if !names.is_empty() && cells.len() == names.len() * 2 {
        cells
            .chunks_exact(2)
            .map(|pair| (pair[0], pair[1]))
            .collect()
    } else {
        cells.into_iter().map(|phandle| (phandle, 0)).collect()
    }
}

/// Find and parse the enabled DWC3 core node (`snps,dwc3` or
/// `synopsys,dwc3`), merging wrapper-parent declarations
/// (clocks/phys/power-domains) the core node inherits in the
/// GS201 shape. Wrapper facts are recorded, not claimed: the
/// bus match stays on the core node.
pub fn find_dt(blob: &[u8]) -> Result<DtUsb, Dwc3Error> {
    let mut captured: Vec<Captured> = Vec::new();
    fdt::walk_with_translation(blob, |path, props, cells, translator| {
        let owned: Vec<(String, Vec<u8>)> = props
            .map(|(name, value)| (String::from(name), value.to_vec()))
            .collect();
        let is_core = COMPATIBLES.iter().any(|compat| {
            owned
                .iter()
                .any(|(n, v)| n == "compatible" && fdt::compatible_matches(v, compat))
        });
        // Capture core nodes and shallow nodes that could be
        // their wrapper parent; the merge below picks the
        // actual parent by path.
        let mut full = String::new();
        for i in 0..path.depth() as usize {
            full.push('/');
            full.push_str(path.segment(i).unwrap_or(""));
        }
        let reg = owned
            .iter()
            .find(|(n, _)| n == "reg")
            .and_then(|(_, v)| translator.translate_reg(cells, v, 0));
        if is_core || full.matches('/').count() <= 2 {
            captured.push(Captured {
                path: full,
                props: owned,
                reg,
            });
        }
    });
    let core = captured
        .iter()
        .find(|node| {
            COMPATIBLES.iter().any(|compat| node.matches(compat))
                && node.prop("status").is_none_or(|v| {
                    matches!(
                        v.split(|&b| b == 0).next(),
                        Some(s) if s == b"okay" || s == b"ok"
                    )
                })
        })
        .ok_or(Dwc3Error::NotFound)?;
    let parent_path = core.path.rsplit_once('/').map(|(parent, _)| parent);
    let wrapper = parent_path.and_then(|parent| {
        captured
            .iter()
            .find(|node| node.path == parent && !parent.is_empty())
    });
    // Declared-resource lookup: core first, wrapper parent second.
    let declared = |name: &str| {
        core.prop(name)
            .or_else(|| wrapper.and_then(|w| w.prop(name)))
    };

    let dr_mode = match core.prop("dr_mode") {
        None => DrMode::Otg,
        Some(value) => match value.split(|&b| b == 0).next() {
            Some(b"host") => DrMode::Host,
            Some(b"peripheral") => DrMode::Peripheral,
            Some(b"otg") => DrMode::Otg,
            _ => return Err(Dwc3Error::BadDrMode),
        },
    };
    let (reg, reg_size) = core
        .reg
        .filter(|(_, size)| *size >= REG_WINDOW)
        .ok_or(Dwc3Error::BadReg)?;
    let mut interrupts = [0u32; 3];
    let mut interrupt_cells = 0usize;
    if let Some(value) = declared("interrupts") {
        interrupt_cells = value.len() / 4;
        for (i, chunk) in value.chunks_exact(4).take(3).enumerate() {
            if let Some(cell) = first_cell(chunk) {
                interrupts[i] = cell;
            }
        }
    }
    let phy_names = declared("phy-names")
        .map(prop_string_list)
        .unwrap_or_default();
    let phys = declared("phys")
        .map(|value| parse_phys(value, &phy_names))
        .unwrap_or_default();
    let quirk_flag = |name: &str| core.prop(name).is_some();
    let quirk_cell = |name: &str| core.prop(name).and_then(first_cell);
    Ok(DtUsb {
        path: core.path.clone(),
        reg,
        reg_size,
        interrupts,
        interrupt_cells,
        dr_mode,
        maximum_speed: core.prop("maximum-speed").and_then(parse_maximum_speed),
        vbus_supply: declared("vbus-supply")
            .and_then(|value| narf_regulator::dt_supply_phandle([("vbus-supply", value)], "vbus")),
        clocks: declared("clocks").map(<[u8]>::to_vec),
        clock_names: declared("clock-names").map(<[u8]>::to_vec),
        reset_phandle: declared("resets").and_then(first_cell),
        phy_phandle: phys.first().map(|(phandle, _)| *phandle),
        phys,
        phy_names,
        memory_region: core.prop("memory-region").and_then(first_cell),
        has_iommus: core.prop("iommus").is_some(),
        dma_coherent: core.prop("dma-coherent").is_some(),
        power_domain: declared("power-domains").and_then(first_cell),
        quirks: Dwc3Quirks {
            dis_u1_entry: quirk_flag("snps,dis-u1-entry-quirk"),
            dis_u2_entry: quirk_flag("snps,dis-u2-entry-quirk"),
            dis_u2_freeclk_exists: quirk_flag("snps,dis-u2-freeclk-exists-quirk"),
            usb2_gadget_lpm_disable: quirk_flag("snps,usb2-gadget-lpm-disable"),
            has_lpm_erratum: quirk_flag("snps,has-lpm-erratum"),
            lpm_nyet_threshold: quirk_cell("snps,lpm-nyet-threshold"),
            frame_length_adjustment: quirk_cell("snps,quirk-frame-length-adjustment"),
        },
        wrapper_path: wrapper.map(|w| w.path.clone()),
        wrapper_compatible: wrapper.and_then(|w| w.compatible().map(String::from)),
        usb3_lpm_capable: core.prop("snps,usb3_lpm_capable").is_some(),
    })
}

/// Identify the core: `GSNPSID` must carry the DWC3 marker.
/// Returns the raw identity register.
pub fn identify<T: Dwc3Io>(io: &T) -> Result<u32, Dwc3Error> {
    let snpsid = io.read32(regs::GSNPSID);
    if dwc3::is_dwc3(snpsid) {
        Ok(snpsid)
    } else {
        Err(Dwc3Error::NotDwc3)
    }
}

/// Core soft reset: set `GCTL.CORESOFTRESET`, poll it clear
/// with a bound (Linux `dwc3_core_soft_reset`).
pub fn core_soft_reset<T: Dwc3Io>(io: &T) -> Result<(), Dwc3Error> {
    let gctl = io.read32(regs::GCTL);
    io.write32(regs::GCTL, gctl | GCTL_CORESOFTRESET);
    for _ in 0..POLL_BOUND {
        if io.read32(regs::GCTL) & GCTL_CORESOFTRESET == 0 {
            return Ok(());
        }
        core::hint::spin_loop();
    }
    Err(Dwc3Error::ResetTimeout)
}

/// Select the port role in `GCTL.PrtCapDir` (Linux
/// `dwc3_set_prtcap`): host 1, device 2, OTG 3.
pub fn set_port_capability<T: Dwc3Io>(io: &T, role: PortCapability) {
    let dir = match role {
        PortCapability::Host => 1,
        PortCapability::Device => 2,
        PortCapability::Otg => 3,
    };
    let gctl = io.read32(regs::GCTL);
    io.write32(regs::GCTL, (gctl & !GCTL_PRTCAPDIR_MASK) | (dir << 12));
}

/// Execute the core-side glue steps of the landed bring-up
/// sequence against the register window: soft reset, then
/// role selection. PHY/clock/reset-provider steps execute in
/// the probe (frameworks) or are firmware state (recorded
/// phandles); the sequence itself is validated first so an
/// ordering regression refuses before touching hardware.
pub fn core_init<T: Dwc3Io>(io: &T, role: PortCapability) -> Result<(), Dwc3Error> {
    validate_sequence(HOST_BRINGUP).map_err(|_| Dwc3Error::GlueFailed)?;
    debug_assert!(HOST_BRINGUP.contains(&GlueStep::CoreSoftReset));
    core_soft_reset(io)?;
    set_port_capability(io, role);
    Ok(())
}

/// One gadget TRB (Linux `struct dwc3_trb`): buffer pointer,
/// size, and control word. `HWO` hands ownership to hardware.
#[derive(Copy, Clone, Debug, PartialEq, Eq)]
pub struct GadgetTrb {
    /// Buffer physical address low word.
    pub bpl: u32,
    /// Buffer physical address high word.
    pub bph: u32,
    /// Transfer size in bytes (bits 23:0 of the size word).
    pub size: u32,
    /// Control word: HWO/LST/CHN/CSP, TRBCTL, IOC.
    pub ctrl: u32,
}

/// TRB control types (`TRBCTL`, Linux `DWC3_TRBCTL_*`).
pub mod trbctl {
    /// Normal transfer TRB.
    pub const NORMAL: u32 = 1;
    /// Control setup TRB.
    pub const SETUP: u32 = 2;
    /// Control status (2-stage).
    pub const STATUS2: u32 = 3;
    /// Control status (3-stage).
    pub const STATUS3: u32 = 4;
    /// Link TRB.
    pub const LINK: u32 = 6;
}

impl GadgetTrb {
    /// `HWO`: hardware owns the TRB.
    pub const HWO: u32 = 1 << 0;
    /// `LST`: last TRB of the transfer.
    pub const LST: u32 = 1 << 1;
    /// `CHN`: chain to the next TRB.
    pub const CHN: u32 = 1 << 2;
    /// `IOC`: interrupt on completion.
    pub const IOC: u32 = 1 << 11;

    /// A normal bulk/interrupt TRB for `buf_phys`/`len`,
    /// hardware-owned, last, interrupt on completion.
    pub fn normal(buf_phys: u64, len: u32) -> Self {
        Self {
            bpl: buf_phys as u32,
            bph: (buf_phys >> 32) as u32,
            size: len & 0x00ff_ffff,
            ctrl: Self::HWO | Self::LST | Self::IOC | (trbctl::NORMAL << 4),
        }
    }

    /// Serialise as the 16-byte little-endian TRB.
    pub fn pack(&self) -> [u8; 16] {
        let mut b = [0u8; 16];
        b[0..4].copy_from_slice(&self.bpl.to_le_bytes());
        b[4..8].copy_from_slice(&self.bph.to_le_bytes());
        b[8..12].copy_from_slice(&self.size.to_le_bytes());
        b[12..16].copy_from_slice(&self.ctrl.to_le_bytes());
        b
    }
}

/// Endpoint type for DEPCFG (`EPTYPE`, USB endpoint types).
#[derive(Copy, Clone, Debug, PartialEq, Eq)]
pub enum EpType {
    /// Control.
    Control,
    /// Isochronous.
    Isochronous,
    /// Bulk.
    Bulk,
    /// Interrupt.
    Interrupt,
}

impl EpType {
    const fn bits(self) -> u32 {
        match self {
            EpType::Control => 0,
            EpType::Isochronous => 1,
            EpType::Bulk => 2,
            EpType::Interrupt => 3,
        }
    }
}

/// Send one endpoint command and poll `CmdAct` clear with a
/// bound (Linux `dwc3_send_gadget_ep_cmd`).
pub fn ep_command<T: Dwc3Io>(
    io: &T,
    ep: u8,
    cmd: u32,
    par0: u32,
    par1: u32,
    par2: u32,
) -> Result<(), Dwc3Error> {
    if ep >= 32 {
        return Err(Dwc3Error::BadEndpoint);
    }
    io.write32(regs::depcmd(ep, regs::PAR2), par2);
    io.write32(regs::depcmd(ep, regs::PAR1), par1);
    io.write32(regs::depcmd(ep, regs::PAR0), par0);
    io.write32(regs::depcmd(ep, regs::CMD), cmd | depcmd::CMDACT);
    for _ in 0..POLL_BOUND {
        if io.read32(regs::depcmd(ep, regs::CMD)) & depcmd::CMDACT == 0 {
            return Ok(());
        }
        core::hint::spin_loop();
    }
    Err(Dwc3Error::CommandTimeout)
}

/// DEPCFG parameter words for one endpoint: PAR0 carries
/// EPTYPE (bits 2:1), MPS (bits 13:3), FIFONUM (bits 21:17);
/// PAR1 carries XFERCMPLEN (bit 10) and INTNUM (bits 4:0).
/// Interrupt 0 is the gadget event buffer this driver arms.
pub fn depcfg_params(ep_type: EpType, mps: u16, fifo_num: u8) -> (u32, u32, u32) {
    let par0 =
        (ep_type.bits() << 1) | ((mps as u32 & 0x7ff) << 3) | ((fifo_num as u32 & 0x1f) << 17);
    let par1 = 1 << 10; // XFERCMPLEN, INTNUM 0.
    (par0, par1, 0)
}

/// Physical endpoint number for a USB endpoint address
/// (`0x81` IN EP1 -> 3, `0x03` OUT EP3 -> 6).
pub const fn physical_ep(addr: u8) -> u8 {
    ((addr & 0x0f) << 1) | if addr & 0x80 != 0 { 1 } else { 0 }
}

/// Byte queue backing the CDC-ACM serial surface. Bounded;
/// overflow drops newest and counts, never blocks the caller.
/// The buffer is heap-backed: two inline 4 KiB queues made
/// `Udc` (and therefore `dt_probe`'s stack frame, 8872 bytes)
/// exceed the 8192-byte frame budget.
#[derive(Debug)]
pub struct ByteQueue {
    buf: Box<[u8]>,
    head: usize,
    len: usize,
    /// Bytes dropped on overflow.
    pub dropped: u64,
}

impl Default for ByteQueue {
    fn default() -> Self {
        Self::new()
    }
}

impl ByteQueue {
    /// Empty queue.
    pub fn new() -> Self {
        Self {
            buf: alloc::vec![0u8; 4096].into_boxed_slice(),
            head: 0,
            len: 0,
            dropped: 0,
        }
    }

    /// Queue bytes; returns how many fit.
    pub fn push(&mut self, data: &[u8]) -> usize {
        let mut pushed = 0;
        for &byte in data {
            if self.len == self.buf.len() {
                self.dropped += (data.len() - pushed) as u64;
                break;
            }
            let tail = (self.head + self.len) % self.buf.len();
            self.buf[tail] = byte;
            self.len += 1;
            pushed += 1;
        }
        pushed
    }

    /// Drain up to `out.len()` bytes; returns the count.
    pub fn pop(&mut self, out: &mut [u8]) -> usize {
        let mut popped = 0;
        while popped < out.len() && self.len > 0 {
            out[popped] = self.buf[self.head];
            self.head = (self.head + 1) % self.buf.len();
            self.len -= 1;
            popped += 1;
        }
        popped
    }

    /// Bytes currently queued.
    pub const fn len(&self) -> usize {
        self.len
    }

    /// Whether the queue is empty.
    pub const fn is_empty(&self) -> bool {
        self.len == 0
    }
}

/// The CDC-ACM serial gadget function: landed layout and
/// line-coding validation, plus the byte queues the bulk
/// pair carries. `to_host` is console output awaiting the
/// bulk-IN endpoint; `from_host` is host input awaiting the
/// console reader. Data flows only while the host has the
/// port open (DTR), as a real ACM port behaves.
#[derive(Debug)]
pub struct CdcAcmFunction {
    /// Interface/endpoint layout.
    pub layout: CdcAcmLayout,
    /// Host-set line coding (115200 8N1 until set).
    pub line_coding: LineCoding,
    /// Host control-line state (DTR/RTS).
    pub control_lines: ControlLines,
    /// Console -> host bytes.
    pub to_host: ByteQueue,
    /// Host -> console bytes.
    pub from_host: ByteQueue,
}

impl CdcAcmFunction {
    /// Function at interfaces 0/1, endpoints 1..3.
    pub fn new() -> Option<Self> {
        Some(Self {
            layout: CdcAcmLayout::new(0, 1)?,
            line_coding: LineCoding::console_default(),
            control_lines: ControlLines::default(),
            to_host: ByteQueue::new(),
            from_host: ByteQueue::new(),
        })
    }

    /// Apply a host `SET_LINE_CODING`; invalid coding is
    /// refused and the previous coding kept.
    pub fn set_line_coding(&mut self, coding: LineCoding) -> bool {
        if coding.validate().is_err() {
            return false;
        }
        self.line_coding = coding;
        true
    }

    /// Apply a host `SET_CONTROL_LINE_STATE` value.
    pub fn set_control_lines(&mut self, value: u16) {
        self.control_lines = ControlLines::from_value(value);
    }

    /// Console output toward the host. Refused (0) while the
    /// host has not opened the port.
    pub fn console_write(&mut self, data: &[u8]) -> usize {
        if !self.control_lines.port_open() {
            return 0;
        }
        self.to_host.push(data)
    }

    /// Host bulk-OUT payload into the console queue.
    pub fn host_write(&mut self, data: &[u8]) -> usize {
        self.from_host.push(data)
    }

    /// Console reader drains host input.
    pub fn console_read(&mut self, out: &mut [u8]) -> usize {
        self.from_host.pop(out)
    }

    /// Bulk-IN endpoint drains console output toward the host.
    pub fn host_read(&mut self, out: &mut [u8]) -> usize {
        self.to_host.pop(out)
    }
}

/// The UDC gadget framework instance: endpoint lifecycle
/// state for all 32 physical endpoints, the composed
/// function, and device-mode start/stop over the register
/// window.
#[derive(Debug)]
pub struct Udc {
    endpoints: [EndpointState; 32],
    /// The composed CDC-ACM function, once registered.
    pub function: Option<CdcAcmFunction>,
    /// The composed CDC-NCM function, once registered
    /// (composite ACM+NCM on the Exynos/GS201 shape).
    pub ncm_function: Option<CdcNcmFunction>,
    /// Negotiated/configured device speed.
    pub speed: DeviceSpeed,
    /// Whether `DCTL.RUN_STOP` is asserted.
    pub running: bool,
    /// Enumeration/replug state (attach/address/configure).
    pub enumeration: EnumerationState,
    /// Restricted DMA pool range `(base, size)` when the
    /// gadget runs under the #5680 pool exception: every TRB
    /// ring / buffer address handed to hardware must lie
    /// inside it, checked in [`Udc::start_transfer`].
    pub dma_pool: Option<(u64, u64)>,
}

impl Udc {
    /// Fresh UDC at `speed`, no function composed yet.
    pub fn new(speed: DeviceSpeed) -> Self {
        Self {
            endpoints: [EndpointState::Disabled; 32],
            function: None,
            ncm_function: None,
            speed,
            running: false,
            enumeration: EnumerationState::Detached,
            dma_pool: None,
        }
    }

    /// Compose the CDC-ACM serial function.
    pub fn register_cdc_acm(&mut self) -> bool {
        match CdcAcmFunction::new() {
            Some(function) => {
                self.function = Some(function);
                true
            }
            None => false,
        }
    }

    /// Compose the CDC-NCM function after CDC-ACM: interfaces
    /// 2/3, endpoints 4..6 (ACM holds 0/1 and 1..3). Without
    /// ACM it takes interfaces 0/1, endpoints 1..3.
    pub fn register_cdc_ncm(&mut self) -> bool {
        let (first_interface, first_endpoint) = if self.function.is_some() {
            (2, 4)
        } else {
            (0, 1)
        };
        match CdcNcmFunction::new(first_interface, first_endpoint) {
            Some(function) => {
                self.ncm_function = Some(function);
                true
            }
            None => false,
        }
    }

    /// Compose the D0/D1 composite: CDC-ACM serial + CDC-NCM
    /// networking, non-overlapping by construction.
    pub fn register_composite_acm_ncm(&mut self) -> bool {
        self.register_cdc_acm() && self.register_cdc_ncm()
    }

    /// Whether `[addr, addr + len)` may be handed to hardware:
    /// always when no pool grant constrains this UDC, pool-
    /// contained only under the restricted-pool exception.
    pub fn dma_range_allowed(&self, addr: u64, len: u64) -> bool {
        match self.dma_pool {
            None => true,
            Some((base, size)) => {
                len > 0
                    && addr >= base
                    && addr.checked_add(len).is_some_and(|end| end <= base + size)
            }
        }
    }

    /// Endpoint lifecycle state by physical endpoint number.
    pub fn endpoint_state(&self, ep: u8) -> Option<EndpointState> {
        self.endpoints.get(ep as usize).copied()
    }

    fn drive(&mut self, ep: u8, event: EndpointEvent) -> Result<(), Dwc3Error> {
        let state = self
            .endpoints
            .get_mut(ep as usize)
            .ok_or(Dwc3Error::BadEndpoint)?;
        *state = transition(*state, event).map_err(|_| Dwc3Error::BadEndpoint)?;
        Ok(())
    }

    /// Enable one endpoint: DEPCFG + DEPXFERCFG, then the
    /// lifecycle transition. A refused transition programs
    /// nothing.
    pub fn enable_endpoint<T: Dwc3Io>(
        &mut self,
        io: &T,
        addr: u8,
        ep_type: EpType,
        mps: u16,
    ) -> Result<(), Dwc3Error> {
        let ep = physical_ep(addr);
        // Validate the transition before touching hardware.
        let state = self.endpoint_state(ep).ok_or(Dwc3Error::BadEndpoint)?;
        transition(state, EndpointEvent::Enable).map_err(|_| Dwc3Error::BadEndpoint)?;
        let fifo = if addr & 0x80 != 0 { ep / 2 } else { 0 };
        let (par0, par1, par2) = depcfg_params(ep_type, mps, fifo);
        ep_command(io, ep, depcmd::DEPCFG, par0, par1, par2)?;
        // One transfer resource.
        ep_command(io, ep, depcmd::DEPXFERCFG, 1, 0, 0)?;
        self.drive(ep, EndpointEvent::Enable)
    }

    /// Start a transfer on an enabled endpoint:
    /// DEPSTRTXFER with the TRB ring address in PAR0/PAR1.
    pub fn start_transfer<T: Dwc3Io>(
        &mut self,
        io: &T,
        addr: u8,
        trb_phys: u64,
    ) -> Result<(), Dwc3Error> {
        // No DMA while the bus is suspended: the host has
        // quiesced the link, and a transfer started here would
        // race resume signalling.
        if matches!(self.enumeration, EnumerationState::Suspended(_)) {
            return Err(Dwc3Error::BadEndpoint);
        }
        // Restricted-pool exception: the TRB ring itself is a
        // DMA buffer; outside the pool it never reaches hardware.
        if !self.dma_range_allowed(trb_phys, 16) {
            return Err(Dwc3Error::BadEndpoint);
        }
        let ep = physical_ep(addr);
        let state = self.endpoint_state(ep).ok_or(Dwc3Error::BadEndpoint)?;
        transition(state, EndpointEvent::StartTransfer).map_err(|_| Dwc3Error::BadEndpoint)?;
        ep_command(
            io,
            ep,
            depcmd::DEPSTRTXFER,
            trb_phys as u32,
            (trb_phys >> 32) as u32,
            0,
        )?;
        self.drive(ep, EndpointEvent::StartTransfer)
    }

    /// Transfer completion (event buffer): endpoint returns
    /// to Enabled.
    pub fn transfer_complete(&mut self, addr: u8) -> Result<(), Dwc3Error> {
        self.drive(physical_ep(addr), EndpointEvent::TransferComplete)
    }

    /// Stall an endpoint (DEPSETSTALL + lifecycle).
    pub fn stall<T: Dwc3Io>(&mut self, io: &T, addr: u8) -> Result<(), Dwc3Error> {
        let ep = physical_ep(addr);
        let state = self.endpoint_state(ep).ok_or(Dwc3Error::BadEndpoint)?;
        transition(state, EndpointEvent::Stall).map_err(|_| Dwc3Error::BadEndpoint)?;
        ep_command(io, ep, depcmd::DEPSETSTALL, 0, 0, 0)?;
        self.drive(ep, EndpointEvent::Stall)
    }

    /// Clear a stall (DEPCSTALL + lifecycle); only the host
    /// clear-feature path calls this.
    pub fn clear_stall<T: Dwc3Io>(&mut self, io: &T, addr: u8) -> Result<(), Dwc3Error> {
        let ep = physical_ep(addr);
        let state = self.endpoint_state(ep).ok_or(Dwc3Error::BadEndpoint)?;
        transition(state, EndpointEvent::ClearStall).map_err(|_| Dwc3Error::BadEndpoint)?;
        ep_command(io, ep, depcmd::DEPCSTALL, 0, 0, 0)?;
        self.drive(ep, EndpointEvent::ClearStall)
    }

    /// Start device mode: DEPSTARTCFG on EP0, `DCFG` speed,
    /// event enables, `DALEPENA` for the composed function's
    /// endpoints plus EP0, then `DCTL.RUN_STOP` (Linux
    /// `dwc3_gadget_start` order).
    pub fn start<T: Dwc3Io>(&mut self, io: &T) -> Result<(), Dwc3Error> {
        ep_command(io, 0, depcmd::DEPSTARTCFG, 0, 0, 0)?;
        let spd = match self.speed {
            DeviceSpeed::High => 0,
            DeviceSpeed::Full => 1,
            DeviceSpeed::Low => 2,
            DeviceSpeed::Super => 4,
            DeviceSpeed::SuperPlus => 5,
        };
        let dcfg = io.read32(regs::DCFG);
        io.write32(regs::DCFG, (dcfg & !DCFG_DEVSPD_MASK) | spd);
        io.write32(regs::DEVTEN, DEVTEN_ARMED);
        let mut dalepena = 0x3u32; // EP0 OUT + IN.
        if let Some(function) = &self.function {
            for addr in [
                function.layout.interrupt_endpoint,
                function.layout.bulk_in_endpoint,
                function.layout.bulk_out_endpoint,
            ] {
                dalepena |= 1u32 << physical_ep(addr);
            }
        }
        if let Some(function) = &self.ncm_function {
            for addr in [
                function.layout.interrupt_endpoint,
                function.layout.bulk_in_endpoint,
                function.layout.bulk_out_endpoint,
            ] {
                dalepena |= 1u32 << physical_ep(addr);
            }
        }
        io.write32(regs::DALEPENA, dalepena);
        let dctl = io.read32(regs::DCTL);
        io.write32(regs::DCTL, dctl | DCTL_RUN_STOP);
        self.running = true;
        self.enumeration = enumerate(self.enumeration, EnumerationEvent::Attach)
            .unwrap_or(EnumerationState::Attached);
        Ok(())
    }

    /// Program the gadget event buffer (Linux
    /// `dwc3_gadget_init` event-buffer setup): address, size,
    /// count cleared. Under the pool exception the buffer must
    /// be pool-contained or nothing is programmed.
    pub fn program_event_buffer<T: Dwc3Io>(
        &self,
        io: &T,
        buf_phys: u64,
        size: u32,
    ) -> Result<(), Dwc3Error> {
        if size == 0 || !self.dma_range_allowed(buf_phys, size as u64) {
            return Err(Dwc3Error::BadEndpoint);
        }
        io.write32(regs::GEVNTADRLO, buf_phys as u32);
        io.write32(regs::GEVNTADRHI, (buf_phys >> 32) as u32);
        io.write32(regs::GEVNTSIZ, size);
        io.write32(regs::GEVNTCOUNT, 0);
        Ok(())
    }

    /// Stop device mode: clear `DCTL.RUN_STOP`, reset every
    /// endpoint lifecycle to Disabled.
    pub fn stop<T: Dwc3Io>(&mut self, io: &T) {
        let dctl = io.read32(regs::DCTL);
        io.write32(regs::DCTL, dctl & !DCTL_RUN_STOP);
        self.endpoints = [EndpointState::Disabled; 32];
        self.running = false;
        // Replug cleanliness: enumeration, NCM alt/queues and
        // ACM control lines reset so the next attach enumerates
        // from a known state.
        self.enumeration = EnumerationState::Detached;
        if let Some(function) = &mut self.ncm_function {
            function.reset();
        }
        if let Some(function) = &mut self.function {
            function.set_control_lines(0);
        }
    }

    /// Assign the device address (`DCFG.DevAddr`, host
    /// SET_ADDRESS). Addresses above 127 refuse.
    pub fn set_address<T: Dwc3Io>(&mut self, io: &T, address: u8) -> Result<(), Dwc3Error> {
        // Enumeration model first: an invalid address/state
        // programs nothing.
        self.enumeration = enumerate(self.enumeration, EnumerationEvent::SetAddress(address))
            .map_err(|_| Dwc3Error::BadEndpoint)?;
        let dcfg = io.read32(regs::DCFG);
        io.write32(
            regs::DCFG,
            (dcfg & !DCFG_DEVADDR_MASK) | ((address as u32) << DCFG_DEVADDR_SHIFT),
        );
        Ok(())
    }
}

impl Udc {
    /// Host `SET_CONFIGURATION`: only configuration 1 exists
    /// on the composite gadget; 0 unconfigures. Invalid
    /// transitions refuse and change nothing.
    pub fn set_configuration(&mut self, configuration: u8) -> Result<(), Dwc3Error> {
        self.enumeration = enumerate(
            self.enumeration,
            EnumerationEvent::SetConfiguration(configuration),
        )
        .map_err(|_| Dwc3Error::BadEndpoint)?;
        if configuration == 0 {
            if let Some(function) = &mut self.ncm_function {
                function.set_alt_setting(0);
            }
        }
        Ok(())
    }

    /// Host bus suspend: only from configured (see
    /// `dwc3_exynos::enumerate`); address/configuration are
    /// retained and transfers refuse until resume. State only —
    /// no link/PHY register is programmed here, that sequencing
    /// is silicon-owed.
    pub fn suspend(&mut self) -> Result<(), Dwc3Error> {
        self.enumeration = enumerate(self.enumeration, EnumerationEvent::Suspend)
            .map_err(|_| Dwc3Error::BadEndpoint)?;
        Ok(())
    }

    /// Host resume: restores the configured state suspend
    /// retained. Resume from any other state refuses.
    pub fn resume(&mut self) -> Result<(), Dwc3Error> {
        self.enumeration = enumerate(self.enumeration, EnumerationEvent::Resume)
            .map_err(|_| Dwc3Error::BadEndpoint)?;
        Ok(())
    }

    /// Host `SET_INTERFACE` for the NCM data interface
    /// (alt 0 quiesced / alt 1 bulk active). Other interfaces
    /// have only alt 0.
    pub fn set_interface(&mut self, interface: u8, alt: u8) -> Result<(), Dwc3Error> {
        if let Some(function) = &mut self.ncm_function {
            if interface == function.layout.data_interface {
                return if function.set_alt_setting(alt) {
                    Ok(())
                } else {
                    Err(Dwc3Error::BadEndpoint)
                };
            }
        }
        if alt == 0 {
            Ok(())
        } else {
            Err(Dwc3Error::BadEndpoint)
        }
    }
}

/// Composite gadget descriptors (CDC-ACM + CDC-NCM): the
/// enumeration model a host reads before `SET_CONFIGURATION`.
/// IDs are the Linux Foundation multifunction composite gadget
/// assignment (`1d6b:0104`, Linux `g_multi`/composite class)
/// until NARF has its own USB-IF allocation — stated here so
/// nobody mistakes it for a product identity. String indices:
/// 1 manufacturer, 2 product, 3 serial. The Ethernet
/// networking descriptor's `iMACAddress` is 0 (no string):
/// the net stack owns station-address policy, and inventing
/// a MAC in the gadget would collide across boards.
pub mod descriptors {
    use super::{CdcAcmFunction, DeviceSpeed};
    use crate::gadget_cdc_ncm::CdcNcmFunction;
    extern crate alloc;
    use alloc::vec::Vec;

    pub const ID_VENDOR: u16 = 0x1d6b;
    pub const ID_PRODUCT: u16 = 0x0104;
    pub const MANUFACTURER: &str = "NARF";
    pub const PRODUCT: &str = "NARF CDC-ACM+NCM gadget";
    pub const SERIAL: &str = "narf-dwc3";

    fn push16(out: &mut Vec<u8>, value: u16) {
        out.extend_from_slice(&value.to_le_bytes());
    }

    /// 18-byte device descriptor at `speed` (`bcdUSB` 3.10 for
    /// SuperSpeed, 2.00 otherwise; class EF/02/01 composite
    /// with IADs).
    pub fn device_descriptor(speed: DeviceSpeed) -> [u8; 18] {
        let bcd_usb: u16 = match speed {
            DeviceSpeed::Super | DeviceSpeed::SuperPlus => 0x0310,
            _ => 0x0200,
        };
        let mut d = [0u8; 18];
        d[0] = 18;
        d[1] = 1; // DEVICE
        d[2..4].copy_from_slice(&bcd_usb.to_le_bytes());
        d[4] = 0xef; // Miscellaneous / composite
        d[5] = 0x02;
        d[6] = 0x01; // IAD
        d[7] = 64; // EP0 MPS (HS/SS minimum encoding used here)
        d[8..10].copy_from_slice(&ID_VENDOR.to_le_bytes());
        d[10..12].copy_from_slice(&ID_PRODUCT.to_le_bytes());
        d[12..14].copy_from_slice(&0x0100u16.to_le_bytes()); // bcdDevice
        d[14] = 1; // iManufacturer
        d[15] = 2; // iProduct
        d[16] = 3; // iSerialNumber
        d[17] = 1; // bNumConfigurations
        d
    }

    /// UTF-16LE string descriptor for `text`.
    pub fn string_descriptor(text: &str) -> Vec<u8> {
        let mut out = Vec::with_capacity(2 + text.len() * 2);
        out.push((2 + text.len() * 2) as u8);
        out.push(3); // STRING
        for unit in text.encode_utf16() {
            push16(&mut out, unit);
        }
        out
    }

    fn bulk_mps(speed: DeviceSpeed) -> u16 {
        match speed {
            DeviceSpeed::Super | DeviceSpeed::SuperPlus => 1024,
            DeviceSpeed::High => 512,
            _ => 64,
        }
    }

    fn endpoint(out: &mut Vec<u8>, addr: u8, kind: u8, mps: u16, interval: u8) {
        out.extend_from_slice(&[7, 5, addr, kind]);
        push16(out, mps);
        out.push(interval);
    }

    fn interface(
        out: &mut Vec<u8>,
        number: u8,
        alt: u8,
        endpoints: u8,
        class: u8,
        sub: u8,
        proto: u8,
    ) {
        out.extend_from_slice(&[9, 4, number, alt, endpoints, class, sub, proto, 0]);
    }

    fn iad(out: &mut Vec<u8>, first: u8, class: u8, sub: u8, proto: u8) {
        out.extend_from_slice(&[8, 11, first, 2, class, sub, proto, 0]);
    }

    /// Full configuration descriptor for the composed
    /// functions. ACM first (interfaces 0/1), NCM second
    /// (2/3) when both are present; NCM data interface is
    /// emitted as alt 0 (no endpoints) + alt 1 (bulk pair).
    pub fn configuration_descriptor(
        acm: Option<&CdcAcmFunction>,
        ncm: Option<&CdcNcmFunction>,
        speed: DeviceSpeed,
    ) -> Vec<u8> {
        let interfaces = match (acm, ncm) {
            (Some(_), Some(_)) => 4,
            (Some(_), None) | (None, Some(_)) => 2,
            (None, None) => 0,
        };
        let mut body = Vec::new();
        if let Some(acm) = acm {
            let l = acm.layout;
            iad(&mut body, l.control_interface, 0x02, 0x02, 0x01);
            interface(&mut body, l.control_interface, 0, 1, 0x02, 0x02, 0x01);
            // CDC header / call management / ACM / union.
            body.extend_from_slice(&[5, 0x24, 0x00, 0x10, 0x01]);
            body.extend_from_slice(&[5, 0x24, 0x01, 0x00, l.data_interface]);
            body.extend_from_slice(&[4, 0x24, 0x02, 0x02]);
            body.extend_from_slice(&[5, 0x24, 0x06, l.control_interface, l.data_interface]);
            endpoint(&mut body, l.interrupt_endpoint, 3, 16, 10);
            interface(&mut body, l.data_interface, 0, 2, 0x0a, 0x00, 0x00);
            endpoint(&mut body, l.bulk_out_endpoint, 2, bulk_mps(speed), 0);
            endpoint(&mut body, l.bulk_in_endpoint, 2, bulk_mps(speed), 0);
        }
        if let Some(ncm) = ncm {
            let l = ncm.layout;
            iad(&mut body, l.control_interface, 0x02, 0x0d, 0x00);
            interface(&mut body, l.control_interface, 0, 1, 0x02, 0x0d, 0x00);
            // CDC header / union / Ethernet networking / NCM.
            body.extend_from_slice(&[5, 0x24, 0x00, 0x10, 0x01]);
            body.extend_from_slice(&[5, 0x24, 0x06, l.control_interface, l.data_interface]);
            // iMACAddress=0, bmEthernetStatistics=0, wMaxSegmentSize=1514,
            // wNumberMCFilters=0, bNumberPowerFilters=0.
            body.extend_from_slice(&[13, 0x24, 0x0f, 0, 0, 0, 0, 0]);
            push16(&mut body, 1514);
            push16(&mut body, 0);
            body.push(0);
            // NCM functional: bcdNcmVersion 1.00, bmNetworkCapabilities=0.
            body.extend_from_slice(&[6, 0x24, 0x1a, 0x00, 0x01, 0x00]);
            endpoint(&mut body, l.interrupt_endpoint, 3, 16, 10);
            interface(&mut body, l.data_interface, 0, 0, 0x0a, 0x00, 0x00);
            interface(&mut body, l.data_interface, 1, 2, 0x0a, 0x00, 0x00);
            endpoint(&mut body, l.bulk_out_endpoint, 2, bulk_mps(speed), 0);
            endpoint(&mut body, l.bulk_in_endpoint, 2, bulk_mps(speed), 0);
        }
        let total = 9 + body.len();
        let mut out = Vec::with_capacity(total);
        out.extend_from_slice(&[9, 2]);
        push16(&mut out, total as u16);
        // bNumInterfaces, bConfigurationValue, iConfiguration,
        // bmAttributes (self-powered), bMaxPower (0: sink role
        // is the TCPC's business, not a gadget claim).
        out.extend_from_slice(&[interfaces, 1, 0, 0xc0, 0]);
        out.extend_from_slice(&body);
        out
    }
}

/// A bound, identified core and the role it was brought up in.
#[derive(Clone, Debug, PartialEq, Eq)]
pub struct Bound {
    /// The DT node that was claimed.
    pub node: DtUsb,
    /// Raw `GSNPSID`.
    pub snpsid: u32,
    /// Role selected in `GCTL.PrtCapDir`.
    pub role: PortCapability,
    /// Host mode: the xHCI stack accepted the window.
    pub host_handed_off: bool,
    /// Device mode: the UDC is running with CDC-ACM composed.
    pub gadget_running: bool,
    /// Exynos/GS201 glue plan, when the wrapper shape bound:
    /// PHY/pool/connector facts and the pool-exception sunset
    /// are in the boot log and here, never implicit.
    pub exynos: Option<GluePlan>,
}

static BOUND: IrqSafeSpinLock<Option<Bound>> = IrqSafeSpinLock::new(None);
/// The live UDC in device mode (endpoint state + function).
static UDC: IrqSafeSpinLock<Option<Udc>> = IrqSafeSpinLock::new(None);
/// Declared clocks, held prepare-enabled for the bound core.
static CLOCKS: IrqSafeSpinLock<Vec<narf_clk::Clock>> = IrqSafeSpinLock::new(Vec::new());
/// The declared VBUS rail, held enabled for the bound core.
static VBUS_SUPPLY: IrqSafeSpinLock<Option<narf_regulator::Regulator>> = IrqSafeSpinLock::new(None);
/// Restricted-pool DMA device + buffers (event buffer, TRB
/// ring) held for the life of the Exynos gadget. Dropping
/// them would return pool pages hardware may still write.
static POOL_DMA: IrqSafeSpinLock<Option<narf_io::DmaDevice>> = IrqSafeSpinLock::new(None);
static POOL_BUFFERS: IrqSafeSpinLock<Vec<narf_io::DmaBuffer>> = IrqSafeSpinLock::new(Vec::new());
/// Registered Type-C role switch (Exynos shape only).
static ROLE_SWITCH: IrqSafeSpinLock<
    Option<alloc::sync::Arc<narf_drivers_extcon::usb_role::UsbRoleSwitch>>,
> = IrqSafeSpinLock::new(None);

/// The bound core, once probed.
pub fn bound() -> Option<Bound> {
    BOUND.lock().clone()
}

/// Console output toward the USB host through the CDC-ACM
/// gadget. 0 when no gadget is bound or the port is closed.
pub fn console_write(data: &[u8]) -> usize {
    let mut udc = UDC.lock();
    match udc.as_mut().and_then(|u| u.function.as_mut()) {
        Some(function) => function.console_write(data),
        None => 0,
    }
}

/// Console input from the USB host through the CDC-ACM
/// gadget. 0 when no gadget is bound or nothing arrived.
pub fn console_read(out: &mut [u8]) -> usize {
    let mut udc = UDC.lock();
    match udc.as_mut().and_then(|u| u.function.as_mut()) {
        Some(function) => function.console_read(out),
        None => 0,
    }
}

/// Queue one Ethernet frame toward the USB host through the
/// CDC-NCM gadget. `false` when no NCM gadget is bound, the
/// data interface is alt 0, or the bounded queue is full.
pub fn gadget_ncm_tx(frame: &[u8]) -> bool {
    let mut udc = UDC.lock();
    match udc.as_mut().and_then(|u| u.ncm_function.as_mut()) {
        Some(function) => function.queue_frame_to_host(frame),
        None => false,
    }
}

/// Next Ethernet frame received from the USB host through
/// the CDC-NCM gadget, if any.
pub fn gadget_ncm_rx() -> Option<Vec<u8>> {
    let mut udc = UDC.lock();
    udc.as_mut()
        .and_then(|u| u.ncm_function.as_mut())
        .and_then(|function| function.next_frame_from_host())
}

/// Register the DT match. The Stage::Device `probe_all_dt`
/// walk binds the enabled node in tree order. On a tree
/// without one (every x86_64 boot, QEMU `virt`) nothing binds.
pub fn register_dt_driver() {
    narf_bus::register_dt_driver(narf_bus::DtMatch {
        name: "dwc3",
        compatible: COMPATIBLES,
        probe: dt_probe,
    });
}

fn dt_probe(blob: &'static [u8], path: &str) -> Result<(), narf_bus::ProbeError> {
    let node = find_dt(blob).map_err(|e| match e {
        Dwc3Error::NotFound => narf_bus::ProbeError::NotForThisDriver,
        _ => narf_bus::ProbeError::BadDevice,
    })?;
    if node.path != path {
        return Err(narf_bus::ProbeError::NotForThisDriver);
    }
    if BOUND.lock().is_some() {
        return Ok(());
    }
    // Exynos/GS201 shape: validate the glue plan (fail-closed
    // DMA policy, PHY, pool, peripheral-only) before touching
    // clocks or registers. A refusal binds nothing.
    let exynos = if is_exynos_wrapper(&node) {
        let plan = exynos_plan(blob, &node).map_err(|_| narf_bus::ProbeError::BadDevice)?;
        let role_source = DtRoleSource {
            dr_mode: node.dr_mode,
        };
        if role_action(role_source.data_role()) != RoleAction::StartGadget {
            return Err(narf_bus::ProbeError::BadDevice);
        }
        Some(plan)
    } else {
        None
    };
    // Glue execution, declared resources first: clocks
    // prepare-enabled, VBUS rail enabled. A declared resource
    // that cannot resolve fails the probe (dark port refusal,
    // the DWC2 regulator rule).
    let mut clocks = Vec::new();
    if let Some(raw) = &node.clocks {
        narf_clk::register_dt_fixed_clocks(blob);
        let specs = narf_clk::parse_dt_clocks(raw, node.clock_names.as_deref(), |phandle| {
            narf_clk::dt_provider_cells(blob, phandle)
        })
        .map_err(|_| narf_bus::ProbeError::BadDevice)?;
        for spec in &specs {
            let clock =
                narf_clk::resolve_dt_clock(spec).map_err(|_| narf_bus::ProbeError::BadDevice)?;
            clock
                .prepare_enable()
                .map_err(|_| narf_bus::ProbeError::BadDevice)?;
            clocks.push(clock);
        }
    }
    let vbus_rail = match node.vbus_supply {
        Some(phandle) => {
            narf_regulator::register_dt_fixed_regulators(blob);
            let rail =
                narf_regulator::lookup(phandle).map_err(|_| narf_bus::ProbeError::BadDevice)?;
            rail.enable().map_err(|_| narf_bus::ProbeError::BadDevice)?;
            Some(rail)
        }
        None => None,
    };
    // The xHCI registers at the start of the window are left to the
    // host driver, which claims them itself (Linux `dwc3_probe`:
    // "exclude xHCI regs, since it will be requested by the xhci-plat
    // driver").
    // SAFETY: the DT node is this driver's exclusive claim (the
    // bus DT-match registry binds a node at most once) and `reg`
    // is the firmware-described register window, at least the
    // accepted `REG_WINDOW` bytes, so it reaches past the globals.
    let claim = unsafe {
        narf_bus::claim_mmio(
            node.reg + GLOBALS_REGS_START,
            node.reg_size - GLOBALS_REGS_START,
            path,
        )
    }
    .map_err(|_| narf_bus::ProbeError::BadDevice)?;
    let io = Mmio::over_globals(claim.region().virt);
    let snpsid = identify(&io).map_err(|_| narf_bus::ProbeError::BadDevice)?;
    let role = node.dr_mode.role();
    core_init(&io, role).map_err(|_| narf_bus::ProbeError::BadDevice)?;

    let mut host_handed_off = false;
    let mut gadget_running = false;
    match role {
        PortCapability::Host | PortCapability::Otg => {
            // The xHCI register file sits at the window base, below
            // the globals; hand it to the existing host stack.
            super::xhci::probe_platform(node.reg, XHCI_REGS_LEN, node.usb3_lpm_capable)
                .map_err(|_| narf_bus::ProbeError::BadDevice)?;
            host_handed_off = true;
        }
        PortCapability::Device => {
            let speed = node.maximum_speed.unwrap_or(DeviceSpeed::Super);
            let mut udc = Udc::new(speed);
            if let Some(plan) = &exynos {
                // Restricted-pool exception (#5680): pool-only
                // DMA device under a labelled grant, event
                // buffer + TRB ring allocated from the pool
                // before RUN_STOP, composite ACM+NCM composed.
                // SAFETY: `plan.pool` resolved from the node's
                // `memory-region` to an enabled `no-map`
                // `shared-dma-pool`; boot reserved every such
                // range out of System RAM (the same contract
                // `bus::dma::platform_from_dt` relies on), and
                // `CoherentPool::reserved` refuses RAM aliases.
                let pool = unsafe { narf_io::CoherentPool::reserved(plan.pool.0, plan.pool.1) }
                    .map_err(|_| narf_bus::ProbeError::BadDevice)?;
                let grant = narf_io::RestrictedPoolGrant::new(POOL_SUNSET)
                    .ok_or(narf_bus::ProbeError::BadDevice)?;
                let mut dma = narf_io::DmaDevice::restricted_pool(pool, grant);
                dma.dma_set_mask_and_coherent(narf_io::dma_bit_mask(32))
                    .map_err(|_| narf_bus::ProbeError::BadDevice)?;
                let domain = narf_lib::id::DomainId::DRIVER_0;
                let event_buf = dma
                    .alloc_coherent(4096, domain)
                    .map_err(|_| narf_bus::ProbeError::BadDevice)?;
                let trb_ring = dma
                    .alloc_coherent(4096, domain)
                    .map_err(|_| narf_bus::ProbeError::BadDevice)?;
                if !dma.can_access_buffer(&event_buf) || !dma.can_access_buffer(&trb_ring) {
                    return Err(narf_bus::ProbeError::BadDevice);
                }
                udc.dma_pool = Some(plan.pool);
                udc.program_event_buffer(&io, event_buf.dma_addr().raw(), 4096)
                    .map_err(|_| narf_bus::ProbeError::BadDevice)?;
                if !udc.register_composite_acm_ncm() {
                    return Err(narf_bus::ProbeError::BadDevice);
                }
                *POOL_DMA.lock() = Some(dma);
                *POOL_BUFFERS.lock() = alloc::vec![event_buf, trb_ring];
            } else if !udc.register_cdc_acm() {
                return Err(narf_bus::ProbeError::BadDevice);
            }
            udc.start(&io)
                .map_err(|_| narf_bus::ProbeError::BadDevice)?;
            gadget_running = udc.running;
            *UDC.lock() = Some(udc);
        }
    }
    let _ = writeln!(
        narf_console::Writer,
        "  dwc3 {}: bound at {:#x}, core {:#010x}, mode {:?} role {:?}, \
         clocks {}, vbus {}, resets {:?}, phys {:?}, host-handoff {}, \
         gadget {} (silicon untested)",
        node.path,
        node.reg,
        snpsid,
        node.dr_mode,
        role,
        clocks.len(),
        vbus_rail.is_some(),
        node.reset_phandle,
        node.phy_phandle,
        host_handed_off,
        gadget_running,
    );
    if let Some(plan) = &exynos {
        // The exception is labelled at every boot, with its
        // sunset, and the bootloader-owned state is stated:
        // hygiene, not isolation (#5680 §6).
        let _ = writeln!(
            narf_console::Writer,
            "  dwc3-exynos {}: untranslated DMA (bypass-risk exception) \
             from restricted pool {:#x}+{:#x}, gadget-only, sunset: {}; \
             PHY {} windows {:?} left as bootloader left it, \
             power-domain {:?} bootloader-owned (not toggled), \
             connector {:?}, quirks {:?} (silicon untested)",
            plan.wrapper_path,
            plan.pool.0,
            plan.pool.1,
            POOL_SUNSET,
            plan.phy.path,
            plan.phy.windows,
            plan.power_domain,
            plan.connector.as_ref().map(|c| (
                c.data_role.clone(),
                c.power_role.clone(),
                c.try_power_role.clone()
            )),
            node.quirks,
        );
        register_role_switch(io, plan);
    }
    claim.keep();
    *CLOCKS.lock() = clocks;
    *VBUS_SUPPLY.lock() = vbus_rail;
    *BOUND.lock() = Some(Bound {
        node,
        snpsid,
        role,
        host_handed_off,
        gadget_running,
        exynos,
    });
    Ok(())
}

/// Type-C role-switch provider for the Exynos gadget: the
/// TCPC side (#5686) asks for device/none/host through the
/// `usb_role` class; device starts the gadget, none stops
/// it, host is refused under the restricted-pool exception.
/// No VBUS/charger surface exists here.
#[derive(Debug)]
struct ExynosRoleSwitch {
    io: Mmio,
}

impl narf_drivers_extcon::usb_role::UsbRoleSwitchOps for ExynosRoleSwitch {
    fn set(
        &self,
        role: narf_drivers_extcon::usb_role::UsbRole,
    ) -> narf_drivers_extcon::usb_role::UsbRoleFuture<'_, Result<(), i64>> {
        let io = self.io;
        Box::pin(async move {
            use narf_drivers_extcon::usb_role::UsbRole;
            let decision = match role {
                UsbRole::Device => TypecDataRole::Device,
                UsbRole::None => TypecDataRole::None,
                UsbRole::Host => TypecDataRole::Host,
            };
            match role_action(decision) {
                RoleAction::StartGadget => {
                    let mut udc = UDC.lock();
                    match udc.as_mut() {
                        Some(udc) if !udc.running => {
                            udc.start(&io).map_err(|_| narf_lib::errno::EIO)
                        }
                        Some(_) => Ok(()),
                        None => Err(narf_lib::errno::EOPNOTSUPP),
                    }
                }
                RoleAction::StopGadget => {
                    let mut udc = UDC.lock();
                    if let Some(udc) = udc.as_mut() {
                        udc.stop(&io);
                    }
                    Ok(())
                }
                RoleAction::RefuseHost => Err(narf_lib::errno::EOPNOTSUPP),
            }
        })
    }

    fn get(
        &self,
    ) -> narf_drivers_extcon::usb_role::UsbRoleFuture<
        '_,
        Option<narf_drivers_extcon::usb_role::UsbRole>,
    > {
        Box::pin(async move {
            use narf_drivers_extcon::usb_role::UsbRole;
            let udc = UDC.lock();
            Some(match udc.as_ref() {
                Some(udc) if udc.running => UsbRole::Device,
                _ => UsbRole::None,
            })
        })
    }
}

fn register_role_switch(io: Mmio, plan: &GluePlan) {
    use narf_drivers_extcon::fwnode::Fwnode;
    use narf_drivers_extcon::usb_role::{usb_role_switch_register, SysfsParent, UsbRoleSwitchDesc};
    let ops = narf_lib::sync::shared_arc(ExynosRoleSwitch { io });
    match usb_role_switch_register(UsbRoleSwitchDesc {
        fwnode: Some(Fwnode::Of(plan.wrapper_path.clone())),
        // The TCPC owns role decisions; userspace must not
        // ask for host mode around the pool exception.
        allow_userspace_control: false,
        name: None,
        parent_name: String::from("dwc3-exynos"),
        parent: SysfsParent::Virtual,
        ops,
    }) {
        Ok(sw) => *ROLE_SWITCH.lock() = Some(sw),
        Err(error) => {
            let _ = writeln!(
                narf_console::Writer,
                "  dwc3-exynos: role switch registration failed ({error}); \
                 gadget stays in DT-stated device role"
            );
        }
    }
}

#[cfg(test)]
mod tests {
    use super::*;
    extern crate std;
    use std::sync::Mutex;

    /// Register model: reads return programmed values,
    /// `CORESOFTRESET`/`CmdAct` self-clear on read (hardware
    /// completion), every write is logged.
    struct Model {
        regs: Mutex<[u32; 0x4000]>,
        writes: Mutex<Vec<(usize, u32)>>,
    }

    impl Model {
        fn new() -> Self {
            let mut regs = [0u32; 0x4000];
            regs[regs::GSNPSID / 4] = 0x5533_310a;
            Self {
                regs: Mutex::new(regs),
                writes: Mutex::new(Vec::new()),
            }
        }
        fn wrote(&self, off: usize) -> Option<u32> {
            self.writes
                .lock()
                .expect("model lock")
                .iter()
                .rev()
                .find(|(o, _)| *o == off)
                .map(|(_, v)| *v)
        }
    }

    impl Dwc3Io for Model {
        fn read32(&self, off: usize) -> u32 {
            let mut regs = self.regs.lock().expect("model lock");
            let value = regs[off / 4];
            // Hardware self-clearing bits.
            if off == regs::GCTL {
                regs[off / 4] = value & !GCTL_CORESOFTRESET;
            }
            if off >= regs::DEPCMD_BASE
                && (off - regs::DEPCMD_BASE) % regs::DEPCMD_STRIDE == regs::CMD
            {
                regs[off / 4] = value & !depcmd::CMDACT;
            }
            value
        }
        fn write32(&self, off: usize, val: u32) {
            self.regs.lock().expect("model lock")[off / 4] = val;
            self.writes.lock().expect("model lock").push((off, val));
        }
    }

    #[test]
    fn identify_and_core_init_host_and_device() {
        let io = Model::new();
        assert_eq!(identify(&io), Ok(0x5533_310a));
        core_init(&io, PortCapability::Host).expect("host init");
        let gctl = io.read32(regs::GCTL);
        assert_eq!(dwc3::port_capability(gctl), Some(PortCapability::Host));
        assert_eq!(gctl & GCTL_CORESOFTRESET, 0);
        core_init(&io, PortCapability::Device).expect("device init");
        assert_eq!(
            dwc3::port_capability(io.read32(regs::GCTL)),
            Some(PortCapability::Device)
        );
        // A DWC2 identity refuses.
        io.write32(regs::GSNPSID, 0x4f54_4743);
        assert_eq!(identify(&io), Err(Dwc3Error::NotDwc3));
    }

    #[test]
    fn dr_mode_roles() {
        assert_eq!(DrMode::Host.role(), PortCapability::Host);
        assert_eq!(DrMode::Otg.role(), PortCapability::Host);
        assert_eq!(DrMode::Peripheral.role(), PortCapability::Device);
        assert_eq!(
            parse_maximum_speed(b"super-speed\0"),
            Some(DeviceSpeed::Super)
        );
        assert_eq!(parse_maximum_speed(b"bogus\0"), None);
    }

    #[test]
    fn gadget_trb_and_physical_ep() {
        let trb = GadgetTrb::normal(0x1_0000_1000, 512);
        assert_eq!(trb.bpl, 0x1000);
        assert_eq!(trb.bph, 1);
        assert_eq!(trb.size, 512);
        assert!(trb.ctrl & GadgetTrb::HWO != 0);
        assert_eq!((trb.ctrl >> 4) & 0x3f, trbctl::NORMAL);
        assert_eq!(trb.pack()[12..16], trb.ctrl.to_le_bytes());
        assert_eq!(physical_ep(0x00), 0);
        assert_eq!(physical_ep(0x80), 1);
        assert_eq!(physical_ep(0x81), 3);
        assert_eq!(physical_ep(0x03), 6);
    }

    #[test]
    fn udc_start_enable_transfer_stall_stop() {
        let io = Model::new();
        let mut udc = Udc::new(DeviceSpeed::Super);
        assert!(udc.register_cdc_acm());
        udc.start(&io).expect("start");
        assert!(udc.running);
        assert_eq!(io.wrote(regs::DCTL).unwrap() & DCTL_RUN_STOP, DCTL_RUN_STOP);
        assert_eq!(io.wrote(regs::DCFG).unwrap() & DCFG_DEVSPD_MASK, 4);
        assert_eq!(io.wrote(regs::DEVTEN), Some(DEVTEN_ARMED));
        // EP0 + interrupt 0x81 (phys 3) + bulk-in 0x82 (5) +
        // bulk-out 0x03 (6).
        assert_eq!(
            io.wrote(regs::DALEPENA),
            Some(0x3 | (1 << 3) | (1 << 5) | (1 << 6))
        );
        udc.enable_endpoint(&io, 0x82, EpType::Bulk, 1024)
            .expect("enable bulk in");
        assert_eq!(udc.endpoint_state(5), Some(EndpointState::Enabled));
        // Double-enable refuses before programming.
        assert_eq!(
            udc.enable_endpoint(&io, 0x82, EpType::Bulk, 1024),
            Err(Dwc3Error::BadEndpoint)
        );
        udc.start_transfer(&io, 0x82, 0x20_0000).expect("xfer");
        assert_eq!(udc.endpoint_state(5), Some(EndpointState::Transferring));
        udc.transfer_complete(0x82).expect("complete");
        udc.stall(&io, 0x82).expect("stall");
        assert_eq!(udc.endpoint_state(5), Some(EndpointState::Stalled));
        udc.clear_stall(&io, 0x82).expect("clear stall");
        assert_eq!(udc.endpoint_state(5), Some(EndpointState::Enabled));
        udc.set_address(&io, 7).expect("address");
        assert_eq!(
            (io.wrote(regs::DCFG).unwrap() & DCFG_DEVADDR_MASK) >> DCFG_DEVADDR_SHIFT,
            7
        );
        assert_eq!(udc.set_address(&io, 200), Err(Dwc3Error::BadEndpoint));
        udc.stop(&io);
        assert!(!udc.running);
        assert_eq!(udc.endpoint_state(5), Some(EndpointState::Disabled));
        assert_eq!(io.wrote(regs::DCTL).unwrap() & DCTL_RUN_STOP, 0);
    }

    #[test]
    fn cdc_acm_serial_surface() {
        let mut function = CdcAcmFunction::new().expect("function");
        // Port closed: console output refused.
        assert_eq!(function.console_write(b"hello"), 0);
        function.set_control_lines(0x1); // DTR.
        assert_eq!(function.console_write(b"hello"), 5);
        let mut out = [0u8; 8];
        assert_eq!(function.host_read(&mut out), 5);
        assert_eq!(&out[..5], b"hello");
        assert_eq!(function.host_write(b"ping"), 4);
        assert_eq!(function.console_read(&mut out), 4);
        assert_eq!(&out[..4], b"ping");
        // Line coding validation keeps the old coding on refuse.
        let mut bad = LineCoding::console_default();
        bad.data_bits = 9;
        assert!(!function.set_line_coding(bad));
        assert_eq!(function.line_coding, LineCoding::console_default());
        let mut good = LineCoding::console_default();
        good.baud = 921_600;
        assert!(function.set_line_coding(good));
        assert_eq!(function.line_coding.baud, 921_600);
    }

    #[test]
    fn byte_queue_wraps_and_counts_drops() {
        let mut queue = ByteQueue::new();
        assert!(queue.is_empty());
        assert_eq!(queue.push(&[7u8; 4096]), 4096);
        assert_eq!(queue.push(b"overflow"), 0);
        assert_eq!(queue.dropped, 8);
        let mut out = [0u8; 16];
        assert_eq!(queue.pop(&mut out), 16);
        assert_eq!(queue.push(&[9u8; 16]), 16);
        assert_eq!(queue.len(), 4096);
    }

    // ── GS201 fixture (#5682) ──────────────────────────────────
    // Synthetic tree carrying the stock GS201 shape [image]:
    // exynos9-dwusb wrapper, synopsys,dwc3 peripheral core,
    // USBDRD PHY, xhci_dma pool, MAX77759 connector. Addresses
    // are expected values here, never driver constants.

    struct FNode {
        name: &'static str,
        props: Vec<(&'static str, Vec<u8>)>,
        children: Vec<FNode>,
    }

    fn cells(values: &[u32]) -> Vec<u8> {
        values.iter().flat_map(|v| v.to_be_bytes()).collect()
    }
    fn text(value: &str) -> Vec<u8> {
        let mut out = value.as_bytes().to_vec();
        out.push(0);
        out
    }
    fn emit(s: &mut Vec<u8>, strings: &mut Vec<u8>, node: &FNode) {
        fn pad(s: &mut Vec<u8>) {
            while s.len() % 4 != 0 {
                s.push(0);
            }
        }
        s.extend_from_slice(&1u32.to_be_bytes());
        s.extend_from_slice(node.name.as_bytes());
        s.push(0);
        pad(s);
        for (name, value) in &node.props {
            let off = strings.len() as u32;
            strings.extend_from_slice(name.as_bytes());
            strings.push(0);
            s.extend_from_slice(&3u32.to_be_bytes());
            s.extend_from_slice(&(value.len() as u32).to_be_bytes());
            s.extend_from_slice(&off.to_be_bytes());
            s.extend_from_slice(value);
            pad(s);
        }
        for child in &node.children {
            emit(s, strings, child);
        }
        s.extend_from_slice(&2u32.to_be_bytes());
    }
    fn make_blob(children: Vec<FNode>) -> Vec<u8> {
        let root = FNode {
            name: "",
            props: alloc::vec![
                ("#address-cells", cells(&[2])),
                ("#size-cells", cells(&[1])),
            ],
            children,
        };
        let (mut s, mut strings) = (Vec::new(), Vec::new());
        emit(&mut s, &mut strings, &root);
        s.extend_from_slice(&9u32.to_be_bytes());
        let off_struct = 56u32;
        let off_strings = off_struct + s.len() as u32;
        let mut out = Vec::new();
        for v in [
            0xd00d_feedu32,
            off_strings + strings.len() as u32,
            off_struct,
            off_strings,
            40,
            17,
            16,
            0,
            strings.len() as u32,
            s.len() as u32,
        ] {
            out.extend_from_slice(&v.to_be_bytes());
        }
        out.extend_from_slice(&[0; 16]);
        out.extend_from_slice(&s);
        out.extend_from_slice(&strings);
        out
    }

    fn gs201_blob(
        dr_mode: &str,
        dwc3_extra: Vec<(&'static str, Vec<u8>)>,
        phy_compat: &str,
    ) -> Vec<u8> {
        let phys = cells(&[0x1a0, 0, 0x1a0, 1]);
        let phy_names = b"usb2-phy\0usb3-phy\0".to_vec();
        let mut dwc3_props = alloc::vec![
            ("compatible", text("synopsys,dwc3")),
            ("reg", cells(&[0, 0x1121_0000, 0x1_0000])),
            ("dr_mode", text(dr_mode)),
            ("maximum-speed", text("super-speed-plus")),
            ("memory-region", cells(&[0x1a1])),
            ("phys", phys.clone()),
            ("phy-names", phy_names.clone()),
            ("clocks", cells(&[0x74, 0x22f, 0x74, 0x227])),
            ("clock-names", b"aclk\0sclk\0".to_vec()),
            ("interrupts", cells(&[0, 0x17b, 4])),
            ("snps,dis-u1-entry-quirk", Vec::new()),
            ("snps,dis-u2-entry-quirk", Vec::new()),
            ("snps,usb2-gadget-lpm-disable", Vec::new()),
            ("snps,has-lpm-erratum", Vec::new()),
            ("snps,lpm-nyet-threshold", cells(&[0])),
            ("snps,quirk-frame-length-adjustment", cells(&[0x20])),
        ];
        dwc3_props.extend(dwc3_extra);
        make_blob(alloc::vec![
            FNode {
                name: "reserved-memory",
                props: alloc::vec![
                    ("#address-cells", cells(&[2])),
                    ("#size-cells", cells(&[1])),
                    ("ranges", Vec::new()),
                ],
                children: alloc::vec![FNode {
                    name: "xhci_dma@97000000",
                    props: alloc::vec![
                        ("compatible", text("shared-dma-pool")),
                        ("no-map", Vec::new()),
                        ("reg", cells(&[0, 0x9700_0000, 0x40_0000])),
                        ("phandle", cells(&[0x1a1])),
                    ],
                    children: Vec::new(),
                }],
            },
            FNode {
                name: "usb@11210000",
                props: alloc::vec![
                    ("compatible", text("samsung,exynos9-dwusb")),
                    ("reg", cells(&[0, 0x1121_0000, 0x1_0000])),
                    ("status", text("okay")),
                    ("#address-cells", cells(&[2])),
                    ("#size-cells", cells(&[1])),
                    ("ranges", Vec::new()),
                    ("clocks", cells(&[0x74, 0x22f, 0x74, 0x227, 0x74, 0x3a])),
                    ("clock-names", b"aclk\0sclk\0bus\0".to_vec()),
                    ("phys", phys),
                    ("phy-names", phy_names),
                    ("power-domains", cells(&[0x70])),
                    ("interrupts", cells(&[0, 0x17b, 4])),
                ],
                children: alloc::vec![FNode {
                    name: "dwc3",
                    props: dwc3_props,
                    children: Vec::new(),
                }],
            },
            FNode {
                name: "phy@11200000",
                props: alloc::vec![
                    ("compatible", text(phy_compat)),
                    ("status", text("okay")),
                    ("#phy-cells", cells(&[1])),
                    (
                        "reg",
                        cells(&[
                            0,
                            0x1120_0000,
                            0x200,
                            0,
                            0x110f_0000,
                            0x2800,
                            0,
                            0x1110_0000,
                            0x800,
                            0,
                            0x1121_0000,
                            0x1_0000,
                        ]),
                    ),
                    ("phandle", cells(&[0x1a0])),
                    ("power-domains", cells(&[0x70])),
                ],
                children: Vec::new(),
            },
            FNode {
                name: "max77759tcpc@25",
                props: alloc::vec![
                    ("compatible", text("max77759tcpc")),
                    ("status", text("okay")),
                ],
                children: alloc::vec![FNode {
                    name: "connector",
                    props: alloc::vec![
                        ("compatible", text("usb-c-connector")),
                        ("data-role", text("dual")),
                        ("power-role", text("dual")),
                        ("try-power-role", text("sink")),
                        ("usb-role-switch", Vec::new()),
                    ],
                    children: Vec::new(),
                }],
            },
        ])
    }

    #[test]
    fn gs201_fixture_binds_and_plans() {
        let blob = gs201_blob("peripheral", Vec::new(), "samsung,exynos-usbdrd-phy");
        let node = find_dt(&blob).expect("dwc3 node");
        assert_eq!(node.path, "/usb@11210000/dwc3");
        assert_eq!(node.reg, 0x1121_0000);
        assert_eq!(node.dr_mode, DrMode::Peripheral);
        assert_eq!(node.maximum_speed, Some(DeviceSpeed::SuperPlus));
        assert_eq!(node.wrapper_path.as_deref(), Some("/usb@11210000"));
        assert!(is_exynos_wrapper(&node));
        assert_eq!(node.phys, alloc::vec![(0x1a0, 0), (0x1a0, 1)]);
        assert_eq!(node.phy_names, alloc::vec!["usb2-phy", "usb3-phy"]);
        assert_eq!(node.memory_region, Some(0x1a1));
        assert!(!node.has_iommus);
        assert_eq!(node.power_domain, Some(0x70));
        assert!(node.quirks.dis_u1_entry && node.quirks.has_lpm_erratum);
        assert_eq!(node.quirks.frame_length_adjustment, Some(0x20));

        let plan = exynos_plan(&blob, &node).expect("glue plan");
        assert_eq!(plan.pool, (0x9700_0000, 0x40_0000));
        assert_eq!(plan.phy.path, "/phy@11200000");
        assert_eq!(plan.phy.windows.len(), 4);
        assert_eq!(plan.phy.windows[0], (0x1120_0000, 0x200));
        let connector = plan.connector.expect("connector");
        assert_eq!(connector.data_role.as_deref(), Some("dual"));
        assert_eq!(connector.try_power_role.as_deref(), Some("sink"));
        assert!(connector.usb_role_switch);
    }

    #[test]
    fn gs201_fixture_refusals_fail_closed() {
        use super::super::dwc3_exynos::GlueError;
        // Host mode does not ship under the pool exception.
        let blob = gs201_blob("host", Vec::new(), "samsung,exynos-usbdrd-phy");
        let node = find_dt(&blob).expect("node");
        assert_eq!(
            exynos_plan(&blob, &node),
            Err(GlueError::HostModeUnderPoolException)
        );
        // An available IOMMU must not be bypassed.
        let blob = gs201_blob(
            "peripheral",
            alloc::vec![("iommus", cells(&[0x99]))],
            "samsung,exynos-usbdrd-phy",
        );
        let node = find_dt(&blob).expect("node");
        assert_eq!(
            exynos_plan(&blob, &node),
            Err(GlueError::IommuPresentRefuseBypass)
        );
        // Unknown PHY provider refuses.
        let blob = gs201_blob("peripheral", Vec::new(), "vendor,unknown-phy");
        let node = find_dt(&blob).expect("node");
        assert_eq!(exynos_plan(&blob, &node), Err(GlueError::BadPhy));
    }

    #[test]
    fn composite_acm_ncm_enumeration_model() {
        let io = Model::new();
        let mut udc = Udc::new(DeviceSpeed::SuperPlus);
        assert!(udc.register_composite_acm_ncm());
        let acm = udc.function.as_ref().expect("acm");
        let ncm = udc.ncm_function.as_ref().expect("ncm");
        assert_eq!(acm.layout.control_interface, 0);
        assert_eq!(ncm.layout.control_interface, 2);
        assert_eq!(ncm.layout.bulk_in_endpoint, 0x85);

        // Descriptors: lengths self-consistent, 4 interfaces.
        let config = descriptors::configuration_descriptor(
            udc.function.as_ref(),
            udc.ncm_function.as_ref(),
            DeviceSpeed::SuperPlus,
        );
        assert_eq!(config[1], 2);
        assert_eq!(
            u16::from_le_bytes([config[2], config[3]]) as usize,
            config.len()
        );
        assert_eq!(config[4], 4);
        let device = descriptors::device_descriptor(DeviceSpeed::SuperPlus);
        assert_eq!(device[4], 0xef);
        assert_eq!(
            u16::from_le_bytes([device[8], device[9]]),
            descriptors::ID_VENDOR
        );

        udc.start(&io).expect("start");
        // EP0 + ACM eps (phys 3,5,6) + NCM eps (phys 9,11,12).
        assert_eq!(
            io.wrote(regs::DALEPENA),
            Some(0x3 | (1 << 3) | (1 << 5) | (1 << 6) | (1 << 9) | (1 << 11) | (1 << 12))
        );
        assert_eq!(udc.enumeration, EnumerationState::Attached);
        udc.set_address(&io, 7).expect("address");
        udc.set_configuration(1).expect("configure");
        assert_eq!(udc.enumeration, EnumerationState::Configured(7));
        // NCM data alt 1, frame flow, then replug reset.
        udc.set_interface(3, 1).expect("ncm alt 1");
        assert!(udc
            .ncm_function
            .as_mut()
            .expect("ncm")
            .queue_frame_to_host(&[0x5a; 60]));
        udc.stop(&io);
        assert_eq!(udc.enumeration, EnumerationState::Detached);
        assert_eq!(udc.ncm_function.as_ref().expect("ncm").queued(), (0, 0));
    }

    #[test]
    fn udc_suspend_resume_gates_transfers() {
        let io = Model::new();
        let mut udc = Udc::new(DeviceSpeed::Super);
        // Suspend/resume refuse outside configured/suspended.
        assert!(udc.suspend().is_err());
        assert!(udc.resume().is_err());
        udc.enumeration = EnumerationState::Configured(7);
        udc.suspend().expect("suspend from configured");
        assert_eq!(udc.enumeration, EnumerationState::Suspended(7));
        // No transfer starts while suspended, even on an
        // otherwise-enabled endpoint path.
        assert_eq!(
            udc.start_transfer(&io, 0x81, 0x1000),
            Err(Dwc3Error::BadEndpoint)
        );
        // Address/configuration changes refuse while suspended.
        assert!(udc.set_configuration(0).is_err());
        assert_eq!(udc.enumeration, EnumerationState::Suspended(7));
        udc.resume().expect("resume");
        assert_eq!(udc.enumeration, EnumerationState::Configured(7));
        // Disconnect path (stop) from suspended resets clean.
        udc.suspend().expect("suspend again");
        udc.stop(&io);
        assert_eq!(udc.enumeration, EnumerationState::Detached);
        assert!(udc.resume().is_err());
    }

    #[test]
    fn pool_exception_contains_dma_addresses() {
        let io = Model::new();
        let mut udc = Udc::new(DeviceSpeed::Super);
        assert!(udc.register_composite_acm_ncm());
        udc.dma_pool = Some((0x9700_0000, 0x40_0000));
        udc.program_event_buffer(&io, 0x9700_0000, 4096)
            .expect("event buffer in pool");
        assert_eq!(io.wrote(regs::GEVNTADRLO), Some(0x9700_0000));
        assert_eq!(io.wrote(regs::GEVNTSIZ), Some(4096));
        assert_eq!(
            udc.program_event_buffer(&io, 0x8000_0000, 4096),
            Err(Dwc3Error::BadEndpoint),
            "event buffer outside the pool refused"
        );
        udc.start(&io).expect("start");
        udc.enable_endpoint(&io, 0x85, EpType::Bulk, 1024)
            .expect("enable ncm bulk in");
        assert_eq!(
            udc.start_transfer(&io, 0x85, 0x8000_1000),
            Err(Dwc3Error::BadEndpoint),
            "TRB ring outside the pool never reaches hardware"
        );
        udc.start_transfer(&io, 0x85, 0x9700_1000)
            .expect("TRB ring in pool");
    }
}
