// SPDX-License-Identifier: GPL-2.0-or-later
// SPDX-FileCopyrightText: NARF contributors
// Linux kernel credits: see LICENSES.md.
//
// Evidence for the node shapes modelled here is the Pixel 7
// (panther) factory-image Devicetree parsed in the M0 audit
// (programme tracker #5676): the `gs201-1.dtb` base tree plus the
// panther MP overlay (`dtbo.img.22.dtbo`, fragment@36 targeting
// `pcie_1`). No vendor driver source was consulted and no register
// semantics are derived from the image: the DT names windows, it
// does not document what writing them does.

//! Google GS201 PCIe root complex (`samsung,exynos-pcie-rc`),
//! channel 1 at `0x1452_0000` on panther — the Gen2 x1 link the
//! BCM4389 Wi-Fi endpoint sits behind (#5689, tracker #5676,
//! Wave C / D2).
//!
//! ## What the Devicetree actually says [image]
//!
//! Base tree, `/pcie@14520000` (`status = "disabled"` until the
//! overlay): eight `reg` windows named `elbi`, `udbg`, `phy`,
//! `sysreg`, `dbi`, `pcs`, `config`, `ia`; `ch-num = <1>`;
//! `ip-ver = <0x984500>`; `num-lanes = <2>` and
//! `max-link-speed = <3>` (the silicon ceiling, not the board
//! configuration); one mem32 `ranges` window (CPU = PCI =
//! `0x6000_0000`, size `0x00ff_0000`); six GIC SPIs
//! `0x1ac..=0x1b1` level-high; an `interrupt-map` whose
//! `interrupt-map-mask` is all zero (every child address/pin
//! matches the single entry, routing INTx to SPI `0x1ac`);
//! `gpios = <&gph2 0 1>` (the PERST# pin, also the
//! `pcie1_perst` pinctrl state on `gph2-0`, with `pcie1_clkreq`
//! on `gph2-1`); `samsung,syscon-phandle` to the PMU syscon at
//! `0x1806_0000` with `pmu-offset = <0x3ec4>`; and a family of
//! vendor `use-*` properties encoded as the *strings*
//! `"true"`/`"false"`, all `"false"` in the base tree.
//!
//! The panther overlay (fragment@36) is the board configuration:
//! `status = "okay"`, `num-lanes = <1>`, `max-link-speed = <2>`
//! (Gen2 x1), `use-sysmmu = "true"`, `use-sicd`, `use-ia`,
//! `use-l1ss` and `use-secure-atu` true, `ep-device-type = <1>`,
//! `pcie,wlan-gpio = <&gph2 4 1>` (WLAN enable), and
//! `vreg1-supply` / `vreg2-supply` resolving to S2MPG13 LDO3
//! (`L3S_PCIE1`) and LDO18 (`L18S_PCIE1`), both
//! `regulator-always-on`. Notably the overlay does **not** flip
//! `use-msi` or `use-cache-coherency` on this channel (channel 0,
//! the modem link, flips both): as described, Wi-Fi interrupts
//! are legacy INTx and the endpoint is not described coherent.
//!
//! The matching SysMMU is a separate node,
//! `/sysmmu@145C0000` (`samsung,pcie-sysmmu`, `port-name =
//! "PCIe_CH1"`, `pcie-vid-num = <1>`, SPI `0x1be`): association
//! is by channel number, not by an `iommus` phandle on the PCIe
//! node (there is none). See the #5680 design on that issue.
//!
//! ## What is not known, and therefore fail-closed [unknown]
//!
//! - **Register semantics.** The DT names the `elbi`/`phy`/`dbi`/
//!   `pcs`/`config`/`ia` windows; nothing in the image or in
//!   mainline documents the GS201 programming sequence (PHY
//!   calibration, ELBI link control, iATU/IA setup, MSI
//!   controller). This module therefore never dereferences MMIO.
//!   Config-space access goes through the [`ConfigSeam`] trait,
//!   whose default implementation refuses with
//!   [`Error::UnknownSemantics`]; link status arrives as an
//!   observation from a seam, never as an invented status bit.
//! - **Clocks, power domains, PHY, resets.** The node carries no
//!   `clocks`, `power-domains`, `phys` or `resets` property at
//!   all. The parser records those specifiers generically when a
//!   board does describe them, and the seam assessment reports
//!   [`SeamVerdict::NotDescribed`] when it does not. Per the
//!   #5679 contract, "the bootloader left it on" may only be
//!   assumed after readback, so an undescribed clock/PD blocks
//!   link start until a provider seam returns
//!   [`SeamVerdict::BootloaderOwnedVerified`] (or `Ready`).
//! - **Supplies.** Both PCIE1 rails are `regulator-always-on`:
//!   bootloader-owned under #5679's untouched-rail rule. The
//!   model records them and refuses to treat them as switchable;
//!   a regulator seam must verify them by readback before start.
//! - **The five unnamed SPIs** (`0x1ad..=0x1b1`) have no
//!   `interrupt-names` on this channel. They are recorded, never
//!   bound: guessing which is link/PM/error would be invention.
//!
//! ## DMA posture (#5680, mandatory)
//!
//! Wi-Fi DMA is authorised only through [`authorize_dma`], which
//! requires all of: `use-sysmmu = "true"` in DT, a channel-matched
//! `samsung,pcie-sysmmu` unit, a SysMMU seam reporting the domain
//! attached and translating, the IOMMU core in
//! [`narf_io::iommu::IommuMode::PerDomain`], and a restricted DMA
//! pool ([`RestrictedPool`]) that does not overlap any controller
//! window or the outbound MMIO window. There is no identity-DMA
//! path in this API: a restricted pool without SysMMU translation
//! is hygiene, not isolation, and is refused as such. Until a domain
//! attaches through the #5735 seam ([`SysMmuDomainSeam`]) with
//! cited hardware ops, DMA authorisation refuses — that is the
//! intended state, not a stub.
//!
//! ## Link training
//!
//! [`LinkMachine`] is the pure state machine the silicon sequence
//! will drive: supplies → clocks/PD → PHY → PERST# asserted →
//! PERST# released → training polls → up/down. Ordering is
//! enforced (PERST# cannot release before supplies, clocks, PHY
//! and the SysMMU domain are ready; training cannot start before
//! release), the poll budget is caller-supplied (no timing is
//! invented here), a negotiated speed/width above the DT cap is a
//! protocol violation, and a downgrade below the cap earns exactly
//! one retrain via the PCIe core's
//! [`crate::pci_link::retrain_worthwhile`] policy before being
//! accepted-and-reported. Enumeration and DMA are only permitted
//! in the `LinkUp` state.
//!
//! Silicon is unrun: no device interaction in this lane. The DT
//! probe ([`register_dt_driver`]) parses and records each enabled
//! `samsung,exynos-pcie-rc` node and returns
//! `ProbeError::NotDriven` with the fail-closed reason; it touches
//! no MMIO and binds no endpoint.
//!
//! Deliberate remainder (named on #5689): ELBI/PHY/PCS/IA register
//! programming from vendor-source evidence, the SysMMU backend
//! seam (#5680), clock/PD providers (#5677/#5679), MSI controller
//! semantics if a board ever describes `use-msi`, L1SS/SICD power
//! management, and silicon validation.

extern crate alloc;

use alloc::string::String;
use alloc::vec::Vec;

use narf_firmware_fdt as fdt;
use narf_lib::sync::IrqSafeSpinLock;

use crate::driver_match::ProbeError;

/// The compatible this driver claims.
pub const DT_COMPATIBLE: [&str; 1] = ["samsung,exynos-pcie-rc"];
/// The per-channel SysMMU compatible (#5680).
pub const SYSMMU_COMPATIBLE: &str = "samsung,pcie-sysmmu";

/// Panther channel-1 facts, pinned for the fixture tests. The
/// parser is DT-generic; these constants are evidence, not inputs.
pub const PANTHER_CH1_ELBI: u64 = 0x1452_0000;
/// Panther ch1 outbound window CPU/PCI base and size.
pub const PANTHER_CH1_RANGES_BASE: u64 = 0x6000_0000;
/// Panther ch1 outbound window size (`0x00ff_0000`).
pub const PANTHER_CH1_RANGES_SIZE: u64 = 0x00ff_0000;
/// Panther ch1 INTx SPI (INTID 460).
pub const PANTHER_CH1_INTX_SPI: u32 = 0x1ac;
/// Panther ch1 SysMMU window base.
pub const PANTHER_CH1_SYSMMU_BASE: u64 = 0x145c_0000;
/// Panther ch1 SysMMU SPI (INTID 478).
pub const PANTHER_CH1_SYSMMU_SPI: u32 = 0x1be;

/// Failure classification: every [`Error`] maps to exactly one
/// class, so probe/start/DMA refusals are reportable by kind
/// without string matching. Fixture tests pin the mapping.
#[derive(Copy, Clone, Debug, PartialEq, Eq)]
pub enum FailureClass {
    /// Not this driver's node (disabled, wrong compatible, absent).
    NotOurs,
    /// The DT description is malformed or self-contradictory.
    MalformedDt,
    /// Well-formed DT describing a shape this model does not
    /// support (unknown window name, unsupported lane count…).
    UnsupportedShape,
    /// A required provider seam (clock/PD/PHY/GPIO/SysMMU/MSI) is
    /// absent or has not verified its resource.
    SeamAbsent,
    /// A policy refusal: the description asks for something the
    /// programme forbids (identity DMA, pool-only DMA, toggling an
    /// always-on rail…).
    PolicyRefused,
    /// Register/sequence semantics are not established by
    /// evidence; refusing rather than inventing them.
    UnknownSemantics,
    /// The link itself failed (timeout, protocol violation, lost).
    LinkFailure,
    /// A bounded resource (BAR window, DMA pool) is exhausted or
    /// the request does not fit it.
    ResourceExhausted,
}

/// Why a parse, start assessment, DMA authorisation, link step or
/// config access was refused.
#[derive(Copy, Clone, Debug, PartialEq, Eq)]
pub enum Error {
    NotOurs,
    BadReg,
    UnknownWindow,
    DuplicateWindow,
    OverlappingWindows,
    BadRanges,
    BadInterrupts,
    BadInterruptMap,
    UnresolvedSupply,
    BadUseFlag,
    BadChannel,
    BadLinkCap,
    AmbiguousSysMmu,
    NoSysMmuUnit,
    SysMmuChannelMismatch,
    /// `use-sysmmu` is not `"true"`: DMA would be untranslated.
    SysMmuNotDescribed,
    /// The IOMMU core is not in per-domain translation mode.
    IommuNotTranslating,
    /// No restricted DMA pool was supplied.
    NoRestrictedPool,
    /// The pool overlaps a controller/outbound window.
    PoolOverlapsWindow,
    SeamNotReady(&'static str),
    MsiSeamAbsent,
    NoInterruptRoute,
    UnknownSemantics,
    InvalidTransition,
    LinkTimeout,
    LinkStatusUnknown,
    LinkProtocolViolation,
    LinkLost,
    RetrainNotWorthwhile,
    OutOfWindow,
    Exhausted,
    BadAllocation,
    /// Enumeration ran before the link was up.
    LinkNotUp,
    /// Config vendor id reads absent (`0xffff`/`0x0000`).
    NoEndpoint,
    /// Endpoint config header is malformed or not type-0.
    BadEndpointHeader,
    /// A BAR sizing mask is malformed, I/O-space, or does not
    /// fit the outbound window.
    BadBar,
    /// The standard capability list loops or escapes config space.
    BadCapabilityList,
    /// Bus mastering was requested without a DMA authorisation
    /// for this channel (#5680).
    BusMasterNotAuthorised,
    /// Bus mastering was requested on a torn-down endpoint plan.
    /// Teardown is terminal for the plan; re-enumerate instead.
    EndpointTornDown,
    /// Teardown was asked to release BAR allocations without
    /// confirmed DMA quiescence. Bus mastering is parked, but
    /// parking alone does not prove DMA has stopped, so the
    /// allocations are retained for a retry once quiescence is
    /// confirmed.
    DmaNotQuiesced,
}

impl Error {
    /// The failure class this error belongs to.
    pub const fn class(self) -> FailureClass {
        match self {
            Error::NotOurs => FailureClass::NotOurs,
            Error::BadReg
            | Error::DuplicateWindow
            | Error::OverlappingWindows
            | Error::BadRanges
            | Error::BadInterrupts
            | Error::BadInterruptMap
            | Error::UnresolvedSupply
            | Error::BadUseFlag
            | Error::BadChannel
            | Error::AmbiguousSysMmu => FailureClass::MalformedDt,
            Error::UnknownWindow | Error::BadLinkCap | Error::OutOfWindow => {
                FailureClass::UnsupportedShape
            }
            Error::NoSysMmuUnit
            | Error::SysMmuChannelMismatch
            | Error::SeamNotReady(_)
            | Error::MsiSeamAbsent
            | Error::NoInterruptRoute => FailureClass::SeamAbsent,
            Error::SysMmuNotDescribed
            | Error::IommuNotTranslating
            | Error::NoRestrictedPool
            | Error::PoolOverlapsWindow
            | Error::InvalidTransition
            | Error::RetrainNotWorthwhile => FailureClass::PolicyRefused,
            Error::UnknownSemantics | Error::LinkStatusUnknown => FailureClass::UnknownSemantics,
            Error::LinkTimeout | Error::LinkProtocolViolation | Error::LinkLost => {
                FailureClass::LinkFailure
            }
            Error::Exhausted | Error::BadAllocation | Error::BadBar => {
                FailureClass::ResourceExhausted
            }
            Error::NoEndpoint | Error::BadEndpointHeader | Error::BadCapabilityList => {
                FailureClass::UnsupportedShape
            }
            Error::LinkNotUp => FailureClass::LinkFailure,
            Error::BusMasterNotAuthorised | Error::EndpointTornDown | Error::DmaNotQuiesced => {
                FailureClass::PolicyRefused
            }
        }
    }
}

/// One named `reg` window. The names are the DT evidence; what
/// writing each window does is [unknown] (see module docs).
#[derive(Copy, Clone, Debug, PartialEq, Eq)]
pub enum WindowKind {
    Elbi,
    Udbg,
    Phy,
    Sysreg,
    Dbi,
    Pcs,
    Config,
    Ia,
}

impl WindowKind {
    fn from_name(name: &str) -> Option<Self> {
        Some(match name {
            "elbi" => WindowKind::Elbi,
            "udbg" => WindowKind::Udbg,
            "phy" => WindowKind::Phy,
            "sysreg" => WindowKind::Sysreg,
            "dbi" => WindowKind::Dbi,
            "pcs" => WindowKind::Pcs,
            "config" => WindowKind::Config,
            "ia" => WindowKind::Ia,
            _ => return None,
        })
    }

    /// The DT `reg-names` spelling.
    pub const fn name(self) -> &'static str {
        match self {
            WindowKind::Elbi => "elbi",
            WindowKind::Udbg => "udbg",
            WindowKind::Phy => "phy",
            WindowKind::Sysreg => "sysreg",
            WindowKind::Dbi => "dbi",
            WindowKind::Pcs => "pcs",
            WindowKind::Config => "config",
            WindowKind::Ia => "ia",
        }
    }
}

/// A named register window as described.
#[derive(Copy, Clone, Debug, PartialEq, Eq)]
pub struct RegWindow {
    pub kind: WindowKind,
    pub base: u64,
    pub size: u64,
}

impl RegWindow {
    pub const fn end(self) -> u64 {
        self.base + self.size
    }
    pub const fn contains(self, addr: u64, size: u64) -> bool {
        addr >= self.base
            && match addr.checked_add(size) {
                Some(end) => end <= self.end(),
                None => false,
            }
    }
    pub const fn overlaps(self, base: u64, size: u64) -> bool {
        size != 0 && base < self.end() && self.base < base.saturating_add(size)
    }
}

/// The outbound (CPU → PCIe) `ranges` window BARs are allocated
/// from.
#[derive(Copy, Clone, Debug, PartialEq, Eq)]
pub struct MemWindow {
    pub cpu: u64,
    pub pci: u64,
    pub size: u64,
    pub prefetchable: bool,
    pub mem64: bool,
}

/// A `*-supply` regulator resolved through its phandle.
#[derive(Clone, Debug, PartialEq, Eq)]
pub struct Supply {
    /// Property name (`vreg1-supply`…).
    pub property: String,
    pub phandle: u32,
    pub regulator_name: String,
    pub schematic_name: String,
    /// `regulator-always-on`: bootloader-owned, never toggled
    /// (#5679 untouched-rail rule).
    pub always_on: bool,
    pub boot_on: bool,
}

/// A GPIO specifier (`gpios`, `pcie,wlan-gpio`): controller
/// phandle, pin, flags cell, exactly as described.
#[derive(Copy, Clone, Debug, PartialEq, Eq)]
pub struct GpioSpec {
    pub controller: u32,
    pub pin: u32,
    pub flags: u32,
}

/// One GIC SPI from an `interrupts` triple.
#[derive(Copy, Clone, Debug, PartialEq, Eq)]
pub struct GicSpi {
    pub spi: u32,
    pub level: bool,
}

impl GicSpi {
    pub const fn intid(self) -> u32 {
        self.spi + 32
    }
}

/// One `interrupt-map` entry: child unit address + pin cell,
/// parent phandle, and the parent's GIC specifier.
#[derive(Copy, Clone, Debug, PartialEq, Eq)]
pub struct IntxEntry {
    pub child: [u32; 4],
    pub parent: u32,
    pub spi: u32,
    pub level: bool,
}

/// The vendor `use-*` string booleans. `None` = property absent;
/// the model never treats absence as true.
#[derive(Copy, Clone, Debug, Default, PartialEq, Eq)]
pub struct UseFlags {
    pub sysmmu: Option<bool>,
    pub msi: Option<bool>,
    pub separated_msi: Option<bool>,
    pub cache_coherency: Option<bool>,
    pub l1ss: Option<bool>,
    pub sicd: Option<bool>,
    pub ia: Option<bool>,
    pub secure_atu: Option<bool>,
    pub pcieon_sleep: Option<bool>,
}

/// One parsed `samsung,exynos-pcie-rc` node (base tree with the
/// board overlay already applied by the bootloader, as NARF
/// receives it).
#[derive(Clone, Debug, PartialEq, Eq)]
pub struct Host {
    pub path: String,
    /// `ch-num`: the channel, and the SysMMU association key.
    pub channel: u32,
    pub windows: Vec<RegWindow>,
    pub outbound: MemWindow,
    /// `max-link-speed` field (1 = Gen1 … 2 = Gen2 on panther).
    pub max_link_speed: u8,
    pub num_lanes: u8,
    pub ip_ver: Option<u32>,
    pub ep_device_type: Option<u32>,
    pub flags: UseFlags,
    /// `dma-coherent` present, or `use-cache-coherency = "true"`.
    pub coherent: bool,
    pub supplies: Vec<Supply>,
    pub perst_gpio: Option<GpioSpec>,
    pub wlan_gpio: Option<GpioSpec>,
    pub pinctrl: Vec<u32>,
    pub syscon_phandle: Option<u32>,
    pub pmu_offset: Option<u32>,
    /// All described SPIs; only index 0 is routed (INTx). The
    /// rest are unnamed on panther and are never bound.
    pub interrupts: Vec<GicSpi>,
    pub intx_map: Vec<IntxEntry>,
    pub intx_map_mask: [u32; 4],
    /// Raw `clocks` cells (empty on panther: not described).
    pub clocks: Vec<u32>,
    pub clock_names: Vec<String>,
    /// Raw `power-domains` cells (empty on panther).
    pub power_domains: Vec<u32>,
    /// Raw `phys` cells (empty on panther; the PHY is the `phy`
    /// reg window, with unknown semantics).
    pub phys: Vec<u32>,
    /// Raw `resets` cells (empty on panther).
    pub resets: Vec<u32>,
}

impl Host {
    pub fn window(&self, kind: WindowKind) -> Option<RegWindow> {
        self.windows.iter().find(|w| w.kind == kind).copied()
    }

    /// INTx route for `pin` (1..=4) through this node's own
    /// `interrupt-map`, applying `interrupt-map-mask` exactly as
    /// Linux `of_irq_parse_raw` does. Panther's mask is all zero,
    /// so every pin routes to the single entry (SPI `0x1ac`).
    /// Per-node decoding is required: the tree carries two host
    /// bridges with no `linux,pci-domain`, so the generic
    /// `fdt::pci::intx_route` single-bridge rule cannot resolve it.
    pub fn intx_route(&self, pin: u8) -> Option<GicSpi> {
        if !(1..=4).contains(&pin) {
            return None;
        }
        let child = [0, 0, 0, u32::from(pin)];
        self.intx_map
            .iter()
            .find(|e| {
                (0..4)
                    .all(|i| child[i] & self.intx_map_mask[i] == e.child[i] & self.intx_map_mask[i])
            })
            .map(|e| GicSpi {
                spi: e.spi,
                level: e.level,
            })
    }
}

/// The channel-matched `samsung,pcie-sysmmu` unit (#5680).
#[derive(Clone, Debug, PartialEq, Eq)]
pub struct SysMmuUnit {
    pub path: String,
    pub base: u64,
    pub size: u64,
    pub spi: GicSpi,
    pub port_name: String,
    pub vid_num: u32,
    pub hsi_block_num: Option<u32>,
    pub use_map_once: Option<bool>,
}

fn cell(value: &[u8], index: usize) -> Option<u32> {
    let c = value.get(index * 4..index * 4 + 4)?;
    Some(u32::from_be_bytes([c[0], c[1], c[2], c[3]]))
}

fn cells_of(value: &[u8]) -> Vec<u32> {
    value
        .chunks_exact(4)
        .map(|c| u32::from_be_bytes([c[0], c[1], c[2], c[3]]))
        .collect()
}

fn string_list(value: &[u8]) -> Vec<String> {
    let mut out = Vec::new();
    fdt::for_each_compatible_string(value, |s| {
        if !s.is_empty() {
            out.push(String::from(s));
        }
    });
    out
}

/// Vendor `use-*` booleans are the strings `"true"`/`"false"`;
/// a bare presence (standard DT boolean) is also accepted as
/// true. Anything else is malformed, never guessed.
fn use_flag(value: &[u8]) -> Result<bool, Error> {
    let strip = if !value.is_empty() && *value.last().unwrap() == 0 {
        &value[..value.len() - 1]
    } else {
        value
    };
    match strip {
        b"true" | b"" => Ok(true),
        b"false" => Ok(false),
        _ => Err(Error::BadUseFlag),
    }
}

fn decode_spi_triple(cells: &[u32]) -> Result<GicSpi, Error> {
    if cells.len() != 3 || cells[0] != 0 || cells[1] > 987 {
        return Err(Error::BadInterrupts);
    }
    let level = match cells[2] & 0xf {
        1 => false,
        4 => true,
        _ => return Err(Error::BadInterrupts),
    };
    Ok(GicSpi {
        spi: cells[1],
        level,
    })
}

fn full_path(path: &fdt::Path<'_>) -> String {
    let mut full = String::new();
    for i in 0..path.depth() as usize {
        full.push('/');
        full.push_str(path.segment(i).unwrap_or(""));
    }
    full
}

/// Parse the host node at `path` (the bus DT-match probe
/// contract: whole blob + node path).
pub fn parse_node(blob: &[u8], path: &str) -> Result<Host, Error> {
    let mut found: Option<Result<Host, Error>> = None;
    fdt::walk_with_cells(blob, |node_path, props, cells| {
        if found.is_some() || full_path(node_path) != path {
            return;
        }
        found = Some(parse_props(blob, path, props, cells));
    });
    found.unwrap_or(Err(Error::NotOurs))
}

fn parse_props(
    blob: &[u8],
    path: &str,
    props: fdt::PropIter<'_>,
    cells: fdt::Cells,
) -> Result<Host, Error> {
    if fdt::node_status(props) != fdt::Status::Okay {
        return Err(Error::NotOurs);
    }
    let mut ours = false;
    let mut pci_type = false;
    let mut address_cells = None;
    let mut size_cells = None;
    let mut reg: Option<&[u8]> = None;
    let mut reg_names: Option<&[u8]> = None;
    let mut ranges: Option<&[u8]> = None;
    let mut channel = None;
    let mut max_link_speed = None;
    let mut num_lanes = None;
    let mut ip_ver = None;
    let mut ep_device_type = None;
    let mut flags = UseFlags::default();
    let mut dma_coherent = false;
    let mut supply_phandles: Vec<(String, u32)> = Vec::new();
    let mut perst_gpio = None;
    let mut wlan_gpio = None;
    let mut pinctrl = Vec::new();
    let mut syscon_phandle = None;
    let mut pmu_offset = None;
    let mut interrupts_raw: Option<&[u8]> = None;
    let mut intx_map_raw: Option<&[u8]> = None;
    let mut intx_map_mask = [u32::MAX; 4];
    let mut clocks = Vec::new();
    let mut clock_names = Vec::new();
    let mut power_domains = Vec::new();
    let mut phys = Vec::new();
    let mut resets = Vec::new();

    let gpio = |value: &[u8]| -> Option<GpioSpec> {
        Some(GpioSpec {
            controller: cell(value, 0)?,
            pin: cell(value, 1)?,
            flags: cell(value, 2).unwrap_or(0),
        })
    };

    for (name, value) in props {
        match name {
            "compatible" => ours = fdt::compatible_matches(value, DT_COMPATIBLE[0]),
            "device_type" => {
                pci_type = value.split(|b| *b == 0).next() == Some(b"pci");
            }
            "#address-cells" => address_cells = cell(value, 0),
            "#size-cells" => size_cells = cell(value, 0),
            "reg" => reg = Some(value),
            "reg-names" => reg_names = Some(value),
            "ranges" => ranges = Some(value),
            "ch-num" => channel = cell(value, 0),
            "max-link-speed" => max_link_speed = cell(value, 0),
            "num-lanes" => num_lanes = cell(value, 0),
            "ip-ver" => ip_ver = cell(value, 0),
            "ep-device-type" => ep_device_type = cell(value, 0),
            "use-sysmmu" => flags.sysmmu = Some(use_flag(value)?),
            "use-msi" => flags.msi = Some(use_flag(value)?),
            "separated-msi" => flags.separated_msi = Some(use_flag(value)?),
            "use-cache-coherency" => flags.cache_coherency = Some(use_flag(value)?),
            "use-l1ss" => flags.l1ss = Some(use_flag(value)?),
            "use-sicd" => flags.sicd = Some(use_flag(value)?),
            "use-ia" => flags.ia = Some(use_flag(value)?),
            "use-secure-atu" => flags.secure_atu = Some(use_flag(value)?),
            "use-pcieon-sleep" => flags.pcieon_sleep = Some(use_flag(value)?),
            "dma-coherent" => dma_coherent = true,
            "gpios" => perst_gpio = gpio(value),
            "pcie,wlan-gpio" => wlan_gpio = gpio(value),
            "pinctrl-0" => pinctrl = cells_of(value),
            "samsung,syscon-phandle" => syscon_phandle = cell(value, 0),
            "pmu-offset" => pmu_offset = cell(value, 0),
            "interrupts" => interrupts_raw = Some(value),
            "interrupt-map" => intx_map_raw = Some(value),
            "interrupt-map-mask" => {
                for (i, c) in cells_of(value).into_iter().take(4).enumerate() {
                    intx_map_mask[i] = c;
                }
            }
            "clocks" => clocks = cells_of(value),
            "clock-names" => clock_names = string_list(value),
            "power-domains" => power_domains = cells_of(value),
            "phys" => phys = cells_of(value),
            "resets" => resets = cells_of(value),
            _ if name.ends_with("-supply") => {
                if let Some(phandle) = cell(value, 0) {
                    supply_phandles.push((String::from(name), phandle));
                }
            }
            _ => {}
        }
    }
    if !ours || !pci_type {
        return Err(Error::NotOurs);
    }
    // The PCI binding fixes the child cells at 3/2.
    if address_cells != Some(3) || size_cells != Some(2) {
        return Err(Error::BadRanges);
    }
    let channel = channel.ok_or(Error::BadChannel)?;
    let max_link_speed = match max_link_speed {
        Some(v @ 1..=6) => v as u8,
        _ => return Err(Error::BadLinkCap),
    };
    let num_lanes = match num_lanes {
        Some(v @ (1 | 2 | 4 | 8 | 16)) => v as u8,
        _ => return Err(Error::BadLinkCap),
    };

    // Named reg windows: every entry must be named, known,
    // non-empty, unique and non-overlapping. An unnamed or
    // unknown window is a shape this model refuses rather than
    // silently ignoring a piece of the controller.
    let reg = reg.ok_or(Error::BadReg)?;
    let names = string_list(reg_names.ok_or(Error::BadReg)?);
    let entry_bytes = cells.entry_bytes();
    if entry_bytes == 0 || reg.len() % entry_bytes != 0 || reg.len() / entry_bytes != names.len() {
        return Err(Error::BadReg);
    }
    let mut windows: Vec<RegWindow> = Vec::new();
    for (i, name) in names.iter().enumerate() {
        let kind = WindowKind::from_name(name).ok_or(Error::UnknownWindow)?;
        if windows.iter().any(|w| w.kind == kind) {
            return Err(Error::DuplicateWindow);
        }
        let (base, size) = cells
            .read_one_reg(reg, i * entry_bytes)
            .filter(|(b, s)| *b != 0 && *s != 0 && b.checked_add(*s).is_some())
            .ok_or(Error::BadReg)?;
        if windows.iter().any(|w| w.overlaps(base, size)) {
            return Err(Error::OverlappingWindows);
        }
        windows.push(RegWindow { kind, base, size });
    }
    // The windows the model reasons about must all be described.
    for required in [
        WindowKind::Elbi,
        WindowKind::Phy,
        WindowKind::Dbi,
        WindowKind::Config,
    ] {
        if !windows.iter().any(|w| w.kind == required) {
            return Err(Error::BadReg);
        }
    }

    // Outbound ranges: exactly the memory windows are modelled;
    // this controller describes one. More than one is refused
    // rather than silently dropping a window BARs could land in.
    let ranges = ranges.ok_or(Error::BadRanges)?;
    if cells.address == 0 || cells.address > 2 {
        return Err(Error::BadRanges);
    }
    let entry_cells = 3 + cells.address as usize + 2;
    if ranges.is_empty() || ranges.len() % (entry_cells * 4) != 0 {
        return Err(Error::BadRanges);
    }
    let mut outbound: Option<MemWindow> = None;
    for at in (0..ranges.len() / 4).step_by(entry_cells) {
        let hi = cell(ranges, at).ok_or(Error::BadRanges)?;
        let space = (hi >> 24) & 0x3;
        if space == 0x1 {
            continue; // I/O space: not modelled, as Linux skips it.
        }
        if space != 0x2 && space != 0x3 {
            return Err(Error::BadRanges);
        }
        let pci = (u64::from(cell(ranges, at + 1).ok_or(Error::BadRanges)?) << 32)
            | u64::from(cell(ranges, at + 2).ok_or(Error::BadRanges)?);
        let mut cpu = 0u64;
        for i in 0..cells.address as usize {
            cpu = (cpu << 32) | u64::from(cell(ranges, at + 3 + i).ok_or(Error::BadRanges)?);
        }
        let size_at = at + 3 + cells.address as usize;
        let size = (u64::from(cell(ranges, size_at).ok_or(Error::BadRanges)?) << 32)
            | u64::from(cell(ranges, size_at + 1).ok_or(Error::BadRanges)?);
        if size == 0 || cpu.checked_add(size).is_none() || pci.checked_add(size).is_none() {
            return Err(Error::BadRanges);
        }
        if outbound.is_some() {
            return Err(Error::BadRanges);
        }
        outbound = Some(MemWindow {
            cpu,
            pci,
            size,
            prefetchable: hi & (1 << 30) != 0,
            mem64: space == 0x3,
        });
    }
    let outbound = outbound.ok_or(Error::BadRanges)?;

    // Interrupts: GIC SPI triples only.
    let mut interrupts = Vec::new();
    if let Some(raw) = interrupts_raw {
        let raw_cells = cells_of(raw);
        if raw_cells.is_empty() || raw_cells.len() % 3 != 0 {
            return Err(Error::BadInterrupts);
        }
        for triple in raw_cells.chunks_exact(3) {
            interrupts.push(decode_spi_triple(triple)?);
        }
    }

    // Interrupt map: child(3) + pin(1) + parent phandle + parent
    // specifier. The parent's #interrupt-cells comes from the
    // parent node; only the GIC 3-cell form is modelled.
    let mut intx_map = Vec::new();
    if let Some(raw) = intx_map_raw {
        let raw_cells = cells_of(raw);
        let mut at = 0usize;
        while at < raw_cells.len() {
            if at + 5 > raw_cells.len() {
                return Err(Error::BadInterruptMap);
            }
            let child = [
                raw_cells[at],
                raw_cells[at + 1],
                raw_cells[at + 2],
                raw_cells[at + 3],
            ];
            let parent = raw_cells[at + 4];
            let mut parent_cells = None;
            fdt::for_phandle(blob, parent, |_, parent_props, _| {
                parent_cells = fdt::prop_u32(parent_props, "#interrupt-cells");
            });
            if parent_cells != Some(3) || at + 8 > raw_cells.len() {
                return Err(Error::BadInterruptMap);
            }
            let spi = decode_spi_triple(&raw_cells[at + 5..at + 8])
                .map_err(|_| Error::BadInterruptMap)?;
            intx_map.push(IntxEntry {
                child,
                parent,
                spi: spi.spi,
                level: spi.level,
            });
            at += 8;
        }
    }

    // Supplies resolve through their phandles; an unresolved
    // supply is malformed, never assumed present.
    let mut supplies = Vec::new();
    for (property, phandle) in supply_phandles {
        let mut resolved: Option<Supply> = None;
        fdt::for_phandle(blob, phandle, |_, supply_props, _| {
            let mut supply = Supply {
                property: property.clone(),
                phandle,
                regulator_name: String::new(),
                schematic_name: String::new(),
                always_on: false,
                boot_on: false,
            };
            for (name, value) in supply_props {
                match name {
                    "regulator-name" => {
                        supply.regulator_name =
                            String::from(fdt::prop_str(supply_props, name).unwrap_or(""));
                        let _ = value;
                    }
                    "schematic-name" => {
                        supply.schematic_name =
                            String::from(fdt::prop_str(supply_props, name).unwrap_or(""));
                    }
                    "regulator-always-on" => supply.always_on = true,
                    "regulator-boot-on" => supply.boot_on = true,
                    _ => {}
                }
            }
            resolved = Some(supply);
        });
        supplies.push(resolved.ok_or(Error::UnresolvedSupply)?);
    }

    Ok(Host {
        path: String::from(path),
        channel,
        windows,
        outbound,
        max_link_speed,
        num_lanes,
        ip_ver,
        ep_device_type,
        coherent: dma_coherent || flags.cache_coherency == Some(true),
        flags,
        supplies,
        perst_gpio,
        wlan_gpio,
        pinctrl,
        syscon_phandle,
        pmu_offset,
        interrupts,
        intx_map,
        intx_map_mask,
        clocks,
        clock_names,
        power_domains,
        phys,
        resets,
    })
}

/// Find the `samsung,pcie-sysmmu` unit for `channel`
/// (`pcie-vid-num` association, #5680). Exactly one enabled unit
/// must match; zero or several is a refusal, not a guess.
pub fn parse_sysmmu(blob: &[u8], channel: u32) -> Result<SysMmuUnit, Error> {
    let mut found: Vec<SysMmuUnit> = Vec::new();
    let mut malformed = false;
    fdt::for_each_compatible(blob, SYSMMU_COMPATIBLE, |path, props, cells| {
        if fdt::node_status(props) != fdt::Status::Okay {
            return;
        }
        if fdt::prop_u32(props, "pcie-vid-num") != Some(channel) {
            return;
        }
        let unit = (|| -> Option<SysMmuUnit> {
            let (base, size) = props
                .into_iter()
                .find(|(name, _)| *name == "reg")
                .and_then(|(_, value)| cells.read_one_reg(value, 0))
                .filter(|(b, s)| *b != 0 && *s != 0)?;
            let raw = props
                .into_iter()
                .find(|(name, _)| *name == "interrupts")
                .map(|(_, value)| cells_of(value))?;
            let spi = decode_spi_triple(&raw).ok()?;
            let use_map_once = props
                .into_iter()
                .find(|(name, _)| *name == "use-map-once")
                .map(|(_, value)| use_flag(value).ok())
                .unwrap_or(None);
            Some(SysMmuUnit {
                path: full_path(path),
                base,
                size,
                spi,
                port_name: String::from(fdt::prop_str(props, "port-name").unwrap_or("")),
                vid_num: channel,
                hsi_block_num: fdt::prop_u32(props, "hsi-block-num"),
                use_map_once,
            })
        })();
        match unit {
            Some(unit) => found.push(unit),
            None => malformed = true,
        }
    });
    if malformed {
        return Err(Error::BadReg);
    }
    match found.len() {
        0 => Err(Error::NoSysMmuUnit),
        1 => Ok(found.into_iter().next().unwrap()),
        _ => Err(Error::AmbiguousSysMmu),
    }
}

/// A provider seam's verdict on one resource. Only `Ready` and
/// `BootloaderOwnedVerified` (readback evidence, #5679) permit
/// link start; everything else blocks, by name.
#[derive(Copy, Clone, Debug, PartialEq, Eq)]
pub enum SeamVerdict {
    /// The provider owns the resource and has it ready.
    Ready,
    /// Bootloader-owned, verified by readback (#5679 contract).
    BootloaderOwnedVerified,
    /// The DT does not describe the resource at all.
    NotDescribed,
    /// Described (or always-on), but no provider has verified it.
    ProviderAbsent,
    /// The provider refuses (wrong state, brown-out risk…).
    Refused,
}

impl SeamVerdict {
    pub const fn permits_start(self) -> bool {
        matches!(
            self,
            SeamVerdict::Ready | SeamVerdict::BootloaderOwnedVerified
        )
    }
}

/// The platform seams a GS201 PCIe start depends on. Each method
/// is one provider boundary: clocks (#5677), regulators/PD
/// (#5679), SysMMU (#5680), pinctrl/GPIO (#5678), PHY and MSI
/// (register semantics [unknown] until vendor evidence lands).
/// Implementations must not report `Ready` for a resource they
/// have not actually verified.
pub trait Seams {
    fn supply(&self, supply: &Supply) -> SeamVerdict;
    fn clocks(&self, host: &Host) -> SeamVerdict;
    fn power_domains(&self, host: &Host) -> SeamVerdict;
    fn phy(&self, host: &Host) -> SeamVerdict;
    fn gpio(&self, host: &Host) -> SeamVerdict;
    fn sysmmu(&self, host: &Host, unit: &SysMmuUnit) -> SeamVerdict;
    fn msi(&self, host: &Host) -> SeamVerdict;
}

/// No providers bound: the state of the tree today. Every
/// verdict is a refusal with the honest reason, so a start
/// assessment against it names the first missing seam.
#[derive(Copy, Clone, Debug, Default)]
pub struct UnprovidedSeams;

impl Seams for UnprovidedSeams {
    fn supply(&self, _supply: &Supply) -> SeamVerdict {
        // Always-on or not, no regulator provider has read the
        // rail back (#5679); presence in DT is not verification.
        SeamVerdict::ProviderAbsent
    }
    fn clocks(&self, host: &Host) -> SeamVerdict {
        if host.clocks.is_empty() {
            SeamVerdict::NotDescribed
        } else {
            SeamVerdict::ProviderAbsent
        }
    }
    fn power_domains(&self, host: &Host) -> SeamVerdict {
        if host.power_domains.is_empty() {
            SeamVerdict::NotDescribed
        } else {
            SeamVerdict::ProviderAbsent
        }
    }
    fn phy(&self, _host: &Host) -> SeamVerdict {
        SeamVerdict::ProviderAbsent
    }
    fn gpio(&self, _host: &Host) -> SeamVerdict {
        SeamVerdict::ProviderAbsent
    }
    fn sysmmu(&self, _host: &Host, _unit: &SysMmuUnit) -> SeamVerdict {
        SeamVerdict::ProviderAbsent
    }
    fn msi(&self, _host: &Host) -> SeamVerdict {
        SeamVerdict::ProviderAbsent
    }
}

/// SysMMU seam backed by a `narf_io::sysmmu` domain (#5735):
/// `Ready` only when the domain is attached and translating for
/// this host's channel-matched pcie-sysmmu unit under
/// [`narf_io::sysmmu::DmaPolicy::Translated`]. A blocked, faulted,
/// wrong-channel or absent domain is `ProviderAbsent`/`Refused`,
/// never a pool-only or identity fallback. Compose with the other
/// provider seams by delegating `Seams::sysmmu` here.
#[derive(Debug)]
pub struct SysMmuDomainSeam<'a> {
    pub domain: Option<&'a narf_io::sysmmu::Domain>,
}

impl SysMmuDomainSeam<'_> {
    pub fn verdict(&self, host: &Host, unit: &SysMmuUnit) -> SeamVerdict {
        if unit.vid_num != host.channel {
            return SeamVerdict::Refused;
        }
        match narf_io::sysmmu::authorize_consumer(
            narf_io::sysmmu::Consumer::PcieWifi {
                channel: host.channel,
            },
            narf_io::sysmmu::Tier::D2,
            narf_io::sysmmu::DmaPolicy::Translated,
            self.domain,
            None,
        ) {
            Ok(_) => SeamVerdict::Ready,
            Err(narf_io::sysmmu::Error::NotAttached) => SeamVerdict::ProviderAbsent,
            Err(_) => SeamVerdict::Refused,
        }
    }
}

/// How endpoint interrupts reach the CPU, as described.
#[derive(Copy, Clone, Debug, PartialEq, Eq)]
pub enum InterruptPlan {
    /// Legacy INTx through the node's `interrupt-map`
    /// (panther ch1: `use-msi` stays `"false"`).
    Intx(GicSpi),
    /// MSI through a controller seam that reported ready.
    Msi { separated: bool },
}

/// Resolve the interrupt plan. MSI is only planned when DT asks
/// for it *and* the MSI seam is ready; INTx requires a map route
/// that agrees with the node's first described SPI.
pub fn interrupt_plan<S: Seams>(host: &Host, seams: &S) -> Result<InterruptPlan, Error> {
    if host.flags.msi == Some(true) {
        if seams.msi(host).permits_start() {
            return Ok(InterruptPlan::Msi {
                separated: host.flags.separated_msi == Some(true),
            });
        }
        return Err(Error::MsiSeamAbsent);
    }
    let route = host.intx_route(1).ok_or(Error::NoInterruptRoute)?;
    match host.interrupts.first() {
        Some(first) if *first == route => Ok(InterruptPlan::Intx(route)),
        _ => Err(Error::BadInterruptMap),
    }
}

/// A start assessment that passed every seam gate. Holding one
/// is the precondition for driving [`LinkMachine`] past
/// `PerstAsserted`; it is not a claim that registers are known.
#[derive(Copy, Clone, Debug, PartialEq, Eq)]
pub struct StartPlan {
    pub channel: u32,
    pub interrupt: InterruptPlan,
}

/// Assess whether link start may proceed: supplies, clocks,
/// power domains, PHY, GPIO (PERST#/WLAN), the mandatory SysMMU
/// domain, and the interrupt plan, in that order. The first
/// blocker is returned by name. `use-sysmmu` not `"true"` is a
/// policy refusal before any seam is consulted (#5680).
pub fn assess_start<S: Seams>(
    host: &Host,
    unit: &SysMmuUnit,
    seams: &S,
) -> Result<StartPlan, Error> {
    if host.flags.sysmmu != Some(true) {
        return Err(Error::SysMmuNotDescribed);
    }
    if unit.vid_num != host.channel {
        return Err(Error::SysMmuChannelMismatch);
    }
    for supply in &host.supplies {
        if !seams.supply(supply).permits_start() {
            return Err(Error::SeamNotReady("regulator supply"));
        }
    }
    if host.supplies.is_empty() {
        return Err(Error::SeamNotReady("regulator supply"));
    }
    if !seams.clocks(host).permits_start() {
        return Err(Error::SeamNotReady("clocks"));
    }
    if !seams.power_domains(host).permits_start() {
        return Err(Error::SeamNotReady("power domains"));
    }
    if !seams.phy(host).permits_start() {
        return Err(Error::SeamNotReady("phy"));
    }
    if host.perst_gpio.is_none() || !seams.gpio(host).permits_start() {
        return Err(Error::SeamNotReady("perst/wlan gpio"));
    }
    if !seams.sysmmu(host, unit).permits_start() {
        return Err(Error::SeamNotReady("sysmmu domain"));
    }
    Ok(StartPlan {
        channel: host.channel,
        interrupt: interrupt_plan(host, seams)?,
    })
}

/// A bounded allocation ledger over `[base, base + size)`:
/// first-fit with alignment, exact release, no overlap. Backs
/// both the restricted DMA pool and the BAR window model.
#[derive(Clone, Debug, PartialEq, Eq)]
pub struct Ledger {
    base: u64,
    size: u64,
    allocs: Vec<(u64, u64)>,
}

impl Ledger {
    pub fn new(base: u64, size: u64) -> Result<Self, Error> {
        if size == 0 || base.checked_add(size).is_none() {
            return Err(Error::BadAllocation);
        }
        Ok(Self {
            base,
            size,
            allocs: Vec::new(),
        })
    }

    pub const fn base(&self) -> u64 {
        self.base
    }
    pub const fn size(&self) -> u64 {
        self.size
    }
    pub fn used(&self) -> u64 {
        self.allocs.iter().map(|(_, s)| *s).sum()
    }

    /// Allocate `size` bytes at `align` (power of two). Returns
    /// the absolute address; exhaustion is a refusal, never a
    /// wraparound into a neighbouring window.
    pub fn allocate(&mut self, size: u64, align: u64) -> Result<u64, Error> {
        if size == 0 || !align.is_power_of_two() {
            return Err(Error::BadAllocation);
        }
        let mut candidate = align_up(self.base, align).ok_or(Error::Exhausted)?;
        loop {
            let end = candidate.checked_add(size).ok_or(Error::Exhausted)?;
            if end > self.base + self.size {
                return Err(Error::Exhausted);
            }
            match self
                .allocs
                .iter()
                .find(|(a, s)| candidate < a + s && *a < end)
            {
                Some((a, s)) => {
                    candidate = align_up(a + s, align).ok_or(Error::Exhausted)?;
                }
                None => {
                    self.allocs.push((candidate, size));
                    self.allocs.sort_unstable();
                    return Ok(candidate);
                }
            }
        }
    }

    /// Release an exact prior allocation. Double-free and
    /// partial release are refusals.
    pub fn release(&mut self, addr: u64, size: u64) -> Result<(), Error> {
        match self.allocs.iter().position(|a| *a == (addr, size)) {
            Some(pos) => {
                self.allocs.remove(pos);
                Ok(())
            }
            None => Err(Error::BadAllocation),
        }
    }
}

fn align_up(value: u64, align: u64) -> Option<u64> {
    value.checked_add(align - 1).map(|v| v & !(align - 1))
}

/// The restricted DMA pool: the only memory the endpoint may
/// DMA into, and only under SysMMU translation (see
/// [`authorize_dma`]). Page-aligned, as the coherent-pool core
/// requires of reserved pools.
#[derive(Clone, Debug, PartialEq, Eq)]
pub struct RestrictedPool {
    ledger: Ledger,
}

impl RestrictedPool {
    pub fn new(base: u64, size: u64) -> Result<Self, Error> {
        if base % 4096 != 0 || size % 4096 != 0 {
            return Err(Error::BadAllocation);
        }
        Ok(Self {
            ledger: Ledger::new(base, size)?,
        })
    }
    pub const fn base(&self) -> u64 {
        self.ledger.base()
    }
    pub const fn size(&self) -> u64 {
        self.ledger.size()
    }
    pub fn allocate(&mut self, size: u64, align: u64) -> Result<u64, Error> {
        self.ledger.allocate(size, align)
    }
    pub fn release(&mut self, addr: u64, size: u64) -> Result<(), Error> {
        self.ledger.release(addr, size)
    }
}

/// Proof that DMA was authorised under translation. The BCM4389
/// lane (#5690) consumes this; it cannot be constructed outside
/// [`authorize_dma`].
#[derive(Copy, Clone, Debug, PartialEq, Eq)]
pub struct DmaAuthorization {
    pub channel: u32,
    pub sysmmu_base: u64,
    pub pool_base: u64,
    pub pool_size: u64,
    pub coherent: bool,
}

/// Authorise endpoint DMA. Every condition is mandatory (#5680):
/// DT `use-sysmmu`, channel-matched unit, SysMMU seam ready,
/// IOMMU core translating per-domain, and a restricted pool that
/// overlaps no controller or outbound window. Identity,
/// passthrough, blocked and pool-only configurations all refuse;
/// there is deliberately no parameter that waives translation.
pub fn authorize_dma<S: Seams>(
    host: &Host,
    unit: &SysMmuUnit,
    seams: &S,
    iommu_mode: narf_io::iommu::IommuMode,
    pool: Option<&RestrictedPool>,
) -> Result<DmaAuthorization, Error> {
    if host.flags.sysmmu != Some(true) {
        return Err(Error::SysMmuNotDescribed);
    }
    if unit.vid_num != host.channel {
        return Err(Error::SysMmuChannelMismatch);
    }
    if iommu_mode != narf_io::iommu::IommuMode::PerDomain {
        return Err(Error::IommuNotTranslating);
    }
    if !seams.sysmmu(host, unit).permits_start() {
        return Err(Error::SeamNotReady("sysmmu domain"));
    }
    let pool = pool.ok_or(Error::NoRestrictedPool)?;
    if host
        .windows
        .iter()
        .any(|w| w.overlaps(pool.base(), pool.size()))
        || (pool.base() < host.outbound.cpu + host.outbound.size
            && host.outbound.cpu < pool.base() + pool.size())
    {
        return Err(Error::PoolOverlapsWindow);
    }
    Ok(DmaAuthorization {
        channel: host.channel,
        sysmmu_base: unit.base,
        pool_base: pool.base(),
        pool_size: pool.size(),
        coherent: host.coherent,
    })
}

/// BAR allocation model over the outbound `ranges` window.
/// Returns `(pci_addr, cpu_addr)`; the CPU↔PCI offset is the
/// window's, exactly as the BAR core consumes it.
#[derive(Clone, Debug, PartialEq, Eq)]
pub struct BarWindow {
    window: MemWindow,
    ledger: Ledger,
}

impl BarWindow {
    pub fn new(window: MemWindow) -> Result<Self, Error> {
        Ok(Self {
            ledger: Ledger::new(window.pci, window.size)?,
            window,
        })
    }
    pub fn allocate(&mut self, size: u64, align: u64) -> Result<(u64, u64), Error> {
        let pci = self.ledger.allocate(size, align)?;
        let cpu = self.window.cpu + (pci - self.window.pci);
        Ok((pci, cpu))
    }
    pub fn release(&mut self, pci: u64, size: u64) -> Result<(), Error> {
        self.ledger.release(pci, size)
    }
    /// Bytes currently allocated from the window.
    pub fn used(&self) -> u64 {
        self.ledger.used()
    }
}

/// Link-training states. `LinkUp` is the only state in which
/// enumeration or DMA may proceed.
#[derive(Copy, Clone, Debug, PartialEq, Eq)]
pub enum LinkState {
    Off,
    SuppliesReady,
    ClocksReady,
    PhyReady,
    PerstAsserted,
    Training {
        attempt: u32,
        polls_left: u32,
    },
    RetrainRequired {
        speed: u8,
        width: u8,
    },
    LinkUp {
        speed: u8,
        width: u8,
        downgraded: bool,
    },
    LinkDown {
        reason: Error,
    },
    Failed {
        reason: Error,
    },
}

/// What a link-status seam observed on one poll. `Unknown` is
/// the honest answer while status-register semantics are
/// unestablished; it consumes poll budget and can never declare
/// the link up.
#[derive(Copy, Clone, Debug, PartialEq, Eq)]
pub enum LinkObservation {
    NotUp,
    Unknown,
    Up { speed: u8, width: u8 },
}

/// The pure link-training state machine. Caps come from DT
/// (`max-link-speed`, `num-lanes`); the poll budget is
/// caller-supplied so no timing is invented here.
#[derive(Copy, Clone, Debug, PartialEq, Eq)]
pub struct LinkMachine {
    max_speed: u8,
    max_width: u8,
    poll_budget: u32,
    state: LinkState,
}

impl LinkMachine {
    pub fn new(host: &Host, poll_budget: u32) -> Result<Self, Error> {
        if poll_budget == 0 {
            return Err(Error::BadLinkCap);
        }
        Ok(Self {
            max_speed: host.max_link_speed,
            max_width: host.num_lanes,
            poll_budget,
            state: LinkState::Off,
        })
    }

    pub const fn state(&self) -> LinkState {
        self.state
    }

    pub const fn usable(&self) -> bool {
        matches!(self.state, LinkState::LinkUp { .. })
    }

    fn advance(&mut self, from: LinkState, to: LinkState) -> Result<LinkState, Error> {
        if self.state != from {
            return Err(Error::InvalidTransition);
        }
        self.state = to;
        Ok(to)
    }

    pub fn supplies_ready(&mut self) -> Result<LinkState, Error> {
        self.advance(LinkState::Off, LinkState::SuppliesReady)
    }
    pub fn clocks_ready(&mut self) -> Result<LinkState, Error> {
        self.advance(LinkState::SuppliesReady, LinkState::ClocksReady)
    }
    pub fn phy_ready(&mut self) -> Result<LinkState, Error> {
        self.advance(LinkState::ClocksReady, LinkState::PhyReady)
    }
    pub fn perst_asserted(&mut self) -> Result<LinkState, Error> {
        self.advance(LinkState::PhyReady, LinkState::PerstAsserted)
    }

    /// Release PERST# and begin training. Requires a passed
    /// [`assess_start`] plan for this channel: the SysMMU domain
    /// and every platform seam are verified before the endpoint
    /// can come out of reset and DMA.
    pub fn perst_released(&mut self, plan: &StartPlan, channel: u32) -> Result<LinkState, Error> {
        if plan.channel != channel {
            return Err(Error::SysMmuChannelMismatch);
        }
        self.advance(
            LinkState::PerstAsserted,
            LinkState::Training {
                attempt: 0,
                polls_left: self.poll_budget,
            },
        )
    }

    /// One training poll with the seam's observation.
    pub fn poll(&mut self, observation: LinkObservation) -> Result<LinkState, Error> {
        let LinkState::Training {
            attempt,
            polls_left,
        } = self.state
        else {
            return Err(Error::InvalidTransition);
        };
        match observation {
            LinkObservation::Up { speed, width } => {
                if speed == 0 || width == 0 || speed > self.max_speed || width > self.max_width {
                    self.state = LinkState::Failed {
                        reason: Error::LinkProtocolViolation,
                    };
                    return Err(Error::LinkProtocolViolation);
                }
                let downgrade = crate::pci_link::LinkDowngrade {
                    speed: speed < self.max_speed,
                    width: width < self.max_width,
                };
                if crate::pci_link::retrain_worthwhile(downgrade, attempt) {
                    self.state = LinkState::RetrainRequired { speed, width };
                } else {
                    self.state = LinkState::LinkUp {
                        speed,
                        width,
                        downgraded: downgrade.any(),
                    };
                }
                Ok(self.state)
            }
            LinkObservation::NotUp | LinkObservation::Unknown => {
                if polls_left <= 1 {
                    let reason = if observation == LinkObservation::Unknown {
                        Error::LinkStatusUnknown
                    } else {
                        Error::LinkTimeout
                    };
                    self.state = LinkState::LinkDown { reason };
                    Err(reason)
                } else {
                    self.state = LinkState::Training {
                        attempt,
                        polls_left: polls_left - 1,
                    };
                    Ok(self.state)
                }
            }
        }
    }

    /// The single retrain a downgraded first training earns
    /// ([`crate::pci_link::retrain_worthwhile`]).
    pub fn retrain(&mut self) -> Result<LinkState, Error> {
        if !matches!(self.state, LinkState::RetrainRequired { .. }) {
            return Err(Error::RetrainNotWorthwhile);
        }
        self.state = LinkState::Training {
            attempt: 1,
            polls_left: self.poll_budget,
        };
        Ok(self.state)
    }

    /// The link dropped after training (or during it).
    pub fn link_lost(&mut self) -> Result<LinkState, Error> {
        if self.usable() || matches!(self.state, LinkState::Training { .. }) {
            self.state = LinkState::LinkDown {
                reason: Error::LinkLost,
            };
            Ok(self.state)
        } else {
            Err(Error::InvalidTransition)
        }
    }

    /// Ordered shutdown back to `Off` from any state. Supplies
    /// are not touched: always-on rails stay bootloader-owned.
    pub fn shutdown(&mut self) -> LinkState {
        self.state = LinkState::Off;
        self.state
    }
}

/// Config-space access seam. The DBI/config window semantics
/// (which offset reaches the root port vs the endpoint, iATU/IA
/// programming) are [unknown] from evidence, so the default
/// seam refuses; a future vendor-evidence slice implements this
/// trait and inherits the bounds checking in [`config_read32`].
pub trait ConfigSeam {
    fn read32(&mut self, window: RegWindow, offset: u64) -> Result<u32, Error>;
    fn write32(&mut self, window: RegWindow, offset: u64, value: u32) -> Result<(), Error>;
}

/// The seam as the tree stands: no register semantics claimed.
#[derive(Copy, Clone, Debug, Default)]
pub struct UnknownConfigSeam;

impl ConfigSeam for UnknownConfigSeam {
    fn read32(&mut self, _window: RegWindow, _offset: u64) -> Result<u32, Error> {
        Err(Error::UnknownSemantics)
    }
    fn write32(&mut self, _window: RegWindow, _offset: u64, _value: u32) -> Result<(), Error> {
        Err(Error::UnknownSemantics)
    }
}

fn config_window(host: &Host, kind: WindowKind, offset: u64) -> Result<RegWindow, Error> {
    let window = host.window(kind).ok_or(Error::BadReg)?;
    if offset % 4 != 0 || offset.checked_add(4).is_none_or(|e| e > window.size) {
        return Err(Error::OutOfWindow);
    }
    Ok(window)
}

/// Bounds-checked config read through the seam. Only the `dbi`
/// and `config` windows are config space; any other window kind
/// is refused before the seam is consulted.
pub fn config_read32<S: ConfigSeam>(
    host: &Host,
    seam: &mut S,
    kind: WindowKind,
    offset: u64,
) -> Result<u32, Error> {
    if !matches!(kind, WindowKind::Dbi | WindowKind::Config) {
        return Err(Error::OutOfWindow);
    }
    seam.read32(config_window(host, kind, offset)?, offset)
}

/// Bounds-checked config write through the seam.
pub fn config_write32<S: ConfigSeam>(
    host: &Host,
    seam: &mut S,
    kind: WindowKind,
    offset: u64,
    value: u32,
) -> Result<(), Error> {
    if !matches!(kind, WindowKind::Dbi | WindowKind::Config) {
        return Err(Error::OutOfWindow);
    }
    seam.write32(config_window(host, kind, offset)?, offset, value)
}

/// One BAR assignment from enumeration: the sizing-mask decode
/// plus the outbound-window allocation. `pci` is what would be
/// written to the BAR; `cpu` is where the CPU reaches it. The two
/// are kept distinct even though panther's window is identity.
#[derive(Copy, Clone, Debug, PartialEq, Eq)]
pub struct BarAssignment {
    pub index: u8,
    pub size: u64,
    pub mem64: bool,
    pub prefetchable: bool,
    pub pci: u64,
    pub cpu: u64,
}

/// One standard capability found by the bounded list walk.
#[derive(Copy, Clone, Debug, PartialEq, Eq)]
pub struct CapInfo {
    pub id: u8,
    pub offset: u16,
}

/// The enumeration plan for the single endpoint behind this host.
///
/// Bus mastering starts **off** and enumeration never turns it
/// on: [`EndpointPlan::enable_bus_master`] additionally requires
/// a live link and a [`DmaAuthorization`] for this channel, so
/// there is no path from "endpoint found" to "endpoint can DMA"
/// that skips SysMMU translation (#5680). Only function 0 is
/// enumerated; a multi-function header is recorded, and other
/// functions are not probed by this model.
#[derive(Clone, Debug, PartialEq, Eq)]
pub struct EndpointPlan {
    pub vendor: u16,
    pub device: u16,
    pub class: u32,
    pub revision: u8,
    pub multifunction: bool,
    /// INTx pin (1..=4), or 0 for none.
    pub interrupt_pin: u8,
    /// INTx route for the pin through the host's interrupt-map.
    pub intx: Option<GicSpi>,
    pub bars: Vec<BarAssignment>,
    pub caps: Vec<CapInfo>,
    bus_master: bool,
    torn_down: bool,
}

impl EndpointPlan {
    pub const fn bus_master(&self) -> bool {
        self.bus_master
    }

    /// Whether a standard capability id is present.
    pub fn has_cap(&self, id: u8) -> bool {
        self.caps.iter().any(|c| c.id == id)
    }

    /// Turn bus mastering on. Requires the link still up and a
    /// DMA authorisation issued for this host's channel; anything
    /// else refuses and leaves mastering off.
    pub fn enable_bus_master(
        &mut self,
        host: &Host,
        link: &LinkMachine,
        auth: Option<&DmaAuthorization>,
    ) -> Result<(), Error> {
        if self.torn_down {
            return Err(Error::EndpointTornDown);
        }
        if !link.usable() {
            return Err(Error::LinkNotUp);
        }
        match auth {
            Some(auth) if auth.channel == host.channel => {
                self.bus_master = true;
                Ok(())
            }
            _ => Err(Error::BusMasterNotAuthorised),
        }
    }

    /// Park bus mastering (link loss, unload, sleep). Always
    /// allowed; parking is the safe direction.
    pub fn park_bus_master(&mut self) {
        self.bus_master = false;
    }

    /// Whether [`Self::teardown`] has completed for this plan.
    pub const fn torn_down(&self) -> bool {
        self.torn_down
    }

    /// Tear the endpoint plan down: park bus mastering first,
    /// then release every BAR allocation back to `window`.
    ///
    /// Idempotent: a second call releases nothing and reports
    /// `already_torn_down`. Terminal: a torn-down plan cannot
    /// re-enable bus mastering ([`Error::EndpointTornDown`]);
    /// re-enumerate for a new plan.
    ///
    /// `dma_quiesced` is the caller's confirmation that DMA has
    /// actually stopped (driver quiesce / function reset /
    /// link-down evidence). Parking bus mastering alone does
    /// not prove that, so without it teardown parks mastering
    /// and refuses with [`Error::DmaNotQuiesced`], retaining
    /// every BAR allocation for a retry. If a BAR release
    /// itself refuses (the allocation is not in `window` —
    /// wrong window, or released behind the plan's back), the
    /// unreleased BARs are retained and the error returned;
    /// already-released BARs stay released, so a retry with
    /// the right window finishes the job instead of
    /// double-freeing. This model touches no config space:
    /// clearing the real Command register / BARs is the config
    /// seam's remainder, in the same order.
    pub fn teardown(
        &mut self,
        window: &mut BarWindow,
        dma_quiesced: bool,
    ) -> Result<TeardownReport, Error> {
        self.park_bus_master();
        if self.torn_down {
            return Ok(TeardownReport {
                bars_released: 0,
                already_torn_down: true,
            });
        }
        if !dma_quiesced {
            return Err(Error::DmaNotQuiesced);
        }
        let mut released = 0usize;
        while let Some(bar) = self.bars.first().copied() {
            window.release(bar.pci, bar.size)?;
            self.bars.remove(0);
            released += 1;
        }
        self.torn_down = true;
        Ok(TeardownReport {
            bars_released: released,
            already_torn_down: false,
        })
    }
}

/// Outcome of [`EndpointPlan::teardown`].
#[derive(Copy, Clone, Debug, PartialEq, Eq)]
pub struct TeardownReport {
    /// BAR allocations released by this call.
    pub bars_released: usize,
    /// The plan was already torn down; this call released
    /// nothing (idempotent repeat).
    pub already_torn_down: bool,
}

fn bar_size(mask: u64, width_mask: u64) -> Option<u64> {
    let addr_mask = mask & !0xf;
    if addr_mask == 0 {
        return None;
    }
    // Complement only the bits implemented by this BAR. Zero-extending
    // a 32-bit readback before a full-width complement adds 32 high
    // ones and makes even a contiguous mask fail the size check.
    let size = (!addr_mask & width_mask).checked_add(1)?;
    // A real BAR mask is contiguous: size is a power of two and
    // re-deriving the mask from it round-trips.
    if !size.is_power_of_two() || size < 16 || addr_mask != width_mask & !(size - 1) {
        return None;
    }
    Some(size)
}

/// Enumerate function 0 from a config-space image.
///
/// `config` is the type-0 header (at least 16 dwords; up to 64
/// for the capability walk) as read through the config seam once
/// its semantics are established — this function is the pure
/// decode/allocation half, fixture-driven until then.
/// `bar_masks` are the write-all-ones sizing readbacks for BARs
/// 0..6. BARs are allocated from `window` (the host's outbound
/// `ranges`); on any refusal every allocation made so far is
/// released, so a failed enumeration leaves the window untouched.
///
/// Refusals: link not up, absent vendor id, non-type-0 header,
/// I/O-space or malformed BAR, BAR that does not fit the window,
/// capability list that loops/escapes, INTx pin with no route.
pub fn enumerate_endpoint(
    host: &Host,
    link: &LinkMachine,
    config: &[u32],
    bar_masks: [u32; 6],
    window: &mut BarWindow,
) -> Result<EndpointPlan, Error> {
    if !link.usable() {
        return Err(Error::LinkNotUp);
    }
    if config.len() < 16 {
        return Err(Error::BadEndpointHeader);
    }
    let vendor = config[0] as u16;
    if vendor == 0xffff || vendor == 0 {
        return Err(Error::NoEndpoint);
    }
    let device = (config[0] >> 16) as u16;
    let class = config[2] >> 8;
    let revision = config[2] as u8;
    if class == 0 {
        return Err(Error::BadEndpointHeader);
    }
    let header_type = (config[3] >> 16) as u8;
    if header_type & 0x7f != 0 {
        return Err(Error::BadEndpointHeader);
    }
    let interrupt_pin = (config[15] >> 8) as u8;
    if interrupt_pin > 4 {
        return Err(Error::BadEndpointHeader);
    }
    let intx = if interrupt_pin == 0 {
        None
    } else {
        Some(
            host.intx_route(interrupt_pin)
                .ok_or(Error::NoInterruptRoute)?,
        )
    };

    // Capability walk: status CAP_LIST bit, pointer at 0x34.
    let mut caps = Vec::new();
    if (config[1] >> 16) as u16 & (1 << 4) != 0 {
        let mut offset = (config[13] & 0xff) as usize;
        let mut visited = [false; 64];
        loop {
            if offset == 0 {
                break;
            }
            if offset < 0x40 || offset % 4 != 0 || offset / 4 >= config.len() || offset / 4 >= 64 {
                return Err(Error::BadCapabilityList);
            }
            if visited[offset / 4] {
                return Err(Error::BadCapabilityList);
            }
            visited[offset / 4] = true;
            let word = config[offset / 4];
            caps.push(CapInfo {
                id: word as u8,
                offset: offset as u16,
            });
            if caps.len() > 48 {
                return Err(Error::BadCapabilityList);
            }
            offset = ((word >> 8) & 0xff) as usize;
        }
    }

    // BAR decode + allocation, rolling back on refusal.
    let mut bars: Vec<BarAssignment> = Vec::new();
    let mut index = 0usize;
    let result = (|| -> Result<(), Error> {
        while index < 6 {
            let mask = bar_masks[index];
            if mask == 0 {
                index += 1;
                continue;
            }
            if mask & 1 != 0 {
                // I/O-space BAR: no I/O window is described on
                // this host (aarch64 has no I/O port space).
                return Err(Error::BadBar);
            }
            let prefetchable = mask & (1 << 3) != 0;
            let (size, mem64) = match (mask >> 1) & 0x3 {
                0 => (
                    bar_size(u64::from(mask), u64::from(u32::MAX)).ok_or(Error::BadBar)?,
                    false,
                ),
                2 => {
                    let hi = *bar_masks.get(index + 1).ok_or(Error::BadBar)?;
                    let combined = u64::from(mask) | (u64::from(hi) << 32);
                    (bar_size(combined, u64::MAX).ok_or(Error::BadBar)?, true)
                }
                _ => return Err(Error::BadBar),
            };
            let (pci, cpu) = window.allocate(size, size).map_err(|_| Error::BadBar)?;
            bars.push(BarAssignment {
                index: index as u8,
                size,
                mem64,
                prefetchable,
                pci,
                cpu,
            });
            index += if mem64 { 2 } else { 1 };
        }
        Ok(())
    })();
    if let Err(error) = result {
        for bar in &bars {
            let _ = window.release(bar.pci, bar.size);
        }
        return Err(error);
    }

    Ok(EndpointPlan {
        vendor,
        device,
        class,
        revision,
        multifunction: header_type & 0x80 != 0,
        interrupt_pin,
        intx,
        bars,
        caps,
        bus_master: false,
        torn_down: false,
    })
}

/// Hosts the DT probe has parsed and recorded, by node path.
static RECORDED: IrqSafeSpinLock<Vec<Host>> = IrqSafeSpinLock::new(Vec::new());

/// Snapshot of recorded hosts (both channels on panther; the
/// modem channel is recorded, never driven — modem is out of
/// programme scope).
pub fn recorded_hosts() -> Vec<Host> {
    RECORDED.lock().clone()
}

fn dt_probe(blob: &'static [u8], path: &str) -> Result<(), ProbeError> {
    let host = parse_node(blob, path).map_err(|e| match e {
        Error::NotOurs => ProbeError::NotForThisDriver,
        _ => ProbeError::BadDevice,
    })?;
    {
        let mut recorded = RECORDED.lock();
        match recorded.iter_mut().find(|h| h.path == host.path) {
            Some(slot) => *slot = host,
            None => recorded.push(host),
        }
    }
    // Parsed and recorded; link/DMA stay refused until the
    // clock/PD/PHY/SysMMU seams and register semantics land.
    // No MMIO is touched and no endpoint is bound.
    Err(ProbeError::NotDriven(
        "gs201-pcie: seams/sysmmu/register semantics unproven, fail-closed (#5689)",
    ))
}

/// Register the DT match. The Stage::Device `probe_all_dt` walk
/// records each enabled node; see [`dt_probe`] for why binding
/// deliberately stops at `NotDriven` in this slice.
pub fn register_dt_driver() {
    crate::register_dt_driver(crate::DtMatch {
        name: "gs201-pcie",
        compatible: &DT_COMPATIBLE,
        probe: dt_probe,
    });
}

#[cfg(any(test, feature = "kernel-test"))]
#[path = "gs201_pcie_tests.rs"]
mod tests;
