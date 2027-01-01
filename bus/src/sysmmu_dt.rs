// SPDX-License-Identifier: GPL-2.0-or-later
// SPDX-FileCopyrightText: NARF contributors
// Linux kernel credits: see LICENSES.md. The many-to-one
// unit/peripheral shape and `#iommu-cells = <0>` follow Linux
// `Documentation/devicetree/bindings/iommu/samsung,sysmmu.yaml`;
// that binding is not evidence for sysmmu-v8 programming.

//! GS201 Samsung SysMMU Devicetree discovery (#5735, design
//! #5680, tracker #5676): the `platform_from_dt` half the
//! `narf_io::sysmmu` model named as remainder.
//!
//! Discovery walks the blob for `samsung,sysmmu-v8` and
//! `samsung,pcie-sysmmu` nodes, validates each against the
//! GS201 shape (`narf_io::sysmmu::validate_dt_unit`: known
//! compatible, `0x1_0000` window, `#iommu-cells = <0>`, two
//! SPIs for v8 / one for PCIe), and cross-checks it against
//! the panther inventory [image] by base: a discovered unit
//! whose SPIs, `port-name`, power-domain presence or
//! compatible kind disagree with the inventory, a duplicate
//! base/phandle/SPI, or a malformed node fails the whole
//! discovery closed (#5680 inventory validation). Units DT describes that the inventory
//! does not know, and inventory units DT does not describe,
//! are reported by name in [`Discovery`] — never silently
//! dropped, because a unit nobody blocks may still be
//! translating under bootloader tables.
//!
//! [`registry_from_discovery`] only builds the blocking
//! registry from a complete discovery (every inventory unit
//! found, no unknowns): partial knowledge does not attach.
//! [`consumer_iommus`] resolves a consumer node's `iommus`
//! phandle list (each entry one phandle, `#iommu-cells = <0>`
//! verified on the target) to a single group or PCIe channel;
//! mixed groups refuse, since one group is one domain.
//! [`fault_route`] maps a fault SPI back to its inventory
//! unit for the fail-closed fault handler; which of a v8
//! unit's two SPIs is fault vs secure remains [unknown], so
//! both route to the same unit and neither is bound here.
//!
//! No register offset, PTE bit or fault encoding is invented:
//! programming stays behind `narf_io::sysmmu::SysMmuHwOps`,
//! whose unprovided implementation refuses. Silicon unrun.

extern crate alloc;

use alloc::string::String;
use alloc::vec::Vec;

use narf_firmware_fdt as fdt;
use narf_io::sysmmu::{self, GroupId, Registry, UnitDesc, UNITS};

pub const COMPATIBLE_V8: &str = "samsung,sysmmu-v8";
pub const COMPATIBLE_PCIE: &str = "samsung,pcie-sysmmu";

/// Why discovery / consumer resolution refused. Fail-closed:
/// no registry, no domain, no DMA.
#[derive(Copy, Clone, Debug, PartialEq, Eq)]
pub enum Error {
    /// A sysmmu node is malformed (reg/cells/interrupts).
    MalformedUnit,
    /// Two enabled units claim one base.
    DuplicateUnit,
    /// Two enabled units claim one phandle: a consumer `iommus`
    /// reference to it would be ambiguous.
    DuplicatePhandle,
    /// Two enabled units claim one SPI (or one unit lists it
    /// twice): fault routing would be ambiguous.
    DuplicateSpi,
    /// Discovered SPIs/port-name/power-domain/compatible-kind
    /// disagree with the inventory.
    InventoryMismatch,
    /// Discovery is incomplete or has unknown units; the
    /// registry refuses partial knowledge.
    IncompleteDiscovery { discovered: usize, unknown: usize },
    /// Consumer node not found, or carries no `iommus`.
    NoIommus,
    /// An `iommus` phandle does not resolve to a sysmmu unit.
    UnknownIommuPhandle,
    /// Consumer references units from more than one group (or
    /// group + PCIe): one group is one domain.
    MixedGroups,
    /// `iommus` property is not a whole number of phandles.
    MalformedIommus,
}

/// One enabled sysmmu unit as DT describes it, cross-checked
/// against the inventory when the base is known.
#[derive(Clone, Debug, PartialEq, Eq)]
pub struct DiscoveredUnit {
    pub path: String,
    pub compatible: &'static str,
    pub base: u64,
    pub size: u64,
    pub spis: Vec<u32>,
    pub port_name: String,
    pub has_power_domain: bool,
    pub phandle: Option<u32>,
    /// Inventory entry for this base, when known.
    pub inventory: Option<&'static UnitDesc>,
}

/// The whole-blob discovery verdict.
#[derive(Clone, Debug, Default, PartialEq, Eq)]
pub struct Discovery {
    pub units: Vec<DiscoveredUnit>,
    /// Inventory units DT did not describe (disabled counts
    /// as not described).
    pub missing: Vec<&'static UnitDesc>,
    /// Bases DT described that the inventory does not know.
    pub unknown_bases: Vec<u64>,
}

impl Discovery {
    /// Complete = every inventory unit discovered, no unknowns.
    pub fn is_complete(&self) -> bool {
        self.missing.is_empty() && self.unknown_bases.is_empty()
    }
}

fn path_string(path: &fdt::Path<'_>) -> String {
    let mut out = String::new();
    for i in 0..usize::from(path.depth()) {
        out.push('/');
        out.push_str(path.segment(i).unwrap_or(""));
    }
    if out.is_empty() {
        out.push('/');
    }
    out
}

fn cells_of(value: &[u8]) -> Option<Vec<u32>> {
    if value.len() % 4 != 0 {
        return None;
    }
    Some(
        value
            .chunks_exact(4)
            .map(|c| u32::from_be_bytes([c[0], c[1], c[2], c[3]]))
            .collect(),
    )
}

/// Decode `interrupts` as GIC SPI triples (type 0), tolerating
/// the 4-cell affinity form the gs101 interrupt parent uses.
fn decode_spis(value: &[u8]) -> Option<Vec<u32>> {
    let cells = cells_of(value)?;
    let stride = match cells.len() {
        3 | 6 => 3,
        4 | 8 => 4,
        _ => return None,
    };
    let mut spis = Vec::new();
    for spec in cells.chunks_exact(stride) {
        if spec[0] != 0 || spec[1] > 987 {
            return None;
        }
        spis.push(spec[1]);
    }
    Some(spis)
}

/// Discover every enabled sysmmu unit in `blob`.
pub fn discover(blob: &[u8]) -> Result<Discovery, Error> {
    let mut units: Vec<DiscoveredUnit> = Vec::new();
    let mut malformed = false;
    for compatible in [COMPATIBLE_V8, COMPATIBLE_PCIE] {
        fdt::for_each_compatible(blob, compatible, |path, props, cells| {
            if fdt::node_status(props) != fdt::Status::Okay {
                return;
            }
            let unit = (|| -> Option<DiscoveredUnit> {
                let (base, size) = props
                    .into_iter()
                    .find(|(name, _)| *name == "reg")
                    .and_then(|(_, value)| cells.read_one_reg(value, 0))?;
                let iommu_cells = fdt::prop_u32(props, "#iommu-cells")?;
                let spis = props
                    .into_iter()
                    .find(|(name, _)| *name == "interrupts")
                    .and_then(|(_, value)| decode_spis(value))?;
                sysmmu::validate_dt_unit(&sysmmu::DtUnitDesc {
                    compatible,
                    base,
                    size,
                    iommu_cells,
                    spi_count: spis.len(),
                })
                .ok()?;
                Some(DiscoveredUnit {
                    path: path_string(path),
                    compatible,
                    base,
                    size,
                    spis,
                    port_name: String::from(fdt::prop_str(props, "port-name").unwrap_or("")),
                    has_power_domain: props.into_iter().any(|(name, _)| name == "power-domains"),
                    phandle: fdt::prop_u32(props, "phandle"),
                    inventory: UNITS.iter().find(|u| u.base == base),
                })
            })();
            match unit {
                Some(unit) => units.push(unit),
                None => malformed = true,
            }
        });
    }
    if malformed {
        return Err(Error::MalformedUnit);
    }
    for (i, a) in units.iter().enumerate() {
        if units[i + 1..].iter().any(|b| b.base == a.base) {
            return Err(Error::DuplicateUnit);
        }
        if a.phandle.is_some() && units[i + 1..].iter().any(|b| b.phandle == a.phandle) {
            return Err(Error::DuplicatePhandle);
        }
        // One SPI, one unit: a shared fault line would route a
        // fault to whichever unit the lookup found first.
        for (j, spi) in a.spis.iter().enumerate() {
            if a.spis[j + 1..].contains(spi) || units[i + 1..].iter().any(|b| b.spis.contains(spi))
            {
                return Err(Error::DuplicateSpi);
            }
        }
        if let Some(inv) = a.inventory {
            // Power-domain presence is load-bearing (register
            // access with the domain off is a bug attach must
            // prevent), and the compatible kind must match the
            // inventory's group-vs-PCIe-channel shape; neither is
            // waved through on a base match alone.
            let kind_matches = inv.pcie_channel.is_some() == (a.compatible == COMPATIBLE_PCIE);
            if a.spis.as_slice() != inv.spis
                || a.port_name != inv.port_name
                || a.has_power_domain != inv.has_power_domain
                || !kind_matches
            {
                return Err(Error::InventoryMismatch);
            }
        }
    }
    let missing = UNITS
        .iter()
        .filter(|inv| !units.iter().any(|u| u.base == inv.base))
        .collect();
    let unknown_bases = units
        .iter()
        .filter(|u| u.inventory.is_none())
        .map(|u| u.base)
        .collect();
    Ok(Discovery {
        units,
        missing,
        unknown_bases,
    })
}

/// Build the blocking registry, but only from a complete
/// discovery: every inventory unit present, no unknowns.
/// Partial knowledge refuses rather than attaching around a
/// unit nobody is blocking.
pub fn registry_from_discovery(discovery: &Discovery) -> Result<Registry, Error> {
    if !discovery.is_complete() {
        return Err(Error::IncompleteDiscovery {
            discovered: discovery.units.len(),
            unknown: discovery.unknown_bases.len(),
        });
    }
    let mut registry = Registry::new();
    for unit in &discovery.units {
        let inv = unit.inventory.ok_or(Error::IncompleteDiscovery {
            discovered: discovery.units.len(),
            unknown: discovery.unknown_bases.len(),
        })?;
        registry.register(inv).map_err(|_| Error::DuplicateUnit)?;
    }
    Ok(registry)
}

/// Where a consumer's `iommus` list lands: one group domain,
/// or one PCIe channel's dedicated unit.
#[derive(Copy, Clone, Debug, PartialEq, Eq)]
pub enum ConsumerIommus {
    Group(GroupId),
    PcieChannel(u32),
}

/// Resolve the `iommus` phandles of the consumer node at
/// `path` against `discovery`. Each entry is one phandle
/// (`#iommu-cells = <0>` on every GS201 unit); a phandle that
/// does not name a discovered unit, or a list spanning groups,
/// refuses.
pub fn consumer_iommus(
    blob: &[u8],
    discovery: &Discovery,
    path: &str,
) -> Result<ConsumerIommus, Error> {
    let mut raw: Option<Vec<u8>> = None;
    let mut found_node = false;
    fdt::walk_nodes(blob, |node_path, props| {
        if path_string(node_path) != path {
            return;
        }
        found_node = true;
        for (name, value) in props {
            if name == "iommus" {
                raw = Some(Vec::from(value));
            }
        }
    });
    if !found_node {
        return Err(Error::NoIommus);
    }
    let raw = raw.ok_or(Error::NoIommus)?;
    let phandles = cells_of(&raw).ok_or(Error::MalformedIommus)?;
    if phandles.is_empty() {
        return Err(Error::NoIommus);
    }
    let mut verdict: Option<ConsumerIommus> = None;
    for phandle in phandles {
        let unit = discovery
            .units
            .iter()
            .find(|u| u.phandle == Some(phandle))
            .ok_or(Error::UnknownIommuPhandle)?;
        let inv = unit.inventory.ok_or(Error::UnknownIommuPhandle)?;
        let here = match (inv.group, inv.pcie_channel) {
            (Some(group), _) => ConsumerIommus::Group(group),
            (None, Some(channel)) => ConsumerIommus::PcieChannel(channel),
            (None, None) => return Err(Error::UnknownIommuPhandle),
        };
        match verdict {
            None => verdict = Some(here),
            Some(prev) if prev == here => {}
            Some(_) => return Err(Error::MixedGroups),
        }
    }
    verdict.ok_or(Error::NoIommus)
}

/// Route a fault SPI to its inventory unit. Both SPIs of a v8
/// unit route to that unit (fault-vs-secure is [unknown]);
/// an SPI no unit claims routes nowhere, and the caller must
/// treat that as block-everything, never ignore it.
pub fn fault_route(spi: u32) -> Option<&'static UnitDesc> {
    UNITS.iter().find(|u| u.spis.contains(&spi))
}

#[cfg(feature = "kernel-test")]
#[path = "sysmmu_dt_tests.rs"]
mod tests;
