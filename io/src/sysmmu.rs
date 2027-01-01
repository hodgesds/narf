// SPDX-License-Identifier: GPL-2.0-or-later
// SPDX-FileCopyrightText: NARF contributors
// Linux kernel credits: see LICENSES.md. The many-to-one
// unit/peripheral shape and `#iommu-cells = <0>` follow Linux
// `Documentation/devicetree/bindings/iommu/samsung,sysmmu.yaml`;
// that binding describes the older `samsung,exynos-sysmmu`
// generation and is not evidence for sysmmu-v8 programming.

//! Samsung SysMMU (GS201 / panther) DMA policy, domain seam and
//! translation-table model (#5735, design #5680, tracker #5676).
//!
//! Evidence classes, as in the design:
//!
//! - **[image]** the unit/group inventory below is parsed from the
//!   panther factory-image Devicetree in the M0 audit: 29
//!   `samsung,sysmmu-v8` units, 2 `samsung,pcie-sysmmu` units, 9
//!   `samsung,sysmmu-group` groups, `#iommu-cells = <0>` throughout
//!   (the unit *is* the requester identity; there is no stream ID).
//!   The desktop-critical masters mostly have no `iommus` at all:
//!   DWC3 (confined by stock convention to the 4 MiB `xhci_dma`
//!   no-map pool), UFS (`dma-coherent`, `fmp`/`smu`/`gsa` secure-side
//!   properties, no AP-visible unit), PCIe RCs (dedicated
//!   pcie-sysmmu per channel, association by channel, not phandle),
//!   Mali (its own GPU MMU, not a SysMMU).
//! - **[tree]** the existing seam this composes with:
//!   [`crate::iommu`] fail-closed `Blocked` / `PerDomain`,
//!   [`crate::DmaDevice`], [`crate::RestrictedPoolGrant`].
//! - **[unknown]** sysmmu-v8 register layout, PTE format, TLB
//!   invalidation and fault-reporting semantics. The vendor/RFC
//!   lineage (`drivers/iommu/samsung-iommu.c` in the GS101-class
//!   downstream kernel, RFC 2022-01-20) is the source for those
//!   facts and has not been cited per-fact yet, so this module
//!   invents no register offset, PTE bit or fault encoding. The
//!   hardware half is the abstract [`SysMmuHwOps`] seam — block,
//!   program root, invalidate, enable, in that order — whose
//!   unprovided implementation refuses. Silicon is unrun.
//!
//! Policy, from #5680 and not weakened here: fail-closed is the
//! default ([`DmaPolicy::Deny`]); translation is mandatory before
//! UFS writes, PCIe/BCM4389 Wi-Fi, DECON KMS scanout and any D4
//! accelerator; the GPU translates through its own MMU; the only
//! untranslated exceptions are the DWC3 gadget restricted pool
//! (D0/D1, sunsetted, host mode never) and the bootloader simplefb
//! pinned carveout (D0/D1, CPU-written). A restricted pool without
//! SysMMU enforcement is hygiene, not isolation. There is no
//! identity-DMA path in this API: no policy value, consumer or
//! fault path produces an untranslated address outside those two
//! labelled exceptions, and a fault blocks the domain instead of
//! retrying into identity.

use alloc::vec::Vec;

use crate::coherent_pool::RestrictedPoolGrant;
use crate::iommu::{Bdf, IommuPerms};

/// Page granule of the software translation-table model. This is a
/// model choice matching the rest of `narf_io`, **not** a claim
/// about the sysmmu-v8 hardware granule [unknown].
pub const MODEL_PAGE_SIZE: u64 = 4096;

/// Desktop tier a grant is evaluated against (#5676: D0 console,
/// D1 software desktop, D2 persistent desktop, D3 GPU desktop,
/// D4 phone extras).
#[derive(Copy, Clone, Debug, PartialEq, Eq, PartialOrd, Ord)]
pub enum Tier {
    D0,
    D1,
    D2,
    D3,
    D4,
}

/// Per-device DMA policy (#5680 §5.2). Default is [`Self::Deny`]:
/// a device nobody granted anything does not DMA.
///
/// `RestrictedPool` / `PinnedCarveout` are not constructible from
/// Devicetree alone and not selectable by a driver for itself:
/// board policy code names the device, the pool/carveout and the
/// sunset gate, and logs the grant at boot with the words
/// "untranslated DMA (bypass-risk exception)".
#[derive(Copy, Clone, Debug, Default, PartialEq, Eq)]
pub enum DmaPolicy {
    /// No DMA. Probe fails / device not started. (Default.)
    #[default]
    Deny,
    /// DMA only through an attached translating domain.
    Translated,
    /// DMA only from a named restricted pool, untranslated.
    /// Bypass-risk exception; the grant carries its sunset.
    RestrictedPool(RestrictedPoolGrant),
    /// CPU-written pinned carveout; NARF programs no device DMA.
    /// Bypass-risk exception (bootloader state trusted as-is);
    /// `sunset` must be non-empty.
    PinnedCarveout { sunset: &'static str },
}

impl DmaPolicy {
    /// Whether this policy ever permits untranslated DMA. Only the
    /// two labelled exceptions do, and only for their named
    /// consumer/tier (see [`authorize_consumer`]).
    pub const fn permits_untranslated(self) -> bool {
        matches!(self, Self::RestrictedPool(_) | Self::PinnedCarveout { .. })
    }

    /// The sunset gate of an exception policy, if it is one.
    pub const fn sunset(self) -> Option<&'static str> {
        match self {
            Self::RestrictedPool(grant) => Some(grant.sunset()),
            Self::PinnedCarveout { sunset } => Some(sunset),
            Self::Deny | Self::Translated => None,
        }
    }
}

/// Which translation unit a requester sits behind. SysMMU
/// requesters have `#iommu-cells = <0>` [image]: there is no
/// stream ID to squeeze into a [`Bdf`] honestly, so the key names
/// the group (or PCIe channel unit) directly.
#[derive(Copy, Clone, Debug, PartialEq, Eq)]
pub enum RequesterKey {
    /// PCI requester (AMD-Vi / VT-d / SMMUv3-over-PCI paths).
    Pci(Bdf),
    /// SMMUv3 stream ID (platform masters behind an SMMU).
    SmmuStream(u32),
    /// A `samsung,sysmmu-group`: one domain, programmed into every
    /// member unit.
    SysMmuGroup(GroupId),
    /// A dedicated `samsung,pcie-sysmmu` unit, by channel.
    PcieSysMmu { channel: u32, unit_base: u64 },
    /// The Mali GPU's own MMU. Not a SysMMU; a SysMMU domain is
    /// not a substitute and vice versa.
    GpuMmu,
    /// A master with no AP-visible translation unit in DT whose
    /// secure-side path (UFS `fmp`/`smu`/`gsa` [image]) has been
    /// proven, with cited evidence, to translate for the AP.
    /// Constructing the evidence is the gate; see
    /// [`UfsTranslationEvidence`].
    SecureSideProven,
    /// DWC3 in host mode, whose translation path has been
    /// proven with cited evidence. GS201 DT gives DWC3 no
    /// `iommus` [image], so there is no unit to name today;
    /// this key exists so a proven path has a domain identity
    /// that is neither the gadget restricted pool nor identity.
    /// See [`Dwc3TranslationEvidence`].
    Dwc3HostProven,
}

/// The 9 `samsung,sysmmu-group` groups in the panther DT [image].
#[derive(Copy, Clone, Debug, PartialEq, Eq)]
pub enum GroupId {
    Dpu,
    Isp,
    Bo,
    Mfc,
    Aoc,
    G2d,
    Smfc,
    Tpu,
    Aur,
}

impl GroupId {
    /// The DT group suffix (`iommu_group_<name>`).
    pub const fn dt_name(self) -> &'static str {
        match self {
            Self::Dpu => "dpu",
            Self::Isp => "isp",
            Self::Bo => "bo",
            Self::Mfc => "mfc",
            Self::Aoc => "aoc",
            Self::G2d => "g2d",
            Self::Smfc => "smfc",
            Self::Tpu => "tpu",
            Self::Aur => "aur",
        }
    }

    /// Parse a DT group suffix. Anything unrecognised is `None`
    /// and fails closed at the caller, never a guessed group.
    pub fn from_dt_name(name: &str) -> Option<Self> {
        Some(match name {
            "dpu" => Self::Dpu,
            "isp" => Self::Isp,
            "bo" => Self::Bo,
            "mfc" => Self::Mfc,
            "aoc" => Self::Aoc,
            "g2d" => Self::G2d,
            "smfc" => Self::Smfc,
            "tpu" => Self::Tpu,
            "aur" => Self::Aur,
            _ => return None,
        })
    }
}

/// One SysMMU unit as described in DT [image].
#[derive(Copy, Clone, Debug, PartialEq, Eq)]
pub struct UnitDesc {
    /// MMIO base (`reg`); every unit is `0x1_0000` bytes [image].
    pub base: u64,
    /// `port-name` property.
    pub port_name: &'static str,
    /// Group whose domain this unit is programmed with. `None` for
    /// the two PCIe units, which are per-channel, not grouped.
    pub group: Option<GroupId>,
    /// PCIe channel for `samsung,pcie-sysmmu` units (`pcie-vid-num`
    /// / channel naming [image]); `None` for v8 units.
    pub pcie_channel: Option<u32>,
    /// Fault/interrupt SPIs as written in DT. Which of a v8 unit's
    /// two SPIs is fault vs secure is [unknown]; both are recorded
    /// and neither is bound by this module.
    pub spis: &'static [u32],
    /// Whether DT gives the unit a `power-domains` phandle. Units
    /// live in their consumer's power domain [image]; register
    /// access with the domain off is a bug attach must prevent.
    pub has_power_domain: bool,
}

/// Unit window size in DT [image].
pub const UNIT_WINDOW_SIZE: u64 = 0x1_0000;

/// The full GS201 inventory: 29 `samsung,sysmmu-v8` + 2
/// `samsung,pcie-sysmmu` [image, #5680 §1]. Group assignment is
/// from the consumer table (#5680 §2): every v8 unit is claimed by
/// at least one consumer; the ISP group shares units across
/// consumers, which is why one group is one domain.
pub const UNITS: &[UnitDesc] = &[
    unit(0x1A09_0000, "ASOC", GroupId::Aoc, &[0x76, 0x77], false),
    unit(0x1CA4_0000, "BO", GroupId::Bo, &[0x93, 0x94], true),
    unit(0x1A51_0000, "CSIS0", GroupId::Isp, &[0xdc, 0xdd], true),
    unit(0x1A54_0000, "CSIS1", GroupId::Isp, &[0xe7, 0xe8], true),
    unit(0x1B08_0000, "DNS", GroupId::Isp, &[0x101, 0x102], true),
    unit(
        0x1C10_0000,
        "DPU L0/L1",
        GroupId::Dpu,
        &[0x118, 0x119],
        true,
    ),
    unit(
        0x1C11_0000,
        "DPU L2/L3",
        GroupId::Dpu,
        &[0x11b, 0x11c],
        true,
    ),
    unit(
        0x1C12_0000,
        "DPU L4/L5/W",
        GroupId::Dpu,
        &[0x11e, 0x11f],
        true,
    ),
    unit(0x1C66_0000, "G2D0", GroupId::G2d, &[0x139, 0x13b], true),
    unit(0x1C69_0000, "G2D1", GroupId::G2d, &[0x13c, 0x13e], true),
    unit(0x1C71_0000, "JPEG", GroupId::Smfc, &[0x13f, 0x141], true),
    unit(0x1A88_0000, "G3AA", GroupId::Isp, &[0x145, 0x146], true),
    unit(0x1D0A_0000, "GDC0", GroupId::Isp, &[0x162, 0x163], true),
    unit(0x1D0D_0000, "GDC1", GroupId::Isp, &[0x165, 0x166], true),
    unit(0x1D10_0000, "SCSC", GroupId::Isp, &[0x168, 0x169], true),
    unit(0x1AD0_0000, "IPP", GroupId::Isp, &[0x1d6, 0x1d7], true),
    unit(0x1B78_0000, "ITSC", GroupId::Isp, &[0x1ef, 0x1f0], true),
    unit(0x1B7B_0000, "MCSC", GroupId::Isp, &[0x1f2, 0x1f3], true),
    unit(0x1B7E_0000, "MCSC", GroupId::Isp, &[0x1f5, 0x1f6], true),
    unit(0x1C87_0000, "MFC0", GroupId::Mfc, &[0x1fb, 0x1fc], true),
    unit(0x1C8A_0000, "MFC1", GroupId::Mfc, &[0x1fe, 0x1ff], true),
    unit(0x1BC7_0000, "TNR0", GroupId::Isp, &[0x2c3, 0x2c4], true),
    unit(0x1BCA_0000, "TNR1", GroupId::Isp, &[0x2c6, 0x2c7], true),
    unit(0x1BCD_0000, "TNR2", GroupId::Isp, &[0x2c9, 0x2ca], true),
    unit(0x1BD0_0000, "TNR3", GroupId::Isp, &[0x2cc, 0x2cd], true),
    unit(0x1BD3_0000, "TNR4", GroupId::Isp, &[0x2cf, 0x2d0], true),
    unit(0x1CC4_0000, "TPU", GroupId::Tpu, &[0x2e5, 0x2e6], true),
    unit(0x25A5_0000, "AUR_IDMA", GroupId::Aur, &[0x88, 0x8a], true),
    unit(
        0x25A8_0000,
        "AUR_INST_DATA",
        GroupId::Aur,
        &[0x89, 0x8b],
        true,
    ),
    UnitDesc {
        base: 0x1186_0000,
        port_name: "PCIe_CH0",
        group: None,
        pcie_channel: Some(0),
        spis: &[0x196],
        has_power_domain: false,
    },
    UnitDesc {
        base: 0x145C_0000,
        port_name: "PCIe_CH1",
        group: None,
        pcie_channel: Some(1),
        spis: &[0x1be],
        has_power_domain: false,
    },
];

const fn unit(
    base: u64,
    port_name: &'static str,
    group: GroupId,
    spis: &'static [u32],
    has_power_domain: bool,
) -> UnitDesc {
    UnitDesc {
        base,
        port_name,
        group: Some(group),
        pcie_channel: None,
        spis,
        has_power_domain,
    }
}

/// Units of one group, in inventory order.
pub fn group_units(group: GroupId) -> impl Iterator<Item = &'static UnitDesc> {
    UNITS.iter().filter(move |u| u.group == Some(group))
}

/// The pcie-sysmmu unit for a channel, if DT describes one.
pub fn pcie_unit(channel: u32) -> Option<&'static UnitDesc> {
    UNITS.iter().find(|u| u.pcie_channel == Some(channel))
}

/// A unit descriptor as parsed from a DT node, before validation.
/// Discovery (`platform_from_dt`) is a named remainder; this is
/// the validation it must pass, failing closed on anything the
/// design does not recognise.
#[derive(Copy, Clone, Debug, PartialEq, Eq)]
pub struct DtUnitDesc<'a> {
    pub compatible: &'a str,
    pub base: u64,
    pub size: u64,
    /// `#iommu-cells` value; GS201 units are all `<0>` [image].
    pub iommu_cells: u32,
    pub spi_count: usize,
}

/// Validate a DT-described unit against the GS201 shape [image]:
/// known compatible, `0x1_0000` window, `#iommu-cells = <0>`, two
/// SPIs for v8 units and one for PCIe units.
pub fn validate_dt_unit(desc: &DtUnitDesc<'_>) -> Result<(), Error> {
    let expected_spis = match desc.compatible {
        "samsung,sysmmu-v8" => 2,
        "samsung,pcie-sysmmu" => 1,
        _ => return Err(Error::UnknownCompatible),
    };
    if desc.size != UNIT_WINDOW_SIZE || desc.base % UNIT_WINDOW_SIZE != 0 {
        return Err(Error::BadUnitWindow);
    }
    if desc.iommu_cells != 0 {
        // A stream-ID cell would be a different binding; guessing
        // its meaning is how requesters get conflated.
        return Err(Error::UnexpectedIommuCells);
    }
    if desc.spi_count != expected_spis {
        return Err(Error::BadInterruptCount);
    }
    Ok(())
}

/// Why a SysMMU operation refused. Every variant is fail-closed:
/// the device does not DMA.
#[derive(Copy, Clone, Debug, PartialEq, Eq)]
pub enum Error {
    /// Policy is `Deny`, or the policy does not match the
    /// consumer's mandatory requirement.
    PolicyDenied,
    /// An exception policy was offered to a consumer/tier it does
    /// not cover (e.g. DWC3 pool at D2, or in host mode).
    ExceptionNotCovered,
    /// Exception without a sunset gate.
    MissingSunset,
    /// No domain attached, or the attached domain is for a
    /// different requester.
    NotAttached,
    /// Domain is blocked (never attached, detached, or faulted).
    Blocked,
    /// A fault blocked this domain; explicit reset + re-attach is
    /// required, never an automatic retry.
    Faulted,
    /// Power domain not proven on; register access refused.
    PowerDomainUnproven,
    /// Hardware ops seam not provided / semantics [unknown].
    UnknownSemantics,
    /// A hardware step failed; the domain was left blocked.
    HwStepFailed,
    /// Unaligned, empty, overflowing or out-of-IOVA-width range.
    BadRange,
    /// Mapping overlaps an existing mapping.
    Overlap,
    /// Unmap of a range that is not mapped as stated.
    NotMapped,
    /// IOVA reuse attempted before invalidation completed.
    InvalidationPending,
    /// Permission denied for this access.
    PermissionDenied,
    /// Duplicate unit registration / ambiguous channel pairing.
    DuplicateUnit,
    UnknownCompatible,
    BadUnitWindow,
    UnexpectedIommuCells,
    BadInterruptCount,
    /// UFS translation evidence absent or uncited.
    UfsPathUnproven,
    /// DWC3 host translation evidence absent or uncited: host
    /// DMA stays denied (no pool exception, no identity).
    Dwc3PathUnproven,
    /// PCIe channel / unit mismatch.
    ChannelMismatch,
}

/// Access direction of a translation or fault.
#[derive(Copy, Clone, Debug, PartialEq, Eq)]
pub enum Access {
    Read,
    Write,
}

impl Access {
    const fn permitted_by(self, perms: IommuPerms) -> bool {
        match self {
            Self::Read => perms.read(),
            Self::Write => perms.write(),
        }
    }
}

#[derive(Copy, Clone, Debug, PartialEq, Eq)]
struct Mapping {
    iova: u64,
    phys: u64,
    len: u64,
    perms: IommuPerms,
}

/// Software translation table for one domain.
///
/// This models mapping semantics — permissions, overlap, strict
/// unmap ordering — in software. It is **not** the sysmmu-v8 PTE
/// format [unknown] and no entry here is ever written to hardware;
/// the hardware root is whatever [`SysMmuHwOps::program_root`]
/// accepts once vendor evidence lands. IOVA width is a parameter
/// for the same reason: the design does not hard-code 48 bits for
/// this backend, and a width nobody established must be supplied
/// explicitly by the slice that establishes it.
#[derive(Clone, Debug)]
pub struct TranslationTable {
    iova_bits: u8,
    mappings: Vec<Mapping>,
    /// Ranges cleared but whose invalidation has not completed:
    /// their IOVAs must not be reused yet (strict unmap ordering,
    /// as in [`crate::iommu`]).
    pending_invalidation: Vec<(u64, u64)>,
}

impl TranslationTable {
    /// A table translating `iova_bits`-wide IOVAs. Widths outside
    /// `12..=48` refuse: below a page is meaningless, above the
    /// model geometry is unestablished.
    pub fn new(iova_bits: u8) -> Result<Self, Error> {
        if !(12..=48).contains(&iova_bits) {
            return Err(Error::BadRange);
        }
        Ok(Self {
            iova_bits,
            mappings: Vec::new(),
            pending_invalidation: Vec::new(),
        })
    }

    pub const fn iova_bits(&self) -> u8 {
        self.iova_bits
    }

    pub fn mapping_count(&self) -> usize {
        self.mappings.len()
    }

    fn check_range(&self, iova: u64, len: u64) -> Result<u64, Error> {
        if len == 0 || iova % MODEL_PAGE_SIZE != 0 || len % MODEL_PAGE_SIZE != 0 {
            return Err(Error::BadRange);
        }
        let end = iova.checked_add(len).ok_or(Error::BadRange)?;
        if end > (1u64 << self.iova_bits) {
            return Err(Error::BadRange);
        }
        Ok(end)
    }

    /// Map `[iova, iova+len)` to `phys` with `perms`. Refuses
    /// overlap with a live mapping and reuse of an IOVA whose
    /// invalidation is still pending. There is no identity
    /// shortcut: `iova == phys` is just a mapping a caller chose,
    /// never a default this type produces.
    pub fn map(&mut self, iova: u64, phys: u64, len: u64, perms: IommuPerms) -> Result<(), Error> {
        let end = self.check_range(iova, len)?;
        if phys % MODEL_PAGE_SIZE != 0 || perms == IommuPerms::NONE {
            return Err(Error::BadRange);
        }
        if self
            .pending_invalidation
            .iter()
            .any(|&(s, e)| iova < e && s < end)
        {
            return Err(Error::InvalidationPending);
        }
        if self
            .mappings
            .iter()
            .any(|m| iova < m.iova + m.len && m.iova < end)
        {
            return Err(Error::Overlap);
        }
        self.mappings.push(Mapping {
            iova,
            phys,
            len,
            perms,
        });
        Ok(())
    }

    /// Clear the mapping at `[iova, iova+len)` exactly as mapped.
    /// The IOVA stays reserved until [`Self::complete_invalidation`]
    /// — clear, invalidate, complete, only then reuse.
    pub fn unmap(&mut self, iova: u64, len: u64) -> Result<(), Error> {
        let end = self.check_range(iova, len)?;
        let pos = self
            .mappings
            .iter()
            .position(|m| m.iova == iova && m.len == len)
            .ok_or(Error::NotMapped)?;
        self.mappings.remove(pos);
        self.pending_invalidation.push((iova, end));
        Ok(())
    }

    /// Record that hardware invalidation for every cleared range
    /// completed; their IOVAs may be reused from here.
    pub fn complete_invalidation(&mut self) {
        self.pending_invalidation.clear();
    }

    pub fn invalidation_pending(&self) -> bool {
        !self.pending_invalidation.is_empty()
    }

    /// Translate one IOVA for `access`. Unmapped and
    /// permission-denied are distinct refusals; neither falls back
    /// to identity.
    pub fn translate(&self, iova: u64, access: Access) -> Result<u64, Error> {
        let m = self
            .mappings
            .iter()
            .find(|m| iova >= m.iova && iova < m.iova + m.len)
            .ok_or(Error::NotMapped)?;
        if !access.permitted_by(m.perms) {
            return Err(Error::PermissionDenied);
        }
        Ok(m.phys + (iova - m.iova))
    }
}

/// Power-domain state as proven to attach. Units sit in their
/// consumer's power domain [image]; "the bootloader left it on"
/// is only usable after readback (#5679 contract), so anything
/// short of verified-on refuses register access.
#[derive(Copy, Clone, Debug, PartialEq, Eq)]
pub enum PowerState {
    /// Read back on, or powered by a provider that owns it.
    OnVerified,
    /// Known off.
    Off,
    /// Not established. The state of every GS201 unit today.
    Unknown,
}

/// The abstract hardware half of a SysMMU unit. Steps are named
/// for what the design requires, in order — block, program root,
/// invalidate, enable; detach is the reverse — not for registers,
/// whose layout is [unknown]. A real implementation cites vendor
/// source per step; until then [`UnprovidedOps`] refuses and no
/// domain attaches, which is the intended state, not a stub.
pub trait SysMmuHwOps {
    /// Block the unit: DMA faults, nothing passes through. Must
    /// also cover units whose consumer is never probed, so no unit
    /// is left translating under bootloader tables.
    fn block(&mut self, unit: &UnitDesc) -> Result<(), Error>;
    /// Program the domain's table root into the (blocked) unit.
    /// `root` is opaque here: its format is vendor evidence.
    fn program_root(&mut self, unit: &UnitDesc, root: u64) -> Result<(), Error>;
    /// Invalidate cached translations and wait for completion.
    fn invalidate(&mut self, unit: &UnitDesc) -> Result<(), Error>;
    /// Enable translation. Only after block + root + invalidate.
    fn enable(&mut self, unit: &UnitDesc) -> Result<(), Error>;
    /// Disable translation back to blocked (detach / fault path).
    fn disable_to_blocked(&mut self, unit: &UnitDesc) -> Result<(), Error>;
}

/// No hardware provider bound: every step refuses with
/// [`Error::UnknownSemantics`].
#[derive(Copy, Clone, Debug, Default)]
pub struct UnprovidedOps;

impl SysMmuHwOps for UnprovidedOps {
    fn block(&mut self, _unit: &UnitDesc) -> Result<(), Error> {
        Err(Error::UnknownSemantics)
    }
    fn program_root(&mut self, _unit: &UnitDesc, _root: u64) -> Result<(), Error> {
        Err(Error::UnknownSemantics)
    }
    fn invalidate(&mut self, _unit: &UnitDesc) -> Result<(), Error> {
        Err(Error::UnknownSemantics)
    }
    fn enable(&mut self, _unit: &UnitDesc) -> Result<(), Error> {
        Err(Error::UnknownSemantics)
    }
    fn disable_to_blocked(&mut self, _unit: &UnitDesc) -> Result<(), Error> {
        Err(Error::UnknownSemantics)
    }
}

/// Domain lifecycle. `Blocked` is the birth state and the state
/// every failure returns to; attach is what grants DMA.
#[derive(Copy, Clone, Debug, PartialEq, Eq)]
pub enum DomainState {
    Blocked,
    Attached,
    /// A fault blocked the domain. Terminal until explicit
    /// [`Domain::reset_after_fault`] + re-attach.
    Faulted,
}

/// One DMA domain: a requester key, its units, and its table.
/// One group is one domain, programmed into every member unit;
/// consumers sharing units (ISP) cannot be given independent
/// domains without splitting what DT says is shared.
#[derive(Clone, Debug)]
pub struct Domain {
    requester: RequesterKey,
    units: Vec<&'static UnitDesc>,
    table: TranslationTable,
    state: DomainState,
    faults: u64,
}

impl Domain {
    /// A blocked domain for `requester` over `units`, translating
    /// `iova_bits`-wide IOVAs. Duplicate unit bases refuse.
    pub fn new(
        requester: RequesterKey,
        units: Vec<&'static UnitDesc>,
        iova_bits: u8,
    ) -> Result<Self, Error> {
        for (i, a) in units.iter().enumerate() {
            if units[i + 1..].iter().any(|b| b.base == a.base) {
                return Err(Error::DuplicateUnit);
            }
        }
        Ok(Self {
            requester,
            units,
            table: TranslationTable::new(iova_bits)?,
            state: DomainState::Blocked,
            faults: 0,
        })
    }

    /// Domain for a whole SysMMU group (every member unit).
    pub fn for_group(group: GroupId, iova_bits: u8) -> Result<Self, Error> {
        Self::new(
            RequesterKey::SysMmuGroup(group),
            group_units(group).collect(),
            iova_bits,
        )
    }

    /// Domain for a PCIe channel's dedicated pcie-sysmmu unit.
    /// The unit is looked up by channel [image]; an undescribed
    /// channel refuses rather than pairing by proximity.
    pub fn for_pcie_channel(channel: u32, iova_bits: u8) -> Result<Self, Error> {
        let unit = pcie_unit(channel).ok_or(Error::ChannelMismatch)?;
        Self::new(
            RequesterKey::PcieSysMmu {
                channel,
                unit_base: unit.base,
            },
            alloc::vec![unit],
            iova_bits,
        )
    }

    pub const fn requester(&self) -> RequesterKey {
        self.requester
    }

    pub const fn state(&self) -> DomainState {
        self.state
    }

    pub fn units(&self) -> &[&'static UnitDesc] {
        &self.units
    }

    pub const fn fault_count(&self) -> u64 {
        self.faults
    }

    pub fn table(&self) -> &TranslationTable {
        &self.table
    }

    /// Whether DMA may be issued through this domain right now.
    pub const fn translating(&self) -> bool {
        matches!(self.state, DomainState::Attached)
    }

    /// Attach: power proven on, then per unit block → program
    /// root → invalidate → enable. Any step failing leaves every
    /// unit blocked (best-effort disable of units already enabled)
    /// and the domain [`DomainState::Blocked`] — partial attach
    /// across a group is never exposed as translating.
    pub fn attach(
        &mut self,
        ops: &mut dyn SysMmuHwOps,
        power: PowerState,
        root: u64,
    ) -> Result<(), Error> {
        if self.state == DomainState::Faulted {
            return Err(Error::Faulted);
        }
        if self.state == DomainState::Attached {
            return Err(Error::Blocked);
        }
        if self.units.iter().any(|u| u.has_power_domain) && power != PowerState::OnVerified {
            return Err(Error::PowerDomainUnproven);
        }
        let mut enabled: Vec<&'static UnitDesc> = Vec::new();
        for unit in &self.units {
            let step = ops
                .block(unit)
                .and_then(|()| ops.program_root(unit, root))
                .and_then(|()| ops.invalidate(unit))
                .and_then(|()| ops.enable(unit));
            if let Err(e) = step {
                for done in enabled {
                    let _ = ops.disable_to_blocked(done);
                }
                let _ = ops.disable_to_blocked(unit);
                self.state = DomainState::Blocked;
                return Err(e);
            }
            enabled.push(unit);
        }
        self.state = DomainState::Attached;
        Ok(())
    }

    /// Detach back to blocked: disable every unit, then invalidate.
    /// Must complete before the power domain goes off; a failed
    /// step still leaves the domain non-translating.
    pub fn detach(&mut self, ops: &mut dyn SysMmuHwOps) -> Result<(), Error> {
        if self.state != DomainState::Attached {
            return Err(Error::Blocked);
        }
        self.state = DomainState::Blocked;
        let mut result = Ok(());
        for unit in &self.units {
            if let Err(e) = ops
                .disable_to_blocked(unit)
                .and_then(|()| ops.invalidate(unit))
            {
                result = Err(e);
            }
        }
        result
    }

    /// Map into the domain table. Only while attached: mappings
    /// are not staged into a blocked/faulted domain for later
    /// silent activation.
    pub fn map(&mut self, iova: u64, phys: u64, len: u64, perms: IommuPerms) -> Result<(), Error> {
        self.require_attached()?;
        self.table.map(iova, phys, len, perms)
    }

    /// Unmap, then invalidate every unit; IOVA reuse is allowed
    /// only after invalidation completes on all of them. A failed
    /// invalidation keeps the IOVA reserved and faults the domain
    /// closed rather than freeing memory a device may still reach.
    pub fn unmap(&mut self, ops: &mut dyn SysMmuHwOps, iova: u64, len: u64) -> Result<(), Error> {
        self.require_attached()?;
        self.table.unmap(iova, len)?;
        for unit in &self.units {
            if let Err(e) = ops.invalidate(unit) {
                self.state = DomainState::Faulted;
                return Err(e);
            }
        }
        self.table.complete_invalidation();
        Ok(())
    }

    /// Translate for a DMA submission. Blocked/faulted domains
    /// refuse everything; there is no identity fallback.
    pub fn translate(&self, iova: u64, access: Access) -> Result<u64, Error> {
        self.require_attached()?;
        self.table.translate(iova, access)
    }

    fn require_attached(&self) -> Result<(), Error> {
        match self.state {
            DomainState::Attached => Ok(()),
            DomainState::Blocked => Err(Error::Blocked),
            DomainState::Faulted => Err(Error::Faulted),
        }
    }

    /// Handle a fault from one of this domain's units: stop DMA,
    /// leave the domain blocked, record it. Never auto-retry,
    /// never clear-and-continue, never identity. The caller logs
    /// unit `port-name` + consumer; which SPI reported it and the
    /// fault encoding are [unknown] and not decoded here.
    pub fn handle_fault(&mut self, ops: &mut dyn SysMmuHwOps, _fault: &FaultRecord) -> FaultAction {
        self.faults = self.faults.saturating_add(1);
        self.state = DomainState::Faulted;
        for unit in &self.units {
            let _ = ops.disable_to_blocked(unit);
        }
        FaultAction::BlockedNoRetry
    }

    /// Explicit recovery after a fault: back to blocked, from
    /// which a fresh attach (power proof, full sequence) is the
    /// only way to translate again. Mappings are dropped: after a
    /// fault the table's agreement with hardware is not trusted.
    pub fn reset_after_fault(&mut self) -> Result<(), Error> {
        if self.state != DomainState::Faulted {
            return Err(Error::Blocked);
        }
        self.table = TranslationTable::new(self.table.iova_bits())?;
        self.state = DomainState::Blocked;
        Ok(())
    }
}

/// A fault as reported to the domain. `kind` is the software
/// classification; hardware fault encodings are [unknown].
#[derive(Copy, Clone, Debug, PartialEq, Eq)]
pub struct FaultRecord {
    pub unit_base: u64,
    pub iova: u64,
    pub access: Access,
    pub kind: FaultKind,
}

#[derive(Copy, Clone, Debug, PartialEq, Eq)]
pub enum FaultKind {
    Unmapped,
    PermissionDenied,
    /// Hardware reported something this slice does not decode.
    Undecoded,
}

/// What fault handling did. There is deliberately no `Retry` or
/// `Identity` variant.
#[derive(Copy, Clone, Debug, PartialEq, Eq)]
pub enum FaultAction {
    BlockedNoRetry,
}

/// Multi-unit registry: every registered unit, including units
/// whose consumer is never probed, must be blocked before any
/// domain attaches, so nothing is left translating under
/// bootloader tables (inherited-translation audit, silicon half
/// still owed).
#[derive(Clone, Debug, Default)]
pub struct Registry {
    units: Vec<&'static UnitDesc>,
    blocked_all: bool,
}

impl Registry {
    pub fn new() -> Self {
        Self::default()
    }

    /// Register one unit. Duplicate bases refuse: two domains
    /// programming one unit is exactly the conflation the group
    /// model exists to prevent.
    pub fn register(&mut self, unit: &'static UnitDesc) -> Result<(), Error> {
        if self.units.iter().any(|u| u.base == unit.base) {
            return Err(Error::DuplicateUnit);
        }
        self.units.push(unit);
        self.blocked_all = false;
        Ok(())
    }

    /// Register the whole GS201 inventory [image].
    pub fn register_gs201(&mut self) -> Result<(), Error> {
        for unit in UNITS {
            self.register(unit)?;
        }
        Ok(())
    }

    pub fn unit_count(&self) -> usize {
        self.units.len()
    }

    /// Block every registered unit. Power must be proven for
    /// units in a power domain; with the unprovided seam this
    /// refuses, and DMA stays blocked with it.
    pub fn block_unattached(
        &mut self,
        ops: &mut dyn SysMmuHwOps,
        power: PowerState,
    ) -> Result<(), Error> {
        if self.units.iter().any(|u| u.has_power_domain) && power != PowerState::OnVerified {
            return Err(Error::PowerDomainUnproven);
        }
        for unit in &self.units {
            ops.block(unit)?;
        }
        self.blocked_all = true;
        Ok(())
    }

    pub const fn blocked_all(&self) -> bool {
        self.blocked_all
    }
}

/// Cited evidence that the UFS secure-side path (`fmp`/`smu`/`gsa`
/// [image]) translates for the AP. Without it UFS DMA — read or
/// write — is denied (#5680 call 2 lean, adopted as the default
/// until Daniel rules otherwise): no rootfs writes, no silent
/// identity, no pool exception smuggled in as translation.
#[derive(Copy, Clone, Debug, PartialEq, Eq)]
pub struct UfsTranslationEvidence {
    citation: &'static str,
}

impl UfsTranslationEvidence {
    /// `None` for an empty/blank citation: unproven is unproven.
    pub fn new(citation: &'static str) -> Option<Self> {
        if citation.trim().is_empty() {
            return None;
        }
        Some(Self { citation })
    }

    pub const fn citation(&self) -> &'static str {
        self.citation
    }
}

/// Cited evidence that DWC3 host-mode DMA translates for the
/// AP (a SysMMU unit association proven on silicon, or a
/// secure-side path with cited vendor source). Without it
/// DWC3 host DMA is denied outright (#5682 remainder): the
/// D0/D1 gadget restricted-pool exception never covers host
/// mode, and identity DMA is not a policy this API produces.
#[derive(Copy, Clone, Debug, PartialEq, Eq)]
pub struct Dwc3TranslationEvidence {
    citation: &'static str,
}

impl Dwc3TranslationEvidence {
    /// `None` for an empty/blank citation: unproven is unproven.
    pub fn new(citation: &'static str) -> Option<Self> {
        if citation.trim().is_empty() {
            return None;
        }
        Some(Self { citation })
    }

    pub const fn citation(&self) -> &'static str {
        self.citation
    }
}

/// DMA consumers the policy table names (#5680 §4).
#[derive(Copy, Clone, Debug, PartialEq, Eq)]
pub enum Consumer {
    /// UFS storage. Mandatory translation; no unit in DT.
    Ufs { write: bool },
    /// PCIe host + BCM4389 Wi-Fi on a channel. Mandatory
    /// pcie-sysmmu translation; no association on identity DMA.
    PcieWifi { channel: u32 },
    /// Mali GPU: mandatory translation through its own MMU.
    Gpu,
    /// DECON KMS scanout: mandatory DPU-group SysMMU.
    DeconKms,
    /// Bootloader simplefb: pinned carveout exception, D0/D1.
    Simplefb,
    /// DWC3 gadget: restricted-pool exception, D0/D1, gadget only.
    Dwc3Gadget,
    /// DWC3 host mode: never under the gadget exception;
    /// translated only, with cited translation evidence.
    Dwc3Host {
        evidence: Option<Dwc3TranslationEvidence>,
    },
    /// D4 / out-of-programme accelerators (AoC, MFC, G2D, ISP,
    /// TPU/GXP, modem): denied until a per-device lane re-opens
    /// them with translation.
    Accelerator(GroupId),
}

/// Proof DMA was authorised for a consumer under its mandatory
/// policy. Cannot be constructed outside [`authorize_consumer`].
#[derive(Copy, Clone, Debug, PartialEq, Eq)]
pub struct Authorization {
    pub consumer: Consumer,
    pub policy: DmaPolicy,
    /// True only for the two labelled bypass-risk exceptions.
    pub untranslated_bypass_risk: bool,
}

/// Authorise DMA for `consumer` at `tier` under `policy`, with
/// `domain` the domain the caller attached (if any) and
/// `ufs_evidence` the cited UFS-path proof (if any).
///
/// Mandatory lines, no parameter waives them:
/// UFS needs `Translated` + attached secure-side domain + cited
/// evidence; PCIe/Wi-Fi needs `Translated` + attached
/// channel-matched pcie-sysmmu domain; GPU needs `Translated` +
/// attached GPU-MMU domain (a SysMMU domain does not count);
/// DECON KMS needs `Translated` + attached DPU group; DWC3 gadget
/// needs the restricted-pool grant and only at D0/D1; simplefb
/// needs the pinned carveout and only at D0/D1; DWC3 host needs
/// `Translated` + attached proven-host domain + cited evidence
/// (pool/carveout/identity never authorise it); D4 accelerators
/// are denied here outright.
pub fn authorize_consumer(
    consumer: Consumer,
    tier: Tier,
    policy: DmaPolicy,
    domain: Option<&Domain>,
    ufs_evidence: Option<UfsTranslationEvidence>,
) -> Result<Authorization, Error> {
    let attached = |want: RequesterKey| -> Result<(), Error> {
        let domain = domain.ok_or(Error::NotAttached)?;
        if domain.requester() != want {
            return Err(Error::NotAttached);
        }
        if !domain.translating() {
            return Err(match domain.state() {
                DomainState::Faulted => Error::Faulted,
                _ => Error::Blocked,
            });
        }
        Ok(())
    };
    let translated = |want: RequesterKey| -> Result<Authorization, Error> {
        if policy != DmaPolicy::Translated {
            return Err(Error::PolicyDenied);
        }
        attached(want)?;
        Ok(Authorization {
            consumer,
            policy,
            untranslated_bypass_risk: false,
        })
    };
    match consumer {
        Consumer::Ufs { .. } => {
            if ufs_evidence.is_none() {
                return Err(Error::UfsPathUnproven);
            }
            translated(RequesterKey::SecureSideProven)
        }
        Consumer::PcieWifi { channel } => {
            let unit = pcie_unit(channel).ok_or(Error::ChannelMismatch)?;
            translated(RequesterKey::PcieSysMmu {
                channel,
                unit_base: unit.base,
            })
        }
        Consumer::Gpu => translated(RequesterKey::GpuMmu),
        Consumer::DeconKms => translated(RequesterKey::SysMmuGroup(GroupId::Dpu)),
        Consumer::Simplefb => {
            let DmaPolicy::PinnedCarveout { sunset } = policy else {
                return Err(Error::PolicyDenied);
            };
            if sunset.trim().is_empty() {
                return Err(Error::MissingSunset);
            }
            if tier > Tier::D1 {
                return Err(Error::ExceptionNotCovered);
            }
            Ok(Authorization {
                consumer,
                policy,
                untranslated_bypass_risk: true,
            })
        }
        Consumer::Dwc3Gadget => {
            let DmaPolicy::RestrictedPool(_) = policy else {
                return Err(Error::PolicyDenied);
            };
            // Sunset gate: D2 exit review re-approves or the grant
            // is removed; it does not silently become permanent.
            if tier > Tier::D1 {
                return Err(Error::ExceptionNotCovered);
            }
            Ok(Authorization {
                consumer,
                policy,
                untranslated_bypass_risk: true,
            })
        }
        Consumer::Dwc3Host { evidence } => {
            if evidence.is_none() {
                return Err(Error::Dwc3PathUnproven);
            }
            translated(RequesterKey::Dwc3HostProven)
        }
        Consumer::Accelerator(_) => Err(Error::PolicyDenied),
    }
}
