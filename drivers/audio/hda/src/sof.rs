// SPDX-License-Identifier: GPL-2.0-or-later
// SPDX-FileCopyrightText: NARF contributors
// Linux kernel credits: see LICENSES.md.

//! Intel DSP / SOF platform selection, compiled in both builds.
//!
//! Slice 1 of the SOF programme (#869, tracker #3758): the pure
//! decision Linux makes in `sound/hda/intel-dsp-config.c`
//! (`snd_intel_dsp_driver_probe`) plus the per-generation platform
//! facts from `sound/soc/sof/intel/pci-*.c` (IPC generation, firmware
//! and topology paths), with no DSP body behind it yet. Firmware
//! load, topology, IPC and the DMIC/SSP/SoundWire link control
//! sequence after this; until they land the probe binds legacy HDA
//! where a legacy link exists and logs the decision this module
//! reached, so a DSP machine says which platform it is and what is
//! missing instead of a bare "unsupported".
//!
//! The decision mirrors Linux, including its asymmetries:
//!
//! * class 040300 (plain HD Audio) is always legacy, whatever the
//!   NHLT says;
//! * classes 040380 (HDA + DSP) and 040100 (DSP only) consult the
//!   config table: CNL/CFL/CML/ICL/TGL take SOF only when DMICs
//!   (NHLT) or SoundWire links (ACPI `SNDW`) are present, EHL only
//!   with DMICs, SKL/KBL-LP take SST only with DMICs (the Google
//!   Chromebook DMI rows are not modelled — no DMI match input yet);
//! * a DSP-class device with no config-table row (ADL and later:
//!   Linux's table ends at TGL/EHL) is `Any` in Linux, which the
//!   SOF PCI driver claims; here that is reported as
//!   [`Driver::Sof`] with [`Reason::NoConfigRow`];
//! * `dsp_driver` (0=auto, 1=legacy, 2=SST, 3=SOF) overrides
//!   everything for Intel devices, as in Linux.
//!
//! Firmware is never committed to the tree: the paths below are
//! what a later slice requests through the firmware loader, with
//! the binaries imported at build time (`cargo narf firmware
//! import-firmware`), per the repo firmware rule.
//!
//! References: Linux `sound/hda/intel-dsp-config.c`,
//! `include/sound/intel-dsp-config.h`, `include/sound/intel-nhlt.h`,
//! `sound/soc/sof/intel/pci-{cnl,icl,tgl,mtl,lnl,ptl}.c`; no GPL
//! source was copied, the tables are the factual PCI-id / filename
//! assignments those files publish.

/// PCI class triple: plain HD Audio, no DSP (Linux: legacy).
pub const CLASS_HDA: u32 = 0x040300;
/// PCI class triple: HD Audio with a DSP beside the HDA link.
pub const CLASS_HDA_DSP: u32 = 0x040380;
/// PCI class triple: DSP only, no legacy HDA link to bind.
pub const CLASS_DSP_ONLY: u32 = 0x040100;

/// NHLT link types (`enum nhlt_link_type`, Linux
/// `include/sound/intel-nhlt.h`).
pub mod nhlt_link {
    pub const HDA: u8 = 0;
    pub const DSP: u8 = 1;
    pub const DMIC: u8 = 2;
    pub const SSP: u8 = 3;
}

/// NHLT device types (`enum nhlt_device_type`).
pub mod nhlt_device {
    pub const BT: u8 = 0;
    pub const DMIC: u8 = 1;
    pub const I2S: u8 = 4;
}

/// One NHLT endpoint, reduced to the fields selection reads. The
/// ACPI parser (`narf_acpi::NhltEndpoint`) carries the rest.
#[derive(Copy, Clone, Debug, Default, PartialEq, Eq)]
pub struct NhltEndpoint {
    pub link_type: u8,
    pub device_type: u8,
    pub direction: u8,
    pub virtual_bus_id: u8,
    /// DMIC array geometry (`NHLT_MIC_ARRAY_*`), 0 = none.
    pub dmic_geometry: u8,
    /// Vendor mic count from the specific config, 0 = unstated.
    pub dmic_mic_count: u8,
}

/// What the NHLT (and the SoundWire ACPI scan) say about the
/// DSP-owned links on this machine. `known` is false when no NHLT
/// table was parsed: Linux treats a missing NHLT as "no DMICs",
/// and so does the decision, but the log can tell the two apart.
#[derive(Copy, Clone, Debug, Default, PartialEq, Eq)]
pub struct LinkSummary {
    pub nhlt_known: bool,
    pub endpoints: u8,
    pub dmic: bool,
    /// Bitmask of SSP virtual bus ids with an NHLT endpoint
    /// (Linux `intel_nhlt_ssp_endpoint_mask` shape).
    pub ssp_mask: u32,
    /// SoundWire link mask from the ACPI `SNDW` scan
    /// ([`sdw_link_mask`]); 0 when no `SNDW` controller or no
    /// usable link property is present, which is also Linux's
    /// answer when `CONFIG_SND_SOC_SOF_INTEL_SOUNDWIRE` is off.
    pub sdw_link_mask: u32,
    /// DMIC array geometry retained from the NHLT specific
    /// config (`intel_nhlt_get_dmic_geo`, #4130 slice 1): the
    /// topology/DMIC-PCM slice reads this instead of re-parsing.
    pub dmic_geometry: u8,
    /// DMIC mic count when the vendor config states one.
    pub dmic_mic_count: u8,
}

impl LinkSummary {
    pub fn from_endpoints(endpoints: &[NhltEndpoint]) -> Self {
        let mut summary = Self {
            nhlt_known: true,
            endpoints: endpoints.len().min(u8::MAX as usize) as u8,
            ..Self::default()
        };
        for ep in endpoints {
            match ep.link_type {
                nhlt_link::DMIC => summary.dmic = true,
                nhlt_link::SSP if ep.virtual_bus_id < 32 => {
                    summary.ssp_mask |= 1u32 << ep.virtual_bus_id;
                }
                _ => {}
            }
            if ep.device_type == nhlt_device::DMIC {
                summary.dmic = true;
            }
            if ep.dmic_geometry != 0 && summary.dmic_geometry == 0 {
                summary.dmic_geometry = ep.dmic_geometry;
            }
            if ep.dmic_mic_count != 0 && summary.dmic_mic_count == 0 {
                summary.dmic_mic_count = ep.dmic_mic_count;
            }
        }
        summary
    }
}

/// Max Intel SoundWire links (`SDW_INTEL_MAX_LINKS`, Linux
/// `include/linux/soundwire/sdw_intel.h`: 4 on older platforms,
/// 5 on newer ones).
pub const SDW_MAX_LINKS: u32 = 5;

/// `_ADR` link-type field of the SoundWire controller device
/// (`SDW_LINK_TYPE`, Linux `sound/hda/core/intel-sdw-acpi.c`):
/// the `SNDW` device under `HDAS` carries `_ADR` `0x40000000`,
/// bits 31..28 naming the link type, which is how the scan
/// tells it from HDAS's other children.
pub fn is_sdw_controller_adr(adr: u64) -> bool {
    (adr >> 28) & 0xF == 4
}

/// Link mask from the `SNDW` device's `_DSD` properties (Linux
/// `sdw_intel_scan_controller`): `mipi-sdw-manager-list` is the
/// mask itself (DisCo for SoundWire 2.0); without it,
/// `mipi-sdw-master-count` N means links `0..N` exist
/// (`GENMASK(N - 1, 0)`). A count of 0 or over
/// [`SDW_MAX_LINKS`] — by popcount for the list form — is a
/// firmware error and yields no links, never a wrapped mask.
/// The per-link `mipi-sdw-link-N-subproperties` quirk gate
/// (`intel-quirk-mask` BUS_DISABLE) is not applied: those are
/// `_DSD` hierarchical data nodes, which the ACPI property
/// layer does not parse yet, so this mask is the
/// controller-advertised set selection needs; the transport
/// slice (#4130 item 4) owns the quirk gate.
pub fn sdw_link_mask(manager_list: Option<u32>, master_count: Option<u32>) -> u32 {
    if let Some(list) = manager_list {
        let count = list.count_ones();
        // A bit at or above SDW_MAX_LINKS names a link the
        // controller cannot have: firmware error, no links,
        // never a mask selection would trust downstream.
        if count == 0 || count > SDW_MAX_LINKS || list >> SDW_MAX_LINKS != 0 {
            return 0;
        }
        return list;
    }
    match master_count {
        Some(count) if (1..=SDW_MAX_LINKS).contains(&count) => (1u32 << count) - 1,
        _ => 0,
    }
}

/// IPC generation a platform's firmware speaks. TGL/ADL/RPL
/// support both (Linux `ipc_supported_mask`), defaulting to IPC3;
/// MTL and later are IPC4-only; CNL..ICL/JSL/EHL are IPC3-only.
#[derive(Copy, Clone, Debug, PartialEq, Eq)]
pub enum Ipc {
    Ipc3,
    Ipc3Or4,
    Ipc4,
}

impl Ipc {
    pub fn label(self) -> &'static str {
        match self {
            Ipc::Ipc3 => "IPC3",
            Ipc::Ipc3Or4 => "IPC3/IPC4",
            Ipc::Ipc4 => "IPC4",
        }
    }
}

/// The config-table policy for a generation (Linux `FLAG_*` in
/// `intel-dsp-config.c`, plus the no-row generations).
#[derive(Copy, Clone, Debug, PartialEq, Eq)]
pub enum Policy {
    /// `FLAG_SST | FLAG_SST_ONLY_IF_DMIC` (SKL/KBL-LP).
    SstOnlyIfDmic,
    /// `FLAG_SOF | FLAG_SOF_ONLY_IF_DMIC_OR_SOUNDWIRE`
    /// (CNL/CFL/CML/ICL/TGL).
    SofOnlyIfDmicOrSdw,
    /// `FLAG_SOF | FLAG_SOF_ONLY_IF_DMIC` (EHL).
    SofOnlyIfDmic,
    /// No config-table row: Linux returns `SND_INTEL_DSP_DRIVER_ANY`
    /// and the SOF PCI driver claims the function (ADL+).
    SofAny,
}

/// One Intel DSP generation: the PCI ids Linux's SOF driver
/// matches, its IPC generation, and where its firmware and
/// topologies live in the firmware tree.
#[derive(Copy, Clone, Debug)]
pub struct Platform {
    pub name: &'static str,
    pub devices: &'static [u16],
    pub ipc: Ipc,
    pub policy: Policy,
    /// Default IPC3 firmware path, when the generation has one.
    pub fw_ipc3: Option<&'static str>,
    /// Default IPC4 firmware path, when verified against Linux's
    /// `default_fw_path`/`default_fw_filename` for the platform.
    pub fw_ipc4: Option<&'static str>,
    /// Topology directory for the default IPC generation.
    pub tplg_dir: &'static str,
}

/// The generations NARF's HDA match table can present, plus the
/// SOF-only ids Linux matches that NARF does not bind yet (EHL,
/// ADL-M/N, RPL): selection must still name them correctly when
/// the match table grows. Firmware filenames are Linux's
/// `default_fw_filename` values; paths are its `default_fw_path`
/// (`intel/sof` for IPC3, `intel/sof-ipc4/<plat>` for IPC4).
pub const PLATFORMS: &[Platform] = &[
    Platform {
        name: "skl",
        devices: &[0x9d70],
        ipc: Ipc::Ipc3,
        policy: Policy::SstOnlyIfDmic,
        fw_ipc3: Some("intel/sof/sof-skl.ri"),
        fw_ipc4: None,
        tplg_dir: "intel/sof-tplg",
    },
    Platform {
        name: "kbl",
        devices: &[0x9d71],
        ipc: Ipc::Ipc3,
        policy: Policy::SstOnlyIfDmic,
        fw_ipc3: Some("intel/sof/sof-kbl.ri"),
        fw_ipc4: None,
        tplg_dir: "intel/sof-tplg",
    },
    Platform {
        name: "cnl",
        devices: &[0x9dc8],
        ipc: Ipc::Ipc3,
        policy: Policy::SofOnlyIfDmicOrSdw,
        fw_ipc3: Some("intel/sof/sof-cnl.ri"),
        fw_ipc4: None,
        tplg_dir: "intel/sof-tplg",
    },
    Platform {
        name: "cfl",
        devices: &[0xa348],
        ipc: Ipc::Ipc3,
        policy: Policy::SofOnlyIfDmicOrSdw,
        fw_ipc3: Some("intel/sof/sof-cfl.ri"),
        fw_ipc4: None,
        tplg_dir: "intel/sof-tplg",
    },
    Platform {
        name: "cml",
        devices: &[0x02c8, 0x06c8],
        ipc: Ipc::Ipc3,
        policy: Policy::SofOnlyIfDmicOrSdw,
        fw_ipc3: Some("intel/sof/sof-cml.ri"),
        fw_ipc4: None,
        tplg_dir: "intel/sof-tplg",
    },
    Platform {
        name: "icl",
        devices: &[0x34c8],
        ipc: Ipc::Ipc3,
        policy: Policy::SofOnlyIfDmicOrSdw,
        fw_ipc3: Some("intel/sof/sof-icl.ri"),
        fw_ipc4: None,
        tplg_dir: "intel/sof-tplg",
    },
    Platform {
        name: "jsl",
        devices: &[0x4dc8],
        ipc: Ipc::Ipc3,
        // JSL has no config-table row in Linux (only EHL, its
        // sibling, does), so a DSP-class JSL is ANY/SOF-claimed.
        policy: Policy::SofAny,
        fw_ipc3: Some("intel/sof/sof-jsl.ri"),
        fw_ipc4: None,
        tplg_dir: "intel/sof-tplg",
    },
    Platform {
        name: "ehl",
        devices: &[0x4b55, 0x4b58],
        ipc: Ipc::Ipc3,
        policy: Policy::SofOnlyIfDmic,
        fw_ipc3: Some("intel/sof/sof-ehl.ri"),
        fw_ipc4: None,
        tplg_dir: "intel/sof-tplg",
    },
    Platform {
        name: "tgl",
        devices: &[0xa0c8, 0xa0c9, 0x43c8],
        ipc: Ipc::Ipc3Or4,
        policy: Policy::SofOnlyIfDmicOrSdw,
        fw_ipc3: Some("intel/sof/sof-tgl.ri"),
        fw_ipc4: Some("intel/sof-ipc4/tgl/sof-tgl.ri"),
        tplg_dir: "intel/sof-tplg",
    },
    Platform {
        name: "adl",
        devices: &[0x51c8, 0x51c9, 0x51cc, 0x51cd, 0x54c8],
        ipc: Ipc::Ipc3Or4,
        policy: Policy::SofAny,
        fw_ipc3: Some("intel/sof/sof-adl.ri"),
        fw_ipc4: Some("intel/sof-ipc4/adl/sof-adl.ri"),
        tplg_dir: "intel/sof-tplg",
    },
    Platform {
        name: "adl-s",
        devices: &[0x7ad0],
        ipc: Ipc::Ipc3Or4,
        policy: Policy::SofAny,
        fw_ipc3: Some("intel/sof/sof-adl-s.ri"),
        fw_ipc4: Some("intel/sof-ipc4/adl/sof-adl-s.ri"),
        tplg_dir: "intel/sof-tplg",
    },
    Platform {
        name: "rpl",
        devices: &[0x51ca, 0x51cb],
        ipc: Ipc::Ipc3Or4,
        policy: Policy::SofAny,
        fw_ipc3: Some("intel/sof/sof-rpl.ri"),
        fw_ipc4: Some("intel/sof-ipc4/rpl/sof-rpl.ri"),
        tplg_dir: "intel/sof-tplg",
    },
    Platform {
        name: "rpl-s",
        devices: &[0x7a50],
        ipc: Ipc::Ipc3Or4,
        policy: Policy::SofAny,
        fw_ipc3: Some("intel/sof/sof-rpl-s.ri"),
        fw_ipc4: Some("intel/sof-ipc4/rpl/sof-rpl-s.ri"),
        tplg_dir: "intel/sof-tplg",
    },
    Platform {
        name: "mtl",
        devices: &[0x7e28],
        ipc: Ipc::Ipc4,
        policy: Policy::SofAny,
        fw_ipc3: None,
        fw_ipc4: Some("intel/sof-ipc4/mtl/sof-mtl.ri"),
        tplg_dir: "intel/sof-ipc4-tplg",
    },
    Platform {
        name: "arl",
        devices: &[0x7728],
        ipc: Ipc::Ipc4,
        policy: Policy::SofAny,
        fw_ipc3: None,
        fw_ipc4: Some("intel/sof-ipc4/arl/sof-arl.ri"),
        tplg_dir: "intel/sof-ipc4-tplg",
    },
    Platform {
        name: "arl-s",
        devices: &[0x7f50],
        ipc: Ipc::Ipc4,
        policy: Policy::SofAny,
        fw_ipc3: None,
        // Linux's arl-s default_fw_path is intel/sof-ipc4/arl-s;
        // the filename was not verified against the source in
        // this slice, so none is claimed.
        fw_ipc4: None,
        tplg_dir: "intel/sof-ipc4-tplg",
    },
    Platform {
        name: "lnl",
        devices: &[0xa828],
        ipc: Ipc::Ipc4,
        policy: Policy::SofAny,
        fw_ipc3: None,
        fw_ipc4: Some("intel/sof-ipc4/lnl/sof-lnl.ri"),
        tplg_dir: "intel/sof-ipc4-tplg",
    },
    Platform {
        name: "ptl",
        devices: &[0xe328, 0xe428],
        ipc: Ipc::Ipc4,
        policy: Policy::SofAny,
        fw_ipc3: None,
        fw_ipc4: Some("intel/sof-ipc4/ptl/sof-ptl.ri"),
        tplg_dir: "intel/sof-ipc4-tplg",
    },
];

/// The SOF platform for an Intel PCI device id, if Linux's SOF
/// driver matches it.
pub fn platform(device: u16) -> Option<&'static Platform> {
    PLATFORMS.iter().find(|p| p.devices.contains(&device))
}

impl Platform {
    /// The firmware path for the platform's default IPC
    /// generation (IPC3 where both are supported, as Linux
    /// defaults), if one is verified.
    pub fn default_fw(&self) -> Option<&'static str> {
        match self.ipc {
            Ipc::Ipc4 => self.fw_ipc4,
            Ipc::Ipc3 | Ipc::Ipc3Or4 => self.fw_ipc3,
        }
    }
}

/// Which driver Linux would hand the function to
/// (`enum snd_intel_dsp_driver`).
#[derive(Copy, Clone, Debug, PartialEq, Eq)]
pub enum Driver {
    /// `SND_INTEL_DSP_DRIVER_ANY`: no DSP opinion (non-Intel, or
    /// a DSP-class device Linux's table does not know and no SOF
    /// platform matches either).
    Any,
    Legacy,
    Sst,
    Sof,
}

impl Driver {
    pub fn label(self) -> &'static str {
        match self {
            Driver::Any => "any",
            Driver::Legacy => "legacy HDA",
            Driver::Sst => "SST",
            Driver::Sof => "SOF",
        }
    }
}

/// Why the decision came out as it did, for the probe log.
#[derive(Copy, Clone, Debug, PartialEq, Eq)]
pub enum Reason {
    NonIntel,
    Forced,
    PlainHdaClass,
    UnknownClass,
    DmicPresent,
    SoundWirePresent,
    DmiChromebook,
    NoDspLinks,
    NoConfigRow,
    UnknownDevice,
}

impl Reason {
    pub fn label(self) -> &'static str {
        match self {
            Reason::NonIntel => "non-Intel function",
            Reason::Forced => "dsp_driver override",
            Reason::PlainHdaClass => "class 040300, no DSP",
            Reason::UnknownClass => "unknown class, Linux selects legacy",
            Reason::DmicPresent => "DMICs in NHLT",
            Reason::SoundWirePresent => "SoundWire links in ACPI",
            Reason::DmiChromebook => "Google Chromebook DMI row",
            Reason::NoDspLinks => "no DMIC/SoundWire links",
            Reason::NoConfigRow => "no intel-dsp-config row, SOF claims it",
            Reason::UnknownDevice => "no SOF platform for this device id",
        }
    }
}

/// The selection result: driver, reason, and the platform when
/// one matches (reported even for legacy decisions, so the log
/// names the generation).
#[derive(Copy, Clone, Debug)]
pub struct Decision {
    pub driver: Driver,
    pub reason: Reason,
    pub platform: Option<&'static Platform>,
}

/// Parse a `dsp_driver` override value (Linux module parameter:
/// 0=auto, 1=legacy, 2=SST, 3=SOF). Out-of-range is auto, as in
/// Linux (`dsp_driver > 0 && dsp_driver <= LAST`).
pub fn parse_dsp_driver(value: i32) -> Option<Driver> {
    match value {
        1 => Some(Driver::Legacy),
        2 => Some(Driver::Sst),
        3 => Some(Driver::Sof),
        _ => None,
    }
}

/// `snd_intel_dsp_driver_probe`, reduced to its inputs: vendor,
/// device, class triple, the `dsp_driver` override, and the
/// NHLT/SoundWire link summary. DMI rows (Chromebooks, two Dell
/// SKUs) are not modelled yet; they only force SOF/SST on
/// machines whose NHLT/Coreboot shape hides the links, and land
/// with a DMI input.
pub fn decide(
    vendor: u16,
    device: u16,
    class: u32,
    dsp_driver: Option<Driver>,
    links: LinkSummary,
) -> Decision {
    decide_with_dmi(vendor, device, class, dsp_driver, links, false)
}

/// [`decide`] with the DMI input Linux's table consults. The
/// Google Chromebook rows force SST on SKL/KBL-LP and SOF on the
/// CNL..TGL/EHL generations even when Coreboot exposes no NHLT
/// DMIC/SoundWire links; `google_chromebook` is the
/// `DMI_SYS_VENDOR = "Google"` match reduced to a fact by the
/// caller, which owns SMBIOS access.
pub fn decide_with_dmi(
    vendor: u16,
    device: u16,
    class: u32,
    dsp_driver: Option<Driver>,
    links: LinkSummary,
    google_chromebook: bool,
) -> Decision {
    let platform = if vendor == 0x8086 {
        platform(device)
    } else {
        None
    };
    let decision = |driver, reason| Decision {
        driver,
        reason,
        platform,
    };
    if vendor != 0x8086 {
        return decision(Driver::Any, Reason::NonIntel);
    }
    if let Some(forced) = dsp_driver {
        return decision(forced, Reason::Forced);
    }
    if class == CLASS_HDA {
        return decision(Driver::Legacy, Reason::PlainHdaClass);
    }
    if class != CLASS_DSP_ONLY && class != CLASS_HDA_DSP {
        return decision(Driver::Legacy, Reason::UnknownClass);
    }
    let Some(platform) = platform else {
        return decision(Driver::Any, Reason::UnknownDevice);
    };
    match platform.policy {
        Policy::SstOnlyIfDmic => {
            if google_chromebook {
                decision(Driver::Sst, Reason::DmiChromebook)
            } else if links.dmic {
                decision(Driver::Sst, Reason::DmicPresent)
            } else {
                decision(Driver::Legacy, Reason::NoDspLinks)
            }
        }
        Policy::SofOnlyIfDmic => {
            if google_chromebook {
                decision(Driver::Sof, Reason::DmiChromebook)
            } else if links.dmic {
                decision(Driver::Sof, Reason::DmicPresent)
            } else {
                decision(Driver::Legacy, Reason::NoDspLinks)
            }
        }
        Policy::SofOnlyIfDmicOrSdw => {
            if google_chromebook {
                decision(Driver::Sof, Reason::DmiChromebook)
            } else if links.sdw_link_mask != 0 {
                decision(Driver::Sof, Reason::SoundWirePresent)
            } else if links.dmic {
                decision(Driver::Sof, Reason::DmicPresent)
            } else {
                decision(Driver::Legacy, Reason::NoDspLinks)
            }
        }
        Policy::SofAny => decision(Driver::Sof, Reason::NoConfigRow),
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    fn links(dmic: bool, sdw: u32) -> LinkSummary {
        LinkSummary {
            nhlt_known: true,
            endpoints: 0,
            dmic,
            ssp_mask: 0,
            sdw_link_mask: sdw,
        }
    }

    #[test]
    fn plain_hda_class_is_always_legacy() {
        let d = decide(0x8086, 0x51c8, CLASS_HDA, None, links(true, 1));
        assert_eq!(d.driver, Driver::Legacy);
        assert_eq!(d.reason, Reason::PlainHdaClass);
        assert_eq!(d.platform.map(|p| p.name), Some("adl"));
    }

    #[test]
    fn adl_dsp_class_is_sof_claimed() {
        // Daniel's Alder Lake box class of machine: 51c8 with a
        // DSP has no intel-dsp-config row, Linux returns ANY and
        // the SOF driver claims it.
        for class in [CLASS_HDA_DSP, CLASS_DSP_ONLY] {
            let d = decide(0x8086, 0x51c8, class, None, links(false, 0));
            assert_eq!(d.driver, Driver::Sof);
            assert_eq!(d.reason, Reason::NoConfigRow);
            assert_eq!(
                d.platform.and_then(|p| p.default_fw()),
                Some("intel/sof/sof-adl.ri")
            );
        }
    }

    #[test]
    fn tgl_needs_dmic_or_soundwire() {
        let none = decide(0x8086, 0xa0c8, CLASS_HDA_DSP, None, links(false, 0));
        assert_eq!(none.driver, Driver::Legacy);
        let dmic = decide(0x8086, 0xa0c8, CLASS_HDA_DSP, None, links(true, 0));
        assert_eq!(dmic.driver, Driver::Sof);
        assert_eq!(dmic.reason, Reason::DmicPresent);
        let sdw = decide(0x8086, 0x43c8, CLASS_HDA_DSP, None, links(false, 0b101));
        assert_eq!(sdw.driver, Driver::Sof);
        assert_eq!(sdw.reason, Reason::SoundWirePresent);
        assert_eq!(sdw.platform.map(|p| p.name), Some("tgl"));
    }

    #[test]
    fn skl_lp_is_sst_only_with_dmic() {
        let d = decide(0x8086, 0x9d70, CLASS_DSP_ONLY, None, links(true, 0));
        assert_eq!(d.driver, Driver::Sst);
        let d = decide(0x8086, 0x9d70, CLASS_HDA_DSP, None, links(false, 0));
        assert_eq!(d.driver, Driver::Legacy);
    }

    #[test]
    fn override_and_non_intel_and_unknown() {
        let d = decide(
            0x8086,
            0x51c8,
            CLASS_HDA_DSP,
            parse_dsp_driver(1),
            links(true, 1),
        );
        assert_eq!(d.driver, Driver::Legacy);
        assert_eq!(d.reason, Reason::Forced);
        assert_eq!(parse_dsp_driver(0), None);
        assert_eq!(parse_dsp_driver(4), None);
        assert_eq!(parse_dsp_driver(-1), None);
        let d = decide(0x1022, 0x15e3, CLASS_HDA_DSP, None, links(true, 0));
        assert_eq!(d.driver, Driver::Any);
        let d = decide(0x8086, 0x293e, CLASS_HDA_DSP, None, links(true, 0));
        assert_eq!(d.driver, Driver::Any);
        assert_eq!(d.reason, Reason::UnknownDevice);
        let d = decide(0x8086, 0x51c8, 0x040180, None, links(true, 0));
        assert_eq!(d.driver, Driver::Legacy);
        assert_eq!(d.reason, Reason::UnknownClass);
    }

    #[test]
    fn google_chromebook_dmi_forces_dsp_stack_without_nhlt() {
        let skl = decide_with_dmi(0x8086, 0x9d70, CLASS_DSP_ONLY, None, links(false, 0), true);
        assert_eq!(skl.driver, Driver::Sst);
        assert_eq!(skl.reason, Reason::DmiChromebook);
        let tgl = decide_with_dmi(0x8086, 0xa0c8, CLASS_HDA_DSP, None, links(false, 0), true);
        assert_eq!(tgl.driver, Driver::Sof);
        assert_eq!(tgl.reason, Reason::DmiChromebook);
        // Forced legacy still wins over the DMI row, as in Linux.
        let forced = decide_with_dmi(
            0x8086,
            0xa0c8,
            CLASS_HDA_DSP,
            parse_dsp_driver(1),
            links(false, 0),
            true,
        );
        assert_eq!(forced.driver, Driver::Legacy);
    }

    #[test]
    fn mtl_and_later_are_ipc4() {
        for (device, fw) in [
            (0x7e28, "intel/sof-ipc4/mtl/sof-mtl.ri"),
            (0xa828, "intel/sof-ipc4/lnl/sof-lnl.ri"),
            (0xe328, "intel/sof-ipc4/ptl/sof-ptl.ri"),
        ] {
            let p = platform(device).expect("platform");
            assert_eq!(p.ipc, Ipc::Ipc4);
            assert_eq!(p.default_fw(), Some(fw));
            assert_eq!(p.tplg_dir, "intel/sof-ipc4-tplg");
        }
    }

    #[test]
    fn nhlt_summary_reads_dmic_and_ssp() {
        let eps = [
            NhltEndpoint {
                link_type: nhlt_link::DMIC,
                device_type: nhlt_device::DMIC,
                direction: 1,
                virtual_bus_id: 0,
            },
            NhltEndpoint {
                link_type: nhlt_link::SSP,
                device_type: nhlt_device::I2S,
                direction: 0,
                virtual_bus_id: 2,
            },
            NhltEndpoint {
                link_type: nhlt_link::HDA,
                device_type: 0,
                direction: 0,
                virtual_bus_id: 0,
            },
        ];
        let s = LinkSummary::from_endpoints(&eps);
        assert!(s.nhlt_known && s.dmic && s.endpoints == 3);
        assert_eq!(s.ssp_mask, 0b100);
        let empty = LinkSummary::from_endpoints(&[]);
        assert!(empty.nhlt_known && !empty.dmic && empty.ssp_mask == 0);
    }

    #[test]
    fn sdw_mask_from_acpi_properties() {
        // Manager-list is the mask; master-count is GENMASK.
        assert_eq!(sdw_link_mask(Some(0b101), Some(4)), 0b101);
        assert_eq!(sdw_link_mask(None, Some(1)), 0b1);
        assert_eq!(sdw_link_mask(None, Some(4)), 0b1111);
        assert_eq!(sdw_link_mask(None, Some(5)), 0b11111);
        // Firmware errors yield no links, never a wrapped mask.
        assert_eq!(sdw_link_mask(Some(0), None), 0);
        assert_eq!(sdw_link_mask(Some(0b111111), None), 0);
        assert_eq!(sdw_link_mask(Some(1 << 5), None), 0);
        assert_eq!(sdw_link_mask(Some(0b1_0001), None), 0);
        assert_eq!(sdw_link_mask(None, Some(0)), 0);
        assert_eq!(sdw_link_mask(None, Some(6)), 0);
        assert_eq!(sdw_link_mask(None, None), 0);
        assert!(is_sdw_controller_adr(0x4000_0000));
        assert!(!is_sdw_controller_adr(0x0000_0000));
        assert!(!is_sdw_controller_adr(0x3000_0000));
    }

    #[test]
    fn platform_devices_are_unique() {
        for (i, a) in PLATFORMS.iter().enumerate() {
            for b in &PLATFORMS[i + 1..] {
                for d in a.devices {
                    assert!(!b.devices.contains(d), "{:#06x} in two platforms", d);
                }
            }
        }
    }
}
