// SPDX-License-Identifier: GPL-2.0-or-later
// SPDX-FileCopyrightText: NARF contributors
// Linux kernel credits: see LICENSES.md.

//! HDA controller PCI ids.
//!
//! Compiled in both the built-in and the module build, so the `.ko`'s
//! registration-only probe and the real driver match exactly the same
//! devices. Pure data: no kernel crates.

// ── PCI device ids ─────────────────────────────────────────────────

/// AMD platform (FCH / SoC) HD-Audio controllers: the board's analog codec.
pub const HDA_AMD_VENDOR: u16 = 0x1022;
/// The Family 17h/19h HD-Audio controller. Linux lists it as "AMD Raven",
/// the first part it shipped on, but the same function carries the analog
/// codec on Renoir, Cezanne, Rembrandt and Phoenix APUs and on the Ryzen 7000
/// (Raphael / Granite Ridge, AM5) desktop, such as a Ryzen 5 7600X board.
pub const HDA_AMD_ZEN_DEVICE: u16 = 0x15e3;
/// Linux "AMD, X370 & co": the Zen 1/Zen+ desktop chipset's HD-Audio.
pub const HDA_AMD_X370_DEVICE: u16 = 0x1457;
/// Linux "AMD, X570 & co": the Zen 2/Zen 3 desktop HD-Audio.
pub const HDA_AMD_X570_DEVICE: u16 = 0x1487;

/// Whether `vendor:device` is one Linux binds with `AZX_DCAPS_PRESET_AMD_SB`
/// (sound/hda/controllers/intel.c): ATI snoop (PCI 0x42), no TCSEL, the
/// FIFO position fix (LPIB, 32-frame delay) and, in particular
/// `AZX_DCAPS_RETRY_PROBE`: Linux retries the codec probe every second, up
/// to 60 times, because "a few recent AMD systems show the codec
/// configuration errors at the early boot, while loading the driver at a
/// later stage works magically" (commit c0f1886de7e1).
pub const fn amd_sb_preset(vendor: u16, device: u16) -> bool {
    vendor == HDA_AMD_VENDOR
        && matches!(
            device,
            HDA_AMD_X370_DEVICE | HDA_AMD_X570_DEVICE | HDA_AMD_ZEN_DEVICE
        )
}

/// The ATI HDMI no-snoop functions whose Linux `azx_ids[]` entry adds
/// `AZX_DCAPS_PM_RUNTIME` to `AZX_DCAPS_PRESET_ATI_HDMI_NS`.
const ATI_HDMI_NS_RUNTIME_PM: &[u16] = &[
    0x0002, 0xaac0, 0xaac8, 0xaad8, 0xaae0, 0xaae8, 0xaaf0, 0xaaf8, 0xab00, 0xab08, 0xab10, 0xab18,
    0xab20, 0xab28, 0xab30, 0xab38, 0xab40,
];

/// Whether Linux runtime-suspends the controller (`azx_has_pm_runtime`:
/// `AZX_DCAPS_PM_RUNTIME` in its `azx_ids[]` entry), so that
/// `azx_runtime_idle` lets it power down once its codecs have. The AMD SB
/// preset has it, as do the ATI HDMI functions listed above and every Intel
/// PCH from Skylake on; the ICH parts, the other ATI HDMI functions and the
/// ATI/AMD class match (1002:1640, 1002:1637) do not, and there only the
/// codecs suspend.
pub fn runtime_pm(vendor: u16, device: u16) -> bool {
    match vendor {
        HDA_AMD_VENDOR => amd_sb_preset(vendor, device),
        HDA_AMD_RADEON_VENDOR => ATI_HDMI_NS_RUNTIME_PM.contains(&device),
        // Only a named Skylake-or-later PCH runtime-suspends. An Intel
        // function bound by the generic class fallback below is
        // Linux's `AZX_DRIVER_ICH` generic entry, which has no
        // `AZX_DCAPS_PM_RUNTIME` — and it may be a pre-Skylake part
        // (e.g. 5-series 3b56) Linux binds only through that entry.
        HDA_INTEL_ICH9_VENDOR => {
            HDA_PCI_IDS
                .iter()
                .any(|&(_, v, d)| v == HDA_INTEL_ICH9_VENDOR && d == device)
                && !matches!(
                    device,
                    HDA_INTEL_ICH6_DEVICE
                | HDA_INTEL_ICH7_DEVICE
                | HDA_INTEL_ICH8_DEVICE
                | HDA_INTEL_ICH9_DEVICE
                | HDA_INTEL_ICH9_DEVICE_B
                | HDA_INTEL_ICH10_DEVICE
                | HDA_INTEL_ICH10_DEVICE_B
                // Pre-Skylake PCH: Linux gives these AZX_DCAPS_INTEL_PCH
                // (or _NOPM for CPT/PPT/BayTrail), never
                // AZX_DCAPS_PM_RUNTIME, so only their codecs suspend.
                // PM_RUNTIME starts at Skylake
                // (AZX_DCAPS_INTEL_SKYLAKE).
                | HDA_INTEL_PPT_DEVICE
                | HDA_INTEL_BAYTRAIL_DEVICE
                | HDA_INTEL_CPT_DEVICE
                | HDA_INTEL_LPT_DEVICE
                | HDA_INTEL_9_SERIES_DEVICE
                | HDA_INTEL_LPT_LP_DEVICE
                | HDA_INTEL_LPT_LP_DEVICE_B
                | HDA_INTEL_WPT_LP_DEVICE
                )
        }
        _ => false,
    }
}

/// The card's short name (Linux `card->shortname`): `driver_short_names[]`
/// for the driver type `azx_ids[]` gives the controller. The ATI HDMI NS
/// functions are `AZX_DRIVER_ATIHDMI_NS`; the AMD platform controllers and
/// the ATI/AMD class match (1002:1640 among them) are `AZX_DRIVER_GENERIC`;
/// the ICH parts are `AZX_DRIVER_ICH` and every later Intel PCH is
/// `AZX_DRIVER_PCH` / `AZX_DRIVER_SKL` ("HDA Intel PCH" for both). An
/// Intel function bound only by the generic class fallback is the
/// generic `AZX_DRIVER_ICH` entry ("HDA Intel"), and an NVIDIA
/// function is `AZX_DRIVER_NVIDIA` ("HDA NVidia").
pub fn card_short_name(vendor: u16, device: u16) -> &'static str {
    if vendor == HDA_AMD_RADEON_VENDOR && HDA_ATI_HDMI_NS_DEVICES.contains(&device) {
        "HDA ATI HDMI"
    } else if vendor == HDA_NVIDIA_VENDOR {
        "HDA NVidia"
    } else if vendor == HDA_INTEL_ICH9_VENDOR {
        match device {
            HDA_INTEL_ICH6_DEVICE
            | HDA_INTEL_ICH7_DEVICE
            | HDA_INTEL_ICH8_DEVICE
            | HDA_INTEL_ICH9_DEVICE
            | HDA_INTEL_ICH9_DEVICE_B
            | HDA_INTEL_ICH10_DEVICE
            | HDA_INTEL_ICH10_DEVICE_B => "HDA Intel",
            _ if HDA_PCI_IDS
                .iter()
                .any(|&(_, v, d)| v == HDA_INTEL_ICH9_VENDOR && d == device) =>
            {
                "HDA Intel PCH"
            }
            _ => "HDA Intel",
        }
    } else {
        "HD-Audio Generic"
    }
}

/// The card id Linux `snd_card_register` derives when the driver sets none:
/// the short name's last word (`retrieve_id_from_card_name`), so "HDMI",
/// "Generic", "Intel" or "PCH". The sound registry makes it unique.
pub fn card_id(short_name: &'static str) -> &'static str {
    short_name.rsplit(' ').next().unwrap_or(short_name)
}

/// AMD Radeon HD Audio Controller — found on integrated Radeon GPUs.
pub const HDA_AMD_RADEON_VENDOR: u16 = 0x1002;
pub const HDA_AMD_RADEON_DEVICE: u16 = 0x1640;

/// Intel ICH6 HD Audio.
pub const HDA_INTEL_ICH6_VENDOR: u16 = 0x8086;
pub const HDA_INTEL_ICH6_DEVICE: u16 = 0x2668;

/// Intel ICH7 HD Audio.
pub const HDA_INTEL_ICH7_VENDOR: u16 = 0x8086;
pub const HDA_INTEL_ICH7_DEVICE: u16 = 0x27D8;

/// Intel ICH9 HD Audio (QEMU default).
pub const HDA_INTEL_ICH9_VENDOR: u16 = 0x8086;
pub const HDA_INTEL_ICH9_DEVICE: u16 = 0x293E;

/// Intel ICH8 HD Audio (Linux `azx_ids[]` "ICH8",
/// `AZX_DRIVER_ICH | AZX_DCAPS_INTEL_ICH`).
pub const HDA_INTEL_ICH8_DEVICE: u16 = 0x284B;
/// Intel ICH9 HD Audio — variant (Linux `azx_ids[]` "ICH9").
pub const HDA_INTEL_ICH9_DEVICE_B: u16 = 0x293F;
/// Intel ICH10 HD Audio (Linux `azx_ids[]` "ICH10",
/// `AZX_DRIVER_ICH | AZX_DCAPS_INTEL_ICH`).
pub const HDA_INTEL_ICH10_DEVICE: u16 = 0x3A3E;
/// Intel ICH10 HD Audio — variant (Linux `azx_ids[]` "ICH10").
pub const HDA_INTEL_ICH10_DEVICE_B: u16 = 0x3A6E;

// ── Intel PCH HDA controller PCI device ids ───────────────────────
//
// Every Intel PCH HDA controller speaks the standard Intel HDA
// programming model (same BAR0 layout, CORB/RIRB, stream descriptors,
// codec verbs) — only the PCI ID changes. The IDs below cover the
// modern PCH era (Skylake → Meteor Lake). All share the Intel vendor
// ID 0x8086 and the same `probe` entry as the legacy ICH path.
//
// Reference: Linux `sound/pci/hda/hda_intel.c` `azx_ids[]` and
// `pci.ids`. We deliberately keep each ID in its own named constant
// so it is grep-able and the registration site is a flat enumeration.

/// Panther Point HD Audio (Linux `azx_ids[]` "Panther Point",
/// `AZX_DRIVER_PCH | AZX_DCAPS_INTEL_PCH_NOPM`).
pub const HDA_INTEL_PPT_DEVICE: u16 = 0x1E20;
/// BayTrail HD Audio (Linux `azx_ids[]` 0x0f04,
/// `AZX_DRIVER_PCH | AZX_DCAPS_INTEL_PCH_NOPM`).
pub const HDA_INTEL_BAYTRAIL_DEVICE: u16 = 0x0F04;
/// Cougar Point HD Audio (`PCI_DEVICE_ID_INTEL_HDA_CPT`, Linux
/// `azx_ids[]` "CPT", `AZX_DRIVER_PCH | AZX_DCAPS_INTEL_PCH_NOPM`).
pub const HDA_INTEL_CPT_DEVICE: u16 = 0x1C20;
/// Lynx Point HD Audio (`HDA_LPT`, `AZX_DCAPS_INTEL_PCH`).
pub const HDA_INTEL_LPT_DEVICE: u16 = 0x8C20;
/// 9 Series HD Audio (`HDA_9_SERIES`, `AZX_DCAPS_INTEL_PCH`).
pub const HDA_INTEL_9_SERIES_DEVICE: u16 = 0x8CA0;
/// Lynx Point-LP HD Audio (`HDA_LPT_LP_0`, `AZX_DCAPS_INTEL_PCH`).
pub const HDA_INTEL_LPT_LP_DEVICE: u16 = 0x9C20;
/// Lynx Point-LP HD Audio — variant.
pub const HDA_INTEL_LPT_LP_DEVICE_B: u16 = 0x9C21;
/// Wildcat Point-LP HD Audio (`HDA_WPT_LP`, `AZX_DCAPS_INTEL_PCH`).
pub const HDA_INTEL_WPT_LP_DEVICE: u16 = 0x9CA0;

/// Sunrise Point HD Audio (Skylake PCH, `PCI_DEVICE_ID_INTEL_HDA_SKL`).
pub const HDA_INTEL_SUNRISE_POINT_DEVICE: u16 = 0xA170;
/// Sunrise Point-LP HD Audio (Skylake / Kaby Lake PCH-LP).
pub const HDA_INTEL_SUNRISE_POINT_LP_DEVICE: u16 = 0x9D70;
/// Sunrise Point-LP HD Audio — variant.
pub const HDA_INTEL_SUNRISE_POINT_LP_DEVICE_B: u16 = 0x9D71;

/// Cannon Lake PCH HD Audio.
pub const HDA_INTEL_CANNON_LAKE_DEVICE: u16 = 0xA348;

/// Cannon Lake-LP HD Audio (`PCI_DEVICE_ID_INTEL_HDA_CNL_LP`).
pub const HDA_INTEL_CANNON_LAKE_LP_DEVICE: u16 = 0x9DC8;

/// Comet Lake-LP HD Audio (`PCI_DEVICE_ID_INTEL_HDA_CML_LP`). On
/// DSP-configured machines firmware presents this function with class
/// 040380 and Linux `intel-dsp-config` may hand it to SOF; the legacy
/// HDA link is the same controller either way.
pub const HDA_INTEL_COMET_LAKE_LP_DEVICE: u16 = 0x02C8;
/// Comet Lake-H HD Audio (`PCI_DEVICE_ID_INTEL_HDA_CML_H`).
pub const HDA_INTEL_COMET_LAKE_H_DEVICE: u16 = 0x06C8;
/// Comet Lake-S HD Audio (`PCI_DEVICE_ID_INTEL_HDA_CML_S`).
pub const HDA_INTEL_COMET_LAKE_S_DEVICE: u16 = 0xA3F0;

/// Ice Lake-LP HD Audio (`PCI_DEVICE_ID_INTEL_HDA_ICL_LP`).
pub const HDA_INTEL_ICE_LAKE_LP_DEVICE: u16 = 0x34C8;
/// Jasper Lake HD Audio (`PCI_DEVICE_ID_INTEL_HDA_JSL`).
pub const HDA_INTEL_JASPER_LAKE_DEVICE: u16 = 0x4DC8;

/// Kabylake HD Audio (`PCI_DEVICE_ID_INTEL_HDA_KBL`). The
/// constant name predates the correction; the id is KBL, not
/// Comet Lake (CML is 02c8/06c8/a3f0 above).
pub const HDA_INTEL_COMET_LAKE_DEVICE: u16 = 0xA171;
/// Tiger Lake-H HD Audio (`PCI_DEVICE_ID_INTEL_HDA_TGL_H`), a
/// SOF platform (`crate::sof`), not Comet Lake.
pub const HDA_INTEL_COMET_LAKE_DEVICE_B: u16 = 0x43C8;

/// Tiger Lake PCH-LP HD Audio — variant A.
pub const HDA_INTEL_TIGER_LAKE_LP_DEVICE: u16 = 0xA0C8;
/// Tiger Lake PCH-LP HD Audio — variant B.
pub const HDA_INTEL_TIGER_LAKE_LP_DEVICE_B: u16 = 0xA0C9;

/// Alder Lake-P / Alder Lake-S HD Audio — variant A.
pub const HDA_INTEL_ALDER_LAKE_DEVICE: u16 = 0x7AD0;
/// Alder Lake-P / Alder Lake-S HD Audio — variant B.
pub const HDA_INTEL_ALDER_LAKE_DEVICE_B: u16 = 0x51C8;
/// Alder Lake-P / Alder Lake-S HD Audio — variant C.
pub const HDA_INTEL_ALDER_LAKE_DEVICE_C: u16 = 0x51CD;

/// Elkhart Lake HD Audio variants (`PCI_DEVICE_ID_INTEL_HDA_EHL`).
pub const HDA_INTEL_ELKHART_LAKE_DEVICE: u16 = 0x4B55;
pub const HDA_INTEL_ELKHART_LAKE_DEVICE_B: u16 = 0x4B58;
/// Alder Lake-M/N and Alder Lake-PS HD Audio variants.
pub const HDA_INTEL_ALDER_LAKE_DEVICE_D: u16 = 0x51C9;
pub const HDA_INTEL_ALDER_LAKE_DEVICE_E: u16 = 0x51CC;
pub const HDA_INTEL_ALDER_LAKE_PS_DEVICE: u16 = 0x54C8;
/// Raptor Lake-P and Raptor Lake-S HD Audio.
pub const HDA_INTEL_RAPTOR_LAKE_DEVICE: u16 = 0x51CA;
pub const HDA_INTEL_RAPTOR_LAKE_DEVICE_B: u16 = 0x51CB;
pub const HDA_INTEL_RAPTOR_LAKE_S_DEVICE: u16 = 0x7A50;

/// Meteor Lake HD Audio.
pub const HDA_INTEL_METEOR_LAKE_DEVICE: u16 = 0x7E28;
// Names below track Linux's `PCI_DEVICE_ID_INTEL_HDA_*` in
// `include/linux/pci_ids.h` so the two tables can be diffed directly.

/// Arrow Lake HD Audio (`PCI_DEVICE_ID_INTEL_HDA_ARL`).
pub const HDA_INTEL_ARROW_LAKE_DEVICE: u16 = 0x7728;
/// Arrow Lake-S HD Audio (`PCI_DEVICE_ID_INTEL_HDA_ARL_S`).
pub const HDA_INTEL_ARROW_LAKE_S_DEVICE: u16 = 0x7F50;
/// Lunar Lake-P HD Audio (`PCI_DEVICE_ID_INTEL_HDA_LNL_P`).
pub const HDA_INTEL_LUNAR_LAKE_P_DEVICE: u16 = 0xA828;
/// Panther Lake-H HD Audio (`PCI_DEVICE_ID_INTEL_HDA_PTL_H`) — the
/// controller on the Minisforum MS-03 at `00:1f.3`.
pub const HDA_INTEL_PANTHER_LAKE_H_DEVICE: u16 = 0xE328;
/// Panther Lake HD Audio (`PCI_DEVICE_ID_INTEL_HDA_PTL`).
pub const HDA_INTEL_PANTHER_LAKE_DEVICE: u16 = 0xE428;

// ── Intel iGPU display-audio PCI device ids ───────────────────────
//
// On Intel platforms a second HDA-class controller lives on the
// graphics PCI function and carries HDMI / DisplayPort audio. The
// programming model is identical to the PCH HDA controller — same
// CORB/RIRB, same codec verbs — only the BAR layout and bus
// location differ. We register the same `probe` entry so both lines
// bind out of the same code path.

/// Tiger Lake-H iGPU HD Audio.
pub const HDA_INTEL_TIGER_LAKE_GFX_DEVICE: u16 = 0x4F90;
/// Tiger Lake-H iGPU HD Audio — variant B.
pub const HDA_INTEL_TIGER_LAKE_GFX_DEVICE_B: u16 = 0x4F92;
/// Tiger Lake-LP iGPU HD Audio.
pub const HDA_INTEL_TIGER_LAKE_GFX_DEVICE_C: u16 = 0x9A09;
/// Tiger Lake-LP iGPU HD Audio — variant.
pub const HDA_INTEL_TIGER_LAKE_GFX_DEVICE_D: u16 = 0x9A0C;

/// Every named HDA controller `(match name, vendor, device)`; each binds
/// the same vendor-agnostic probe.
pub const HDA_PCI_IDS: &[(&str, u16, u16)] = &[
    // AMD platform HD-Audio (the board codec) + Radeon HD Audio iGPU.
    ("hda-amd-zen", HDA_AMD_VENDOR, HDA_AMD_ZEN_DEVICE),
    ("hda-amd-x370", HDA_AMD_VENDOR, HDA_AMD_X370_DEVICE),
    ("hda-amd-x570", HDA_AMD_VENDOR, HDA_AMD_X570_DEVICE),
    (
        "hda-amd-radeon",
        HDA_AMD_RADEON_VENDOR,
        HDA_AMD_RADEON_DEVICE,
    ),
    // Intel legacy ICH HD Audio.
    (
        "hda-intel-ich6",
        HDA_INTEL_ICH6_VENDOR,
        HDA_INTEL_ICH6_DEVICE,
    ),
    (
        "hda-intel-ich7",
        HDA_INTEL_ICH7_VENDOR,
        HDA_INTEL_ICH7_DEVICE,
    ),
    (
        "hda-intel-ich9",
        HDA_INTEL_ICH9_VENDOR,
        HDA_INTEL_ICH9_DEVICE,
    ),
    (
        "hda-intel-ich8",
        HDA_INTEL_ICH9_VENDOR,
        HDA_INTEL_ICH8_DEVICE,
    ),
    (
        "hda-intel-ich9-b",
        HDA_INTEL_ICH9_VENDOR,
        HDA_INTEL_ICH9_DEVICE_B,
    ),
    (
        "hda-intel-ich10",
        HDA_INTEL_ICH9_VENDOR,
        HDA_INTEL_ICH10_DEVICE,
    ),
    (
        "hda-intel-ich10-b",
        HDA_INTEL_ICH9_VENDOR,
        HDA_INTEL_ICH10_DEVICE_B,
    ),
    // Intel PCH HDA (Panther Point / BayTrail → Panther Lake).
    ("hda-intel-ppt", HDA_INTEL_ICH9_VENDOR, HDA_INTEL_PPT_DEVICE),
    (
        "hda-intel-baytrail",
        HDA_INTEL_ICH9_VENDOR,
        HDA_INTEL_BAYTRAIL_DEVICE,
    ),
    ("hda-intel-cpt", HDA_INTEL_ICH9_VENDOR, HDA_INTEL_CPT_DEVICE),
    ("hda-intel-lpt", HDA_INTEL_ICH9_VENDOR, HDA_INTEL_LPT_DEVICE),
    (
        "hda-intel-9-series",
        HDA_INTEL_ICH9_VENDOR,
        HDA_INTEL_9_SERIES_DEVICE,
    ),
    (
        "hda-intel-lpt-lp",
        HDA_INTEL_ICH9_VENDOR,
        HDA_INTEL_LPT_LP_DEVICE,
    ),
    (
        "hda-intel-lpt-lp-b",
        HDA_INTEL_ICH9_VENDOR,
        HDA_INTEL_LPT_LP_DEVICE_B,
    ),
    (
        "hda-intel-wpt-lp",
        HDA_INTEL_ICH9_VENDOR,
        HDA_INTEL_WPT_LP_DEVICE,
    ),
    (
        "hda-intel-sunrise-point",
        HDA_INTEL_ICH9_VENDOR,
        HDA_INTEL_SUNRISE_POINT_DEVICE,
    ),
    (
        "hda-intel-sunrise-point-lp",
        HDA_INTEL_ICH9_VENDOR,
        HDA_INTEL_SUNRISE_POINT_LP_DEVICE,
    ),
    (
        "hda-intel-sunrise-point-lp-b",
        HDA_INTEL_ICH9_VENDOR,
        HDA_INTEL_SUNRISE_POINT_LP_DEVICE_B,
    ),
    (
        "hda-intel-cannon-lake",
        HDA_INTEL_ICH9_VENDOR,
        HDA_INTEL_CANNON_LAKE_DEVICE,
    ),
    (
        "hda-intel-cannon-lake-lp",
        HDA_INTEL_ICH9_VENDOR,
        HDA_INTEL_CANNON_LAKE_LP_DEVICE,
    ),
    (
        "hda-intel-comet-lake-lp",
        HDA_INTEL_ICH9_VENDOR,
        HDA_INTEL_COMET_LAKE_LP_DEVICE,
    ),
    (
        "hda-intel-comet-lake-h",
        HDA_INTEL_ICH9_VENDOR,
        HDA_INTEL_COMET_LAKE_H_DEVICE,
    ),
    (
        "hda-intel-comet-lake-s",
        HDA_INTEL_ICH9_VENDOR,
        HDA_INTEL_COMET_LAKE_S_DEVICE,
    ),
    (
        "hda-intel-ice-lake-lp",
        HDA_INTEL_ICH9_VENDOR,
        HDA_INTEL_ICE_LAKE_LP_DEVICE,
    ),
    (
        "hda-intel-jasper-lake",
        HDA_INTEL_ICH9_VENDOR,
        HDA_INTEL_JASPER_LAKE_DEVICE,
    ),
    (
        "hda-intel-comet-lake",
        HDA_INTEL_ICH9_VENDOR,
        HDA_INTEL_COMET_LAKE_DEVICE,
    ),
    (
        "hda-intel-comet-lake-b",
        HDA_INTEL_ICH9_VENDOR,
        HDA_INTEL_COMET_LAKE_DEVICE_B,
    ),
    (
        "hda-intel-tiger-lake-lp",
        HDA_INTEL_ICH9_VENDOR,
        HDA_INTEL_TIGER_LAKE_LP_DEVICE,
    ),
    (
        "hda-intel-tiger-lake-lp-b",
        HDA_INTEL_ICH9_VENDOR,
        HDA_INTEL_TIGER_LAKE_LP_DEVICE_B,
    ),
    (
        "hda-intel-alder-lake",
        HDA_INTEL_ICH9_VENDOR,
        HDA_INTEL_ALDER_LAKE_DEVICE,
    ),
    (
        "hda-intel-alder-lake-b",
        HDA_INTEL_ICH9_VENDOR,
        HDA_INTEL_ALDER_LAKE_DEVICE_B,
    ),
    (
        "hda-intel-alder-lake-c",
        HDA_INTEL_ICH9_VENDOR,
        HDA_INTEL_ALDER_LAKE_DEVICE_C,
    ),
    (
        "hda-intel-elkhart-lake",
        HDA_INTEL_ICH9_VENDOR,
        HDA_INTEL_ELKHART_LAKE_DEVICE,
    ),
    (
        "hda-intel-elkhart-lake-b",
        HDA_INTEL_ICH9_VENDOR,
        HDA_INTEL_ELKHART_LAKE_DEVICE_B,
    ),
    (
        "hda-intel-alder-lake-d",
        HDA_INTEL_ICH9_VENDOR,
        HDA_INTEL_ALDER_LAKE_DEVICE_D,
    ),
    (
        "hda-intel-alder-lake-e",
        HDA_INTEL_ICH9_VENDOR,
        HDA_INTEL_ALDER_LAKE_DEVICE_E,
    ),
    (
        "hda-intel-alder-lake-ps",
        HDA_INTEL_ICH9_VENDOR,
        HDA_INTEL_ALDER_LAKE_PS_DEVICE,
    ),
    (
        "hda-intel-raptor-lake",
        HDA_INTEL_ICH9_VENDOR,
        HDA_INTEL_RAPTOR_LAKE_DEVICE,
    ),
    (
        "hda-intel-raptor-lake-b",
        HDA_INTEL_ICH9_VENDOR,
        HDA_INTEL_RAPTOR_LAKE_DEVICE_B,
    ),
    (
        "hda-intel-raptor-lake-s",
        HDA_INTEL_ICH9_VENDOR,
        HDA_INTEL_RAPTOR_LAKE_S_DEVICE,
    ),
    (
        "hda-intel-meteor-lake",
        HDA_INTEL_ICH9_VENDOR,
        HDA_INTEL_METEOR_LAKE_DEVICE,
    ),
    (
        "hda-intel-arrow-lake",
        HDA_INTEL_ICH9_VENDOR,
        HDA_INTEL_ARROW_LAKE_DEVICE,
    ),
    (
        "hda-intel-arrow-lake-s",
        HDA_INTEL_ICH9_VENDOR,
        HDA_INTEL_ARROW_LAKE_S_DEVICE,
    ),
    (
        "hda-intel-lunar-lake-p",
        HDA_INTEL_ICH9_VENDOR,
        HDA_INTEL_LUNAR_LAKE_P_DEVICE,
    ),
    (
        "hda-intel-panther-lake-h",
        HDA_INTEL_ICH9_VENDOR,
        HDA_INTEL_PANTHER_LAKE_H_DEVICE,
    ),
    (
        "hda-intel-panther-lake",
        HDA_INTEL_ICH9_VENDOR,
        HDA_INTEL_PANTHER_LAKE_DEVICE,
    ),
    // Intel iGPU display-audio (TGL / TGL-LP graphics function).
    (
        "hda-intel-tgl-gfx",
        HDA_INTEL_ICH9_VENDOR,
        HDA_INTEL_TIGER_LAKE_GFX_DEVICE,
    ),
    (
        "hda-intel-tgl-gfx-b",
        HDA_INTEL_ICH9_VENDOR,
        HDA_INTEL_TIGER_LAKE_GFX_DEVICE_B,
    ),
    (
        "hda-intel-tgl-gfx-c",
        HDA_INTEL_ICH9_VENDOR,
        HDA_INTEL_TIGER_LAKE_GFX_DEVICE_C,
    ),
    (
        "hda-intel-tgl-gfx-d",
        HDA_INTEL_ICH9_VENDOR,
        HDA_INTEL_TIGER_LAKE_GFX_DEVICE_D,
    ),
];

/// The Renoir / Lucienne / Cezanne APU's display-audio function
/// (1002:1637). Unlike the Phoenix function (1002:1640, a named
/// `HDA_PCI_IDS` entry), Linux binds this one through the ATI HDMI
/// no-snoop preset, so it belongs in `HDA_ATI_HDMI_NS_DEVICES`: the
/// registration gets the bind and `ati_hdmi_noncoherent` gives the
/// probe the same explicit cache maintenance the other ATI HDMI
/// functions receive. Without the entry the APU's only HDA function
/// matched nothing and the target laptops had no HDA audio at all.
pub const HDA_AMD_RENOIR_HDMI_DEVICE: u16 = 0x1637;

/// ATI/AMD GPU HD-Audio functions Linux binds with
/// `AZX_DRIVER_ATIHDMI_NS | AZX_DCAPS_PRESET_ATI_HDMI_NS`
/// (sound/hda/controllers/intel.c): HDMI/DP audio beside a Radeon GPU, with
/// snooping off and LPIB positions. 0xab40 is the newest (RDNA4-era) entry.
pub const HDA_ATI_HDMI_NS_DEVICES: &[u16] = &[
    0x0002,
    0x1308,
    0x157a,
    0x15b3,
    HDA_AMD_RENOIR_HDMI_DEVICE,
    0x9840,
    0x9902,
    0xaaa0,
    0xaaa8,
    0xaab0,
    0xaac0,
    0xaac8,
    0xaad8,
    0xaae0,
    0xaae8,
    0xaaf0,
    0xaaf8,
    0xab00,
    0xab08,
    0xab10,
    0xab18,
    0xab20,
    0xab28,
    0xab30,
    0xab38,
    0xab40,
];

/// NVIDIA HD-Audio functions: a discrete GPU's HDMI/DP audio, or an
/// MCP chipset's board codec. Linux binds no exact NVIDIA ids in
/// `azx_ids[]` — only the vendor+class generic entry below — so
/// without the fallback every NVIDIA HDMI function is silent.
pub const HDA_NVIDIA_VENDOR: u16 = 0x10de;

/// The HD-Audio PCI class triple (`PCI_CLASS_MULTIMEDIA_HD_AUDIO`,
/// prog-if 0). Linux's generic entries pin all three bytes
/// (`.class = PCI_CLASS_MULTIMEDIA_HD_AUDIO << 8`,
/// `.class_mask = 0xffffff`), so a DSP-configured function
/// presenting prog-if 0x80 (class 040380) does not match them; it
/// binds only through its exact id, as before.
pub const HDA_CLASS_TRIPLE: (u8, u8, u8) = (0x04, 0x03, 0x00);

/// Linux's generic vendor+class `azx_ids[]` entries
/// (sound/hda/controllers/intel.c): `(match name, vendor)` for every
/// HD-Audio-class function of that vendor with no exact entry above.
/// Exact entries outrank these in the bus match, so named
/// controllers keep their presets; these catch future AMD/Intel
/// functions and all NVIDIA HDMI audio.
///
/// Deliberately absent: Creative (0x1102). Linux's Creative class
/// entry carries `AZX_DCAPS_CTX_WORKAROUND` and conflicts with the
/// native `snd-ctxfi` driver, which mutates the function out of
/// HD-Audio mode; binding it generically without the workaround
/// would claim hardware this driver cannot drive correctly.
///
/// The per-vendor presets Linux attaches to these entries
/// (`AZX_DCAPS_PRESET_NVIDIA`, `AZX_DCAPS_PRESET_ATI_HDMI`) are
/// applied by [`controller_preset`], shared with the named
/// entries, so a fallback-bound function is programmed like its
/// named siblings.
///
/// The `.ko` registration path cannot express a class match (its
/// ABI is vendor+device), so the module build does not register
/// these; only the built-in driver does.
pub const HDA_CLASS_FALLBACK: &[(&str, u16)] = &[
    ("hda-generic-intel", HDA_INTEL_ICH9_VENDOR),
    ("hda-generic-ati", HDA_AMD_RADEON_VENDOR),
    ("hda-generic-amd", HDA_AMD_VENDOR),
    ("hda-generic-nvidia", HDA_NVIDIA_VENDOR),
];

// ── Controller presets ─────────────────────────────────────────────

/// Cache-snoop programming for one controller (Linux's
/// `AZX_DCAPS_SNOOP_TYPE` bits, sound/hda/controllers/intel.c):
/// which PCI config writes `azx_init_pci` makes, or none.
#[derive(Copy, Clone, Debug, PartialEq, Eq)]
pub enum SnoopKind {
    /// No snoop config write; the controller snoops by default.
    Default,
    /// ATI SB450 misc-control snoop enable (config 0x42).
    Ati,
    /// NVIDIA coherency enables (config 0x4e/0x4d/0x4c).
    Nvidia,
    /// Snooping off (`AZX_DCAPS_SNOOP_OFF`): DMA needs explicit
    /// cache maintenance.
    Off,
}

/// One controller's Linux `AZX_DCAPS_PRESET_*` programming model
/// (sound/hda/controllers/intel.c), as the probe applies it.
#[derive(Copy, Clone, Debug, PartialEq, Eq)]
pub struct ControllerPreset {
    pub snoop: SnoopKind,
    /// `AZX_DCAPS_NO_TCSEL`: do not clear the Intel TCSEL config
    /// bits (0x44) — the register is Intel-defined.
    pub no_tcsel: bool,
    /// `AZX_DCAPS_SYNC_WRITE`: every command write is synchronous.
    /// NARF's verb path always waits for the response, so this is
    /// satisfied by construction; recorded so the preset is whole.
    pub sync_write: bool,
    /// `AZX_DCAPS_POSFIX_LPIB`: stream position from LPIB. NARF's
    /// stream pointer always reads LPIB; recorded likewise.
    pub posfix_lpip: bool,
    /// `AZX_DCAPS_RIRB_DELAY` (`needs_damn_long_delay`): 2 ms
    /// between RIRB response polls instead of a short spin.
    pub rirb_delay: bool,
    /// `AZX_DCAPS_NO_MSI`: INTx (or polling) only, never MSI/MSI-X.
    pub no_msi: bool,
    /// `AZX_DCAPS_NO_64BIT`: every DMA buffer below 4 GiB,
    /// whatever GCAP advertises.
    pub no_64bit: bool,
    /// `AZX_DCAPS_CORBRP_SELF_CLEAR`: CORBRP reset clears itself;
    /// `snd_hdac_bus_init_cmd_io` skips the clear sequence.
    pub corbrp_self_clear: bool,
    /// Codec slots to probe (`azx_max_codecs[driver]`): NVIDIA
    /// controllers carry up to 8, everything else 4.
    pub codec_slots: u8,
}

const GENERIC_PRESET: ControllerPreset = ControllerPreset {
    snoop: SnoopKind::Default,
    no_tcsel: true,
    sync_write: true,
    posfix_lpip: true,
    rirb_delay: false,
    no_msi: false,
    no_64bit: false,
    corbrp_self_clear: false,
    codec_slots: 4,
};

/// The preset for `vendor:device`, following Linux's `azx_ids[]`
/// driver types: NVIDIA is `AZX_DCAPS_PRESET_NVIDIA` (NVIDIA
/// snoop, RIRB delay, no MSI, no 64-bit DMA, CORBRP self-clear,
/// 8 codec slots); ATI GPU functions are
/// `AZX_DCAPS_PRESET_ATI_HDMI` (no TCSEL, sync write, LPIB), the
/// NS set adding snooping off; AMD SB functions are
/// `AZX_DCAPS_PRESET_AMD_SB` (ATI snoop, no TCSEL, LPIB); Intel
/// keeps TCSEL clearing and the generic model. An AMD function
/// outside the SB set (bound only by the class fallback) gets no
/// snoop write: Linux's generic AMD entry is `AZX_DRIVER_GENERIC`
/// with no preset, and the SB snoop register is not known to
/// exist on it.
pub fn controller_preset(vendor: u16, device: u16) -> ControllerPreset {
    match vendor {
        HDA_NVIDIA_VENDOR => ControllerPreset {
            snoop: SnoopKind::Nvidia,
            no_tcsel: true,
            rirb_delay: true,
            no_msi: true,
            no_64bit: true,
            corbrp_self_clear: true,
            codec_slots: 8,
            ..GENERIC_PRESET
        },
        HDA_AMD_RADEON_VENDOR => ControllerPreset {
            snoop: if HDA_ATI_HDMI_NS_DEVICES.contains(&device) {
                SnoopKind::Off
            } else {
                SnoopKind::Default
            },
            ..GENERIC_PRESET
        },
        HDA_AMD_VENDOR if amd_sb_preset(vendor, device) => ControllerPreset {
            snoop: SnoopKind::Ati,
            ..GENERIC_PRESET
        },
        HDA_INTEL_ICH9_VENDOR => ControllerPreset {
            no_tcsel: false,
            ..GENERIC_PRESET
        },
        _ => GENERIC_PRESET,
    }
}
