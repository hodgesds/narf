// SPDX-License-Identifier: GPL-2.0-or-later
// SPDX-FileCopyrightText: NARF contributors
// Linux kernel credits: see LICENSES.md.

//! Native HDA controllers and PCM. Register definitions follow the HDA spec;
//! sequencing and AMD quirks follow /usr/src/linux/sound/hda/{core,controllers}.

mod hdmi;
mod intelhdmi;
pub mod quirks;
mod routing;
mod runtime;
mod stream;
pub use runtime::*;
pub use stream::play_buffer;

pub use crate::ids::*;

// ── Global register offsets (HDA 1.0a §3.3) ────────────────────────

const REG_GCAP: u64 = 0x00;
#[allow(dead_code)]
const REG_VMIN: u64 = 0x02;
#[allow(dead_code)]
const REG_VMAJ: u64 = 0x03;
#[allow(dead_code)]
const REG_OUTPAY: u64 = 0x04;
#[allow(dead_code)]
const REG_INPAY: u64 = 0x06;
const REG_GCTL: u64 = 0x08;
#[allow(dead_code)]
const REG_WAKEEN: u64 = 0x0C;
const REG_STATESTS: u64 = 0x0E;
/// INTCTL — controller IRQ enables (§3.3.14). 32-bit at 0x20.
const REG_INTCTL: u64 = 0x20;

// CORB block (§3.3.21–§3.3.27).
const REG_CORBLBASE: u64 = 0x40;
const REG_CORBUBASE: u64 = 0x44;
const REG_CORBWP: u64 = 0x48;
const REG_CORBRP: u64 = 0x4A;
const REG_CORBCTL: u64 = 0x4C;
#[allow(dead_code)]
const REG_CORBSTS: u64 = 0x4D;
#[allow(dead_code)]
const REG_CORBSIZE: u64 = 0x4E;

// RIRB block (§3.3.28–§3.3.34).
const REG_RIRBLBASE: u64 = 0x50;
const REG_RIRBUBASE: u64 = 0x54;
const REG_RIRBWP: u64 = 0x58;
const REG_RINTCNT: u64 = 0x5A;
const REG_RIRBCTL: u64 = 0x5C;
/// RIRBSTS — Response Interrupt Status (§3.3.37). Byte at 0x5D.
/// Bits are write-1-to-clear; clearing deasserts the controller's
/// RIRB IRQ source (CIS in INTSTS).
const REG_RIRBSTS: u64 = 0x5D;
#[allow(dead_code)]
const REG_RIRBSIZE: u64 = 0x5E;

// GCTL bits.
const GCTL_CRST: u32 = 1 << 0; // controller reset (1 = leave reset)
#[allow(dead_code)]
const GCTL_FCNTRL: u32 = 1 << 1; // flush control
const GCTL_UNSOL: u32 = 1 << 8; // accept unsolicited responses

// CORBCTL bits (§3.3.21).
const CORBCTL_CMEIE: u8 = 1 << 0; // memory-error interrupt enable
const CORBCTL_RUN: u8 = 1 << 1; // CORBRUN — start DMA engine

// RIRBCTL bits (§3.3.36).
const RIRBCTL_RINTCTL: u8 = 1 << 0; // response interrupt enable
const RIRBCTL_RUN: u8 = 1 << 1; // RIRBDMAEN
const RIRBCTL_OIC: u8 = 1 << 2; // overrun interrupt enable

// RIRBSTS bits (§3.3.37) — write-1-to-clear.
const RIRBSTS_RIRBOIS: u8 = 1 << 2; // response overrun interrupt status

// CORBSIZE / RIRBSIZE: bits[1:0] select size, bits[7:4] are SZCAP.
// Encoding: 0=2 entries (8 B), 1=16 entries (64 B), 2=256 entries
// (1024 B for CORB / 2048 B for RIRB).
const CORBSIZE_256: u8 = 2;
const RIRBSIZE_256: u8 = 2;

// INTCTL bits (§3.3.14).
#[allow(dead_code)]
const INTCTL_SIE_MASK: u32 = 0x3FFF_FFFF; // per-stream IRQ enables (bits 0..29)
const INTCTL_CIE: u32 = 1 << 30; // controller IRQ enable (RIRB + STATESTS)
const INTCTL_GIE: u32 = 1 << 31; // global IRQ enable

// INTSTS bits (§3.3.13) — read-only summary; clear underlying source.
#[allow(dead_code)]
const INTSTS_GIS: u32 = 1 << 31; // global IRQ status (any source)

// CORB / RIRB sizing: at least 256 entries by spec (§3.3.24, §3.3.31).
// CORB entries are 4 B → 1024 B ring. RIRB entries are 8 B → 2048 B.
const CORB_ENTRIES: usize = 256;
#[allow(dead_code)]
const RIRB_ENTRIES: usize = 256;
#[allow(dead_code)]
const CORB_BYTES: usize = CORB_ENTRIES * 4; // 1024
#[allow(dead_code)]
const RIRB_BYTES: usize = RIRB_ENTRIES * 8; // 2048

// ── Codec verbs (HDA 1.0a §7.3) ────────────────────────────────────

/// Get Parameter (verb 0xF00). Parameter is in low 8 bits of payload.
const VERB_GET_PARAMETER: u32 = 0xF00 << 8;

// Parameter ids (§7.3.4).
#[allow(dead_code)]
const PARAM_AUDIO_GROUP_CAPS: u8 = 0x08;

// Widget types (HDA §7.3.4.6 Audio Widget Capabilities, bits 20..23).
pub const WIDGET_TYPE_AUDIO_OUTPUT: u8 = 0x0;
pub const WIDGET_TYPE_PIN_COMPLEX: u8 = 0x4;

// Other useful verbs (§7.3.3).
/// Set Converter Format. Payload: 16-bit format word (matches SD_FMT).
const VERB_SET_CONVERTER_FORMAT: u32 = 0x2 << 16;
/// Set Converter Stream/Channel. Payload bits: stream tag (4..7),
/// channel (0..3).
const VERB_SET_CONVERTER_STREAM: u32 = 0x706 << 8;
/// Set Pin Widget Control. Payload bit 6 (out-enable), bit 7 (HP-amp).
const VERB_SET_PIN_WIDGET_CONTROL: u32 = 0x707 << 8;
/// `AC_VERB_SET_UNSOLICITED_ENABLE` with `AC_USRSP_EN`; the tag goes in bits 5:0.
const VERB_SET_UNSOLICITED_ENABLE: u32 = (0x708 << 8) | 0x80;
/// `AC_PINCAP_PRES_DETECT`.
const PINCAP_PRES_DETECT: u32 = 1 << 2;
/// `AC_DEFCFG_MISC_NO_PRESENCE` (pin config Misc bit 0).
const DEFCFG_MISC_NO_PRESENCE: u8 = 1;
/// `AZX_RIRB_EX_UNSOL_EV`: the response is unsolicited.
const RIRB_EX_UNSOL: u32 = 1 << 4;
/// Set Amp Gain/Mute. Payload encodes output(15)/input(14)/L(13)/R(12)
/// + index (8..11) + mute (7) + gain (0..6).
const VERB_SET_AMP_GAIN_MUTE: u32 = 0x3 << 16;

/// Encode a 32-bit codec command word: CAd (4) | NID (8) | Verb+Payload (20).
#[inline]
const fn make_verb(cad: u8, nid: u8, verb: u32) -> u32 {
    ((cad as u32) << 28) | ((nid as u32) << 20) | (verb & 0x000F_FFFF)
}

// ── Stream descriptor regs ─────────────────────────────────────────

/// Compute SDnCTL register offset for stream descriptor `idx`. Per
/// §3.3.35, descriptor 0 is at 0x80; each subsequent descriptor is
/// 0x20 bytes further.
#[inline]
const fn sd_base(idx: u8) -> u64 {
    0x80 + (idx as u64) * 0x20
}

#[allow(dead_code)] // TODO(narf): unused — reserved for a not-yet-wired path
const SD_STS: u64 = 0x03;
const SD_LPIB: u64 = 0x04;
const SD_CBL: u64 = 0x08; // cyclic buffer length, 32-bit
const SD_LVI: u64 = 0x0C; // last valid index, 16-bit
#[allow(dead_code)]
const SD_FIFOS: u64 = 0x10;
const SD_FMT: u64 = 0x12; // format, 16-bit
const SD_BDPL: u64 = 0x18; // BDL phys, low 32
const SD_BDPU: u64 = 0x1C; // BDL phys, high 32

// SDnCTL bits (low 24).
const SDCTL_RUN: u32 = 1 << 1;
#[allow(dead_code)]
const SDCTL_IOCE: u32 = 1 << 2; // interrupt on completion enable

// SDnSTS bits (§3.3.36) — write-1-clear. We poll BCIS to observe a
// completed Buffer-Completion-Interrupt-on-Sync round.
#[allow(dead_code)]
const SDSTS_BCIS: u8 = 1 << 2;
#[allow(dead_code)]
const SDSTS_FIFOE: u8 = 1 << 3;
#[allow(dead_code)]
const SDSTS_DESE: u8 = 1 << 4;

// ── Driver state ───────────────────────────────────────────────────

/// Per-codec identity, revision and first audio function group.
/// Full widget topology is maintained by the controller's codec graph.
#[derive(Copy, Clone, Debug, Default)]
pub struct CodecInfo {
    pub addr: u8,
    pub vendor_id: u32,
    pub revision_id: u32,
    pub afg_node_id: Option<u8>,
    /// Codec subsystem ID (`subvendor << 16 | subdevice`, HDA
    /// §7.3.3.2 verb 0xF01 on the root node) read at probe (#776).
    /// `None` when the codec reports 0 or the read fails — unknown
    /// subsystems fail open to generic behavior, never a quirk.
    pub subsystem_id: Option<u32>,
}

/// Whether this controller needs explicit cache maintenance (Linux's
/// `AZX_DCAPS_SNOOP_OFF` for the ATI HDMI NS preset).
pub fn ati_hdmi_noncoherent(vendor: u16, device: u16) -> bool {
    controller_preset(vendor, device).snoop == SnoopKind::Off
}

/// Register every supported HDA controller PCI id with the bus match
/// table. Every entry binds the same `probe` function — the HDA
/// programming model is vendor-agnostic.
pub fn register_pci_driver() {
    for &(name, vendor, device) in HDA_PCI_IDS {
        narf_bus::register_pci_driver(narf_bus::PciMatch {
            name,
            kind: narf_bus::MatchKind::VendorDevice { vendor, device },
            probe,
        });
    }
    for &device in HDA_ATI_HDMI_NS_DEVICES {
        narf_bus::register_pci_driver(narf_bus::PciMatch {
            name: "hda-ati-hdmi",
            kind: narf_bus::MatchKind::VendorDevice {
                vendor: HDA_AMD_RADEON_VENDOR,
                device,
            },
            probe,
        });
    }
    // Linux's generic vendor+class entries: any HD-Audio-class
    // function of these vendors with no exact entry above (NVIDIA
    // GPU HDMI audio, future AMD/Intel functions). Exact entries
    // outrank the fallback in the bus match.
    let (class, subclass, prog_if) = HDA_CLASS_TRIPLE;
    for &(name, vendor) in HDA_CLASS_FALLBACK {
        narf_bus::register_pci_driver(narf_bus::PciMatch {
            name,
            kind: narf_bus::MatchKind::VendorClass {
                vendor,
                class,
                subclass,
                prog_if,
            },
            probe,
        });
    }
}

extern crate alloc;

#[cfg(feature = "kernel-test")]
mod renoir_bind_tests {
    use super::*;
    use narf_kernel_test::{kernel_test_in, TestResult};

    /// The Renoir APU audio function (1002:1637) binds through the ATI
    /// HDMI NS table: the table membership is what registers the PCI
    /// match, and the predicate is what the probe feeds the runtime's
    /// non-coherent DMA setup — both halves of the bind are pinned.
    /// (Lives in this module, not `hda_tests`, so the pin survives
    /// alongside the tables it checks.)
    fn native_hda_renoir_function_binds_ns() -> TestResult {
        if !HDA_ATI_HDMI_NS_DEVICES.contains(&HDA_AMD_RENOIR_HDMI_DEVICE) {
            return TestResult::Fail("Renoir 1002:1637 missing from ATI HDMI NS table");
        }
        if !ati_hdmi_noncoherent(HDA_AMD_RADEON_VENDOR, HDA_AMD_RENOIR_HDMI_DEVICE) {
            return TestResult::Fail("Renoir function must get the no-snoop treatment");
        }
        // The vendor gate matters: the same device id under another
        // vendor is not an ATI HDMI function.
        if ati_hdmi_noncoherent(0x8086, HDA_AMD_RENOIR_HDMI_DEVICE) {
            return TestResult::Fail("noncoherent predicate must be vendor-gated");
        }
        // The Phoenix APU function (1002:1640) deliberately stays on
        // the named coherent path — it must not drift into the NS set.
        if ati_hdmi_noncoherent(HDA_AMD_RADEON_VENDOR, 0x1640) {
            return TestResult::Fail("Phoenix 1002:1640 must stay off the NS path");
        }
        TestResult::Pass
    }
    kernel_test_in!("audio/hda", native_hda_renoir_function_binds_ns);

    /// Linux binds the AMD platform HD-Audio controllers with
    /// `AZX_DCAPS_PRESET_AMD_SB` (sound/hda/controllers/intel.c): 1022:1457
    /// ("AMD, X370 & co"), 1022:1487 ("AMD, X570 & co") and 1022:15e3 ("AMD
    /// Raven", which is also the Ryzen 7000 desktop's board-codec
    /// controller). NARF bound only 15e3, and named it after Phoenix, an APU
    /// it is not specific to: the Ryzen 5 7600X desktop's analog codec sits
    /// behind it.
    fn native_hda_amd_platform_controllers_bind() -> TestResult {
        for device in [0x1457u16, 0x1487, 0x15e3] {
            let Some(&(name, _, _)) = HDA_PCI_IDS
                .iter()
                .find(|&&(_, v, d)| v == 0x1022 && d == device)
            else {
                return TestResult::Fail("an AMD platform HD-Audio controller is not bound");
            };
            if name.contains("phoenix") {
                return TestResult::Fail("1022:15e3 is no Phoenix-specific controller");
            }
        }
        TestResult::Pass
    }
    kernel_test_in!("audio/hda/amd-sb", native_hda_amd_platform_controllers_bind);

    /// The AMD SB preset (and with it `AZX_DCAPS_RETRY_PROBE`) covers the
    /// platform controllers only: the GPU HD-Audio functions take the ATI
    /// HDMI presets, and the vendor gate keeps another vendor's 0x15e3 out.
    fn native_hda_amd_sb_preset_retries_platform_probes() -> TestResult {
        for device in [0x1457u16, 0x1487, 0x15e3] {
            if !amd_sb_preset(HDA_AMD_VENDOR, device) {
                return TestResult::Fail("AMD platform controller without the AMD SB preset");
            }
        }
        if amd_sb_preset(HDA_AMD_RADEON_VENDOR, HDA_AMD_RADEON_DEVICE)
            || amd_sb_preset(HDA_AMD_RADEON_VENDOR, 0xab28)
            || amd_sb_preset(0x8086, HDA_AMD_ZEN_DEVICE)
        {
            return TestResult::Fail("the AMD SB preset is for 1022 platform controllers only");
        }
        TestResult::Pass
    }
    kernel_test_in!(
        "audio/hda/amd-sb",
        native_hda_amd_sb_preset_retries_platform_probes
    );

    /// Linux `driver_short_names[]` by driver type and the card id
    /// `snd_card_register` takes from the short name's last word: "HDMI" for
    /// the Navi21/23 HDMI/DP function, "Generic" for the Raphael iGPU audio
    /// and the AMD platform controller, "Intel" / "PCH" on Intel.
    fn native_hda_card_names_follow_linux_driver_types() -> TestResult {
        for (vendor, device, short, id) in [
            (0x1002, 0xab28, "HDA ATI HDMI", "HDMI"),
            (0x1002, 0x1640, "HD-Audio Generic", "Generic"),
            (0x1022, 0x15e3, "HD-Audio Generic", "Generic"),
            (0x8086, 0x293e, "HDA Intel", "Intel"),
            (0x8086, 0x7ad0, "HDA Intel PCH", "PCH"),
        ] {
            let name = card_short_name(vendor, device);
            if name != short || card_id(name) != id {
                return TestResult::Fail("card short name or id differs from Linux");
            }
        }
        TestResult::Pass
    }
    kernel_test_in!(
        "audio/hda/card-names",
        native_hda_card_names_follow_linux_driver_types
    );

    /// Linux `azx_ids[]` exact Intel entries NARF did not bind:
    /// ICH8 284b, ICH9 293f, ICH10 3a3e/3a6e (`AZX_DRIVER_ICH`),
    /// Panther Point 1e20 and BayTrail 0f04 (`AZX_DRIVER_PCH |
    /// AZX_DCAPS_INTEL_PCH_NOPM`). All are pre-Skylake, so none
    /// runtime-suspends the controller (`runtime_pm` false; only
    /// their codecs suspend), and the card short name follows the
    /// Linux driver type. The 5-series 3b56 has no exact entry:
    /// Linux binds it only through the generic Intel class match,
    /// which the class-fallback test below pins (#3758).
    fn native_hda_legacy_intel_ids_bind() -> TestResult {
        for (device, short) in [
            (0x284bu16, "HDA Intel"),
            (0x293f, "HDA Intel"),
            (0x3a3e, "HDA Intel"),
            (0x3a6e, "HDA Intel"),
            (0x1e20, "HDA Intel PCH"),
            (0x0f04, "HDA Intel PCH"),
        ] {
            if !HDA_PCI_IDS
                .iter()
                .any(|&(_, v, d)| v == 0x8086 && d == device)
            {
                return TestResult::Fail("a legacy Intel HDA controller is not bound");
            }
            if runtime_pm(0x8086, device) {
                return TestResult::Fail("pre-Skylake Intel must not runtime-suspend");
            }
            if card_short_name(0x8086, device) != short {
                return TestResult::Fail("legacy Intel card name differs from Linux");
            }
        }
        TestResult::Pass
    }
    kernel_test_in!("audio/hda", native_hda_legacy_intel_ids_bind);

    /// The generic vendor+class fallback mirrors Linux's tail
    /// `azx_ids[]` entries: Intel/ATI/AMD/NVIDIA at class 040300,
    /// no Creative (CTX workaround). A fallback-bound Intel function
    /// (5-series 3b56, which Linux binds only generically) is
    /// `AZX_DRIVER_ICH`: "HDA Intel", no runtime PM. NVIDIA is
    /// `AZX_DRIVER_NVIDIA`: "HDA NVidia", no runtime PM. Named
    /// Skylake+ PCH keeps runtime PM and its PCH name.
    fn native_hda_class_fallback_follows_linux_generic_entries() -> TestResult {
        if HDA_CLASS_TRIPLE != (0x04, 0x03, 0x00) {
            return TestResult::Fail("HD-Audio class triple drifted");
        }
        for vendor in [0x8086u16, 0x1002, 0x1022, 0x10de] {
            if !HDA_CLASS_FALLBACK.iter().any(|&(_, v)| v == vendor) {
                return TestResult::Fail("a Linux generic HDA vendor is missing");
            }
        }
        if HDA_CLASS_FALLBACK.iter().any(|&(_, v)| v == 0x1102) {
            return TestResult::Fail("Creative must stay out (CTX workaround)");
        }
        if card_short_name(0x8086, 0x3b56) != "HDA Intel" || runtime_pm(0x8086, 0x3b56) {
            return TestResult::Fail("generic Intel is ICH: no PCH name, no runtime PM");
        }
        if card_short_name(HDA_NVIDIA_VENDOR, 0x228b) != "HDA NVidia"
            || runtime_pm(HDA_NVIDIA_VENDOR, 0x228b)
        {
            return TestResult::Fail("NVIDIA generic entry name/PM differs from Linux");
        }
        if card_short_name(0x8086, 0x7ad0) != "HDA Intel PCH" || !runtime_pm(0x8086, 0x7ad0) {
            return TestResult::Fail("named Skylake+ PCH lost its name or runtime PM");
        }
        TestResult::Pass
    }
    kernel_test_in!(
        "audio/hda/class-fallback",
        native_hda_class_fallback_follows_linux_generic_entries
    );

    /// The per-vendor presets Linux attaches to its azx_ids[]
    /// entries: NVIDIA (snoop config, RIRB delay, no MSI, no
    /// 64-bit DMA, CORBRP self-clear, 8 codec slots), ATI HDMI
    /// (no TCSEL; NS adds snooping off, 1002:1640 stays coherent),
    /// AMD SB (ATI snoop) vs an unknown AMD fallback function (no
    /// snoop write), Intel (TCSEL cleared, generic model).
    fn native_hda_controller_presets_follow_linux() -> TestResult {
        let nv = controller_preset(HDA_NVIDIA_VENDOR, 0x228b);
        if nv.snoop != SnoopKind::Nvidia
            || !nv.no_tcsel
            || !nv.rirb_delay
            || !nv.no_msi
            || !nv.no_64bit
            || !nv.corbrp_self_clear
            || nv.codec_slots != 8
        {
            return TestResult::Fail("NVIDIA preset differs from AZX_DCAPS_PRESET_NVIDIA");
        }
        let ns = controller_preset(HDA_AMD_RADEON_VENDOR, HDA_AMD_RENOIR_HDMI_DEVICE);
        if ns.snoop != SnoopKind::Off || !ns.no_tcsel || !ns.sync_write || !ns.posfix_lpip {
            return TestResult::Fail("ATI HDMI NS preset differs from Linux");
        }
        let ati = controller_preset(HDA_AMD_RADEON_VENDOR, 0x1640);
        if ati.snoop != SnoopKind::Default || !ati.no_tcsel || ati.codec_slots != 4 {
            return TestResult::Fail("ATI HDMI generic preset differs from Linux");
        }
        if controller_preset(HDA_AMD_VENDOR, HDA_AMD_ZEN_DEVICE).snoop != SnoopKind::Ati {
            return TestResult::Fail("AMD SB preset lost its ATI snoop");
        }
        if controller_preset(HDA_AMD_VENDOR, 0x9999).snoop != SnoopKind::Default {
            return TestResult::Fail("unknown AMD fallback must not get the SB snoop write");
        }
        let intel = controller_preset(0x8086, 0x3b56);
        if intel.no_tcsel || intel.rirb_delay || intel.no_msi || intel.codec_slots != 4 {
            return TestResult::Fail("generic Intel preset differs from Linux");
        }
        TestResult::Pass
    }
    kernel_test_in!(
        "audio/hda/presets",
        native_hda_controller_presets_follow_linux
    );

    /// Linux snd_hda_id_nvhdmi: legacy and generic codec ids, the
    /// absent 0x0017, chip names, and a future id probing generic.
    /// The chmap ops: CA 0 fixed FL/FR, wider maps free.
    fn native_hda_nvhdmi_models_and_chmap() -> TestResult {
        use crate::hda_codec::{nvhdmi_chip_name, nvhdmi_model_for, NvHdmiModel};
        for (device, model, name) in [
            (0x0008u16, NvHdmiModel::Legacy, "GPU 08 HDMI/DP"),
            (0x000c, NvHdmiModel::Legacy, "MCP89 HDMI"),
            (0x001c, NvHdmiModel::Legacy, "GPU 1c HDMI/DP"),
            (0x0040, NvHdmiModel::Generic, "GPU 40 HDMI/DP"),
            (0x00a7, NvHdmiModel::Generic, "GPU a7 HDMI/DP"),
        ] {
            if nvhdmi_model_for(0x10de, device) != Some(model)
                || nvhdmi_chip_name(device) != Some(name)
            {
                return TestResult::Fail("nvhdmi model/name differs from Linux");
            }
        }
        if nvhdmi_chip_name(0x0017).is_some() || nvhdmi_model_for(0x1002, 0x0040).is_some() {
            return TestResult::Fail("nvhdmi claimed a codec Linux does not list");
        }
        if nvhdmi_model_for(0x10de, 0x00aa) != Some(NvHdmiModel::Generic) {
            return TestResult::Fail("a future NVIDIA codec must probe generic");
        }
        if !super::hdmi::nvhdmi_chmap_valid(0, &[3, 4, 0, 0, 0, 0, 0, 0])
            || super::hdmi::nvhdmi_chmap_valid(0, &[4, 3, 0, 0, 0, 0, 0, 0])
            || !super::hdmi::nvhdmi_chmap_valid(0x0b, &[3, 4, 7, 8, 5, 6, 0, 0])
        {
            return TestResult::Fail("nvhdmi chmap validation differs from Linux");
        }
        // Stereo TLV is CHMAP_FIXED (0x101), wider layouts VAR.
        if super::hdmi::chmap_tlv_nv(0x01) != Some(alloc::vec![0, 16, 0x101, 8, 3, 4]) {
            return TestResult::Fail("nvhdmi stereo chmap TLV is not fixed FL/FR");
        }
        TestResult::Pass
    }
    kernel_test_in!("audio/hda/nvhdmi", native_hda_nvhdmi_models_and_chmap);
}
