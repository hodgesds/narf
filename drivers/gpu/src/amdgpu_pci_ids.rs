// SPDX-License-Identifier: GPL-2.0-or-later
// SPDX-FileCopyrightText: NARF contributors
// Linux kernel credits: see LICENSES.md.

//! AMD PCI identities shared by built-in and loadable registration.
//!
//! Dependency-free on purpose: the built-in driver (`amdgpu.rs`, which
//! re-exports every name here so existing paths are unchanged) and the
//! loadable registration crate (`drivers/gpu/amdgpu`, module build)
//! include this same file, mirroring `intel_gpu_pci_ids.rs`. Nothing
//! here allocates; the tables are `const` and registration walks them
//! only when the driver registers (initcall built-in, module load
//! loadable) — the #1027 module-split seam for amdgpu.

// ── Vendor + device ids ────────────────────────────────────────────

/// Advanced Micro Devices, Inc. (PCI Special Interest Group ID).
pub const AMD_VENDOR: u16 = 0x1002;

// The APU device ids below are checked against the PCI SIG id database
// (`/usr/share/hwdata/pci.ids`, vendor 1002), not against amdgpu — modern
// amdgpu matches APUs by IP-discovery version and carries no id table for
// them, so a wrong constant here cannot be caught by reading the driver.
//
// Three of these were wrong and each sent a real machine down a path built
// for different silicon; the comments record what they were.

/// Phoenix HawkPoint1 (Ryzen 8040 series iGPU). GFX 11.0.1.
pub const PHOENIX_HAWKPOINT1: u16 = 0x1900;
/// Phoenix1 — **Radeon 780M**, Ryzen 7040 series. GFX 11.0.1, DCN 3.1.4.
///
/// Was labelled `STRIX_POINT` and mapped to the Strix firmware bundle. Strix
/// is 0x150E; 0x15BF is Phoenix, so every 780M laptop asked the PSP for
/// `psp_14_0_4_toc.bin` and failed firmware open before reaching DCN.
pub const PHOENIX1: u16 = 0x15BF;
/// Phoenix2 — the cut-down Phoenix die (Ryzen 7x40U low end). Same IP set.
pub const PHOENIX2: u16 = 0x15C8;
/// Strix Point (Radeon 880M / 890M). GFX **11.5.0**, DCN **3.5**,
/// PSP 14.0.0 — a different IP stack from Phoenix, not a Phoenix variant.
pub const STRIX_POINT: u16 = 0x150E;
/// Rembrandt (Radeon 680M, Ryzen 6000 series). GFX **10.3.3**
/// (`AMDGPU_FAMILY_YC`, "yellow_carp"), DCN 3.1.2 — RDNA2, one whole
/// architecture before Phoenix.
///
/// Was documented as GFX 10.3.6, which is Raphael's GC.
///
/// Was labelled `PHOENIX_DISCRETE` and mapped to the Phoenix family and
/// firmware. It is neither discrete nor Phoenix.
pub const REMBRANDT: u16 = 0x1681;
/// Raphael — the Zen4 desktop iGPU ("AMD Radeon Graphics", 2 CU): Ryzen
/// 7000 desktop, Ryzen 7045HX (Dragon Range), and Ryzen 9000 (Granite Ridge),
/// which reuses the same graphics die under the same id.
///
/// GFX **10.3.6** (`AMDGPU_FAMILY_GC_10_3_6`), DCN **3.1.5**, PSP **13.0.5**,
/// SMU 13.0.5, SDMA 5.2.6, VCN 3.1.2 — RDNA2, per `amdgpu_discovery.c`.
///
/// This is *not* the Ryzen 7040 mobile part: that is Phoenix ([`PHOENIX1`]),
/// RDNA3. Raphael was mapped to `Family::Navi3` and so given GFX11 register
/// tables and VCN 4.0.5; neither is its silicon.
pub const RAPHAEL: u16 = 0x164E;
/// Lucienne — Renoir refresh / low-cost variant (Ryzen 5000U some
/// SKUs). Same GFX9 + DCN 2.0 IP set as Renoir; uses the same
/// firmware bundle.
pub const LUCIENNE: u16 = 0x164C;
/// Barcelo — Cezanne refresh (Ryzen 5xx5U / 5xx5H series).
/// Identical IP version stack to Cezanne; green_sardine firmware.
pub const BARCELO: u16 = 0x15E7;
/// Cezanne — Ryzen 5000/6000 mobile APUs. GFX9 + DCN 2.1
/// (one step up from Renoir's DCN 2.0). PCI ID 0x1638 per
/// Linux's amdgpu.
pub const CEZANNE: u16 = 0x1638;
/// Renoir — Ryzen 4000 mobile APUs (original Vega8/9 iGPU).
/// GFX9 + DCN 2.0. PCI ID 0x1636 per Linux. The pre-audit
/// constant was 0x1638 which is actually Cezanne — fixed.
pub const RENOIR: u16 = 0x1636;

/// Navi 22 (Radeon RX 6700/6750 family).
pub const NAVI22: u16 = 0x73DF;
/// Navi 31 (Radeon RX 7900 family).
pub const NAVI31: u16 = 0x744C;
/// Navi 31 USB controller function — the GPU's xHCI function (PCI
/// class 0x0c03), not a display device. It resolves in the identity
/// table below (it *is* a Navi31 function) but is deliberately NOT
/// registered for probe: Linux's amdgpu reaches Navi31 only through
/// its VGA / display-other / accelerator class matches, never the USB
/// function, which belongs to xhci.
pub const NAVI31_USB: u16 = 0x7446;

/// Which Navi3 die a board id belongs to.
#[derive(Copy, Clone, Debug, PartialEq, Eq)]
pub enum Navi3Die {
    Navi31,
    Navi32,
    Navi33,
}

/// One Navi31/32/33 board id.
#[derive(Copy, Clone, Debug, PartialEq, Eq)]
pub struct Navi3Device {
    pub did: u16,
    pub die: Navi3Die,
    /// `pci.ids` device name.
    pub name: &'static str,
}

/// All Navi31/32/33 board ids, verified against pci.ids v2026.11.22.
/// Every entry routes to `Family::Navi3` (see `chip_info_for_pci_id`);
/// the die only selects the asic name and firmware placeholder. Lane 2
/// (`amdgpu_rdna3.rs`) may relocate this table next to the per-die IP
/// versions.
pub const NAVI3_DEVICES: &[Navi3Device] = &[
    // Navi31 — 0x744C is the already-registered RX 7900 XT/XTX/GRE.
    Navi3Device {
        did: NAVI31_USB,
        die: Navi3Die::Navi31,
        name: "Navi 31 USB",
    },
    Navi3Device {
        did: 0x7448,
        die: Navi3Die::Navi31,
        name: "Navi 31 [Radeon Pro W7900]",
    },
    Navi3Device {
        did: 0x7449,
        die: Navi3Die::Navi31,
        name: "Navi 31 [Radeon Pro W7800 48GB]",
    },
    Navi3Device {
        did: 0x744A,
        die: Navi3Die::Navi31,
        name: "Navi 31 [Radeon Pro W7900 Dual Slot]",
    },
    // pci.ids identifies 0x744B as Navi31 (Pro W7900D), not RDNA4:
    // its `amdgpu_rdna4::KICKER_DEVICES` entry is a firmware-selection
    // kicker, not a probe registration, and 0x744B is not in
    // `KNOWN_DEVICES`, so the RDNA4 lookup above cannot claim it.
    Navi3Device {
        did: 0x744B,
        die: Navi3Die::Navi31,
        name: "Navi 31 [Radeon Pro W7900D]",
    },
    Navi3Device {
        did: NAVI31,
        die: Navi3Die::Navi31,
        name: "Navi 31 [Radeon RX 7900 XT/7900 XTX/7900 GRE/7900M]",
    },
    Navi3Device {
        did: 0x745E,
        die: Navi3Die::Navi31,
        name: "Navi 31 [Radeon Pro W7800]",
    },
    // Navi32.
    Navi3Device {
        did: 0x7460,
        die: Navi3Die::Navi32,
        name: "Navi 32 GL-XL [AMD Radeon PRO V710]",
    },
    Navi3Device {
        did: 0x7461,
        die: Navi3Die::Navi32,
        name: "Navi 32 [AMD Radeon PRO V710]",
    },
    Navi3Device {
        did: 0x7470,
        die: Navi3Die::Navi32,
        name: "Navi 32 [Radeon PRO W7700]",
    },
    Navi3Device {
        did: 0x747E,
        die: Navi3Die::Navi32,
        name: "Navi 32 [Radeon RX 7700 XT / 7800 XT]",
    },
    // Navi33. 0x73F0 is not in NARF's RDNA2 table
    // (`amdgpu_rdna2.rs`), so the RDNA2 lookup above cannot claim it.
    Navi3Device {
        did: 0x73F0,
        die: Navi3Die::Navi33,
        name: "Navi 33 [Radeon RX 7600M XT]",
    },
    Navi3Device {
        did: 0x7480,
        die: Navi3Die::Navi33,
        name: "Navi 33 [Radeon RX 7600/7600 XT/7600M XT/7600S/7700S / PRO W7600]",
    },
    Navi3Device {
        did: 0x7481,
        die: Navi3Die::Navi33,
        name: "Navi 33 [Steam Machine]",
    },
    Navi3Device {
        did: 0x7483,
        die: Navi3Die::Navi33,
        name: "Navi 33 [Radeon RX 7600M/7600M XT]",
    },
    Navi3Device {
        did: 0x7487,
        die: Navi3Die::Navi33,
        name: "Navi 33 [Radeon Graphics]",
    },
    Navi3Device {
        did: 0x7489,
        die: Navi3Die::Navi33,
        name: "Navi 33 [Radeon Pro W7500]",
    },
    Navi3Device {
        did: 0x748B,
        die: Navi3Die::Navi33,
        name: "Navi 33 [Radeon Graphics]",
    },
    Navi3Device {
        did: 0x7499,
        die: Navi3Die::Navi33,
        name: "Navi 33 [Radeon RX 7400/7300/Pro W7400]",
    },
    Navi3Device {
        did: 0x749F,
        die: Navi3Die::Navi33,
        name: "Navi 33 [Radeon RX 7500]",
    },
];

/// Look up a Navi31/32/33 board id in [`NAVI3_DEVICES`].
pub fn navi3_device(did: u16) -> Option<&'static Navi3Device> {
    NAVI3_DEVICES.iter().find(|d| d.did == did)
}

/// Navi 48 (RX 9070 / 9070 XT / 9070 GRE). The PCI ID does not identify
/// the SKU's enabled topology; discovery supplies maximum geometry, while
/// enabled CU counts require GFX12's harvested-WGP register inventory.
///
/// Not an RDNA4 gate: `amdgpu_rdna4::Rdna4Chip::of` identifies the die from
/// discovery, and `amdgpu_rdna4::KNOWN_DEVICES` lists every RDNA4 board id.
pub const NAVI48: u16 = 0x7550;

/// The exact APU matches `register_pci_driver` installs, in order:
/// (bus match name, device id). Lucienne/Barcelo resolve through the
/// class-match backstop built-in and are deliberately not exact rows,
/// matching the built-in registration set.
pub const APU_EXACT_MATCHES: &[(&str, u16)] = &[
    ("amdgpu-hawkpoint", PHOENIX_HAWKPOINT1),
    ("amdgpu-phoenix1", PHOENIX1),
    ("amdgpu-phoenix2", PHOENIX2),
    ("amdgpu-strix", STRIX_POINT),
    ("amdgpu-rembrandt", REMBRANDT),
    ("amdgpu-raphael", RAPHAEL),
    ("amdgpu-cezanne", CEZANNE),
    ("amdgpu-renoir", RENOIR),
];

/// Discrete RDNA2 board ids per ASIC. `amdgpu_rdna2::Profile::pci_ids`
/// points at these arrays, so the built-in profile table and the
/// loadable registration set cannot drift.
pub const RDNA2_NAVI21_IDS: &[u16] = &[
    0x73a0, 0x73a1, 0x73a2, 0x73a3, 0x73a5, 0x73a8, 0x73a9, 0x73ab, 0x73ac, 0x73ad, 0x73ae, 0x73af,
    0x73bf,
];
pub const RDNA2_NAVI22_IDS: &[u16] = &[
    0x73c0, 0x73c1, 0x73c3, 0x73da, 0x73db, 0x73dc, 0x73dd, 0x73de, 0x73df,
];
pub const RDNA2_NAVI23_IDS: &[u16] = &[
    0x73e0, 0x73e1, 0x73e2, 0x73e3, 0x73e8, 0x73e9, 0x73ea, 0x73eb, 0x73ec, 0x73ed, 0x73ef, 0x73ff,
];
pub const RDNA2_NAVI24_IDS: &[u16] = &[0x7420, 0x7421, 0x7422, 0x7423, 0x7424, 0x743f];

/// Listed RDNA4 board ids. `amdgpu_rdna4::KNOWN_DEVICES` stays the
/// authoritative chip/name table; the registration fixture pins this
/// list to it. Unlisted RDNA4 boards reach the built-in driver through
/// its class match, which a loadable registration cannot express yet.
pub const RDNA4_KNOWN_DIDS: &[u16] = &[0x7550, 0x7551, 0x7590];

/// Every exact AMD display device id either registration form claims,
/// in built-in registration order. The Navi31 USB function
/// (`NAVI31_USB`) is excluded: it is the GPU's xHCI function, not a
/// display device. The built-in class-match backstop has no loadable
/// counterpart yet (the KABI registers exact vendor/device rows only),
/// so unlisted boards are a built-in-only remainder of #1027.
pub fn pci_matches() -> impl Iterator<Item = u16> {
    APU_EXACT_MATCHES
        .iter()
        .map(|&(_, did)| did)
        .chain(
            NAVI3_DEVICES
                .iter()
                .map(|device| device.did)
                .filter(|&did| did != NAVI31_USB),
        )
        .chain(RDNA4_KNOWN_DIDS.iter().copied())
        .chain(RDNA2_NAVI21_IDS.iter().copied())
        .chain(RDNA2_NAVI22_IDS.iter().copied())
        .chain(RDNA2_NAVI23_IDS.iter().copied())
        .chain(RDNA2_NAVI24_IDS.iter().copied())
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn pci_matches_have_no_duplicates_and_exclude_usb_function() {
        // Pairwise, allocation-free: the table is small and const.
        for (index, did) in pci_matches().enumerate() {
            assert_ne!(did, NAVI31_USB, "USB function must not be claimed");
            assert!(
                pci_matches().skip(index + 1).all(|other| other != did),
                "duplicate PCI match {did:#06x}"
            );
        }
    }

    #[test]
    fn pci_matches_cover_each_family() {
        for did in [
            PHOENIX_HAWKPOINT1,
            STRIX_POINT,
            RAPHAEL,
            NAVI22,
            NAVI31,
            NAVI48,
        ] {
            assert!(
                pci_matches().any(|other| other == did),
                "missing {did:#06x}"
            );
        }
        // 8 APU exact + 19 Navi3 display + 3 RDNA4 + 40 RDNA2.
        assert_eq!(pci_matches().count(), 70);
    }
}
