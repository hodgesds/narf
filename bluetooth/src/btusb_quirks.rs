// SPDX-License-Identifier: GPL-2.0-or-later
// SPDX-FileCopyrightText: NARF contributors
// Linux kernel credits: see LICENSES.md.

//! btusb vendor quirks — chip-specific firmware paths and behavioural
//! hacks per inbound USB VID:PID.
//!
//! References (clean-room — Linux GPL source consulted per NARF
//! 2026-05-20 relicense to GPL-2.0-or-later):
//! - `drivers/bluetooth/btusb.c` — Linux btusb chip table with
//!   `USB_DEVICE_AND_INTERFACE_INFO()` entries and
//!   `BTUSB_*` quirk flags (`BTUSB_INTEL`, `BTUSB_REALTEK`,
//!   `BTUSB_QCA_WCN6855`, `BTUSB_MEDIATEK`, `BTUSB_BCM_PATCHRAM`,
//!   `BTUSB_CSR`, `BTUSB_AMP`).
//! - `drivers/bluetooth/btintel.c` — Intel firmware-load sequence
//!   (HCI_Reset → vendor command 0xFC0D read boot params → secure
//!   send of the .sfi over 0xFC09 → Intel Reset 0xFC01 boot → .ddc
//!   over 0xFC8B). Implemented in `narf-drivers-bluetooth-btusb::btusb_intel`;
//!   this module records the identity + blob names it selects from.
//! - `drivers/bluetooth/btrtl.c` — Realtek firmware-load sequence
//!   (identify the chip from Read Local Version, read the ROM
//!   version, fetch `rtl_bt/<chip>_fw.bin` + `rtl_bt/<chip>_config.bin`,
//!   send via vendor command 0xFC20).
//! - `drivers/bluetooth/btusb.c` — Qualcomm WCN6855 USB DFU load
//!   (vendor control requests for metadata/header, then bulk-OUT).
//! - `drivers/bluetooth/btmtk.{c,h}` — MediaTek 7921/7922 firmware
//!   load via WMT command sequence.
//!
//! ## Surface
//!
//! - [`Quirk`] enum — the chip family.
//! - [`identify`] — VID:PID → `Option<Quirk>` from the static tables
//!   plus Linux's vendor-wide Realtek match.
//! - [`firmware_paths`] — the (firmware, config) blob basenames the
//!   Linux upstream looks up. Per-vendor format documented inline.

extern crate alloc;

use alloc::vec::Vec;

/// Chip-family quirk classification. One per upstream `BTUSB_*` flag
/// that affects the host-side bring-up path. CSR is included for the
/// "fake CSR" clones whose USB descriptor lies about the chip ID —
/// distinguished by `bcdDevice == 0x0867` (Linux btusb commit
/// e51eaa7a51b2).
#[derive(Copy, Clone, Debug, PartialEq, Eq)]
pub enum Quirk {
    /// Intel AX2xx series — vendor command 0xFC09 / 0xFC01.
    Intel,
    /// Realtek RTL8761/RTL8852 — vendor command 0xFC20 / 0xFC6D.
    Realtek,
    /// Qualcomm Rome USB DFU (short rampatch headers).
    QualcommRome,
    /// Qualcomm WCN6855 and WCN785x USB DFU.
    QualcommWcn6855,
    /// MediaTek MT7663 / MT7668 and MT7921 / MT7922 / MT7925 — WMT
    /// command 0xFC6F.
    MediaTek,
    /// Broadcom patchram (BCM20702, BCM43142, BCM4335, …) — `.hcd`
    /// patch RAM upload.
    Broadcom,
    /// Cambridge Silicon Radio (CSR8510). Some clones spoof the VID
    /// (0x0a12:0x0001) but report bcdDevice 0x0867 — "fake CSR".
    Csr,
    /// Marvell SD8897 USB.
    Marvell,
}

/// Match record for a single (vendor, product) combination.
#[derive(Copy, Clone, Debug, PartialEq, Eq)]
pub struct QuirkMatch {
    pub vendor: u16,
    pub product: u16,
    pub quirk: Quirk,
}

const fn usb_id(vendor: u16, product: u16, quirk: Quirk) -> QuirkMatch {
    QuirkMatch {
        vendor,
        product,
        quirk,
    }
}

/// Static quirk table. The list is far from exhaustive; the entries
/// here are the ones every recent Linux release matches plus the two
/// NARF bring-up targets (Zen2 Renoir = Intel AX200, Phoenix
/// HawkPoint1 = MT7922).
///
/// Linux reference: `drivers/bluetooth/btusb.c`, `btusb_table[]`.
pub const QUIRK_TABLE: &[QuirkMatch] = &[
    // Intel AX2xx (BTUSB_INTEL_COMBINED).
    QuirkMatch {
        vendor: 0x8087,
        product: 0x0026,
        quirk: Quirk::Intel,
    },
    QuirkMatch {
        vendor: 0x8087,
        product: 0x0029,
        quirk: Quirk::Intel,
    },
    QuirkMatch {
        vendor: 0x8087,
        product: 0x0032,
        quirk: Quirk::Intel,
    }, // AX210
    QuirkMatch {
        vendor: 0x8087,
        product: 0x0033,
        quirk: Quirk::Intel,
    }, // AX211
    QuirkMatch {
        vendor: 0x8087,
        product: 0x0036,
        quirk: Quirk::Intel,
    }, // BE200
    // The rest of Linux v6.18 `quirks_table[]`'s BTUSB_INTEL_COMBINED
    // rows: the TLV parts (0x0025 ThP, 0x0035, 0x0037–0x0039), the
    // legacy bootloader parts 0x0a2b (SfP / WsP) and 0x0aaa (JfP),
    // and the legacy ROM parts 0x07dc / 0x0a2a / 0x0aa7 patched from
    // `.bseq` files. The loader tells the families apart by the Read
    // Version reply, as Linux does, not by PID.
    usb_id(0x8087, 0x0025, Quirk::Intel),
    usb_id(0x8087, 0x0035, Quirk::Intel),
    usb_id(0x8087, 0x0037, Quirk::Intel),
    usb_id(0x8087, 0x0038, Quirk::Intel),
    usb_id(0x8087, 0x0039, Quirk::Intel),
    usb_id(0x8087, 0x0a2b, Quirk::Intel),
    usb_id(0x8087, 0x0aaa, Quirk::Intel),
    usb_id(0x8087, 0x07dc, Quirk::Intel),
    usb_id(0x8087, 0x0a2a, Quirk::Intel),
    usb_id(0x8087, 0x0aa7, Quirk::Intel),
    // Realtek RTL8761/RTL8821/RTL8852.
    QuirkMatch {
        vendor: 0x0bda,
        product: 0x8771,
        quirk: Quirk::Realtek,
    }, // RTL8761B
    QuirkMatch {
        vendor: 0x0bda,
        product: 0xb852,
        quirk: Quirk::Realtek,
    }, // RTL8852A
    QuirkMatch {
        vendor: 0x0bda,
        product: 0xc852,
        quirk: Quirk::Realtek,
    }, // RTL8852C
    QuirkMatch {
        vendor: 0x0bda,
        product: 0xc123,
        quirk: Quirk::Realtek,
    }, // RTL8761
    QuirkMatch {
        vendor: 0x13d3,
        product: 0x3548,
        quirk: Quirk::Realtek,
    },
    // 2026-12-14: mapped USB IDs from Linux v6.16 drivers/bluetooth/btusb.c
    // (C) 2005-2008 Marcel Holtmann, GPL-2.0-or-later, into the NARF
    // bluetooth/src/btusb_quirks.rs table (github.com/hodgesds/narf@b4c08b627).
    // https://github.com/torvalds/linux/blob/v6.16/drivers/bluetooth/btusb.c
    // Rome. Only these exact VID:PID pairs use the vendor setup.
    usb_id(0x0cf3, 0x535b, Quirk::QualcommRome),
    usb_id(0x0cf3, 0xe007, Quirk::QualcommRome),
    usb_id(0x0cf3, 0xe009, Quirk::QualcommRome),
    usb_id(0x0cf3, 0xe010, Quirk::QualcommRome),
    usb_id(0x0cf3, 0xe300, Quirk::QualcommRome),
    usb_id(0x0cf3, 0xe301, Quirk::QualcommRome),
    usb_id(0x0cf3, 0xe360, Quirk::QualcommRome),
    usb_id(0x0cf3, 0xe500, Quirk::QualcommRome),
    usb_id(0x0489, 0xe092, Quirk::QualcommRome),
    usb_id(0x0489, 0xe09f, Quirk::QualcommRome),
    usb_id(0x0489, 0xe0a2, Quirk::QualcommRome),
    usb_id(0x04ca, 0x3011, Quirk::QualcommRome),
    usb_id(0x04ca, 0x3015, Quirk::QualcommRome),
    usb_id(0x04ca, 0x3016, Quirk::QualcommRome),
    usb_id(0x04ca, 0x301a, Quirk::QualcommRome),
    usb_id(0x04ca, 0x3021, Quirk::QualcommRome),
    usb_id(0x13d3, 0x3491, Quirk::QualcommRome),
    usb_id(0x13d3, 0x3496, Quirk::QualcommRome),
    usb_id(0x13d3, 0x3501, Quirk::QualcommRome),
    // WCN785x uses the WCN6855 setup flag upstream.
    usb_id(0x0cf3, 0xe700, Quirk::QualcommWcn6855),
    usb_id(0x0489, 0xe0fc, Quirk::QualcommWcn6855),
    usb_id(0x0489, 0xe0f3, Quirk::QualcommWcn6855),
    usb_id(0x0489, 0xe100, Quirk::QualcommWcn6855),
    usb_id(0x0489, 0xe103, Quirk::QualcommWcn6855),
    usb_id(0x0489, 0xe10a, Quirk::QualcommWcn6855),
    usb_id(0x0489, 0xe10d, Quirk::QualcommWcn6855),
    usb_id(0x0489, 0xe11b, Quirk::QualcommWcn6855),
    usb_id(0x0489, 0xe11c, Quirk::QualcommWcn6855),
    usb_id(0x0489, 0xe11f, Quirk::QualcommWcn6855),
    usb_id(0x0489, 0xe141, Quirk::QualcommWcn6855),
    usb_id(0x0489, 0xe14a, Quirk::QualcommWcn6855),
    usb_id(0x0489, 0xe14b, Quirk::QualcommWcn6855),
    usb_id(0x0489, 0xe14d, Quirk::QualcommWcn6855),
    usb_id(0x13d3, 0x3623, Quirk::QualcommWcn6855),
    usb_id(0x13d3, 0x3624, Quirk::QualcommWcn6855),
    usb_id(0x2c7c, 0x0130, Quirk::QualcommWcn6855),
    usb_id(0x2c7c, 0x0131, Quirk::QualcommWcn6855),
    usb_id(0x2c7c, 0x0132, Quirk::QualcommWcn6855),
    // Remaining USI, Lite-On and Foxconn WCN6855 IDs in the same table.
    usb_id(0x10ab, 0x9409, Quirk::QualcommWcn6855),
    usb_id(0x10ab, 0x9108, Quirk::QualcommWcn6855),
    usb_id(0x10ab, 0x9109, Quirk::QualcommWcn6855),
    usb_id(0x10ab, 0x9208, Quirk::QualcommWcn6855),
    usb_id(0x10ab, 0x9209, Quirk::QualcommWcn6855),
    usb_id(0x10ab, 0x9308, Quirk::QualcommWcn6855),
    usb_id(0x10ab, 0x9408, Quirk::QualcommWcn6855),
    usb_id(0x10ab, 0x9508, Quirk::QualcommWcn6855),
    usb_id(0x10ab, 0x9509, Quirk::QualcommWcn6855),
    usb_id(0x10ab, 0x9608, Quirk::QualcommWcn6855),
    usb_id(0x10ab, 0x9609, Quirk::QualcommWcn6855),
    usb_id(0x10ab, 0x9f09, Quirk::QualcommWcn6855),
    usb_id(0x04ca, 0x3022, Quirk::QualcommWcn6855),
    usb_id(0x0489, 0xe0e1, Quirk::QualcommWcn6855),
    usb_id(0x0489, 0xe0ea, Quirk::QualcommWcn6855),
    usb_id(0x0489, 0xe0ec, Quirk::QualcommWcn6855),
    usb_id(0x04ca, 0x3023, Quirk::QualcommWcn6855),
    usb_id(0x04ca, 0x3024, Quirk::QualcommWcn6855),
    usb_id(0x04ca, 0x3a22, Quirk::QualcommWcn6855),
    usb_id(0x04ca, 0x3a24, Quirk::QualcommWcn6855),
    usb_id(0x04ca, 0x3a26, Quirk::QualcommWcn6855),
    usb_id(0x04ca, 0x3a27, Quirk::QualcommWcn6855),
    // Qualcomm WCN6855.
    QuirkMatch {
        vendor: 0x10ab,
        product: 0x9309,
        quirk: Quirk::QualcommWcn6855,
    }, // USI WCN6855 2.1 bring-up target
    // Further WCN6855 module IDs from Linux btusb.c quirks_table
    // (BTUSB_QCA_WCN6855 | BTUSB_WIDEBAND_SPEECH): QCNFA765-class
    // modules enumerate under these OEM IDs and need the same DFU
    // rampatch/NVM setup; without the quirk they bind generic HCI
    // in ROM state (issue #3748).
    QuirkMatch {
        vendor: 0x0489,
        product: 0xe0c7,
        quirk: Quirk::QualcommWcn6855,
    },
    QuirkMatch {
        vendor: 0x0489,
        product: 0xe0c9,
        quirk: Quirk::QualcommWcn6855,
    },
    QuirkMatch {
        vendor: 0x0489,
        product: 0xe0ca,
        quirk: Quirk::QualcommWcn6855,
    },
    QuirkMatch {
        vendor: 0x0489,
        product: 0xe0cb,
        quirk: Quirk::QualcommWcn6855,
    },
    QuirkMatch {
        vendor: 0x0489,
        product: 0xe0cc,
        quirk: Quirk::QualcommWcn6855,
    },
    QuirkMatch {
        vendor: 0x0489,
        product: 0xe0ce,
        quirk: Quirk::QualcommWcn6855,
    },
    QuirkMatch {
        vendor: 0x0489,
        product: 0xe0d0,
        quirk: Quirk::QualcommWcn6855,
    },
    QuirkMatch {
        vendor: 0x0489,
        product: 0xe0d6,
        quirk: Quirk::QualcommWcn6855,
    },
    QuirkMatch {
        vendor: 0x0489,
        product: 0xe0de,
        quirk: Quirk::QualcommWcn6855,
    },
    QuirkMatch {
        vendor: 0x0489,
        product: 0xe0df,
        quirk: Quirk::QualcommWcn6855,
    },
    QuirkMatch {
        vendor: 0x0489,
        product: 0xe0e3,
        quirk: Quirk::QualcommWcn6855,
    },
    QuirkMatch {
        vendor: 0x0cf3,
        product: 0xe600,
        quirk: Quirk::QualcommWcn6855,
    },
    QuirkMatch {
        vendor: 0x28de,
        product: 0x1401,
        quirk: Quirk::QualcommWcn6855,
    },
    // Linux v6.16 btusb.c MT7920/21/22/25 USB module IDs (reference above).
    // Includes 0489:e0cd/e0e0, not Qualcomm. Like Linux btmtk.c the
    // loader still requires supported silicon reported by the register.
    usb_id(0x0489, 0xe134, Quirk::MediaTek),
    usb_id(0x13d3, 0x3620, Quirk::MediaTek),
    usb_id(0x13d3, 0x3621, Quirk::MediaTek),
    usb_id(0x13d3, 0x3622, Quirk::MediaTek),
    usb_id(0x0489, 0xe0c8, Quirk::MediaTek),
    usb_id(0x0489, 0xe0cd, Quirk::MediaTek),
    usb_id(0x0489, 0xe0e0, Quirk::MediaTek),
    usb_id(0x0489, 0xe0f2, Quirk::MediaTek),
    usb_id(0x04ca, 0x3802, Quirk::MediaTek),
    usb_id(0x0e8d, 0x0608, Quirk::MediaTek),
    usb_id(0x13d3, 0x3564, Quirk::MediaTek),
    usb_id(0x13d3, 0x3567, Quirk::MediaTek),
    // Linux v6.18 MT7615E / MT7663 / MT7668 rows (BTUSB_MEDIATEK),
    // loaded from the legacy mt7663pr2h.bin / mt7668pr2h.bin patches.
    usb_id(0x13d3, 0x3560, Quirk::MediaTek),
    usb_id(0x043e, 0x310c, Quirk::MediaTek),
    usb_id(0x04ca, 0x3801, Quirk::MediaTek),
    usb_id(0x043e, 0x3109, Quirk::MediaTek),
    // Linux v6.18 MT7922A / MT7925 OEM rows (BTUSB_MEDIATEK).
    usb_id(0x13d3, 0x3633, Quirk::MediaTek),
    usb_id(0x0489, 0xe14e, Quirk::MediaTek),
    usb_id(0x13d3, 0x3627, Quirk::MediaTek),
    usb_id(0x2c7c, 0x7009, Quirk::MediaTek),
    usb_id(0x13d3, 0x3576, Quirk::MediaTek),
    usb_id(0x13d3, 0x3578, Quirk::MediaTek),
    usb_id(0x13d3, 0x3583, Quirk::MediaTek),
    usb_id(0x13d3, 0x3606, Quirk::MediaTek),
    usb_id(0x0489, 0xe0d9, Quirk::MediaTek),
    usb_id(0x0489, 0xe0e2, Quirk::MediaTek),
    usb_id(0x0489, 0xe0e4, Quirk::MediaTek),
    usb_id(0x0489, 0xe0f1, Quirk::MediaTek),
    usb_id(0x0489, 0xe0f5, Quirk::MediaTek),
    usb_id(0x0489, 0xe0f6, Quirk::MediaTek),
    usb_id(0x0489, 0xe102, Quirk::MediaTek),
    usb_id(0x0489, 0xe152, Quirk::MediaTek),
    usb_id(0x0489, 0xe153, Quirk::MediaTek),
    usb_id(0x04ca, 0x3804, Quirk::MediaTek),
    usb_id(0x04ca, 0x38e4, Quirk::MediaTek),
    usb_id(0x13d3, 0x3568, Quirk::MediaTek),
    usb_id(0x13d3, 0x3584, Quirk::MediaTek),
    usb_id(0x13d3, 0x3605, Quirk::MediaTek),
    usb_id(0x13d3, 0x3607, Quirk::MediaTek),
    usb_id(0x13d3, 0x3614, Quirk::MediaTek),
    usb_id(0x13d3, 0x3615, Quirk::MediaTek),
    usb_id(0x35f5, 0x7922, Quirk::MediaTek),
    usb_id(0x0489, 0xe111, Quirk::MediaTek),
    usb_id(0x0489, 0xe113, Quirk::MediaTek),
    usb_id(0x0489, 0xe118, Quirk::MediaTek),
    usb_id(0x0489, 0xe11e, Quirk::MediaTek),
    usb_id(0x0489, 0xe124, Quirk::MediaTek),
    usb_id(0x0489, 0xe139, Quirk::MediaTek),
    usb_id(0x0489, 0xe14f, Quirk::MediaTek),
    usb_id(0x0489, 0xe150, Quirk::MediaTek),
    usb_id(0x0489, 0xe151, Quirk::MediaTek),
    usb_id(0x13d3, 0x3602, Quirk::MediaTek),
    usb_id(0x13d3, 0x3603, Quirk::MediaTek),
    usb_id(0x13d3, 0x3608, Quirk::MediaTek),
    usb_id(0x13d3, 0x3613, Quirk::MediaTek),
    usb_id(0x13d3, 0x3628, Quirk::MediaTek),
    usb_id(0x13d3, 0x3630, Quirk::MediaTek),
    // MediaTek MT7921 / MT7922. Linux matches vendor 0e8d with the
    // Bluetooth interface triple; its USB PID need not equal the chip ID.
    QuirkMatch {
        vendor: 0x0e8d,
        product: 0x0616,
        quirk: Quirk::MediaTek,
    }, // MT7922 USB alias; native setup verifies the chip register.
    QuirkMatch {
        vendor: 0x0e8d,
        product: 0x7961,
        quirk: Quirk::MediaTek,
    }, // MT7921
    QuirkMatch {
        vendor: 0x0e8d,
        product: 0x7922,
        quirk: Quirk::MediaTek,
    }, // MT7922
    QuirkMatch {
        vendor: 0x13d3,
        product: 0x3563,
        quirk: Quirk::MediaTek,
    }, // OEM PID: select firmware using the actual chip register.
    QuirkMatch {
        vendor: 0x13d3,
        product: 0x3604,
        quirk: Quirk::MediaTek,
    }, // MT7925 IMC Networks / AzureWave
    // MT7922 OEM modules (Linux btusb.c quirks_table, BTUSB_MEDIATEK |
    // BTUSB_WIDEBAND_SPEECH): the USB PID is the module vendor's, not
    // the chip's — btusb_mtk verifies the chip-id register instead.
    QuirkMatch {
        vendor: 0x13d3,
        product: 0x3585,
        quirk: Quirk::MediaTek,
    }, // MT7922 IMC Networks
    QuirkMatch {
        vendor: 0x13d3,
        product: 0x3610,
        quirk: Quirk::MediaTek,
    }, // MT7922 IMC Networks
    QuirkMatch {
        vendor: 0x0489,
        product: 0xe0d8,
        quirk: Quirk::MediaTek,
    }, // MT7922A Foxconn
    QuirkMatch {
        vendor: 0x0489,
        product: 0xe170,
        quirk: Quirk::MediaTek,
    }, // MT7922 Foxconn
    // Broadcom BCM4377/4378 (Apple Silicon — uncommon on x86 NARF).
    QuirkMatch {
        vendor: 0x0a5c,
        product: 0x6410,
        quirk: Quirk::Broadcom,
    },
    // CSR8510 official + clones.
    QuirkMatch {
        vendor: 0x0a12,
        product: 0x0001,
        quirk: Quirk::Csr,
    },
    // Marvell SD8897 USB.
    QuirkMatch {
        vendor: 0x1286,
        product: 0x2044,
        quirk: Quirk::Marvell,
    },
];

/// `bInterfaceClass` of a vendor-specific interface.
pub const USB_CLASS_VENDOR_SPEC: u8 = 0xFF;

/// Vendors whose Broadcom-based controllers expose the HCI
/// interface as vendor class 0xFF / 0x01 / 0x01: Linux v6.18
/// `drivers/bluetooth/btusb.c` `btusb_table[]`
/// `USB_VENDOR_AND_INTERFACE_INFO(vid, 0xff, 0x01, 0x01)` rows with
/// `BTUSB_BCM_PATCHRAM` (Foxconn/Lenovo, HTC, Foxconn - Hon Hai,
/// Lite-On, Broadcom, ASUSTek, Belkin, IMC Networks, Dell, Toshiba).
pub const BCM_PATCHRAM_VENDORS: &[u16] = &[
    0x105b, 0x0bb4, 0x0489, 0x04ca, 0x0a5c, 0x0b05, 0x050d, 0x13d3, 0x413c, 0x0930,
];

/// Devices Linux binds by `USB_DEVICE()` whatever their interface
/// class, with the family it gives them: BCM20702B0 (Dynex/Insignia)
/// is patched; the Broadcom SoftSailing part that reports a
/// vendor-specific class, the MediaTek MT76x0E and the Apple
/// MacBook / iMac / Mac mini Broadcom parts run as plain HCI. Linux
/// lists these rows ahead of its vendor-wide rows, so they win over
/// [`MEDIATEK_VENDOR`] and [`APPLE_VENDOR`].
pub const VENDOR_CLASS_DEVICES: &[(u16, u16, Option<Quirk>)] = &[
    (0x19ff, 0x0239, Some(Quirk::Broadcom)),
    (0x0a5c, 0x21e1, None),
    (0x0e8d, 0x763f, None),
    (0x05ac, 0x8213, None),
    (0x05ac, 0x8215, None),
    (0x05ac, 0x8218, None),
    (0x05ac, 0x821b, None),
    (0x05ac, 0x821f, None),
    (0x05ac, 0x821a, None),
    (0x05ac, 0x8281, None),
];

/// Apple. Linux `btusb_table[]` binds every Apple vendor-class
/// (0xFF / 0x01 / 0x01) interface as `BTUSB_BCM_APPLE`: a Broadcom
/// controller whose firmware is already final, so
/// `btbcm_setup_apple` only resets it and reads informational
/// version reports. narf runs these as plain HCI.
pub const APPLE_VENDOR: u16 = 0x05ac;

/// MediaTek. Linux `btusb_table[]`
/// `USB_VENDOR_AND_INTERFACE_INFO(0x0e8d, 0xe0, 0x01, 0x01)` sends
/// every MediaTek Bluetooth-class interface to the MediaTek loader,
/// which identifies the chip from its own register.
pub const MEDIATEK_VENDOR: u16 = 0x0e8d;

/// Whether btusb takes a vendor-class (0xFF / 0x01 / 0x01)
/// interface of this device as its HCI interface, as Linux's
/// `btusb_table` does for [`BCM_PATCHRAM_VENDORS`], [`APPLE_VENDOR`]
/// and [`VENDOR_CLASS_DEVICES`]. Every other device must use the
/// Bluetooth class 0xE0 / 0x01 / 0x01.
pub fn accepts_vendor_class(vendor: u16, product: u16) -> bool {
    BCM_PATCHRAM_VENDORS.contains(&vendor)
        || vendor == APPLE_VENDOR
        || VENDOR_CLASS_DEVICES
            .iter()
            .any(|(v, p, _)| *v == vendor && *p == product)
}

/// Match a device by its IDs and the class of the HCI interface
/// btusb bound. A vendor-class interface is Broadcom patchram unless
/// [`VENDOR_CLASS_DEVICES`] says otherwise (Linux checks the
/// `USB_DEVICE()` rows before the vendor rows), and an Apple one is
/// plain HCI; a Bluetooth-class interface goes through [`identify`].
pub fn identify_interface(vendor: u16, product: u16, interface_class: u8) -> Option<Quirk> {
    if let Some((_, _, quirk)) = VENDOR_CLASS_DEVICES
        .iter()
        .find(|(v, p, _)| *v == vendor && *p == product)
    {
        return *quirk;
    }
    if interface_class == USB_CLASS_VENDOR_SPEC && BCM_PATCHRAM_VENDORS.contains(&vendor) {
        return Some(Quirk::Broadcom);
    }
    identify(vendor, product)
}

/// Realtek controllers sold under other vendors' IDs (and Realtek's
/// own explicitly listed parts): every `USB_DEVICE(...)` row Linux
/// v6.18 `drivers/bluetooth/btusb.c` `quirks_table[]` marks
/// `BTUSB_REALTEK`. The Realtek loader picks firmware from the
/// controller's own version report, so a row here only has to route
/// the part to it.
pub const REALTEK_USB_IDS: &[(u16, u16)] = &[
    (0x0489, 0xe085),
    (0x0489, 0xe08b),
    (0x0489, 0xe122),
    (0x0489, 0xe123),
    (0x0489, 0xe125),
    (0x0489, 0xe130),
    (0x04c5, 0x161f),
    (0x04c5, 0x165c),
    (0x04c5, 0x1675),
    (0x04ca, 0x4005),
    (0x04ca, 0x4006),
    (0x04ca, 0x4007),
    (0x04f2, 0xb49f),
    (0x0930, 0x021d),
    (0x0b05, 0x17dc),
    (0x0b05, 0x185c),
    (0x0b05, 0x18ef),
    (0x0b05, 0x190e),
    (0x0bda, 0x2852),
    (0x0bda, 0x385a),
    (0x0bda, 0x4852),
    (0x0bda, 0x4853),
    (0x0bda, 0x8520),
    (0x0bda, 0x8771),
    (0x0bda, 0x887b),
    (0x0bda, 0x8922),
    (0x0bda, 0xb009),
    (0x0bda, 0xb00c),
    (0x0bda, 0xb850),
    (0x0bda, 0xb85b),
    (0x0bda, 0xc123),
    (0x0bda, 0xc822),
    (0x0bda, 0xc852),
    (0x0cb5, 0xc547),
    (0x0cb8, 0xc549),
    (0x0cb8, 0xc558),
    (0x0cb8, 0xc559),
    (0x1358, 0xc123),
    (0x13d3, 0x3394),
    (0x13d3, 0x3410),
    (0x13d3, 0x3414),
    (0x13d3, 0x3416),
    (0x13d3, 0x3458),
    (0x13d3, 0x3459),
    (0x13d3, 0x3461),
    (0x13d3, 0x3462),
    (0x13d3, 0x3494),
    (0x13d3, 0x3526),
    (0x13d3, 0x3529),
    (0x13d3, 0x3548),
    (0x13d3, 0x3549),
    (0x13d3, 0x3553),
    (0x13d3, 0x3555),
    (0x13d3, 0x3570),
    (0x13d3, 0x3571),
    (0x13d3, 0x3572),
    (0x13d3, 0x3586),
    (0x13d3, 0x3587),
    (0x13d3, 0x3591),
    (0x13d3, 0x3592),
    (0x13d3, 0x3600),
    (0x13d3, 0x3601),
    (0x13d3, 0x3616),
    (0x13d3, 0x3617),
    (0x13d3, 0x3618),
    (0x2001, 0x332a),
    (0x2357, 0x0604),
    (0x2550, 0x8761),
    (0x2b89, 0x8761),
    (0x2ff8, 0x3051),
    (0x2ff8, 0xb011),
    (0x3625, 0x010b),
    (0x6655, 0x8771),
    (0x7392, 0xa611),
    (0x7392, 0xc611),
];

/// Vendor ID whose every Bluetooth interface (class 0xE0 / 0x01 /
/// 0x01) Linux routes to the Realtek loader:
/// `USB_VENDOR_AND_INTERFACE_INFO(0x0bda, 0xe0, 0x01, 0x01)`.
pub const REALTEK_VENDOR: u16 = 0x0bda;

/// Match the VID:PID of a Bluetooth interface (class 0xE0 / 0x01 /
/// 0x01, the only interfaces btusb binds) against the quirk table,
/// then the Linux Realtek rows: the explicit [`REALTEK_USB_IDS`] and
/// the vendor-wide [`REALTEK_VENDOR`] match, then the vendor-wide
/// [`MEDIATEK_VENDOR`] match (except the MT76x0E row Linux lists
/// first with no quirk).
#[inline]
pub fn identify(vendor: u16, product: u16) -> Option<Quirk> {
    if let Some(q) = QUIRK_TABLE
        .iter()
        .find(|q| q.vendor == vendor && q.product == product)
    {
        return Some(q.quirk);
    }
    if vendor == REALTEK_VENDOR || REALTEK_USB_IDS.contains(&(vendor, product)) {
        return Some(Quirk::Realtek);
    }
    if vendor == MEDIATEK_VENDOR
        && !VENDOR_CLASS_DEVICES
            .iter()
            .any(|(v, p, _)| *v == vendor && *p == product)
    {
        return Some(Quirk::MediaTek);
    }
    None
}

/// Identify a "fake CSR" clone — VID/PID match a real CSR8510 but the
/// device descriptor reports an out-of-band `bcdDevice`. Linux btusb
/// `btusb_check_bdaddr()` rejects these because their BD_ADDR is a
/// fixed string. Returning true here tells the controller-supervisor
/// to skip the BD_ADDR check and mint a random address.
#[inline]
pub fn is_fake_csr(vendor: u16, product: u16, bcd_device: u16) -> bool {
    vendor == 0x0a12
        && product == 0x0001
        && (bcd_device == 0x0867 || bcd_device == 0x1915 || bcd_device == 0x2520)
}

/// Per-quirk firmware blob basenames. `(firmware, config)` — the
/// config slot is `None` when the vendor only ships one file. Names
/// match the Linux blobs in `/lib/firmware/` so userspace can share
/// the cache.
///
/// Caller must concatenate the vendor's prefix (`intel/`, `rtl_bt/`,
/// `qca/`, `mediatek/`, `brcm/`, …) when actually hitting the FS.
pub fn firmware_paths(quirk: Quirk) -> Vec<(&'static str, Option<&'static str>)> {
    let mut out = Vec::new();
    match quirk {
        Quirk::Intel => {
            // .sfi + .ddc per upstream btintel naming. AX210 / AX211
            // both stage from these same families.
            out.push(("ibt-0040-1050.sfi", Some("ibt-0040-1050.ddc")));
            out.push(("ibt-0041-0041.sfi", Some("ibt-0041-0041.ddc")));
        }
        Quirk::Realtek => {
            // Every USB row of Linux's `btrtl.c` `ic_id_table`, in
            // table order. The loader picks the row from the
            // controller's Read Local Version report, so every name
            // a USB part can select must be resolvable here.
            out.push(("rtl8723a_fw.bin", None));
            out.push(("rtl8723b_fw.bin", Some("rtl8723b_config.bin")));
            out.push(("rtl8723d_fw.bin", Some("rtl8723d_config.bin")));
            out.push(("rtl8821a_fw.bin", Some("rtl8821a_config.bin")));
            out.push(("rtl8821c_fw.bin", Some("rtl8821c_config.bin")));
            out.push(("rtl8761a_fw.bin", Some("rtl8761a_config.bin")));
            out.push(("rtl8761bu_fw.bin", Some("rtl8761bu_config.bin")));
            out.push(("rtl8761cu_fw.bin", Some("rtl8761cu_config.bin")));
            out.push(("rtl8822cu_fw.bin", Some("rtl8822cu_config.bin")));
            out.push(("rtl8822b_fw.bin", Some("rtl8822b_config.bin")));
            out.push(("rtl8852au_fw.bin", Some("rtl8852au_config.bin")));
            out.push(("rtl8852bu_fw.bin", Some("rtl8852bu_config.bin")));
            // 8852C tries the `_v2` file first (`btrtl_initialize`).
            out.push(("rtl8852cu_fw_v2.bin", Some("rtl8852cu_config.bin")));
            out.push(("rtl8852cu_fw.bin", Some("rtl8852cu_config.bin")));
            out.push(("rtl8851bu_fw.bin", Some("rtl8851bu_config.bin")));
            out.push(("rtl8922au_fw.bin", Some("rtl8922au_config.bin")));
            out.push(("rtl8852btu_fw.bin", Some("rtl8852btu_config.bin")));
        }
        Quirk::QualcommRome => {
            out.push(("rampatch_usb_00000100.bin", Some("nvm_usb_00000100.bin")));
            out.push(("rampatch_usb_00000101.bin", Some("nvm_usb_00000101.bin")));
            out.push(("rampatch_usb_00000200.bin", Some("nvm_usb_00000200.bin")));
            out.push(("rampatch_usb_00000201.bin", Some("nvm_usb_00000201.bin")));
            out.push(("rampatch_usb_00000300.bin", Some("nvm_usb_00000300.bin")));
            out.push(("rampatch_usb_00000302.bin", Some("nvm_usb_00000302.bin")));
        }
        Quirk::QualcommWcn6855 => {
            // USB rampatch + NVM pairs. Runtime code selects by the
            // controller-reported ROM version and may add `_gf` and
            // board-ID suffixes to the NVM basename.
            out.push(("rampatch_usb_00130100.bin", Some("nvm_usb_00130100.bin")));
            out.push(("rampatch_usb_00130200.bin", Some("nvm_usb_00130200.bin")));
            out.push(("rampatch_usb_00130201.bin", Some("nvm_usb_00130201.bin")));
            out.push(("rampatch_usb_00190200.bin", Some("nvm_usb_00190200.bin")));
        }
        Quirk::MediaTek => {
            // BT_RAM_CODE_MT*.bin per btmtk WMT load, then the
            // MT7663 / MT7668 legacy patches (`FIRMWARE_MT7663/8`).
            out.push(("BT_RAM_CODE_MT7961_1_2_hdr.bin", None));
            out.push(("BT_RAM_CODE_MT7922_1_1_hdr.bin", None));
            out.push(("mt7663pr2h.bin", None));
            out.push(("mt7668pr2h.bin", None));
        }
        Quirk::Broadcom => {
            // `.hcd` patches are named at runtime from the chip and
            // the USB IDs the controller reports
            // (`brcm/<chip>-<vid>-<pid>.hcd`, then
            // `brcm/BCM-<vid>-<pid>.hcd`); no fixed list applies.
        }
        Quirk::Csr => {
            // CSR8510 has on-chip firmware; no host blob.
        }
        Quirk::Marvell => {
            out.push(("mrvl/sd8897_uapsta.bin", None));
        }
    }
    out
}

/// Result of an early-boot vendor probe. The controller supervisor
/// fills `bd_addr` once it has issued `HCI_Read_BD_ADDR`; quirks
/// that need a vendor command to retrieve the BD_ADDR (Intel post-
/// firmware) set this from the vendor event payload instead.
#[derive(Copy, Clone, Debug, Default, PartialEq, Eq)]
pub struct VendorIdentity {
    pub quirk: Option<Quirk>,
    pub bd_addr: Option<[u8; 6]>,
    pub bcd_device: u16,
    pub vendor: u16,
    pub product: u16,
}

impl VendorIdentity {
    /// Build from a USB device descriptor's idVendor/idProduct/bcdDevice
    /// (USB 2.0 §9.6.1).
    pub fn from_descriptor(vendor: u16, product: u16, bcd_device: u16) -> Self {
        Self {
            quirk: identify(vendor, product),
            bd_addr: None,
            bcd_device,
            vendor,
            product,
        }
    }

    /// Whether the controller should skip the post-boot BD_ADDR sanity
    /// check (used for fake CSR clones that hardcode 00:00:00:00:5A:AD).
    pub fn skip_bdaddr_check(&self) -> bool {
        is_fake_csr(self.vendor, self.product, self.bcd_device)
    }
}

#[cfg(test)]
mod selftest {
    use super::*;
    const _: () = assert!(QUIRK_TABLE.len() > 10);
    // Every WCN6855 OEM ID above must resolve to the QCA quirk
    // (issue #3748); a typo'd PID would silently bind generic.
    const _: () = {
        let ids: [(u16, u16); 13] = [
            (0x0489, 0xe0c7),
            (0x0489, 0xe0c9),
            (0x0489, 0xe0ca),
            (0x0489, 0xe0cb),
            (0x0489, 0xe0cc),
            (0x0489, 0xe0ce),
            (0x0489, 0xe0d0),
            (0x0489, 0xe0d6),
            (0x0489, 0xe0de),
            (0x0489, 0xe0df),
            (0x0489, 0xe0e3),
            (0x0cf3, 0xe600),
            (0x28de, 0x1401),
        ];
        let mut i = 0;
        while i < ids.len() {
            let mut j = 0;
            let mut found = false;
            while j < QUIRK_TABLE.len() {
                if QUIRK_TABLE[j].vendor == ids[i].0 && QUIRK_TABLE[j].product == ids[i].1 {
                    found = matches!(QUIRK_TABLE[j].quirk, Quirk::QualcommWcn6855);
                    break;
                }
                j += 1;
            }
            assert!(found);
            i += 1;
        }
    };
    // Compile-time sanity: VID 0x8087 is Intel.
    const _: () = {
        let mut i = 0;
        let mut found = false;
        while i < QUIRK_TABLE.len() {
            if QUIRK_TABLE[i].vendor == 0x8087 {
                found = true;
                break;
            }
            i += 1;
        }
        assert!(found);
    };
}
