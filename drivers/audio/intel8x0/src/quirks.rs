// SPDX-License-Identifier: GPL-2.0-or-later
// SPDX-FileCopyrightText: NARF contributors
// Copyright (c) 2000 Jaroslav Kysela <perex@perex.cz>
// Linux sources for this file:
// - sound/pci/intel8x0.c (ac97_quirks, intel8x0_clock_list, ich_chip_reset_mode, spdif_aclink_defaults, snd_intel8x0_inside_vm) (GPL-2.0-or-later)
//   Derived work from Linux: https://github.com/torvalds/linux/blob/v6.8/sound/pci/intel8x0.c
// Modified 2026-12-24: rewritten in Rust.
// Linux kernel credits: see LICENSES.md.

//! Boards that need something of their own, by PCI subsystem ids.

use narf_drivers_audio_ac97::{Board, Tune};

/// How the codec is wired.
pub static BOARDS: &[Board] = &[
    Board::new(0x0e11, 0x000e, "Compaq Deskpro EN", Tune::HeadphoneOnly),
    Board::new(0x0e11, 0x008a, "Compaq Evo W4000", Tune::HeadphoneOnly),
    Board::new(0x0e11, 0x00b8, "Compaq Evo D510C", Tune::HeadphoneOnly),
    Board::new(0x0e11, 0x0860, "HP/Compaq nx7010", Tune::MuteLed),
    Board::new(0x1014, 0x0534, "ThinkPad X31", Tune::InvertEapd),
    Board::new(0x1014, 0x1f00, "MS-9128", Tune::AlcJack),
    Board::new(0x1014, 0x0267, "IBM NetVista A30p", Tune::HeadphoneOnly),
    Board::new(0x1025, 0x0082, "Acer Travelmate 2310", Tune::HeadphoneOnly),
    Board::new(0x1025, 0x0083, "Acer Aspire 3003LCi", Tune::HeadphoneOnly),
    Board::new(0x1028, 0x00d8, "Dell Precision 530", Tune::HeadphoneOnly),
    Board::new(0x1028, 0x010d, "Dell", Tune::HeadphoneOnly),
    Board::new(0x1028, 0x0126, "Dell Optiplex GX260", Tune::HeadphoneOnly),
    Board::new(0x1028, 0x012c, "Dell Precision 650", Tune::HeadphoneOnly),
    Board::new(0x1028, 0x012d, "Dell Precision 450", Tune::HeadphoneOnly),
    Board::new(0x1028, 0x0147, "Dell", Tune::HeadphoneOnly),
    Board::new(0x1028, 0x0151, "Dell Optiplex GX270", Tune::HeadphoneOnly),
    Board::new(0x1028, 0x014e, "Dell D800", Tune::HeadphoneOnly),
    Board::new(0x1028, 0x0163, "Dell Unknown", Tune::HeadphoneOnly),
    Board::new(0x1028, 0x016a, "Dell Inspiron 8600", Tune::HeadphoneOnly),
    Board::new(0x1028, 0x0182, "Dell Latitude D610", Tune::HeadphoneOnly),
    Board::new(0x1028, 0x0186, "Dell Latitude D810", Tune::HeadphoneMuteLed),
    Board::new(0x1028, 0x0188, "Dell Inspiron 6000", Tune::HeadphoneMuteLed),
    Board::new(0x1028, 0x0189, "Dell Inspiron 9300", Tune::HeadphoneMuteLed),
    Board::new(0x1028, 0x0191, "Dell Inspiron 8600", Tune::HeadphoneOnly),
    Board::new(0x103c, 0x006d, "HP zv5000", Tune::MuteLed),
    Board::new(0x103c, 0x00c3, "HP xw6000", Tune::HeadphoneOnly),
    Board::new(0x103c, 0x088c, "HP nc8000", Tune::HeadphoneMuteLed),
    Board::new(0x103c, 0x0890, "HP nc6000", Tune::MuteLed),
    Board::new(0x103c, 0x129d, "HP xw8000", Tune::HeadphoneOnly),
    Board::new(0x103c, 0x0938, "HP nc4200", Tune::HeadphoneMuteLed),
    Board::new(0x103c, 0x099c, "HP nx6110/nc6120", Tune::HeadphoneMuteLed),
    Board::new(0x103c, 0x0944, "HP nc6220", Tune::HeadphoneMuteLed),
    Board::new(0x103c, 0x0934, "HP nc8220", Tune::HeadphoneMuteLed),
    Board::new(0x103c, 0x12f1, "HP xw8200", Tune::HeadphoneOnly),
    Board::new(0x103c, 0x12f2, "HP xw6200", Tune::HeadphoneOnly),
    Board::new(0x103c, 0x3008, "HP xw4200", Tune::HeadphoneOnly),
    Board::new(0x104d, 0x8144, "Sony", Tune::InvertEapd),
    Board::new(0x104d, 0x8197, "Sony S1XP", Tune::InvertEapd),
    Board::new(0x104d, 0x81c0, "Sony VAIO VGN-T350P", Tune::InvertEapd),
    Board::new(0x104d, 0x81c5, "Sony VAIO VGN-B1VP", Tune::InvertEapd),
    Board::new(0x1043, 0x80f3, "ASUS ICH5/AD1985", Tune::AdSharing),
    Board::new(0x10cf, 0x11c3, "Fujitsu-Siemens E4010", Tune::HeadphoneOnly),
    Board::new(0x10cf, 0x1225, "Fujitsu-Siemens T3010", Tune::HeadphoneOnly),
    Board::new(0x10cf, 0x1253, "Fujitsu S6210", Tune::HeadphoneOnly),
    Board::new(
        0x10cf,
        0x127d,
        "Fujitsu Lifebook P7010",
        Tune::HeadphoneOnly,
    ),
    Board::new(
        0x10cf,
        0x127e,
        "Fujitsu Lifebook C1211D",
        Tune::HeadphoneOnly,
    ),
    Board::new(0x10cf, 0x12ec, "Fujitsu-Siemens 4010", Tune::HeadphoneOnly),
    Board::new(
        0x10cf,
        0x12f2,
        "Fujitsu-Siemens Celsius H320",
        Tune::SwapHeadphone,
    ),
    Board::new(
        0x10f1,
        0x2665,
        "Fujitsu-Siemens Celsius",
        Tune::HeadphoneOnly,
    ),
    Board::new(0x10f1, 0x2885, "AMD64 Mobo", Tune::HeadphoneOnly),
    Board::new(0x10f1, 0x2895, "Tyan Thunder K8WE", Tune::HeadphoneOnly),
    Board::new(0x10f7, 0x834c, "Panasonic CF-R4", Tune::HeadphoneOnly),
    Board::new(
        0x110a,
        0x0056,
        "Fujitsu-Siemens Scenic",
        Tune::HeadphoneOnly,
    ),
    Board::new(0x11d4, 0x5375, "ADI AD1985 (discrete)", Tune::HeadphoneOnly),
    Board::new(0x1462, 0x5470, "MSI P4 ATX 645 Ultra", Tune::HeadphoneOnly),
    Board::new(0x161f, 0x202f, "Gateway M520", Tune::InvertEapd),
    Board::new(0x161f, 0x203a, "Gateway 4525GZ", Tune::InvertEapd),
    Board::new(0x1734, 0x0088, "Fujitsu-Siemens D1522", Tune::HeadphoneOnly),
    Board::new(0x8086, 0x2000, "Intel ICH5/AD1985", Tune::AdSharing).masked(0xfff0),
    Board::new(0x8086, 0x4000, "Intel ICH5/AD1985", Tune::AdSharing).masked(0xfff0),
    Board::new(
        0x8086,
        0x4856,
        "Intel D845WN (82801BA)",
        Tune::SwapHeadphone,
    ),
    Board::new(0x8086, 0x4d44, "Intel D850EMV2", Tune::HeadphoneOnly),
    Board::new(0x8086, 0x4d56, "Intel ICH/AD1885", Tune::HeadphoneOnly),
    Board::new(0x8086, 0x6000, "Intel ICH5/AD1985", Tune::AdSharing).masked(0xfff0),
    Board::new(0x8086, 0xe000, "Intel ICH5/AD1985", Tune::AdSharing).masked(0xfff0),
];

type Subsystem = (u16, u16);

/// Boards with a known bit clock: not measured.
const CLOCKS: &[(Subsystem, u32)] = &[
    ((0x0e11, 0x008a), 41000),
    ((0x1014, 0x0581), 48000),
    ((0x1028, 0x00be), 44100),
    ((0x1028, 0x0177), 48000),
    ((0x1028, 0x01ad), 48000),
    ((0x1043, 0x80f3), 48000),
];

pub fn clock(board: Subsystem) -> Option<u32> {
    CLOCKS
        .iter()
        .find(|(at, _)| *at == board)
        .map(|(_, clock)| *clock)
}

/// Whether a cold reset of the link brings the codec back. Not on the
/// ThinkPad R32.
pub fn cold_reset(board: Subsystem) -> bool {
    board != (0x1014, 0x051f)
}

/// Whether the digital output is fed by the codec, from the analogue
/// stream, and not by a stream of its own: the ASUS KN8.
pub fn spdif_from_codec(board: Subsystem) -> bool {
    board == (0x147b, 0x1c1a)
}

/// An emulated controller, by QEMU or Parallels: every register access is
/// expensive, and there is no clock to measure.
pub fn emulated((vendor, device): Subsystem) -> bool {
    (vendor, device) == (0x1af4, 0x1100) || vendor == 0x1ab8
}
