// SPDX-License-Identifier: GPL-2.0-only OR BSD-3-Clause
// SPDX-FileCopyrightText: NARF contributors

// Linux driver family: drivers/net/wireless/realtek/rtw89/. See LICENSES.md.
// Original B trim SHA256 17c6f4dd34e359cb4a33af27c07ad0c3bbc5cfccddcdbf048bfa6aa24d412825
pub(super) const RR_BIASA: u32 = 0x60;
pub(super) const RR_BIASA_TXA: u32 = 0xf0000;
pub(super) const RR_BIASA_TXG: u32 = 0xf000;
pub(super) const RR_TM2: u32 = 0x43;
pub(super) const RR_TM2_OFF: u32 = 0xf0000;
pub(super) const RECIPE: [u8; 32] = [
    23, 198, 244, 221, 52, 227, 89, 203, 74, 51, 175, 39, 192, 122, 208, 195, 187, 197, 207, 204,
    221, 205, 191, 4, 139, 250, 106, 162, 77, 65, 40, 37,
];
