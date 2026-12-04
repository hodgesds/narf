// SPDX-License-Identifier: GPL-2.0-only OR BSD-3-Clause
// SPDX-FileCopyrightText: NARF contributors

// Linux driver family: drivers/net/wireless/realtek/rtw89/. See LICENSES.md.
// Frozen reference data; source provenance is recorded in this file and rtw89/REFERENCE_FIXTURES.md.
// Original Linux static B operating PHY SHA256 7e06a4526adee41ee1d39ed51e6737a35b6cc6dea05b8e28b48d6904a3c2a895
type Golden = (u8, u8, u8, u32, u64, [u8; 3]);
pub(super) const CASES: &[Golden] = &[
    (0, 0, 0, 31, 0x9d3a7a2b30c2a232, [0, 1, 64]),
    (0, 0, 51, 31, 0x902f137b314ff112, [51, 1, 115]),
    (0, 0, 127, 31, 0xe26140b74360f292, [127, 63, 127]),
    (0, 0, 128, 31, 0x9d3a7a2b30c2a232, [0, 1, 64]),
    (0, 1, 0, 33, 0xa764ef1fe348c622, [0, 1, 64]),
    (0, 1, 51, 33, 0xd7adaa4c5123a482, [51, 1, 115]),
    (0, 1, 127, 33, 0x787a0a4276b3a402, [127, 63, 127]),
    (0, 1, 128, 33, 0xa764ef1fe348c622, [0, 1, 64]),
    (0, 15, 0, 33, 0xa764ef1fe348c622, [0, 1, 64]),
    (0, 15, 51, 33, 0xd7adaa4c5123a482, [51, 1, 115]),
    (0, 15, 127, 33, 0x787a0a4276b3a402, [127, 63, 127]),
    (0, 15, 128, 33, 0xa764ef1fe348c622, [0, 1, 64]),
    (165, 0, 0, 31, 0xc9424d856779b62f, [0, 1, 64]),
    (165, 0, 51, 31, 0x98b99a44aacee58f, [51, 1, 115]),
    (165, 0, 127, 31, 0xd8e782796e5ab60f, [127, 63, 127]),
    (165, 0, 128, 31, 0xc9424d856779b62f, [0, 1, 64]),
    (165, 1, 0, 33, 0x50bf9cab00dff074, [0, 1, 64]),
    (165, 1, 51, 33, 0xb87990c63a47b154, [51, 1, 115]),
    (165, 1, 127, 33, 0x450e070bcfc837d4, [127, 63, 127]),
    (165, 1, 128, 33, 0x50bf9cab00dff074, [0, 1, 64]),
    (165, 15, 0, 33, 0x50bf9cab00dff074, [0, 1, 64]),
    (165, 15, 51, 33, 0xb87990c63a47b154, [51, 1, 115]),
    (165, 15, 127, 33, 0x450e070bcfc837d4, [127, 63, 127]),
    (165, 15, 128, 33, 0x50bf9cab00dff074, [0, 1, 64]),
];
