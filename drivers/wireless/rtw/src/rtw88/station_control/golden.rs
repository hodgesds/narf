// SPDX-License-Identifier: GPL-2.0-or-later
// SPDX-FileCopyrightText: NARF contributors
// Linux driver family: drivers/net/wireless/realtek/rtw88/. See LICENSES.md.

// Frozen reference data; source provenance is recorded in this file and rtw88/REFERENCE_FIXTURES.md.
// Original Linux awake/keepalive/RA/media/default-port H2C functions.
const LINUX_MAILBOX: [[u8; 8]; 6] = [
    [32, 0, 0, 1, 0, 12, 0, 0],
    [3, 2, 5, 0, 0, 0, 0, 0],
    [4, 0, 0, 0, 0, 0, 0, 0],
    [64, 0, 40, 64, 1, 0, 0, 0],
    [1, 1, 0, 0, 0, 0, 0, 0],
    [44, 0, 0, 0, 0, 0, 0, 0],
];
const LINUX_INITIAL_SLOT: u8 = 20;
