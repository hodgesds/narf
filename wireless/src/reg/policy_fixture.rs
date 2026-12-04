// SPDX-License-Identifier: GPL-2.0-or-later
// SPDX-FileCopyrightText: NARF contributors
// Linux kernel credits: see LICENSES.md.

// Test-only Python cryptography Ed25519 vector over BLAKE3(NRGD payload).
// Public RFC8032 section7.1 key; never a deployment policy or production key.
const PAYLOAD: [u8; 28] = [
    78, 82, 71, 68, 1, 0, 85, 83, 1, 0, 0, 0, 98, 9, 0, 0, 168, 9, 0, 0, 20, 0, 0, 0, 17, 0, 0, 0,
];
const PUBLIC: [u8; 32] = [
    215, 90, 152, 1, 130, 177, 10, 183, 213, 75, 254, 211, 201, 100, 7, 58, 14, 225, 114, 243, 218,
    166, 35, 37, 175, 2, 26, 104, 247, 7, 81, 26,
];
const FINGERPRINT: [u8; 32] = [
    33, 254, 49, 223, 161, 84, 162, 97, 98, 107, 248, 84, 4, 111, 210, 39, 27, 123, 237, 75, 106,
    190, 69, 170, 88, 135, 126, 244, 127, 151, 33, 185,
];
const SIGNATURE: [u8; 64] = [
    57, 141, 168, 190, 155, 51, 11, 236, 25, 99, 54, 160, 130, 96, 198, 100, 30, 89, 78, 186, 244,
    56, 215, 30, 171, 75, 144, 102, 58, 155, 171, 52, 164, 145, 136, 73, 92, 144, 149, 11, 92, 42,
    213, 51, 92, 143, 112, 124, 199, 86, 110, 89, 232, 185, 14, 166, 12, 241, 124, 102, 225, 253,
    33, 2,
];
