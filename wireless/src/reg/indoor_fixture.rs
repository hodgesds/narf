// SPDX-License-Identifier: GPL-2.0-or-later
// SPDX-FileCopyrightText: NARF contributors
// Linux kernel credits: see LICENSES.md.

// TEST-ONLY signed NRGD vector: RFC8032 section7.1 public test key.
// Ed25519 over BLAKE3(payload); no deployment key or policy is bundled.
const INDOOR_PAYLOAD: [u8; 28] = [
    78, 82, 71, 68, 1, 0, 85, 83, 1, 0, 0, 0, 50, 20, 0, 0, 130, 20, 0, 0, 80, 0, 0, 0, 27, 130, 0,
    0,
];
const INDOOR_SIGNATURE: [u8; 64] = [
    215, 8, 45, 24, 128, 132, 62, 170, 198, 49, 153, 249, 56, 24, 109, 202, 210, 53, 11, 237, 58,
    175, 33, 249, 76, 193, 127, 200, 56, 63, 58, 89, 36, 184, 109, 166, 120, 251, 47, 231, 221,
    126, 74, 233, 106, 249, 163, 209, 199, 34, 41, 130, 218, 82, 127, 216, 126, 242, 102, 24, 73,
    191, 19, 13,
];
