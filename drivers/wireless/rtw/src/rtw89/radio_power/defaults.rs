// SPDX-License-Identifier: GPL-2.0-only OR BSD-3-Clause
// SPDX-FileCopyrightText: NARF contributors

// Linux driver family: drivers/net/wireless/realtek/rtw89/. See LICENSES.md.
// Original B static power SHA256 d8db5fb88a09dc7ae56f6bbe60c472a7e194b4dec260d5a0341afd317a6df276
use super::Plan;
pub(super) const DEFAULT: Plan = Plan {
    channel: super::Profile::INITIAL,
    chip: super::Chip::B,
    byrate: [
        80, 80, 80, 80, 80, 80, 80, 80, 80, 80, 76, 72, 80, 80, 80, 80, 80, 76, 72, 68, 64, 60, 56,
        52, 80, 80, 80, 80, 80, 80, 80, 80, 80, 76, 72, 68, 64, 60, 56, 52, 80, 80, 80, 80,
    ],
    offset: [0, 0, 0, 0, 0],
    limits: [[56, 0, 0, 0, 58, 0, 58, 0], [44, 0, 0, 0, 46, 0, 46, 34]],
    ru: [[32, 42, 56], [20, 32, 44]],
    extra: [[0; 32]; 2],
    ru_extra: [[[0; 3]; 3]; 2],
    shape: [0, 0],
};
