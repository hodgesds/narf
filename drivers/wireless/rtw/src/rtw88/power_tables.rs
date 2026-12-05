// SPDX-License-Identifier: GPL-2.0-only
// Copyright(c) 2018-2019 Realtek Corporation
// Linux sources for portions of this file:
// - drivers/net/wireless/realtek/rtw88/rtw8821c.c (GPL-2.0-only OR BSD-3-Clause)
//   Derived work from Linux: https://github.com/torvalds/linux/blob/v7.4-rc5/drivers/net/wireless/realtek/rtw88/rtw8821c.c
//   Original authors: Realtek Corporation
// - drivers/net/wireless/realtek/rtw88/rtw8822b.c (GPL-2.0-only OR BSD-3-Clause)
//   Derived work from Linux: https://github.com/torvalds/linux/blob/v7.4-rc5/drivers/net/wireless/realtek/rtw88/rtw8822b.c
//   Original authors: Realtek Corporation
// - drivers/net/wireless/realtek/rtw88/rtw8822c.c (GPL-2.0-only OR BSD-3-Clause)
//   Derived work from Linux: https://github.com/torvalds/linux/blob/v7.4-rc5/drivers/net/wireless/realtek/rtw88/rtw8822c.c
//   Original authors: Realtek Corporation
// Modified for NARF. Attribution updated 2026-12-04.

//! PCIe power commands ported from Linux rtw88 per-chip C arrays.
//!
//! Source: rtw8821c.c, rtw8822b.c, rtw8822c.c trans_* sequences.
//! Rows retain cut masks; USB/SDIO-only rows are excluded. Numeric fields
//! are retained as fixed Rust constants from those source definitions.

use super::power::Command;

pub(super) const TRANS_CARDDIS_TO_CARDEMU_8821C: &[Command] = &[
    Command {
        offset: 0x0005,
        cut: 0xff,
        op: 1,
        mask: 0x98,
        value: 0x00,
    },
    Command {
        offset: 0x0300,
        cut: 0xff,
        op: 1,
        mask: 0xff,
        value: 0x00,
    },
    Command {
        offset: 0x0301,
        cut: 0xff,
        op: 1,
        mask: 0xff,
        value: 0x00,
    },
    Command {
        offset: 0xffff,
        cut: 0xff,
        op: 4,
        mask: 0x00,
        value: 0x00,
    },
];

pub(super) const TRANS_CARDEMU_TO_ACT_8821C: &[Command] = &[
    Command {
        offset: 0x0005,
        cut: 0xff,
        op: 1,
        mask: 0x1c,
        value: 0x00,
    },
    Command {
        offset: 0x0075,
        cut: 0xff,
        op: 1,
        mask: 0x01,
        value: 0x01,
    },
    Command {
        offset: 0x0006,
        cut: 0xff,
        op: 2,
        mask: 0x02,
        value: 0x02,
    },
    Command {
        offset: 0x0075,
        cut: 0xff,
        op: 1,
        mask: 0x01,
        value: 0x00,
    },
    Command {
        offset: 0x0006,
        cut: 0xff,
        op: 1,
        mask: 0x01,
        value: 0x01,
    },
    Command {
        offset: 0x0005,
        cut: 0xff,
        op: 1,
        mask: 0x80,
        value: 0x00,
    },
    Command {
        offset: 0x0005,
        cut: 0xff,
        op: 1,
        mask: 0x18,
        value: 0x00,
    },
    Command {
        offset: 0x0005,
        cut: 0xff,
        op: 1,
        mask: 0x01,
        value: 0x01,
    },
    Command {
        offset: 0x0005,
        cut: 0xff,
        op: 2,
        mask: 0x01,
        value: 0x00,
    },
    Command {
        offset: 0x0020,
        cut: 0xff,
        op: 1,
        mask: 0x08,
        value: 0x08,
    },
    Command {
        offset: 0x0074,
        cut: 0xff,
        op: 1,
        mask: 0x20,
        value: 0x20,
    },
    Command {
        offset: 0x0022,
        cut: 0xff,
        op: 1,
        mask: 0x02,
        value: 0x00,
    },
    Command {
        offset: 0x0062,
        cut: 0xff,
        op: 1,
        mask: 0xe0,
        value: 0xe0,
    },
    Command {
        offset: 0x0061,
        cut: 0xff,
        op: 1,
        mask: 0xe0,
        value: 0x00,
    },
    Command {
        offset: 0x007c,
        cut: 0xff,
        op: 1,
        mask: 0x02,
        value: 0x00,
    },
    Command {
        offset: 0xffff,
        cut: 0xff,
        op: 4,
        mask: 0x00,
        value: 0x00,
    },
];

pub(super) const TRANS_ACT_TO_CARDEMU_8821C: &[Command] = &[
    Command {
        offset: 0x0093,
        cut: 0xff,
        op: 1,
        mask: 0x08,
        value: 0x00,
    },
    Command {
        offset: 0x001f,
        cut: 0xff,
        op: 1,
        mask: 0xff,
        value: 0x00,
    },
    Command {
        offset: 0x0049,
        cut: 0xff,
        op: 1,
        mask: 0x02,
        value: 0x00,
    },
    Command {
        offset: 0x0006,
        cut: 0xff,
        op: 1,
        mask: 0x01,
        value: 0x01,
    },
    Command {
        offset: 0x0002,
        cut: 0xff,
        op: 1,
        mask: 0x02,
        value: 0x00,
    },
    Command {
        offset: 0x0005,
        cut: 0xff,
        op: 1,
        mask: 0x02,
        value: 0x02,
    },
    Command {
        offset: 0x0005,
        cut: 0xff,
        op: 2,
        mask: 0x02,
        value: 0x00,
    },
    Command {
        offset: 0x0020,
        cut: 0xff,
        op: 1,
        mask: 0x08,
        value: 0x00,
    },
    Command {
        offset: 0xffff,
        cut: 0xff,
        op: 4,
        mask: 0x00,
        value: 0x00,
    },
];

pub(super) const TRANS_CARDEMU_TO_CARDDIS_8821C: &[Command] = &[
    Command {
        offset: 0x0067,
        cut: 0xff,
        op: 1,
        mask: 0x20,
        value: 0x00,
    },
    Command {
        offset: 0x0005,
        cut: 0xff,
        op: 1,
        mask: 0x04,
        value: 0x04,
    },
    Command {
        offset: 0x0081,
        cut: 0xff,
        op: 1,
        mask: 0xc0,
        value: 0x00,
    },
    Command {
        offset: 0x0090,
        cut: 0xff,
        op: 1,
        mask: 0x02,
        value: 0x00,
    },
    Command {
        offset: 0xffff,
        cut: 0xff,
        op: 4,
        mask: 0x00,
        value: 0x00,
    },
];

pub(super) const TRANS_CARDDIS_TO_CARDEMU_8822B: &[Command] = &[
    Command {
        offset: 0x0005,
        cut: 0xff,
        op: 1,
        mask: 0x98,
        value: 0x00,
    },
    Command {
        offset: 0x0300,
        cut: 0xff,
        op: 1,
        mask: 0xff,
        value: 0x00,
    },
    Command {
        offset: 0x0301,
        cut: 0xff,
        op: 1,
        mask: 0xff,
        value: 0x00,
    },
    Command {
        offset: 0xffff,
        cut: 0xff,
        op: 4,
        mask: 0x00,
        value: 0x00,
    },
];

pub(super) const TRANS_CARDEMU_TO_ACT_8822B: &[Command] = &[
    Command {
        offset: 0x0012,
        cut: 0xff,
        op: 1,
        mask: 0x02,
        value: 0x00,
    },
    Command {
        offset: 0x0012,
        cut: 0xff,
        op: 1,
        mask: 0x01,
        value: 0x01,
    },
    Command {
        offset: 0x0005,
        cut: 0xff,
        op: 1,
        mask: 0x1c,
        value: 0x00,
    },
    Command {
        offset: 0x0075,
        cut: 0xff,
        op: 1,
        mask: 0x01,
        value: 0x01,
    },
    Command {
        offset: 0x0006,
        cut: 0xff,
        op: 2,
        mask: 0x02,
        value: 0x02,
    },
    Command {
        offset: 0x0075,
        cut: 0xff,
        op: 1,
        mask: 0x01,
        value: 0x00,
    },
    Command {
        offset: 0x0006,
        cut: 0xff,
        op: 1,
        mask: 0x01,
        value: 0x01,
    },
    Command {
        offset: 0x0005,
        cut: 0xff,
        op: 1,
        mask: 0x80,
        value: 0x00,
    },
    Command {
        offset: 0x0005,
        cut: 0xff,
        op: 1,
        mask: 0x18,
        value: 0x00,
    },
    Command {
        offset: 0x0005,
        cut: 0xff,
        op: 1,
        mask: 0x01,
        value: 0x01,
    },
    Command {
        offset: 0x0005,
        cut: 0xff,
        op: 2,
        mask: 0x01,
        value: 0x00,
    },
    Command {
        offset: 0x0020,
        cut: 0xff,
        op: 1,
        mask: 0x08,
        value: 0x08,
    },
    Command {
        offset: 0x10a8,
        cut: 0x08,
        op: 1,
        mask: 0xff,
        value: 0x00,
    },
    Command {
        offset: 0x10a9,
        cut: 0x08,
        op: 1,
        mask: 0xff,
        value: 0xef,
    },
    Command {
        offset: 0x10aa,
        cut: 0x08,
        op: 1,
        mask: 0xff,
        value: 0x0c,
    },
    Command {
        offset: 0x0029,
        cut: 0xff,
        op: 1,
        mask: 0xff,
        value: 0xf9,
    },
    Command {
        offset: 0x0024,
        cut: 0xff,
        op: 1,
        mask: 0x04,
        value: 0x00,
    },
    Command {
        offset: 0x0074,
        cut: 0xff,
        op: 1,
        mask: 0x20,
        value: 0x20,
    },
    Command {
        offset: 0x00af,
        cut: 0xff,
        op: 1,
        mask: 0x20,
        value: 0x20,
    },
    Command {
        offset: 0xffff,
        cut: 0xff,
        op: 4,
        mask: 0x00,
        value: 0x00,
    },
];

pub(super) const TRANS_ACT_TO_CARDEMU_8822B: &[Command] = &[
    Command {
        offset: 0x0093,
        cut: 0xff,
        op: 1,
        mask: 0x08,
        value: 0x00,
    },
    Command {
        offset: 0x001f,
        cut: 0xff,
        op: 1,
        mask: 0xff,
        value: 0x00,
    },
    Command {
        offset: 0x00ef,
        cut: 0xff,
        op: 1,
        mask: 0xff,
        value: 0x00,
    },
    Command {
        offset: 0x0049,
        cut: 0xff,
        op: 1,
        mask: 0x02,
        value: 0x00,
    },
    Command {
        offset: 0x0006,
        cut: 0xff,
        op: 1,
        mask: 0x01,
        value: 0x01,
    },
    Command {
        offset: 0x0002,
        cut: 0xff,
        op: 1,
        mask: 0x02,
        value: 0x00,
    },
    Command {
        offset: 0x0005,
        cut: 0xff,
        op: 1,
        mask: 0x02,
        value: 0x02,
    },
    Command {
        offset: 0x0005,
        cut: 0xff,
        op: 2,
        mask: 0x02,
        value: 0x00,
    },
    Command {
        offset: 0x0020,
        cut: 0xff,
        op: 1,
        mask: 0x08,
        value: 0x00,
    },
    Command {
        offset: 0xffff,
        cut: 0xff,
        op: 4,
        mask: 0x00,
        value: 0x00,
    },
];

pub(super) const TRANS_CARDEMU_TO_CARDDIS_8822B: &[Command] = &[
    Command {
        offset: 0x0067,
        cut: 0xff,
        op: 1,
        mask: 0x20,
        value: 0x00,
    },
    Command {
        offset: 0x0005,
        cut: 0xff,
        op: 1,
        mask: 0x04,
        value: 0x04,
    },
    Command {
        offset: 0x0081,
        cut: 0xff,
        op: 1,
        mask: 0xc0,
        value: 0x00,
    },
    Command {
        offset: 0x0090,
        cut: 0xff,
        op: 1,
        mask: 0x02,
        value: 0x00,
    },
    Command {
        offset: 0xffff,
        cut: 0xff,
        op: 4,
        mask: 0x00,
        value: 0x00,
    },
];

pub(super) const TRANS_CARDDIS_TO_CARDEMU_8822C: &[Command] = &[
    Command {
        offset: 0x002e,
        cut: 0xff,
        op: 1,
        mask: 0x04,
        value: 0x04,
    },
    Command {
        offset: 0x002d,
        cut: 0xff,
        op: 1,
        mask: 0x01,
        value: 0x00,
    },
    Command {
        offset: 0x007f,
        cut: 0xff,
        op: 1,
        mask: 0x80,
        value: 0x00,
    },
    Command {
        offset: 0x0005,
        cut: 0xff,
        op: 1,
        mask: 0x98,
        value: 0x00,
    },
    Command {
        offset: 0xffff,
        cut: 0xff,
        op: 4,
        mask: 0x00,
        value: 0x00,
    },
];

pub(super) const TRANS_CARDEMU_TO_ACT_8822C: &[Command] = &[
    Command {
        offset: 0x0005,
        cut: 0xff,
        op: 1,
        mask: 0x1c,
        value: 0x00,
    },
    Command {
        offset: 0x0075,
        cut: 0xff,
        op: 1,
        mask: 0x01,
        value: 0x01,
    },
    Command {
        offset: 0x0006,
        cut: 0xff,
        op: 2,
        mask: 0x02,
        value: 0x02,
    },
    Command {
        offset: 0x0075,
        cut: 0xff,
        op: 1,
        mask: 0x01,
        value: 0x00,
    },
    Command {
        offset: 0x002e,
        cut: 0xff,
        op: 1,
        mask: 0x08,
        value: 0x00,
    },
    Command {
        offset: 0x0006,
        cut: 0xff,
        op: 1,
        mask: 0x01,
        value: 0x01,
    },
    Command {
        offset: 0x0005,
        cut: 0xff,
        op: 1,
        mask: 0x18,
        value: 0x00,
    },
    Command {
        offset: 0x1018,
        cut: 0xff,
        op: 1,
        mask: 0x04,
        value: 0x04,
    },
    Command {
        offset: 0x0005,
        cut: 0xff,
        op: 1,
        mask: 0x01,
        value: 0x01,
    },
    Command {
        offset: 0x0005,
        cut: 0xff,
        op: 2,
        mask: 0x01,
        value: 0x00,
    },
    Command {
        offset: 0x0074,
        cut: 0xff,
        op: 1,
        mask: 0x20,
        value: 0x20,
    },
    Command {
        offset: 0x0071,
        cut: 0xff,
        op: 1,
        mask: 0x10,
        value: 0x00,
    },
    Command {
        offset: 0x0062,
        cut: 0xff,
        op: 1,
        mask: 0xe0,
        value: 0xe0,
    },
    Command {
        offset: 0x0061,
        cut: 0xff,
        op: 1,
        mask: 0xe0,
        value: 0x00,
    },
    Command {
        offset: 0x001f,
        cut: 0xff,
        op: 1,
        mask: 0xc0,
        value: 0x80,
    },
    Command {
        offset: 0x00ef,
        cut: 0xff,
        op: 1,
        mask: 0xc0,
        value: 0x80,
    },
    Command {
        offset: 0x1045,
        cut: 0xff,
        op: 1,
        mask: 0x10,
        value: 0x10,
    },
    Command {
        offset: 0x0010,
        cut: 0xff,
        op: 1,
        mask: 0x04,
        value: 0x04,
    },
    Command {
        offset: 0x1064,
        cut: 0xff,
        op: 1,
        mask: 0x02,
        value: 0x02,
    },
    Command {
        offset: 0xffff,
        cut: 0xff,
        op: 4,
        mask: 0x00,
        value: 0x00,
    },
];

pub(super) const TRANS_ACT_TO_CARDEMU_8822C: &[Command] = &[
    Command {
        offset: 0x0093,
        cut: 0xff,
        op: 1,
        mask: 0x08,
        value: 0x00,
    },
    Command {
        offset: 0x001f,
        cut: 0xff,
        op: 1,
        mask: 0xff,
        value: 0x00,
    },
    Command {
        offset: 0x00ef,
        cut: 0xff,
        op: 1,
        mask: 0xff,
        value: 0x00,
    },
    Command {
        offset: 0x1045,
        cut: 0xff,
        op: 1,
        mask: 0x10,
        value: 0x00,
    },
    Command {
        offset: 0x0049,
        cut: 0xff,
        op: 1,
        mask: 0x02,
        value: 0x00,
    },
    Command {
        offset: 0x0006,
        cut: 0xff,
        op: 1,
        mask: 0x01,
        value: 0x01,
    },
    Command {
        offset: 0x0002,
        cut: 0xff,
        op: 1,
        mask: 0x02,
        value: 0x00,
    },
    Command {
        offset: 0x0005,
        cut: 0xff,
        op: 1,
        mask: 0x02,
        value: 0x02,
    },
    Command {
        offset: 0x0005,
        cut: 0xff,
        op: 2,
        mask: 0x02,
        value: 0x00,
    },
    Command {
        offset: 0xffff,
        cut: 0xff,
        op: 4,
        mask: 0x00,
        value: 0x00,
    },
];

pub(super) const TRANS_CARDEMU_TO_CARDDIS_8822C: &[Command] = &[
    Command {
        offset: 0x0067,
        cut: 0xff,
        op: 1,
        mask: 0x20,
        value: 0x00,
    },
    Command {
        offset: 0x0081,
        cut: 0xff,
        op: 1,
        mask: 0xc0,
        value: 0x00,
    },
    Command {
        offset: 0x0090,
        cut: 0xff,
        op: 1,
        mask: 0x02,
        value: 0x00,
    },
    Command {
        offset: 0x0092,
        cut: 0xff,
        op: 1,
        mask: 0xff,
        value: 0x20,
    },
    Command {
        offset: 0x0093,
        cut: 0xff,
        op: 1,
        mask: 0xff,
        value: 0x04,
    },
    Command {
        offset: 0x0005,
        cut: 0xff,
        op: 1,
        mask: 0x04,
        value: 0x04,
    },
    Command {
        offset: 0xffff,
        cut: 0xff,
        op: 4,
        mask: 0x00,
        value: 0x00,
    },
];
