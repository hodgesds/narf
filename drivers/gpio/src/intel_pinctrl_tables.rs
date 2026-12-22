// SPDX-License-Identifier: GPL-2.0-or-later
// SPDX-FileCopyrightText: NARF contributors
// Linux kernel credits: see LICENSES.md.

//! Intel PCH pin community tables, generated from Linux
//! `drivers/pinctrl/intel/pinctrl-*.c` (sunrisepoint, cannonlake,
//! icelake, jasperlake, tigerlake, alderlake, meteorlake, lakefield):
//! each community's pin range, its host-ownership and interrupt register
//! offsets, and its pad groups with their ACPI GPIO numbers.
//!
//! A pad group's `gpio_base` is the first ACPI GPIO number (the number a
//! `GpioInt` / `GpioIo` resource names) of the group; `None` is Linux
//! `INTEL_GPIO_BASE_NOMAP` (no GPIO numbers). `INTEL_GPIO_BASE_MATCH` is
//! already resolved to the group's first pin, and Sunrisepoint-LP's
//! fixed-size groups (`INTEL_COMMUNITY_SIZE`, 24 pads) are expanded the
//! way `intel_pinctrl_add_padgroups_by_size` does.

use crate::intel_pinctrl::{IntelCommunityDesc, IntelPadGroup, IntelSocDesc};

/// `sptlp_soc_data` (pinctrl-sunrisepoint.c).
pub static SPTLP_SOC_DATA: IntelSocDesc = IntelSocDesc {
    name: "sptlp",
    communities: &[
        IntelCommunityDesc {
            barno: 0,
            pin_base: 0,
            npins: 48,
            hostown_offset: 0xd0,
            is_offset: 0x100,
            ie_offset: 0x120,
            groups: &[
                IntelPadGroup {
                    reg_num: 0,
                    base: 0,
                    size: 24,
                    gpio_base: Some(0),
                },
                IntelPadGroup {
                    reg_num: 1,
                    base: 24,
                    size: 24,
                    gpio_base: Some(24),
                },
            ],
        },
        IntelCommunityDesc {
            barno: 1,
            pin_base: 48,
            npins: 72,
            hostown_offset: 0xd0,
            is_offset: 0x100,
            ie_offset: 0x120,
            groups: &[
                IntelPadGroup {
                    reg_num: 0,
                    base: 48,
                    size: 24,
                    gpio_base: Some(48),
                },
                IntelPadGroup {
                    reg_num: 1,
                    base: 72,
                    size: 24,
                    gpio_base: Some(72),
                },
                IntelPadGroup {
                    reg_num: 2,
                    base: 96,
                    size: 24,
                    gpio_base: Some(96),
                },
            ],
        },
        IntelCommunityDesc {
            barno: 2,
            pin_base: 120,
            npins: 32,
            hostown_offset: 0xd0,
            is_offset: 0x100,
            ie_offset: 0x120,
            groups: &[
                IntelPadGroup {
                    reg_num: 0,
                    base: 120,
                    size: 24,
                    gpio_base: Some(120),
                },
                IntelPadGroup {
                    reg_num: 1,
                    base: 144,
                    size: 8,
                    gpio_base: Some(144),
                },
            ],
        },
    ],
};

/// `spth_soc_data` (pinctrl-sunrisepoint.c).
pub static SPTH_SOC_DATA: IntelSocDesc = IntelSocDesc {
    name: "spth",
    communities: &[
        IntelCommunityDesc {
            barno: 0,
            pin_base: 0,
            npins: 48,
            hostown_offset: 0xd0,
            is_offset: 0x100,
            ie_offset: 0x120,
            groups: &[
                IntelPadGroup {
                    reg_num: 0,
                    base: 0,
                    size: 24,
                    gpio_base: Some(0),
                },
                IntelPadGroup {
                    reg_num: 1,
                    base: 24,
                    size: 24,
                    gpio_base: Some(24),
                },
            ],
        },
        IntelCommunityDesc {
            barno: 1,
            pin_base: 48,
            npins: 133,
            hostown_offset: 0xd0,
            is_offset: 0x100,
            ie_offset: 0x120,
            groups: &[
                IntelPadGroup {
                    reg_num: 0,
                    base: 48,
                    size: 24,
                    gpio_base: Some(48),
                },
                IntelPadGroup {
                    reg_num: 1,
                    base: 72,
                    size: 24,
                    gpio_base: Some(72),
                },
                IntelPadGroup {
                    reg_num: 2,
                    base: 96,
                    size: 13,
                    gpio_base: Some(96),
                },
                IntelPadGroup {
                    reg_num: 3,
                    base: 109,
                    size: 24,
                    gpio_base: Some(120),
                },
                IntelPadGroup {
                    reg_num: 4,
                    base: 133,
                    size: 24,
                    gpio_base: Some(144),
                },
                IntelPadGroup {
                    reg_num: 5,
                    base: 157,
                    size: 24,
                    gpio_base: Some(168),
                },
            ],
        },
        IntelCommunityDesc {
            barno: 2,
            pin_base: 181,
            npins: 11,
            hostown_offset: 0xd0,
            is_offset: 0x100,
            ie_offset: 0x120,
            groups: &[IntelPadGroup {
                reg_num: 0,
                base: 181,
                size: 11,
                gpio_base: Some(192),
            }],
        },
    ],
};

/// `cnlh_soc_data` (pinctrl-cannonlake.c).
pub static CNLH_SOC_DATA: IntelSocDesc = IntelSocDesc {
    name: "cnlh",
    communities: &[
        IntelCommunityDesc {
            barno: 0,
            pin_base: 0,
            npins: 51,
            hostown_offset: 0xc0,
            is_offset: 0x100,
            ie_offset: 0x120,
            groups: &[
                IntelPadGroup {
                    reg_num: 0,
                    base: 0,
                    size: 25,
                    gpio_base: Some(0),
                },
                IntelPadGroup {
                    reg_num: 1,
                    base: 25,
                    size: 26,
                    gpio_base: Some(32),
                },
            ],
        },
        IntelCommunityDesc {
            barno: 1,
            pin_base: 51,
            npins: 104,
            hostown_offset: 0xc0,
            is_offset: 0x100,
            ie_offset: 0x120,
            groups: &[
                IntelPadGroup {
                    reg_num: 0,
                    base: 51,
                    size: 24,
                    gpio_base: Some(64),
                },
                IntelPadGroup {
                    reg_num: 1,
                    base: 75,
                    size: 24,
                    gpio_base: Some(96),
                },
                IntelPadGroup {
                    reg_num: 2,
                    base: 99,
                    size: 8,
                    gpio_base: Some(128),
                },
                IntelPadGroup {
                    reg_num: 3,
                    base: 107,
                    size: 8,
                    gpio_base: None,
                },
                IntelPadGroup {
                    reg_num: 4,
                    base: 115,
                    size: 32,
                    gpio_base: Some(160),
                },
                IntelPadGroup {
                    reg_num: 5,
                    base: 147,
                    size: 8,
                    gpio_base: None,
                },
            ],
        },
        IntelCommunityDesc {
            barno: 2,
            pin_base: 155,
            npins: 94,
            hostown_offset: 0xc0,
            is_offset: 0x100,
            ie_offset: 0x120,
            groups: &[
                IntelPadGroup {
                    reg_num: 0,
                    base: 155,
                    size: 24,
                    gpio_base: Some(192),
                },
                IntelPadGroup {
                    reg_num: 1,
                    base: 179,
                    size: 24,
                    gpio_base: Some(224),
                },
                IntelPadGroup {
                    reg_num: 2,
                    base: 203,
                    size: 13,
                    gpio_base: Some(256),
                },
                IntelPadGroup {
                    reg_num: 3,
                    base: 216,
                    size: 24,
                    gpio_base: Some(288),
                },
                IntelPadGroup {
                    reg_num: 4,
                    base: 240,
                    size: 9,
                    gpio_base: None,
                },
            ],
        },
        IntelCommunityDesc {
            barno: 3,
            pin_base: 249,
            npins: 50,
            hostown_offset: 0xc0,
            is_offset: 0x100,
            ie_offset: 0x120,
            groups: &[
                IntelPadGroup {
                    reg_num: 0,
                    base: 249,
                    size: 11,
                    gpio_base: None,
                },
                IntelPadGroup {
                    reg_num: 1,
                    base: 260,
                    size: 9,
                    gpio_base: None,
                },
                IntelPadGroup {
                    reg_num: 2,
                    base: 269,
                    size: 18,
                    gpio_base: Some(320),
                },
                IntelPadGroup {
                    reg_num: 3,
                    base: 287,
                    size: 12,
                    gpio_base: Some(352),
                },
            ],
        },
    ],
};

/// `cnllp_soc_data` (pinctrl-cannonlake.c).
pub static CNLLP_SOC_DATA: IntelSocDesc = IntelSocDesc {
    name: "cnllp",
    communities: &[
        IntelCommunityDesc {
            barno: 0,
            pin_base: 0,
            npins: 68,
            hostown_offset: 0xb0,
            is_offset: 0x100,
            ie_offset: 0x120,
            groups: &[
                IntelPadGroup {
                    reg_num: 0,
                    base: 0,
                    size: 25,
                    gpio_base: Some(0),
                },
                IntelPadGroup {
                    reg_num: 1,
                    base: 25,
                    size: 26,
                    gpio_base: Some(32),
                },
                IntelPadGroup {
                    reg_num: 2,
                    base: 51,
                    size: 8,
                    gpio_base: Some(64),
                },
                IntelPadGroup {
                    reg_num: 3,
                    base: 59,
                    size: 9,
                    gpio_base: None,
                },
            ],
        },
        IntelCommunityDesc {
            barno: 1,
            pin_base: 68,
            npins: 113,
            hostown_offset: 0xb0,
            is_offset: 0x100,
            ie_offset: 0x120,
            groups: &[
                IntelPadGroup {
                    reg_num: 0,
                    base: 68,
                    size: 25,
                    gpio_base: Some(96),
                },
                IntelPadGroup {
                    reg_num: 1,
                    base: 93,
                    size: 24,
                    gpio_base: Some(128),
                },
                IntelPadGroup {
                    reg_num: 2,
                    base: 117,
                    size: 24,
                    gpio_base: Some(160),
                },
                IntelPadGroup {
                    reg_num: 3,
                    base: 141,
                    size: 32,
                    gpio_base: Some(192),
                },
                IntelPadGroup {
                    reg_num: 4,
                    base: 173,
                    size: 8,
                    gpio_base: Some(224),
                },
            ],
        },
        IntelCommunityDesc {
            barno: 2,
            pin_base: 181,
            npins: 63,
            hostown_offset: 0xb0,
            is_offset: 0x100,
            ie_offset: 0x120,
            groups: &[
                IntelPadGroup {
                    reg_num: 0,
                    base: 181,
                    size: 24,
                    gpio_base: Some(256),
                },
                IntelPadGroup {
                    reg_num: 1,
                    base: 205,
                    size: 24,
                    gpio_base: Some(288),
                },
                IntelPadGroup {
                    reg_num: 2,
                    base: 229,
                    size: 9,
                    gpio_base: None,
                },
                IntelPadGroup {
                    reg_num: 3,
                    base: 238,
                    size: 6,
                    gpio_base: None,
                },
            ],
        },
    ],
};

/// `icllp_soc_data` (pinctrl-icelake.c).
pub static ICLLP_SOC_DATA: IntelSocDesc = IntelSocDesc {
    name: "icllp",
    communities: &[
        IntelCommunityDesc {
            barno: 0,
            pin_base: 0,
            npins: 59,
            hostown_offset: 0xb0,
            is_offset: 0x100,
            ie_offset: 0x110,
            groups: &[
                IntelPadGroup {
                    reg_num: 0,
                    base: 0,
                    size: 8,
                    gpio_base: Some(0),
                },
                IntelPadGroup {
                    reg_num: 1,
                    base: 8,
                    size: 26,
                    gpio_base: Some(32),
                },
                IntelPadGroup {
                    reg_num: 2,
                    base: 34,
                    size: 25,
                    gpio_base: Some(64),
                },
            ],
        },
        IntelCommunityDesc {
            barno: 1,
            pin_base: 59,
            npins: 94,
            hostown_offset: 0xb0,
            is_offset: 0x100,
            ie_offset: 0x110,
            groups: &[
                IntelPadGroup {
                    reg_num: 0,
                    base: 59,
                    size: 24,
                    gpio_base: Some(96),
                },
                IntelPadGroup {
                    reg_num: 1,
                    base: 83,
                    size: 21,
                    gpio_base: Some(128),
                },
                IntelPadGroup {
                    reg_num: 2,
                    base: 104,
                    size: 20,
                    gpio_base: Some(160),
                },
                IntelPadGroup {
                    reg_num: 3,
                    base: 124,
                    size: 29,
                    gpio_base: Some(192),
                },
            ],
        },
        IntelCommunityDesc {
            barno: 2,
            pin_base: 153,
            npins: 63,
            hostown_offset: 0xb0,
            is_offset: 0x100,
            ie_offset: 0x110,
            groups: &[
                IntelPadGroup {
                    reg_num: 0,
                    base: 153,
                    size: 24,
                    gpio_base: Some(224),
                },
                IntelPadGroup {
                    reg_num: 1,
                    base: 177,
                    size: 6,
                    gpio_base: None,
                },
                IntelPadGroup {
                    reg_num: 2,
                    base: 183,
                    size: 24,
                    gpio_base: Some(256),
                },
                IntelPadGroup {
                    reg_num: 3,
                    base: 207,
                    size: 9,
                    gpio_base: None,
                },
            ],
        },
        IntelCommunityDesc {
            barno: 3,
            pin_base: 216,
            npins: 25,
            hostown_offset: 0xb0,
            is_offset: 0x100,
            ie_offset: 0x110,
            groups: &[
                IntelPadGroup {
                    reg_num: 0,
                    base: 216,
                    size: 8,
                    gpio_base: Some(288),
                },
                IntelPadGroup {
                    reg_num: 1,
                    base: 224,
                    size: 8,
                    gpio_base: Some(320),
                },
                IntelPadGroup {
                    reg_num: 2,
                    base: 232,
                    size: 9,
                    gpio_base: None,
                },
            ],
        },
    ],
};

/// `icln_soc_data` (pinctrl-icelake.c).
pub static ICLN_SOC_DATA: IntelSocDesc = IntelSocDesc {
    name: "icln",
    communities: &[
        IntelCommunityDesc {
            barno: 0,
            pin_base: 0,
            npins: 72,
            hostown_offset: 0xb0,
            is_offset: 0x100,
            ie_offset: 0x120,
            groups: &[
                IntelPadGroup {
                    reg_num: 0,
                    base: 0,
                    size: 9,
                    gpio_base: None,
                },
                IntelPadGroup {
                    reg_num: 1,
                    base: 9,
                    size: 26,
                    gpio_base: Some(32),
                },
                IntelPadGroup {
                    reg_num: 2,
                    base: 35,
                    size: 21,
                    gpio_base: Some(64),
                },
                IntelPadGroup {
                    reg_num: 3,
                    base: 56,
                    size: 8,
                    gpio_base: Some(96),
                },
                IntelPadGroup {
                    reg_num: 4,
                    base: 64,
                    size: 8,
                    gpio_base: Some(128),
                },
            ],
        },
        IntelCommunityDesc {
            barno: 1,
            pin_base: 72,
            npins: 103,
            hostown_offset: 0xb0,
            is_offset: 0x100,
            ie_offset: 0x120,
            groups: &[
                IntelPadGroup {
                    reg_num: 0,
                    base: 72,
                    size: 24,
                    gpio_base: Some(160),
                },
                IntelPadGroup {
                    reg_num: 1,
                    base: 96,
                    size: 26,
                    gpio_base: Some(192),
                },
                IntelPadGroup {
                    reg_num: 2,
                    base: 122,
                    size: 29,
                    gpio_base: Some(224),
                },
                IntelPadGroup {
                    reg_num: 3,
                    base: 151,
                    size: 24,
                    gpio_base: Some(256),
                },
            ],
        },
        IntelCommunityDesc {
            barno: 2,
            pin_base: 175,
            npins: 30,
            hostown_offset: 0xb0,
            is_offset: 0x100,
            ie_offset: 0x120,
            groups: &[
                IntelPadGroup {
                    reg_num: 0,
                    base: 175,
                    size: 6,
                    gpio_base: None,
                },
                IntelPadGroup {
                    reg_num: 1,
                    base: 181,
                    size: 24,
                    gpio_base: Some(288),
                },
            ],
        },
        IntelCommunityDesc {
            barno: 3,
            pin_base: 205,
            npins: 8,
            hostown_offset: 0xb0,
            is_offset: 0x100,
            ie_offset: 0x120,
            groups: &[IntelPadGroup {
                reg_num: 0,
                base: 205,
                size: 8,
                gpio_base: Some(0),
            }],
        },
    ],
};

/// `jsl_soc_data` (pinctrl-jasperlake.c).
pub static JSL_SOC_DATA: IntelSocDesc = IntelSocDesc {
    name: "jsl",
    communities: &[
        IntelCommunityDesc {
            barno: 0,
            pin_base: 0,
            npins: 92,
            hostown_offset: 0xc0,
            is_offset: 0x100,
            ie_offset: 0x120,
            groups: &[
                IntelPadGroup {
                    reg_num: 0,
                    base: 0,
                    size: 20,
                    gpio_base: Some(320),
                },
                IntelPadGroup {
                    reg_num: 1,
                    base: 20,
                    size: 9,
                    gpio_base: None,
                },
                IntelPadGroup {
                    reg_num: 2,
                    base: 29,
                    size: 26,
                    gpio_base: Some(32),
                },
                IntelPadGroup {
                    reg_num: 3,
                    base: 55,
                    size: 21,
                    gpio_base: Some(64),
                },
                IntelPadGroup {
                    reg_num: 4,
                    base: 76,
                    size: 8,
                    gpio_base: Some(96),
                },
                IntelPadGroup {
                    reg_num: 5,
                    base: 84,
                    size: 8,
                    gpio_base: Some(128),
                },
            ],
        },
        IntelCommunityDesc {
            barno: 1,
            pin_base: 92,
            npins: 103,
            hostown_offset: 0xc0,
            is_offset: 0x100,
            ie_offset: 0x120,
            groups: &[
                IntelPadGroup {
                    reg_num: 0,
                    base: 92,
                    size: 24,
                    gpio_base: Some(160),
                },
                IntelPadGroup {
                    reg_num: 1,
                    base: 116,
                    size: 26,
                    gpio_base: Some(192),
                },
                IntelPadGroup {
                    reg_num: 2,
                    base: 142,
                    size: 29,
                    gpio_base: Some(224),
                },
                IntelPadGroup {
                    reg_num: 3,
                    base: 171,
                    size: 24,
                    gpio_base: Some(256),
                },
            ],
        },
        IntelCommunityDesc {
            barno: 2,
            pin_base: 195,
            npins: 30,
            hostown_offset: 0xc0,
            is_offset: 0x100,
            ie_offset: 0x120,
            groups: &[
                IntelPadGroup {
                    reg_num: 0,
                    base: 195,
                    size: 6,
                    gpio_base: None,
                },
                IntelPadGroup {
                    reg_num: 1,
                    base: 201,
                    size: 24,
                    gpio_base: Some(288),
                },
            ],
        },
        IntelCommunityDesc {
            barno: 3,
            pin_base: 225,
            npins: 8,
            hostown_offset: 0xc0,
            is_offset: 0x100,
            ie_offset: 0x120,
            groups: &[IntelPadGroup {
                reg_num: 0,
                base: 225,
                size: 8,
                gpio_base: Some(0),
            }],
        },
    ],
};

/// `tgllp_soc_data` (pinctrl-tigerlake.c).
pub static TGLLP_SOC_DATA: IntelSocDesc = IntelSocDesc {
    name: "tgllp",
    communities: &[
        IntelCommunityDesc {
            barno: 0,
            pin_base: 0,
            npins: 67,
            hostown_offset: 0xb0,
            is_offset: 0x100,
            ie_offset: 0x120,
            groups: &[
                IntelPadGroup {
                    reg_num: 0,
                    base: 0,
                    size: 26,
                    gpio_base: Some(0),
                },
                IntelPadGroup {
                    reg_num: 1,
                    base: 26,
                    size: 16,
                    gpio_base: Some(32),
                },
                IntelPadGroup {
                    reg_num: 2,
                    base: 42,
                    size: 25,
                    gpio_base: Some(64),
                },
            ],
        },
        IntelCommunityDesc {
            barno: 1,
            pin_base: 67,
            npins: 104,
            hostown_offset: 0xb0,
            is_offset: 0x100,
            ie_offset: 0x120,
            groups: &[
                IntelPadGroup {
                    reg_num: 0,
                    base: 67,
                    size: 8,
                    gpio_base: Some(96),
                },
                IntelPadGroup {
                    reg_num: 1,
                    base: 75,
                    size: 24,
                    gpio_base: Some(128),
                },
                IntelPadGroup {
                    reg_num: 2,
                    base: 99,
                    size: 21,
                    gpio_base: Some(160),
                },
                IntelPadGroup {
                    reg_num: 3,
                    base: 120,
                    size: 24,
                    gpio_base: Some(192),
                },
                IntelPadGroup {
                    reg_num: 4,
                    base: 144,
                    size: 27,
                    gpio_base: Some(224),
                },
            ],
        },
        IntelCommunityDesc {
            barno: 2,
            pin_base: 171,
            npins: 89,
            hostown_offset: 0xb0,
            is_offset: 0x100,
            ie_offset: 0x120,
            groups: &[
                IntelPadGroup {
                    reg_num: 0,
                    base: 171,
                    size: 24,
                    gpio_base: Some(256),
                },
                IntelPadGroup {
                    reg_num: 1,
                    base: 195,
                    size: 25,
                    gpio_base: Some(288),
                },
                IntelPadGroup {
                    reg_num: 2,
                    base: 220,
                    size: 6,
                    gpio_base: None,
                },
                IntelPadGroup {
                    reg_num: 3,
                    base: 226,
                    size: 25,
                    gpio_base: Some(320),
                },
                IntelPadGroup {
                    reg_num: 4,
                    base: 251,
                    size: 9,
                    gpio_base: None,
                },
            ],
        },
        IntelCommunityDesc {
            barno: 3,
            pin_base: 260,
            npins: 17,
            hostown_offset: 0xb0,
            is_offset: 0x100,
            ie_offset: 0x120,
            groups: &[
                IntelPadGroup {
                    reg_num: 0,
                    base: 260,
                    size: 8,
                    gpio_base: Some(352),
                },
                IntelPadGroup {
                    reg_num: 1,
                    base: 268,
                    size: 9,
                    gpio_base: None,
                },
            ],
        },
    ],
};

/// `tglh_soc_data` (pinctrl-tigerlake.c).
pub static TGLH_SOC_DATA: IntelSocDesc = IntelSocDesc {
    name: "tglh",
    communities: &[
        IntelCommunityDesc {
            barno: 0,
            pin_base: 0,
            npins: 79,
            hostown_offset: 0xc0,
            is_offset: 0x100,
            ie_offset: 0x120,
            groups: &[
                IntelPadGroup {
                    reg_num: 0,
                    base: 0,
                    size: 25,
                    gpio_base: Some(0),
                },
                IntelPadGroup {
                    reg_num: 1,
                    base: 25,
                    size: 20,
                    gpio_base: Some(32),
                },
                IntelPadGroup {
                    reg_num: 2,
                    base: 45,
                    size: 26,
                    gpio_base: Some(64),
                },
                IntelPadGroup {
                    reg_num: 3,
                    base: 71,
                    size: 8,
                    gpio_base: Some(96),
                },
            ],
        },
        IntelCommunityDesc {
            barno: 1,
            pin_base: 79,
            npins: 102,
            hostown_offset: 0xc0,
            is_offset: 0x100,
            ie_offset: 0x120,
            groups: &[
                IntelPadGroup {
                    reg_num: 0,
                    base: 79,
                    size: 26,
                    gpio_base: Some(128),
                },
                IntelPadGroup {
                    reg_num: 1,
                    base: 105,
                    size: 24,
                    gpio_base: Some(160),
                },
                IntelPadGroup {
                    reg_num: 2,
                    base: 129,
                    size: 8,
                    gpio_base: Some(192),
                },
                IntelPadGroup {
                    reg_num: 3,
                    base: 137,
                    size: 17,
                    gpio_base: Some(224),
                },
                IntelPadGroup {
                    reg_num: 4,
                    base: 154,
                    size: 27,
                    gpio_base: Some(256),
                },
            ],
        },
        IntelCommunityDesc {
            barno: 2,
            pin_base: 181,
            npins: 37,
            hostown_offset: 0xc0,
            is_offset: 0x100,
            ie_offset: 0x120,
            groups: &[
                IntelPadGroup {
                    reg_num: 0,
                    base: 181,
                    size: 13,
                    gpio_base: Some(288),
                },
                IntelPadGroup {
                    reg_num: 1,
                    base: 194,
                    size: 24,
                    gpio_base: Some(320),
                },
            ],
        },
        IntelCommunityDesc {
            barno: 3,
            pin_base: 218,
            npins: 49,
            hostown_offset: 0xc0,
            is_offset: 0x100,
            ie_offset: 0x120,
            groups: &[
                IntelPadGroup {
                    reg_num: 0,
                    base: 218,
                    size: 24,
                    gpio_base: Some(352),
                },
                IntelPadGroup {
                    reg_num: 1,
                    base: 242,
                    size: 10,
                    gpio_base: Some(384),
                },
                IntelPadGroup {
                    reg_num: 2,
                    base: 252,
                    size: 15,
                    gpio_base: Some(416),
                },
            ],
        },
        IntelCommunityDesc {
            barno: 4,
            pin_base: 267,
            npins: 24,
            hostown_offset: 0xc0,
            is_offset: 0x100,
            ie_offset: 0x120,
            groups: &[
                IntelPadGroup {
                    reg_num: 0,
                    base: 267,
                    size: 15,
                    gpio_base: Some(448),
                },
                IntelPadGroup {
                    reg_num: 1,
                    base: 282,
                    size: 9,
                    gpio_base: None,
                },
            ],
        },
    ],
};

/// `adln_soc_data` (pinctrl-alderlake.c).
pub static ADLN_SOC_DATA: IntelSocDesc = IntelSocDesc {
    name: "adln",
    communities: &[
        IntelCommunityDesc {
            barno: 0,
            pin_base: 0,
            npins: 67,
            hostown_offset: 0xb0,
            is_offset: 0x100,
            ie_offset: 0x120,
            groups: &[
                IntelPadGroup {
                    reg_num: 0,
                    base: 0,
                    size: 26,
                    gpio_base: Some(0),
                },
                IntelPadGroup {
                    reg_num: 1,
                    base: 26,
                    size: 16,
                    gpio_base: Some(32),
                },
                IntelPadGroup {
                    reg_num: 2,
                    base: 42,
                    size: 25,
                    gpio_base: Some(64),
                },
            ],
        },
        IntelCommunityDesc {
            barno: 1,
            pin_base: 67,
            npins: 102,
            hostown_offset: 0xb0,
            is_offset: 0x100,
            ie_offset: 0x120,
            groups: &[
                IntelPadGroup {
                    reg_num: 0,
                    base: 67,
                    size: 8,
                    gpio_base: Some(96),
                },
                IntelPadGroup {
                    reg_num: 1,
                    base: 75,
                    size: 20,
                    gpio_base: Some(128),
                },
                IntelPadGroup {
                    reg_num: 2,
                    base: 95,
                    size: 24,
                    gpio_base: Some(160),
                },
                IntelPadGroup {
                    reg_num: 3,
                    base: 119,
                    size: 21,
                    gpio_base: Some(192),
                },
                IntelPadGroup {
                    reg_num: 4,
                    base: 140,
                    size: 29,
                    gpio_base: Some(224),
                },
            ],
        },
        IntelCommunityDesc {
            barno: 2,
            pin_base: 169,
            npins: 80,
            hostown_offset: 0xb0,
            is_offset: 0x100,
            ie_offset: 0x120,
            groups: &[
                IntelPadGroup {
                    reg_num: 0,
                    base: 169,
                    size: 24,
                    gpio_base: Some(256),
                },
                IntelPadGroup {
                    reg_num: 1,
                    base: 193,
                    size: 25,
                    gpio_base: Some(288),
                },
                IntelPadGroup {
                    reg_num: 2,
                    base: 218,
                    size: 6,
                    gpio_base: None,
                },
                IntelPadGroup {
                    reg_num: 3,
                    base: 224,
                    size: 25,
                    gpio_base: Some(320),
                },
            ],
        },
        IntelCommunityDesc {
            barno: 3,
            pin_base: 249,
            npins: 8,
            hostown_offset: 0xb0,
            is_offset: 0x100,
            ie_offset: 0x120,
            groups: &[IntelPadGroup {
                reg_num: 0,
                base: 249,
                size: 8,
                gpio_base: Some(352),
            }],
        },
    ],
};

/// `adls_soc_data` (pinctrl-alderlake.c).
pub static ADLS_SOC_DATA: IntelSocDesc = IntelSocDesc {
    name: "adls",
    communities: &[
        IntelCommunityDesc {
            barno: 0,
            pin_base: 0,
            npins: 95,
            hostown_offset: 0x150,
            is_offset: 0x200,
            ie_offset: 0x220,
            groups: &[
                IntelPadGroup {
                    reg_num: 0,
                    base: 0,
                    size: 25,
                    gpio_base: Some(0),
                },
                IntelPadGroup {
                    reg_num: 1,
                    base: 25,
                    size: 23,
                    gpio_base: Some(32),
                },
                IntelPadGroup {
                    reg_num: 2,
                    base: 48,
                    size: 12,
                    gpio_base: Some(64),
                },
                IntelPadGroup {
                    reg_num: 3,
                    base: 60,
                    size: 27,
                    gpio_base: Some(96),
                },
                IntelPadGroup {
                    reg_num: 4,
                    base: 87,
                    size: 8,
                    gpio_base: Some(128),
                },
            ],
        },
        IntelCommunityDesc {
            barno: 1,
            pin_base: 95,
            npins: 56,
            hostown_offset: 0x150,
            is_offset: 0x200,
            ie_offset: 0x220,
            groups: &[
                IntelPadGroup {
                    reg_num: 0,
                    base: 95,
                    size: 24,
                    gpio_base: Some(160),
                },
                IntelPadGroup {
                    reg_num: 1,
                    base: 119,
                    size: 8,
                    gpio_base: Some(192),
                },
                IntelPadGroup {
                    reg_num: 2,
                    base: 127,
                    size: 24,
                    gpio_base: Some(224),
                },
            ],
        },
        IntelCommunityDesc {
            barno: 2,
            pin_base: 151,
            npins: 49,
            hostown_offset: 0x150,
            is_offset: 0x200,
            ie_offset: 0x220,
            groups: &[
                IntelPadGroup {
                    reg_num: 0,
                    base: 151,
                    size: 9,
                    gpio_base: None,
                },
                IntelPadGroup {
                    reg_num: 1,
                    base: 160,
                    size: 16,
                    gpio_base: Some(256),
                },
                IntelPadGroup {
                    reg_num: 2,
                    base: 176,
                    size: 24,
                    gpio_base: Some(288),
                },
            ],
        },
        IntelCommunityDesc {
            barno: 3,
            pin_base: 200,
            npins: 70,
            hostown_offset: 0x150,
            is_offset: 0x200,
            ie_offset: 0x220,
            groups: &[
                IntelPadGroup {
                    reg_num: 0,
                    base: 200,
                    size: 8,
                    gpio_base: Some(320),
                },
                IntelPadGroup {
                    reg_num: 1,
                    base: 208,
                    size: 23,
                    gpio_base: Some(352),
                },
                IntelPadGroup {
                    reg_num: 2,
                    base: 231,
                    size: 15,
                    gpio_base: Some(384),
                },
                IntelPadGroup {
                    reg_num: 3,
                    base: 246,
                    size: 24,
                    gpio_base: Some(416),
                },
            ],
        },
        IntelCommunityDesc {
            barno: 4,
            pin_base: 270,
            npins: 34,
            hostown_offset: 0x150,
            is_offset: 0x200,
            ie_offset: 0x220,
            groups: &[
                IntelPadGroup {
                    reg_num: 0,
                    base: 270,
                    size: 25,
                    gpio_base: Some(448),
                },
                IntelPadGroup {
                    reg_num: 1,
                    base: 295,
                    size: 9,
                    gpio_base: None,
                },
            ],
        },
    ],
};

/// `mtlp_soc_data` (pinctrl-meteorlake.c).
pub static MTLP_SOC_DATA: IntelSocDesc = IntelSocDesc {
    name: "mtlp",
    communities: &[
        IntelCommunityDesc {
            barno: 0,
            pin_base: 0,
            npins: 53,
            hostown_offset: 0x140,
            is_offset: 0x200,
            ie_offset: 0x210,
            groups: &[
                IntelPadGroup {
                    reg_num: 0,
                    base: 0,
                    size: 5,
                    gpio_base: Some(0),
                },
                IntelPadGroup {
                    reg_num: 1,
                    base: 5,
                    size: 24,
                    gpio_base: Some(32),
                },
                IntelPadGroup {
                    reg_num: 2,
                    base: 29,
                    size: 24,
                    gpio_base: Some(64),
                },
            ],
        },
        IntelCommunityDesc {
            barno: 1,
            pin_base: 53,
            npins: 50,
            hostown_offset: 0x140,
            is_offset: 0x200,
            ie_offset: 0x210,
            groups: &[
                IntelPadGroup {
                    reg_num: 0,
                    base: 53,
                    size: 25,
                    gpio_base: Some(96),
                },
                IntelPadGroup {
                    reg_num: 1,
                    base: 78,
                    size: 25,
                    gpio_base: Some(128),
                },
            ],
        },
        IntelCommunityDesc {
            barno: 2,
            pin_base: 103,
            npins: 81,
            hostown_offset: 0x140,
            is_offset: 0x200,
            ie_offset: 0x210,
            groups: &[
                IntelPadGroup {
                    reg_num: 0,
                    base: 103,
                    size: 26,
                    gpio_base: Some(160),
                },
                IntelPadGroup {
                    reg_num: 1,
                    base: 129,
                    size: 26,
                    gpio_base: Some(192),
                },
                IntelPadGroup {
                    reg_num: 2,
                    base: 155,
                    size: 15,
                    gpio_base: Some(224),
                },
                IntelPadGroup {
                    reg_num: 3,
                    base: 170,
                    size: 14,
                    gpio_base: Some(256),
                },
            ],
        },
        IntelCommunityDesc {
            barno: 3,
            pin_base: 184,
            npins: 20,
            hostown_offset: 0x140,
            is_offset: 0x200,
            ie_offset: 0x210,
            groups: &[
                IntelPadGroup {
                    reg_num: 0,
                    base: 184,
                    size: 8,
                    gpio_base: Some(288),
                },
                IntelPadGroup {
                    reg_num: 1,
                    base: 192,
                    size: 12,
                    gpio_base: Some(320),
                },
            ],
        },
        IntelCommunityDesc {
            barno: 4,
            pin_base: 204,
            npins: 85,
            hostown_offset: 0x140,
            is_offset: 0x200,
            ie_offset: 0x210,
            groups: &[
                IntelPadGroup {
                    reg_num: 0,
                    base: 204,
                    size: 25,
                    gpio_base: Some(352),
                },
                IntelPadGroup {
                    reg_num: 1,
                    base: 229,
                    size: 25,
                    gpio_base: Some(384),
                },
                IntelPadGroup {
                    reg_num: 2,
                    base: 254,
                    size: 32,
                    gpio_base: Some(416),
                },
                IntelPadGroup {
                    reg_num: 3,
                    base: 286,
                    size: 3,
                    gpio_base: Some(448),
                },
            ],
        },
    ],
};

/// `mtls_soc_data` (pinctrl-meteorlake.c).
pub static MTLS_SOC_DATA: IntelSocDesc = IntelSocDesc {
    name: "mtls",
    communities: &[
        IntelCommunityDesc {
            barno: 0,
            pin_base: 0,
            npins: 74,
            hostown_offset: 0x110,
            is_offset: 0x200,
            ie_offset: 0x210,
            groups: &[
                IntelPadGroup {
                    reg_num: 0,
                    base: 0,
                    size: 28,
                    gpio_base: Some(0),
                },
                IntelPadGroup {
                    reg_num: 1,
                    base: 28,
                    size: 19,
                    gpio_base: Some(32),
                },
                IntelPadGroup {
                    reg_num: 2,
                    base: 47,
                    size: 27,
                    gpio_base: Some(64),
                },
            ],
        },
        IntelCommunityDesc {
            barno: 1,
            pin_base: 74,
            npins: 46,
            hostown_offset: 0x110,
            is_offset: 0x200,
            ie_offset: 0x210,
            groups: &[
                IntelPadGroup {
                    reg_num: 0,
                    base: 74,
                    size: 20,
                    gpio_base: Some(96),
                },
                IntelPadGroup {
                    reg_num: 1,
                    base: 94,
                    size: 2,
                    gpio_base: Some(128),
                },
                IntelPadGroup {
                    reg_num: 2,
                    base: 96,
                    size: 24,
                    gpio_base: Some(160),
                },
            ],
        },
        IntelCommunityDesc {
            barno: 2,
            pin_base: 120,
            npins: 28,
            hostown_offset: 0x110,
            is_offset: 0x200,
            ie_offset: 0x210,
            groups: &[
                IntelPadGroup {
                    reg_num: 0,
                    base: 120,
                    size: 16,
                    gpio_base: Some(192),
                },
                IntelPadGroup {
                    reg_num: 1,
                    base: 136,
                    size: 12,
                    gpio_base: Some(224),
                },
            ],
        },
    ],
};

/// `lkf_soc_data` (pinctrl-lakefield.c).
pub static LKF_SOC_DATA: IntelSocDesc = IntelSocDesc {
    name: "lkf",
    communities: &[
        IntelCommunityDesc {
            barno: 0,
            pin_base: 0,
            npins: 60,
            hostown_offset: 0x90,
            is_offset: 0x100,
            ie_offset: 0x110,
            groups: &[
                IntelPadGroup {
                    reg_num: 0,
                    base: 0,
                    size: 32,
                    gpio_base: Some(0),
                },
                IntelPadGroup {
                    reg_num: 1,
                    base: 32,
                    size: 28,
                    gpio_base: Some(32),
                },
            ],
        },
        IntelCommunityDesc {
            barno: 1,
            pin_base: 60,
            npins: 89,
            hostown_offset: 0x90,
            is_offset: 0x100,
            ie_offset: 0x110,
            groups: &[
                IntelPadGroup {
                    reg_num: 0,
                    base: 60,
                    size: 32,
                    gpio_base: Some(64),
                },
                IntelPadGroup {
                    reg_num: 1,
                    base: 92,
                    size: 32,
                    gpio_base: Some(96),
                },
                IntelPadGroup {
                    reg_num: 2,
                    base: 124,
                    size: 25,
                    gpio_base: Some(128),
                },
            ],
        },
        IntelCommunityDesc {
            barno: 2,
            pin_base: 149,
            npins: 89,
            hostown_offset: 0x90,
            is_offset: 0x100,
            ie_offset: 0x110,
            groups: &[
                IntelPadGroup {
                    reg_num: 0,
                    base: 149,
                    size: 32,
                    gpio_base: Some(160),
                },
                IntelPadGroup {
                    reg_num: 1,
                    base: 181,
                    size: 32,
                    gpio_base: Some(192),
                },
                IntelPadGroup {
                    reg_num: 2,
                    base: 213,
                    size: 25,
                    gpio_base: Some(224),
                },
            ],
        },
        IntelCommunityDesc {
            barno: 3,
            pin_base: 238,
            npins: 29,
            hostown_offset: 0x90,
            is_offset: 0x100,
            ie_offset: 0x110,
            groups: &[IntelPadGroup {
                reg_num: 0,
                base: 238,
                size: 29,
                gpio_base: Some(256),
            }],
        },
    ],
};

/// ACPI `_HID` to SoC table, as Linux's `acpi_device_id` lists.
pub static BY_HID: &[(&str, &IntelSocDesc)] = &[
    ("INT344B", &SPTLP_SOC_DATA),
    ("INT3451", &SPTH_SOC_DATA),
    ("INT345D", &SPTH_SOC_DATA),
    ("INT3450", &CNLH_SOC_DATA),
    ("INT34BB", &CNLLP_SOC_DATA),
    ("INT3455", &ICLLP_SOC_DATA),
    ("INT34C3", &ICLN_SOC_DATA),
    ("INT34C8", &JSL_SOC_DATA),
    ("INT34C5", &TGLLP_SOC_DATA),
    ("INT34C6", &TGLH_SOC_DATA),
    ("INTC1055", &TGLLP_SOC_DATA),
    ("INTC1056", &ADLS_SOC_DATA),
    ("INTC1057", &ADLN_SOC_DATA),
    ("INTC1085", &ADLS_SOC_DATA),
    ("INTC105E", &MTLP_SOC_DATA),
    ("INTC1083", &MTLP_SOC_DATA),
    ("INTC1082", &MTLS_SOC_DATA),
    ("INT34C4", &LKF_SOC_DATA),
];
