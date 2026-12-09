// SPDX-License-Identifier: GPL-2.0-or-later
// SPDX-FileCopyrightText: NARF contributors
// Linux kernel credits: see LICENSES.md.

//! Structured VDM header fields and the DisplayPort Alt Mode VDO fields
//! the class-level DisplayPort code needs, beyond the status / configure
//! bits the switch / mux class already defines.
//!
//! Linux ref: `include/linux/usb/pd_vdo.h` (`VDO`, `VDO_OPOS`, `VDO_CMDT`,
//! `CMDT_*`, `CMD_*`, `VDO_CMD_VENDOR`, `PD_VDO_*`, `PD_IDH_PTYPE`,
//! `VDO_TYPEC_CABLE_SPEED`) and `include/linux/usb/typec_dp.h`
//! (`DP_CMD_*`, `DP_CAP_*`, `DP_STATUS_CONNECTION`, `DP_CONF_*`,
//! `DP_PIN_ASSIGN_*`).

pub use narf_drivers_extcon::typec_mux::{
    DP_CONF_SIGNALLING_SHIFT, DP_STATUS_ENABLED, DP_STATUS_EXIT_DP_MODE, DP_STATUS_HPD_STATE,
    DP_STATUS_IRQ_HPD, DP_STATUS_PREFER_MULTI_FUNC, DP_STATUS_SWITCH_TO_USB, USB_TYPEC_DP_MODE,
    USB_TYPEC_DP_SID,
};

/// `VDO(vid, type, ver, custom)`.
pub const fn vdo(vid: u16, svdm: bool, ver: u8, custom: u32) -> u32 {
    ((vid as u32) << 16) | ((svdm as u32) << 15) | (((ver as u32) & 3) << 13) | (custom & 0x7fff)
}
/// `VDO_OPOS(x)`.
pub const fn vdo_opos(x: u8) -> u32 {
    (x as u32) << 8
}
/// `VDO_CMDT(x)`.
pub const fn vdo_cmdt(x: u8) -> u32 {
    (x as u32) << 6
}
pub const CMDT_INIT: u8 = 0;
pub const CMDT_RSP_ACK: u8 = 1;
pub const CMDT_RSP_NAK: u8 = 2;
pub const CMDT_RSP_BUSY: u8 = 3;
pub const CMD_ENTER_MODE: u32 = 4;
pub const CMD_EXIT_MODE: u32 = 5;
pub const CMD_ATTENTION: u32 = 6;
/// `VDO_CMD_VENDOR(x)`.
pub const fn vdo_cmd_vendor(x: u32) -> u32 {
    (0x10 + x) & 0x1f
}
/// `PD_VDO_VID` / `PD_VDO_SVDM_VER` / `PD_VDO_OPOS` / `PD_VDO_CMD` /
/// `PD_VDO_CMDT`.
pub const fn pd_vdo_vid(vdo: u32) -> u16 {
    (vdo >> 16) as u16
}
pub const fn pd_vdo_svdm_ver(vdo: u32) -> u8 {
    ((vdo >> 13) & 3) as u8
}
pub const fn pd_vdo_opos(vdo: u32) -> u8 {
    ((vdo >> 8) & 7) as u8
}
pub const fn pd_vdo_cmd(vdo: u32) -> u32 {
    vdo & 0x1f
}
pub const fn pd_vdo_cmdt(vdo: u32) -> u8 {
    ((vdo >> 6) & 3) as u8
}
/// `PD_IDH_PTYPE(vdo)`, `IDH_PTYPE_PCABLE`, `IDH_PTYPE_ACABLE`.
pub const fn pd_idh_ptype(vdo: u32) -> u32 {
    (vdo >> 27) & 7
}
pub const IDH_PTYPE_PCABLE: u32 = 3;
pub const IDH_PTYPE_ACABLE: u32 = 4;
/// `VDO_TYPEC_CABLE_SPEED(vdo)`, `CABLE_USB2_ONLY`.
pub const fn vdo_typec_cable_speed(vdo: u32) -> u32 {
    vdo & 7
}
pub const CABLE_USB2_ONLY: u32 = 0;

/// `DP_CMD_STATUS_UPDATE` / `DP_CMD_CONFIGURE`.
pub const DP_CMD_STATUS_UPDATE: u32 = vdo_cmd_vendor(0);
pub const DP_CMD_CONFIGURE: u32 = vdo_cmd_vendor(1);

/// `DP_CAP_CAPABILITY(cap)` and its values.
pub const fn dp_cap_capability(cap: u32) -> u32 {
    cap & 3
}
pub const DP_CAP_UFP_D: u32 = 1;
pub const DP_CAP_DFP_D: u32 = 2;
pub const DP_CAP_DFP_D_AND_UFP_D: u32 = 3;
/// `DP_CAP_DP_SIGNALLING(cap)`: bits 5:2.
pub const fn dp_cap_dp_signalling(cap: u32) -> u32 {
    (cap >> 2) & 0xf
}
pub const DP_CAP_RECEPTACLE: u32 = 1 << 6;
pub const DP_CAP_USB: u32 = 1 << 7;
/// `DP_CAP_DFP_D_PIN_ASSIGN(cap)` / `DP_CAP_UFP_D_PIN_ASSIGN(cap)`.
pub const fn dp_cap_dfp_d_pin_assign(cap: u32) -> u8 {
    (cap >> 8) as u8
}
pub const fn dp_cap_ufp_d_pin_assign(cap: u32) -> u8 {
    (cap >> 16) as u8
}
/// `DP_CAP_PIN_ASSIGN_UFP_D(cap)`: the plug/receptacle-aware UFP_D set.
pub const fn dp_cap_pin_assign_ufp_d(cap: u32) -> u8 {
    if cap & DP_CAP_RECEPTACLE != 0 {
        dp_cap_ufp_d_pin_assign(cap)
    } else {
        dp_cap_dfp_d_pin_assign(cap)
    }
}
/// `DP_CAP_PIN_ASSIGN_DFP_D(cap)`.
pub const fn dp_cap_pin_assign_dfp_d(cap: u32) -> u8 {
    if cap & DP_CAP_RECEPTACLE != 0 {
        dp_cap_dfp_d_pin_assign(cap)
    } else {
        dp_cap_ufp_d_pin_assign(cap)
    }
}

/// `DP_STATUS_CONNECTION(status)` and its values.
pub const fn dp_status_connection(status: u32) -> u32 {
    status & 3
}
pub const DP_STATUS_CON_DISABLED: u32 = 0;
pub const DP_STATUS_CON_DFP_D: u32 = 1;
pub const DP_STATUS_CON_UFP_D: u32 = 2;
pub const DP_STATUS_CON_BOTH: u32 = 3;

/// `DP_CONF_CURRENTLY(conf)`, `DP_CONF_UFP_U_AS_DFP_D`, `_UFP_D`.
pub const fn dp_conf_currently(conf: u32) -> u32 {
    conf & 3
}
pub const DP_CONF_UFP_U_AS_DFP_D: u32 = 1 << 0;
pub const DP_CONF_UFP_U_AS_UFP_D: u32 = 1 << 1;
/// `DP_CONF_PIN_ASSIGNEMENT_MASK` (sic).
pub const DP_CONF_PIN_ASSIGNEMENT_MASK: u32 = 0xff << 8;
/// `DP_CONF_SET_PIN_ASSIGN(a)` / `DP_CONF_GET_PIN_ASSIGN(conf)`.
pub const fn dp_conf_set_pin_assign(a: u8) -> u32 {
    (a as u32) << 8
}
pub const fn dp_conf_get_pin_assign(conf: u32) -> u8 {
    (conf >> 8) as u8
}

/// `DP_PIN_ASSIGN_A` .. `DP_PIN_ASSIGN_F`, `DP_PIN_ASSIGN_MAX`.
pub const DP_PIN_ASSIGN_A: u8 = 0;
pub const DP_PIN_ASSIGN_B: u8 = 1;
pub const DP_PIN_ASSIGN_C: u8 = 2;
pub const DP_PIN_ASSIGN_D: u8 = 3;
pub const DP_PIN_ASSIGN_E: u8 = 4;
pub const DP_PIN_ASSIGN_F: u8 = 5;
pub const DP_PIN_ASSIGN_MAX: u8 = 6;

/// `get_count_order(n)`: `ceil(log2(n))`, -1 for 0.
pub const fn get_count_order(n: u32) -> i32 {
    if n == 0 {
        return -1;
    }
    let order = 31 - n.leading_zeros() as i32;
    if n & (n - 1) != 0 {
        order + 1
    } else {
        order
    }
}
