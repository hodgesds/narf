// SPDX-License-Identifier: GPL-2.0-or-later
// SPDX-FileCopyrightText: NARF contributors
// Linux kernel credits: see LICENSES.md.

//! Intel PMC USB Type-C mux control (`intel_pmc_usb`, ACPI `INTC105C`).
//!
//! Linux ref: `drivers/usb/typec/mux/intel_pmc_mux.c` (Linux 7.4-rc6).
//!
//! On Ice Lake and later the PMC owns the SoC's Type-C muxes: the OS tells
//! it, through the PMC IPC ([`crate::intel_scu_ipc`], command `0xa7`), when
//! a port connects (with its data role and plug orientation), disconnects,
//! goes to the safe state, enters DisplayPort, Thunderbolt or USB4, and
//! when DP HPD changes. The IOM (`INTC1072` / `INTC1079` / `INTC107A` /
//! `INTC10EA`) publishes each port's current state in a status register
//! the driver reads before acting.
//!
//! Each child firmware node of the `INTC105C` device is one connector
//! (`usb2-port-number`, `usb3-port-number`, optional `sbu-orientation` /
//! `hsl-orientation`); the driver registers an orientation switch
//! (`<node>-switch`), a mode mux (`<node>-mux`) and a USB role switch
//! (`<node>-role-switch`) for it under the platform device, so the Type-C
//! port driver (UCSI on ACPI laptops) and userspace find them through the
//! connector's `orientation-switch` / `mode-switch` / `usb-role-switch`
//! references. Debugfs carries `usb/intel_pmc_mux/<dev>/port<N>/iom_status`.
//!
//! Waits: every callback that messages the PMC is a future that sleeps on
//! the IPC (its mutex, then timer sleeps between status reads, bounded by
//! the IPC's 10 s timeout). The classes await them from task context: the
//! role-switch class holding `sw->lock` (a sleeping lock; the IPC mutex
//! nests inside it), the switch / mux class holding nothing. The port
//! state is copied out of, and written back into, a short spinlock that is
//! never held across an await. Like Linux, the driver relies on each class
//! serializing its own calls.

extern crate alloc;

use alloc::boxed::Box;
use alloc::format;
use alloc::string::{String, ToString};
use alloc::sync::Arc;
use alloc::vec::Vec;
use core::fmt::Write as _;

use narf_drivers_extcon::fwnode::{
    fwnode_children, fwnode_get_name, fwnode_property_match_string, fwnode_property_present,
    fwnode_property_read_u32, Fwnode,
};
use narf_drivers_extcon::typec::Orientation;
use narf_drivers_extcon::typec_mux::{
    tbt_adapter, tbt_cable_rounded_support, tbt_cable_speed, typec_find_orientation,
    typec_mux_register, typec_mux_unregister, typec_orientation_value, typec_switch_register,
    typec_switch_unregister, EnterUsbData, TypecDisplayportData, TypecMuxData, TypecMuxDesc,
    TypecMuxDev, TypecMuxFuture, TypecMuxOps, TypecMuxState, TypecSwitchDesc, TypecSwitchDev,
    TypecSwitchOps, TypecThunderboltData, DP_CONF_CABLE_TYPE_MASK, DP_CONF_CABLE_TYPE_OPTICAL,
    DP_CONF_CABLE_TYPE_RE_DRIVER, DP_CONF_CABLE_TYPE_RE_TIMER, DP_CONF_CABLE_TYPE_SHIFT,
    DP_CONF_SIGNALLING_MASK, DP_CONF_SIGNALLING_SHIFT, DP_STATUS_HPD_STATE, DP_STATUS_IRQ_HPD,
    EUDO_CABLE_SPEED_MASK, EUDO_CABLE_SPEED_SHIFT, EUDO_CABLE_TYPE_MASK, EUDO_CABLE_TYPE_OPTICAL,
    EUDO_CABLE_TYPE_PASSIVE, EUDO_CABLE_TYPE_RE_TIMER, EUDO_CABLE_TYPE_SHIFT, TBT_ADAPTER_TBT3,
    TBT_CABLE_LINK_TRAINING, TBT_CABLE_OPTICAL, TBT_CABLE_RETIMER, TBT_ENTER_MODE_ACTIVE_CABLE,
    TYPEC_MODE_USB2, TYPEC_MODE_USB3, TYPEC_MODE_USB4, TYPEC_STATE_MODAL, TYPEC_STATE_SAFE,
    TYPEC_STATE_USB, USB_TYPEC_DP_SID, USB_TYPEC_TBT_SID,
};
use narf_drivers_extcon::usb_role::{
    usb_role_switch_register, usb_role_switch_unregister, SysfsParent, UsbRole, UsbRoleFuture,
    UsbRoleSwitch, UsbRoleSwitchDesc, UsbRoleSwitchOps,
};
use narf_filesystem::debugfs::{DebugDir, DebugFile};
use narf_filesystem::sysfs::Kobject;
use narf_lib::errno::{
    EBUSY, EINVAL, EIO, ENODEV, ENOMEM, EOPNOTSUPP, EOVERFLOW, EPROBE_DEFER, ERANGE,
};
use narf_lib::sync::{IrqSafeSpinLock, SharedRegistryLock};

use crate::intel_scu_ipc::{self, IntelScuIpcDev};
use narf_lib::tcb_arena::TcbArc;

/// `pmc_usb_acpi_ids`.
pub const PMC_USB_ACPI_HID: &str = "INTC105C";
/// `pmc_usb_driver.driver.name`.
pub const PMC_USB_DRIVER: &str = "intel_pmc_usb";

/// `PMC_USBC_CMD`: the IPC command of every message.
pub const PMC_USBC_CMD: u32 = 0xa7;
/// Response status bits (`PMC_USB_RESP_STATUS_*`).
pub const PMC_USB_RESP_STATUS_FAILURE: u8 = 1 << 0;
pub const PMC_USB_RESP_STATUS_FATAL: u8 = 1 << 1;

/// "Usage" message field values.
pub const PMC_USB_CONNECT: u8 = 0;
pub const PMC_USB_DISCONNECT: u8 = 1;
pub const PMC_USB_SAFE_MODE: u8 = 2;
pub const PMC_USB_ALT_MODE: u8 = 3;
pub const PMC_USB_DP_HPD: u8 = 4;

pub const PMC_USB_MSG_USB2_PORT_SHIFT: u8 = 0;
pub const PMC_USB_MSG_USB3_PORT_SHIFT: u8 = 4;
pub const PMC_USB_MSG_UFP_SHIFT: u8 = 4;
pub const PMC_USB_MSG_ORI_HSL_SHIFT: u8 = 5;
pub const PMC_USB_MSG_ORI_AUX_SHIFT: u8 = 6;

pub const PMC_USB_MODE_TYPE_SHIFT: u8 = 4;
pub const PMC_USB_MODE_TYPE_USB: u8 = 0;
pub const PMC_USB_MODE_TYPE_DP: u8 = 1;
pub const PMC_USB_MODE_TYPE_TBT: u8 = 2;

/// Alternate-mode request data bits.
pub const PMC_USB_ALTMODE_RETIMER_CABLE: u32 = 1 << 2;
pub const PMC_USB_ALTMODE_ORI_SHIFT: u32 = 1;
pub const PMC_USB_ALTMODE_UFP_SHIFT: u32 = 3;
pub const PMC_USB_ALTMODE_DP_MODE_SHIFT: u32 = 8;
pub const PMC_USB_ALTMODE_TBT_TYPE: u32 = 1 << 17;
pub const PMC_USB_ALTMODE_CABLE_TYPE: u32 = 1 << 18;
pub const PMC_USB_ALTMODE_ACTIVE_LINK: u32 = 1 << 20;
pub const PMC_USB_ALTMODE_ACTIVE_CABLE: u32 = 1 << 22;
pub const PMC_USB_ALTMODE_FORCE_LSR: u32 = 1 << 23;

/// `PMC_USB_ALTMODE_CABLE_SPD`.
pub const fn pmc_usb_altmode_cable_spd(s: u32) -> u32 {
    (s & 0x7) << 25
}

/// `PMC_USB_ALTMODE_TBT_GEN`.
pub const fn pmc_usb_altmode_tbt_gen(g: u32) -> u32 {
    (g & 0x3) << 28
}

/// DP HPD request bits.
pub const PMC_USB_DP_HPD_LVL: u8 = 1 << 4;
pub const PMC_USB_DP_HPD_IRQ: u8 = 1 << 5;

/// IOM port status register.
pub const IOM_PORT_STATUS_ACTIVITY_TYPE_MASK: u32 = 0xf << 6;
pub const IOM_PORT_STATUS_ACTIVITY_TYPE_SHIFT: u32 = 6;
pub const IOM_PORT_STATUS_ACTIVITY_TYPE_USB: u32 = 0x03;
pub const IOM_PORT_STATUS_ACTIVITY_TYPE_SAFE_MODE: u32 = 0x04;
pub const IOM_PORT_STATUS_ACTIVITY_TYPE_DP: u32 = 0x05;
pub const IOM_PORT_STATUS_ACTIVITY_TYPE_DP_MFD: u32 = 0x06;
pub const IOM_PORT_STATUS_ACTIVITY_TYPE_TBT: u32 = 0x07;
pub const IOM_PORT_STATUS_ACTIVITY_TYPE_ALT_MODE_USB: u32 = 0x0c;
pub const IOM_PORT_STATUS_ACTIVITY_TYPE_ALT_MODE_TBT_USB: u32 = 0x0d;
pub const IOM_PORT_STATUS_UFP: u32 = 1 << 10;
pub const IOM_PORT_STATUS_DHPD_HPD_STATUS_MASK: u32 = 0x3 << 12;
pub const IOM_PORT_STATUS_DHPD_HPD_STATUS_SHIFT: u32 = 12;
pub const IOM_PORT_STATUS_DHPD_HPD_STATUS_ASSERT: u32 = 0x01;
pub const IOM_PORT_STATUS_DHPD_HPD_SOURCE_TBT: u32 = 1 << 14;
pub const IOM_PORT_STATUS_CONNECTED: u32 = 1 << 31;

/// `IOM_PORT_ACTIVITY_IS`'s field: the activity type.
pub const fn iom_port_activity(status: u32) -> u32 {
    (status & IOM_PORT_STATUS_ACTIVITY_TYPE_MASK) >> IOM_PORT_STATUS_ACTIVITY_TYPE_SHIFT
}

/// `IOM_PORT_HPD_ASSERTED`.
pub const fn iom_port_hpd_asserted(status: u32) -> bool {
    ((status & IOM_PORT_STATUS_DHPD_HPD_STATUS_MASK) >> IOM_PORT_STATUS_DHPD_HPD_STATUS_SHIFT)
        & IOM_PORT_STATUS_DHPD_HPD_STATUS_ASSERT
        != 0
}

const fn activity_is_dp(status: u32) -> bool {
    matches!(
        iom_port_activity(status),
        IOM_PORT_STATUS_ACTIVITY_TYPE_DP | IOM_PORT_STATUS_ACTIVITY_TYPE_DP_MFD
    )
}

const fn activity_is_tbt(status: u32) -> bool {
    matches!(
        iom_port_activity(status),
        IOM_PORT_STATUS_ACTIVITY_TYPE_TBT | IOM_PORT_STATUS_ACTIVITY_TYPE_ALT_MODE_TBT_USB
    )
}

/// `IOM_PORT_STATUS_REGS(offset, size)`: bit 0 is the register size
/// (0: 4 bytes, 1: 8 bytes), the rest the offset of port 0's register.
pub const IOM_PORT_STATUS_REGS_SZ_4: u32 = 0;
pub const IOM_PORT_STATUS_REGS_SZ_8: u32 = 1;

/// `iom_acpi_ids`: the IOM devices, in Linux's probe order.
pub const IOM_ACPI_IDS: [(&str, u32); 4] = [
    // Tiger Lake
    ("INTC1072", 0x560 | IOM_PORT_STATUS_REGS_SZ_4),
    // Alder Lake
    ("INTC1079", 0x160 | IOM_PORT_STATUS_REGS_SZ_4),
    // Meteor Lake
    ("INTC107A", 0x160 | IOM_PORT_STATUS_REGS_SZ_4),
    // Lunar Lake
    ("INTC10EA", 0x150 | IOM_PORT_STATUS_REGS_SZ_8),
];

/// `IOM_PORT_STATUS_REGS_OFFSET`.
pub const fn iom_port_status_regs_offset(d: u32) -> u32 {
    d & !1
}

/// `IOM_PORT_STATUS_REGS_SIZE`.
pub const fn iom_port_status_regs_size(d: u32) -> u32 {
    4 << (d & 1)
}

/// `struct altmode_req` (packed, little-endian).
#[derive(Copy, Clone, Debug, Default, PartialEq, Eq)]
pub struct AltmodeReq {
    pub usage: u8,
    pub mode_type: u8,
    pub mode_id: u8,
    pub mode_data: u32,
}

impl AltmodeReq {
    /// The eight bytes the IPC write buffer receives.
    pub fn to_bytes(&self) -> [u8; 8] {
        let d = self.mode_data.to_le_bytes();
        [
            self.usage,
            self.mode_type,
            self.mode_id,
            0,
            d[0],
            d[1],
            d[2],
            d[3],
        ]
    }
}

/// Register access to the IOM's status block (32-bit MMIO reads).
pub trait IomIo: Send + Sync {
    fn read32(&self, offset: u32) -> u32;
    /// The size of the mapped block in bytes.
    fn size(&self) -> u64;
}

/// The IOM a PMC mux reads its port status from (`pmc_usb_probe_iom`).
pub struct PmcUsbIom {
    /// The IOM's `_HID` (the TBT-capable IOMs change some request bits).
    pub hid: String,
    pub io: Arc<dyn IomIo>,
    /// `iom_port_status_offset`.
    pub port_status_offset: u32,
    /// `iom_port_status_size`.
    pub port_status_size: u32,
}

impl core::fmt::Debug for PmcUsbIom {
    fn fmt(&self, f: &mut core::fmt::Formatter<'_>) -> core::fmt::Result {
        f.debug_struct("PmcUsbIom")
            .field("hid", &self.hid)
            .field("port_status_offset", &self.port_status_offset)
            .field("port_status_size", &self.port_status_size)
            .finish_non_exhaustive()
    }
}

impl PmcUsbIom {
    /// `is_pmc_mux_tbt`.
    fn is_tbt(&self) -> bool {
        self.hid == "INTC1072" || self.hid == "INTC1079"
    }
}

/// The per-port state the callbacks change.
#[derive(Copy, Clone, Debug, PartialEq, Eq)]
struct PortState {
    iom_status: u32,
    orientation: Orientation,
    role: UsbRole,
}

/// `struct pmc_usb_port`.
pub struct PmcUsbPort {
    num: usize,
    ipc: Arc<IntelScuIpcDev>,
    iom: Arc<PmcUsbIom>,
    usb2_port: u8,
    usb3_port: u8,
    /// `typec_orientation` values; 0 (none) means not described.
    sbu_orientation: u8,
    hsl_orientation: u8,
    state: IrqSafeSpinLock<PortState>,
}

impl core::fmt::Debug for PmcUsbPort {
    fn fmt(&self, f: &mut core::fmt::Formatter<'_>) -> core::fmt::Result {
        f.debug_struct("PmcUsbPort")
            .field("num", &self.num)
            .field("usb2_port", &self.usb2_port)
            .field("usb3_port", &self.usb3_port)
            .field("state", &*self.state.lock())
            .finish_non_exhaustive()
    }
}

fn orientation_value(o: Orientation) -> u8 {
    typec_orientation_value(o)
}

const fn role_value(r: UsbRole) -> u8 {
    match r {
        UsbRole::None => 0,
        UsbRole::Host => 1,
        UsbRole::Device => 2,
    }
}

impl PmcUsbPort {
    /// The port's index under the PMC device.
    pub fn num(&self) -> usize {
        self.num
    }

    /// The offset of this port's IOM status register.
    fn status_offset(&self) -> u32 {
        // "SoC expects the USB Type-C port numbers to start with 0".
        let port_num = u32::from(self.usb3_port.wrapping_sub(1));
        self.iom.port_status_offset + port_num * self.iom.port_status_size
    }

    /// `update_port_status`: read the IOM status into the port state and
    /// return a copy of the state.
    fn update_port_status(&self) -> PortState {
        let status = self.iom.io.read32(self.status_offset());
        let mut st = self.state.lock();
        st.iom_status = status;
        *st
    }

    /// The IOM status register, read now (debugfs `iom_status`).
    pub fn iom_status(&self) -> u32 {
        self.update_port_status().iom_status
    }

    /// `pmc_usb_send_command`: the IPC answers in its read buffer; the
    /// status byte is response[2] for connect / disconnect, response[1]
    /// for the rest.
    async fn send_command(&self, msg: &[u8]) -> Result<(), i64> {
        let mut response = [0u8; 4];
        self.ipc
            .command(PMC_USBC_CMD, 0, msg, &mut response)
            .await?;
        let status_res = if msg[0] & 0xf < PMC_USB_SAFE_MODE {
            response[2]
        } else {
            response[1]
        };
        if status_res & PMC_USB_RESP_STATUS_FAILURE != 0 {
            if status_res & PMC_USB_RESP_STATUS_FATAL != 0 {
                return Err(EIO);
            }
            return Err(EBUSY);
        }
        Ok(())
    }

    /// `pmc_usb_command`: up to three tries while the PMC is busy.
    async fn command(&self, msg: &[u8]) -> Result<(), i64> {
        let mut ret = Err(EBUSY);
        for _ in 0..3 {
            ret = self.send_command(msg).await;
            if ret != Err(EBUSY) {
                break;
            }
        }
        ret
    }

    fn usage(&self, usage: u8) -> u8 {
        usage | self.usb3_port << PMC_USB_MSG_USB3_PORT_SHIFT
    }

    /// `pmc_usb_mux_dp_hpd`.
    async fn mux_dp_hpd(&self, st: &PortState, dp: &TypecDisplayportData) -> Result<(), i64> {
        let mut msg = [self.usage(PMC_USB_DP_HPD), 0u8];
        // Configure HPD first if HPD,IRQ comes together.
        if !iom_port_hpd_asserted(st.iom_status)
            && dp.status & DP_STATUS_IRQ_HPD != 0
            && dp.status & DP_STATUS_HPD_STATE != 0
        {
            msg[1] = PMC_USB_DP_HPD_LVL;
            self.command(&msg).await?;
        }
        if dp.status & DP_STATUS_IRQ_HPD != 0 {
            msg[1] = PMC_USB_DP_HPD_IRQ;
        }
        if dp.status & DP_STATUS_HPD_STATE != 0 {
            msg[1] |= PMC_USB_DP_HPD_LVL;
        }
        self.command(&msg).await
    }

    /// The orientation / role part of every alternate-mode request.
    fn altmode_ori_role(st: &PortState) -> u32 {
        (u32::from(orientation_value(st.orientation)).wrapping_sub(1) << PMC_USB_ALTMODE_ORI_SHIFT)
            | (u32::from(role_value(st.role)).wrapping_sub(1) << PMC_USB_ALTMODE_UFP_SHIFT)
    }

    /// `pmc_usb_mux_dp`.
    async fn mux_dp(
        &self,
        st: &PortState,
        state: &TypecMuxState,
        data: &TypecDisplayportData,
    ) -> Result<(), i64> {
        if activity_is_dp(st.iom_status) {
            if iom_port_hpd_asserted(st.iom_status)
                && data.status & DP_STATUS_IRQ_HPD == 0
                && data.status & DP_STATUS_HPD_STATE != 0
            {
                return Ok(());
            }
            return self.mux_dp_hpd(st, data).await;
        }
        let mut req = AltmodeReq {
            usage: self.usage(PMC_USB_ALT_MODE),
            mode_type: PMC_USB_MODE_TYPE_DP << PMC_USB_MODE_TYPE_SHIFT,
            ..AltmodeReq::default()
        };
        req.mode_data = Self::altmode_ori_role(st);
        req.mode_data |=
            (state.mode.wrapping_sub(TYPEC_STATE_MODAL) as u32) << PMC_USB_ALTMODE_DP_MODE_SHIFT;
        if !self.iom.is_tbt() {
            let cable_speed = (data.conf & DP_CONF_SIGNALLING_MASK) >> DP_CONF_SIGNALLING_SHIFT;
            let cable_type = (data.conf & DP_CONF_CABLE_TYPE_MASK) >> DP_CONF_CABLE_TYPE_SHIFT;
            // `u8 cable_speed`: the signalling nibble, three bits kept.
            req.mode_data |= pmc_usb_altmode_cable_spd(cable_speed);
            if cable_type == DP_CONF_CABLE_TYPE_OPTICAL {
                req.mode_data |= PMC_USB_ALTMODE_CABLE_TYPE;
            } else if cable_type == DP_CONF_CABLE_TYPE_RE_TIMER {
                req.mode_data |= PMC_USB_ALTMODE_ACTIVE_CABLE | PMC_USB_ALTMODE_RETIMER_CABLE;
            } else if cable_type == DP_CONF_CABLE_TYPE_RE_DRIVER {
                req.mode_data |= PMC_USB_ALTMODE_ACTIVE_CABLE;
            }
        }
        self.command(&req.to_bytes()).await?;
        if data.status & (DP_STATUS_IRQ_HPD | DP_STATUS_HPD_STATE) != 0 {
            return self.mux_dp_hpd(st, data).await;
        }
        Ok(())
    }

    /// `pmc_usb_mux_tbt`.
    async fn mux_tbt(&self, st: &PortState, data: &TypecThunderboltData) -> Result<(), i64> {
        let cable_rounded = tbt_cable_rounded_support(data.cable_mode);
        let cable_speed = tbt_cable_speed(data.cable_mode);
        if activity_is_tbt(st.iom_status) {
            return Ok(());
        }
        let mut req = AltmodeReq {
            usage: self.usage(PMC_USB_ALT_MODE),
            mode_type: PMC_USB_MODE_TYPE_TBT << PMC_USB_MODE_TYPE_SHIFT,
            ..AltmodeReq::default()
        };
        req.mode_data = Self::altmode_ori_role(st);
        if tbt_adapter(data.device_mode) == TBT_ADAPTER_TBT3 {
            req.mode_data |= PMC_USB_ALTMODE_TBT_TYPE;
        }
        if data.cable_mode & TBT_CABLE_OPTICAL != 0 {
            req.mode_data |= PMC_USB_ALTMODE_CABLE_TYPE;
        }
        if data.cable_mode & TBT_CABLE_LINK_TRAINING != 0 {
            req.mode_data |= PMC_USB_ALTMODE_ACTIVE_LINK;
        }
        if self.iom.is_tbt() {
            if data.enter_vdo & TBT_ENTER_MODE_ACTIVE_CABLE != 0
                || data.cable_mode & TBT_CABLE_RETIMER != 0
            {
                req.mode_data |= PMC_USB_ALTMODE_RETIMER_CABLE;
            }
        } else {
            if data.enter_vdo & TBT_ENTER_MODE_ACTIVE_CABLE != 0 {
                req.mode_data |= PMC_USB_ALTMODE_ACTIVE_CABLE;
            }
            if data.cable_mode & TBT_CABLE_RETIMER != 0 {
                req.mode_data |= PMC_USB_ALTMODE_RETIMER_CABLE;
            }
        }
        req.mode_data |= pmc_usb_altmode_cable_spd(cable_speed);
        req.mode_data |= pmc_usb_altmode_tbt_gen(cable_rounded);
        self.command(&req.to_bytes()).await
    }

    /// `pmc_usb_mux_usb4`.
    async fn mux_usb4(&self, st: &PortState, data: &EnterUsbData) -> Result<(), i64> {
        if activity_is_tbt(st.iom_status) {
            return Ok(());
        }
        let mut req = AltmodeReq {
            usage: self.usage(PMC_USB_ALT_MODE),
            mode_type: PMC_USB_MODE_TYPE_TBT << PMC_USB_MODE_TYPE_SHIFT,
            ..AltmodeReq::default()
        };
        // USB4 mode.
        req.mode_data = PMC_USB_ALTMODE_FORCE_LSR;
        if data.active_link_training {
            req.mode_data |= PMC_USB_ALTMODE_ACTIVE_LINK;
        }
        req.mode_data |= Self::altmode_ori_role(st);
        let cable_type = (data.eudo & EUDO_CABLE_TYPE_MASK) >> EUDO_CABLE_TYPE_SHIFT;
        // Linux's switch with its fall-throughs: optical adds the cable
        // type and continues as a retimer; a retimer adds RETIMER_CABLE
        // (Linux's `!INTC1072 || !INTC1079` holds for every IOM) and
        // continues into the active-cable default.
        if cable_type != EUDO_CABLE_TYPE_PASSIVE {
            if cable_type == EUDO_CABLE_TYPE_OPTICAL {
                req.mode_data |= PMC_USB_ALTMODE_CABLE_TYPE;
            }
            if cable_type == EUDO_CABLE_TYPE_OPTICAL || cable_type == EUDO_CABLE_TYPE_RE_TIMER {
                req.mode_data |= PMC_USB_ALTMODE_RETIMER_CABLE;
            }
            if self.iom.is_tbt() {
                req.mode_data |= PMC_USB_ALTMODE_RETIMER_CABLE;
            } else {
                req.mode_data |= PMC_USB_ALTMODE_ACTIVE_CABLE;
            }
            // Rounded data rate for active TBT3 and USB4 cables.
            req.mode_data |= pmc_usb_altmode_tbt_gen(1);
        }
        let cable_speed = (data.eudo & EUDO_CABLE_SPEED_MASK) >> EUDO_CABLE_SPEED_SHIFT;
        req.mode_data |= pmc_usb_altmode_cable_spd(cable_speed);
        self.command(&req.to_bytes()).await
    }

    /// `pmc_usb_mux_safe_state`.
    async fn mux_safe_state(&self, st: &PortState, state: &TypecMuxState) -> Result<(), i64> {
        if iom_port_activity(st.iom_status) == IOM_PORT_STATUS_ACTIVITY_TYPE_SAFE_MODE {
            return Ok(());
        }
        let svid = state.alt.map(|a| a.svid);
        if activity_is_dp(st.iom_status) && svid == Some(USB_TYPEC_DP_SID) {
            return Ok(());
        }
        if activity_is_tbt(st.iom_status) && svid == Some(USB_TYPEC_TBT_SID) {
            return Ok(());
        }
        self.command(&[self.usage(PMC_USB_SAFE_MODE)]).await
    }

    /// `pmc_usb_disconnect`.
    async fn disconnect(&self, st: &PortState) -> Result<(), i64> {
        if st.iom_status & IOM_PORT_STATUS_CONNECTED == 0 {
            return Ok(());
        }
        // Clear DisplayPort HPD if it's still asserted (the outcome is not
        // checked, as in Linux).
        if iom_port_hpd_asserted(st.iom_status) {
            let _ = self.mux_dp_hpd(st, &TypecDisplayportData::default()).await;
        }
        let msg = [
            self.usage(PMC_USB_DISCONNECT),
            self.usb2_port << PMC_USB_MSG_USB2_PORT_SHIFT,
        ];
        self.command(&msg).await
    }

    /// `sbu_orientation` / `hsl_orientation`: the described orientation,
    /// else the plug's, as 0 (normal) / 1 (reverse).
    fn fixed_or_plug(fixed: u8, st: &PortState) -> u8 {
        if fixed != 0 {
            fixed - 1
        } else {
            orientation_value(st.orientation).wrapping_sub(1)
        }
    }

    /// `pmc_usb_connect`.
    async fn connect(&self, st: &PortState, role: UsbRole) -> Result<(), i64> {
        let ufp = u8::from(role == UsbRole::Device);
        if st.orientation == Orientation::Unknown {
            return Err(EINVAL);
        }
        if st.iom_status & IOM_PORT_STATUS_CONNECTED != 0 {
            if st.role == role || st.role == UsbRole::None {
                return Ok(());
            }
            // Role swap.
            self.disconnect(st).await?;
        }
        let msg = [
            self.usage(PMC_USB_CONNECT),
            self.usb2_port << PMC_USB_MSG_USB2_PORT_SHIFT
                | ufp << PMC_USB_MSG_UFP_SHIFT
                | Self::fixed_or_plug(self.hsl_orientation, st) << PMC_USB_MSG_ORI_HSL_SHIFT
                | Self::fixed_or_plug(self.sbu_orientation, st) << PMC_USB_MSG_ORI_AUX_SHIFT,
        ];
        self.command(&msg).await
    }
}

impl PmcUsbPort {
    /// `pmc_usb_mux_set`.
    async fn pmc_mux_set(&self, state: TypecMuxState) -> Result<(), i64> {
        let state = &state;
        let st = self.update_port_status();
        if st.orientation == Orientation::Unknown || st.role == UsbRole::None {
            return Ok(());
        }
        if state.mode == TYPEC_STATE_SAFE {
            return self.mux_safe_state(&st, state).await;
        }
        if state.mode == TYPEC_STATE_USB {
            return self.connect(&st, st.role).await;
        }
        if let Some(alt) = state.alt {
            // Linux reads `state->data` as the mode's data structure; a
            // state without it is refused here instead of being read.
            match (alt.svid, &state.data) {
                (USB_TYPEC_TBT_SID, TypecMuxData::Thunderbolt(d)) => {
                    return self.mux_tbt(&st, d).await
                }
                (USB_TYPEC_DP_SID, TypecMuxData::DisplayPort(d)) => {
                    return self.mux_dp(&st, state, d).await
                }
                (USB_TYPEC_TBT_SID | USB_TYPEC_DP_SID, _) => return Err(EINVAL),
                _ => {}
            }
        } else {
            match state.mode {
                // REVISIT (Linux): try with usb3_port set to 0?
                TYPEC_MODE_USB2 => {}
                TYPEC_MODE_USB3 => return self.connect(&st, st.role).await,
                TYPEC_MODE_USB4 => {
                    return match &state.data {
                        TypecMuxData::EnterUsb(d) => self.mux_usb4(&st, d).await,
                        _ => Err(EINVAL),
                    }
                }
                _ => {}
            }
        }
        Err(EOPNOTSUPP)
    }

    /// `pmc_usb_set_orientation`: recorded for the next connect; no PMC
    /// message.
    fn pmc_set_orientation(&self, orientation: Orientation) -> Result<(), i64> {
        self.update_port_status();
        self.state.lock().orientation = orientation;
        Ok(())
    }

    /// `pmc_usb_set_role`: the role is recorded whatever the PMC says.
    async fn pmc_set_role(&self, role: UsbRole) -> Result<(), i64> {
        let st = self.update_port_status();
        let ret = if role == UsbRole::None {
            self.disconnect(&st).await
        } else {
            self.connect(&st, role).await
        };
        self.state.lock().role = role;
        ret
    }
}

impl TypecMuxOps for PmcUsbPort {
    fn set(&self, state: TypecMuxState) -> TypecMuxFuture<'_> {
        Box::pin(self.pmc_mux_set(state))
    }
}

impl TypecSwitchOps for PmcUsbPort {
    fn set(&self, orientation: Orientation) -> TypecMuxFuture<'_> {
        Box::pin(core::future::ready(self.pmc_set_orientation(orientation)))
    }
}

impl UsbRoleSwitchOps for PmcUsbPort {
    fn set(&self, role: UsbRole) -> UsbRoleFuture<'_, Result<(), i64>> {
        Box::pin(self.pmc_set_role(role))
    }
}

/// One registered connector: the port and its three class devices.
#[derive(Debug)]
pub struct PmcUsbPortDevs {
    pub port: Arc<PmcUsbPort>,
    pub typec_sw: Arc<TypecSwitchDev>,
    pub typec_mux: Arc<TypecMuxDev>,
    pub usb_sw: Arc<UsbRoleSwitch>,
}

/// `struct pmc_usb`: one bound `INTC105C` device.
#[derive(Debug)]
pub struct PmcUsb {
    name: String,
    iom: Arc<PmcUsbIom>,
    ports: Vec<PmcUsbPortDevs>,
}

impl PmcUsb {
    /// `dev_name`: `INTC105C:<instance>`.
    pub fn name(&self) -> &str {
        &self.name
    }
    pub fn ports(&self) -> &[PmcUsbPortDevs] {
        &self.ports
    }
    pub fn iom(&self) -> &PmcUsbIom {
        &self.iom
    }
}

/// The bound devices (Linux's driver data).
static PMC_DEVICES: SharedRegistryLock<Vec<Arc<PmcUsb>>> = SharedRegistryLock::new(Vec::new());

/// The bound PMC mux devices.
pub fn pmc_usb_devices() -> Vec<Arc<PmcUsb>> {
    PMC_DEVICES.lock().clone()
}

/// `fwnode_property_read_u8`: missing is `-EINVAL`, too large
/// `-EOVERFLOW`.
fn read_u8(node: &Fwnode, name: &str) -> Result<u8, i64> {
    let v = fwnode_property_read_u32(node, name).ok_or(EINVAL)?;
    u8::try_from(v).map_err(|_| EOVERFLOW)
}

/// `fwnode_property_read_string` + `typec_find_orientation`.
///
/// NARF's firmware-node layer matches strings rather than returning them,
/// so a value that is none of `unknown` / `normal` / `reverse` reads as
/// not described; Linux stores `typec_find_orientation`'s `-EINVAL` in the
/// orientation and shifts it into the connect message.
fn read_orientation(node: &Fwnode, name: &str) -> u8 {
    if !fwnode_property_present(node, name) {
        return 0;
    }
    narf_drivers_extcon::typec_mux::TYPEC_ORIENTATIONS
        .iter()
        .find(|s| fwnode_property_match_string(node, name, s))
        .and_then(|s| typec_find_orientation(s))
        .map_or(0, orientation_value)
}

/// `pmc_usb_register_port`.
fn register_port(
    index: usize,
    fwnode: &Fwnode,
    ipc: &Arc<IntelScuIpcDev>,
    iom: &Arc<PmcUsbIom>,
    parent_name: &str,
    parent: &SysfsParent,
) -> Result<PmcUsbPortDevs, i64> {
    let usb2_port = read_u8(fwnode, "usb2-port-number")?;
    let usb3_port = read_u8(fwnode, "usb3-port-number")?;
    let port = narf_lib::sync::shared_arc(PmcUsbPort {
        num: index,
        ipc: ipc.clone(),
        iom: iom.clone(),
        usb2_port,
        usb3_port,
        sbu_orientation: read_orientation(fwnode, "sbu-orientation"),
        hsl_orientation: read_orientation(fwnode, "hsl-orientation"),
        state: IrqSafeSpinLock::new(PortState {
            iom_status: 0,
            orientation: Orientation::Unknown,
            role: UsbRole::None,
        }),
    });
    // Linux reads the register wherever `usb3-port-number` puts it; a
    // register outside the IOM's mapping is refused instead.
    if u64::from(port.status_offset()) + 4 > iom.io.size() {
        return Err(EINVAL);
    }
    let name = fwnode_get_name(fwnode);
    let typec_sw = typec_switch_register(TypecSwitchDesc {
        fwnode: Some(fwnode.clone()),
        name: Some(name.clone()),
        parent_name: parent_name.to_string(),
        parent: parent.clone(),
        ops: port.clone(),
    })?;
    let typec_mux = match typec_mux_register(TypecMuxDesc {
        fwnode: Some(fwnode.clone()),
        name: Some(name.clone()),
        parent_name: parent_name.to_string(),
        parent: parent.clone(),
        ops: port.clone(),
    }) {
        Ok(m) => m,
        Err(e) => {
            typec_switch_unregister(&typec_sw);
            return Err(e);
        }
    };
    let usb_sw = match usb_role_switch_register(UsbRoleSwitchDesc {
        fwnode: Some(fwnode.clone()),
        allow_userspace_control: true,
        name: Some(name),
        parent_name: parent_name.to_string(),
        parent: parent.clone(),
        ops: port.clone(),
    }) {
        Ok(s) => s,
        Err(e) => {
            typec_mux_unregister(&typec_mux);
            typec_switch_unregister(&typec_sw);
            return Err(e);
        }
    };
    Ok(PmcUsbPortDevs {
        port,
        typec_sw,
        typec_mux,
        usb_sw,
    })
}

fn unregister_ports(ports: &[PmcUsbPortDevs]) {
    for p in ports {
        typec_switch_unregister(&p.typec_sw);
        typec_mux_unregister(&p.typec_mux);
        usb_role_switch_unregister(&p.usb_sw);
    }
}

/// `pmc_mux_debugfs_root`: `usb/intel_pmc_mux`.
fn debugfs_root() -> Option<DebugDir> {
    DebugDir::root().dir("usb")?.dir("intel_pmc_mux")
}

/// `port_iom_status_show`.
pub fn iom_status_text(status: u32) -> String {
    format!("0x{status:08x}\n")
}

/// `pmc_mux_port_debugfs_init`.
fn port_debugfs_init(dir: &DebugDir, port: &Arc<PmcUsbPort>) {
    let name = format!("port{}", i32::from(port.usb3_port) - 1);
    let Ok(pdir) = dir.create_dir(&name) else {
        return;
    };
    let p = port.clone();
    let _ = pdir.create_file(
        "iom_status",
        DebugFile::show(0o400, move |out| {
            out.push_str(&iom_status_text(p.iom_status()));
            Ok(())
        }),
    );
}

/// What `pmc_usb_probe` binds: the device's name and firmware node, the
/// device node its class devices go under, and how to find the IOM.
pub struct PmcUsbDesc {
    pub name: String,
    pub fwnode: Fwnode,
    pub parent: Option<TcbArc<Kobject>>,
}

impl core::fmt::Debug for PmcUsbDesc {
    fn fmt(&self, f: &mut core::fmt::Formatter<'_>) -> core::fmt::Result {
        f.debug_struct("PmcUsbDesc")
            .field("name", &self.name)
            .field("fwnode", &self.fwnode)
            .finish_non_exhaustive()
    }
}

/// `pmc_usb_probe`: at most four connector nodes (`-ERANGE`), the PMC IPC
/// (`-EPROBE_DEFER` until it registers), the IOM (`probe_iom`'s error),
/// then every connector's switch, mux and role switch; a failing port
/// unregisters the ones before it.
pub fn pmc_usb_probe(
    desc: PmcUsbDesc,
    probe_iom: impl FnOnce() -> Result<PmcUsbIom, i64>,
) -> Result<Arc<PmcUsb>, i64> {
    let children = fwnode_children(&desc.fwnode);
    // The IOM microcontroller has a limitation of max 4 ports.
    if children.len() > 4 {
        let _ = writeln!(
            narf_console::Writer,
            "{PMC_USB_DRIVER} {}: driver limited to 4 ports",
            desc.name
        );
        return Err(ERANGE);
    }
    let ipc = intel_scu_ipc::intel_scu_ipc_dev_get().ok_or(EPROBE_DEFER)?;
    let iom = Arc::new(probe_iom()?);
    let dentry = debugfs_root().and_then(|r| r.create_dir(&desc.name).ok());
    let parent = match &desc.parent {
        Some(p) => SysfsParent::Device(p.clone()),
        None => SysfsParent::Virtual,
    };
    let mut ports = Vec::with_capacity(children.len());
    for (i, fwnode) in children.iter().enumerate() {
        match register_port(i, fwnode, &ipc, &iom, &desc.name, &parent) {
            Ok(p) => {
                if let Some(d) = &dentry {
                    port_debugfs_init(d, &p.port);
                }
                ports.push(p);
            }
            Err(e) => {
                unregister_ports(&ports);
                if let Some(r) = debugfs_root() {
                    r.remove(&desc.name);
                }
                return Err(e);
            }
        }
    }
    let pmc = Arc::new(PmcUsb {
        name: desc.name,
        iom,
        ports,
    });
    PMC_DEVICES.lock().push(pmc.clone());
    Ok(pmc)
}

/// `pmc_usb_remove`.
pub fn pmc_usb_remove(pmc: &Arc<PmcUsb>) {
    PMC_DEVICES.lock().retain(|p| !Arc::ptr_eq(p, pmc));
    unregister_ports(&pmc.ports);
    if let Some(r) = debugfs_root() {
        r.remove(&pmc.name);
    }
}

// ── ACPI ─────────────────────────────────────────────────────────

/// MMIO reads of a mapped IOM block.
struct MmioIom {
    va: u64,
    len: u64,
    /// Given back with the mux, for one that did not bind.
    _claim: narf_bus::MmioClaim,
}

impl IomIo for MmioIom {
    fn read32(&self, offset: u32) -> u32 {
        let off = u64::from(offset);
        if off % 4 != 0 || off + 4 > self.len {
            return u32::MAX;
        }
        // SAFETY: in range and aligned; the IOM block stays mapped while
        // the PMC mux is bound (it is never unbound once probed).
        unsafe { core::ptr::read_volatile((self.va + off) as *const u32) }
    }
    fn size(&self) -> u64 {
        self.len
    }
}

/// `pmc_usb_probe_iom`: the first present IOM of `iom_acpi_ids`
/// (`-ENODEV` without one), mapped from its first memory resource
/// (`-ENOMEM` without one).
fn probe_iom_acpi() -> Result<PmcUsbIom, i64> {
    let (hid, regs, path) = IOM_ACPI_IDS
        .iter()
        .find_map(|&(hid, regs)| {
            narf_aml::find_all_devices_by_hid(hid)
                .into_iter()
                .find(|n| intel_scu_ipc::acpi_device_present(&n.path))
                .map(|n| (hid, regs, n.path))
        })
        .ok_or(ENODEV)?;
    let items = intel_scu_ipc::acpi_crs(&path);
    let (base, len) = intel_scu_ipc::first_memory_resource(&items).ok_or(ENOMEM)?;
    if base == 0 || len == 0 {
        return Err(ENOMEM);
    }
    // SAFETY: `_CRS` hands the IOM block to this driver; Device attributes
    // keep the status registers uncached.
    let claim =
        unsafe { narf_bus::claim_mmio(base, len, &path) }.map_err(intel_scu_ipc::claim_errno)?;
    Ok(PmcUsbIom {
        hid: hid.to_string(),
        io: Arc::new(MmioIom {
            va: claim.region().virt,
            len,
            _claim: claim,
        }),
        port_status_offset: iom_port_status_regs_offset(regs),
        port_status_size: iom_port_status_regs_size(regs),
    })
}

/// Bind every present `INTC105C` device (`pmc_usb_driver`).
pub fn intel_pmc_mux_probe_all() -> narf_init::InitResult {
    let mut bound = 0usize;
    for node in narf_aml::find_all_devices_by_hid(PMC_USB_ACPI_HID) {
        if !intel_scu_ipc::acpi_device_present(&node.path) {
            continue;
        }
        let name = intel_scu_ipc::acpi_device_name(&node.path, PMC_USB_ACPI_HID);
        let parent = intel_scu_ipc::acpi_platform_device_node(
            &node.path,
            &name,
            PMC_USB_DRIVER,
            &intel_scu_ipc::acpi_modalias(&node.path, PMC_USB_ACPI_HID),
        );
        let desc = PmcUsbDesc {
            name: name.clone(),
            fwnode: Fwnode::Acpi(node.path.to_string()),
            parent: Some(parent),
        };
        match pmc_usb_probe(desc, probe_iom_acpi) {
            Ok(_) => bound += 1,
            Err(e) => {
                // NARF has no deferred-probe list: the IPC binds at
                // Stage::Device, ahead of this, or not at all.
                let _ = writeln!(
                    narf_console::Writer,
                    "{PMC_USB_DRIVER} {name}: probe with driver {PMC_USB_DRIVER} failed with error -{e}"
                );
            }
        }
    }
    if bound == 0 {
        narf_init::InitResult::NotPresent
    } else {
        narf_init::InitResult::Ok
    }
}

#[doc(hidden)]
pub fn __reset_for_test() {
    let devices = core::mem::take(&mut *PMC_DEVICES.lock());
    for pmc in &devices {
        unregister_ports(&pmc.ports);
    }
    if let Some(usb) = DebugDir::root().child("usb") {
        usb.remove("intel_pmc_mux");
    }
}

#[cfg(feature = "kernel-test")]
#[path = "intel_pmc_mux_tests.rs"]
mod tests;
