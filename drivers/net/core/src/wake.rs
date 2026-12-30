// SPDX-License-Identifier: GPL-2.0-or-later
// SPDX-FileCopyrightText: NARF contributors
// Linux kernel credits: see LICENSES.md.

//! Wake-on-LAN as the wired drivers share it.
//!
//! Every Linux `ethtool_ops.set_wol` ends in
//! `device_set_wakeup_enable(&pdev->dev, ..)`: only then does the PCI core arm
//! PME when it puts the function to sleep. [`WakeFunction`] is that half.
//! [`WolControl`] is the control surface of a driver whose only ethtool
//! settings are those of Wake-on-LAN.

use narf_lib::tcb_arena::TcbArc;

use narf_bus::{BusDevice, BusDeviceCap};
use narf_capabilities::{Cap, Write};
use narf_net::nic::WolInfo;

/// `WAKE_PHY`: a link change.
pub const WAKE_PHY: u32 = 1 << 0;
/// `WAKE_UCAST`: a frame to the station address.
pub const WAKE_UCAST: u32 = 1 << 1;
/// `WAKE_MCAST`: a multicast frame.
pub const WAKE_MCAST: u32 = 1 << 2;
/// `WAKE_BCAST`: a broadcast frame.
pub const WAKE_BCAST: u32 = 1 << 3;
/// `WAKE_ARP`: an ARP request for the address of the interface.
pub const WAKE_ARP: u32 = 1 << 4;
/// `WAKE_MAGIC`: a magic packet.
pub const WAKE_MAGIC: u32 = 1 << 5;

/// The PCI function behind an interface, whose `power/wakeup` flag the driver
/// sets.
#[derive(Copy, Clone, Debug)]
pub struct WakeFunction {
    cap: Cap<BusDeviceCap, Write>,
    device: BusDevice,
}

impl WakeFunction {
    pub const fn new(cap: Cap<BusDeviceCap, Write>, device: BusDevice) -> Self {
        Self { cap, device }
    }

    /// `device_can_wakeup(&pdev->dev)`.
    pub fn can_wake(&self) -> bool {
        narf_bus::wakeup::device_can_wakeup(&self.device)
    }

    /// `device_may_wakeup(&pdev->dev)`.
    pub fn may_wake(&self) -> bool {
        narf_bus::wakeup::device_may_wakeup(&self.device)
    }

    /// `device_set_wakeup_enable(&pdev->dev, enable)`. The drivers ignore its
    /// result, as an unchanged flag is an error too.
    pub fn set(&self, enable: bool) {
        let _ = narf_bus::wakeup::device_set_wakeup_enable(&self.cap, &self.device, enable);
    }
}

/// `ethtool_ops.get_wol` and `set_wol` of a driver.
pub trait WakeOnLan: core::fmt::Debug + Send + Sync {
    /// `(supported, wolopts)`, both `WAKE_*` masks.
    fn wol(&self) -> (u32, u32);
    /// Take new options, or an errno. Returns whether the function may wake
    /// the system with them.
    fn set_wol(&self, wolopts: u32) -> Result<bool, i32>;
}

/// The device control of an interface that has Wake-on-LAN and no other
/// settings.
#[derive(Debug)]
pub struct WolControl<T: WakeOnLan> {
    nic: TcbArc<T>,
    function: Option<WakeFunction>,
}

impl<T: WakeOnLan> WolControl<T> {
    /// `function` is `None` for a register model.
    pub fn new(nic: TcbArc<T>, function: Option<WakeFunction>) -> Self {
        Self { nic, function }
    }
}

impl<T: WakeOnLan> narf_net::iface::DeviceControl for WolControl<T> {
    /// The MTU and the addresses stay with the registry, as for an interface
    /// without a control.
    fn configure(&self, _config: &narf_net::iface::DeviceConfig) -> Result<(), i32> {
        Ok(())
    }
    fn nic(&self) -> Option<&dyn narf_net::nic::NicControl> {
        Some(self)
    }
}

impl<T: WakeOnLan> narf_net::nic::NicControl for WolControl<T> {
    fn channels_supported(&self) -> bool {
        false
    }
    fn rss_supported(&self) -> bool {
        false
    }
    fn wol(&self) -> Result<WolInfo, i32> {
        let (supported, wolopts) = self.nic.wol();
        Ok(WolInfo {
            supported,
            wolopts,
            sopass: [0; 6],
        })
    }
    fn set_wol(&self, wol: WolInfo) -> Result<(), i32> {
        let wake = self.nic.set_wol(wol.wolopts)?;
        if let Some(function) = &self.function {
            function.set(wake);
        }
        Ok(())
    }
}
