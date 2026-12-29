// SPDX-License-Identifier: GPL-2.0-or-later
// SPDX-FileCopyrightText: NARF contributors
// Linux driver family: drivers/net/ethernet/aquantia/atlantic/. See LICENSES.md.

//! Hardware monitoring (PHY / MAC temperature) — Linux
//! `atlantic/aq_drvinfo.c` (all of it): `aq_hwmon_read`,
//! `aq_hwmon_read_string`, `aq_hwmon_is_visible` and
//! `aq_drvinfo_init`.
//!
//! Linux registers one hwmon device named after the netdev with two
//! temperature channels, `temp1` "PHY Temperature" (firmware
//! `get_phy_temp`) and `temp2` "MAC Temperature" (firmware
//! `get_mac_temp`, else the backend's `hw_get_mac_temp`), each visible
//! only when its op exists. NARF's hwmon framework takes an
//! `Arc<dyn HwmonDevice>`
//! ([`narf_drivers_hwmon::registry::hwmon_device_register_with_info`]);
//! [`AqHwmon`] is that device, labels in Linux's `atl_temp_label[]`
//! order. [`aq_drvinfo_exit`] is the devres release on remove.

#![allow(dead_code)]

use alloc::sync::Arc;
use alloc::vec::Vec;

use crate::os::{narf_drivers_hwmon, narf_lib};
use narf_drivers_hwmon::registry::HwmonId;
use narf_drivers_hwmon::HwmonDevice;
use narf_lib::sync::IrqSafeSpinLock;

use crate::hw::{AqResult, FwOp, HwOp, EIO, EOPNOTSUPP};
use crate::nic::AqNic;
use narf_lib::tcb_arena::TcbArc;

/// `atl_temp_label[]`.
pub const ATL_TEMP_LABEL: [&str; 2] = ["PHY Temperature", "MAC Temperature"];

/// The hwmon device of one Atlantic port (`devm_hwmon_device_register_with_info`
/// with `aq_hwmon_chip_info`; `dev_get_drvdata` is [`AqHwmon::nic`]).
pub struct AqHwmon {
    nic: TcbArc<AqNic>,
}

impl core::fmt::Debug for AqHwmon {
    fn fmt(&self, f: &mut core::fmt::Formatter<'_>) -> core::fmt::Result {
        f.debug_struct("AqHwmon")
            .field("name", &self.nic.ifname())
            .finish_non_exhaustive()
    }
}

impl AqHwmon {
    /// The device for `nic`.
    pub fn new(nic: TcbArc<AqNic>) -> Self {
        Self { nic }
    }
}

/// `aq_hwmon_read(dev, hwmon_temp, hwmon_temp_input, channel)`:
/// millidegrees from the firmware (channel 0, PHY) or from the
/// firmware / backend MAC sensor (channel 1); `-EOPNOTSUPP` for a
/// missing op or another channel. NARF: `-EIO` once the device is gone
/// (Linux unregisters the hwmon device with the PCI function), the
/// read runs under the NIC lock.
pub fn aq_hwmon_read(nic: &AqNic, channel: u32) -> Result<i32, i32> {
    if !crate::netdev::netif_device_present(nic) {
        return Err(EIO);
    }
    let mut g = nic.lock();
    // The backend MAC sensor needs no firmware: a missing `fw()` must
    // not hide channel 1 when `hw_get_mac_temp` exists.
    let fw = g.hw.fw().ok();
    let ops = g.aq_hw_ops;
    match channel {
        0 => {
            let Some(fw) = fw.filter(|fw| fw.supports(FwOp::GetPhyTemp)) else {
                return Err(EOPNOTSUPP);
            };
            fw.get_phy_temp(&mut g.hw).map_err(|e| e.errno())
        }
        1 => {
            let fw_mac = fw.filter(|fw| fw.supports(FwOp::GetMacTemp));
            if fw_mac.is_none() && !ops.supports(HwOp::GetMacTemp) {
                return Err(EOPNOTSUPP);
            }
            if let Some(fw) = fw_mac {
                fw.get_mac_temp(&mut g.hw).map_err(|e| e.errno())
            } else {
                // `hw_get_mac_temp(hw, (u32 *)&temp)`: the unsigned
                // value read back as `int`.
                ops.hw_get_mac_temp(&mut g.hw)
                    .map(|t| t as i32)
                    .map_err(|e| e.errno())
            }
        }
        _ => Err(EOPNOTSUPP),
    }
}

/// `aq_hwmon_read_string(..., hwmon_temp_label, channel)`.
pub fn aq_hwmon_read_string(channel: u32) -> Result<&'static str, i32> {
    ATL_TEMP_LABEL
        .get(channel as usize)
        .copied()
        .ok_or(EOPNOTSUPP)
}

/// `aq_hwmon_is_visible(nic, hwmon_temp, attr, channel)` for the
/// input / label attributes: channel 0 needs the firmware PHY sensor,
/// channel 1 the firmware or backend MAC sensor.
pub fn aq_hwmon_is_visible(nic: &AqNic, channel: u32) -> bool {
    let g = nic.lock();
    let fw = g.hw.fw().ok();
    match channel {
        0 => fw.is_some_and(|fw| fw.supports(FwOp::GetPhyTemp)),
        1 => {
            fw.is_some_and(|fw| fw.supports(FwOp::GetMacTemp))
                || g.aq_hw_ops.supports(HwOp::GetMacTemp)
        }
        _ => false,
    }
}

impl HwmonDevice for AqHwmon {
    /// `ndev->name`.
    fn name(&self) -> &str {
        self.nic.ifname()
    }

    fn read_temp(&self, label: &str) -> Option<i32> {
        let channel = ATL_TEMP_LABEL.iter().position(|l| *l == label)? as u32;
        if !aq_hwmon_is_visible(&self.nic, channel) {
            return None;
        }
        aq_hwmon_read(&self.nic, channel).ok()
    }

    fn read_fan(&self, _label: &str) -> Option<u32> {
        None
    }

    fn read_voltage(&self, _label: &str) -> Option<i32> {
        None
    }

    fn set_fan(&self, _label: &str, _level: u8) -> bool {
        false
    }

    /// `HWMON_T_INPUT | HWMON_T_LABEL`, each channel only while its
    /// sensor op exists (`aq_hwmon_is_visible`): a label whose channel
    /// is not visible must not be published.
    fn temp_label_visible(&self, label: &str) -> bool {
        ATL_TEMP_LABEL
            .iter()
            .position(|l| *l == label)
            .is_some_and(|c| aq_hwmon_is_visible(&self.nic, c as u32))
    }

    /// The visible channels' labels (`aq_hwmon_is_visible`).
    fn list_labels(&self) -> Vec<&str> {
        (0..ATL_TEMP_LABEL.len() as u32)
            .filter(|c| aq_hwmon_is_visible(&self.nic, *c))
            .filter_map(|c| aq_hwmon_read_string(c).ok())
            .collect()
    }
}

/// The hwmon devices `aq_drvinfo_init` registered, by NIC address: the
/// devres Linux attaches to the PCI device for
/// `devm_hwmon_device_register_with_info`.
static AQ_HWMON_DEVRES: IrqSafeSpinLock<Vec<(usize, HwmonId)>> = IrqSafeSpinLock::new(Vec::new());

fn devres_key(nic: &AqNic) -> usize {
    nic as *const AqNic as usize
}

/// `aq_drvinfo_init(ndev)`: `devm_hwmon_device_register_with_info(dev,
/// ndev->name, aq_nic, &aq_hwmon_chip_info, NULL)` — the device and its
/// name under one hwmon id; a NIC probed after the Stage::Late sysfs
/// bridge gets its node at once. NARF also publishes, at the same point
/// after `register_netdev`, what Linux's ethtool core asks the driver for
/// on every call (`get_drvinfo`) and the netdev's toggleable features
/// (`crate::ethtool::aq_ethtool_init`).
pub fn aq_drvinfo_init(nic: &TcbArc<AqNic>) -> AqResult {
    let id = narf_drivers_hwmon::registry::hwmon_device_register_with_info(
        narf_drivers_hwmon::registry::RegisteredSensor {
            name: nic.ifname(),
            description: nic.board.name,
            bus_loc: "",
        },
        narf_lib::sync::shared_arc(AqHwmon::new(nic.clone())),
    );
    AQ_HWMON_DEVRES.lock().push((devres_key(nic), id));
    crate::ethtool::aq_ethtool_init(nic);
    Ok(())
}

/// The devres release of [`aq_drvinfo_init`]'s registration, which Linux
/// runs when the PCI driver unbinds (`devres_release_all` after
/// `aq_pci_remove`): `hwmon_device_unregister`. The `/sys/class/hwmon`
/// node goes, and with the registry's reference the NIC's. Idempotent.
pub fn aq_drvinfo_exit(nic: &AqNic) {
    let key = devres_key(nic);
    let ids: Vec<HwmonId> = {
        let mut g = AQ_HWMON_DEVRES.lock();
        let ids = g
            .iter()
            .filter(|(k, _)| *k == key)
            .map(|(_, id)| *id)
            .collect();
        g.retain(|(k, _)| *k != key);
        ids
    };
    for id in ids {
        narf_drivers_hwmon::registry::unregister_device(id);
    }
}
