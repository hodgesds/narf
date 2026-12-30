// SPDX-License-Identifier: GPL-2.0-or-later
// SPDX-FileCopyrightText: NARF contributors
// Linux driver family: drivers/net/wireless/realtek/rtl8xxxu/. See LICENSES.md.

//! System sleep for the admitted RTL8188EU/RTL8192EU/RTL8723BU stations.
//!
//! Linux `rtl8xxxu_driver` has no `.suspend`/`.resume` and the family has
//! no WoWLAN (`rtl8xxxu_ops` has no WoWLAN op), so the USB core
//! (`usb/core/driver.c::usb_suspend` -> `unbind_no_pm_drivers_interfaces`)
//! forced-unbinds the driver before the device suspends and
//! `usb_resume_complete` rebinds it fresh after resume — the same story
//! `rtw88::usb_recovery::system` implements for RTL8821CU. NARF's USB
//! core re-enumerates on sleep, so the disconnect half is
//! `rtl8xxxu_unbind` in `mod.rs` (DEVICES entry removed, station
//! withdrawn, singleton released, netdev unregistered) and the resume
//! half is the fresh probe's attach, published DOWN as
//! `register_netdevice` starts it.
//!
//! This hook is the quiesce ahead of that: prepare runs the existing
//! administrative park (disconnect, cache/nonce/PTK cleared, radio
//! power-off) for every target — s2idle, S3 and S4 freeze alike, since
//! there is no WoW to arm for any of them. If the function survives
//! sleep without re-enumeration, resume is the fresh-init wake (the
//! IFF_UP path) restoring the pre-sleep administrative state; if it was
//! withdrawn, resume finds nothing bound and the re-probe owns the
//! fresh attach. No association or key survives either way.
use alloc::boxed::Box;
use narf_power::{
    device_pm::DevicePmError,
    system_pm::{AsyncSystemPm, SystemPmFuture, SystemSleepState},
};
use narf_wireless::WirelessError;

fn pm_error(error: WirelessError) -> DevicePmError {
    if error == WirelessError::Busy {
        DevicePmError::Busy
    } else {
        DevicePmError::DriverError
    }
}

/// Park every published station; a failure resumes the ones already
/// parked so a refused prepare leaves the devices usable, as
/// `AsyncSystemPm::prepare_suspend` requires.
async fn prepare() -> Result<(), DevicePmError> {
    super::interface::system_park_active()
        .await
        .map_err(pm_error)?;
    if let Err(error) = super::gen2_interface::system_park_active().await {
        let _ = super::interface::system_resume_active().await;
        return Err(pm_error(error));
    }
    Ok(())
}

async fn resume() -> Result<(), DevicePmError> {
    let first = super::interface::system_resume_active().await;
    let second = super::gen2_interface::system_resume_active().await;
    first.and(second).map_err(pm_error)
}

struct SystemPm;

impl AsyncSystemPm for SystemPm {
    fn prepare_suspend<'a>(&'a self) -> SystemPmFuture<'a> {
        Box::pin(prepare())
    }
    /// Cold park for every target, S4 freeze included: rtl8xxxu has no
    /// WoWLAN, so there is nothing target-specific to arm or refuse.
    fn prepare_suspend_target<'a>(&'a self, _target: SystemSleepState) -> SystemPmFuture<'a> {
        Box::pin(prepare())
    }
    fn resume_from_suspend<'a>(&'a self) -> SystemPmFuture<'a> {
        Box::pin(resume())
    }
}

/// Register the family hook once, from `rtl8xxxu::register`.
pub(super) fn register() {
    narf_power::system_pm::register_async_system_pm(
        "rtl8xxxu",
        narf_lib::tcb_arena::TcbArc::new(SystemPm),
    );
}
