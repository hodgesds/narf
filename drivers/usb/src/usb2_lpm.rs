// SPDX-License-Identifier: GPL-2.0-or-later
// SPDX-FileCopyrightText: NARF contributors
// Linux sources for this file:
// - drivers/usb/core/driver.c (GPL-2.0): usb_enable_usb2_hardware_lpm,
//   usb_disable_usb2_hardware_lpm.
// - drivers/usb/core/hub.c (GPL-2.0): hub_set_initial_usb2_lpm_policy.
// - drivers/usb/core/sysfs.c (GPL-2.0): usb2_hardware_lpm_attr.
// - drivers/usb/host/xhci.c (GPL-2.0): xhci_update_device,
//   xhci_set_usb2_hardware_lpm, xhci_calculate_hird_besl,
//   xhci_calculate_usb2_hw_lpm_params.
//   Original authors: Sarah Sharp; Andiry Xu; Mathias Nyman
// Linux kernel credits: see LICENSES.md.

//! USB 2 link power management (L1): between two transfers the xHCI lets the
//! link of a device rest for a moment, without a word from software.
//!
//! It works for a device on a root port that is not a hub, says in its BOS that
//! it can do it, and has no `USB_QUIRK_NO_LPM`. Such a device has the files
//! `usb2_hardware_lpm`, `usb2_lpm_l1_timeout` and `usb2_lpm_besl` under
//! `power/`. L1 is on from the start if the device knows the BESL encoding of
//! the wakeup time. Linux also turns it on for a device that is built in, which
//! no firmware says here (`usb_port`).
//!
//! L1 is off while a device is suspended or reset, and once it has no
//! configuration any more.

use alloc::format;
use alloc::string::String;
use alloc::sync::Arc;
use alloc::vec::Vec;
use narf_lib::tcb_arena::TcbArc;

use narf_filesystem::sysfs::{kobject_add_writable_attr, Kobject};
use narf_filesystem::{fsopts, FsError};
use narf_lib::sync::{IrqSafeSpinLock, SharedRegistryLock};

use crate::usb_power::DEV_CLASS_HUB;
use crate::usb_sysfs_ext::kstrtobool;
use crate::usbdev::{self, UsbDev};
use crate::xhci::{self, L1Port, PortSpeed, Xhci, XhciError};

/// `USB_BESL_SUPPORT` and the BESL values in the USB 2.0 extension's
/// bmAttributes.
const BESL_SUPPORT: u32 = 1 << 2;
const BESL_BASELINE_VALID: u32 = 1 << 3;
const BESL_DEEP_VALID: u32 = 1 << 4;
const fn besl_baseline(attributes: u32) -> u8 {
    ((attributes >> 8) & 0xF) as u8
}
const fn besl_deep(attributes: u32) -> u8 {
    ((attributes >> 12) & 0xF) as u8
}

/// `XHCI_L1_TIMEOUT`, in microseconds.
const L1_TIMEOUT_US: u16 = 512;
/// `XHCI_DEFAULT_BESL`.
const DEFAULT_BESL: u8 = 4;
/// `xhci_besl_encoding`: the time for the wakeup, in microseconds.
const BESL_US: [u16; 16] = [
    125, 150, 200, 300, 400, 500, 1000, 2000, 3000, 4000, 5000, 6000, 7000, 8000, 9000, 10000,
];

#[derive(Copy, Clone, Debug)]
struct State {
    /// `usb2_hw_lpm_allowed`: the policy, which user space may change.
    allowed: bool,
    /// `usb2_hw_lpm_enabled`.
    enabled: bool,
    /// `l1_params`.
    timeout_us: u16,
    besl: u8,
}

/// L1 of a device that can do it (`usb2_hw_lpm_capable`).
#[derive(Debug)]
pub(crate) struct Usb2Lpm {
    /// The port takes BESL values (`usb2_hw_lpm_besl_capable`).
    besl_port: bool,
    state: IrqSafeSpinLock<State>,
}

/// What an enabled port gets.
#[derive(Copy, Clone, Debug, PartialEq, Eq)]
struct Settings {
    /// HIRD or BESL in PORTPMSC.
    besl: u8,
    /// Max Exit Latency and PORTHLPMC, on a port that takes BESL values.
    extended: Option<(u16, u32)>,
}

/// `xhci_calculate_hird_besl`; `u2_exit_us` is the controller's.
fn hird_or_besl(u2_exit_us: u16, attributes: u32) -> u8 {
    let (host, device) = if attributes & BESL_SUPPORT != 0 {
        let host = BESL_US.iter().position(|&us| us >= u2_exit_us);
        let device = if attributes & BESL_BASELINE_VALID != 0 {
            besl_baseline(attributes)
        } else if attributes & BESL_DEEP_VALID != 0 {
            besl_deep(attributes)
        } else {
            0
        };
        (host.unwrap_or(BESL_US.len()), device)
    } else if u2_exit_us <= 50 {
        (0, 0)
    } else {
        (usize::from((u2_exit_us - 51) / 75 + 1), 0)
    };
    (host + usize::from(device)).min(15) as u8
}

/// `xhci_calculate_usb2_hw_lpm_params`: PORTHLPMC.
fn porthlpmc(attributes: u32, timeout_us: u16) -> u32 {
    // The device has a BESL that it prefers for a deep sleep.
    let (besld, hirdm) = if attributes & BESL_DEEP_VALID != 0 {
        (u32::from(besl_deep(attributes)), 1)
    } else {
        (0, 0)
    };
    (besld << 10) | (((u32::from(timeout_us) / 256) & 0xFF) << 2) | hirdm
}

impl Usb2Lpm {
    /// `xhci_update_device` and `hub_set_initial_usb2_lpm_policy`: `None` for a
    /// device without L1.
    fn new(lpm_capable: bool, attributes: u32, port: L1Port) -> Option<Self> {
        if !lpm_capable || port == L1Port::None {
            return None;
        }
        Some(Self {
            besl_port: port == L1Port::Besl,
            state: IrqSafeSpinLock::new(State {
                allowed: attributes & BESL_SUPPORT != 0,
                enabled: false,
                timeout_us: L1_TIMEOUT_US,
                besl: DEFAULT_BESL,
            }),
        })
    }

    fn settings(&self, attributes: u32, u2_exit_us: u16) -> Settings {
        let state = *self.state.lock();
        if !self.besl_port {
            return Settings {
                besl: hird_or_besl(u2_exit_us, attributes),
                extended: None,
            };
        }
        let baseline = BESL_SUPPORT | BESL_BASELINE_VALID;
        let besl = if attributes & baseline == baseline {
            besl_baseline(attributes)
        } else {
            state.besl
        };
        Settings {
            besl,
            extended: Some((
                BESL_US[usize::from(besl & 0xF)],
                porthlpmc(attributes, state.timeout_us),
            )),
        }
    }
}

/// L1 of a device that is being registered. Its BOS says whether it is
/// `lpm_capable`.
pub(crate) fn of_new_device(
    xhci: &Xhci,
    on_root_port: bool,
    root_port: u8,
    speed: PortSpeed,
    class: u8,
    bos: Option<&crate::bos::Bos>,
) -> Option<Usb2Lpm> {
    let bos = bos?;
    if !on_root_port
        || class == DEV_CLASS_HUB
        || !matches!(speed, PortSpeed::Full | PortSpeed::High)
    {
        return None;
    }
    Usb2Lpm::new(
        bos.lpm_capable,
        bos.ext_attributes()?,
        xhci.l1_port(root_port),
    )
}

fn attributes(dev: &UsbDev) -> u32 {
    let bos = dev.bos.as_ref();
    bos.and_then(crate::bos::Bos::ext_attributes).unwrap_or(0)
}

/// `usb_enable_usb2_hardware_lpm`. Without it the device only needs more
/// power, so most callers go on after an error.
pub(crate) async fn enable(xhci: &Xhci, dev: &UsbDev) -> Result<(), XhciError> {
    let Some(lpm) = &dev.usb2_lpm else {
        return Ok(());
    };
    let state = *lpm.state.lock();
    if !state.allowed || state.enabled {
        return Ok(());
    }
    if xhci.device_generation(dev.slot) != Some(dev.generation) {
        return Err(XhciError::NotReady);
    }
    let settings = lpm.settings(attributes(dev), xhci.u2_exit_latency_us());
    if let Some((exit_us, porthlpmc)) = settings.extended {
        xhci.set_max_exit_latency(dev.slot, exit_us).await?;
        xhci.write_porthlpmc(dev.root_port, porthlpmc);
    }
    xhci.start_l1(dev.root_port, dev.slot, settings.besl);
    lpm.state.lock().enabled = true;
    Ok(())
}

/// `usb_disable_usb2_hardware_lpm`. The link is active afterwards.
pub(crate) async fn disable(xhci: &Xhci, dev: &UsbDev) {
    let Some(lpm) = &dev.usb2_lpm else {
        return;
    };
    if !core::mem::take(&mut lpm.state.lock().enabled) {
        return;
    }
    xhci.stop_l1(dev.root_port);
    if lpm.besl_port {
        // A longer latency than needed does no harm.
        let _ = xhci.set_max_exit_latency(dev.slot, 0).await;
        xhci.wait_for_active_link(dev.root_port).await;
    }
}

/// `dev` is gone (`usb_disable_device`). The next device on its port starts
/// without L1.
pub(crate) fn device_removed(dev: &UsbDev) {
    let Some(lpm) = &dev.usb2_lpm else {
        return;
    };
    if core::mem::take(&mut lpm.state.lock().enabled) {
        if let Some(xhci) = xhci::controller_by_id(dev.controller) {
            xhci.stop_l1(dev.root_port);
        }
    }
}

fn devices(controller: u8) -> Vec<Arc<UsbDev>> {
    let mut devices = usbdev::all();
    devices.retain(|dev| dev.controller == controller && dev.usb2_lpm.is_some());
    devices
}

/// The part of `usb_port_suspend` for every device, in a system sleep.
pub(crate) async fn disable_all(xhci: &Xhci) {
    for dev in devices(xhci.id()) {
        disable(xhci, &dev).await;
    }
}

/// The part of `usb_port_resume` for every device, in a system sleep.
pub(crate) async fn enable_all(xhci: &Xhci) {
    for dev in devices(xhci.id()) {
        let _ = enable(xhci, &dev).await;
    }
}

/// Devices with a written `usb2_hardware_lpm`: controller, slot, generation.
static WRITTEN: SharedRegistryLock<Vec<(u8, u8, u64)>> = SharedRegistryLock::new(Vec::new());

/// Whether the supervisor of `controller` has a written `usb2_hardware_lpm` to
/// carry out.
pub(crate) fn has_pending(controller: u8) -> bool {
    WRITTEN.lock().iter().any(|key| key.0 == controller)
}

/// Carry out what was written. A device that is suspended follows when it
/// resumes.
pub(crate) async fn run_pending(xhci: &Xhci) {
    let mut keys = Vec::new();
    WRITTEN.lock().retain(|&key| {
        let mine = key.0 == xhci.id();
        if mine {
            keys.push(key);
        }
        !mine
    });
    for (_, slot, generation) in keys {
        let Some(dev) = usbdev::find(xhci.id(), slot).filter(|dev| dev.generation == generation)
        else {
            continue;
        };
        if xhci.root_port_suspended(dev.root_port) {
            continue;
        }
        let allowed = dev.usb2_lpm.as_ref().map(|lpm| lpm.state.lock().allowed);
        if allowed == Some(true) {
            let _ = enable(xhci, &dev).await;
        } else {
            disable(xhci, &dev).await;
        }
    }
}

/// `kstrtou16`, `kstrtou8` with base 0.
fn number(buf: &[u8], max: u32) -> Result<u32, FsError> {
    core::str::from_utf8(buf)
        .ok()
        .and_then(|text| fsopts::kstrtouint(text, 0))
        .filter(|&value| value <= max)
        .ok_or(FsError::InvalidData)
}

/// `usb2_hardware_lpm_attr_group`, in the directory `power` of `dev`. The
/// timeout and the BESL count from the next time that L1 starts.
pub(crate) fn publish_device(power: &TcbArc<Kobject>, dev: &Arc<UsbDev>) {
    if dev.usb2_lpm.is_none() {
        return;
    }
    let read = |show: fn(State) -> String| {
        let dev = dev.clone();
        move || {
            let lpm = dev.usb2_lpm.as_ref();
            lpm.map_or_else(String::new, |lpm| show(*lpm.state.lock()))
        }
    };
    let write = |set: fn(&mut State, &[u8]) -> Result<(), FsError>, starts: bool| {
        let dev = dev.clone();
        move |buf: &[u8]| -> Result<(), FsError> {
            let lpm = dev.usb2_lpm.as_ref().ok_or(FsError::NoDevice)?;
            set(&mut lpm.state.lock(), buf)?;
            if starts {
                // LINUX-GAP: the supervisor acts after the store returns.
                WRITTEN
                    .lock()
                    .push((dev.controller, dev.slot, dev.generation));
                if let Some(xhci) = xhci::controller_by_id(dev.controller) {
                    xhci.kick_supervisor();
                }
            }
            Ok(())
        }
    };
    kobject_add_writable_attr(
        power,
        "usb2_hardware_lpm",
        read(|state| {
            String::from(if state.allowed {
                "enabled\n"
            } else {
                "disabled\n"
            })
        }),
        write(
            |state, buf| {
                state.allowed = kstrtobool(buf)?;
                Ok(())
            },
            true,
        ),
    );
    kobject_add_writable_attr(
        power,
        "usb2_lpm_l1_timeout",
        read(|state| format!("{}\n", state.timeout_us)),
        write(
            |state, buf| {
                state.timeout_us = number(buf, u32::from(u16::MAX))? as u16;
                Ok(())
            },
            false,
        ),
    );
    kobject_add_writable_attr(
        power,
        "usb2_lpm_besl",
        read(|state| format!("{}\n", state.besl)),
        write(
            |state, buf| {
                state.besl = number(buf, 15)? as u8;
                Ok(())
            },
            false,
        ),
    );
}

#[cfg(feature = "kernel-test")]
#[path = "usb2_lpm_tests.rs"]
mod tests;
