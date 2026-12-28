// SPDX-License-Identifier: GPL-2.0-or-later
// SPDX-FileCopyrightText: NARF contributors
// Linux sources for this file, v7.4:
// - drivers/pci/pci.c (GPL-2.0): pci_dev_wait, pcie_wait_for_link_status,
//   pcie_retrain_link, pcie_wait_for_link_delay, pci_bus_max_d3cold_delay,
//   pci_bridge_wait_for_secondary_bus.
// - drivers/pci/quirks.c (GPL-2.0): pcie_failed_link_retrain,
//   quirk_enable_clear_retrain_link.
// - drivers/pci/pcie/bwctrl.c (GPL-2.0): pcie_bwctrl_select_speed,
//   pcie_set_target_speed.
// Linux kernel credits: see LICENSES.md.

//! Waiting for a function that lost its power or was reset.
//!
//! [`wait_for_secondary_bus`] waits until the functions below a bridge may be
//! accessed again: for the link first where it is faster than 5 GT/s, then for
//! the first function. A link that does not come up, or a function that is
//! silent for a second, gets one attempt of [`failed_link_retrain`]: some
//! devices cannot train above 2.5 GT/s at once, so the link is trained at
//! 2.5 GT/s and then at full speed.
//!
//! A function below a root port with Configuration RRS Software Visibility
//! answers with a special vendor ID while it is not ready. [`answers`] reads
//! the vendor ID then, and the Command register otherwise. The kernel does not
//! turn that visibility on by itself, since its enumeration does not know the
//! special ID. Without it the root port repeats the request.
//!
//! No interrupt of the bandwidth notification service is used here
//! (`pcie_bwctrl`): the speed of a link is read from its register whenever
//! somebody asks, so the service has no state that a sleep could make stale,
//! and the bandwidth status bit stays set until [`retrain_link`] clears it.

use narf_capabilities::{Cap, Write};

use crate::device::BusDevice;
use crate::pci_cfg::{self, exp};
use crate::pci_link;
use crate::registry::BusDeviceCap;

/// `PCI_RESET_WAIT`, `PCIE_RESET_READY_POLL_MS`, `PCIE_LINK_RETRAIN_TIMEOUT_MS`.
const RESET_WAIT_MS: u64 = 1_000;
const READY_POLL_MS: u64 = 60_000;
const RETRAIN_TIMEOUT_MS: u64 = 1_000;

/// `PCI_EXP_LNKCAP_DLLLARC`: the port reports whether the link is active.
const LNKCAP_DLL_REPORTING: u32 = 0x0010_0000;
/// `PCI_EXP_LNKCTL_RL`.
const LNKCTL_RETRAIN: u16 = 0x0020;
/// `PCI_EXP_LNKSTA_CLS`, `_LT`, `_DLLLA`, `_LBMS`.
const LNKSTA_SPEED: u16 = 0x000f;
const LNKSTA_TRAINING: u16 = 0x0800;
const LNKSTA_ACTIVE: u16 = 0x2000;
const LNKSTA_BANDWIDTH: u16 = 0x4000;
/// `PCI_EXP_LNKCTL2_TLS`, `PCI_EXP_LNKCTL2_TLS_2_5GT`.
const LNKCTL2_TARGET: u16 = 0x000f;
const SPEED_2_5GT: u8 = 1;
const SPEED_5_0GT: u8 = 2;
/// `PCI_EXP_RTCTL_RRS_SVE`.
const RTCTL_RRS_SVE: u16 = 0x0010;

/// What the waits read and write.
trait LinkIo {
    fn read16(&self, dev: &BusDevice, reg: u64) -> Option<u16>;
    fn read32(&self, dev: &BusDevice, reg: u64) -> Option<u32>;
    fn write16(&self, dev: &BusDevice, reg: u64, value: u16);
    /// [`answers`].
    fn answers(&self, dev: &BusDevice) -> bool;
    fn sleep_ms(&self, ms: u64);
}

/// The machine's registers, and waits on its clock.
#[derive(Copy, Clone, Debug)]
struct Hardware;

impl LinkIo for Hardware {
    fn read16(&self, dev: &BusDevice, reg: u64) -> Option<u16> {
        pci_cfg::pcie_read16(dev, reg).filter(|v| *v != u16::MAX)
    }
    fn read32(&self, dev: &BusDevice, reg: u64) -> Option<u32> {
        pci_cfg::pcie_read32(dev, reg).filter(|v| *v != u32::MAX)
    }
    fn write16(&self, dev: &BusDevice, reg: u64, value: u16) {
        pci_cfg::pcie_write16(dev, reg, value);
    }
    fn answers(&self, dev: &BusDevice) -> bool {
        answers(dev)
    }
    fn sleep_ms(&self, ms: u64) {
        let _ = narf_scheduler::responsive_spin_until(|| false, narf_time::Deadline::after_ms(ms));
    }
}

/// Whether the function answers config requests again: the test of
/// `pci_dev_wait`.
pub fn answers(dev: &BusDevice) -> bool {
    /// `PCI_VENDOR_ID_PCI_SIG`, which `pci_bus_rrs_vendor_id` looks for.
    const RRS_VENDOR: u32 = 0x0001;
    let ready = |reg| pci_cfg::read32(dev, reg).is_some_and(|v| v != u32::MAX);
    let visible = crate::pci::root_port(dev)
        .and_then(|root| pci_cfg::pcie_read16(&root, exp::RTCTL))
        .is_some_and(|ctl| ctl != u16::MAX && ctl & RTCTL_RRS_SVE != 0);
    // The vendor ID of a virtual function reads as all-ones.
    if visible && pci_cfg::read32(dev, 0).is_some_and(|id| id & 0xffff == RRS_VENDOR) {
        return false;
    }
    ready(0x04)
}

/// `pcie_wait_for_link_status`: until `mask` in Link Status is as wanted.
fn wait_link_status(io: &impl LinkIo, port: &BusDevice, mask: u16, set: bool) -> bool {
    for _ in 0..RETRAIN_TIMEOUT_MS {
        let status = io.read16(port, exp::LNKSTA).unwrap_or(0);
        if (status & mask != 0) == set {
            return true;
        }
        io.sleep_ms(1);
    }
    false
}

/// `pcie_retrain_link`: train the link of `port` again, and wait for the end
/// of it by the training bit or, without `by_training`, for the active link.
fn retrain_link(io: &impl LinkIo, port: &BusDevice, by_training: bool) -> bool {
    /// Pericom bridges that need the bit cleared by hand.
    const CLEAR_RETRAIN: [u16; 3] = [0xe110, 0xe111, 0xe130];
    // No training that began with the old parameters may still run.
    if !wait_link_status(io, port, LNKSTA_TRAINING, false) {
        return false;
    }
    let control = io.read16(port, exp::LNKCTL).unwrap_or(0) & !LNKCTL_RETRAIN;
    io.write16(port, exp::LNKCTL, control | LNKCTL_RETRAIN);
    if port.id.vendor == 0x12d8 && CLEAR_RETRAIN.contains(&port.id.device) {
        io.write16(port, exp::LNKCTL, control);
    }
    let trained = if by_training {
        wait_link_status(io, port, LNKSTA_TRAINING, false)
    } else {
        wait_link_status(io, port, LNKSTA_ACTIVE, true)
    };
    // pcie_reset_lbms: from now on the bit tells of what the hardware does.
    io.write16(port, exp::LNKSTA, LNKSTA_BANDWIDTH);
    trained
}

/// `dev->supported_speeds`.
fn supported_speeds(io: &impl LinkIo, dev: &BusDevice) -> u8 {
    pci_link::supported_speeds(
        io.read32(dev, exp::LNKCAP).unwrap_or(0),
        io.read32(dev, exp::LNKCAP2).unwrap_or(0),
    )
}

/// `pcie_set_target_speed`: train the link of `port` at `speed` (a Target Link
/// Speed value), or at the fastest below it that both ends have. `false` when
/// it did not train, or not at `speed` with a function below the port.
fn set_target_speed(
    io: &impl LinkIo,
    port: &BusDevice,
    child: Option<&BusDevice>,
    speed: u8,
    by_training: bool,
) -> bool {
    let mut speeds = supported_speeds(io, port);
    if let Some(child) = child {
        speeds &= supported_speeds(io, child);
    }
    if speeds == 0 {
        speeds = 1 << SPEED_2_5GT;
    }
    // GENMASK(speed, 1).
    let wanted = speeds & (u8::MAX >> (7 - speed.min(7))) & !1;
    let target = wanted.checked_ilog2().unwrap_or(1) as u8;
    let control = io.read16(port, exp::LNKCTL2).unwrap_or(0);
    io.write16(
        port,
        exp::LNKCTL2,
        pci_link::link_control2_with_target(control, target),
    );
    let trained = retrain_link(io, port, by_training);
    let current = io.read16(port, exp::LNKSTA).unwrap_or(0) & LNKSTA_SPEED;
    trained && (child.is_none() || current == u16::from(speed))
}

/// `pcie_failed_link_retrain`: a link that is down although something is there
/// is trained at 2.5 GT/s, and then at full speed again. `true` when the link
/// has been trained again.
fn failed_link_retrain(io: &impl LinkIo, port: &BusDevice, child: Option<&BusDevice>) -> bool {
    let reports = io
        .read32(port, exp::LNKCAP)
        .is_some_and(|c| c & LNKCAP_DLL_REPORTING != 0);
    let fastest = supported_speeds(io, port).checked_ilog2().unwrap_or(0) as u8;
    let (Some(status), Some(old)) = (io.read16(port, exp::LNKSTA), io.read16(port, exp::LNKCTL2))
    else {
        return false;
    };
    if !reports || fastest <= SPEED_2_5GT {
        return false;
    }
    let target = |ctl2: u16| (ctl2 & LNKCTL2_TARGET) as u8;
    let mut done = false;
    let mut failed = false;
    if status & LNKSTA_ACTIVE == 0 {
        if target(old) == SPEED_2_5GT {
            return false;
        }
        // `pcie_lbms_seen`: the hardware tried other speeds.
        if status & LNKSTA_BANDWIDTH != 0 {
            done = set_target_speed(io, port, child, SPEED_2_5GT, false);
            failed = !done;
        }
    }
    if !failed && target(io.read16(port, exp::LNKCTL2).unwrap_or(0)) == SPEED_2_5GT {
        done = set_target_speed(io, port, child, fastest, false);
        failed = !done;
    }
    if failed {
        set_target_speed(io, port, child, target(old), true);
    }
    done
}

/// [`failed_link_retrain`] of the link above `dev`, as `pci_dev_wait` does for
/// a function that has been silent for a second.
pub fn retrain_link_above(cap: &Cap<BusDeviceCap, Write>, dev: &BusDevice) -> bool {
    if cap.check_live().is_err() || pci_cfg::pcie_cap(dev).is_none() {
        return false;
    }
    crate::pci::upstream_bridge(dev)
        .filter(pci_cfg::is_downstream_port)
        .is_some_and(|port| failed_link_retrain(&Hardware, &port, Some(dev)))
}

/// `pci_dev_wait` for the first function below `port`.
fn dev_wait(io: &impl LinkIo, port: &BusDevice, child: &BusDevice, timeout_ms: u64) -> bool {
    let (mut delay, mut retrain) = (1, true);
    while !io.answers(child) {
        if delay > timeout_ms {
            return false;
        }
        if delay > RESET_WAIT_MS
            && core::mem::take(&mut retrain)
            && failed_link_retrain(io, port, Some(child))
        {
            delay = 1;
            continue;
        }
        io.sleep_ms(delay);
        delay *= 2;
    }
    true
}

/// `pcie_wait_for_link_delay(port, true, delay)`.
fn wait_for_link(io: &impl LinkIo, port: &BusDevice, child: &BusDevice, delay_ms: u64) -> bool {
    if io
        .read32(port, exp::LNKCAP)
        .is_none_or(|c| c & LNKCAP_DLL_REPORTING == 0)
    {
        io.sleep_ms(RETRAIN_TIMEOUT_MS + delay_ms);
        return true;
    }
    // The other end has 20 ms to begin.
    io.sleep_ms(20);
    if !wait_link_status(io, port, LNKSTA_ACTIVE, true)
        && !failed_link_retrain(io, port, Some(child))
    {
        return false;
    }
    io.sleep_ms(delay_ms);
    true
}

/// The PCI Express half of `pci_bridge_wait_for_secondary_bus`.
fn wait_below_port(io: &impl LinkIo, port: &BusDevice, child: &BusDevice, delay_ms: u64) -> bool {
    let fastest = supported_speeds(io, port).checked_ilog2().unwrap_or(0) as u8;
    if fastest <= SPEED_5_0GT {
        // Up to 5 GT/s the wait starts with the power, above it with the link.
        io.sleep_ms(delay_ms);
        if dev_wait(io, port, child, RESET_WAIT_MS.saturating_sub(delay_ms)) {
            return true;
        }
        let active = io
            .read32(port, exp::LNKCAP)
            .is_some_and(|c| c & LNKCAP_DLL_REPORTING != 0)
            && io
                .read16(port, exp::LNKSTA)
                .is_some_and(|s| s & LNKSTA_ACTIVE != 0);
        return active && dev_wait(io, port, child, READY_POLL_MS - RESET_WAIT_MS);
    }
    wait_for_link(io, port, child, delay_ms)
        && dev_wait(io, port, child, READY_POLL_MS.saturating_sub(delay_ms))
}

/// `pci_bridge_wait_for_secondary_bus`, after `bridge` got its power back:
/// until the functions below it answer, with `delay_ms` as their longest
/// `d3cold_delay`. `false` when the link or the function did not come up.
pub fn wait_for_secondary_bus(
    cap: &Cap<BusDeviceCap, Write>,
    bridge: &BusDevice,
    delay_ms: u64,
) -> bool {
    let (Some(addr), Some((secondary, _))) = (
        pci_cfg::pcie_addr(bridge),
        crate::pci::bridge_bus_range(bridge),
    ) else {
        return true;
    };
    let child = crate::registry::devices().into_iter().find(|d| {
        pci_cfg::pcie_addr(d).is_some_and(|a| a.segment == addr.segment && a.bus == secondary)
    });
    let Some(child) = child.filter(|_| delay_ms != 0 && cap.check_live().is_ok()) else {
        return true;
    };
    if pci_cfg::pcie_cap(bridge).is_none() {
        // Conventional PCI: Trhfa and Tpvrh.
        Hardware.sleep_ms(1_000 + delay_ms);
        return true;
    }
    !pci_cfg::is_downstream_port(bridge) || wait_below_port(&Hardware, bridge, &child, delay_ms)
}

#[cfg(feature = "kernel-test")]
#[path = "pci_ready_tests.rs"]
mod tests;
