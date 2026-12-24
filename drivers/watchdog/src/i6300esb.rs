// SPDX-License-Identifier: GPL-2.0-or-later
// SPDX-FileCopyrightText: NARF contributors
// SPDX-FileCopyrightText: (c) Copyright 2004 Google Inc.
// SPDX-FileCopyrightText: (c) Copyright 2005 David Härdeman <david@2gen.com>
// Derived work from Linux: https://github.com/torvalds/linux/blob/v6.8/drivers/watchdog/i6300esb.c
// Modified 2026-12-22: rewritten in Rust over NARF's PCI and watchdog
// interfaces.
// Linux kernel credits: see LICENSES.md.

//! The watchdog of the Intel 6300ESB southbridge, which is also the PCI
//! watchdog QEMU offers (`-device i6300esb`).
//!
//! Two timers of about 1 kHz run one after the other; the second to expire
//! resets the machine. The timer registers take a write only right after an
//! unlock sequence, and the enable bit lives in configuration space, where
//! it can be locked until the next reset.

use alloc::sync::Arc;
use core::fmt::Debug;

use narf_bus::pci::{cmd, read_config8, set_command, write_config16, write_config8};
use narf_bus::{BusDevice, BusDeviceCap, MmioRegion, ProbeError};
use narf_capabilities::{Cap, Write};
use narf_lib::sync::IrqSafeSpinLock;
use narf_power::pci_pm::{EcamSleepIo, PciSleepIo};

use crate::class::{
    register_watchdog, unregister_watchdog, WatchdogDevice, WatchdogError, WatchdogInfo,
    WatchdogStatus,
};
use crate::dev::option::CARD_RESET;

const VENDOR: u16 = 0x8086;
const DEVICE: u16 = 0x25AB;

/// Configuration space: the configuration word and the lock byte.
const CONFIG: u16 = 0x60;
const LOCK: u16 = 0x68;
/// Reset output on, 1 kHz, no interrupt between the timers.
const CONFIG_RESET_ONLY: u16 = 0x0003;
pub(crate) const LOCK_ENABLE: u8 = 1 << 1;
pub(crate) const LOCK_LOCK: u8 = 1 << 0;

/// BAR 0.
pub(crate) const TIMER1: u64 = 0x00;
pub(crate) const TIMER2: u64 = 0x04;
pub(crate) const RELOAD: u64 = 0x0C;
const BAR_LEN: usize = 0x10;
pub(crate) const RELOAD_RELOAD: u16 = 1 << 8;
pub(crate) const RELOAD_TIMEOUT: u16 = 1 << 9;
/// What unlocks the next access to a timer register.
pub(crate) const UNLOCK: [u16; 2] = [0x80, 0x86];

const MIN_SECS: u32 = 1;
const MAX_SECS: u32 = 2046;

/// The registers, so that the tests can stand in for them.
pub(crate) trait Regs: Send + Sync + Debug {
    fn read16(&self, off: u64) -> u16;
    fn write16(&self, off: u64, v: u16);
    fn write32(&self, off: u64, v: u32);
    /// The configuration registers, each at its own width.
    fn set_config(&self, v: u16);
    fn lock_byte(&self) -> u8;
    fn set_lock_byte(&self, v: u8);
    /// Bring back the PCI header after a system sleep.
    fn restore(&self) {}
}

#[derive(Debug)]
struct PciRegs {
    /// The header as the probe left it.
    header: EcamSleepIo,
    bar: MmioRegion,
    device: BusDevice,
    cap: Cap<BusDeviceCap, Write>,
}

impl Regs for PciRegs {
    fn read16(&self, off: u64) -> u16 {
        // SAFETY: `probe` checked that the BAR holds `BAR_LEN` bytes; the
        // callers' offsets are the aligned constants above.
        unsafe { self.bar.read16(off) }
    }
    fn write16(&self, off: u64, v: u16) {
        // SAFETY: as in `read16`.
        unsafe { self.bar.write16(off, v) }
    }
    fn write32(&self, off: u64, v: u32) {
        // SAFETY: as in `read16`.
        unsafe { self.bar.write32(off, v) }
    }
    fn set_config(&self, v: u16) {
        let _ = write_config16(&self.cap, &self.device, CONFIG, v);
    }
    fn lock_byte(&self) -> u8 {
        read_config8(&self.cap, &self.device, LOCK).unwrap_or(0)
    }
    fn set_lock_byte(&self, v: u8) {
        let _ = write_config8(&self.cap, &self.device, LOCK, v);
    }
    fn restore(&self) {
        let _ = self.header.restore_state();
    }
}

#[derive(Debug)]
pub(crate) struct Esb<R> {
    pub(crate) regs: R,
    bootstatus: u32,
    /// Orders the unlock sequences, which span several writes.
    lock: IrqSafeSpinLock<()>,
}

impl<R: Regs> Esb<R> {
    /// `esb_initdevice`: the timer is stopped unless it is locked, and
    /// whether it reset the machine is remembered.
    pub(crate) fn new(regs: R) -> Self {
        let mut esb = Self {
            regs,
            bootstatus: 0,
            lock: IrqSafeSpinLock::new(()),
        };
        esb.regs.set_config(CONFIG_RESET_ONLY);
        if esb.regs.lock_byte() & LOCK_LOCK != 0 {
            narf_console::write_str("  i6300esb: nowayout already set\n");
        }
        esb.regs.set_lock_byte(0);
        esb.unlock();
        if esb.regs.read16(RELOAD) & RELOAD_TIMEOUT != 0 {
            esb.bootstatus = CARD_RESET;
        }
        esb.unlock();
        esb.regs.write16(RELOAD, RELOAD_TIMEOUT | RELOAD_RELOAD);
        esb
    }

    /// `esb_unlock_registers`.
    fn unlock(&self) {
        for v in UNLOCK {
            self.regs.write16(RELOAD, v);
        }
    }
    fn reload(&self) {
        self.unlock();
        self.regs.write16(RELOAD, RELOAD_RELOAD);
    }
}

impl<R: Regs> WatchdogDevice for Esb<R> {
    fn name(&self) -> &str {
        "i6300esb"
    }

    /// `esb_timer_set_heartbeat`, `esb_timer_start`.
    fn set_timeout(&self, secs: u32) -> Result<(), WatchdogError> {
        if !(MIN_SECS..=MAX_SECS).contains(&secs) {
            return Err(WatchdogError::InvalidTimeout);
        }
        let _g = self.lock.lock();
        // Half the time on each timer.
        for timer in [TIMER1, TIMER2] {
            self.unlock();
            self.regs.write32(timer, secs << 9);
        }
        self.reload();
        self.regs.set_lock_byte(LOCK_ENABLE);
        Ok(())
    }

    fn pet(&self) {
        let _g = self.lock.lock();
        self.reload();
    }

    fn stop(&self) {
        let _g = self.lock.lock();
        self.reload();
        self.regs.set_lock_byte(0);
    }

    fn status(&self) -> WatchdogStatus {
        let _g = self.lock.lock();
        WatchdogStatus {
            armed: self.regs.lock_byte() & LOCK_ENABLE != 0,
            timed_out: false,
            second_timeout: self.regs.read16(RELOAD) & RELOAD_TIMEOUT != 0,
            // The chip does not tell the count.
            timeleft_secs: 0,
            no_reboot_control: false,
        }
    }

    fn info(&self) -> WatchdogInfo {
        WatchdogInfo {
            min_timeout: MIN_SECS,
            max_timeout: MAX_SECS,
            bootstatus: self.bootstatus,
            ..WatchdogInfo::new("i6300ESB timer")
        }
    }

    fn lock(&self) {
        let _g = self.lock.lock();
        self.regs.set_lock_byte(LOCK_ENABLE | LOCK_LOCK);
    }

    fn resume(&self) {
        let _g = self.lock.lock();
        self.regs.restore();
        self.regs.set_config(CONFIG_RESET_ONLY);
    }
}

/// `esb_probe`.
pub fn probe(device: BusDevice, cap: Cap<BusDeviceCap, Write>) -> Result<(), ProbeError> {
    set_command(&cap, &device, cmd::MEM_SPACE).map_err(|_| ProbeError::BadDevice)?;
    // SAFETY: the probe owns the function; BAR 0 holds its timers.
    let bar = unsafe { narf_bus::map_bar(&device, 0) }.map_err(|_| ProbeError::BadDevice)?;
    if (bar.len as usize) < BAR_LEN {
        return Err(ProbeError::BadDevice);
    }
    let header = EcamSleepIo::new(cap, device);
    header.save_state().map_err(|_| ProbeError::BadDevice)?;
    register_watchdog(Arc::new(Esb::new(PciRegs {
        header,
        bar,
        device,
        cap,
    })));
    narf_drivers::record_bound(narf_drivers::BoundDriver {
        name: alloc::string::String::from("i6300esb"),
        kind: narf_drivers::BoundKind::Other,
        pci_vid: Some(device.id.vendor),
        pci_did: Some(device.id.device),
        domain: narf_drivers::BoundKind::Other.default_domain(),
    });
    Ok(())
}

/// `esb_remove`.
fn remove(_: BusDevice, _: Cap<BusDeviceCap, Write>) {
    unregister_watchdog("i6300esb");
}

pub fn register_pci_driver() {
    narf_bus::register_pci_driver(narf_bus::PciMatch {
        name: "i6300esb",
        kind: narf_bus::MatchKind::VendorDevice {
            vendor: VENDOR,
            device: DEVICE,
        },
        probe,
    });
    narf_bus::register_pci_remove("i6300esb", remove);
}
