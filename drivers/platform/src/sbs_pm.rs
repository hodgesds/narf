// SPDX-License-Identifier: GPL-2.0-or-later
// SPDX-FileCopyrightText: NARF contributors
// Linux kernel credits: see LICENSES.md.

//! System sleep for SBS packs, after `sbs_suspend` in the
//! [Linux SBS battery driver](https://github.com/torvalds/linux/blob/03b7d7c0643bfc79f56f3b94ba170b808d483b79/drivers/power/supply/sbs-battery.c).
//!
//! Linux registers `sbs_suspend` for suspend, freeze and poweroff
//! (`SIMPLE_DEV_PM_OPS`) and has no resume callback. For a TI
//! bq20z65/bq20z75 gauge (`SBS_FLAGS_TI_BQ20ZX5`) it writes the
//! `MANUFACTURER_ACCESS_SLEEP` subcommand to `ManufacturerAccess()`, and
//! fails the suspend only when that write fails on a pack it believes
//! present. Every other gauge is left alone. The gauge leaves sleep by
//! itself on the next bus access, so resume has nothing to do.

use super::{
    IchSmbusTransport, SbsBattery, SbsError, SbsSubsystem, SbsTransport, ADDR_BATTERY,
    CMD_MANUFACTURER_ACCESS, SUBSYSTEM,
};
use narf_lib::tcb_arena::TcbArc;
use narf_power::device_pm::{self, DevicePmError, DevicePmOps};

/// Name of the `device_pm` registration.
pub(super) const PM_NAME: &str = "sbs-battery";

/// TI bq20z65/bq20z75 `ManufacturerAccess()` subcommand that puts the
/// gauge to sleep (Linux `MANUFACTURER_ACCESS_SLEEP`).
const MANUFACTURER_ACCESS_SLEEP: u16 = 0x0011;

/// Linux enables its TI path (`SBS_FLAGS_TI_BQ20ZX5`) from the `bq20z65` /
/// `bq20z75` device id. An `ACPI0002` subsystem carries no such id, so the
/// gauge is recognised by the `DeviceName()` it reports.
pub(super) fn is_ti_bq20zx5(device_name: &str) -> bool {
    let name = device_name.trim();
    ["bq20z65", "bq20z75"]
        .iter()
        .any(|id| name.eq_ignore_ascii_case(id))
}

impl<T: SbsTransport> SbsBattery<T> {
    /// Linux `sbs_suspend` for one pack. A pack that can no longer be
    /// selected and verified, or that does not acknowledge the write, is
    /// gone (Linux `!chip->is_present`) and does not fail the suspend; any
    /// other failed write does.
    fn suspend(&self) -> Result<(), SbsError> {
        if !is_ti_bq20zx5(&self.info.device_name) || self.select_and_verify().is_err() {
            return Ok(());
        }
        match self.transport.write_word(
            ADDR_BATTERY,
            CMD_MANUFACTURER_ACCESS,
            MANUFACTURER_ACCESS_SLEEP,
        ) {
            Err(SbsError::NotPresent) => Ok(()),
            result => result,
        }
    }
}

/// Put every TI pack to sleep, in slot order; the first failure stops.
fn suspend_packs<T: SbsTransport>(sub: &SbsSubsystem<T>) -> Result<(), SbsError> {
    sub.batteries.iter().try_for_each(SbsBattery::suspend)
}

#[derive(Debug)]
struct SbsPm;

impl DevicePmOps for SbsPm {
    fn suspend(&self) -> Result<(), DevicePmError> {
        let guard = SUBSYSTEM.lock();
        let result = match guard.as_ref() {
            Some(sub) => suspend_packs::<IchSmbusTransport>(sub),
            None => Ok(()),
        };
        result.map_err(|_| DevicePmError::DriverError)
    }

    fn resume(&self) -> Result<(), DevicePmError> {
        Ok(())
    }
}

/// Register the suspend handler. `init` calls this only when a published
/// pack is a TI bq20z65/bq20z75, so other machines get no entry.
pub(super) fn register() {
    device_pm::register_device_pm_ops(PM_NAME, TcbArc::new(SbsPm));
}

#[cfg(feature = "kernel-test")]
mod tests {
    use super::super::{discover, ADDR_MANAGER_OR_SELECTOR, CMD_BATTERY_MODE, CMD_DEVICE_NAME};
    use super::super::{CMD_SELECTOR_INFO, CMD_SELECTOR_STATE, CMD_SERIAL_NUMBER};
    use super::*;
    use alloc::sync::Arc;
    use alloc::vec::Vec;
    use narf_kernel_test::{kernel_test_in, TestResult};
    use narf_lib::sync::IrqSafeSpinLock;

    /// One pack, alone at 0x0B or in slot 1 of a standalone selector.
    /// Every battery register answers a plausible nonzero word, so the
    /// pack enumerates; every write is logged, and the SLEEP write
    /// returns `sleep_write`.
    #[derive(Debug)]
    struct Bus {
        device_name: &'static str,
        selector: bool,
        /// SelectorState: OK_TO_USE bit 1 plus whatever the host wrote.
        state: IrqSafeSpinLock<u16>,
        serial: IrqSafeSpinLock<u16>,
        sleep_write: Result<(), SbsError>,
        writes: IrqSafeSpinLock<Vec<(u8, u8, u16)>>,
    }

    impl Bus {
        fn new(
            device_name: &'static str,
            selector: bool,
            sleep_write: Result<(), SbsError>,
        ) -> Arc<Self> {
            Arc::new(Self {
                device_name,
                selector,
                state: IrqSafeSpinLock::new(0x0002),
                serial: IrqSafeSpinLock::new(0x1234),
                sleep_write,
                writes: IrqSafeSpinLock::new(Vec::new()),
            })
        }

        /// The writes since the last call.
        fn take_writes(&self) -> Vec<(u8, u8, u16)> {
            core::mem::take(&mut *self.writes.lock())
        }
    }

    impl SbsTransport for Bus {
        fn read_word(&self, addr: u8, cmd: u8) -> Result<u16, SbsError> {
            match (addr, cmd) {
                (ADDR_MANAGER_OR_SELECTOR, CMD_SELECTOR_INFO) if self.selector => Ok(0x0012),
                (ADDR_MANAGER_OR_SELECTOR, CMD_SELECTOR_STATE) if self.selector => {
                    Ok(*self.state.lock())
                }
                (ADDR_BATTERY, CMD_SERIAL_NUMBER) => Ok(*self.serial.lock()),
                (ADDR_BATTERY, CMD_BATTERY_MODE) => Ok(0),
                (ADDR_BATTERY, _) => Ok(1),
                _ => Err(SbsError::NotPresent),
            }
        }

        fn write_word(&self, addr: u8, cmd: u8, value: u16) -> Result<(), SbsError> {
            self.writes.lock().push((addr, cmd, value));
            match (addr, cmd) {
                (ADDR_MANAGER_OR_SELECTOR, CMD_SELECTOR_STATE) if self.selector => {
                    let mut state = self.state.lock();
                    *state = (*state & 0x000F) | (value & 0xFFF0);
                    Ok(())
                }
                (ADDR_BATTERY, CMD_MANUFACTURER_ACCESS) => self.sleep_write.clone(),
                (ADDR_BATTERY, _) => Ok(()),
                _ => Err(SbsError::NotPresent),
            }
        }

        fn read_block(&self, addr: u8, cmd: u8) -> Result<Vec<u8>, SbsError> {
            match (addr, cmd) {
                (ADDR_BATTERY, CMD_DEVICE_NAME) => Ok(self.device_name.as_bytes().to_vec()),
                (ADDR_BATTERY, _) => Ok(b"TI".to_vec()),
                _ => Err(SbsError::NotPresent),
            }
        }
    }

    /// Enumerate `bus` and return the subsystem with the write log cleared.
    fn enumerate(bus: &Arc<Bus>) -> Option<SbsSubsystem<Bus>> {
        let sub = discover(bus.clone(), if bus.selector { 2 } else { 0 });
        bus.take_writes();
        (sub.batteries().len() == 1).then_some(sub)
    }

    const SLEEP: (u8, u8, u16) = (
        ADDR_BATTERY,
        CMD_MANUFACTURER_ACCESS,
        MANUFACTURER_ACCESS_SLEEP,
    );

    fn smoke_sbs_ti_sleep_on_suspend() -> TestResult {
        for (name, ti) in [
            ("bq20z75", true),
            (" BQ20Z65", true),
            ("bq20z45", false),
            ("NARFBOOK-1", false),
        ] {
            if is_ti_bq20zx5(name) != ti {
                return TestResult::Fail("TI bq20z65/75 recognised by the wrong DeviceName");
            }
        }

        let bus = Bus::new("bq20z75", false, Ok(()));
        let Some(sub) = enumerate(&bus) else {
            return TestResult::Fail("the TI pack did not enumerate");
        };
        if suspend_packs(&sub).is_err() || bus.take_writes() != [SLEEP] {
            return TestResult::Fail("a TI gauge must get exactly the SLEEP write on suspend");
        }

        let bus = Bus::new("NARFBOOK-1", false, Ok(()));
        let Some(sub) = enumerate(&bus) else {
            return TestResult::Fail("the generic pack did not enumerate");
        };
        if suspend_packs(&sub).is_err() || !bus.take_writes().is_empty() {
            return TestResult::Fail("a generic gauge must see no write on suspend");
        }

        // Behind a selector that now points elsewhere, the pack's slot is
        // selected (bits 12-15) before the write.
        let bus = Bus::new("bq20z65", true, Ok(()));
        let Some(sub) = enumerate(&bus) else {
            return TestResult::Fail("the TI pack behind the selector did not enumerate");
        };
        *bus.state.lock() = 0x0002;
        let select = (ADDR_MANAGER_OR_SELECTOR, CMD_SELECTOR_STATE, 0x2002);
        if suspend_packs(&sub).is_err() || bus.take_writes() != [select, SLEEP] {
            return TestResult::Fail("the SLEEP write must follow selection of the pack's slot");
        }

        // Another pack now answers in the slot: nothing to put to sleep.
        *bus.serial.lock() = 0x9999;
        if suspend_packs(&sub).is_err() || bus.take_writes().contains(&SLEEP) {
            return TestResult::Fail("a pack that fails verification must get no SLEEP write");
        }

        // A NAK is an absent pack (Linux `!is_present`): suspend goes on.
        let bus = Bus::new("bq20z75", false, Err(SbsError::NotPresent));
        let Some(sub) = enumerate(&bus) else {
            return TestResult::Fail("the TI pack did not enumerate");
        };
        if suspend_packs(&sub).is_err() || bus.take_writes() != [SLEEP] {
            return TestResult::Fail("an absent TI pack must not fail suspend");
        }

        // A present pack whose write fails fails the suspend, as in Linux.
        let timeout = SbsError::Transport(crate::smbus::SmbusError::Timeout);
        let bus = Bus::new("bq20z75", false, Err(timeout));
        let Some(sub) = enumerate(&bus) else {
            return TestResult::Fail("the TI pack did not enumerate");
        };
        if suspend_packs(&sub).is_ok() || bus.take_writes() != [SLEEP] {
            return TestResult::Fail("a failed SLEEP write on a present pack must fail suspend");
        }
        TestResult::Pass
    }
    kernel_test_in!("drivers-platform-sbs", smoke_sbs_ti_sleep_on_suspend);
}
