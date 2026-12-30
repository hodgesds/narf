// SPDX-License-Identifier: GPL-2.0-only
// SPDX-FileCopyrightText: NARF contributors
// Linux sources for this file, v7.4:
// - drivers/acpi/x86/lpss.c (GPL-2.0-only), Copyright (C) 2013, Intel
//   Corporation: acpi_lpss_device_ids, acpi_lpss_pm_domain.
//   Original authors: Mika Westerberg, Rafael J. Wysocki
// - drivers/mfd/intel-lpss.c, intel-lpss-acpi.c (GPL-2.0-only), Copyright (C)
//   2015, Intel Corporation: intel_lpss_suspend, intel_lpss_resume.
//   Original authors: Andy Shevchenko, Mika Westerberg, Heikki Krogerus,
//   Jarkko Nikula
// - drivers/acpi/device_pm.c (GPL-2.0-only): acpi_subsys_*.
// Linux kernel credits: see LICENSES.md.

//! The power of a platform device in the low power subsystem (LPSS) of an Intel
//! chip, at run time and in a sleep of the system.
//!
//! [`PowerDomain`] switches the device: its ACPI methods, the private registers
//! that it forgets without power, and the DMA controllers that all devices of the
//! LPSS share ([`crate::lpss_iosf`]). [`PlatformPm`] calls the driver around it, in
//! the order of `acpi_lpss_pm_domain`. A device that only has ACPI methods goes the
//! same way (`acpi_general_pm_domain`).

use alloc::boxed::Box;
use alloc::format;
use alloc::string::String;
use alloc::sync::Arc;
use alloc::vec::Vec;
use core::sync::atomic::{AtomicU32, Ordering};
use narf_lib::tcb_arena::TcbArc;

use narf_aml::resource::ResourceItem;
use narf_scheduler::{block_on_spin, responsive_spin_until};
use narf_time::Deadline;

use crate::acpi_pm_domain::{AcpiCompanion, Wake};
use crate::device_pm::{register_device_pm_ops, DevicePmError, DevicePmOps};
use crate::lpss_iosf;
use crate::runtime_pm::{RpmEnv, RpmError, RpmFuture, RuntimePmDevice, RuntimePmOps};
use crate::system_pm::{register_async_system_pm, AsyncSystemPm, SystemPmFuture};

/// The registers of a device, from its base on.
pub trait Registers: Send + Sync {
    fn read32(&self, offset: u64) -> u32;
    fn write32(&self, offset: u64, value: u32);
}

/// A device that the firmware describes.
#[derive(Clone, Debug)]
pub struct Described {
    pub path: String,
    pub hid: &'static str,
    /// Its first memory window.
    pub base: u64,
    pub len: u64,
}

/// The devices with one of `hids` that are there and have a memory window.
pub fn find(hids: &[&'static str]) -> Vec<Described> {
    let describe = |hid, path: String| {
        narf_aml::prepare_device_names(&path).ok()?;
        if narf_aml::device_status(&path).ok()? & 3 != 3 {
            return None;
        }
        let items = narf_aml::prt_crs::evaluate_crs_for(&path).ok()?;
        let (base, len) = items.iter().find_map(|item| match *item {
            ResourceItem::Memory32Fixed { base, length, .. } => Some((base, length)),
            ResourceItem::Memory32 { min, length, .. } => Some((min, length)),
            _ => None,
        })?;
        Some(Described {
            path,
            hid,
            base: u64::from(base),
            len: u64::from(len),
        })
    };
    hids.iter()
        .flat_map(|&hid| {
            narf_aml::find_all_devices_by_hid(hid)
                .into_iter()
                .map(move |node| (hid, String::from(node.path.as_str())))
        })
        .filter_map(|(hid, path)| describe(hid, path))
        .collect()
}

/// The private registers of a device.
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub enum Private {
    /// `prv_offset` 0x800, of which `LPSS_PRV_REG_COUNT` are kept
    /// (`drivers/acpi/x86/lpss.c`).
    Atom,
    /// `LPSS_PRIV_OFFSET`, `LPSS_PRIV_REG_COUNT` (`drivers/mfd/intel-lpss.c`).
    Skylake,
}

/// `LPSS_RESETS`, `LPSS_PRIV_RESETS`.
const RESETS: u64 = 0x04;
/// `LPSS_RESETS_RESET_FUNC | LPSS_RESETS_RESET_APB`.
const RESETS_FUNC: u32 = 0b11;
/// `LPSS_PRIV_RESETS_IDMA`.
const RESETS_IDMA: u32 = 1 << 2;
/// `LPSS_PRIV_REMAP_ADDR`.
const REMAP_ADDR: u64 = 0x40;

impl Private {
    /// Where they begin.
    pub const fn offset(self) -> u64 {
        match self {
            Self::Atom => 0x800,
            Self::Skylake => 0x200,
        }
    }
    const fn count(self) -> usize {
        match self {
            Self::Atom => 9,
            Self::Skylake => 0x100 / 4,
        }
    }
    /// How long the device's window has to be.
    pub const fn window(self) -> u64 {
        self.offset() + 4 * self.count() as u64
    }
}

/// `struct lpss_device_desc`: what a device needs from its power domain.
#[derive(Clone, Copy, Debug, Default, PartialEq, Eq)]
pub struct Description {
    /// `LPSS_SAVE_CTX`: the registers that it forgets.
    pub private: Option<Private>,
    /// `acpi_lpss_d3_to_d0_delay`, in milliseconds.
    settle_ms: u64,
    /// `drivers/acpi/x86/lpss.c` drives it.
    lpss: bool,
}

impl Description {
    /// `acpi_lpss_device_ids` and `intel_lpss_acpi_ids`, for the serial ports and
    /// the SD host controllers. Any other device only has its ACPI methods.
    pub fn of(hid: &str) -> Self {
        let lpss = |private, settle_ms| Self {
            private,
            settle_ms,
            lpss: true,
        };
        match hid {
            // lpt_uart_dev_desc, byt_uart_dev_desc.
            "INT33C4" | "INT33C5" | "INT3434" | "INT3435" | "80860F0A" => {
                lpss(Some(Private::Atom), 10)
            }
            // bsw_uart_dev_desc.
            "8086228A" => lpss(Some(Private::Atom), 0),
            // lpt_sdio_dev_desc, byt_sdio_dev_desc.
            "INT33C6" | "INT3436" | "80860F14" => lpss(None, 10),
            // spt_uart_info.
            "INT3448" | "INT3449" | "INT344A" | "INT34B8" | "INT34B9" | "INT34BA" => Self {
                private: Some(Private::Skylake),
                ..Self::default()
            },
            _ => Self::default(),
        }
    }
}

/// The private registers of a device, and what they had before it slept.
struct Context {
    registers: Arc<dyn Registers>,
    private: Private,
    saved: Box<[AtomicU32]>,
}

impl Context {
    fn offsets(&self) -> impl Iterator<Item = (u64, &AtomicU32)> {
        let first = self.private.offset();
        (first..).step_by(4).zip(self.saved.iter())
    }
    /// `acpi_lpss_save_ctx`.
    fn save(&self) {
        for (offset, saved) in self.offsets() {
            saved.store(self.registers.read32(offset), Ordering::Relaxed);
        }
    }
    /// `acpi_lpss_restore_ctx`, `intel_lpss_resume`.
    fn restore(&self) {
        if self.private == Private::Skylake {
            self.deassert_reset();
        }
        for (offset, saved) in self.offsets() {
            self.registers
                .write32(offset, saved.load(Ordering::Relaxed));
        }
    }
    /// `lpss_deassert_reset`, `intel_lpss_deassert_reset`.
    fn deassert_reset(&self) {
        let offset = self.private.offset() + RESETS;
        let value = match self.private {
            Private::Atom => self.registers.read32(offset) | RESETS_FUNC,
            Private::Skylake => RESETS_FUNC | RESETS_IDMA,
        };
        self.registers.write32(offset, value);
    }
}

/// `acpi_lpss_pm_domain` for one device.
pub struct PowerDomain {
    acpi: AcpiCompanion,
    description: Description,
    context: Option<Context>,
}

impl core::fmt::Debug for PowerDomain {
    fn fmt(&self, f: &mut core::fmt::Formatter<'_>) -> core::fmt::Result {
        f.debug_struct("PowerDomain")
            .field("acpi", &self.acpi)
            .field("description", &self.description)
            .finish_non_exhaustive()
    }
}

impl PowerDomain {
    /// The domain of the device `acpi`, whose `registers` cover the private ones
    /// that `description` has.
    pub fn new(
        acpi: AcpiCompanion,
        description: Description,
        registers: &Arc<dyn Registers>,
    ) -> Self {
        let context = description.private.map(|private| Context {
            registers: registers.clone(),
            private,
            saved: (0..private.count()).map(|_| AtomicU32::new(0)).collect(),
        });
        Self {
            context,
            ..Self::without_context(acpi, description)
        }
    }

    /// The domain of a device that keeps its registers itself.
    pub fn without_context(acpi: AcpiCompanion, description: Description) -> Self {
        Self {
            acpi,
            description,
            context: None,
        }
    }

    /// `acpi_device_fix_up_power` and `acpi_lpss_activate`: power for the probe, and
    /// no reset. `base` is the address of the device on the bus, for its DMA
    /// controller (`intel_lpss_init_dev`).
    pub fn activate(&self, base: u64) -> Result<(), i32> {
        if self.description.lpss {
            // Not in a sleep: this maps memory.
            lpss_iosf::init();
        }
        self.acpi.fix_up_power();
        self.acpi.resume()?;
        self.settle();
        let Some(context) = &self.context else {
            return Ok(());
        };
        if context.private == Private::Skylake {
            let first = context.private.offset();
            context.registers.write32(first + RESETS, 0);
            context.deassert_reset();
            let remap = first + REMAP_ADDR;
            context.registers.write32(remap, base as u32);
            context.registers.write32(remap + 4, (base >> 32) as u32);
        } else {
            context.deassert_reset();
        }
        Ok(())
    }

    /// `acpi_lpss_suspend`. With `wakeup` the device may signal that it wants to run
    /// again. After an error it is as [`Self::resume`] leaves it.
    pub fn suspend(&self, wakeup: bool) -> Result<(), i32> {
        if let Some(context) = &self.context {
            context.save();
        }
        let result = self.acpi.suspend(wakeup, Wake::default());
        if self.description.lpss {
            lpss_iosf::enter_d3_state();
        }
        if result.is_err() {
            let _ = self.resume();
        }
        result
    }

    /// `acpi_lpss_resume`.
    pub fn resume(&self) -> Result<(), i32> {
        if self.description.lpss {
            lpss_iosf::exit_d3_state();
        }
        self.acpi.resume()?;
        self.settle();
        if let Some(context) = &self.context {
            context.restore();
        }
        Ok(())
    }

    /// The device can be asked again only this long after it got power.
    fn settle(&self) {
        let ms = self.description.settle_ms;
        if ms != 0 {
            responsive_spin_until(|| false, Deadline::after_ms(ms));
        }
    }
}

/// The callbacks of a platform driver (`struct dev_pm_ops`). The device has power
/// in each of them.
pub trait PlatformDriver: Send + Sync {
    fn suspend(&self) -> Result<(), DevicePmError>;
    fn resume(&self) -> Result<(), DevicePmError>;
    fn runtime_suspend(&self) {}
    fn runtime_resume(&self) {}
}

struct RuntimeOps<D> {
    driver: TcbArc<D>,
    domain: TcbArc<PowerDomain>,
}

impl<D: PlatformDriver + 'static> RuntimePmOps for RuntimeOps<D> {
    /// `acpi_lpss_runtime_suspend`.
    fn runtime_suspend(&self) -> RpmFuture<'_> {
        Box::pin(async move {
            self.driver.runtime_suspend();
            self.domain.suspend(true).map_err(|_| {
                // The core has the device as running from here on.
                self.driver.runtime_resume();
                RpmError::Again
            })
        })
    }
    /// `acpi_lpss_runtime_resume`.
    fn runtime_resume(&self) -> RpmFuture<'_> {
        Box::pin(async move {
            self.domain.resume().map_err(|_| RpmError::Again)?;
            self.driver.runtime_resume();
            Ok(())
        })
    }
}

/// A platform device with its driver in a power domain.
pub struct PlatformPm<D> {
    driver: TcbArc<D>,
    domain: TcbArc<PowerDomain>,
    runtime: TcbArc<RuntimePmDevice>,
}

impl<D> core::fmt::Debug for PlatformPm<D> {
    fn fmt(&self, f: &mut core::fmt::Formatter<'_>) -> core::fmt::Result {
        f.debug_struct("PlatformPm")
            .field("domain", &self.domain)
            .field("runtime", &self.runtime)
            .finish_non_exhaustive()
    }
}

impl<D: PlatformDriver + 'static> PlatformPm<D> {
    /// For a device that runs. Nothing uses it yet.
    pub fn new(
        name: &str,
        driver: TcbArc<D>,
        domain: PowerDomain,
        env: TcbArc<dyn RpmEnv>,
    ) -> Self {
        let domain = TcbArc::new(domain);
        let ops = RuntimeOps {
            driver: driver.clone(),
            domain: domain.clone(),
        };
        let runtime = RuntimePmDevice::new(name, Some(TcbArc::new(ops)), None, env);
        let _ = runtime.set_active();
        runtime.enable();
        Self {
            driver,
            domain,
            runtime,
        }
    }

    /// The device takes part in every sleep of the system from now on.
    pub fn register(self: &TcbArc<Self>) {
        let name = self.runtime.name();
        register_device_pm_ops(name, self.clone());
        register_async_system_pm(&format!("platform {name}"), self.clone());
    }

    /// `pm_runtime_get_sync`: the device runs until [`Self::put`].
    pub fn get(&self) {
        let _ = block_on_spin(self.runtime.get_sync());
    }

    /// `pm_runtime_put`. The device sleeps once nobody uses it.
    pub fn put(&self) {
        let _ = self.runtime.put();
    }
}

impl<D: PlatformDriver + 'static> DevicePmOps for PlatformPm<D> {
    /// `acpi_subsys_prepare`, with `device_prepare`, which keeps the device from a
    /// runtime transition. A device that sleeps already stays so if its state fits.
    fn prepare(&self) -> Result<bool, DevicePmError> {
        self.runtime.get_noresume();
        Ok(!self.domain.acpi.needs_resume(Wake::default()))
    }
    fn runtime_suspended(&self) -> bool {
        self.runtime.suspended()
    }
    /// `acpi_subsys_suspend`.
    fn suspend(&self) -> Result<(), DevicePmError> {
        block_on_spin(self.runtime.resume()).map_err(|_| DevicePmError::DriverError)?;
        self.driver.suspend()
    }
    fn resume(&self) -> Result<(), DevicePmError> {
        self.driver.resume()
    }
    /// `acpi_lpss_suspend_late`.
    fn suspend_late(&self) -> Result<(), DevicePmError> {
        block_on_spin(self.runtime.disable());
        self.domain.suspend(false).map_err(|_| {
            // The core does not resume a device whose late suspend failed.
            self.runtime.enable();
            DevicePmError::DriverError
        })
    }
    /// `acpi_lpss_resume_early`.
    fn resume_early(&self) -> Result<(), DevicePmError> {
        let result = self.domain.resume();
        self.runtime.enable();
        result.map_err(|_| DevicePmError::DriverError)
    }
    /// The image is written with the power on.
    fn freeze_late(&self) -> Result<(), DevicePmError> {
        block_on_spin(self.runtime.disable());
        Ok(())
    }
    fn thaw_early(&self) -> Result<(), DevicePmError> {
        self.runtime.enable();
        Ok(())
    }
    /// With `device_complete`.
    fn complete(&self) {
        self.put();
    }
}

/// Before the phases above, while the task of a runtime transition still runs
/// (`pm_runtime_barrier` of `device_suspend`).
impl<D: PlatformDriver + 'static> AsyncSystemPm for PlatformPm<D> {
    fn prepare_suspend<'a>(&'a self) -> SystemPmFuture<'a> {
        Box::pin(async move {
            self.runtime.get_noresume();
            self.runtime.barrier().await;
            Ok(())
        })
    }
    fn resume_from_suspend<'a>(&'a self) -> SystemPmFuture<'a> {
        Box::pin(async move {
            let _ = self.runtime.put();
            Ok(())
        })
    }
}

#[cfg(feature = "kernel-test")]
#[path = "acpi_lpss_tests.rs"]
pub(crate) mod tests;
