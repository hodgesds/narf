// SPDX-License-Identifier: GPL-2.0-only
// SPDX-FileCopyrightText: NARF contributors
// Linux sources for this file, v7.4:
// - drivers/mmc/host/sdhci-acpi.c (GPL-2.0-only), Copyright (c) 2012, Intel
//   Corporation: sdhci_acpi_uids, sdhci_acpi_byt_setting, sdhci_acpi_probe,
//   sdhci_acpi_pm_ops.
// - drivers/acpi/device_pm.c (GPL-2.0-only):
//   acpi_device_fix_up_power_extended.
// Linux kernel credits: see LICENSES.md.

//! The SD host controllers of Intel chips that the ACPI tables describe: which card
//! is behind each, and their power at run time and in a sleep of the system.
//!
//! The storage driver takes the hosts of an eMMC and of an SD slot, the SDIO stack
//! those of an SDIO card. Both give the host back its power domain with their
//! callbacks ([`Host::attach`]). A host that no driver uses sleeps
//! ([`Host::leave_off`]). On a Bay Trail and a Cherry Trail the DMA controllers of
//! the LPSS cannot sleep before all of them do ([`crate::lpss_iosf`]).

use alloc::boxed::Box;
use alloc::format;
use alloc::string::{String, ToString};
#[cfg(feature = "kernel-test")]
use alloc::sync::Arc;
use alloc::vec::Vec;
use narf_lib::tcb_arena::TcbArc;

use narf_aml::Value;
use narf_bus::iosf_mbi::{self, Mailbox, CR_READ, CR_WRITE};

use crate::acpi_lpss::{self, Described, Description, PlatformDriver, PlatformPm, PowerDomain};
use crate::acpi_pm_domain::AcpiCompanion;
use crate::device_pm::DevicePmError;
use crate::runtime_pm::SchedulerEnv;

/// What is behind a host (`struct sdhci_acpi_slot`).
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub enum Slot {
    /// `sdhci_acpi_slot_int_emmc`.
    Emmc,
    /// `sdhci_acpi_slot_int_sdio`.
    Sdio,
    /// `sdhci_acpi_slot_int_sd`.
    Sd,
}

/// The Intel rows of `sdhci_acpi_uids`. Without a `_UID` a row fits any.
const UIDS: [(&str, Option<&str>, Slot); 12] = [
    ("80865ACA", None, Slot::Sd),
    ("80865ACC", None, Slot::Emmc),
    ("80865AD0", None, Slot::Sdio),
    ("80860F14", Some("1"), Slot::Emmc),
    ("80860F14", Some("2"), Slot::Sdio),
    ("80860F14", Some("3"), Slot::Sd),
    ("80860F16", None, Slot::Sd),
    ("INT33BB", Some("2"), Slot::Sdio),
    ("INT33BB", Some("3"), Slot::Sd),
    ("INT33C6", None, Slot::Sdio),
    ("INT3436", None, Slot::Sdio),
    ("INT344D", None, Slot::Sdio),
];
const HIDS: &[&str] = &[
    "80865ACA", "80865ACC", "80865AD0", "80860F14", "80860F16", "INT33BB", "INT33C6", "INT3436",
    "INT344D",
];

/// `sdhci_acpi_get_slot`.
fn slot_of(hid: &str, uid: Option<&str>) -> Option<Slot> {
    UIDS.iter()
        .find(|row| row.0 == hid && (row.1.is_none() || row.1 == uid))
        .map(|row| row.2)
}

/// `BYT_IOSF_SCCEP`, `BYT_IOSF_OCP_NETCTRL0`, `BYT_IOSF_OCP_TIMEOUT_BASE`.
const UNIT_SCCEP: u8 = 0x63;
const OCP_NETCTRL0: u32 = 0x1078;
const OCP_TIMEOUT_BASE: u32 = 0b111 << 8;

/// The bridge between the hosts of a Bay Trail and the rest of the chip.
trait Bridge: Send + Sync {
    /// `BYT_IOSF_OCP_NETCTRL0`.
    fn read(&self) -> Option<u32>;
    fn write(&self, value: u32);
}

impl Bridge for Mailbox {
    fn read(&self) -> Option<u32> {
        Mailbox::read(self, UNIT_SCCEP, CR_READ, OCP_NETCTRL0)
    }
    fn write(&self, value: u32) {
        let _ = Mailbox::write(self, UNIT_SCCEP, CR_WRITE, OCP_NETCTRL0, value);
    }
}

/// `sdhci_acpi_byt_setting`: a transfer may take as long as it does. The bridge
/// forgets this without power.
fn no_timeout(bridge: &dyn Bridge) {
    if let Some(value) = bridge.read() {
        if value & OCP_TIMEOUT_BASE != 0 {
            bridge.write(value & !OCP_TIMEOUT_BASE);
        }
    }
}

/// `soc_intel_is_byt`.
fn is_bay_trail() -> bool {
    #[cfg(target_arch = "x86_64")]
    {
        use narf_arch::x86_64::ident;
        let cpu = ident::read();
        // INTEL_ATOM_SILVERMONT.
        matches!(cpu.vendor, ident::Vendor::Intel) && cpu.family == 6 && cpu.model == 0x37
    }
    #[cfg(not(target_arch = "x86_64"))]
    {
        false
    }
}

/// The callbacks of a driver, with those of `sdhci_acpi_pm_ops` around them.
pub struct HostDriver<D> {
    driver: D,
    bridge: Option<Box<dyn Bridge>>,
}

impl<D> core::fmt::Debug for HostDriver<D> {
    fn fmt(&self, f: &mut core::fmt::Formatter<'_>) -> core::fmt::Result {
        f.debug_struct("HostDriver").finish_non_exhaustive()
    }
}

impl<D> HostDriver<D> {
    fn powered(&self) {
        if let Some(bridge) = &self.bridge {
            no_timeout(&**bridge);
        }
    }
}

impl<D: PlatformDriver> PlatformDriver for HostDriver<D> {
    fn suspend(&self) -> Result<(), DevicePmError> {
        self.driver.suspend()
    }
    fn resume(&self) -> Result<(), DevicePmError> {
        self.powered();
        self.driver.resume()
    }
    fn runtime_suspend(&self) {
        self.driver.runtime_suspend();
    }
    fn runtime_resume(&self) {
        self.powered();
        self.driver.runtime_resume();
    }
}

/// The driver of a host that nobody drives.
struct Unused;

impl PlatformDriver for Unused {
    fn suspend(&self) -> Result<(), DevicePmError> {
        Ok(())
    }
    fn resume(&self) -> Result<(), DevicePmError> {
        Ok(())
    }
}

/// A host that the firmware describes.
#[derive(Clone, Debug)]
pub struct Host {
    pub device: Described,
    pub uid: Option<String>,
    pub slot: Slot,
}

/// The hosts that are there.
pub fn hosts() -> Vec<Host> {
    let unique_id = |path: &str| {
        let uid = narf_aml::eval::evaluate_object(&format!("{path}._UID"), &[]).ok()?;
        match uid {
            Value::Integer(uid) => Some(uid.to_string()),
            Value::String(uid) => Some(uid.to_string()),
            _ => None,
        }
    };
    acpi_lpss::find(HIDS)
        .into_iter()
        .filter_map(|device| {
            let uid = unique_id(&device.path);
            let slot = slot_of(device.hid, uid.as_deref())?;
            Some(Host { device, uid, slot })
        })
        .collect()
}

impl Host {
    /// Give the host and its card power, for the probe. `None` if that fails.
    pub fn power_on(&self) -> Option<PowerDomain> {
        let path = self.device.path.as_str();
        let description = Description::of(self.device.hid);
        let domain = PowerDomain::without_context(AcpiCompanion::new(path), description);
        domain.activate(self.device.base).ok()?;
        for child in narf_aml::list_all_device_paths() {
            let is_child = child
                .rsplit_once('.')
                .is_some_and(|(parent, _)| parent == path);
            if is_child && narf_aml::device_status(&child).is_ok_and(|status| status & 3 == 3) {
                AcpiCompanion::new(&child).fix_up_power();
            }
        }
        if is_bay_trail() {
            // sdhci_acpi_byt_defer: no driver without the mailbox.
            no_timeout(&iosf_mbi::find()?);
        }
        Some(domain)
    }

    /// From now on `driver` is called around each change of the power of this host,
    /// which runs until its first `put`.
    pub fn attach<D: PlatformDriver + 'static>(
        &self,
        domain: PowerDomain,
        driver: D,
    ) -> TcbArc<PlatformPm<HostDriver<D>>> {
        let mailbox = is_bay_trail().then(iosf_mbi::find).flatten();
        let driver = TcbArc::new(HostDriver {
            driver,
            bridge: mailbox.map(|mailbox| Box::new(mailbox) as Box<dyn Bridge>),
        });
        let env = TcbArc::new(SchedulerEnv);
        let pm = TcbArc::new(PlatformPm::new(&self.device.path, driver, domain, env));
        pm.get();
        pm.register();
        pm
    }

    /// No driver uses this host: it sleeps for good.
    pub fn leave_off(&self, domain: PowerDomain) {
        self.attach(domain, Unused).put();
    }
}

#[cfg(feature = "kernel-test")]
mod tests {
    use super::*;
    use crate::acpi_lpss::tests::{domain, Memory};
    use crate::device_pm::DevicePmOps as _;
    use crate::runtime_pm::ManualEnv;
    use narf_kernel_test::{kernel_test_in, TestResult};
    use narf_lib::sync::IrqSafeSpinLock;

    /// `sdhci_acpi_get_slot`.
    fn smoke_sdhci_acpi_slots() -> TestResult {
        for (hid, uid, slot) in [
            ("80860F14", Some("1"), Some(Slot::Emmc)),
            ("80860F14", Some("2"), Some(Slot::Sdio)),
            ("80860F14", Some("3"), Some(Slot::Sd)),
            ("80860F14", None, None),
            ("80860F16", Some("9"), Some(Slot::Sd)),
            ("INT33BB", Some("1"), None),
            ("80865ACC", None, Some(Slot::Emmc)),
        ] {
            if slot_of(hid, uid) != slot {
                return TestResult::Fail("another slot than Linux");
            }
        }
        if UIDS.iter().any(|row| !HIDS.contains(&row.0)) {
            return TestResult::Fail("a host that is never looked for");
        }
        TestResult::Pass
    }
    kernel_test_in!("power/sdhci_acpi", smoke_sdhci_acpi_slots);

    #[derive(Clone)]
    struct Log(Arc<IrqSafeSpinLock<Vec<&'static str>>>);

    impl Log {
        fn note(&self, call: &'static str) {
            self.0.lock().push(call);
        }
        fn is(&self, want: &[&str]) -> bool {
            core::mem::take(&mut *self.0.lock()) == want
        }
    }

    /// The register of the bridge, in the memory that a sleep takes.
    struct ModelBridge(Arc<Memory>, Log);

    impl Bridge for ModelBridge {
        fn read(&self) -> Option<u32> {
            Some(crate::acpi_lpss::Registers::read32(&*self.0, 0))
        }
        fn write(&self, value: u32) {
            self.1.note("bridge");
            crate::acpi_lpss::Registers::write32(&*self.0, 0, value);
        }
    }

    impl PlatformDriver for Log {
        fn suspend(&self) -> Result<(), DevicePmError> {
            self.note("suspend");
            Ok(())
        }
        fn resume(&self) -> Result<(), DevicePmError> {
            self.note("resume");
            Ok(())
        }
        fn runtime_resume(&self) {
            self.note("runtime_resume");
        }
    }

    /// `sdhci_acpi_pm_ops` in the power domain of the LPSS.
    fn smoke_sdhci_acpi_host_sleeps() -> TestResult {
        use crate::acpi_lpss::Registers as _;
        // What the bridge has after a power-on, with another bit.
        const POWER_ON: u32 = 0x0700 | 1;
        let memory = Memory::new();
        let log = Log(Arc::new(IrqSafeSpinLock::new(Vec::new())));
        let (model, domain) = domain("80860F14", &memory);
        let driver = TcbArc::new(HostDriver {
            driver: log.clone(),
            bridge: Some(Box::new(ModelBridge(memory.clone(), log.clone()))),
        });
        let env = ManualEnv::new();
        let pm = PlatformPm::new("smoke-sdhci-acpi", driver, domain, env.clone());
        pm.get();
        let _ = model.taken();

        let down = pm.suspend().is_ok() && pm.suspend_late().is_ok();
        if !down || !log.is(&["suspend"]) || model.taken().len() != 1 {
            return TestResult::Fail("the host kept its power in a sleep");
        }
        memory.write32(0, POWER_ON);
        let up = pm.resume_early().is_ok() && pm.resume().is_ok();
        if !up || !log.is(&["bridge", "resume"]) || memory.read32(0) != 1 {
            return TestResult::Fail("the driver ran before the bridge was set");
        }

        let _ = model.taken();
        pm.put();
        narf_scheduler::block_on_spin(env.run_pending());
        if !pm.runtime_suspended() || model.taken().len() != 1 {
            return TestResult::Fail("an idle host goes on");
        }
        memory.write32(0, POWER_ON);
        pm.get();
        if !log.is(&["bridge", "runtime_resume"]) || memory.read32(0) != 1 {
            return TestResult::Fail("not resumed as in Linux");
        }
        // Nothing to clear, nothing to write.
        no_timeout(&ModelBridge(memory.clone(), log.clone()));
        if !log.is(&[]) {
            return TestResult::Fail("the bridge was written without need");
        }
        TestResult::Pass
    }
    kernel_test_in!("power/sdhci_acpi", smoke_sdhci_acpi_host_sleeps);
}
