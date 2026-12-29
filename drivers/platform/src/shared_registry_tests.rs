// SPDX-License-Identifier: GPL-2.0-or-later
// SPDX-FileCopyrightText: NARF contributors
// Linux kernel credits: see LICENSES.md.

//! What a driver registers from inside its protection domain is used and
//! dropped by a system call in the kernel's. One case for each class whose
//! registry the platform drivers fill. On a machine with protection keys an
//! entry in the driver's own memory faults here; without them the check is
//! that the entry is shared memory.

use alloc::boxed::Box;
use alloc::vec::Vec;
use async_trait::async_trait;

use narf_kernel_test::{kernel_test_in, TestResult};
use narf_lib::id::DomainId;
use narf_lib::sync::shared_arc;
use narf_memory::is_shared;
use narf_scheduler::domain_scope::BuiltinDomainScope;

/// A phandle that no tree of the other tests uses.
const PHANDLE: u32 = 0x5a5e_0001;

/// `publish` in a driver's domain, then `read` in that of a system call.
fn across<P, T>(publish: impl FnOnce() -> P, read: impl FnOnce(P) -> T) -> T {
    let published = {
        let _driver = BuiltinDomainScope::enter(DomainId::DRIVER_3);
        publish()
    };
    let _task = BuiltinDomainScope::enter(DomainId::USERSPACE_K);
    read(published)
}

struct Oscillator {
    hz: u64,
}

impl narf_clk::ClockProvider for Oscillator {
    fn rate(&self, _specifier: &[u32]) -> Result<u64, narf_clk::ClockError> {
        Ok(self.hz)
    }
}

/// The provider, and the clock's use counts that the first lookup adds.
fn smoke_clock_of_a_driver() -> TestResult {
    across(
        || {
            narf_clk::register_provider(PHANDLE, shared_arc(Oscillator { hz: 24_000_000 }));
            // The driver's own consumer adds the count that the next one uses.
            narf_clk::lookup(PHANDLE, &[7]).and_then(|clock| clock.prepare_enable())
        },
        |enabled| {
            let clock = narf_clk::lookup(PHANDLE, &[7]);
            narf_clk::unregister_provider(PHANDLE);
            let Ok(clock) = clock else {
                return TestResult::Fail("the clock is not there");
            };
            let counted = enabled.is_ok() && clock.is_enabled();
            clock.disable_unprepare();
            if !counted || clock.is_enabled() {
                return TestResult::Fail("two consumers do not share the clock's counts");
            }
            match clock.rate() {
                Ok(24_000_000) => TestResult::Pass,
                _ => TestResult::Fail("the clock has another rate"),
            }
        },
    )
}
kernel_test_in!("platform/shared-registry", smoke_clock_of_a_driver);

struct Fan {
    channels: u32,
}

#[async_trait]
impl narf_pwm::PwmDevice for Fan {
    async fn set_config(
        &self,
        _channel: u32,
        _config: &narf_pwm::PwmConfig,
    ) -> Result<(), narf_pwm::PwmError> {
        Ok(())
    }
    async fn enable(&self, _channel: u32) -> Result<(), narf_pwm::PwmError> {
        Ok(())
    }
    async fn disable(&self, _channel: u32) -> Result<(), narf_pwm::PwmError> {
        Ok(())
    }
    fn channel_count(&self) -> u32 {
        self.channels
    }
}

fn smoke_pwm_of_a_driver() -> TestResult {
    across(
        || narf_pwm::register_controller(PHANDLE, shared_arc(Fan { channels: 2 })),
        |()| {
            let found = narf_pwm::lookup_controller(PHANDLE);
            narf_pwm::unregister_controller(PHANDLE);
            // This drops the last reference.
            match found {
                Some(pwm) if pwm.channel_count() == 2 && is_shared(&*pwm) => TestResult::Pass,
                _ => TestResult::Fail("the controller is not a shared one with two channels"),
            }
        },
    )
}
kernel_test_in!("platform/shared-registry", smoke_pwm_of_a_driver);

/// The name and the counts of a rail are the framework's, and it allocates
/// them in the call that registers the rail.
fn smoke_regulator_of_a_driver() -> TestResult {
    let phandle = PHANDLE + 1;
    across(
        || {
            narf_regulator::register_provider(
                phandle,
                "shared-registry-rail",
                shared_arc(narf_regulator::FixedRegulator::new(1_800_000, false)),
                narf_regulator::Constraints::fixed(1_800_000),
            )
        },
        |registered| {
            // Another run of the suite finds the rail of the first.
            drop(registered);
            let Ok(rail) = narf_regulator::lookup_by_name("shared-registry-rail") else {
                return TestResult::Fail("the rail is not there");
            };
            if !is_shared(rail.name()) {
                return TestResult::Fail("the rail's name is the driver's memory");
            }
            if rail.enable().is_err() || !rail.is_enabled() || rail.disable().is_err() {
                return TestResult::Fail("a system call cannot switch the rail");
            }
            TestResult::Pass
        },
    )
}
kernel_test_in!("platform/shared-registry", smoke_regulator_of_a_driver);

struct Noise {
    byte: u8,
}

impl narf_crypto::hwrng::HwRng for Noise {
    fn read(&self, buf: &mut [u8], _wait: bool) -> Result<usize, narf_crypto::hwrng::HwRngError> {
        buf.fill(self.byte);
        Ok(buf.len())
    }
}

/// The source's name and lock are the core's.
fn smoke_hwrng_of_a_driver() -> TestResult {
    use narf_crypto::hwrng;
    const NAME: &str = "shared-registry-rng";
    let feeding = hwrng::__test_set_feeder_autostart(false);
    let before = hwrng::__test_snapshot();
    let result = across(
        || hwrng::register(NAME, 1, shared_arc(Noise { byte: 0x5a })),
        |registered| {
            let mut buf = [0u8; 8];
            let read = hwrng::store_current(NAME).and_then(|()| hwrng::read(&mut buf, true));
            let removed = hwrng::unregister(NAME);
            if registered.is_err() || !removed {
                return TestResult::Fail("the source was not registered");
            }
            match read {
                Ok(8) if buf == [0x5a; 8] => TestResult::Pass,
                _ => TestResult::Fail("a reader did not get the source's bytes"),
            }
        },
    );
    hwrng::__test_restore(&before);
    let _ = hwrng::__test_set_feeder_autostart(feeding);
    result
}
kernel_test_in!("platform/shared-registry", smoke_hwrng_of_a_driver);

/// The class makes the port's sysfs nodes and the partner's in the calls of
/// the port driver.
fn smoke_typec_port_of_a_driver() -> TestResult {
    use narf_drivers_extcon::class::ExtconDevice as _;
    use narf_drivers_extcon::typec::TypecConnector;
    use narf_drivers_extcon::{class, typec_class};
    across(
        || {
            let name = narf_lib::shared_alloc::shared_static_str("shared-registry-port");
            let port = shared_arc(TypecConnector::new(name));
            class::register(port.clone());
            typec_class::typec_register(port);
            name
        },
        |name| {
            let found = class::lookup(name);
            let port = typec_class::TYPEC_REGISTRY
                .lock()
                .iter()
                .find(|port| port.name() == name)
                .cloned();
            let Some(port) = port else {
                return TestResult::Fail("the port is not in its class");
            };
            typec_class::typec_unregister(&port);
            class::unregister(&*port);
            match found {
                Some(dev) if is_shared(&*dev) && is_shared(dev.name()) => TestResult::Pass,
                _ => TestResult::Fail("the extcon class has no shared port"),
            }
        },
    )
}
kernel_test_in!("platform/shared-registry", smoke_typec_port_of_a_driver);

#[derive(Debug)]
struct Stopped {
    ns: u64,
}

impl narf_time::phc::HardwareClock for Stopped {
    fn read_ns(&self) -> Result<u64, i32> {
        Ok(self.ns)
    }
    fn set_ns(&self, _ns: u64) -> Result<(), i32> {
        Ok(())
    }
    fn adjust(&self, _delta_ns: i64, _ppb: i32) -> Result<(), i32> {
        Ok(())
    }
    fn max_adjust_ppb(&self) -> u32 {
        0
    }
}

/// A reader's queue, that the clock's driver fills and the reader drops.
fn smoke_ptp_clock_of_a_driver() -> TestResult {
    use narf_time::phc;
    across(
        || {
            let index = phc::register(shared_arc(Stopped { ns: 42 }));
            (index, phc::subscribe(index))
        },
        |(index, queue)| {
            let event = phc::ClockEvent::ExtTs {
                index: 0,
                timestamp_ns: 1,
            };
            let heard = phc::clock_event(index, event);
            let clock = phc::get(index);
            phc::unregister(index);
            let Some(queue) = queue else {
                return TestResult::Fail("the clock has no event queue");
            };
            if !heard || queue.len() != 1 || !is_shared(&*queue) {
                return TestResult::Fail("the event is not in the reader's queue");
            }
            match clock {
                Some(clock) if is_shared(&*clock) && clock.read_ns() == Ok(42) => TestResult::Pass,
                _ => TestResult::Fail("the clock is not a shared one"),
            }
        },
    )
}
kernel_test_in!("platform/shared-registry", smoke_ptp_clock_of_a_driver);

struct Chip {
    version: u32,
}

#[async_trait]
impl narf_tpm::TpmDevice for Chip {
    fn get_info(&self) -> narf_tpm::TpmInfo {
        narf_tpm::TpmInfo {
            manufacturer: 0x4e41_5246,
            version: self.version,
            spec_level: 0,
        }
    }
    async fn submit_raw(&self, _cmd: &[u8]) -> Result<Vec<u8>, narf_tpm::TpmError> {
        Err(narf_tpm::TpmError::NotPresent)
    }
    async fn get_random(&self, _bytes: u16) -> Result<Vec<u8>, narf_tpm::TpmError> {
        Err(narf_tpm::TpmError::NotPresent)
    }
    async fn extend_pcr(&self, _pcr: u32, _digest: &[u8]) -> Result<(), narf_tpm::TpmError> {
        Err(narf_tpm::TpmError::NotPresent)
    }
    async fn read_pcr(&self, _pcr: u32) -> Result<Vec<u8>, narf_tpm::TpmError> {
        Err(narf_tpm::TpmError::NotPresent)
    }
}

fn smoke_tpm_of_a_driver() -> TestResult {
    use narf_tpm::registry;
    // Not a version that a real one has.
    const VERSION: u32 = 0x5a5e_5a5e;
    across(
        || registry::register(shared_arc(Chip { version: VERSION })),
        |()| {
            let found = registry::list()
                .into_iter()
                .find(|chip| chip.get_info().version == VERSION);
            let Some(chip) = found else {
                return TestResult::Fail("the TPM is not there");
            };
            // The registry lets go of it, and this drops the last reference.
            if registry::unregister(&chip) && is_shared(&*chip) {
                TestResult::Pass
            } else {
                TestResult::Fail("the TPM is the driver's own memory")
            }
        },
    )
}
kernel_test_in!("platform/shared-registry", smoke_tpm_of_a_driver);
