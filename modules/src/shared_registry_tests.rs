// SPDX-License-Identifier: GPL-2.0-or-later
// SPDX-FileCopyrightText: NARF contributors
// Linux kernel credits: see LICENSES.md.

//! What a module's code registers from inside its protection domain is used and
//! dropped by a system call in the kernel's: one case for each class that the
//! exports in this crate fill besides the Devicetree ones, whose cases are in
//! `drivers/platform`.

use alloc::boxed::Box;
use alloc::string::String;
use alloc::vec::Vec;
use async_trait::async_trait;

use narf_accel::{
    device::{AccelFeatures, AccelId, AccelKind},
    AccelDeviceTrait, AccelError, AccelInfo, ComputeJob, JobId,
};
use narf_drivers_dma as dma;
use narf_drivers_hwmon::{registry as hwmon, HwmonDevice};
use narf_drivers_leds::multicolor::{lookup_multicolor_led, LedColor, SimpleMulticolorLed};
use narf_kernel_test::{kernel_test_in, TestResult};
use narf_lib::id::DomainId;
use narf_lib::sync::shared_arc;
use narf_memory::is_shared;
use narf_scheduler::domain_scope::BuiltinDomainScope;

/// `publish` in a driver's domain, then `read` in that of a system call.
fn across<P, T>(publish: impl FnOnce() -> P, read: impl FnOnce(P) -> T) -> T {
    let published = {
        let _driver = BuiltinDomainScope::enter(DomainId::DRIVER_3);
        publish()
    };
    let _task = BuiltinDomainScope::enter(DomainId::USERSPACE_K);
    read(published)
}

/// Copies by the CPU.
struct Copier {
    copies: core::sync::atomic::AtomicU32,
}

impl dma::Provider for Copier {
    fn prepare(&self, _ch: u32, xfer: &dma::Transfer) -> Result<dma::HwDesc, dma::DmaError> {
        match *xfer {
            dma::Transfer::Memcpy { dst, src, len } => Ok(Box::new((dst, src, len))),
            _ => Err(dma::DmaError::Unsupported),
        }
    }
    fn start(&self, _ch: u32, desc: &mut dma::HwDesc) -> Result<dma::Started, dma::DmaError> {
        let &(dst, src, len) = desc
            .downcast_ref::<(u64, u64, u64)>()
            .ok_or(dma::DmaError::Invalid)?;
        // SAFETY: the test passes the addresses of its own two buffers, which
        // are at least `len` bytes long and do not overlap.
        unsafe { core::ptr::copy_nonoverlapping(src as *const u8, dst as *mut u8, len as usize) };
        self.copies
            .fetch_add(1, core::sync::atomic::Ordering::Relaxed);
        Ok(dma::Started::Done(Ok(())))
    }
    fn stop(&self, _ch: u32) {}
}

/// A consumer in one domain queues a copy and one in another waits for it.
fn smoke_dma_engine_of_a_driver() -> TestResult {
    const NAME: &str = "shared-registry-dma";
    let src = [0x6bu8; 64];
    let mut dst = [0u8; 64];
    let (to, from) = (dst.as_mut_ptr() as u64, src.as_ptr() as u64);
    let result = across(
        || {
            let device = dma::register(
                dma::ProviderInfo {
                    name: String::from(NAME),
                    caps: dma::Caps::MEMCPY,
                    directions: dma::Directions::of(&[]),
                    channels: 1,
                    max_segment: 4096,
                    phandle: None,
                },
                shared_arc(Copier {
                    copies: core::sync::atomic::AtomicU32::new(0),
                }),
            )?;
            let channel = dma::request_by_name(NAME, 0)?;
            let cookie = channel.prep_memcpy(to, from, 64)?.submit()?;
            Ok::<_, dma::DmaError>((device, channel, cookie))
        },
        |queued| {
            let (device, channel, cookie) = queued?;
            channel.issue_pending()?;
            let status = channel.wait_spin(cookie, 1_000);
            let shared = is_shared(&*device) && is_shared(device.info().name.as_str());
            drop(channel);
            dma::unregister(&device);
            Ok::<_, dma::DmaError>((status?, shared))
        },
    );
    match result {
        Ok((dma::DmaStatus::Complete, true)) if dst == src => TestResult::Pass,
        Ok((dma::DmaStatus::Complete, true)) => TestResult::Fail("the bytes were not copied"),
        Ok((_, true)) => TestResult::Fail("the queued copy did not complete"),
        Ok((_, false)) => TestResult::Fail("the engine is the driver's own memory"),
        Err(_) => TestResult::Fail("the engine refused the copy"),
    }
}
kernel_test_in!("modules/shared-registry", smoke_dma_engine_of_a_driver);

struct Npu {
    units: u32,
}

#[async_trait]
impl AccelDeviceTrait for Npu {
    fn get_info(&self) -> AccelInfo {
        AccelInfo {
            id: AccelId(0),
            kind: AccelKind::Npu,
            memory_size: 0,
            compute_units: self.units,
            features: AccelFeatures::empty(),
        }
    }
    async fn submit(&self, _job: ComputeJob) -> Result<JobId, AccelError> {
        Ok(JobId(1))
    }
    async fn wait(&self, _id: JobId) -> Result<(), AccelError> {
        Ok(())
    }
    async fn abort(&self, _id: JobId) -> Result<(), AccelError> {
        Ok(())
    }
}

fn smoke_accelerator_of_a_driver() -> TestResult {
    use narf_accel::registry;
    // Not a number that a real one has.
    const UNITS: u32 = 0x5a5e;
    across(
        || registry::register(narf_lib::tcb_arena::TcbArc::new(Npu { units: UNITS })),
        |()| {
            let found = registry::list()
                .into_iter()
                .find(|device| device.get_info().compute_units == UNITS);
            let Some(device) = found else {
                return TestResult::Fail("the accelerator is not there");
            };
            registry::unregister(&device);
            // This is the last reference.
            if is_shared(&*device) {
                TestResult::Pass
            } else {
                TestResult::Fail("the accelerator is the driver's own memory")
            }
        },
    )
}
kernel_test_in!("modules/shared-registry", smoke_accelerator_of_a_driver);

/// The class device over the driver's LED, its intensities and its sysfs files
/// are made in the call that registers it.
fn smoke_led_of_a_driver() -> TestResult {
    const NAME: &str = "shared:rgb:registry";
    across(
        || {
            let led = narf_lib::sync::with_shared_alloc(|| {
                alloc::sync::Arc::new(SimpleMulticolorLed::new(
                    NAME,
                    &[LedColor::Red, LedColor::Green],
                    100,
                ))
            });
            narf_drivers_leds::register_multicolor_led(led).is_ok()
        },
        |registered| {
            let class = lookup_multicolor_led(NAME);
            let listed = narf_drivers_leds::class::lookup_led_by_name(NAME);
            narf_drivers_leds::unregister_led(NAME);
            let (true, Some(class), Some(listed)) = (registered, class, listed) else {
                return TestResult::Fail("the LED is not in its class");
            };
            if !is_shared(&*class) || !is_shared(&*listed) || !is_shared(listed.name()) {
                return TestResult::Fail("the LED is the driver's own memory");
            }
            if class.set_intensity(&[7, 9]).is_err() || class.intensity() != [7, 9] {
                return TestResult::Fail("a system call cannot set the LED");
            }
            TestResult::Pass
        },
    )
}
kernel_test_in!("modules/shared-registry", smoke_led_of_a_driver);

#[derive(Debug)]
struct Probe {
    milli: i32,
}

impl HwmonDevice for Probe {
    fn name(&self) -> &str {
        "shared-registry"
    }
    fn read_temp(&self, _label: &str) -> Option<i32> {
        Some(self.milli)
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
    fn list_labels(&self) -> Vec<&str> {
        alloc::vec!["temp1"]
    }
}

fn smoke_hwmon_device_of_a_driver() -> TestResult {
    across(
        || hwmon::register_device(shared_arc(Probe { milli: 41_000 })),
        |id| {
            let found = hwmon::device(id);
            hwmon::unregister_device(id);
            match found {
                Some(dev) if is_shared(&*dev) && dev.read_temp("temp1") == Some(41_000) => {
                    TestResult::Pass
                }
                _ => TestResult::Fail("a system call cannot read the driver's sensor"),
            }
        },
    )
}
kernel_test_in!("modules/shared-registry", smoke_hwmon_device_of_a_driver);
