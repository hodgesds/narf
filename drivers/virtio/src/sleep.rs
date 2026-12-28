// SPDX-License-Identifier: GPL-2.0-or-later
// SPDX-FileCopyrightText: NARF contributors
// Linux kernel credits: see LICENSES.md.

//! A virtio-PCI device in a system sleep: `virtio_pci_pm_ops`
//! (`drivers/virtio/virtio_pci_common.c`) with `virtio_device_freeze` and
//! `virtio_device_restore` (`drivers/virtio/virtio.c`).
//!
//! A driver's `freeze` resets the device, which forgets its features and its
//! queues. The driver keeps the memory of both. Linux deletes the queues and
//! makes new ones; here [`park`] takes them out of the driver, so that nobody
//! can use them, and [`unpark`] gives the same queues to the device again, empty.
//!
//! A device that keeps its registers in D3hot is left as it is
//! (`vp_supports_pm_no_reset`), except for a hibernation.

use alloc::sync::Arc;
use alloc::vec::Vec;
use core::sync::atomic::{AtomicBool, AtomicU32, Ordering};

use narf_bus::{BusDevice, BusDeviceCap};
use narf_capabilities::{Cap, Write};
use narf_lib::sync::IrqSafeSpinLock;
use narf_power::acpi_device_pm::{acpi_target_system_state, ACPI_STATE_S0};
use narf_power::device_pm::{register_device_pm_ops, DevicePmError, DevicePmOps};

use crate::pci::{
    bring_up_select, driver_ok, fail, reset, setup_queue, VirtioPciError, VirtioRegion,
    CC_MSIX_CONFIG, CC_QUEUE_MSIX_VECTOR, CC_QUEUE_SELECT,
};
use crate::queue::Virtqueue;

/// `VIRTIO_MSI_NO_VECTOR`.
const NO_VECTOR: u16 = 0xFFFF;

/// Where a driver keeps a queue. Its users answer `NoQueues` while it is `None`.
pub(crate) type QueueSlot = IrqSafeSpinLock<Option<Virtqueue>>;

/// A driver's `freeze` and `restore`.
pub(crate) trait VirtioSleep: Send + Sync {
    /// Whether the device can sleep now. `to_idle` is false when the machine
    /// loses its power (`pm_suspend_target_state != PM_SUSPEND_TO_IDLE`).
    fn check(&self, _to_idle: bool) -> Result<(), DevicePmError> {
        Ok(())
    }
    /// Let nobody use the device, and reset it. On an error the device goes on
    /// as before.
    fn freeze(&self) -> Result<(), DevicePmError>;
    /// Start it again. On an error its users go on getting errors.
    fn restore(&self) -> Result<(), DevicePmError>;
}

/// [`VirtioSleep`] of a driver that keeps its one controller in a static.
pub(crate) struct Calls {
    pub(crate) freeze: fn() -> Result<(), VirtioPciError>,
    pub(crate) restore: fn() -> Result<(), VirtioPciError>,
}

impl VirtioSleep for Calls {
    fn freeze(&self) -> Result<(), DevicePmError> {
        (self.freeze)().map_err(pm_error)
    }
    fn restore(&self) -> Result<(), DevicePmError> {
        (self.restore)().map_err(pm_error)
    }
}

/// `virtio_pci_pm_ops`.
struct VirtioPciPm<S> {
    cap: Cap<BusDeviceCap, Write>,
    device: BusDevice,
    driver: S,
    /// The suspend left the device alone.
    kept: AtomicBool,
}

/// Give the function `device` its sleep callbacks. Called from its probe.
pub(crate) fn register<S: VirtioSleep + 'static>(
    name: &str,
    cap: Cap<BusDeviceCap, Write>,
    device: BusDevice,
    driver: S,
) {
    let pm = VirtioPciPm {
        cap,
        device,
        driver,
        kept: AtomicBool::new(false),
    };
    register_device_pm_ops(name, Arc::new(pm));
}

impl<S: VirtioSleep> DevicePmOps for VirtioPciPm<S> {
    /// `virtio_pci_suspend`.
    fn suspend(&self) -> Result<(), DevicePmError> {
        let kept = narf_bus::pci::pm_no_soft_reset(&self.device);
        if !kept {
            self.driver
                .check(acpi_target_system_state() == ACPI_STATE_S0)?;
            self.driver.freeze()?;
        }
        self.kept.store(kept, Ordering::Release);
        Ok(())
    }

    /// `virtio_pci_resume`.
    fn resume(&self) -> Result<(), DevicePmError> {
        if self.kept.swap(false, Ordering::AcqRel) {
            return Ok(());
        }
        self.restore()
    }

    /// `virtio_pci_freeze`.
    fn freeze(&self) -> Result<(), DevicePmError> {
        self.driver.check(false)?;
        self.driver.freeze()
    }

    fn poweroff(&self) -> Result<(), DevicePmError> {
        DevicePmOps::freeze(self)
    }

    fn thaw(&self) -> Result<(), DevicePmError> {
        self.restore()
    }

    /// `virtio_pci_restore`.
    fn restore(&self) -> Result<(), DevicePmError> {
        narf_bus::pci::set_command(
            &self.cap,
            &self.device,
            narf_bus::pci::cmd::MEM_SPACE
                | narf_bus::pci::cmd::BUS_MASTER
                | narf_bus::pci::cmd::INTX_DISABLE,
        )
        .map_err(|_| DevicePmError::DriverError)?;
        self.driver.restore()
    }
}

/// The requests in progress of a driver whose users wait for the device, maybe
/// over an `.await`.
#[derive(Debug, Default)]
pub(crate) struct Users {
    inside: AtomicU32,
    closed: AtomicBool,
}

/// One of [`Users`]; it leaves when this is dropped.
#[derive(Debug)]
#[must_use]
pub(crate) struct User<'a>(&'a Users);

impl Users {
    pub(crate) const fn new() -> Self {
        Self {
            inside: AtomicU32::new(0),
            closed: AtomicBool::new(false),
        }
    }

    /// Begin a request. `None` while the device sleeps.
    pub(crate) fn enter(&self) -> Option<User<'_>> {
        // SeqCst on both sides: either this sees the door closed, or `close`
        // sees this user.
        self.inside.fetch_add(1, Ordering::SeqCst);
        let user = User(self);
        (!self.closed.load(Ordering::SeqCst)).then_some(user)
    }

    /// [`enter`](Self::enter), after the sleep if there is one. `None` when it
    /// still lasts at `deadline`.
    pub(crate) fn enter_by(&self, deadline: narf_time::Deadline) -> Option<User<'_>> {
        let mut user = None;
        wait_until(
            || {
                user = self.enter();
                user.is_some()
            },
            deadline,
        );
        user
    }

    /// Let nobody in, and wait up to `ms` for those inside. `false` when one
    /// stays; then the door is open again.
    pub(crate) fn close(&self, ms: u64) -> bool {
        self.closed.store(true, Ordering::SeqCst);
        let deadline = narf_time::Deadline::after_ms(ms);
        let empty = wait_until(|| self.inside.load(Ordering::SeqCst) == 0, deadline);
        if !empty {
            self.open();
        }
        empty
    }

    pub(crate) fn open(&self) {
        self.closed.store(false, Ordering::SeqCst);
    }
}

/// Wait for `done` until `deadline`, while other tasks run.
pub(crate) fn wait_until(mut done: impl FnMut() -> bool, deadline: narf_time::Deadline) -> bool {
    loop {
        // What is done right now is done.
        let late = deadline.expired();
        if done() {
            return true;
        }
        if late {
            return false;
        }
        if !narf_scheduler::cooperative_yield() {
            let step = narf_time::Deadline::after_ms(1);
            narf_scheduler::responsive_spin_until(&mut done, step);
        }
    }
}

impl Drop for User<'_> {
    fn drop(&mut self) {
        self.0.inside.fetch_sub(1, Ordering::SeqCst);
    }
}

/// The errno of a `freeze` or `restore` that failed.
pub(crate) fn pm_error(_: VirtioPciError) -> DevicePmError {
    DevicePmError::DriverError
}

/// What a device that was reset must be told again.
#[derive(Debug)]
pub(crate) struct Parked {
    /// `CC_MSIX_CONFIG`.
    config_vector: u16,
    /// Each queue with its index and its MSI-X vector.
    queues: Vec<(u16, u16, Virtqueue)>,
}

impl Parked {
    /// The queue `index`, for a driver that must take a request back.
    pub(crate) fn queue_mut(&mut self, index: u16) -> Option<&mut Virtqueue> {
        self.queues
            .iter_mut()
            .find(|(i, ..)| *i == index)
            .map(|(.., queue)| queue)
    }
}

/// Take the queues `slots` out of the driver and reset the device
/// (`virtio_reset_device`). The driver has let its requests in progress end; the
/// device answers none after this. On an error the queues are back in place.
///
/// # Safety
/// The caller owns the device's common-cfg region exclusively.
pub(crate) unsafe fn park(
    common: &VirtioRegion,
    slots: &[(u16, &QueueSlot)],
) -> Result<Parked, VirtioPciError> {
    let mut queues: Vec<(u16, u16, Virtqueue)> = Vec::with_capacity(slots.len());
    for &(index, slot) in slots {
        let Some(queue) = slot.lock().take() else {
            continue;
        };
        // SAFETY: the caller owns the region.
        let vector = unsafe {
            common.write16(CC_QUEUE_SELECT, index);
            common.read16(CC_QUEUE_MSIX_VECTOR)
        };
        queues.push((index, vector, queue));
    }
    // SAFETY: as above.
    let config_vector = unsafe { common.read16(CC_MSIX_CONFIG) };
    // SAFETY: as above.
    if let Err(error) = unsafe { reset(common) } {
        put_back(queues, slots);
        return Err(error);
    }
    Ok(Parked {
        config_vector,
        queues,
    })
}

fn put_back(queues: Vec<(u16, u16, Virtqueue)>, slots: &[(u16, &QueueSlot)]) {
    for (index, _, queue) in queues {
        if let Some((_, slot)) = slots.iter().find(|(i, _)| *i == index) {
            *slot.lock() = Some(queue);
        }
    }
}

/// `virtio_device_restore`, up to `virtio_device_ready`: negotiate the features
/// `negotiated` that the device had, and give it the queues of `parked`, with no
/// request in them. Then they are back in `slots`.
///
/// # Safety
/// The caller owns the device's common-cfg region exclusively, and the memory of
/// the queues is still there.
pub(crate) unsafe fn unpark(
    common: &VirtioRegion,
    negotiated: u64,
    mut parked: Parked,
    slots: &[(u16, &QueueSlot)],
) -> Result<(), VirtioPciError> {
    // SAFETY: forwarded.
    unsafe {
        restart(common, negotiated, &parked)?;
        for (index, vector, queue) in &mut parked.queues {
            restart_queue(common, *index, *vector, queue)?;
        }
        driver_ok(common);
    }
    put_back(parked.queues, slots);
    Ok(())
}

/// The part of [`unpark`] before the queues.
unsafe fn restart(
    common: &VirtioRegion,
    negotiated: u64,
    parked: &Parked,
) -> Result<(), VirtioPciError> {
    // SAFETY: forwarded.
    unsafe {
        if bring_up_select(common, |_| negotiated)? != negotiated {
            fail(common);
            return Err(VirtioPciError::DeviceRejectedFeatures);
        }
        if parked.config_vector != NO_VECTOR {
            common.write16(CC_MSIX_CONFIG, parked.config_vector);
            if common.read16(CC_MSIX_CONFIG) != parked.config_vector {
                fail(common);
                return Err(VirtioPciError::NoQueues);
            }
        }
    }
    Ok(())
}

/// Give the device one queue, empty (`vp_setup_vq`).
///
/// # Safety
/// As [`unpark`]; the device was reset.
unsafe fn restart_queue(
    common: &VirtioRegion,
    index: u16,
    vector: u16,
    queue: &mut Virtqueue,
) -> Result<(), VirtioPciError> {
    queue.reset();
    // SAFETY: forwarded; the queue stays selected.
    unsafe {
        let set_up = setup_queue(common, index, queue.layout(), vector);
        if set_up.is_err() || common.read16(CC_QUEUE_MSIX_VECTOR) != vector {
            fail(common);
            return Err(set_up.err().unwrap_or(VirtioPciError::NoQueues));
        }
    }
    Ok(())
}
