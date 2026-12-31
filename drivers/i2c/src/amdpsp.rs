// SPDX-License-Identifier: GPL-2.0-only
// SPDX-FileCopyrightText: NARF contributors
// Linux kernel credits: see LICENSES.md.

//! The I2C bus that the CPU shares with the PSP on machines with an `AMDI0019`:
//! Linux v7.4 `drivers/i2c/busses/i2c-designware-amdpsp.c`.
//!
//! The CPU asks the PSP for the bus before it touches the controller, and keeps
//! it for 100 ms, so that a series of transfers asks once. If the PSP does not
//! play along, the driver takes the bus for its own, as Linux does.
//!
//! All of this happens under the mutex of the bus. A transfer therefore holds off
//! the release, and there are no users to count.

use alloc::boxed::Box;
use alloc::string::{String, ToString};
use alloc::sync::Arc;
use core::sync::atomic::{AtomicBool, Ordering};

use narf_bus::{BusAddr, PcieAddr};
use narf_drivers_psp::platform_access::{self, PlatformAccess, PlatformAccessError};
use narf_drivers_psp::PspMmio;
use narf_lib::mutex::Mutex as AsyncMutex;
use narf_time::{sleep_ms, Deadline};

const RESERVATION_MS: u64 = 100; // linux: PSP_I2C_RESERVATION_TIME_MS
const RETRY_DELAY_MS: u64 = 25; // linux: PSP_I2C_REQ_RETRY_DELAY_US
const RETRIES: u64 = 400; // linux: PSP_I2C_REQ_RETRY_CNT
const STS_BUS_BUSY: u32 = 1; // linux: PSP_I2C_REQ_STS_BUS_BUSY
/// `sizeof(struct psp_i2c_req)`: the size, the status and the type.
const REQUEST_WORDS: usize = 3;
/// The root complex of the machines whose PSP takes the request by mailbox.
const CEZANNE_ROOT: u16 = 0x1630;

/// `enum psp_i2c_req_type`.
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
enum Request {
    Acquire = 0,
    Release = 1,
}

/// `_psp_send_i2c_req`: one try. `Busy` asks for another one.
trait Psp: Send + Sync {
    fn request(&self, request: Request) -> Result<(), PlatformAccessError>;
}

/// The two ways to a PSP. Only the holder of the bus sends a request.
struct Link<M> {
    access: AsyncMutex<PlatformAccess<M>>,
    /// `psp_send_i2c_req_doorbell`, or `psp_send_i2c_req_cezanne`.
    doorbell: bool,
}

impl<M: PspMmio + Send> Psp for Link<M> {
    fn request(&self, request: Request) -> Result<(), PlatformAccessError> {
        let mut access = self.access.try_lock().ok_or(PlatformAccessError::Busy)?;
        let answer = if self.doorbell {
            access.ring_doorbell(request as u8)
        } else {
            let size = size_of::<[u32; REQUEST_WORDS]>() as u32;
            let mut words = [size, 0, request as u32];
            access.send_message(platform_access::PSP_I2C_REQ_BUS_CMD, &mut words)
        };
        // check_i2c_req_sts.
        answer.map_err(|error| match error {
            PlatformAccessError::Status(STS_BUS_BUSY) => PlatformAccessError::Busy,
            error => error,
        })
    }
}

/// The semaphore of one bus.
pub(crate) struct Arbitration {
    psp: Box<dyn Psp>,
    /// The name of the bus, for the log.
    name: String,
    bus: Arc<AsyncMutex<()>>,
    /// `psp_i2c_sem_acquired`.
    acquired: AtomicBool,
    /// `psp_i2c_mbox_fail`: the PSP does not answer, and is not asked again.
    failed: AtomicBool,
}

impl Arbitration {
    fn new(psp: Box<dyn Psp>, name: &str, bus: &Arc<AsyncMutex<()>>) -> Arc<Self> {
        Arc::new(Self {
            psp,
            name: name.to_string(),
            bus: bus.clone(),
            acquired: AtomicBool::new(false),
            failed: AtomicBool::new(false),
        })
    }

    /// `psp_send_i2c_req`.
    async fn send(&self, request: Request) -> bool {
        let limit = Deadline::after_ms(RETRIES * RETRY_DELAY_MS);
        let error = loop {
            match self.psp.request(request) {
                Ok(()) => return true,
                Err(PlatformAccessError::Busy) if !limit.expired() => {
                    sleep_ms(RETRY_DELAY_MS).await;
                }
                Err(error) => break error,
            }
        };
        self.failed.store(true, Ordering::Release);
        log(format_args!(
            "{}: {request:?}: {error:?}, assume i2c bus is for exclusive host usage",
            self.name
        ));
        false
    }

    /// Get the bus from the PSP, by the holder of the mutex. True if it was not
    /// ours before.
    pub(crate) async fn take(&self) -> bool {
        if self.failed.load(Ordering::Acquire) || self.acquired.load(Ordering::Acquire) {
            return false;
        }
        let taken = self.send(Request::Acquire).await;
        self.acquired.store(taken, Ordering::Release);
        taken
    }

    /// `release_bus`, by the holder of the mutex.
    pub(crate) async fn release(&self) {
        if !self.failed.load(Ordering::Acquire)
            && self.acquired.load(Ordering::Acquire)
            && self.send(Request::Release).await
        {
            self.acquired.store(false, Ordering::Release);
        }
    }

    /// `psp_release_i2c_bus_deferred`.
    async fn release_later(self: Arc<Self>) {
        sleep_ms(RESERVATION_MS).await;
        let _bus = self.bus.lock().await;
        self.release().await;
    }

    /// `psp_acquire_i2c_bus` for a transfer, which holds the mutex. The bus goes
    /// back once its time is over.
    pub(crate) async fn take_for_a_while(self: &Arc<Self>) {
        if self.take().await {
            narf_scheduler::spawn(self.clone().release_later());
        }
    }
}

fn log(args: core::fmt::Arguments<'_>) {
    use core::fmt::Write as _;
    let _ = writeln!(narf_console::Writer, "i2c-designware-amdpsp: {args}");
}

/// Why a controller with a shared bus gets no driver now.
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub(crate) enum NotShared {
    /// The PSP shares the bus of another controller already (`-EEXIST`).
    Taken,
    /// There is no PSP to ask yet (`-EPROBE_DEFER`).
    NoPsp,
}

/// `i2c_dw_amdpsp_probe_lock_support` for a controller with
/// `ARBITRATION_SEMAPHORE`.
pub(crate) fn probe(name: &str, bus: &Arc<AsyncMutex<()>>) -> Result<Arc<Arbitration>, NotShared> {
    /// `psp_i2c_dev`.
    static MANAGED: AtomicBool = AtomicBool::new(false);
    manage(&MANAGED, open, name, bus)
}

/// The PSP of this machine, if it takes messages
/// (`psp_check_platform_access_status`).
fn open() -> Option<Box<dyn Psp>> {
    let access = platform_access::open()?;
    let root = BusAddr::Pcie(PcieAddr::new(0, 0, 0, 0));
    let cezanne = narf_bus::devices()
        .iter()
        .any(|device| device.addr == root && device.id.device == CEZANNE_ROOT);
    Some(Box::new(Link {
        access: AsyncMutex::new(access),
        doorbell: !cezanne,
    }))
}

fn manage(
    managed: &AtomicBool,
    open: impl FnOnce() -> Option<Box<dyn Psp>>,
    name: &str,
    bus: &Arc<AsyncMutex<()>>,
) -> Result<Arc<Arbitration>, NotShared> {
    if managed.load(Ordering::Acquire) {
        return Err(NotShared::Taken);
    }
    let psp = open().ok_or(NotShared::NoPsp)?;
    managed.store(true, Ordering::Release);
    log(format_args!("{name}: I2C bus managed by AMD PSP"));
    Ok(Arbitration::new(psp, name, bus))
}

#[cfg(any(test, feature = "kernel-test"))]
#[path = "amdpsp_tests.rs"]
mod tests;
