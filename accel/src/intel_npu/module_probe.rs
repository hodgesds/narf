// SPDX-License-Identifier: GPL-2.0-only
// SPDX-FileCopyrightText: NARF contributors
// NARF loadable bindings for accel/src/intel_npu.rs and its jobs.rs (77701e78e).
// Related Linux source: drivers/accel/ivpu/{ivpu_drv.c,ivpu_job.c,ivpu_fw.c} (v7.4-rc6).
// Linux kernel credits: see LICENSES.md.

use alloc::{sync::Arc, vec::Vec};
use core::future::{poll_fn, Future};
use core::pin::pin;
use core::sync::atomic::{AtomicBool, Ordering};
use core::task::Poll;

use narf_module_rt::{
    exec::Executor,
    printkln,
    sync::{Mutex, SpinLock},
    time::{sleep_ms, Deadline},
};

use crate::module_abi::{self as abi, JobBuffers, COMMAND_ADDRESS};

use super::platform::{Device, MmioRegion};
use super::{
    boot::Session, boot_mmu::PageTable, boot_wire::hardware_job_id, firmware_names, IntelNpu,
    Platform, NPU_BAR_REGB, NPU_BAR_REGV, NPU_VENDOR, SUPPORTED_DEVICE_IDS,
};

const ENODEV: i32 = -19;
const EINVAL: i32 = -22;
const EIO: i32 = -5;
const EAGAIN: i32 = -11;
const EBUSY: i32 = -16;
const ETIMEDOUT: i32 = -110;
const ENOTRECOVERABLE: i32 = -131;
const MAX_FIRMWARE: usize = 4 * 1024 * 1024;

unsafe extern "C" {
    fn narf_register_pci_driver(
        name: *const u8,
        len: usize,
        vendor: u16,
        device: u16,
        probe: usize,
    ) -> i32;
    fn narf_pci_identity(dev: u64, out: *mut u8, len: usize) -> i32;
    fn narf_pci_prepare_probe(dev: u64) -> i32;
    fn narf_pci_enable(dev: u64, command: u16) -> i32;
    fn narf_pci_register_remove(dev: u64, callback: usize, cookie: u64) -> i32;
    fn narf_pci_register_shutdown(dev: u64, callback: usize, cookie: u64) -> i32;
    fn narf_spawn_poller(dev: u64, callback: usize, cookie: u64) -> i32;
    fn narf_accel_register(dev: u64, version: u32, compute_units: u32, callback: usize) -> i32;
    fn narf_firmware_open(name: *const u8, len: usize, handle: *mut u64, size: *mut usize) -> i32;
    fn narf_firmware_read(
        handle: u64,
        offset: u64,
        out: *mut u8,
        len: usize,
        copied: *mut usize,
    ) -> i32;
    fn narf_firmware_close(handle: u64) -> i32;
}

struct Firmware(u64);
impl Drop for Firmware {
    fn drop(&mut self) {
        // SAFETY: an open, module-owned firmware handle.
        let _ = unsafe { narf_firmware_close(self.0) };
    }
}

impl Firmware {
    fn read(name: &str) -> Result<Vec<u8>, i32> {
        let (mut handle, mut len) = (0, 0);
        // SAFETY: live name bytes and disjoint writable outputs.
        let rc = unsafe { narf_firmware_open(name.as_ptr(), name.len(), &mut handle, &mut len) };
        if rc != 0 {
            return Err(rc);
        }
        let firmware = Self(handle);
        if len == 0 || len > MAX_FIRMWARE {
            return Err(EINVAL);
        }
        let mut image = Vec::new();
        image.try_reserve_exact(len).map_err(|_| -12)?;
        image.resize(len, 0);
        for (index, chunk) in image.chunks_mut(64 * 1024).enumerate() {
            let mut copied = 0;
            // SAFETY: image storage and count are disjoint; the firmware is pinned.
            let rc = unsafe {
                narf_firmware_read(
                    firmware.0,
                    (index * 64 * 1024) as u64,
                    chunk.as_mut_ptr(),
                    chunk.len(),
                    &mut copied,
                )
            };
            if rc != 0 || copied != chunk.len() {
                return Err(EIO);
            }
        }
        Ok(image)
    }
}

struct Pending {
    id: u64,
    table: PageTable,
    deadline: Deadline,
    posted: bool,
}

struct Queue {
    session: Session,
    pending: Option<Pending>,
    completion: Option<(u64, i32)>,
    stopped: bool,
}

impl Queue {
    fn submit(&mut self, id: u64, spans: &JobBuffers) -> i32 {
        if self.stopped || id == 0 {
            return ENODEV;
        }
        if self.pending.is_some() || self.completion.is_some() {
            return EBUSY;
        }
        let Ok(mut table) = PageTable::new(&self.session.dma) else {
            return -12;
        };
        if table.map_job(&self.session.dma, spans).is_err() {
            return EINVAL;
        }
        self.pending = Some(Pending {
            id,
            table,
            deadline: Deadline::after_ms(5000),
            posted: false,
        });
        0
    }

    async fn advance(&mut self) {
        let Some(job) = self.pending.as_mut() else {
            return;
        };
        if self.stopped {
            return;
        }
        if job.deadline.expired() {
            self.fail(ETIMEDOUT);
            return;
        }
        let id = hardware_job_id(job.id);
        if !job.posted {
            if self.session.set_job_table(Some(&job.table)).await.is_err()
                || self.session.enqueue(COMMAND_ADDRESS, id).is_err()
            {
                self.fail(EIO);
            } else {
                job.posted = true;
            }
            return;
        }
        match self.session.job_complete(id).await {
            Ok(None) => {}
            Ok(Some(success)) => {
                self.completion = Some((job.id, if success { 0 } else { EIO }));
                self.pending.take();
            }
            Err(_) => {
                self.fail(EIO);
            }
        }
    }

    fn fail(&mut self, errno: i32) -> bool {
        self.stopped = true;
        let blocked = self.session.stop();
        if let Some(job) = self.pending.as_ref() {
            self.completion = Some((job.id, if blocked { errno } else { ENOTRECOVERABLE }));
        }
        if blocked {
            self.pending.take();
        }
        blocked
    }

    fn result(&mut self, id: u64) -> i32 {
        if let Some((job, status)) = self.completion {
            if job == id {
                if status != ENOTRECOVERABLE {
                    self.completion = None;
                }
                return status;
            }
        }
        if self.pending.as_ref().is_some_and(|job| job.id == id) {
            return EAGAIN;
        }
        ENODEV
    }

    fn abort(&mut self, id: u64) -> i32 {
        if self.pending.as_ref().is_some_and(|job| job.id == id) {
            let blocked = self.fail(EIO);
            if blocked {
                self.completion = None;
                0
            } else {
                ENOTRECOVERABLE
            }
        } else if self.completion.is_some_and(|(job, _)| job == id) {
            let status = self.result(id);
            if status == ENOTRECOVERABLE {
                status
            } else {
                0
            }
        } else {
            ENODEV
        }
    }
}

impl Drop for Queue {
    fn drop(&mut self) {
        if let (false, Some(job)) = (self.session.stop(), self.pending.take()) {
            core::mem::forget(job);
        }
    }
}

struct Controller {
    device: Device,
    retired: AtomicBool,
    queue: Mutex<Option<Queue>>,
}

static DEVICE: SpinLock<Option<Arc<Controller>>> = SpinLock::new(None);
static EXECUTOR: Executor = Executor::new();

fn controller(token: u64) -> Option<Arc<Controller>> {
    DEVICE
        .lock()
        .as_ref()
        .filter(|c| c.device.token == token)
        .cloned()
}

extern "C" fn poller(token: u64) -> i32 {
    if controller(token).is_none() {
        return 1;
    }
    EXECUTOR.run();
    0
}

extern "C" fn dispatch(token: u64, op: u32, id: u64, spans: *const u8, len: usize) -> i32 {
    let Some(controller) = controller(token) else {
        return ENODEV;
    };
    if controller.retired.load(Ordering::Acquire) {
        return ENODEV;
    }
    let Some(mut guard) = controller.queue.try_lock() else {
        return EAGAIN;
    };
    let Some(queue) = guard.as_mut() else {
        return ENODEV;
    };
    match op {
        abi::SUBMIT if !spans.is_null() && len == abi::JOB_BYTES => {
            // SAFETY: the kernel lends exactly JOB_BYTES initialized bytes for this call.
            let bytes = unsafe { &*spans.cast::<[u8; abi::JOB_BYTES]>() };
            queue.submit(id, &JobBuffers::decode(bytes))
        }
        abi::POLL if len == 0 => queue.result(id),
        abi::ABORT if len == 0 => queue.abort(id),
        _ => EINVAL,
    }
}

async fn run(controller: &Controller, npu: &IntelNpu, names: [&str; 2]) {
    let deadline = Deadline::after_ms(30_000);
    let image = loop {
        match Firmware::read(names[0]).or_else(|error| {
            if error == -2 {
                Firmware::read(names[1])
            } else {
                Err(error)
            }
        }) {
            Ok(image) => break image,
            Err(-2) if !deadline.expired() => sleep_ms(250).await,
            Err(error) => {
                printkln!("intel-npu: firmware unavailable ({})", error);
                return;
            }
        }
    };
    let layout = match super::FirmwareLayout::parse(&image) {
        Ok(layout) => layout,
        Err(error) => {
            printkln!("intel-npu: firmware admission failed: {:?}", error);
            return;
        }
    };
    let payload = &image[8192..8192 + layout.image.bytes as usize];
    let session = match Session::boot(npu, controller.device.clone(), layout, payload).await {
        Ok(session) => session,
        Err(error) => {
            printkln!("intel-npu: cold boot failed: {:?}", error);
            controller.device.stop();
            return;
        }
    };
    drop(image);
    *controller.queue.lock().await = Some(Queue {
        session,
        pending: None,
        completion: None,
        stopped: false,
    });
    let tiles = 2u32.saturating_sub(npu.disabled_tile_count().unwrap_or(0));
    // SAFETY: the callback is module text and the token is still bound.
    let rc = unsafe {
        narf_accel_register(
            controller.device.token,
            abi::VERSION,
            tiles,
            dispatch as *const () as usize,
        )
    };
    if rc != 0 {
        controller.queue.lock().await.take();
        return;
    }
    printkln!("intel-npu: firmware ready, compute queue live");
    loop {
        if let Some(queue) = controller.queue.lock().await.as_mut() {
            queue.advance().await;
        }
        sleep_ms(1).await;
    }
}

extern "C" fn remove(token: u64) -> i32 {
    let retired = {
        let mut current = DEVICE.lock();
        if current.as_ref().is_none_or(|c| c.device.token != token) {
            return 0;
        }
        current.take()
    };
    if let Some(controller) = retired {
        controller.retired.store(true, Ordering::Release);
        controller.device.stop();
        // Cancel the suspended boot/queue future while its module is pinned.
        EXECUTOR.run();
    }
    0
}

extern "C" fn shutdown(token: u64, _reason: u32) -> i32 {
    remove(token)
}

extern "C" fn probe(token: u64, _reserved: u64) -> i32 {
    let mut identity = [0u8; 16];
    // SAFETY: the probe owns token and identity is writable.
    if unsafe { narf_pci_identity(token, identity.as_mut_ptr(), identity.len()) } != 0 {
        return ENODEV;
    }
    let vendor = u16::from_le_bytes([identity[0], identity[1]]);
    let id = u16::from_le_bytes([identity[2], identity[3]]);
    let generation = super::ip_gen_for(id);
    let Some(names) = firmware_names(generation) else {
        return ENODEV;
    };
    if vendor != NPU_VENDOR || identity[12..14] != [0, 0] || DEVICE.lock().is_some() {
        return ENODEV;
    }
    // SAFETY: prepare the owned function with bus mastering parked. Only the
    // session can later enable bus mastering after binding an isolated domain.
    if unsafe { narf_pci_prepare_probe(token) } != 0
        || unsafe { narf_pci_enable(token, 0x402) } != 0
    {
        return EIO;
    }
    let Some(regv) = MmioRegion::map(token, NPU_BAR_REGV) else {
        return EIO;
    };
    let Some(regb) = MmioRegion::map(token, NPU_BAR_REGB) else {
        return EIO;
    };
    let Ok(npu) = IntelNpu::from_registers(id, regv, regb) else {
        return ENODEV;
    };
    if npu.platform() != Platform::Silicon {
        return ENODEV;
    }
    let controller = Arc::new(Controller {
        device: Device::new(token, identity[14], identity[8]),
        retired: AtomicBool::new(false),
        queue: Mutex::new(None),
    });
    {
        let mut slot = DEVICE.lock();
        if slot.is_some() {
            return EBUSY;
        }
        *slot = Some(controller.clone());
    }
    // SAFETY: the functions are module text and use the documented signatures.
    let rc = unsafe {
        let mut rc = narf_pci_register_remove(token, remove as *const () as usize, token);
        if rc == 0 {
            rc = narf_pci_register_shutdown(token, shutdown as *const () as usize, token);
        }
        if rc == 0 {
            rc = narf_spawn_poller(token, poller as *const () as usize, token);
        }
        rc
    };
    if rc != 0 {
        remove(token);
        return rc;
    }
    if EXECUTOR
        .spawn(async move {
            let mut task = pin!(run(&controller, &npu, names));
            poll_fn(|cx| {
                if controller.retired.load(Ordering::Acquire) {
                    Poll::Ready(())
                } else {
                    task.as_mut().poll(cx)
                }
            })
            .await;
        })
        .is_err()
    {
        remove(token);
        return ENODEV;
    }
    0
}

pub fn register() -> i32 {
    let name = b"intel-npu";
    for &id in SUPPORTED_DEVICE_IDS {
        if firmware_names(super::ip_gen_for(id)).is_none() {
            continue;
        }
        // SAFETY: the name is static and probe remains mapped until exit.
        let rc = unsafe {
            narf_register_pci_driver(
                name.as_ptr(),
                name.len(),
                NPU_VENDOR,
                id,
                probe as *const () as usize,
            )
        };
        if rc != 0 {
            return rc;
        }
    }
    0
}

pub fn exit() {
    let token = DEVICE
        .lock()
        .as_ref()
        .map(|controller| controller.device.token);
    if let Some(token) = token {
        remove(token);
    }
    EXECUTOR.stop();
    EXECUTOR.run();
}
