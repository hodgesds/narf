// SPDX-License-Identifier: GPL-2.0-or-later
// SPDX-FileCopyrightText: NARF contributors
// NARF references: accel/src/lib.rs and modules/src/kabi_hci.rs at 77701e78e.
// Related Linux source: drivers/accel/ivpu/ivpu_job.c (v7.4-rc6).
// Linux kernel credits: see LICENSES.md.

//! Accelerator registrations backed by a module's owner-scoped PCI token.

use alloc::boxed::Box;
use narf_lib::tcb_arena::{TcbArc};
use alloc::sync::Arc;
use core::sync::atomic::{AtomicBool, Ordering};

use narf_accel::{
    device::{AccelFeatures, AccelId, AccelKind},
    job_dma::JobDma,
    module_abi::{self, JobCallback, JOB_BYTES},
    registry, AccelDeviceTrait, AccelError, AccelInfo, ComputeJob, JobId,
};
use narf_bus::{pci, BusAddr, BusDevice, BusDeviceCap};
use narf_capabilities::{Cap, Write};
use narf_io::iommu::{self, Bdf, DmaBlock, IommuMode};
use narf_lib::{mutex::Mutex, sync::IrqSafeSpinLock};

const ENODEV: i32 = -19;
const EAGAIN: i32 = -11;
const EBUSY: i32 = -16;
const EIO: i32 = -5;
const ETIMEDOUT: i32 = -110;
const ENOTRECOVERABLE: i32 = -131;

struct Requester {
    bdf: Bdf,
    device: BusDevice,
    authority: Cap<BusDeviceCap, Write>,
}

fn requester(owner: u64, token: u64) -> Result<Requester, i32> {
    let (device, authority) =
        narf_bus::driver_match::module_pci_device(owner, token).ok_or(ENODEV)?;
    let BusAddr::Pcie(addr) = device.addr else {
        return Err(ENODEV);
    };
    if addr.segment != 0 || device.id.class >> 8 != 0x1200 {
        return Err(ENODEV);
    }
    Ok(Requester {
        bdf: Bdf::new(addr.bus, addr.device, addr.function),
        device,
        authority,
    })
}

impl Requester {
    fn stop(&self) -> bool {
        let _ = pci::clear_command(&self.authority, &self.device, pci::cmd::BUS_MASTER);
        iommu::block_device_dma(self.bdf) == Ok(DmaBlock::Blocked)
    }
}

pub(crate) fn prepare_dma(owner: u64, token: u64) -> i32 {
    let request = match requester(owner, token) {
        Ok(request) => request,
        Err(error) => return error,
    };
    if iommu::mode() != IommuMode::PerDomain {
        return -95;
    }
    if narf_bus::driver_match::module_pci_command(owner, token, pci::cmd::BUS_MASTER, 0).is_err() {
        return EIO;
    }
    // On reload, remove the retained default domain of a requester that
    // already stopped. Live buffers still hold that old domain. Attach a
    // fresh one without making their old translations reachable again.
    if iommu::device_dma_blocked(request.bdf) {
        match iommu::release_default_domain(request.bdf) {
            Ok(()) | Err(narf_io::IoError::NotMapped) => {}
            Err(_) => return EIO,
        }
    }
    if iommu::default_domain(request.bdf).is_err() {
        return EIO;
    }
    narf_bus::driver_match::module_dma_retain_on_teardown(owner, token, true)
}

pub(crate) fn stop_dma(owner: u64, token: u64) -> i32 {
    match requester(owner, token) {
        Ok(request) if request.stop() => 0,
        Ok(_) => EIO,
        Err(error) => error,
    }
}

struct JobQueue {
    next: u64,
    active: Option<(u64, JobDma)>,
    aborted: Option<u64>,
}

struct ModuleAccel {
    owner: u64,
    token: u64,
    compute_units: u32,
    request: Requester,
    callback: JobCallback,
    retired: AtomicBool,
    blocked: AtomicBool,
    queue: Mutex<JobQueue>,
}

static DEVICES: IrqSafeSpinLock<narf_lib::tcb_arena::TcbVec<TcbArc<ModuleAccel>>> =
    IrqSafeSpinLock::new(narf_lib::tcb_arena::TcbVec::new());

impl ModuleAccel {
    fn live(&self) -> bool {
        !self.retired.load(Ordering::Acquire)
            && narf_bus::driver_match::module_device_live(self.owner, self.token)
    }

    fn call(&self, op: u32, id: u64, record: Option<&[u8; JOB_BYTES]>) -> i32 {
        if !self.live() {
            return ENODEV;
        }
        let (bytes, len) = record.map_or((core::ptr::null(), 0), |r| (r.as_ptr(), r.len()));
        crate::call_in_module_context(self.owner, || {
            (self.callback)(self.token, op, id, bytes, len)
        })
    }

    fn settle(&self, queue: &mut JobQueue, status: i32) -> Result<(), AccelError> {
        if matches!(status, 0 | EIO | ETIMEDOUT) {
            if let Some((_, dma)) = queue.active.take() {
                dma.collect();
            }
        } else if self.blocked.load(Ordering::Acquire) {
            queue.active.take();
        }
        match status {
            0 => Ok(()),
            ETIMEDOUT => Err(AccelError::Timeout),
            _ => Err(AccelError::HardwareError),
        }
    }

    fn retire(&self) {
        self.retired.store(true, Ordering::Release);
        if self.request.stop() {
            self.blocked.store(true, Ordering::Release);
            if let Some(mut queue) = self.queue.try_lock() {
                queue.active.take();
            }
        }
    }
}

impl Drop for ModuleAccel {
    fn drop(&mut self) {
        let mut queue = self
            .queue
            .try_lock()
            .expect("last owner has no pending queue lock");
        if let (false, Some(job)) = (self.blocked.load(Ordering::Acquire), queue.active.take()) {
            core::mem::forget(job);
        }
    }
}

#[async_trait::async_trait]
impl AccelDeviceTrait for ModuleAccel {
    fn get_info(&self) -> AccelInfo {
        AccelInfo {
            id: AccelId(u32::from(self.request.bdf.raw())),
            kind: AccelKind::Npu,
            memory_size: 0,
            compute_units: self.compute_units,
            features: AccelFeatures::ASYNC_QUEUE,
        }
    }

    async fn submit(&self, job: ComputeJob) -> Result<JobId, AccelError> {
        let mut queue = self.queue.lock().await;
        if !self.live() {
            return Err(AccelError::HardwareError);
        }
        if queue.active.is_some() || queue.aborted.is_some() {
            return Err(AccelError::Busy);
        }
        let id = queue.next;
        queue.next = id.checked_add(1).ok_or(AccelError::Busy)?;
        let dma = match JobDma::prepare(self.request.bdf, job) {
            Ok(dma) => dma,
            Err(AccelError::Timeout) => {
                self.retire();
                return Err(AccelError::Timeout);
            }
            Err(error) => return Err(error),
        };
        let record = dma.spans.encode();
        // Submission is a synchronous handoff. The module may consume the
        // record as soon as the call starts and owns no pins of its own.
        queue.active = Some((id, dma));
        let status = self.call(module_abi::SUBMIT, id, Some(&record));
        match status {
            0 => Ok(JobId(id)),
            error => {
                // The ABI guarantees a rejected SUBMIT did not queue DMA.
                queue.active.take();
                Err(match error {
                    EBUSY | EAGAIN => AccelError::Busy,
                    -12 => AccelError::OutOfMemory,
                    -22 => AccelError::InvalidArgs,
                    _ => AccelError::HardwareError,
                })
            }
        }
    }

    async fn wait(&self, id: JobId) -> Result<(), AccelError> {
        loop {
            {
                let mut queue = self.queue.lock().await;
                if queue.aborted == Some(id.0) {
                    queue.aborted = None;
                    return Err(AccelError::HardwareError);
                }
                if queue
                    .active
                    .as_ref()
                    .is_none_or(|(active, _)| *active != id.0)
                {
                    return Err(AccelError::InvalidArgs);
                }
                let status = self.call(module_abi::POLL, id.0, None);
                if status != EAGAIN {
                    return self.settle(&mut queue, status);
                }
            }
            narf_time::msleep(1).await;
        }
    }

    async fn abort(&self, id: JobId) -> Result<(), AccelError> {
        loop {
            {
                let mut queue = self.queue.lock().await;
                if queue
                    .active
                    .as_ref()
                    .is_none_or(|(active, _)| *active != id.0)
                {
                    return Err(AccelError::InvalidArgs);
                }
                match self.call(module_abi::ABORT, id.0, None) {
                    EAGAIN => {}
                    ENOTRECOVERABLE => return Err(AccelError::HardwareError),
                    0 => {
                        queue.aborted = Some(id.0);
                        return self.settle(&mut queue, 0);
                    }
                    status => return self.settle(&mut queue, status),
                }
            }
            narf_time::msleep(1).await;
        }
    }
}

pub(crate) fn register(owner: u64, token: u64, units: u32, callback: usize) -> i32 {
    let request = match requester(owner, token) {
        Ok(request) => request,
        Err(error) => return error,
    };
    let Ok(domain) = iommu::default_domain(request.bdf) else {
        return ENODEV;
    };
    if domain.page_table_root().is_none() || iommu::device_dma_blocked(request.bdf) {
        return ENODEV;
    }
    let Some(module) = crate::registry::lookup_by_id(crate::symbols::ModuleId(owner)) else {
        return ENODEV;
    };
    if !module.image.lock().as_ref().is_some_and(|image| {
        (callback as u64)
            .checked_sub(image.base)
            .is_some_and(|offset| offset < image.len() as u64)
    }) {
        return -22;
    }
    // SAFETY: this is in the caller's live module image and it supplies the
    // documented function signature. The call gate pins the module for each upcall.
    let callback = unsafe { core::mem::transmute::<usize, JobCallback>(callback) };
    let device = TcbArc::new(ModuleAccel {
        owner,
        token,
        compute_units: units,
        request,
        callback,
        retired: AtomicBool::new(false),
        blocked: AtomicBool::new(false),
        queue: Mutex::new(JobQueue {
            next: 1,
            active: None,
            aborted: None,
        }),
    });
    {
        let mut devices = DEVICES.lock();
        if devices
            .iter()
            .any(|entry| entry.owner == owner && entry.token == token)
        {
            return EBUSY;
        }
        registry::register(device.clone());
        devices.push(device.clone());
    }
    if !device.live() {
        retire_token(owner, token);
        return ENODEV;
    }
    0
}

pub(crate) fn retire_token(owner: u64, token: u64) {
    let device = {
        let mut devices = DEVICES.lock();
        devices
            .iter()
            .position(|d| d.owner == owner && d.token == token)
            .map(|index| devices.swap_remove(index))
    };
    if let Some(device) = device {
        device.retire();
        let device: TcbArc<dyn AccelDeviceTrait> = device;
        registry::unregister(&device);
    }
}
