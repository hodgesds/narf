// SPDX-License-Identifier: GPL-2.0-only
// Copyright (C) 2020-2026 Intel Corporation
// SPDX-FileCopyrightText: NARF contributors
// Linux v7.4-rc6 drivers/accel/ivpu/{ivpu_job.c,ivpu_jsm_msg.c,vpu_jsm_api.h}.
// NARF implementation written 2026-12-13 for accel/src/intel_npu.rs.
// Linux kernel credits: see LICENSES.md.

use alloc::{boxed::Box, sync::Arc, vec::Vec};
use async_trait::async_trait;
use narf_capabilities::{Cap, CapError, CapOp, Rights};
use narf_io::{
    iommu::{self, IommuDomain, IommuPerms},
    DmaBuffer, DmaDirection, IoError,
};
use narf_lib::mutex::Mutex;
use narf_time::Deadline;

use crate::{device, AccelDeviceTrait, AccelError, AccelInfo, ComputeJob, JobId};

use super::{
    boot::Session,
    boot_mmio::Fault,
    boot_mmu::PageTable,
    boot_wire::{self as wire, PAGE},
};

/// VPU virtual address where the compiled command buffer is mapped.
pub const COMMAND_ADDRESS: u64 = 0x1_0000_0000;
/// Fixed-width aperture per submitted buffer. A NARF coherent buffer is
/// limited to 4 MiB; a slot leaves the rest unmapped as a guard region.
pub const BUFFER_STRIDE: u64 = 0x0080_0000;
pub const INPUT_BASE: u64 = 0x1_1000_0000;
pub const OUTPUT_BASE: u64 = 0x1_2000_0000;
pub const MAX_INPUTS: usize = 16;
pub const MAX_OUTPUTS: usize = 16;

struct ResolveBuffer;

impl<R: Rights> CapOp<DmaBuffer, R> for ResolveBuffer {
    type Output = Arc<DmaBuffer>;

    fn execute(self, cap: &Cap<DmaBuffer, R>) -> Result<Self::Output, CapError> {
        narf_io::resolve(cap.slot().index).ok_or(CapError::Revoked)
    }
}

struct Mapping {
    buffer: Option<Arc<DmaBuffer>>,
    domain: Arc<IommuDomain>,
    iova: u64,
    bytes: usize,
    direction: DmaDirection,
}

impl Mapping {
    fn attach(
        session: &Session,
        table: &mut PageTable,
        address: u64,
        buffer: Arc<DmaBuffer>,
        output: bool,
    ) -> Result<Self, AccelError> {
        let bytes = buffer.len().div_ceil(PAGE) * PAGE;
        if bytes == 0 || bytes as u64 > BUFFER_STRIDE {
            return Err(AccelError::InvalidArgs);
        }
        let domain = iommu::default_domain(session.bdf).map_err(|_| AccelError::Denied)?;
        let perms = if output {
            IommuPerms::WRITE
        } else {
            IommuPerms::READ
        };
        let iova = match domain.map_below(
            buffer.phys_addr().raw(),
            bytes as u64,
            perms,
            narf_io::dma_bit_mask(48),
            true,
        ) {
            Ok(iova) => iova,
            Err(IoError::Timeout) => {
                core::mem::forget(buffer);
                return Err(AccelError::Timeout);
            }
            Err(_) => return Err(AccelError::OutOfMemory),
        };
        let direction = if output {
            DmaDirection::FromDevice
        } else {
            DmaDirection::ToDevice
        };
        buffer.sync_for_device(0, buffer.len(), direction);
        let mapped = Self {
            buffer: Some(buffer),
            domain,
            iova,
            bytes,
            direction,
        };
        table
            .map(&session.dma, address, iova, bytes, output, None)
            .map_err(device_error)?;
        Ok(mapped)
    }

    fn collect(&self) {
        if let (DmaDirection::FromDevice, Some(buffer)) = (self.direction, &self.buffer) {
            buffer.sync_for_cpu(0, buffer.len(), self.direction);
        }
    }
}

impl Drop for Mapping {
    fn drop(&mut self) {
        if let (Err(_), Some(backing)) = (
            self.domain.unmap(self.iova, self.bytes as u64),
            self.buffer.take(),
        ) {
            core::mem::forget(backing);
        }
    }
}

struct Pending {
    id: u64,
    hardware_id: u32,
    submitted: bool,
    deadline: Deadline,
    table: PageTable,
    mappings: Vec<Mapping>,
}

impl Pending {
    fn prepare(session: &Session, id: u64, job: ComputeJob) -> Result<Self, AccelError> {
        if job.inputs.len() > MAX_INPUTS || job.outputs.len() > MAX_OUTPUTS {
            return Err(AccelError::InvalidArgs);
        }
        let mut table = PageTable::new(&session.dma).map_err(device_error)?;
        let mut mappings = Vec::new();
        mappings
            .try_reserve_exact(job.inputs.len() + job.outputs.len() + 1)
            .map_err(|_| AccelError::OutOfMemory)?;
        let graph = job
            .graph_blob
            .invoke(ResolveBuffer)
            .map_err(|_| AccelError::Denied)?;
        mappings.push(Mapping::attach(
            session,
            &mut table,
            COMMAND_ADDRESS,
            graph,
            false,
        )?);
        for (index, cap) in job.inputs.into_iter().enumerate() {
            let buffer = cap.invoke(ResolveBuffer).map_err(|_| AccelError::Denied)?;
            let address = INPUT_BASE + index as u64 * BUFFER_STRIDE;
            mappings.push(Mapping::attach(
                session, &mut table, address, buffer, false,
            )?);
        }
        for (index, cap) in job.outputs.into_iter().enumerate() {
            let buffer = cap.invoke(ResolveBuffer).map_err(|_| AccelError::Denied)?;
            let address = OUTPUT_BASE + index as u64 * BUFFER_STRIDE;
            mappings.push(Mapping::attach(session, &mut table, address, buffer, true)?);
        }
        Ok(Self {
            id,
            hardware_id: u32::from(wire::JOB_SSID) << 8 | ((id - 1) % 255 + 1) as u32,
            submitted: false,
            deadline: Deadline::after_ms(5000),
            table,
            mappings,
        })
    }
}

struct Queue {
    session: Session,
    next: u64,
    active: Option<Pending>,
    completion: Option<(u64, Result<(), AccelError>)>,
    stopped: bool,
}

impl Queue {
    fn fail(&mut self, error: AccelError) {
        self.stopped = true;
        if let Some(job) = self.active.as_ref() {
            self.completion = Some((job.id, Err(error)));
        }
        if self.session.stop() {
            self.active.take();
        }
    }

    async fn poll(&mut self) {
        let Some(job) = self.active.as_ref() else {
            return;
        };
        if !job.submitted || job.deadline.expired() {
            self.fail(AccelError::Timeout);
            return;
        }
        match self.session.receive() {
            Ok(None) => {}
            Ok(Some((wire::JOB_CHANNEL, message)))
                if message.kind == wire::JOB_DONE && message.job == job.hardware_id =>
            {
                // Firmware says the job is terminal. Withdraw the device
                // translations before the backing memory can be reclaimed.
                if self.session.set_job_table(None).await.is_err() {
                    self.fail(AccelError::HardwareError);
                    return;
                }
                if let Some(job) = self.active.take() {
                    for mapping in &job.mappings {
                        mapping.collect();
                    }
                    let result = if message.result == 0 && message.job_status == 0 {
                        Ok(())
                    } else {
                        Err(AccelError::HardwareError)
                    };
                    self.completion = Some((job.id, result));
                }
            }
            _ => self.fail(AccelError::HardwareError),
        }
    }
}

impl Drop for Queue {
    fn drop(&mut self) {
        if let (false, Some(active)) = (self.session.stop(), self.active.take()) {
            core::mem::forget(active);
        }
    }
}

pub(super) struct Accelerator {
    id: u32,
    tiles: u32,
    queue: Arc<Mutex<Queue>>,
}

impl Accelerator {
    pub fn new(session: Session, id: u32, tiles: u32) -> Self {
        Self {
            id,
            tiles,
            queue: Arc::new(Mutex::new(Queue {
                session,
                next: 1,
                active: None,
                completion: None,
                stopped: false,
            })),
        }
    }

    pub async fn withdraw(&self) {
        let mut queue = self.queue.lock().await;
        queue.fail(AccelError::HardwareError);
    }
}

#[async_trait]
impl AccelDeviceTrait for Accelerator {
    fn get_info(&self) -> AccelInfo {
        AccelInfo {
            id: device::AccelId(self.id),
            kind: device::AccelKind::Npu,
            memory_size: 0,
            compute_units: self.tiles,
            features: device::AccelFeatures::ASYNC_QUEUE,
        }
    }

    async fn submit(&self, job: ComputeJob) -> Result<JobId, AccelError> {
        let mut queue = self.queue.lock().await;
        if queue.stopped || *super::STOPPED.lock() {
            return Err(AccelError::HardwareError);
        }
        if queue.active.is_some() || queue.completion.is_some() {
            return Err(AccelError::Busy);
        }
        let id = queue.next;
        queue.next = id.checked_add(1).ok_or(AccelError::Busy)?;
        match Pending::prepare(&queue.session, id, job) {
            Ok(job) => queue.active = Some(job),
            Err(AccelError::Timeout) => {
                queue.fail(AccelError::Timeout);
                return Err(AccelError::Timeout);
            }
            Err(error) => return Err(error),
        }
        // Completion and timeout handling continue if the submitter or a
        // waiter is cancelled. This worker owns a reference until the job
        // reaches a terminal state.
        let service = self.queue.clone();
        narf_scheduler::spawn(async move {
            loop {
                {
                    let mut queue = service.lock().await;
                    if queue.stopped || queue.active.as_ref().is_none_or(|job| job.id != id) {
                        break;
                    }
                    queue.poll().await;
                }
                narf_time::msleep(1).await;
            }
        });
        // Store the pins before publishing the table. If the submitting
        // future is cancelled, the queue still owns every DMA allocation.
        let Queue {
            session, active, ..
        } = &mut *queue;
        let pending = active.as_mut().ok_or(AccelError::HardwareError)?;
        let posted = async {
            session.set_job_table(Some(&pending.table)).await?;
            session.enqueue(COMMAND_ADDRESS, pending.hardware_id)
        }
        .await;
        if let Err(fault) = posted {
            let error = device_error(fault);
            queue.fail(error);
            return Err(error);
        }
        pending.submitted = true;
        Ok(JobId(id))
    }

    async fn wait(&self, id: JobId) -> Result<(), AccelError> {
        loop {
            {
                let mut queue = self.queue.lock().await;
                if queue
                    .completion
                    .as_ref()
                    .is_some_and(|(job, _)| *job == id.0)
                {
                    return queue.completion.take().ok_or(AccelError::InvalidArgs)?.1;
                }
                if queue.stopped {
                    return Err(AccelError::HardwareError);
                }
                if queue.active.as_ref().is_none_or(|job| job.id != id.0) {
                    return Err(AccelError::InvalidArgs);
                }
            }
            narf_time::msleep(1).await;
        }
    }

    async fn abort(&self, id: JobId) -> Result<(), AccelError> {
        let mut queue = self.queue.lock().await;
        if queue.active.as_ref().is_none_or(|job| job.id != id.0) {
            return Err(AccelError::InvalidArgs);
        }
        queue.fail(AccelError::HardwareError);
        queue.session.registers.reset().await.map_err(device_error)
    }
}

fn device_error(fault: Fault) -> AccelError {
    match fault {
        Fault::Dma => AccelError::OutOfMemory,
        Fault::Timeout(..) => AccelError::Timeout,
        _ => AccelError::HardwareError,
    }
}
