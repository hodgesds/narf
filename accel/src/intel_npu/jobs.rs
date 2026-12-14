// SPDX-License-Identifier: GPL-2.0-only
// Copyright (C) 2020-2026 Intel Corporation
// SPDX-FileCopyrightText: NARF contributors
// Linux v7.4-rc6 drivers/accel/ivpu/{ivpu_job.c,ivpu_jsm_msg.c,vpu_jsm_api.h}.
// NARF implementation written 2026-12-13 for accel/src/intel_npu.rs.
// Linux kernel credits: see LICENSES.md.

use alloc::{boxed::Box, sync::Arc};
use async_trait::async_trait;
use narf_lib::mutex::Mutex;
use narf_time::Deadline;

use crate::{device, job_dma::JobDma, AccelDeviceTrait, AccelError, AccelInfo, ComputeJob, JobId};

use super::{boot::Session, boot_mmio::Fault, boot_mmu::PageTable, boot_wire, COMMAND_ADDRESS};

struct Pending {
    id: u64,
    hardware_id: u32,
    submitted: bool,
    deadline: Deadline,
    table: PageTable,
    pins: JobDma,
}

impl Pending {
    fn prepare(session: &Session, id: u64, job: ComputeJob) -> Result<Self, AccelError> {
        let bdf = session.device.requester().ok_or(AccelError::Denied)?;
        let pins = JobDma::prepare(bdf, job)?;
        let mut table = PageTable::new(&session.dma).map_err(device_error)?;
        table
            .map_job(&session.dma, &pins.spans)
            .map_err(device_error)?;
        Ok(Self {
            id,
            hardware_id: boot_wire::hardware_job_id(id),
            submitted: false,
            deadline: Deadline::after_ms(5000),
            table,
            pins,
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
        match self.session.job_complete(job.hardware_id).await {
            Ok(None) => {}
            Ok(Some(success)) => {
                if let Some(job) = self.active.take() {
                    job.pins.collect();
                    let result = if success {
                        Ok(())
                    } else {
                        Err(AccelError::HardwareError)
                    };
                    self.completion = Some((job.id, result));
                }
            }
            Err(_) => self.fail(AccelError::HardwareError),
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
        if queue.stopped || queue.session.device.stopped() {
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
