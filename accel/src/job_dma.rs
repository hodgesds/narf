// SPDX-License-Identifier: GPL-2.0-only
// SPDX-FileCopyrightText: NARF contributors
// Extracted from NARF accel/src/intel_npu/jobs.rs (77701e78e).
// Related Linux source: drivers/accel/ivpu/{ivpu_job.c,ivpu_gem.c} (v7.4-rc6).
// Linux kernel credits: see LICENSES.md.

//! Kernel-owned capability validation and DMA backing for compute jobs.

use alloc::{sync::Arc, vec::Vec};
use narf_capabilities::{Cap, CapError, CapOp, Rights};
use narf_io::{
    iommu::{self, Bdf, IommuDomain, IommuPerms},
    DmaBuffer, DmaDirection, IoError,
};

use crate::{
    module_abi::{DmaSpan, JobBuffers, BUFFER_STRIDE, MAX_INPUTS, MAX_OUTPUTS},
    AccelError, ComputeJob,
};

const PAGE: usize = 4096;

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
        domain: &Arc<IommuDomain>,
        buffer: Arc<DmaBuffer>,
        output: bool,
    ) -> Result<Self, AccelError> {
        let bytes = buffer.len().div_ceil(PAGE) * PAGE;
        if bytes == 0 || bytes as u64 > BUFFER_STRIDE {
            return Err(AccelError::InvalidArgs);
        }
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
        Ok(Self {
            buffer: Some(buffer),
            domain: Arc::clone(domain),
            iova,
            bytes,
            direction,
        })
    }

    fn span(&self) -> DmaSpan {
        DmaSpan {
            iova: self.iova,
            bytes: self.bytes as u64,
        }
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

/// Keep all buffers reachable by a submitted job pinned until its private
/// MMU translations are invalidated, or the requester is blocked.
pub struct JobDma {
    pub spans: JobBuffers,
    mappings: Vec<Mapping>,
}

impl JobDma {
    pub fn prepare(bdf: Bdf, job: ComputeJob) -> Result<Self, AccelError> {
        if job.inputs.len() > MAX_INPUTS || job.outputs.len() > MAX_OUTPUTS {
            return Err(AccelError::InvalidArgs);
        }
        let domain = iommu::default_domain(bdf).map_err(|_| AccelError::Denied)?;
        let mut mappings = Vec::new();
        mappings
            .try_reserve_exact(job.inputs.len() + job.outputs.len() + 1)
            .map_err(|_| AccelError::OutOfMemory)?;
        let mut spans = JobBuffers {
            input_count: job.inputs.len() as u32,
            output_count: job.outputs.len() as u32,
            ..JobBuffers::default()
        };
        let graph = job
            .graph_blob
            .invoke(ResolveBuffer)
            .map_err(|_| AccelError::Denied)?;
        let mapping = Mapping::attach(&domain, graph, false)?;
        spans.graph = mapping.span();
        mappings.push(mapping);
        for (slot, cap) in spans.inputs.iter_mut().zip(job.inputs) {
            let buffer = cap.invoke(ResolveBuffer).map_err(|_| AccelError::Denied)?;
            let mapping = Mapping::attach(&domain, buffer, false)?;
            *slot = mapping.span();
            mappings.push(mapping);
        }
        for (slot, cap) in spans.outputs.iter_mut().zip(job.outputs) {
            let buffer = cap.invoke(ResolveBuffer).map_err(|_| AccelError::Denied)?;
            let mapping = Mapping::attach(&domain, buffer, true)?;
            *slot = mapping.span();
            mappings.push(mapping);
        }
        Ok(Self { spans, mappings })
    }

    pub fn collect(&self) {
        for mapping in &self.mappings {
            mapping.collect();
        }
    }
}
