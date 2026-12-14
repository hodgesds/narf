// SPDX-License-Identifier: GPL-2.0-or-later
// SPDX-FileCopyrightText: NARF contributors
// NARF Intel NPU job layout from accel/src/intel_npu/jobs.rs at 77701e78e.
// Related Linux source: drivers/accel/ivpu/ivpu_job.c (v7.4-rc6).
// Linux kernel credits: see LICENSES.md.

//! Accelerator job records shared by the kernel and loadable drivers.

/// NPU virtual address of the compiled command buffer.
pub const COMMAND_ADDRESS: u64 = 0x1_0000_0000;
/// Buffer aperture, including an unmapped guard after a coherent buffer.
pub const BUFFER_STRIDE: u64 = 0x0080_0000;
pub const INPUT_BASE: u64 = 0x1_1000_0000;
pub const OUTPUT_BASE: u64 = 0x1_2000_0000;
pub const MAX_INPUTS: usize = 16;
pub const MAX_OUTPUTS: usize = 16;

pub const SUBMIT: u32 = 1;
pub const POLL: u32 = 2;
pub const ABORT: u32 = 3;

/// The kernel holds each job buffer until the driver returns a terminal
/// status. Addresses are IOVAs in this PCI requester's host IOMMU domain.
#[derive(Clone, Copy, Debug, Default)]
pub struct DmaSpan {
    pub iova: u64,
    pub bytes: u64,
}

#[derive(Clone, Copy, Debug, Default)]
pub struct JobBuffers {
    pub graph: DmaSpan,
    pub inputs: [DmaSpan; MAX_INPUTS],
    pub outputs: [DmaSpan; MAX_OUTPUTS],
    pub input_count: u32,
    pub output_count: u32,
}

pub const VERSION: u32 = 1;
pub const JOB_BYTES: usize = 8 + 16 * (1 + MAX_INPUTS + MAX_OUTPUTS);

impl JobBuffers {
    pub fn encode(&self) -> [u8; JOB_BYTES] {
        let mut bytes = [0; JOB_BYTES];
        bytes[..4].copy_from_slice(&self.input_count.to_le_bytes());
        bytes[4..8].copy_from_slice(&self.output_count.to_le_bytes());
        let spans = core::iter::once(&self.graph)
            .chain(&self.inputs)
            .chain(&self.outputs);
        for (slot, span) in bytes[8..].chunks_exact_mut(16).zip(spans) {
            slot[..8].copy_from_slice(&span.iova.to_le_bytes());
            slot[8..].copy_from_slice(&span.bytes.to_le_bytes());
        }
        bytes
    }

    pub fn decode(bytes: &[u8; JOB_BYTES]) -> Self {
        let mut job = Self {
            input_count: u32::from_le_bytes(bytes[..4].try_into().expect("count")),
            output_count: u32::from_le_bytes(bytes[4..8].try_into().expect("count")),
            ..Self::default()
        };
        let spans = core::iter::once(&mut job.graph)
            .chain(&mut job.inputs)
            .chain(&mut job.outputs);
        for (slot, span) in bytes[8..].chunks_exact(16).zip(spans) {
            span.iova = u64::from_le_bytes(slot[..8].try_into().expect("address"));
            span.bytes = u64::from_le_bytes(slot[8..].try_into().expect("length"));
        }
        job
    }
}

/// SUBMIT borrows a versioned little-endian wire record; POLL and ABORT take no payload.
pub type JobCallback = extern "C" fn(u64, u32, u64, *const u8, usize) -> i32;
