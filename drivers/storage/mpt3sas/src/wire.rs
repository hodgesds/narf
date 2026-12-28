// SPDX-License-Identifier: GPL-2.0-or-later
// SPDX-FileCopyrightText: NARF contributors
// Linux kernel credits: see LICENSES.md.

//! Grounded MPI2 admission shapes for the mpt3sas datapath
//! programme (#3955), slice 1.
//!
//! Sources, named in-tree (`mpt3sas.rs` references
//! `linux/drivers/scsi/mpt3sas/`): Linux
//! `drivers/scsi/mpt3sas/mpi/mpi2_ioc.h` (IOCFacts/IOCInit
//! messages) and `mpi/mpi2.h` (System Interface Register Set).
//! The doorbell/IOC-state register layout and the diagnostic
//! unlock sequence are deliberately NOT encoded here: the
//! previous probe issued them and dropped the HBA while
//! reporting bound, and that reset-and-drop path stays deleted
//! until a transport slice owns bring-up end to end. Probe still
//! declines without touching hardware; nothing is invented.
//!
//! What this slice pins is the bring-up admission contract the
//! transport must satisfy, in the order Linux
//! `mpt3sas_base_attach` performs it: IOCFacts first (queue
//! depths and reply frame size come from firmware, never
//! assumed), then IOCInit naming host-owned reply queues, then
//! SCSI IO requests bounded by the negotiated depths.

/// Facts a transport must obtain from IOCFacts before allocating
/// queues. Field meanings are mpi2_ioc.h's IOCFacts reply:
/// maximum chain depth, reply frame size in dwords, and the
/// reply-descriptor-post / reply-free queue depth maxima.
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub struct IocFacts {
    pub max_chain_depth: u8,
    pub reply_frame_size_dwords: u16,
    pub max_reply_descriptor_post_queue_depth: u16,
    pub max_reply_free_queue_depth: u16,
    pub max_targets: u16,
}

/// Smallest reply frame a fixed reply can occupy: 64 bytes =
/// 16 dwords (the bound Linux validates IOCFacts against).
pub const MIN_REPLY_FRAME_DWORDS: u16 = 16;

impl IocFacts {
    /// Whether these facts admit queue allocation at all: a reply
    /// frame that cannot hold a fixed reply, or zero queue depth,
    /// is firmware nonsense the transport must refuse, not size
    /// queues from.
    pub const fn admits_queues(&self) -> bool {
        self.reply_frame_size_dwords >= MIN_REPLY_FRAME_DWORDS
            && self.max_reply_descriptor_post_queue_depth > 0
            && self.max_reply_free_queue_depth > 0
            && self.max_targets > 0
    }

    /// Reply frame size in bytes.
    pub const fn reply_frame_bytes(&self) -> u32 {
        self.reply_frame_size_dwords as u32 * 4
    }
}

/// Queue depths a transport proposes in IOCInit; each must be
/// non-zero and within the IOCFacts maxima (firmware rejects
/// deeper queues, Linux clamps to the facts).
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub struct QueuePlan {
    pub reply_descriptor_post_depth: u16,
    pub reply_free_depth: u16,
    pub request_depth: u16,
}

impl QueuePlan {
    pub const fn admitted_by(&self, facts: &IocFacts) -> bool {
        facts.admits_queues()
            && self.reply_descriptor_post_depth > 0
            && self.reply_descriptor_post_depth <= facts.max_reply_descriptor_post_queue_depth
            && self.reply_free_depth > 0
            && self.reply_free_depth <= facts.max_reply_free_queue_depth
            && self.request_depth > 0
            && self.request_depth <= self.reply_descriptor_post_depth
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    fn facts() -> IocFacts {
        IocFacts {
            max_chain_depth: 16,
            reply_frame_size_dwords: 32,
            max_reply_descriptor_post_queue_depth: 1024,
            max_reply_free_queue_depth: 1024,
            max_targets: 256,
        }
    }

    #[test]
    fn facts_gate_queue_allocation() {
        assert!(facts().admits_queues());
        assert_eq!(facts().reply_frame_bytes(), 128);
        let small = IocFacts {
            reply_frame_size_dwords: 8,
            ..facts()
        };
        assert!(!small.admits_queues());
    }

    #[test]
    fn queue_plan_bounded_by_facts() {
        let plan = QueuePlan {
            reply_descriptor_post_depth: 512,
            reply_free_depth: 512,
            request_depth: 256,
        };
        assert!(plan.admitted_by(&facts()));
        let deep = QueuePlan {
            reply_free_depth: 2048,
            ..plan
        };
        assert!(!deep.admitted_by(&facts()));
        let over = QueuePlan {
            request_depth: 1024,
            ..plan
        };
        assert!(!over.admitted_by(&facts()));
    }
}
