// SPDX-License-Identifier: GPL-2.0-or-later
// SPDX-FileCopyrightText: NARF contributors
// Linux kernel credits: see LICENSES.md.

//! Transfer-descriptor queue model for GS201 UFS (#5687 round 3).
//!
//! The generic UFSHCI codecs live in `narf-drivers-storage-core`
//! (`ufs::Utrd`/`PrdtEntry`, `ufshci_driver` UCD layout); this
//! module is the panther policy shell around them. A submission
//! is built only when *all* of these hold, in this order:
//!
//! 1. **Translation attached** (#5680): `SysMmu::BootloaderOpen`
//!    authorises no DMA in either direction — not even reads.
//!    There is no pool/identity constructor to fall back to.
//! 2. **Partition policy** (`policy::authorize`): write-class ops
//!    only inside the designated rootfs; the default state (no
//!    designation) makes every write-class submission refuse.
//! 3. **Descriptor consistency**: PRDT byte total equals the LBA
//!    count times the block size for data ops, no PRDT for
//!    no-data ops, segments non-empty, non-overlapping, within
//!    the UCD PRDT capacity, IOVAs non-zero and non-wrapping.
//!    Segment addresses are IOVAs in the attached domain, never
//!    raw physical addresses handed in by a caller.
//! 4. **Crypto boundary**: the UTRD passes through
//!    `crypto_boundary::sanitize_utrd`, so the crypto bit/CCI
//!    exist only under an opaque grant.
//!
//! Slots are bounded by the controller's advertised transfer-slot
//! count (CAP NUTRS+1, 1..=32): a full queue refuses with
//! backpressure, never overwrites an in-flight descriptor.
//! Completion validates the read-back descriptor: the device may
//! write the OCS byte and nothing else — any other field changed
//! quarantines the slot (it is not freed for reuse) until an
//! explicit operator reset, because a device rewriting descriptor
//! fields is exactly the DMA-integrity failure #5680 exists to
//! contain. A timed-out transfer quarantines the same way
//! ([`Queue::timeout`]): the device may still own the descriptor
//! and its buffers, so the slot cannot complete late or be reused
//! until the operator reset that follows a controller reset /
//! confirmed quiescence. Timeout is not cancellation and frees
//! nothing.
//!
//! Silicon is unrun; this is the host/fixture model the datapath
//! will drive. Doorbell masks are returned, never rung here.

use alloc::vec::Vec;

use narf_drivers_storage_core::ufs::{CommandType, DataDir, OcsStatus, PrdtEntry, Utrd};
use narf_drivers_storage_core::ufshci_driver::{
    MAX_PRDT_ENTRIES, UCD_PRDT_OFFSET, UCD_RESPONSE_LEN, UCD_RESPONSE_OFFSET,
};

use crate::crypto_boundary::{sanitize_utrd, CryptoGrant};
use crate::glue::SysMmu;
use crate::policy::{authorize, Access, Denied, Op};

/// One transfer to submit. `segments` are (IOVA, byte count)
/// pairs in the attached SysMMU domain.
#[derive(Clone, Debug, PartialEq, Eq)]
pub struct Request {
    pub op: Op,
    pub access: Access,
    pub offset_lba: u64,
    pub count_lbas: u64,
    pub partition_lbas: u64,
    /// IOVA of the command descriptor (UCD) for this slot.
    pub ucd_iova: u64,
    pub segments: Vec<(u64, u32)>,
}

/// Why a submission or completion was refused.
#[derive(Copy, Clone, Debug, PartialEq, Eq)]
pub enum QueueError {
    /// No translation attached (#5680): no DMA, either direction.
    NoTranslation,
    /// Partition policy refused the operation.
    Policy(Denied),
    /// Descriptor/PRDT shape is inconsistent (see module docs).
    BadDescriptor,
    /// Every advertised slot is in flight or quarantined.
    QueueFull,
    /// Completion for a slot that is not in flight (including
    /// double completion).
    NotInFlight,
    /// Read-back descriptor differs from the submitted one beyond
    /// the OCS byte; the slot is now quarantined.
    DescriptorTampered,
    /// Completion arrived for a slot already quarantined by
    /// timeout. Refused, and the slot stays quarantined: the
    /// late read-back proves nothing about whether the device
    /// has stopped touching the descriptor/buffers.
    LateCompletion,
    /// Queue construction parameters are invalid.
    BadQueueShape,
}

/// A built submission: ring `doorbell_mask` after publishing
/// `utrd` and the PRDT into the slot's descriptor area.
#[derive(Copy, Clone, Debug, PartialEq, Eq)]
pub struct Submission {
    pub slot: u8,
    pub doorbell_mask: u32,
    pub utrd: Utrd,
}

/// Completion outcome for one slot.
#[derive(Copy, Clone, Debug, PartialEq, Eq)]
pub enum Completion {
    Success,
    /// Device/controller reported a non-success OCS.
    Failed(OcsStatus),
}

/// Why a slot is quarantined. Both reasons recover only via
/// [`Queue::operator_reset_quarantine`]; they are kept distinct
/// so the operator (and a late completion) can tell a device
/// that rewrote its descriptor from one that merely never
/// answered.
#[derive(Copy, Clone, Debug, PartialEq, Eq)]
pub enum QuarantineReason {
    DescriptorTampered,
    Timeout,
}

#[derive(Copy, Clone, Debug, PartialEq, Eq)]
enum SlotState {
    Free,
    InFlight { utrd: Utrd, op: Op },
    Quarantined(QuarantineReason),
}

/// Bounded transfer queue over the advertised slot count.
#[derive(Clone, Debug, PartialEq, Eq)]
pub struct Queue {
    slots: Vec<SlotState>,
    block_size: u64,
}

impl Queue {
    /// `transfer_slots` is CAP's NUTRS+1 (1..=32); `block_size`
    /// is the logical block size (512 or 4096).
    pub fn new(transfer_slots: u8, block_size: u64) -> Result<Self, QueueError> {
        if transfer_slots == 0 || transfer_slots > 32 || !matches!(block_size, 512 | 4096) {
            return Err(QueueError::BadQueueShape);
        }
        Ok(Self {
            slots: alloc::vec![SlotState::Free; transfer_slots as usize],
            block_size,
        })
    }

    pub fn depth(&self) -> usize {
        self.slots.len()
    }

    pub fn in_flight(&self) -> usize {
        self.slots
            .iter()
            .filter(|s| matches!(s, SlotState::InFlight { .. }))
            .count()
    }

    pub fn quarantined(&self) -> usize {
        self.slots
            .iter()
            .filter(|s| matches!(s, SlotState::Quarantined(_)))
            .count()
    }

    /// Why `slot` is quarantined, if it is.
    pub fn quarantine_reason(&self, slot: u8) -> Option<QuarantineReason> {
        match self.slots.get(slot as usize) {
            Some(SlotState::Quarantined(reason)) => Some(*reason),
            _ => None,
        }
    }

    /// Build and occupy a slot for `request`. See module docs
    /// for the check order; a refused submission occupies no slot.
    pub fn submit(
        &mut self,
        sysmmu: SysMmu,
        request: &Request,
        grant: Option<CryptoGrant>,
    ) -> Result<Submission, QueueError> {
        if !sysmmu.dma_authorized() {
            return Err(QueueError::NoTranslation);
        }
        authorize(
            request.access,
            request.op,
            request.offset_lba,
            request.count_lbas,
            request.partition_lbas,
        )
        .map_err(QueueError::Policy)?;

        let data_dir = match request.op {
            Op::Read => DataDir::DeviceToHost,
            Op::Write => DataDir::HostToDevice,
            Op::Discard | Op::Flush => DataDir::NoData,
        };
        if request.ucd_iova == 0 || request.segments.len() > MAX_PRDT_ENTRIES {
            return Err(QueueError::BadDescriptor);
        }
        let mut total: u64 = 0;
        for (i, &(iova, bytes)) in request.segments.iter().enumerate() {
            if iova == 0 || bytes == 0 || iova.checked_add(u64::from(bytes)).is_none() {
                return Err(QueueError::BadDescriptor);
            }
            // Segments of one transfer must not overlap: an
            // overlap would let the device write one buffer
            // through two PRDT entries with different lifetimes.
            for &(other_iova, other_bytes) in &request.segments[..i] {
                if iova < other_iova + u64::from(other_bytes)
                    && other_iova < iova + u64::from(bytes)
                {
                    return Err(QueueError::BadDescriptor);
                }
            }
            total = total
                .checked_add(u64::from(bytes))
                .ok_or(QueueError::BadDescriptor)?;
        }
        let want = match data_dir {
            DataDir::NoData => 0,
            _ => request
                .count_lbas
                .checked_mul(self.block_size)
                .ok_or(QueueError::BadDescriptor)?,
        };
        if total != want || (data_dir != DataDir::NoData && request.segments.is_empty()) {
            return Err(QueueError::BadDescriptor);
        }

        let slot = self
            .slots
            .iter()
            .position(|s| matches!(s, SlotState::Free))
            .ok_or(QueueError::QueueFull)?;
        let utrd = sanitize_utrd(
            Utrd {
                command_type: CommandType::Scsi,
                data_dir,
                interrupt: true,
                crypto: false,
                cci: 0,
                ocs: OcsStatus::Invalid,
                ucd_phys: request.ucd_iova,
                response_offset_bytes: UCD_RESPONSE_OFFSET as u16,
                response_length_bytes: UCD_RESPONSE_LEN as u16,
                prdt_offset_bytes: UCD_PRDT_OFFSET as u16,
                prdt_entry_count: request.segments.len() as u16,
            },
            grant,
        );
        self.slots[slot] = SlotState::InFlight {
            utrd,
            op: request.op,
        };
        Ok(Submission {
            slot: slot as u8,
            doorbell_mask: 1u32 << slot,
            utrd,
        })
    }

    /// The PRDT entries for a request, in submission order. Pure
    /// projection of the validated segments; callers publish these
    /// into the UCD before ringing the doorbell.
    pub fn prdt(request: &Request) -> Vec<PrdtEntry> {
        request
            .segments
            .iter()
            .map(|&(data_addr, byte_count)| PrdtEntry {
                data_addr,
                byte_count,
            })
            .collect()
    }

    /// Complete `slot` from its read-back descriptor. Only the
    /// OCS byte may differ from what was submitted; anything else
    /// quarantines the slot and refuses. A quarantined or free
    /// slot cannot complete.
    pub fn complete(&mut self, slot: u8, readback: &Utrd) -> Result<Completion, QueueError> {
        let state = self
            .slots
            .get_mut(slot as usize)
            .ok_or(QueueError::NotInFlight)?;
        if matches!(state, SlotState::Quarantined(QuarantineReason::Timeout)) {
            return Err(QueueError::LateCompletion);
        }
        let SlotState::InFlight { utrd, .. } = *state else {
            return Err(QueueError::NotInFlight);
        };
        let mut expected = utrd;
        expected.ocs = readback.ocs;
        if expected != *readback {
            *state = SlotState::Quarantined(QuarantineReason::DescriptorTampered);
            return Err(QueueError::DescriptorTampered);
        }
        *state = SlotState::Free;
        Ok(match readback.ocs {
            OcsStatus::Success => Completion::Success,
            other => Completion::Failed(other),
        })
    }

    /// Time out the in-flight transfer on `slot`: quarantine it.
    ///
    /// The device may still DMA into the descriptor and buffers,
    /// so nothing is freed and the slot is not reusable; a late
    /// completion refuses with [`QueueError::LateCompletion`]
    /// and leaves the quarantine in place. Only
    /// [`Self::operator_reset_quarantine`] — after a controller
    /// reset / confirmed quiescence, which this model does not
    /// perform or claim — recovers the slot. Timing out a free,
    /// already-quarantined, or out-of-range slot refuses with
    /// [`QueueError::NotInFlight`] and changes nothing, so a
    /// double timeout cannot silently re-quarantine or free.
    pub fn timeout(&mut self, slot: u8) -> Result<(), QueueError> {
        let state = self
            .slots
            .get_mut(slot as usize)
            .ok_or(QueueError::NotInFlight)?;
        if !matches!(state, SlotState::InFlight { .. }) {
            return Err(QueueError::NotInFlight);
        }
        *state = SlotState::Quarantined(QuarantineReason::Timeout);
        Ok(())
    }

    /// Explicit operator reset: frees quarantined slots (and only
    /// quarantined ones — in-flight work is never silently
    /// dropped). The caller owns the controller reset /
    /// quiescence confirmation that must precede this; the model
    /// claims neither. Deliberately not called by any automatic
    /// path.
    pub fn operator_reset_quarantine(&mut self) {
        for slot in &mut self.slots {
            if matches!(slot, SlotState::Quarantined(_)) {
                *slot = SlotState::Free;
            }
        }
    }
}
