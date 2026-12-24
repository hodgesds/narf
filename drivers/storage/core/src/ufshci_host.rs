// SPDX-License-Identifier: GPL-2.0-or-later
// SPDX-FileCopyrightText: NARF contributors
// Linux kernel credits: see LICENSES.md.

//! UFSHCI host-controller core (issue #938).
//!
//! UPIU codecs, the doorbell allocator and the LUN publish
//! decision landed earlier; this module is the host state
//! machine that composes them: capability-gated bring-up
//! sequencing, transfer/task-management slot lifecycles, the
//! interrupt completion walk, and the LUN publication plan.
//! Register offsets and bit meanings follow the UFSHCI
//! specification as Linux `drivers/scsi/ufs/ufshcd.c` programs
//! them; the live probe owns MMIO and DMA, this module owns
//! the order of operations and refuses out-of-order steps
//! instead of letting the controller wedge silently.

/// Host controller capability limits (UFSHCI CAP register):
/// transfer-request slots and task-management slots are
/// zero-based counts in the register.
#[derive(Copy, Clone, Debug, PartialEq, Eq)]
pub struct HostCaps {
    /// UTRL slots (CAP.NUTRS + 1), at most 32.
    pub utrl_slots: u32,
    /// UTMRL slots (CAP.NUTMRS + 1), at most 8.
    pub utmrl_slots: u32,
    /// 64-bit addressing supported (CAP.64AS).
    pub addr64: bool,
    /// Auto-hibernate supported (CAP.AUTOH8).
    pub auto_hibernate: bool,
}

impl HostCaps {
    /// Decode the CAP register fields this core consumes.
    /// NUTRS is bits 4:0, NUTMRS bits 20:16, 64AS bit 24,
    /// AUTOH8 bit 25 (UFSHCI 5.2.2).
    pub fn from_cap_register(cap: u32) -> Option<Self> {
        let utrl_slots = (cap & 0x1f) + 1;
        let utmrl_slots = ((cap >> 16) & 0x1f) + 1;
        if utrl_slots > 32 || utmrl_slots > 8 {
            return None;
        }
        Some(Self {
            utrl_slots,
            utmrl_slots,
            addr64: cap & (1 << 24) != 0,
            auto_hibernate: cap & (1 << 25) != 0,
        })
    }
}

/// Bring-up steps in the only legal order (UFSHCI 6.2 /
/// Linux `ufshcd_host_reset_and_restore` + link startup):
/// enable the host, wait for device-present, run the UIC
/// link startup, clear pending interrupts, program the
/// transfer and task-management list base addresses, then
/// enable the lists and interrupts. Skipping the interrupt
/// clear leaves stale completions that retire slots nobody
/// submitted.
#[derive(Copy, Clone, Debug, PartialEq, Eq)]
pub enum BringupStep {
    EnableHost,
    WaitDevicePresent,
    LinkStartup,
    ClearInterrupts,
    ProgramListBases,
    EnableLists,
    EnableInterrupts,
    Ready,
}

impl BringupStep {
    pub fn next(self) -> Option<Self> {
        match self {
            Self::EnableHost => Some(Self::WaitDevicePresent),
            Self::WaitDevicePresent => Some(Self::LinkStartup),
            Self::LinkStartup => Some(Self::ClearInterrupts),
            Self::ClearInterrupts => Some(Self::ProgramListBases),
            Self::ProgramListBases => Some(Self::EnableLists),
            Self::EnableLists => Some(Self::EnableInterrupts),
            Self::EnableInterrupts => Some(Self::Ready),
            Self::Ready => None,
        }
    }
}

/// Why a host operation was refused.
#[derive(Copy, Clone, Debug, PartialEq, Eq)]
pub enum HostError {
    /// Operation attempted before bring-up reached Ready.
    NotReady,
    /// All transfer slots are outstanding.
    NoFreeSlot,
    /// Completion reported for a slot that was not
    /// outstanding: stale interrupt or controller bug; the
    /// caller must not retire anything for it.
    SpuriousCompletion,
    /// List base address alignment the controller requires
    /// (UTRLBA/UTMRLBA are 1 KiB aligned) was violated.
    MisalignedListBase,
    /// 64-bit list base on a controller without 64AS.
    AddressTooWide,
}

/// Validate a transfer/task-management list base address
/// against the capabilities before it is programmed.
pub fn validate_list_base(caps: HostCaps, base: u64) -> Result<(), HostError> {
    if base & 0x3ff != 0 {
        return Err(HostError::MisalignedListBase);
    }
    if base > u64::from(u32::MAX) && !caps.addr64 {
        return Err(HostError::AddressTooWide);
    }
    Ok(())
}

/// Slot lifecycle for one request list (UTRL or UTMRL).
#[derive(Clone, Debug)]
pub struct SlotList {
    slot_count: u32,
    outstanding: u32,
}

impl SlotList {
    pub fn new(slot_count: u32) -> Option<Self> {
        if slot_count == 0 || slot_count > 32 {
            return None;
        }
        Some(Self {
            slot_count,
            outstanding: 0,
        })
    }

    pub fn outstanding_count(&self) -> u32 {
        self.outstanding.count_ones()
    }

    pub fn is_outstanding(&self, slot: u32) -> bool {
        slot < self.slot_count && self.outstanding & (1u32 << slot) != 0
    }

    /// Allocate the lowest free slot. The caller fills the
    /// descriptor, then rings the doorbell bit for exactly
    /// this slot; allocation and doorbell are separate so a
    /// descriptor is never visible half-written.
    pub fn allocate(&mut self) -> Result<u32, HostError> {
        for slot in 0..self.slot_count {
            if self.outstanding & (1u32 << slot) == 0 {
                self.outstanding |= 1u32 << slot;
                return Ok(slot);
            }
        }
        Err(HostError::NoFreeSlot)
    }

    /// The doorbell word to write for a set of freshly filled
    /// slots: exactly their bits, nothing else. Writing bits
    /// for slots that are not outstanding would submit
    /// whatever stale descriptor sits there.
    pub fn doorbell_word(&self, slots: &[u32]) -> Result<u32, HostError> {
        let mut word = 0u32;
        for &slot in slots {
            if !self.is_outstanding(slot) {
                return Err(HostError::SpuriousCompletion);
            }
            word |= 1u32 << slot;
        }
        Ok(word)
    }

    /// Retire slots from a completion doorbell readback: the
    /// controller clears bits for finished requests, so the
    /// completed set is outstanding-minus-readback. Bits the
    /// controller set that were never outstanding are a
    /// spurious-completion error, reported before any slot
    /// is retired so state stays consistent.
    pub fn retire_completed(&mut self, doorbell_readback: u32) -> Result<u32, HostError> {
        let valid_mask = if self.slot_count == 32 {
            u32::MAX
        } else {
            (1u32 << self.slot_count) - 1
        };
        if doorbell_readback & !self.outstanding & valid_mask != 0 {
            return Err(HostError::SpuriousCompletion);
        }
        let completed = self.outstanding & !doorbell_readback;
        self.outstanding &= doorbell_readback;
        Ok(completed)
    }

    /// Abort one slot (task-management abort path): the slot
    /// is freed only after the abort completes, which the
    /// caller signals by calling this; freeing earlier would
    /// let a new descriptor overwrite one the device may
    /// still DMA into.
    pub fn release(&mut self, slot: u32) -> Result<(), HostError> {
        if !self.is_outstanding(slot) {
            return Err(HostError::SpuriousCompletion);
        }
        self.outstanding &= !(1u32 << slot);
        Ok(())
    }
}

/// Interrupt status classification (UFSHCI IS register):
/// which service routines a status snapshot requires, in
/// priority order. Fatal errors outrank completions because
/// completions read from a fatally-errored controller cannot
/// be trusted.
#[derive(Copy, Clone, Debug, Default, PartialEq, Eq)]
pub struct InterruptActions {
    pub fatal_error: bool,
    pub transfer_complete: bool,
    pub task_mgmt_complete: bool,
    pub uic_command_complete: bool,
    pub device_present_change: bool,
}

/// IS bit positions (UFSHCI 5.2.5).
pub mod is_bits {
    pub const UTP_TRANSFER_REQ_COMPL: u32 = 1 << 0;
    pub const UTP_TASK_MGMT_REQ_COMPL: u32 = 1 << 1;
    pub const UIC_COMMAND_COMPL: u32 = 1 << 2;
    pub const DEVICE_FATAL_ERROR: u32 = 1 << 16;
    pub const HOST_CONTROLLER_FATAL_ERROR: u32 = 1 << 17;
    pub const SYSTEM_BUS_FATAL_ERROR: u32 = 1 << 18;
    pub const DEVICE_PRESENT: u32 = 1 << 19;
}

pub fn classify_interrupts(status: u32) -> InterruptActions {
    InterruptActions {
        fatal_error: status
            & (is_bits::DEVICE_FATAL_ERROR
                | is_bits::HOST_CONTROLLER_FATAL_ERROR
                | is_bits::SYSTEM_BUS_FATAL_ERROR)
            != 0,
        transfer_complete: status & is_bits::UTP_TRANSFER_REQ_COMPL != 0,
        task_mgmt_complete: status & is_bits::UTP_TASK_MGMT_REQ_COMPL != 0,
        uic_command_complete: status & is_bits::UIC_COMMAND_COMPL != 0,
        device_present_change: status & is_bits::DEVICE_PRESENT != 0,
    }
}

/// The host core: bring-up state plus both request lists.
#[derive(Clone, Debug)]
pub struct UfshciHost {
    caps: HostCaps,
    step: BringupStep,
    pub transfers: SlotList,
    pub task_mgmt: SlotList,
}

impl UfshciHost {
    pub fn new(caps: HostCaps) -> Option<Self> {
        Some(Self {
            caps,
            step: BringupStep::EnableHost,
            transfers: SlotList::new(caps.utrl_slots)?,
            task_mgmt: SlotList::new(caps.utmrl_slots)?,
        })
    }

    pub fn caps(&self) -> HostCaps {
        self.caps
    }

    pub fn step(&self) -> BringupStep {
        self.step
    }

    pub fn is_ready(&self) -> bool {
        self.step == BringupStep::Ready
    }

    /// Advance bring-up by one step. List bases are validated
    /// at the ProgramListBases transition, the last moment
    /// the caller can still fix them.
    pub fn advance(&mut self, list_bases: Option<(u64, u64)>) -> Result<BringupStep, HostError> {
        if self.step == BringupStep::ProgramListBases {
            let (utrl, utmrl) = list_bases.ok_or(HostError::MisalignedListBase)?;
            validate_list_base(self.caps, utrl)?;
            validate_list_base(self.caps, utmrl)?;
        }
        self.step = self.step.next().ok_or(HostError::NotReady)?;
        Ok(self.step)
    }

    /// Allocate a transfer slot; refused before Ready so no
    /// descriptor is ever rung into a disabled list.
    pub fn allocate_transfer(&mut self) -> Result<u32, HostError> {
        if !self.is_ready() {
            return Err(HostError::NotReady);
        }
        self.transfers.allocate()
    }

    /// A fatal error returns the host to the start of
    /// bring-up and drops every outstanding slot; the count
    /// is returned so the caller fails exactly those
    /// requests upward instead of leaking them.
    pub fn on_fatal_error(&mut self) -> u32 {
        let dropped = self.transfers.outstanding_count() + self.task_mgmt.outstanding_count();
        self.transfers = SlotList::new(self.caps.utrl_slots).expect("caps validated");
        self.task_mgmt = SlotList::new(self.caps.utmrl_slots).expect("caps validated");
        self.step = BringupStep::EnableHost;
        dropped
    }
}

/// LUN publication plan: which enumerated LUNs become block
/// devices, in enumeration order. Well-known LUNs (boot,
/// RPMB, device) are never published for partition scan —
/// the same rule `ufs_lun::publish_decision` encodes per
/// LUN, applied here to the whole enumeration so the probe
/// publishes exactly this set.
pub fn publication_plan(luns: &[u8], out: &mut [u8]) -> usize {
    let mut count = 0;
    for &lun in luns {
        if matches!(lun, 0xb0 | 0xb1 | 0xc4 | 0xd2) {
            continue;
        }
        if count < out.len() {
            out[count] = lun;
            count += 1;
        }
    }
    count
}

#[cfg(test)]
mod tests {
    use super::*;

    fn caps() -> HostCaps {
        // 32 UTRL slots, 8 UTMRL slots, 64AS set.
        HostCaps::from_cap_register(31 | (7 << 16) | (1 << 24)).unwrap()
    }

    #[test]
    fn cap_decode_and_list_base_validation() {
        let caps = caps();
        assert_eq!(caps.utrl_slots, 32);
        assert_eq!(caps.utmrl_slots, 8);
        assert!(caps.addr64);
        assert!(validate_list_base(caps, 0x1_0000_0000).is_ok());
        assert_eq!(
            validate_list_base(caps, 0x1004),
            Err(HostError::MisalignedListBase)
        );
        let narrow = HostCaps {
            addr64: false,
            ..caps
        };
        assert_eq!(
            validate_list_base(narrow, 0x1_0000_0000),
            Err(HostError::AddressTooWide)
        );
    }

    #[test]
    fn bringup_order_and_ready_gate() {
        let mut host = UfshciHost::new(caps()).unwrap();
        assert_eq!(host.allocate_transfer(), Err(HostError::NotReady));
        while host.step() != BringupStep::ProgramListBases {
            host.advance(None).unwrap();
        }
        assert_eq!(
            host.advance(Some((0x1004, 0x2000))),
            Err(HostError::MisalignedListBase)
        );
        host.advance(Some((0x1000, 0x2000))).unwrap();
        while !host.is_ready() {
            host.advance(None).unwrap();
        }
        assert_eq!(host.allocate_transfer(), Ok(0));
        assert_eq!(host.on_fatal_error(), 1);
        assert_eq!(host.step(), BringupStep::EnableHost);
    }

    #[test]
    fn slot_lifecycle_and_completion_walk() {
        let mut list = SlotList::new(4).unwrap();
        let a = list.allocate().unwrap();
        let b = list.allocate().unwrap();
        let c = list.allocate().unwrap();
        assert_eq!(list.doorbell_word(&[a, b, c]), Ok(0b0111));
        assert_eq!(list.doorbell_word(&[3]), Err(HostError::SpuriousCompletion));
        // Controller cleared a and c; b still running.
        let completed = list.retire_completed(0b0010).unwrap();
        assert_eq!(completed, 0b0101);
        assert_eq!(list.outstanding_count(), 1);
        // A bit nobody submitted is spurious and retires
        // nothing.
        assert_eq!(
            list.retire_completed(0b1010),
            Err(HostError::SpuriousCompletion)
        );
        assert_eq!(list.outstanding_count(), 1);
        list.release(b).unwrap();
        assert_eq!(list.outstanding_count(), 0);
    }

    #[test]
    fn interrupt_classification_and_publication() {
        let actions = classify_interrupts(
            is_bits::UTP_TRANSFER_REQ_COMPL | is_bits::HOST_CONTROLLER_FATAL_ERROR,
        );
        assert!(actions.fatal_error);
        assert!(actions.transfer_complete);
        assert!(!actions.task_mgmt_complete);

        let mut out = [0u8; 8];
        let count = publication_plan(&[0, 1, 0xb0, 0xc4, 2, 0xd2], &mut out);
        assert_eq!(&out[..count], &[0, 1, 2]);
    }
}
