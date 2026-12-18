// SPDX-License-Identifier: GPL-2.0-or-later
// SPDX-FileCopyrightText: NARF contributors
// Linux kernel credits: see LICENSES.md.

//! Kexec execute core: the decidable half of staging ownership,
//! AP parking, DMA/MSI quiesce, IOMMU teardown, firmware
//! carryover, and the purgatory point of no return (#4274,
//! remainders of #4008/#4158/#4268/#4269).
//!
//! The planners in [`crate::kexec`] decide *where* an image
//! stages and *in what order* execute runs. This module decides
//! the accounting the wiring must not invent at jump time:
//!
//! - staging pages are owned exactly once ([`StagingLedger`]):
//!   a hand-built plan whose staging ranges overlap each other,
//!   a destination, or the control block never becomes owned,
//!   and owned ranges are released exactly once, in reverse
//!   claim order, only while not executing;
//! - AP parking is accounted by APIC id ([`ApPark`]): the BSP
//!   (which need not be MADT CPU 0 after a kexec handoff) is
//!   logical 0, every other enabled CPU must ack exactly once,
//!   and a duplicate/unknown/BSP ack is a named error, not a
//!   silently satisfied wait;
//! - device quiesce is accounted per function
//!   ([`plan_device_park`], [`QuiesceAudit`]): inherited bus
//!   mastering, MSI, MSI-X and PME enable are parked with
//!   readback, and a bound GPU/wifi/NVMe-class driver that has
//!   not reset first is refused as adopt-by-accident rather
//!   than trusted with the source kernel's rings;
//! - inherited IOMMU translation ([`iommu_verdict`]) must be
//!   torn down before the jump when it names the source
//!   kernel's tables; identity-DMA honesty is derived from
//!   that state, never asserted over it (translated-by-default
//!   stays the #1286 call);
//! - firmware carryover ([`firmware_verdict`]) publishes only
//!   what the physical `SETUP_EFI` table array proved (DMI,
//!   TPM event log, ESRT/BGRT/memattr reservations), records
//!   the carried `secure_boot` byte without trusting it, gives
//!   PCRs a provenance instead of a fake reset, and keeps EFI
//!   runtime adoption / efivars refused by name;
//! - the execute sequence ([`ExecuteSequencer`]) is a state
//!   machine over [`ExecuteStep`]: failure before the staging
//!   copy aborts back to staged, failure at or after the copy
//!   is the point of no return and cannot abort, and the jump
//!   is reachable only through every earlier step in order.
//!
//! Nothing here parks a CPU, writes config space, tears down an
//! IOMMU, or jumps. Those seams consume these verdicts; until
//! they are wired and guest/hardware-validated, execute itself
//! stays [`Refusal::ExecuteNotYet`] at the syscall surface and
//! no boot claim is made. Crash-kernel, preserve-context, EFI
//! runtime adoption, i386 compat segment structs, and CRIU
//! context that cannot survive (connected TCP, GPU, io_uring,
//! BPF) refuse by name.

use crate::kexec::{
    ExecutePlan, ExecuteStep, KexecError, PhysRange, Refusal, Segment, StagingPlan,
    KEXEC_SEGMENT_MAX,
};
use crate::Error;

/// Why an execute-core request was refused. Malformed geometry
/// reuses [`KexecError`]; the rest are named refusals so a log
/// never confuses "not yet / not allowed" with "corrupt".
#[derive(Copy, Clone, Debug, PartialEq, Eq)]
pub enum ExecuteError {
    Kexec(KexecError),
    /// Staging is already owned; claiming again would leak or
    /// double-own the first image's pages.
    AlreadyOwned,
    /// Release/abort attempted while execute is frozen.
    Executing,
    /// An AP ack named the BSP, an unknown APIC id, or an AP
    /// that already acked.
    ApAck {
        apic_id: u32,
    },
    /// More CPUs/devices than this accounting holds.
    TooMany,
    /// A bound driver would adopt source-kernel device state
    /// without a reset-first probe.
    AdoptedDeviceState {
        bdf: u32,
    },
    /// Inherited IOMMU translation is still live at jump time.
    StaleIommuTranslation,
    /// Steps advanced out of order, twice, or after abort/jump.
    StepOrder {
        step: ExecuteStep,
    },
    /// Abort attempted at/after the staging copy.
    PointOfNoReturn,
    /// i386 compat `kexec_load` (283) / `kexec_file_load`
    /// (383): the 32-bit segment struct differs and must not
    /// be forwarded blindly to the 64-bit validator.
    I386Compat {
        nr: u32,
    },
    /// CRIU context that cannot survive a kexec/restore.
    UnrestorableContext(&'static str),
}

impl ExecuteError {
    pub const fn name(self) -> &'static str {
        match self {
            ExecuteError::Kexec(KexecError::Refused(r)) => r.name(),
            ExecuteError::Kexec(KexecError::Invalid(_)) => "kexec malformed execute request",
            ExecuteError::AlreadyOwned => "kexec staging already owned",
            ExecuteError::Executing => "kexec staging frozen while executing",
            ExecuteError::ApAck { .. } => "kexec AP park ack from wrong/duplicate CPU",
            ExecuteError::TooMany => "kexec execute accounting capacity exceeded",
            ExecuteError::AdoptedDeviceState { .. } => {
                "kexec device state adopted without reset-first probe"
            }
            ExecuteError::StaleIommuTranslation => {
                "kexec inherited IOMMU translation not torn down"
            }
            ExecuteError::StepOrder { .. } => "kexec execute step out of order",
            ExecuteError::PointOfNoReturn => "kexec execute past staging copy; abort impossible",
            ExecuteError::I386Compat { .. } => "kexec i386 compat syscall refused by name",
            ExecuteError::UnrestorableContext(what) => what,
        }
    }
}

impl From<KexecError> for ExecuteError {
    fn from(e: KexecError) -> Self {
        ExecuteError::Kexec(e)
    }
}

impl From<Error> for ExecuteError {
    fn from(e: Error) -> Self {
        ExecuteError::Kexec(e.into())
    }
}

/// CRIU context that must refuse by name before any
/// restore-after-kexec claim (#4274 item 4, #4054). Connected
/// TCP has no repair seam in v1; GPU contexts, io_uring rings
/// and BPF programs are standing refusals, not scoped work.
#[derive(Copy, Clone, Debug, PartialEq, Eq)]
pub enum UnrestorableContext {
    ConnectedTcp,
    GpuContext,
    IoUringRing,
    BpfProgram,
}

pub const fn refuse_unrestorable_context(context: UnrestorableContext) -> Result<(), ExecuteError> {
    Err(ExecuteError::UnrestorableContext(match context {
        UnrestorableContext::ConnectedTcp => "connected TCP socket (no TCP-repair seam)",
        UnrestorableContext::GpuContext => "GPU context fd",
        UnrestorableContext::IoUringRing => "io_uring ring fd",
        UnrestorableContext::BpfProgram => "BPF program/map fd",
    }))
}

/// i386 compat kexec numbers refuse by name; native numbers
/// pass through for the caller's own dispatch table.
pub const fn check_compat_syscall(nr: u32) -> Result<(), ExecuteError> {
    match nr {
        283 | 383 => Err(ExecuteError::I386Compat { nr }),
        _ => Ok(()),
    }
}

fn range_end(start: u64, len: u64) -> Result<u64, ExecuteError> {
    start.checked_add(len).ok_or(Error::Overflow.into())
}

fn overlaps(a_start: u64, a_len: u64, b_start: u64, b_len: u64) -> bool {
    a_len != 0 && b_len != 0 && a_start < b_start + b_len && b_start < a_start + a_len
}

/// One owned staging range: a segment staging buffer or the
/// control block. `kind` is for the free path's accounting;
/// the allocator only needs start/len.
#[derive(Copy, Clone, Debug, PartialEq, Eq)]
pub struct OwnedRange {
    pub start: u64,
    pub len: u64,
    pub control_block: bool,
}

/// Staging ownership ledger (#4274 item 1). The syscall wiring
/// allocates the pages [`crate::kexec::plan_staging`] named,
/// claims them here, and frees exactly what
/// [`StagingLedger::release`] returns. Replacement follows the
/// [`crate::kexec::LoadedImage`] rule: record the new image
/// first, then free the old ranges this ledger hands back —
/// never free first and leave the slot claiming reused RAM.
#[derive(Clone, Debug, PartialEq, Eq)]
pub struct StagingLedger {
    ranges: [Option<OwnedRange>; KEXEC_SEGMENT_MAX + 1],
    count: usize,
    executing: bool,
    generation: u64,
}

impl Default for StagingLedger {
    fn default() -> Self {
        Self::new()
    }
}

impl StagingLedger {
    pub const fn new() -> Self {
        Self {
            ranges: [None; KEXEC_SEGMENT_MAX + 1],
            count: 0,
            executing: false,
            generation: 0,
        }
    }

    pub const fn is_owned(&self) -> bool {
        self.count != 0
    }

    pub const fn generation(&self) -> u64 {
        self.generation
    }

    pub fn total_owned(&self) -> u64 {
        self.ranges[..self.count]
            .iter()
            .flatten()
            .map(|r| r.len)
            .sum()
    }

    /// Claim `plan`'s staging + control block. Revalidates the
    /// whole geometry against `segments`: counts agree, every
    /// range is page-aligned and non-empty, no staging range
    /// overlaps another staging range, the control block, or
    /// any segment destination (purgatory must not overwrite
    /// its own source), and `total_staged` is exactly the sum
    /// owned. A refused claim owns nothing.
    pub fn claim(&mut self, plan: &StagingPlan, segments: &[Segment]) -> Result<(), ExecuteError> {
        if self.executing {
            return Err(ExecuteError::Executing);
        }
        if self.count != 0 {
            return Err(ExecuteError::AlreadyOwned);
        }
        if segments.is_empty()
            || segments.len() != plan.segment_count
            || plan.segment_count > KEXEC_SEGMENT_MAX
            || plan.purgatory == 0
            || plan.purgatory % crate::PAGE_SIZE != 0
            || plan.zero_page != plan.purgatory + crate::PAGE_SIZE
            || (plan.cmdline != 0 && plan.cmdline != plan.zero_page + crate::PAGE_SIZE)
        {
            return Err(Error::InvalidSegment.into());
        }
        let control_len = if plan.cmdline == 0 {
            2 * crate::PAGE_SIZE
        } else {
            3 * crate::PAGE_SIZE
        };
        let mut staged: [Option<OwnedRange>; KEXEC_SEGMENT_MAX + 1] = [None; KEXEC_SEGMENT_MAX + 1];
        staged[0] = Some(OwnedRange {
            start: plan.purgatory,
            len: control_len,
            control_block: true,
        });
        let mut total = control_len;
        for (i, segment) in segments.iter().enumerate() {
            let base = plan.segment_staging[i];
            if base == 0
                || base % crate::PAGE_SIZE != 0
                || segment.memsz == 0
                || segment.memsz % crate::PAGE_SIZE != 0
            {
                return Err(Error::InvalidSegment.into());
            }
            range_end(base, segment.memsz)?;
            range_end(segment.mem, segment.memsz)?;
            staged[i + 1] = Some(OwnedRange {
                start: base,
                len: segment.memsz,
                control_block: false,
            });
            total = total.checked_add(segment.memsz).ok_or(Error::Overflow)?;
        }
        if total != plan.total_staged {
            return Err(Error::InvalidSegment.into());
        }
        for (i, a) in staged[..=segments.len()].iter().flatten().enumerate() {
            for b in staged[..i].iter().flatten() {
                if overlaps(a.start, a.len, b.start, b.len) {
                    return Err(Error::Overlap.into());
                }
            }
            for segment in segments {
                if overlaps(a.start, a.len, segment.mem, segment.memsz) {
                    return Err(Error::Overlap.into());
                }
            }
        }
        self.ranges = staged;
        self.count = segments.len() + 1;
        self.generation = self.generation.saturating_add(1);
        Ok(())
    }

    /// Freeze ownership for execute; release refuses until
    /// [`StagingLedger::abort_execute`] or the jump.
    pub fn begin_execute(&mut self) -> Result<(), ExecuteError> {
        if self.count == 0 {
            return Err(KexecError::Refused(Refusal::ExecuteNotYet).into());
        }
        if self.executing {
            return Err(ExecuteError::Executing);
        }
        self.executing = true;
        self.generation = self.generation.saturating_add(1);
        Ok(())
    }

    /// Unfreeze after a pre-copy abort. No-op `false` when not
    /// executing, so error paths can call it unconditionally.
    pub fn abort_execute(&mut self) -> bool {
        if self.executing {
            self.executing = false;
            self.generation = self.generation.saturating_add(1);
            true
        } else {
            false
        }
    }

    /// Release ownership, returning ranges to free in reverse
    /// claim order (control block last-claimed-first-freed is
    /// wrong for purgatory, so segment buffers free first and
    /// the control block — which holds the copy code — frees
    /// last). Empty release is a successful no-op, matching
    /// Linux unload of an empty slot. Double release therefore
    /// frees nothing twice.
    pub fn release(
        &mut self,
    ) -> Result<([Option<OwnedRange>; KEXEC_SEGMENT_MAX + 1], usize), ExecuteError> {
        if self.executing {
            return Err(ExecuteError::Executing);
        }
        let mut out = [None; KEXEC_SEGMENT_MAX + 1];
        let mut n = 0;
        let segment_ranges = if self.count == 0 {
            &self.ranges[..0]
        } else {
            &self.ranges[1..self.count]
        };
        for range in segment_ranges.iter().rev() {
            out[n] = *range;
            n += 1;
        }
        if self.count != 0 {
            out[n] = self.ranges[0];
            n += 1;
        }
        self.ranges = [None; KEXEC_SEGMENT_MAX + 1];
        self.count = 0;
        if n != 0 {
            self.generation = self.generation.saturating_add(1);
        }
        Ok((out, n))
    }
}

/// AP park accounting. Constructed from the MADT APIC-id list
/// and the running BSP's APIC id (not assumed to be entry 0);
/// logical ids are BSP=0 then ascending APIC id, matching the
/// receive-side remap, so send-side parking and receive-side
/// bringup agree on who is who.
#[derive(Clone, Debug, PartialEq, Eq)]
pub struct ApPark {
    bsp_apic_id: u32,
    aps: [u32; 128],
    acked: [bool; 128],
    count: usize,
}

impl ApPark {
    pub fn new(bsp_apic_id: u32, madt_apic_ids: &[u32]) -> Result<Self, ExecuteError> {
        let mut park = Self {
            bsp_apic_id,
            aps: [0; 128],
            acked: [false; 128],
            count: 0,
        };
        // Collect non-BSP ids, deduplicated (duplicate MADT ids
        // collapse to one logical CPU on the receive side too),
        // then sort ascending for dense logical ids.
        for &id in madt_apic_ids {
            if id == bsp_apic_id || park.aps[..park.count].contains(&id) {
                continue;
            }
            if park.count == park.aps.len() {
                return Err(ExecuteError::TooMany);
            }
            park.aps[park.count] = id;
            park.count += 1;
        }
        park.aps[..park.count].sort_unstable();
        Ok(park)
    }

    pub const fn bsp_apic_id(&self) -> u32 {
        self.bsp_apic_id
    }

    /// APs that must ack before quiesce may proceed.
    pub const fn expected(&self) -> usize {
        self.count
    }

    /// Logical id of an APIC id: BSP 0, APs dense ascending.
    pub fn logical_id(&self, apic_id: u32) -> Option<u32> {
        if apic_id == self.bsp_apic_id {
            return Some(0);
        }
        self.aps[..self.count]
            .iter()
            .position(|&id| id == apic_id)
            .map(|i| i as u32 + 1)
    }

    pub fn ack(&mut self, apic_id: u32) -> Result<(), ExecuteError> {
        match self.aps[..self.count].iter().position(|&id| id == apic_id) {
            Some(i) if !self.acked[i] => {
                self.acked[i] = true;
                Ok(())
            }
            _ => Err(ExecuteError::ApAck { apic_id }),
        }
    }

    pub fn parked(&self) -> usize {
        self.acked[..self.count].iter().filter(|&&a| a).count()
    }

    pub fn complete(&self) -> bool {
        self.parked() == self.count
    }

    /// APIC ids still unparked, for the timeout log. A timeout
    /// is a pre-copy failure: abort, never jump with a live AP.
    pub fn unparked(&self, out: &mut [u32]) -> usize {
        let mut n = 0;
        for i in 0..self.count {
            if !self.acked[i] && n < out.len() {
                out[n] = self.aps[i];
                n += 1;
            }
        }
        n
    }
}

/// PCI base class of a function, reduced to what quiesce
/// policy decides. GPU/wifi/NVMe are the reset-first classes
/// named in #4158/#4268.
#[derive(Copy, Clone, Debug, PartialEq, Eq)]
pub enum DeviceClass {
    Display,
    Network,
    Storage,
    Other,
}

/// Inherited/live device state at quiesce time, as read back
/// from config space. Booleans are enables, not requests.
#[derive(Copy, Clone, Debug, PartialEq, Eq)]
pub struct DeviceState {
    /// Segment/bus/device/function packed by the caller.
    pub bdf: u32,
    pub class: DeviceClass,
    pub bus_master: bool,
    pub msi_enabled: bool,
    pub msix_enabled: bool,
    pub msix_masked: bool,
    pub pme_enabled: bool,
    pub intx_disabled: bool,
    /// A NARF driver is bound to this function.
    pub driver_bound: bool,
    /// That driver's probe reset the device before trusting
    /// any ring/queue/BAR state.
    pub reset_first_done: bool,
}

/// One config-space park action, readback-verified by the seam.
#[derive(Copy, Clone, Debug, PartialEq, Eq)]
pub enum ParkAction {
    ClearBusMaster,
    ClearMsiEnable,
    MaskMsix,
    ClearMsixEnable,
    ClearPmeEnable,
    SetIntxDisable,
}

#[derive(Copy, Clone, Debug, PartialEq, Eq)]
pub struct DeviceParkPlan {
    pub bdf: u32,
    pub actions: [Option<ParkAction>; 6],
    pub action_count: usize,
}

impl DeviceParkPlan {
    pub const fn already_quiesced(&self) -> bool {
        self.action_count == 0
    }
}

/// Plan parking one function. Refuses adopt-by-accident: a
/// bound display/network/storage driver that never reset
/// first may hold source-kernel rings, and parking enables
/// does not make those rings safe to reuse.
pub fn plan_device_park(state: &DeviceState) -> Result<DeviceParkPlan, ExecuteError> {
    if state.driver_bound
        && !state.reset_first_done
        && matches!(
            state.class,
            DeviceClass::Display | DeviceClass::Network | DeviceClass::Storage
        )
    {
        return Err(ExecuteError::AdoptedDeviceState { bdf: state.bdf });
    }
    let mut plan = DeviceParkPlan {
        bdf: state.bdf,
        actions: [None; 6],
        action_count: 0,
    };
    let mut push = |action: ParkAction| {
        plan.actions[plan.action_count] = Some(action);
        plan.action_count += 1;
    };
    // Order matters: mastering off first stops new DMA, then
    // interrupt delivery is disarmed, PME last so a wake event
    // cannot re-arm the function mid-park.
    if state.bus_master {
        push(ParkAction::ClearBusMaster);
    }
    if state.msi_enabled {
        push(ParkAction::ClearMsiEnable);
    }
    if state.msix_enabled && !state.msix_masked {
        push(ParkAction::MaskMsix);
    }
    if state.msix_enabled {
        push(ParkAction::ClearMsixEnable);
    }
    if !state.intx_disabled {
        push(ParkAction::SetIntxDisable);
    }
    if state.pme_enabled {
        push(ParkAction::ClearPmeEnable);
    }
    Ok(plan)
}

/// Whole-machine quiesce audit: every function accounted,
/// none silently skipped. `complete` is the gate the
/// sequencer's DMA/MSI step must satisfy.
#[derive(Clone, Debug, Default, PartialEq, Eq)]
pub struct QuiesceAudit {
    pub devices: usize,
    pub already_quiesced: usize,
    pub park_actions: usize,
    pub adopted_refusals: usize,
}

impl QuiesceAudit {
    pub fn add(&mut self, state: &DeviceState) -> Result<DeviceParkPlan, ExecuteError> {
        match plan_device_park(state) {
            Ok(plan) => {
                self.devices += 1;
                if plan.already_quiesced() {
                    self.already_quiesced += 1;
                }
                self.park_actions += plan.action_count;
                Ok(plan)
            }
            Err(e) => {
                if matches!(e, ExecuteError::AdoptedDeviceState { .. }) {
                    self.adopted_refusals += 1;
                }
                Err(e)
            }
        }
    }

    pub const fn complete(&self) -> bool {
        self.adopted_refusals == 0
    }
}

/// Inherited IOMMU unit state (#4268 remainder, #4158).
#[derive(Copy, Clone, Debug, PartialEq, Eq)]
pub enum IommuVendor {
    Vtd,
    AmdVi,
}

#[derive(Copy, Clone, Debug, PartialEq, Eq)]
pub struct IommuUnit {
    pub vendor: IommuVendor,
    pub translation_enabled: bool,
    /// Pass-through/identity mode: no stale table is walked.
    pub passthrough: bool,
    /// Root/context tables still name source-kernel memory.
    pub stale_tables: bool,
}

#[derive(Copy, Clone, Debug, PartialEq, Eq)]
pub struct IommuVerdict {
    pub units: usize,
    pub inherited_enabled: usize,
    /// Units that must be torn down (or reprogrammed to
    /// identity with invalidation) before re-enabling bus
    /// mastering or jumping.
    pub teardown_required: usize,
    /// True only when no enabled unit walks stale tables:
    /// the honesty condition for claiming identity DMA.
    pub identity_dma_honest: bool,
}

pub fn iommu_verdict(units: &[IommuUnit]) -> IommuVerdict {
    let mut verdict = IommuVerdict {
        units: units.len(),
        inherited_enabled: 0,
        teardown_required: 0,
        identity_dma_honest: true,
    };
    for unit in units {
        if unit.translation_enabled {
            verdict.inherited_enabled += 1;
            if unit.stale_tables && !unit.passthrough {
                verdict.teardown_required += 1;
                verdict.identity_dma_honest = false;
            }
        }
    }
    verdict
}

/// Gate the jump on teardown actually having run when the
/// verdict required it.
pub const fn check_iommu_teardown(
    verdict: &IommuVerdict,
    teardown_done: bool,
) -> Result<(), ExecuteError> {
    if verdict.teardown_required != 0 && !teardown_done {
        Err(ExecuteError::StaleIommuTranslation)
    } else {
        Ok(())
    }
}

/// Firmware state as recorded from the zero page + physical
/// `SETUP_EFI` array (#4269). Presence bits only: addresses
/// were validated by the parser that recorded them.
#[derive(Copy, Clone, Debug, Default, PartialEq, Eq)]
pub struct FirmwareCarryover {
    pub efi_info_present: bool,
    pub setup_efi_present: bool,
    /// Config tables came from the physical array the
    /// `SETUP_EFI` node names, not the systab field Linux
    /// converted to a runtime VA. False publishes nothing.
    pub tables_physical: bool,
    pub dmi_table: bool,
    pub tpm_event_log: bool,
    pub esrt_table: bool,
    pub bgrt_table: bool,
    pub memattr_table: bool,
    pub runtime_memmap_recorded: bool,
    /// `SetVirtualAddressMap` already ran under the source
    /// kernel, so runtime regions live at its chosen VAs.
    pub svam_already_run: bool,
    /// Carried byte, recorded verbatim.
    pub secure_boot_byte: u8,
}

/// What the target kernel may honestly publish/do with the
/// carryover. Runtime adoption and efivars stay refused until
/// adoption is real; Secure Boot mode stays `Unknown`.
#[derive(Copy, Clone, Debug, PartialEq, Eq)]
pub struct FirmwareVerdict {
    pub publish_dmi: bool,
    pub publish_tpm_event_log: bool,
    pub reserve_esrt: bool,
    pub reserve_bgrt: bool,
    pub reserve_memattr: bool,
    pub runtime_adoption: Result<(), Refusal>,
    pub efivars: Result<(), Refusal>,
    /// Always false: the carried byte is recorded, not trusted
    /// for policy.
    pub secure_boot_trusted: bool,
    pub secure_boot_recorded: u8,
    /// PCRs contain source-kernel measurements; the event log
    /// explains them, nothing claims a reset.
    pub pcr_provenance: PcrProvenance,
    /// Sealing against PCRs refuses by name until a
    /// measured-boot-after-kexec policy lands.
    pub pcr_sealing: Result<(), ExecuteError>,
}

#[derive(Copy, Clone, Debug, PartialEq, Eq)]
pub enum PcrProvenance {
    /// No EFI carryover: firmware boot, PCRs are this boot's.
    FirmwareBoot,
    /// Carryover with event log: PCRs are explained by it.
    ExplainedByEventLog,
    /// Carryover without a log: PCR state is unexplained and
    /// must be reported as such, never as fresh.
    Unexplained,
}

pub fn firmware_verdict(carryover: &FirmwareCarryover) -> FirmwareVerdict {
    let tables =
        carryover.efi_info_present && carryover.setup_efi_present && carryover.tables_physical;
    let publish_tpm = tables && carryover.tpm_event_log;
    FirmwareVerdict {
        publish_dmi: tables && carryover.dmi_table,
        publish_tpm_event_log: publish_tpm,
        reserve_esrt: tables && carryover.esrt_table,
        reserve_bgrt: tables && carryover.bgrt_table,
        reserve_memattr: tables && carryover.memattr_table && carryover.runtime_memmap_recorded,
        runtime_adoption: Err(Refusal::EfiRuntimeAdoption),
        efivars: Err(Refusal::EfiRuntimeAdoption),
        secure_boot_trusted: false,
        secure_boot_recorded: carryover.secure_boot_byte,
        pcr_provenance: if !carryover.efi_info_present {
            PcrProvenance::FirmwareBoot
        } else if publish_tpm {
            PcrProvenance::ExplainedByEventLog
        } else {
            PcrProvenance::Unexplained
        },
        pcr_sealing: if carryover.efi_info_present {
            Err(ExecuteError::UnrestorableContext(
                "TPM PCR sealing after kexec (no measured-boot policy yet)",
            ))
        } else {
            Ok(())
        },
    }
}

/// Execute sequence state machine over an [`ExecutePlan`].
/// Evidence gates: AP park completes only when [`ApPark`]
/// does, DMA/MSI only on a complete [`QuiesceAudit`], IOMMU
/// only when teardown satisfied the verdict — the sequencer
/// takes those booleans from the accounting above so a caller
/// cannot assert a step it did not account.
#[derive(Clone, Debug, PartialEq, Eq)]
pub struct ExecuteSequencer {
    plan: ExecutePlan,
    next: usize,
    aborted: bool,
    jumped: bool,
}

impl ExecuteSequencer {
    pub const fn new(plan: ExecutePlan) -> Self {
        Self {
            plan,
            next: 0,
            aborted: false,
            jumped: false,
        }
    }

    pub const fn plan(&self) -> ExecutePlan {
        self.plan
    }

    pub fn next_step(&self) -> Option<ExecuteStep> {
        if self.aborted || self.jumped {
            None
        } else {
            self.plan.steps.get(self.next).copied()
        }
    }

    /// True once the staging copy has started: abort is no
    /// longer possible because destinations may already
    /// overwrite the loader.
    pub fn past_point_of_no_return(&self) -> bool {
        self.next
            > self
                .plan
                .steps
                .iter()
                .position(|s| *s == ExecuteStep::CopyStagingToDestinations)
                .unwrap_or(usize::MAX)
            || self.next_step() == Some(ExecuteStep::JumpPurgatory)
    }

    /// Complete `step` with its accounting evidence. Out of
    /// order, repeated, post-abort and post-jump completions
    /// refuse; missing evidence refuses as the step's own
    /// named error and does not advance.
    pub fn complete(
        &mut self,
        step: ExecuteStep,
        evidence: StepEvidence,
    ) -> Result<(), ExecuteError> {
        if self.next_step() != Some(step) {
            return Err(ExecuteError::StepOrder { step });
        }
        match (step, evidence) {
            (ExecuteStep::ParkAps, StepEvidence::ApsParked(true)) => {}
            (ExecuteStep::ParkAps, _) => {
                return Err(ExecuteError::ApAck { apic_id: 0 });
            }
            (ExecuteStep::QuiesceDmaMsi, StepEvidence::DevicesQuiesced(true)) => {}
            (ExecuteStep::QuiesceDmaMsi, _) => {
                return Err(ExecuteError::AdoptedDeviceState { bdf: 0 });
            }
            (ExecuteStep::TeardownIommu, StepEvidence::IommuTornDown(true)) => {}
            (ExecuteStep::TeardownIommu, _) => {
                return Err(ExecuteError::StaleIommuTranslation);
            }
            (ExecuteStep::CopyStagingToDestinations, StepEvidence::Copied) => {}
            (ExecuteStep::JumpPurgatory, StepEvidence::Jumped) => {
                self.jumped = true;
            }
            _ => return Err(ExecuteError::StepOrder { step }),
        }
        self.next += 1;
        Ok(())
    }

    /// Fail the current step. Before the copy this aborts
    /// (loader keeps running, slot returns to staged); at or
    /// after the copy it reports the point of no return and
    /// the only honest continuation is the jump or a reset.
    pub fn fail(&mut self) -> Result<(), ExecuteError> {
        if self.aborted || self.jumped {
            return Err(ExecuteError::StepOrder {
                step: ExecuteStep::JumpPurgatory,
            });
        }
        if self.past_point_of_no_return()
            || self.next_step() == Some(ExecuteStep::CopyStagingToDestinations)
        {
            return Err(ExecuteError::PointOfNoReturn);
        }
        self.aborted = true;
        Ok(())
    }

    pub const fn aborted(&self) -> bool {
        self.aborted
    }

    pub const fn jumped(&self) -> bool {
        self.jumped
    }
}

/// Accounting evidence for one execute step, produced by the
/// structures above (`ApPark::complete`,
/// `QuiesceAudit::complete`, `check_iommu_teardown`).
#[derive(Copy, Clone, Debug, PartialEq, Eq)]
pub enum StepEvidence {
    ApsParked(bool),
    DevicesQuiesced(bool),
    IommuTornDown(bool),
    Copied,
    Jumped,
}

/// Ranges a destination must never touch, re-exported shape
/// for wiring that builds reserved lists for `plan_staging`.
pub const fn reserved_range(start: u64, len: u64) -> PhysRange {
    PhysRange { start, len }
}

#[cfg(test)]
mod tests {
    use super::*;
    use crate::kexec::{plan_execute, plan_staging, E820Entry, ExecuteRequest};

    fn staged() -> (StagingPlan, [Segment; 1]) {
        let segments = [Segment {
            buf: 0x1000,
            bufsz: 0x8000,
            mem: 0x1000_0000,
            memsz: 0x1_0000,
        }];
        let e820 = [E820Entry {
            addr: 0,
            size: 0x4000_0000,
            kind: 1,
        }];
        let plan = plan_staging(0x1000_0000, &segments, 0, &e820, &[], &[], 16).unwrap();
        (plan, segments)
    }

    #[test]
    fn ledger_claims_once_and_releases_in_free_order() {
        let (plan, segments) = staged();
        let mut ledger = StagingLedger::new();
        ledger.claim(&plan, &segments).unwrap();
        assert_eq!(ledger.total_owned(), plan.total_staged);
        assert_eq!(
            ledger.claim(&plan, &segments),
            Err(ExecuteError::AlreadyOwned)
        );
        ledger.begin_execute().unwrap();
        assert_eq!(ledger.release(), Err(ExecuteError::Executing));
        assert!(ledger.abort_execute());
        let (ranges, n) = ledger.release().unwrap();
        assert_eq!(n, 2);
        assert!(!ranges[0].unwrap().control_block);
        assert!(ranges[1].unwrap().control_block);
        // Double release frees nothing twice.
        assert_eq!(ledger.release().unwrap().1, 0);
    }

    #[test]
    fn ledger_refuses_overlapping_hand_built_plan() {
        let (mut plan, segments) = staged();
        plan.segment_staging[0] = plan.purgatory;
        let mut ledger = StagingLedger::new();
        assert!(ledger.claim(&plan, &segments).is_err());
        assert!(!ledger.is_owned());
        // Staging over a destination: purgatory would overwrite
        // its own source.
        let (mut plan, segments) = staged();
        plan.segment_staging[0] = segments[0].mem;
        assert!(ledger.claim(&plan, &segments).is_err());
    }

    #[test]
    fn ap_park_bsp_need_not_be_madt_zero() {
        let mut park = ApPark::new(8, &[0, 2, 8, 4, 2]).unwrap();
        assert_eq!(park.expected(), 3);
        assert_eq!(park.logical_id(8), Some(0));
        assert_eq!(park.logical_id(0), Some(1));
        assert_eq!(park.logical_id(4), Some(3));
        assert!(park.ack(8).is_err());
        assert!(park.ack(99).is_err());
        park.ack(0).unwrap();
        assert!(park.ack(0).is_err());
        assert!(!park.complete());
        let mut out = [0; 4];
        assert_eq!(park.unparked(&mut out), 2);
        park.ack(2).unwrap();
        park.ack(4).unwrap();
        assert!(park.complete());
    }

    #[test]
    fn device_park_orders_actions_and_refuses_adoption() {
        let mut state = DeviceState {
            bdf: 0x0100,
            class: DeviceClass::Network,
            bus_master: true,
            msi_enabled: true,
            msix_enabled: true,
            msix_masked: false,
            pme_enabled: true,
            intx_disabled: false,
            driver_bound: true,
            reset_first_done: false,
        };
        assert_eq!(
            plan_device_park(&state),
            Err(ExecuteError::AdoptedDeviceState { bdf: 0x0100 })
        );
        state.reset_first_done = true;
        let plan = plan_device_park(&state).unwrap();
        assert_eq!(plan.action_count, 6);
        assert_eq!(plan.actions[0], Some(ParkAction::ClearBusMaster));
        assert_eq!(plan.actions[5], Some(ParkAction::ClearPmeEnable));
        let mut audit = QuiesceAudit::default();
        audit.add(&state).unwrap();
        assert!(audit.complete());
    }

    #[test]
    fn iommu_stale_translation_blocks_identity_claim() {
        let verdict = iommu_verdict(&[
            IommuUnit {
                vendor: IommuVendor::Vtd,
                translation_enabled: true,
                passthrough: false,
                stale_tables: true,
            },
            IommuUnit {
                vendor: IommuVendor::AmdVi,
                translation_enabled: true,
                passthrough: true,
                stale_tables: true,
            },
        ]);
        assert_eq!(verdict.inherited_enabled, 2);
        assert_eq!(verdict.teardown_required, 1);
        assert!(!verdict.identity_dma_honest);
        assert!(check_iommu_teardown(&verdict, false).is_err());
        assert!(check_iommu_teardown(&verdict, true).is_ok());
    }

    #[test]
    fn firmware_publishes_only_physical_tables_and_refuses_runtime() {
        let carryover = FirmwareCarryover {
            efi_info_present: true,
            setup_efi_present: true,
            tables_physical: true,
            dmi_table: true,
            tpm_event_log: true,
            esrt_table: true,
            bgrt_table: false,
            memattr_table: true,
            runtime_memmap_recorded: true,
            svam_already_run: true,
            secure_boot_byte: 1,
        };
        let verdict = firmware_verdict(&carryover);
        assert!(verdict.publish_dmi && verdict.publish_tpm_event_log);
        assert!(verdict.reserve_esrt && verdict.reserve_memattr);
        assert_eq!(verdict.runtime_adoption, Err(Refusal::EfiRuntimeAdoption));
        assert!(!verdict.secure_boot_trusted);
        assert_eq!(verdict.pcr_provenance, PcrProvenance::ExplainedByEventLog);
        assert!(verdict.pcr_sealing.is_err());
        // Systab-VA tables publish nothing.
        let mut bad = carryover;
        bad.tables_physical = false;
        let verdict = firmware_verdict(&bad);
        assert!(!verdict.publish_dmi);
        assert_eq!(verdict.pcr_provenance, PcrProvenance::Unexplained);
    }

    #[test]
    fn sequencer_order_evidence_and_point_of_no_return() {
        let (staging, _) = staged();
        let plan = plan_execute(&ExecuteRequest {
            staging: Some(staging),
            flags: 0,
            initial_ns_cap_sys_boot: true,
            efi_runtime_adoption: false,
        })
        .unwrap();
        let mut seq = ExecuteSequencer::new(plan);
        assert!(seq
            .complete(
                ExecuteStep::QuiesceDmaMsi,
                StepEvidence::DevicesQuiesced(true)
            )
            .is_err());
        assert!(seq
            .complete(ExecuteStep::ParkAps, StepEvidence::ApsParked(false))
            .is_err());
        seq.complete(ExecuteStep::ParkAps, StepEvidence::ApsParked(true))
            .unwrap();
        seq.complete(
            ExecuteStep::QuiesceDmaMsi,
            StepEvidence::DevicesQuiesced(true),
        )
        .unwrap();
        seq.complete(
            ExecuteStep::TeardownIommu,
            StepEvidence::IommuTornDown(true),
        )
        .unwrap();
        // Copy is the point of no return.
        assert_eq!(seq.fail(), Err(ExecuteError::PointOfNoReturn));
        seq.complete(ExecuteStep::CopyStagingToDestinations, StepEvidence::Copied)
            .unwrap();
        assert!(seq.past_point_of_no_return());
        seq.complete(ExecuteStep::JumpPurgatory, StepEvidence::Jumped)
            .unwrap();
        assert!(seq.jumped());
        assert_eq!(seq.next_step(), None);
    }

    #[test]
    fn sequencer_aborts_before_copy() {
        let (staging, _) = staged();
        let plan = plan_execute(&ExecuteRequest {
            staging: Some(staging),
            flags: 0,
            initial_ns_cap_sys_boot: true,
            efi_runtime_adoption: false,
        })
        .unwrap();
        let mut seq = ExecuteSequencer::new(plan);
        seq.fail().unwrap();
        assert!(seq.aborted());
        assert!(seq
            .complete(ExecuteStep::ParkAps, StepEvidence::ApsParked(true))
            .is_err());
    }

    #[test]
    fn named_refusals_stand() {
        for context in [
            UnrestorableContext::ConnectedTcp,
            UnrestorableContext::GpuContext,
            UnrestorableContext::IoUringRing,
            UnrestorableContext::BpfProgram,
        ] {
            assert!(refuse_unrestorable_context(context).is_err());
        }
        assert!(check_compat_syscall(283).is_err());
        assert!(check_compat_syscall(383).is_err());
        assert!(check_compat_syscall(246).is_ok());
    }
}
