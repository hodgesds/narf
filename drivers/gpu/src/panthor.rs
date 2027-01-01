// SPDX-License-Identifier: GPL-2.0-or-later
// SPDX-FileCopyrightText: NARF contributors
// Linux kernel credits: see LICENSES.md#linux-kernel-credits.

//! Panthor-class Mali CSF GPU driver model (panther Mali-G710, #5692).
//!
//! Wave D / D3 of the Pixel 7 desktop programme (tracker #5676).
//! Linux reference is the Panthor DRM driver for CSF-based Mali
//! GPUs (10th-gen Valhall and later: G310/G510/G610/G710): the
//! Command Stream Frontend replaces the old Job Manager, a
//! microcontroller (MCU) runs Arm-supplied CSF firmware
//! (`mali_csffw.bin`), and the kernel driver owns memory
//! management (GEM BOs, per-context GPU VMs), scheduling groups
//! and queues, submission, synchronisation and devfreq, while
//! the firmware consumes command-stream ring buffers and
//! arbitrates the GPU execution resources. Mesa Panfrost/PanVK
//! is the userspace side (packaging is #5693 / PR #5716, not
//! this module).
//!
//! ## What this slice is, and is not
//!
//! This is the host/fixture driver model: identity and firmware
//! selection, probe admission, the BO/VM/group/queue/job object
//! model with Panthor-shaped validation, submission depth
//! (timeline sync dependencies, ring backpressure, in-order
//! retirement, group fault/reset), an abstract scheduler
//! over firmware-supplied slot counts, and the devfreq gate.
//! It performs **no MMIO, no firmware load, no DMA and no
//! device interaction** — the phone is not unlocked and no
//! register offset, doorbell layout, MCU mailbox format, MMU
//! page-table entry format or GS201 clock/power sequence is
//! asserted anywhere below. Every hardware fact the model
//! needs arrives as a supplied fact (see [`ProbeFacts`],
//! [`GpuIdentity`], [`FirmwareSlots`]); anything not supplied
//! is refused, never defaulted. Silicon bring-up is the
//! remainder named in the PR body, gated on #5677 (clocks),
//! #5679 (regulators/power domains), #5680 (SysMMU policy —
//! the Mali GPU has its own MMU, so GPU VA translation is this
//! driver's job) and #5691 (thermal readout for devfreq).
//!
//! ## Firmware path: arch comes from the GPU, not from a guess
//!
//! Linux declares CSF firmware as
//! `arm/mali/arch<major>.<minor>/mali_csffw.bin`, with
//! `arch10.8` (the G610/RK3588 generation) joined by
//! `arch10.10` and `arch10.12` when G710/G510/G310 support was
//! added upstream (2025). Which of 10.10/10.12 a given G710
//! reports is a GPU_ID fact this lane has not read off
//! silicon, so [`firmware_selection`] keys the allowed arch
//! minors by model and refuses everything else: unknown
//! model, undeclared minor, and model/arch mismatch — in
//! particular a G710 identity reporting `arch10.8` is refused
//! as the wrong (G610) generation, never silently loaded.
//! The rootfs therefore carries both G710 candidates and the
//! probe selects by the arch the GPU actually reports. The
//! blob itself is redistributable linux-firmware, loaded
//! from the rootfs by a later lane and never committed.

use alloc::format;
use alloc::string::String;
use alloc::vec::Vec;

/// DMA authorisation gate (#5680/#5735): GPU jobs may DMA only
/// through the GPU's own MMU domain, attached and translating.
/// A Samsung SysMMU domain is not a substitute, and there is no
/// identity path: absent/blocked/faulted domains refuse.
pub fn authorize_gpu_dma(
    domain: Option<&narf_io::sysmmu::Domain>,
) -> Result<narf_io::sysmmu::Authorization, narf_io::sysmmu::Error> {
    narf_io::sysmmu::authorize_consumer(
        narf_io::sysmmu::Consumer::Gpu,
        narf_io::sysmmu::Tier::D3,
        narf_io::sysmmu::DmaPolicy::Translated,
        domain,
        None,
    )
}

/// Model mapping granularity for BO sizes and VM binds.
///
/// This is the model's page granularity, not an assertion
/// about Mali MMU page sizes: large-page support and the
/// page-table entry format are unresolved hardware facts for
/// the silicon lane.
pub const MODEL_PAGE_SIZE: u64 = 4096;

/// GPU identity as decoded from GPU_ID by a future hardware
/// lane. No bit layout is asserted here; the fields are the
/// already-decoded arch/product major/minor values Linux's
/// Panthor model-name table keys on.
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub struct GpuIdentity {
    pub arch_major: u16,
    pub arch_minor: u16,
    pub product_major: u16,
    pub product_minor: u16,
}

/// CSF Mali models Linux Panthor names by product id
/// (`GPU_PROD_ID_MAKE(10, n)`): G710 = (10, 2),
/// G510 = (10, 3), G310 = (10, 4), G610 = (10, 7).
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub enum MaliModel {
    G310,
    G510,
    G610,
    G710,
    /// A product id Panthor does not name: refuse, do not guess.
    Unknown,
}

impl GpuIdentity {
    pub const fn model(self) -> MaliModel {
        match (self.product_major, self.product_minor) {
            (10, 2) => MaliModel::G710,
            (10, 3) => MaliModel::G510,
            (10, 4) => MaliModel::G310,
            (10, 7) => MaliModel::G610,
            _ => MaliModel::Unknown,
        }
    }

    /// CSF firmware exists only for 10th-gen-and-later Valhall;
    /// older Job-Manager GPUs are Panfrost's, not Panthor's.
    pub const fn is_csf_generation(self) -> bool {
        self.arch_major >= 10
    }
}

/// Arch minors Linux Panthor declares `mali_csffw.bin` for
/// under arch major 10 (`MODULE_FIRMWARE` declarations).
const DECLARED_FW_ARCH_MINORS: [u16; 3] = [8, 10, 12];

impl MaliModel {
    /// Arch minors declared for this model. `arch10.8` is the
    /// G610 generation; G710/G510/G310 arrived with the
    /// `arch10.10`/`arch10.12` declarations. Which of those
    /// two a given G710 reports is unread GPU_ID fact, so
    /// both stay admissible for those models and the probe
    /// selects by the reported arch — but `arch10.8` is
    /// never admissible for them.
    pub const fn declared_fw_arch_minors(self) -> &'static [u16] {
        match self {
            MaliModel::G610 => &[8],
            MaliModel::G710 | MaliModel::G510 | MaliModel::G310 => &[10, 12],
            MaliModel::Unknown => &[],
        }
    }
}

/// Why firmware selection refused an identity. Distinct
/// reasons so a silicon read that contradicts this table is
/// diagnosable from the refusal alone, not guessed around.
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub enum FirmwareRefusal {
    /// Arch major below the CSF generation (Panfrost's GPUs).
    NotCsfGeneration,
    /// Product id Panthor does not name.
    UnknownModel,
    /// Arch version Linux declares no CSF firmware for at
    /// all (e.g. 10.9, or a future 11.x this table predates).
    ArchUndeclared,
    /// Declared arch, wrong model generation: e.g. a G710
    /// reporting `arch10.8` (the G610 firmware), or a G610
    /// reporting `arch10.12`. Loading it would run another
    /// generation's firmware; refuse instead.
    ArchModelMismatch,
}

/// A firmware selection that passed every check: the model,
/// the arch the GPU reported, and the rootfs path to load.
#[derive(Clone, Debug, PartialEq, Eq)]
pub struct FirmwareSelection {
    pub model: MaliModel,
    pub arch_major: u16,
    pub arch_minor: u16,
    pub path: String,
}

/// Select CSF firmware for an identity, fail-closed on
/// anything unknown. The caller must supply the arch the GPU
/// actually reports (GPU_ID); this function deliberately
/// does not pick between 10.10 and 10.12 for a G710, because
/// that is exactly the unverified silicon fact.
pub fn firmware_selection(identity: GpuIdentity) -> Result<FirmwareSelection, FirmwareRefusal> {
    if !identity.is_csf_generation() {
        return Err(FirmwareRefusal::NotCsfGeneration);
    }
    let model = identity.model();
    if model == MaliModel::Unknown {
        return Err(FirmwareRefusal::UnknownModel);
    }
    if identity.arch_major != 10 || !DECLARED_FW_ARCH_MINORS.contains(&identity.arch_minor) {
        return Err(FirmwareRefusal::ArchUndeclared);
    }
    if !model
        .declared_fw_arch_minors()
        .contains(&identity.arch_minor)
    {
        return Err(FirmwareRefusal::ArchModelMismatch);
    }
    Ok(FirmwareSelection {
        model,
        arch_major: identity.arch_major,
        arch_minor: identity.arch_minor,
        path: format!(
            "arm/mali/arch{}.{}/mali_csffw.bin",
            identity.arch_major, identity.arch_minor
        ),
    })
}

/// Firmware path for an identity, or `None` when
/// [`firmware_selection`] refuses it for any reason.
pub fn firmware_path(identity: GpuIdentity) -> Option<String> {
    firmware_selection(identity).ok().map(|s| s.path)
}

/// Panthor uAPI operations with their numeric ids from
/// `enum drm_panthor_ioctl_id` in the public
/// `include/uapi/drm/panthor_drm.h` (grounded 2027-01-01;
/// ids are append-only upstream, never reordered or reused).
/// The full ioctl number additionally encodes direction and
/// struct size (`DRM_IOWR(DRM_COMMAND_BASE + id, struct)`);
/// struct layouts stay unresolved here, so this model exposes
/// ids only and refuses unknown ones rather than guessing a
/// size. No userspace ABI is wired up by this slice.
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub enum PanthorIoctl {
    DevQuery,
    VmCreate,
    VmDestroy,
    VmBind,
    VmGetState,
    BoCreate,
    BoMmapOffset,
    GroupCreate,
    GroupDestroy,
    GroupSubmit,
    GroupGetState,
    TilerHeapCreate,
    TilerHeapDestroy,
    BoSetLabel,
    SetUserMmioOffset,
    BoSync,
    BoQueryInfo,
}

impl PanthorIoctl {
    /// Every ioctl id the grounded header declares, in order.
    pub const ALL: [PanthorIoctl; 17] = [
        PanthorIoctl::DevQuery,
        PanthorIoctl::VmCreate,
        PanthorIoctl::VmDestroy,
        PanthorIoctl::VmBind,
        PanthorIoctl::VmGetState,
        PanthorIoctl::BoCreate,
        PanthorIoctl::BoMmapOffset,
        PanthorIoctl::GroupCreate,
        PanthorIoctl::GroupDestroy,
        PanthorIoctl::GroupSubmit,
        PanthorIoctl::GroupGetState,
        PanthorIoctl::TilerHeapCreate,
        PanthorIoctl::TilerHeapDestroy,
        PanthorIoctl::BoSetLabel,
        PanthorIoctl::SetUserMmioOffset,
        PanthorIoctl::BoSync,
        PanthorIoctl::BoQueryInfo,
    ];

    /// Numeric `DRM_PANTHOR_*` id.
    pub const fn id(self) -> u32 {
        match self {
            PanthorIoctl::DevQuery => 0,
            PanthorIoctl::VmCreate => 1,
            PanthorIoctl::VmDestroy => 2,
            PanthorIoctl::VmBind => 3,
            PanthorIoctl::VmGetState => 4,
            PanthorIoctl::BoCreate => 5,
            PanthorIoctl::BoMmapOffset => 6,
            PanthorIoctl::GroupCreate => 7,
            PanthorIoctl::GroupDestroy => 8,
            PanthorIoctl::GroupSubmit => 9,
            PanthorIoctl::GroupGetState => 10,
            PanthorIoctl::TilerHeapCreate => 11,
            PanthorIoctl::TilerHeapDestroy => 12,
            PanthorIoctl::BoSetLabel => 13,
            PanthorIoctl::SetUserMmioOffset => 14,
            PanthorIoctl::BoSync => 15,
            PanthorIoctl::BoQueryInfo => 16,
        }
    }

    /// Decode a numeric id. Ids past the grounded header are
    /// refused, not mapped to a guessed operation: a newer
    /// Mesa against this model must fail loudly.
    pub const fn from_id(id: u32) -> Option<PanthorIoctl> {
        match id {
            0 => Some(PanthorIoctl::DevQuery),
            1 => Some(PanthorIoctl::VmCreate),
            2 => Some(PanthorIoctl::VmDestroy),
            3 => Some(PanthorIoctl::VmBind),
            4 => Some(PanthorIoctl::VmGetState),
            5 => Some(PanthorIoctl::BoCreate),
            6 => Some(PanthorIoctl::BoMmapOffset),
            7 => Some(PanthorIoctl::GroupCreate),
            8 => Some(PanthorIoctl::GroupDestroy),
            9 => Some(PanthorIoctl::GroupSubmit),
            10 => Some(PanthorIoctl::GroupGetState),
            11 => Some(PanthorIoctl::TilerHeapCreate),
            12 => Some(PanthorIoctl::TilerHeapDestroy),
            13 => Some(PanthorIoctl::BoSetLabel),
            14 => Some(PanthorIoctl::SetUserMmioOffset),
            15 => Some(PanthorIoctl::BoSync),
            16 => Some(PanthorIoctl::BoQueryInfo),
            _ => None,
        }
    }

    /// Whether this model implements the operation's object
    /// semantics. The rest are named and id-grounded but
    /// refuse at the wiring seam until their slice lands;
    /// `SetUserMmioOffset` additionally needs the user-MMIO
    /// page policy, which is a silicon/security call.
    pub const fn modelled(self) -> bool {
        matches!(
            self,
            PanthorIoctl::VmCreate
                | PanthorIoctl::VmDestroy
                | PanthorIoctl::VmBind
                | PanthorIoctl::BoCreate
                | PanthorIoctl::GroupCreate
                | PanthorIoctl::GroupDestroy
                | PanthorIoctl::GroupSubmit
                | PanthorIoctl::TilerHeapCreate
        )
    }
}

/// `enum drm_panthor_dev_query_type` values, same grounding
/// as [`PanthorIoctl`]. Query payload structs are not
/// modelled: their fields are firmware/silicon facts.
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub enum DevQueryType {
    GpuInfo,
    CsifInfo,
    TimestampInfo,
    GroupPrioritiesInfo,
}

impl DevQueryType {
    /// Numeric `DRM_PANTHOR_DEV_QUERY_*` value.
    pub const fn value(self) -> u32 {
        match self {
            DevQueryType::GpuInfo => 0,
            DevQueryType::CsifInfo => 1,
            DevQueryType::TimestampInfo => 2,
            DevQueryType::GroupPrioritiesInfo => 3,
        }
    }

    /// Decode a query type; unknown values refuse.
    pub const fn from_value(value: u32) -> Option<DevQueryType> {
        match value {
            0 => Some(DevQueryType::GpuInfo),
            1 => Some(DevQueryType::CsifInfo),
            2 => Some(DevQueryType::TimestampInfo),
            3 => Some(DevQueryType::GroupPrioritiesInfo),
            _ => None,
        }
    }
}

/// One decoded `drm_panthor_sync_op` flags word
/// (`enum drm_panthor_sync_op_flags`, same grounding):
/// handle type in the low byte (0 = binary syncobj,
/// 1 = timeline syncobj), signal in bit 31, wait otherwise.
/// Every other bit is undefined in the grounded header and
/// refuses, per the header's padding/flags discipline.
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub struct SyncOpFlags {
    /// Timeline syncobj (vs binary).
    pub timeline: bool,
    /// Signal operation (vs wait).
    pub signal: bool,
}

/// Decode sync-op flags plus the timeline value rule: the
/// header makes `timeline_value` must-be-zero for binary
/// syncobjs, so a nonzero value there refuses.
pub fn decode_sync_op(flags: u32, timeline_value: u64) -> Result<SyncOpFlags, PanthorError> {
    const TYPE_MASK: u32 = 0xff;
    const SIGNAL: u32 = 1 << 31;
    if flags & !(TYPE_MASK | SIGNAL) != 0 {
        return Err(PanthorError::InvalidArgument);
    }
    let timeline = match flags & TYPE_MASK {
        0 => false,
        1 => true,
        _ => return Err(PanthorError::InvalidArgument),
    };
    if !timeline && timeline_value != 0 {
        return Err(PanthorError::InvalidArgument);
    }
    Ok(SyncOpFlags {
        timeline,
        signal: flags & SIGNAL != 0,
    })
}

/// Validate a `drm_panthor_obj_array` header (stride/count/
/// user pointer) before any copy-in: stride must cover at
/// least the known object size, a nonzero count needs a
/// non-null array, and stride*count must not overflow.
/// Returns the total byte length to copy. A stride larger
/// than the known size is the header's versioning mechanism
/// (newer userspace) and is admitted; smaller refuses.
pub fn validate_obj_array(
    stride: u32,
    count: u32,
    array: u64,
    known_size: u32,
) -> Result<u64, PanthorError> {
    if stride < known_size {
        return Err(PanthorError::InvalidArgument);
    }
    if count > 0 && array == 0 {
        return Err(PanthorError::InvalidArgument);
    }
    u64::from(stride)
        .checked_mul(u64::from(count))
        .ok_or(PanthorError::InvalidArgument)
}

/// Facts a probe must establish before this driver may claim
/// the GPU. Each field is owned by another lane; a missing
/// fact refuses the probe instead of being assumed.
#[derive(Clone, Copy, Debug, Default, PartialEq, Eq)]
pub struct ProbeFacts {
    /// A DT/platform node describing the GPU was found.
    /// (Compatible strings and reg/irq/clock lists are the
    /// platform lane's grounding, not asserted here.)
    pub platform_node_present: bool,
    /// GS201 clocks for the GPU are owned by the clock
    /// driver (#5677); never gate or enable unknown clocks.
    pub clocks_owned: bool,
    /// GPU power domain / rails are owned (#5679); ACPM owns
    /// DVFS rails on GS201 per that design.
    pub power_domain_owned: bool,
    /// Identity read from the GPU (silicon lane). `None`
    /// until then — host fixtures supply it explicitly.
    pub identity: Option<GpuIdentity>,
    /// CSF firmware blob present in the rootfs at
    /// [`firmware_path`]. Presence only; loading it into the
    /// MCU is the silicon lane.
    pub firmware_present: bool,
}

/// Why a probe was refused. Ordered by dependency: the first
/// missing prerequisite is the one reported.
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub enum ProbeRefusal {
    NoPlatformNode,
    ClocksNotOwned,
    PowerDomainNotOwned,
    IdentityUnread,
    NotCsfGeneration,
    UnknownModel,
    FirmwarePathUndeclared,
    /// Declared firmware arch, wrong model generation (e.g.
    /// G710 reporting the G610 `arch10.8`).
    FirmwareArchMismatch,
    FirmwareAbsent,
}

/// Admit a probe only when every prerequisite fact is
/// supplied and the identity is a named CSF model with a
/// declared firmware path. Fail-closed throughout.
pub fn probe_verdict(facts: ProbeFacts) -> Result<MaliModel, ProbeRefusal> {
    if !facts.platform_node_present {
        return Err(ProbeRefusal::NoPlatformNode);
    }
    if !facts.clocks_owned {
        return Err(ProbeRefusal::ClocksNotOwned);
    }
    if !facts.power_domain_owned {
        return Err(ProbeRefusal::PowerDomainNotOwned);
    }
    let identity = facts.identity.ok_or(ProbeRefusal::IdentityUnread)?;
    if !identity.is_csf_generation() {
        return Err(ProbeRefusal::NotCsfGeneration);
    }
    let model = identity.model();
    if model == MaliModel::Unknown {
        return Err(ProbeRefusal::UnknownModel);
    }
    match firmware_selection(identity) {
        Ok(_) => {}
        Err(FirmwareRefusal::ArchModelMismatch) => {
            return Err(ProbeRefusal::FirmwareArchMismatch);
        }
        Err(_) => return Err(ProbeRefusal::FirmwarePathUndeclared),
    }
    if !facts.firmware_present {
        return Err(ProbeRefusal::FirmwareAbsent);
    }
    Ok(model)
}

/// Device lifecycle. Transitions are guarded by
/// [`PanthorDevice::advance`]; there is no path to `Running`
/// that skips firmware, and a fault is terminal until reset
/// by a lane that owns the hardware sequence.
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub enum DeviceState {
    Unprobed,
    Identified,
    FirmwareLoaded,
    Running,
    Faulted,
}

#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub enum PanthorError {
    InvalidArgument,
    NotFound,
    AlreadyExists,
    WrongState,
    /// The operation needs a hardware path (MMIO, MCU
    /// mailbox, doorbell, page-table programming) that this
    /// slice deliberately does not implement.
    HardwarePathUnresolved,
    /// A prerequisite fact owned by another lane is missing.
    PrerequisiteMissing,
    /// The queue ring has no room for the submission batch;
    /// nothing was queued (backpressure, not a drop).
    QueueFull,
    /// Retirement was asked to pass a job whose in-sync
    /// dependencies are not yet signalled.
    SyncBlocked,
}

fn align_up(value: u64, align: u64) -> Option<u64> {
    value.checked_add(align - 1).map(|v| v & !(align - 1))
}

fn ranges_overlap(a_start: u64, a_len: u64, b_start: u64, b_len: u64) -> bool {
    a_start < b_start.saturating_add(b_len) && b_start < a_start.saturating_add(a_len)
}

/// Buffer-object creation request (Panthor `BO_CREATE` shape).
/// `exclusive_vm` mirrors the uAPI bit for BOs only ever
/// mapped into one VM, which lets submission skip
/// re-reservation; the model records it and enforces it on
/// bind.
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub struct BoCreate {
    pub size: u64,
    pub exclusive_vm: Option<u32>,
}

#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub struct BufferObject {
    pub handle: u32,
    /// Size rounded up to [`MODEL_PAGE_SIZE`].
    pub size: u64,
    pub exclusive_vm: Option<u32>,
}

/// Mapping protections for a VM bind. Numeric uAPI flag
/// values are unresolved (see [`PanthorIoctl`]).
#[derive(Clone, Copy, Debug, Default, PartialEq, Eq)]
pub struct MapProt {
    pub read: bool,
    pub write: bool,
    pub exec: bool,
}

/// One VM mapping of (part of) a BO.
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub struct VmMapping {
    pub va: u64,
    pub size: u64,
    pub bo: u32,
    pub bo_offset: u64,
    pub prot: MapProt,
}

/// VM bind operations (Panthor `VM_BIND` shape, including the
/// sync-only operation that is purely a synchronisation
/// point on the VM queue).
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub enum VmBindOp {
    Map(VmMapping),
    Unmap { va: u64, size: u64 },
    SyncOnly,
}

/// One access checked against a VM mapping. Read, write and
/// exec are checked separately: a write-only mapping does
/// not satisfy a read (command-stream fetch), and a readable
/// mapping does not satisfy an exec access.
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub enum VmAccess {
    Read,
    Write,
    Exec,
}

impl MapProt {
    pub const fn allows(self, access: VmAccess) -> bool {
        match access {
            VmAccess::Read => self.read,
            VmAccess::Write => self.write,
            VmAccess::Exec => self.exec,
        }
    }
}

/// Successful model translation of one VA: which BO backs
/// it, at what offset, with what protections. This is the
/// abstract result a page-table walk would produce; the PTE
/// format itself is unresolved hardware fact.
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub struct VmTranslation {
    pub bo: u32,
    pub bo_offset: u64,
    pub prot: MapProt,
}

/// Why a model translation faulted.
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub enum VmFault {
    /// No mapping covers the VA (includes VA beyond the
    /// VM's VA size).
    Unmapped,
    /// A mapping covers the VA but its protections refuse
    /// the access.
    Protection,
}

/// A GPU virtual address space. Mappings are kept sorted by
/// VA and non-overlapping; unmap may trim or split a mapping.
#[derive(Clone, Debug, PartialEq, Eq)]
pub struct GpuVm {
    pub id: u32,
    pub va_size: u64,
    mappings: Vec<VmMapping>,
}

impl GpuVm {
    fn new(id: u32, va_size: u64) -> Result<Self, PanthorError> {
        if va_size == 0 || va_size % MODEL_PAGE_SIZE != 0 {
            return Err(PanthorError::InvalidArgument);
        }
        Ok(Self {
            id,
            va_size,
            mappings: Vec::new(),
        })
    }

    pub fn mappings(&self) -> &[VmMapping] {
        &self.mappings
    }

    /// Mapping covering `[va, va + size)`, if any single
    /// mapping covers the whole range.
    pub fn covering(&self, va: u64, size: u64) -> Option<&VmMapping> {
        self.mappings
            .iter()
            .find(|m| va >= m.va && va.saturating_add(size) <= m.va.saturating_add(m.size))
    }

    /// Translate one VA for one access, as the GPU MMU
    /// would. The whole access is a single byte at `va`;
    /// range checks belong to [`GpuVm::covering`]. A fault
    /// is reported, never papered over with a default
    /// mapping.
    pub fn translate(&self, va: u64, access: VmAccess) -> Result<VmTranslation, VmFault> {
        if va >= self.va_size {
            return Err(VmFault::Unmapped);
        }
        let mapping = self
            .mappings
            .iter()
            .find(|m| va >= m.va && va < m.va.saturating_add(m.size))
            .ok_or(VmFault::Unmapped)?;
        if !mapping.prot.allows(access) {
            return Err(VmFault::Protection);
        }
        Ok(VmTranslation {
            bo: mapping.bo,
            bo_offset: mapping.bo_offset + (va - mapping.va),
            prot: mapping.prot,
        })
    }

    /// Total mapped bytes across all mappings (model
    /// accounting for fixtures; not a page-table size).
    pub fn mapped_bytes(&self) -> u64 {
        self.mappings.iter().map(|m| m.size).sum()
    }

    fn bind_map(&mut self, mapping: VmMapping, bo: &BufferObject) -> Result<(), PanthorError> {
        if mapping.size == 0
            || mapping.va % MODEL_PAGE_SIZE != 0
            || mapping.size % MODEL_PAGE_SIZE != 0
            || mapping.bo_offset % MODEL_PAGE_SIZE != 0
            || !mapping.prot.read && !mapping.prot.write && !mapping.prot.exec
        {
            return Err(PanthorError::InvalidArgument);
        }
        if mapping
            .va
            .checked_add(mapping.size)
            .is_none_or(|end| end > self.va_size)
            || mapping
                .bo_offset
                .checked_add(mapping.size)
                .is_none_or(|end| end > bo.size)
        {
            return Err(PanthorError::InvalidArgument);
        }
        if let Some(owner) = bo.exclusive_vm {
            if owner != self.id {
                return Err(PanthorError::InvalidArgument);
            }
        }
        if self
            .mappings
            .iter()
            .any(|m| ranges_overlap(mapping.va, mapping.size, m.va, m.size))
        {
            return Err(PanthorError::AlreadyExists);
        }
        let pos = self
            .mappings
            .iter()
            .position(|m| m.va > mapping.va)
            .unwrap_or(self.mappings.len());
        self.mappings.insert(pos, mapping);
        Ok(())
    }

    fn bind_unmap(&mut self, va: u64, size: u64) -> Result<(), PanthorError> {
        if size == 0
            || va % MODEL_PAGE_SIZE != 0
            || size % MODEL_PAGE_SIZE != 0
            || va.checked_add(size).is_none_or(|end| end > self.va_size)
        {
            return Err(PanthorError::InvalidArgument);
        }
        // Unmapping a range with no mapping is an error, not
        // a no-op: silently succeeding would hide a userspace
        // accounting bug and desync the page tables later.
        if !self
            .mappings
            .iter()
            .any(|m| ranges_overlap(va, size, m.va, m.size))
        {
            return Err(PanthorError::NotFound);
        }
        let end = va + size;
        let mut kept = Vec::new();
        for m in self.mappings.drain(..) {
            let m_end = m.va + m.size;
            if !ranges_overlap(va, size, m.va, m.size) {
                kept.push(m);
                continue;
            }
            if m.va < va {
                kept.push(VmMapping {
                    size: va - m.va,
                    ..m
                });
            }
            if m_end > end {
                kept.push(VmMapping {
                    va: end,
                    size: m_end - end,
                    bo_offset: m.bo_offset + (end - m.va),
                    ..m
                });
            }
        }
        self.mappings = kept;
        Ok(())
    }
}

/// Scheduling-group priority. Model ordering only; numeric
/// uAPI values are unresolved (see [`PanthorIoctl`]).
#[derive(Clone, Copy, Debug, PartialEq, Eq, PartialOrd, Ord)]
pub enum GroupPriority {
    Low,
    Medium,
    High,
    Realtime,
}

/// One command-stream queue within a group. The ring buffer
/// is where userspace writes command streams for the CSF
/// firmware to consume; its size must be a power of two so
/// producer/consumer indices wrap by masking.
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub struct QueueCreate {
    pub priority: GroupPriority,
    pub ring_size: u64,
}

#[derive(Clone, Debug, PartialEq, Eq)]
pub struct Queue {
    pub priority: GroupPriority,
    pub ring_size: u64,
    /// Jobs submitted and not yet retired (model accounting;
    /// retirement arrives via firmware completion later).
    pub pending_jobs: u64,
    /// Pending jobs in submission order. Retirement is
    /// in-order: a later job never retires past an earlier
    /// sync-blocked job on the same queue.
    pub pending: Vec<PendingJob>,
    /// Next per-queue submission sequence (starts at 1,
    /// never reused, survives fault/reset).
    pub next_seq: u64,
    /// Sequence of the most recently retired job, 0 if none.
    pub retired_seq: u64,
    /// Ring bytes held by pending jobs (stream sizes).
    pub ring_used: u64,
}

/// A scheduling group: the execution context Panthor backs a
/// Vulkan queue with. Bound to exactly one VM.
#[derive(Clone, Debug, PartialEq, Eq)]
pub struct Group {
    pub id: u32,
    pub vm_id: u32,
    pub priority: GroupPriority,
    pub queues: Vec<Queue>,
    /// Faulted groups refuse submission until reset; pending
    /// work is dropped and its out-syncs signalled on fault
    /// so waiters unblock instead of hanging.
    pub faulted: bool,
}

/// One submitted job: a command stream in the group's VM.
/// `stream_va`/`stream_size` must be covered by a readable
/// mapping — the firmware will fetch from there, so an
/// unmapped stream is refused at submit, not faulted later.
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub struct Job {
    pub queue_index: u32,
    pub stream_va: u64,
    pub stream_size: u64,
}

/// Slot counts the CSF firmware exposes (command-stream
/// group slots and per-group queue slots). These are
/// firmware-interface facts: `None` until the firmware lane
/// grounds them, and scheduling refuses without them rather
/// than inventing a count.
#[derive(Clone, Copy, Debug, Default, PartialEq, Eq)]
pub struct FirmwareSlots {
    pub max_groups: Option<u32>,
    pub max_queues_per_group: Option<u32>,
}

/// Abstract scheduling decision: which group/queue pairs may
/// occupy firmware slots now, highest priority first, and
/// which runnable groups got no slot (`deferred`, in the
/// same priority order — the preemption candidates when a
/// higher-priority group arrives or a slot frees).
#[derive(Clone, Debug, PartialEq, Eq)]
pub struct SchedulePlan {
    pub runnable: Vec<(u32, u32)>,
    pub deferred: Vec<u32>,
    /// Groups whose head job on every queue is sync-blocked:
    /// pending work exists but none may run yet.
    pub blocked: Vec<u32>,
}

/// A point on a timeline sync object: signalled once the
/// object's signalled sequence reaches `seq`.
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub struct SyncPoint {
    pub sync_id: u32,
    pub seq: u64,
}

/// One job in a submission batch, with Panthor-shaped sync
/// dependencies: the job may not run until every `in_syncs`
/// point is signalled, and retiring it signals `out_sync`
/// (a fresh point allocated at submit, returned in the
/// receipt). Numeric uAPI sync layouts are unresolved; this
/// is the model semantics only.
#[derive(Clone, Debug, PartialEq, Eq)]
pub struct JobSubmission {
    pub job: Job,
    pub in_syncs: Vec<SyncPoint>,
    pub out_sync: Option<u32>,
}

/// What a successful submission allocated: per-queue
/// sequence and the out-sync point retirement will signal.
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub struct SubmitReceipt {
    pub queue_index: u32,
    pub seq: u64,
    pub out_sync: Option<SyncPoint>,
}

/// A queued job awaiting retirement.
#[derive(Clone, Debug, PartialEq, Eq)]
pub struct PendingJob {
    pub seq: u64,
    pub stream_size: u64,
    pub in_syncs: Vec<SyncPoint>,
    pub out_sync: Option<SyncPoint>,
}

/// Timeline sync object. Signalling is monotonic: moving
/// the signalled sequence backwards is refused.
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub struct TimelineSync {
    pub id: u32,
    pub signalled_seq: u64,
    next_seq: u64,
}

/// Tiler heap creation request (Panthor `TILER_HEAP_CREATE`
/// shape): a heap BO the tiler allocates from, bound in a VM.
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub struct TilerHeapCreate {
    pub vm_id: u32,
    pub size: u64,
}

/// Devfreq request. Operating points are platform/ACPM facts
/// supplied by the caller; this model invents no frequency
/// or voltage and refuses without trusted thermal readout
/// (#5691) and an ACPM transport (#5679).
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub struct DevfreqRequest {
    pub target_hz: u64,
    pub thermal_readout_trusted: bool,
    pub acpm_transport_present: bool,
}

/// The driver model: object tables plus lifecycle state.
/// Handles are monotonically assigned and never reused, so a
/// stale handle can never alias a new object.
#[derive(Clone, Debug)]
pub struct PanthorDevice {
    state: DeviceState,
    model: Option<MaliModel>,
    /// Firmware path selected at probe from the reported
    /// GPU_ID arch; `None` until probed.
    firmware_path: Option<String>,
    next_handle: u32,
    bos: Vec<BufferObject>,
    vms: Vec<GpuVm>,
    groups: Vec<Group>,
    tiler_heaps: Vec<(u32, TilerHeapCreate)>,
    syncs: Vec<TimelineSync>,
}

impl Default for PanthorDevice {
    fn default() -> Self {
        Self::new()
    }
}

impl PanthorDevice {
    pub const fn new() -> Self {
        Self {
            state: DeviceState::Unprobed,
            model: None,
            firmware_path: None,
            next_handle: 1,
            bos: Vec::new(),
            vms: Vec::new(),
            groups: Vec::new(),
            tiler_heaps: Vec::new(),
            syncs: Vec::new(),
        }
    }

    pub const fn state(&self) -> DeviceState {
        self.state
    }

    pub const fn model(&self) -> Option<MaliModel> {
        self.model
    }

    /// CSF firmware path chosen at probe, from the arch the
    /// GPU reported. The silicon lane loads exactly this
    /// path; it never re-derives one from the model name.
    pub fn firmware_path(&self) -> Option<&str> {
        self.firmware_path.as_deref()
    }

    fn alloc_handle(&mut self) -> u32 {
        let handle = self.next_handle;
        self.next_handle = self.next_handle.saturating_add(1);
        handle
    }

    /// Probe admission: records the model, moves to
    /// `Identified`. Does not touch hardware.
    pub fn probe(&mut self, facts: ProbeFacts) -> Result<MaliModel, ProbeRefusal> {
        let model = probe_verdict(facts)?;
        // probe_verdict admitted only a selectable identity,
        // so this cannot refuse; record the exact path the
        // firmware lane must load.
        let identity = facts.identity.ok_or(ProbeRefusal::IdentityUnread)?;
        self.firmware_path = firmware_path(identity);
        self.model = Some(model);
        self.state = DeviceState::Identified;
        Ok(model)
    }

    /// Guarded lifecycle transitions. `FirmwareLoaded` and
    /// `Running` additionally require the caller to assert
    /// the hardware sequence happened (`hardware_done`);
    /// this model cannot perform or verify it, so without
    /// that assertion the transition is refused as
    /// unresolved rather than faked.
    pub fn advance(&mut self, to: DeviceState, hardware_done: bool) -> Result<(), PanthorError> {
        let legal = matches!(
            (self.state, to),
            (DeviceState::Identified, DeviceState::FirmwareLoaded)
                | (DeviceState::FirmwareLoaded, DeviceState::Running)
                | (_, DeviceState::Faulted)
        );
        if !legal {
            return Err(PanthorError::WrongState);
        }
        if to != DeviceState::Faulted && !hardware_done {
            return Err(PanthorError::HardwarePathUnresolved);
        }
        self.state = to;
        Ok(())
    }

    fn require_identified(&self) -> Result<(), PanthorError> {
        match self.state {
            DeviceState::Unprobed | DeviceState::Faulted => Err(PanthorError::WrongState),
            _ => Ok(()),
        }
    }

    pub fn bo_create(&mut self, req: BoCreate) -> Result<u32, PanthorError> {
        self.require_identified()?;
        if req.size == 0 {
            return Err(PanthorError::InvalidArgument);
        }
        if let Some(vm) = req.exclusive_vm {
            if !self.vms.iter().any(|v| v.id == vm) {
                return Err(PanthorError::NotFound);
            }
        }
        let size = align_up(req.size, MODEL_PAGE_SIZE).ok_or(PanthorError::InvalidArgument)?;
        let handle = self.alloc_handle();
        self.bos.push(BufferObject {
            handle,
            size,
            exclusive_vm: req.exclusive_vm,
        });
        Ok(handle)
    }

    pub fn bo(&self, handle: u32) -> Option<&BufferObject> {
        self.bos.iter().find(|b| b.handle == handle)
    }

    pub fn vm_create(&mut self, va_size: u64) -> Result<u32, PanthorError> {
        self.require_identified()?;
        let id = self.alloc_handle();
        self.vms.push(GpuVm::new(id, va_size)?);
        Ok(id)
    }

    pub fn vm(&self, id: u32) -> Option<&GpuVm> {
        self.vms.iter().find(|v| v.id == id)
    }

    pub fn vm_destroy(&mut self, id: u32) -> Result<(), PanthorError> {
        // A VM with live groups cannot be destroyed under
        // them; groups must go first, as in Panthor.
        if self.groups.iter().any(|g| g.vm_id == id) {
            return Err(PanthorError::WrongState);
        }
        let pos = self
            .vms
            .iter()
            .position(|v| v.id == id)
            .ok_or(PanthorError::NotFound)?;
        self.vms.remove(pos);
        Ok(())
    }

    pub fn vm_bind(&mut self, vm_id: u32, op: VmBindOp) -> Result<(), PanthorError> {
        self.require_identified()?;
        match op {
            VmBindOp::SyncOnly => {
                if self.vm(vm_id).is_none() {
                    return Err(PanthorError::NotFound);
                }
                Ok(())
            }
            VmBindOp::Map(mapping) => {
                let bo = *self.bo(mapping.bo).ok_or(PanthorError::NotFound)?;
                let vm = self
                    .vms
                    .iter_mut()
                    .find(|v| v.id == vm_id)
                    .ok_or(PanthorError::NotFound)?;
                vm.bind_map(mapping, &bo)
            }
            VmBindOp::Unmap { va, size } => {
                let vm = self
                    .vms
                    .iter_mut()
                    .find(|v| v.id == vm_id)
                    .ok_or(PanthorError::NotFound)?;
                vm.bind_unmap(va, size)
            }
        }
    }

    /// Model MMU translation in a VM (see
    /// [`GpuVm::translate`]). Unknown VM is `NotFound`; a
    /// faulting VA is the fault, not an error conflated
    /// with it.
    pub fn vm_translate(
        &self,
        vm_id: u32,
        va: u64,
        access: VmAccess,
    ) -> Result<Result<VmTranslation, VmFault>, PanthorError> {
        self.require_identified()?;
        let vm = self.vm(vm_id).ok_or(PanthorError::NotFound)?;
        Ok(vm.translate(va, access))
    }

    pub fn group_create(
        &mut self,
        vm_id: u32,
        priority: GroupPriority,
        queues: &[QueueCreate],
    ) -> Result<u32, PanthorError> {
        self.require_identified()?;
        if self.vm(vm_id).is_none() {
            return Err(PanthorError::NotFound);
        }
        if queues.is_empty() {
            return Err(PanthorError::InvalidArgument);
        }
        for q in queues {
            if q.ring_size < MODEL_PAGE_SIZE || !q.ring_size.is_power_of_two() {
                return Err(PanthorError::InvalidArgument);
            }
        }
        let id = self.alloc_handle();
        self.groups.push(Group {
            id,
            vm_id,
            priority,
            faulted: false,
            queues: queues
                .iter()
                .map(|q| Queue {
                    priority: q.priority,
                    ring_size: q.ring_size,
                    pending_jobs: 0,
                    pending: Vec::new(),
                    next_seq: 1,
                    retired_seq: 0,
                    ring_used: 0,
                })
                .collect(),
        });
        Ok(id)
    }

    pub fn group(&self, id: u32) -> Option<&Group> {
        self.groups.iter().find(|g| g.id == id)
    }

    pub fn group_destroy(&mut self, id: u32) -> Result<(), PanthorError> {
        let pos = self
            .groups
            .iter()
            .position(|g| g.id == id)
            .ok_or(PanthorError::NotFound)?;
        if self.groups[pos].queues.iter().any(|q| q.pending_jobs > 0) {
            return Err(PanthorError::WrongState);
        }
        self.groups.remove(pos);
        Ok(())
    }

    /// Create a timeline sync object (see [`TimelineSync`]).
    pub fn sync_create(&mut self) -> Result<u32, PanthorError> {
        self.require_identified()?;
        let id = self.alloc_handle();
        self.syncs.push(TimelineSync {
            id,
            signalled_seq: 0,
            next_seq: 1,
        });
        Ok(id)
    }

    pub fn sync_signalled(&self, id: u32) -> Option<u64> {
        self.syncs
            .iter()
            .find(|s| s.id == id)
            .map(|s| s.signalled_seq)
    }

    /// Signal a timeline up to `seq`. Monotonic only;
    /// signalling an already-signalled point is a no-op.
    pub fn sync_signal(&mut self, id: u32, seq: u64) -> Result<(), PanthorError> {
        let sync = self
            .syncs
            .iter_mut()
            .find(|s| s.id == id)
            .ok_or(PanthorError::NotFound)?;
        if seq > sync.signalled_seq {
            sync.signalled_seq = seq;
        }
        Ok(())
    }

    fn sync_satisfied(&self, point: SyncPoint) -> bool {
        self.sync_signalled(point.sync_id)
            .is_some_and(|signalled| signalled >= point.seq)
    }

    /// Validate and account a job submission batch.
    /// Accounting is model-only: actually ringing a doorbell
    /// needs the firmware running on hardware, so a device
    /// that is not `Running` refuses with
    /// [`PanthorError::HardwarePathUnresolved`] after
    /// validation, and nothing is queued. Batches are
    /// atomic: every job, sync reference and ring-capacity
    /// check passes before any job is queued, so a refused
    /// batch leaves no partial submission behind.
    pub fn group_submit_jobs(
        &mut self,
        group_id: u32,
        submissions: &[JobSubmission],
    ) -> Result<Vec<SubmitReceipt>, PanthorError> {
        self.require_identified()?;
        if submissions.is_empty() {
            return Err(PanthorError::InvalidArgument);
        }
        let group = self.group(group_id).ok_or(PanthorError::NotFound)?;
        if group.faulted {
            return Err(PanthorError::WrongState);
        }
        let vm = self.vm(group.vm_id).ok_or(PanthorError::NotFound)?;
        // Per-queue ring bytes this batch would add.
        let mut added: Vec<(usize, u64)> = Vec::new();
        for sub in submissions {
            let job = sub.job;
            if job.queue_index as usize >= group.queues.len() || job.stream_size == 0 {
                return Err(PanthorError::InvalidArgument);
            }
            match vm.covering(job.stream_va, job.stream_size) {
                Some(m) if m.prot.read => {}
                _ => return Err(PanthorError::InvalidArgument),
            }
            for point in &sub.in_syncs {
                if self.sync_signalled(point.sync_id).is_none() {
                    return Err(PanthorError::NotFound);
                }
            }
            if let Some(id) = sub.out_sync {
                if self.sync_signalled(id).is_none() {
                    return Err(PanthorError::NotFound);
                }
            }
            let idx = job.queue_index as usize;
            match added.iter_mut().find(|(i, _)| *i == idx) {
                Some((_, bytes)) => *bytes = bytes.saturating_add(job.stream_size),
                None => added.push((idx, job.stream_size)),
            }
        }
        for (idx, bytes) in &added {
            let queue = &group.queues[*idx];
            if queue.ring_used.saturating_add(*bytes) > queue.ring_size {
                return Err(PanthorError::QueueFull);
            }
        }
        if self.state != DeviceState::Running {
            return Err(PanthorError::HardwarePathUnresolved);
        }
        let mut receipts = Vec::new();
        for sub in submissions {
            let out_sync = sub.out_sync.map(|id| {
                let sync = self
                    .syncs
                    .iter_mut()
                    .find(|s| s.id == id)
                    .expect("validated above");
                let seq = sync.next_seq;
                sync.next_seq = sync.next_seq.saturating_add(1);
                SyncPoint { sync_id: id, seq }
            });
            let group = self
                .groups
                .iter_mut()
                .find(|g| g.id == group_id)
                .ok_or(PanthorError::NotFound)?;
            let queue = &mut group.queues[sub.job.queue_index as usize];
            let seq = queue.next_seq;
            queue.next_seq = queue.next_seq.saturating_add(1);
            queue.ring_used += sub.job.stream_size;
            queue.pending_jobs = queue.pending_jobs.saturating_add(1);
            queue.pending.push(PendingJob {
                seq,
                stream_size: sub.job.stream_size,
                in_syncs: sub.in_syncs.clone(),
                out_sync,
            });
            receipts.push(SubmitReceipt {
                queue_index: sub.job.queue_index,
                seq,
                out_sync,
            });
        }
        Ok(receipts)
    }

    /// Plain submission without sync dependencies.
    pub fn group_submit(&mut self, group_id: u32, jobs: &[Job]) -> Result<(), PanthorError> {
        let submissions: Vec<JobSubmission> = jobs
            .iter()
            .map(|&job| JobSubmission {
                job,
                in_syncs: Vec::new(),
                out_sync: None,
            })
            .collect();
        self.group_submit_jobs(group_id, &submissions).map(|_| ())
    }

    /// Model job retirement (firmware completion in the real
    /// path), in submission order. Retiring past a
    /// sync-blocked head job refuses with
    /// [`PanthorError::SyncBlocked`] and retires nothing;
    /// retiring more than pending is `InvalidArgument`.
    /// Retired jobs free ring bytes and signal out-syncs.
    pub fn queue_retire(
        &mut self,
        group_id: u32,
        queue_index: u32,
        count: u64,
    ) -> Result<(), PanthorError> {
        // Check retireability before mutating anything.
        let group = self.group(group_id).ok_or(PanthorError::NotFound)?;
        let queue = group
            .queues
            .get(queue_index as usize)
            .ok_or(PanthorError::InvalidArgument)?;
        if count > queue.pending_jobs {
            return Err(PanthorError::InvalidArgument);
        }
        for job in queue.pending.iter().take(count as usize) {
            if !job.in_syncs.iter().all(|&p| self.sync_satisfied(p)) {
                return Err(PanthorError::SyncBlocked);
            }
        }
        let mut signal: Vec<SyncPoint> = Vec::new();
        let group = self
            .groups
            .iter_mut()
            .find(|g| g.id == group_id)
            .ok_or(PanthorError::NotFound)?;
        let queue = &mut group.queues[queue_index as usize];
        for _ in 0..count {
            let job = queue.pending.remove(0);
            queue.ring_used -= job.stream_size;
            queue.pending_jobs -= 1;
            queue.retired_seq = job.seq;
            if let Some(point) = job.out_sync {
                signal.push(point);
            }
        }
        for point in signal {
            self.sync_signal(point.sync_id, point.seq)?;
        }
        Ok(())
    }

    /// Fault a group (firmware-reported error in the real
    /// path): drop pending jobs, free ring bytes, signal
    /// their out-syncs so dependents unblock, and refuse
    /// further submission until [`PanthorDevice::group_reset`].
    /// Returns the number of dropped jobs.
    pub fn group_fault(&mut self, group_id: u32) -> Result<u64, PanthorError> {
        let mut signal: Vec<SyncPoint> = Vec::new();
        let mut dropped = 0u64;
        let group = self
            .groups
            .iter_mut()
            .find(|g| g.id == group_id)
            .ok_or(PanthorError::NotFound)?;
        group.faulted = true;
        for queue in &mut group.queues {
            for job in queue.pending.drain(..) {
                dropped += 1;
                if let Some(point) = job.out_sync {
                    signal.push(point);
                }
            }
            queue.pending_jobs = 0;
            queue.ring_used = 0;
        }
        for point in signal {
            self.sync_signal(point.sync_id, point.seq)?;
        }
        Ok(dropped)
    }

    /// Reset a faulted group back to submittable. Sequence
    /// numbers are not reused across the reset.
    pub fn group_reset(&mut self, group_id: u32) -> Result<(), PanthorError> {
        let group = self
            .groups
            .iter_mut()
            .find(|g| g.id == group_id)
            .ok_or(PanthorError::NotFound)?;
        if !group.faulted {
            return Err(PanthorError::WrongState);
        }
        group.faulted = false;
        Ok(())
    }

    /// Pick which group/queue pairs occupy firmware slots.
    /// Refuses until the firmware lane supplies slot counts;
    /// a supplied count of zero is a broken firmware fact,
    /// not an empty plan, and refuses the same way. Groups
    /// with no pending work are not runnable; runnable
    /// groups past the slot cap are reported `deferred`.
    /// Within a group, queues occupy slots highest queue
    /// priority first.
    pub fn schedule(&self, slots: FirmwareSlots) -> Result<SchedulePlan, PanthorError> {
        self.require_identified()?;
        let max_groups = slots
            .max_groups
            .filter(|&n| n > 0)
            .ok_or(PanthorError::PrerequisiteMissing)?;
        let max_queues = slots
            .max_queues_per_group
            .filter(|&n| n > 0)
            .ok_or(PanthorError::PrerequisiteMissing)?;
        let queue_runnable = |q: &Queue| {
            q.pending
                .first()
                .is_some_and(|job| job.in_syncs.iter().all(|&p| self.sync_satisfied(p)))
        };
        let mut blocked: Vec<u32> = self
            .groups
            .iter()
            .filter(|g| {
                !g.faulted
                    && g.queues.iter().any(|q| q.pending_jobs > 0)
                    && !g.queues.iter().any(&queue_runnable)
            })
            .map(|g| g.id)
            .collect();
        blocked.sort_unstable();
        let mut runnable: Vec<&Group> = self
            .groups
            .iter()
            .filter(|g| !g.faulted && g.queues.iter().any(&queue_runnable))
            .collect();
        // Highest priority first; creation order breaks ties
        // so the plan is deterministic for fixtures.
        runnable.sort_by(|a, b| b.priority.cmp(&a.priority).then(a.id.cmp(&b.id)));
        let mut plan = Vec::new();
        let mut deferred = Vec::new();
        for (rank, group) in runnable.into_iter().enumerate() {
            if rank >= max_groups as usize {
                deferred.push(group.id);
                continue;
            }
            let mut queues: Vec<(u32, &Queue)> = group
                .queues
                .iter()
                .enumerate()
                .filter(|(_, q)| queue_runnable(q))
                .map(|(index, q)| (index as u32, q))
                .collect();
            queues.sort_by(|a, b| b.1.priority.cmp(&a.1.priority).then(a.0.cmp(&b.0)));
            for (index, _) in queues.into_iter().take(max_queues as usize) {
                plan.push((group.id, index));
            }
        }
        Ok(SchedulePlan {
            runnable: plan,
            deferred,
            blocked,
        })
    }

    pub fn tiler_heap_create(&mut self, req: TilerHeapCreate) -> Result<u32, PanthorError> {
        self.require_identified()?;
        if self.vm(req.vm_id).is_none() {
            return Err(PanthorError::NotFound);
        }
        if req.size == 0 || req.size % MODEL_PAGE_SIZE != 0 {
            return Err(PanthorError::InvalidArgument);
        }
        let id = self.alloc_handle();
        self.tiler_heaps.push((id, req));
        Ok(id)
    }

    /// Devfreq gate: no trusted thermal readout or no ACPM
    /// transport, no frequency change. Even with both, the
    /// actual rail/clock programming is ACPM's and this
    /// model only admits the request.
    pub fn devfreq_admit(&self, req: DevfreqRequest) -> Result<(), PanthorError> {
        self.require_identified()?;
        if req.target_hz == 0 {
            return Err(PanthorError::InvalidArgument);
        }
        if !req.thermal_readout_trusted || !req.acpm_transport_present {
            return Err(PanthorError::PrerequisiteMissing);
        }
        Ok(())
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    fn g710(arch_minor: u16) -> GpuIdentity {
        GpuIdentity {
            arch_major: 10,
            arch_minor,
            product_major: 10,
            product_minor: 2,
        }
    }

    fn admitted() -> PanthorDevice {
        let mut dev = PanthorDevice::new();
        dev.probe(ProbeFacts {
            platform_node_present: true,
            clocks_owned: true,
            power_domain_owned: true,
            identity: Some(g710(12)),
            firmware_present: true,
        })
        .unwrap();
        dev
    }

    #[test]
    fn model_names_match_panthor_product_ids() {
        assert_eq!(g710(12).model(), MaliModel::G710);
        let g610 = GpuIdentity {
            product_minor: 7,
            ..g710(8)
        };
        assert_eq!(g610.model(), MaliModel::G610);
        let unknown = GpuIdentity {
            product_minor: 99,
            ..g710(12)
        };
        assert_eq!(unknown.model(), MaliModel::Unknown);
    }

    #[test]
    fn firmware_path_uses_supplied_arch_only() {
        assert_eq!(
            firmware_path(g710(12)).as_deref(),
            Some("arm/mali/arch10.12/mali_csffw.bin")
        );
        assert_eq!(
            firmware_path(g710(10)).as_deref(),
            Some("arm/mali/arch10.10/mali_csffw.bin")
        );
        // arch10.8 is the G610 generation: a G710 reporting
        // it is a mismatch, refused — never loaded.
        assert_eq!(firmware_path(g710(8)), None);
        // Undeclared arch minor: refuse rather than guess.
        assert_eq!(firmware_path(g710(9)), None);
        let old = GpuIdentity {
            arch_major: 9,
            ..g710(8)
        };
        assert_eq!(firmware_path(old), None);
    }

    #[test]
    fn firmware_selection_refuses_unknown_and_mismatched() {
        // G610 at its own arch is the one arch10.8 case.
        let g610 = GpuIdentity {
            product_minor: 7,
            ..g710(8)
        };
        let sel = firmware_selection(g610).unwrap();
        assert_eq!(sel.model, MaliModel::G610);
        assert_eq!(sel.path, "arm/mali/arch10.8/mali_csffw.bin");
        // Every cross-generation pairing refuses as mismatch.
        for (minor, arch) in [(2, 8), (3, 8), (4, 8), (7, 10), (7, 12)] {
            let id = GpuIdentity {
                product_minor: minor,
                ..g710(arch)
            };
            assert_eq!(
                firmware_selection(id),
                Err(FirmwareRefusal::ArchModelMismatch),
                "product_minor={minor} arch10.{arch}"
            );
        }
        // Unknown model refuses even at a declared arch.
        let unknown = GpuIdentity {
            product_minor: 99,
            ..g710(12)
        };
        assert_eq!(
            firmware_selection(unknown),
            Err(FirmwareRefusal::UnknownModel)
        );
        // Undeclared minors and future majors refuse; the
        // table is updated with evidence, not widened here.
        assert_eq!(
            firmware_selection(g710(9)),
            Err(FirmwareRefusal::ArchUndeclared)
        );
        assert_eq!(
            firmware_selection(GpuIdentity {
                arch_major: 11,
                ..g710(0)
            }),
            Err(FirmwareRefusal::ArchUndeclared)
        );
        assert_eq!(
            firmware_selection(GpuIdentity {
                arch_major: 9,
                ..g710(8)
            }),
            Err(FirmwareRefusal::NotCsfGeneration)
        );
        // G510/G310 share the G710 candidate arches.
        for minor in [3, 4] {
            for arch in [10, 12] {
                let id = GpuIdentity {
                    product_minor: minor,
                    ..g710(arch)
                };
                assert!(firmware_selection(id).is_ok());
            }
        }
    }

    #[test]
    fn probe_records_selected_firmware_path_and_refuses_mismatch() {
        let dev = admitted();
        assert_eq!(
            dev.firmware_path(),
            Some("arm/mali/arch10.12/mali_csffw.bin")
        );
        let full = ProbeFacts {
            platform_node_present: true,
            clocks_owned: true,
            power_domain_owned: true,
            identity: Some(g710(8)),
            firmware_present: true,
        };
        assert_eq!(probe_verdict(full), Err(ProbeRefusal::FirmwareArchMismatch));
        assert_eq!(
            probe_verdict(ProbeFacts {
                identity: Some(g710(9)),
                ..full
            }),
            Err(ProbeRefusal::FirmwarePathUndeclared)
        );
    }

    #[test]
    fn probe_refuses_each_missing_prerequisite() {
        let full = ProbeFacts {
            platform_node_present: true,
            clocks_owned: true,
            power_domain_owned: true,
            identity: Some(g710(12)),
            firmware_present: true,
        };
        assert_eq!(probe_verdict(full), Ok(MaliModel::G710));
        assert_eq!(
            probe_verdict(ProbeFacts {
                platform_node_present: false,
                ..full
            }),
            Err(ProbeRefusal::NoPlatformNode)
        );
        assert_eq!(
            probe_verdict(ProbeFacts {
                clocks_owned: false,
                ..full
            }),
            Err(ProbeRefusal::ClocksNotOwned)
        );
        assert_eq!(
            probe_verdict(ProbeFacts {
                power_domain_owned: false,
                ..full
            }),
            Err(ProbeRefusal::PowerDomainNotOwned)
        );
        assert_eq!(
            probe_verdict(ProbeFacts {
                identity: None,
                ..full
            }),
            Err(ProbeRefusal::IdentityUnread)
        );
        assert_eq!(
            probe_verdict(ProbeFacts {
                firmware_present: false,
                ..full
            }),
            Err(ProbeRefusal::FirmwareAbsent)
        );
        assert_eq!(
            probe_verdict(ProbeFacts::default()),
            Err(ProbeRefusal::NoPlatformNode)
        );
    }

    #[test]
    fn lifecycle_cannot_skip_firmware_or_fake_hardware() {
        let mut dev = admitted();
        assert_eq!(dev.state(), DeviceState::Identified);
        assert_eq!(
            dev.advance(DeviceState::Running, true),
            Err(PanthorError::WrongState)
        );
        assert_eq!(
            dev.advance(DeviceState::FirmwareLoaded, false),
            Err(PanthorError::HardwarePathUnresolved)
        );
        dev.advance(DeviceState::FirmwareLoaded, true).unwrap();
        dev.advance(DeviceState::Running, true).unwrap();
        dev.advance(DeviceState::Faulted, false).unwrap();
        assert_eq!(
            dev.bo_create(BoCreate {
                size: MODEL_PAGE_SIZE,
                exclusive_vm: None,
            }),
            Err(PanthorError::WrongState)
        );
    }

    #[test]
    fn bo_create_rounds_up_and_rejects_zero_and_overflow() {
        let mut dev = admitted();
        let bo = dev
            .bo_create(BoCreate {
                size: MODEL_PAGE_SIZE + 1,
                exclusive_vm: None,
            })
            .unwrap();
        assert_eq!(dev.bo(bo).unwrap().size, 2 * MODEL_PAGE_SIZE);
        assert_eq!(
            dev.bo_create(BoCreate {
                size: 0,
                exclusive_vm: None,
            }),
            Err(PanthorError::InvalidArgument)
        );
        assert_eq!(
            dev.bo_create(BoCreate {
                size: u64::MAX,
                exclusive_vm: None,
            }),
            Err(PanthorError::InvalidArgument)
        );
    }

    fn vm_with_bo(dev: &mut PanthorDevice) -> (u32, u32) {
        let vm = dev.vm_create(1 << 32).unwrap();
        let bo = dev
            .bo_create(BoCreate {
                size: 4 * MODEL_PAGE_SIZE,
                exclusive_vm: None,
            })
            .unwrap();
        (vm, bo)
    }

    fn mapping(bo: u32, va: u64, size: u64) -> VmBindOp {
        VmBindOp::Map(VmMapping {
            va,
            size,
            bo,
            bo_offset: 0,
            prot: MapProt {
                read: true,
                write: true,
                exec: false,
            },
        })
    }

    #[test]
    fn vm_bind_map_unmap_split_and_overlap() {
        let mut dev = admitted();
        let (vm, bo) = vm_with_bo(&mut dev);
        dev.vm_bind(vm, mapping(bo, 0x1_0000, 4 * MODEL_PAGE_SIZE))
            .unwrap();
        // Overlap refused.
        assert_eq!(
            dev.vm_bind(vm, mapping(bo, 0x1_1000, MODEL_PAGE_SIZE)),
            Err(PanthorError::AlreadyExists)
        );
        // Unmap the middle: mapping splits, offsets adjust.
        dev.vm_bind(
            vm,
            VmBindOp::Unmap {
                va: 0x1_1000,
                size: 2 * MODEL_PAGE_SIZE,
            },
        )
        .unwrap();
        let maps = dev.vm(vm).unwrap().mappings();
        assert_eq!(maps.len(), 2);
        assert_eq!(maps[0].size, MODEL_PAGE_SIZE);
        assert_eq!(maps[1].va, 0x1_3000);
        assert_eq!(maps[1].bo_offset, 3 * MODEL_PAGE_SIZE);
        // Unmapping nothing is an error; sync-only is fine.
        assert_eq!(
            dev.vm_bind(
                vm,
                VmBindOp::Unmap {
                    va: 0x2_0000,
                    size: MODEL_PAGE_SIZE,
                },
            ),
            Err(PanthorError::NotFound)
        );
        dev.vm_bind(vm, VmBindOp::SyncOnly).unwrap();
    }

    #[test]
    fn vm_bind_rejects_out_of_range_and_exclusive_mismatch() {
        let mut dev = admitted();
        let (vm, bo) = vm_with_bo(&mut dev);
        // Beyond VA size.
        assert_eq!(
            dev.vm_bind(
                vm,
                mapping(bo, (1 << 32) - MODEL_PAGE_SIZE, 2 * MODEL_PAGE_SIZE)
            ),
            Err(PanthorError::InvalidArgument)
        );
        // Beyond BO size.
        assert_eq!(
            dev.vm_bind(vm, mapping(bo, 0, 5 * MODEL_PAGE_SIZE)),
            Err(PanthorError::InvalidArgument)
        );
        // Unaligned VA.
        assert_eq!(
            dev.vm_bind(vm, mapping(bo, 0x800, MODEL_PAGE_SIZE)),
            Err(PanthorError::InvalidArgument)
        );
        // Exclusive-VM BO bound into another VM.
        let other = dev.vm_create(1 << 32).unwrap();
        let excl = dev
            .bo_create(BoCreate {
                size: MODEL_PAGE_SIZE,
                exclusive_vm: Some(vm),
            })
            .unwrap();
        assert_eq!(
            dev.vm_bind(other, mapping(excl, 0, MODEL_PAGE_SIZE)),
            Err(PanthorError::InvalidArgument)
        );
        dev.vm_bind(vm, mapping(excl, 0, MODEL_PAGE_SIZE)).unwrap();
    }

    #[test]
    fn group_submit_validates_stream_and_needs_running() {
        let mut dev = admitted();
        let (vm, bo) = vm_with_bo(&mut dev);
        dev.vm_bind(vm, mapping(bo, 0x1_0000, 4 * MODEL_PAGE_SIZE))
            .unwrap();
        // Ring holds both page-sized jobs submitted below.
        let group = dev
            .group_create(
                vm,
                GroupPriority::Medium,
                &[QueueCreate {
                    priority: GroupPriority::Medium,
                    ring_size: 2 * MODEL_PAGE_SIZE,
                }],
            )
            .unwrap();
        let job = Job {
            queue_index: 0,
            stream_va: 0x1_0000,
            stream_size: MODEL_PAGE_SIZE,
        };
        // Valid job, but firmware is not running: refuse
        // rather than pretend submission happened.
        assert_eq!(
            dev.group_submit(group, &[job]),
            Err(PanthorError::HardwarePathUnresolved)
        );
        assert_eq!(dev.group(group).unwrap().queues[0].pending_jobs, 0);
        // Unmapped stream refused even before state check.
        let bad = Job {
            stream_va: 0x9_0000,
            ..job
        };
        assert_eq!(
            dev.group_submit(group, &[bad]),
            Err(PanthorError::InvalidArgument)
        );
        dev.advance(DeviceState::FirmwareLoaded, true).unwrap();
        dev.advance(DeviceState::Running, true).unwrap();
        dev.group_submit(group, &[job, job]).unwrap();
        assert_eq!(dev.group(group).unwrap().queues[0].pending_jobs, 2);
        // Group with pending work cannot be destroyed, and
        // its VM cannot be destroyed under it.
        assert_eq!(dev.group_destroy(group), Err(PanthorError::WrongState));
        assert_eq!(dev.vm_destroy(vm), Err(PanthorError::WrongState));
        dev.queue_retire(group, 0, 2).unwrap();
        assert_eq!(
            dev.queue_retire(group, 0, 1),
            Err(PanthorError::InvalidArgument)
        );
        dev.group_destroy(group).unwrap();
        dev.vm_destroy(vm).unwrap();
    }

    #[test]
    fn group_create_rejects_bad_queues() {
        let mut dev = admitted();
        let (vm, _bo) = vm_with_bo(&mut dev);
        assert_eq!(
            dev.group_create(vm, GroupPriority::Low, &[]),
            Err(PanthorError::InvalidArgument)
        );
        assert_eq!(
            dev.group_create(
                vm,
                GroupPriority::Low,
                &[QueueCreate {
                    priority: GroupPriority::Low,
                    ring_size: MODEL_PAGE_SIZE + MODEL_PAGE_SIZE / 2,
                }],
            ),
            Err(PanthorError::InvalidArgument)
        );
        assert_eq!(
            dev.group_create(
                9999,
                GroupPriority::Low,
                &[QueueCreate {
                    priority: GroupPriority::Low,
                    ring_size: MODEL_PAGE_SIZE,
                }],
            ),
            Err(PanthorError::NotFound)
        );
    }

    #[test]
    fn schedule_refuses_without_firmware_slots_and_orders_by_priority() {
        let mut dev = admitted();
        let (vm, bo) = vm_with_bo(&mut dev);
        dev.vm_bind(vm, mapping(bo, 0x1_0000, 4 * MODEL_PAGE_SIZE))
            .unwrap();
        let low = dev
            .group_create(
                vm,
                GroupPriority::Low,
                &[QueueCreate {
                    priority: GroupPriority::Low,
                    ring_size: MODEL_PAGE_SIZE,
                }],
            )
            .unwrap();
        let high = dev
            .group_create(
                vm,
                GroupPriority::High,
                &[QueueCreate {
                    priority: GroupPriority::High,
                    ring_size: MODEL_PAGE_SIZE,
                }],
            )
            .unwrap();
        dev.advance(DeviceState::FirmwareLoaded, true).unwrap();
        dev.advance(DeviceState::Running, true).unwrap();
        let job = Job {
            queue_index: 0,
            stream_va: 0x1_0000,
            stream_size: MODEL_PAGE_SIZE,
        };
        dev.group_submit(low, &[job]).unwrap();
        dev.group_submit(high, &[job]).unwrap();
        assert_eq!(
            dev.schedule(FirmwareSlots::default()),
            Err(PanthorError::PrerequisiteMissing)
        );
        let plan = dev
            .schedule(FirmwareSlots {
                max_groups: Some(1),
                max_queues_per_group: Some(1),
            })
            .unwrap();
        assert_eq!(plan.runnable, alloc::vec![(high, 0)]);
        let plan = dev
            .schedule(FirmwareSlots {
                max_groups: Some(2),
                max_queues_per_group: Some(1),
            })
            .unwrap();
        assert_eq!(plan.runnable, alloc::vec![(high, 0), (low, 0)]);
    }

    #[test]
    fn tiler_heap_and_devfreq_gates() {
        let mut dev = admitted();
        let (vm, _bo) = vm_with_bo(&mut dev);
        dev.tiler_heap_create(TilerHeapCreate {
            vm_id: vm,
            size: MODEL_PAGE_SIZE,
        })
        .unwrap();
        assert_eq!(
            dev.tiler_heap_create(TilerHeapCreate {
                vm_id: vm,
                size: MODEL_PAGE_SIZE + 1,
            }),
            Err(PanthorError::InvalidArgument)
        );
        let req = DevfreqRequest {
            target_hz: 1,
            thermal_readout_trusted: false,
            acpm_transport_present: true,
        };
        assert_eq!(
            dev.devfreq_admit(req),
            Err(PanthorError::PrerequisiteMissing)
        );
        assert_eq!(
            dev.devfreq_admit(DevfreqRequest {
                thermal_readout_trusted: true,
                acpm_transport_present: false,
                ..req
            }),
            Err(PanthorError::PrerequisiteMissing)
        );
        dev.devfreq_admit(DevfreqRequest {
            thermal_readout_trusted: true,
            ..req
        })
        .unwrap();
    }

    #[test]
    fn mmu_translate_checks_prot_and_offset() {
        let mut dev = admitted();
        let (vm, bo) = vm_with_bo(&mut dev);
        // Map BO pages 1..3 at 0x1_0000, read+write.
        dev.vm_bind(
            vm,
            VmBindOp::Map(VmMapping {
                va: 0x1_0000,
                size: 2 * MODEL_PAGE_SIZE,
                bo,
                bo_offset: MODEL_PAGE_SIZE,
                prot: MapProt {
                    read: true,
                    write: true,
                    exec: false,
                },
            }),
        )
        .unwrap();
        let t = dev
            .vm_translate(vm, 0x1_0000 + 0x123, VmAccess::Read)
            .unwrap()
            .unwrap();
        assert_eq!(t.bo, bo);
        assert_eq!(t.bo_offset, MODEL_PAGE_SIZE + 0x123);
        // Exec into a non-exec mapping faults on protection,
        // not as unmapped.
        assert_eq!(
            dev.vm_translate(vm, 0x1_0000, VmAccess::Exec).unwrap(),
            Err(VmFault::Protection)
        );
        // Just past the mapping, and past the whole VA size.
        assert_eq!(
            dev.vm_translate(vm, 0x1_2000, VmAccess::Read).unwrap(),
            Err(VmFault::Unmapped)
        );
        assert_eq!(
            dev.vm_translate(vm, 1 << 32, VmAccess::Read).unwrap(),
            Err(VmFault::Unmapped)
        );
        assert_eq!(
            dev.vm_translate(9999, 0, VmAccess::Read),
            Err(PanthorError::NotFound)
        );
        assert_eq!(dev.vm(vm).unwrap().mapped_bytes(), 2 * MODEL_PAGE_SIZE);
    }

    #[test]
    fn mmu_adjacent_spanning_unmap_and_rebind() {
        let mut dev = admitted();
        let (vm, bo) = vm_with_bo(&mut dev);
        // Two adjacent mappings; a range spanning both is
        // covered by neither single mapping.
        dev.vm_bind(vm, mapping(bo, 0x1_0000, 2 * MODEL_PAGE_SIZE))
            .unwrap();
        dev.vm_bind(vm, mapping(bo, 0x1_2000, 2 * MODEL_PAGE_SIZE))
            .unwrap();
        assert!(dev
            .vm(vm)
            .unwrap()
            .covering(0x1_1000, 2 * MODEL_PAGE_SIZE)
            .is_none());
        // Unmap spanning the seam trims both mappings.
        dev.vm_bind(
            vm,
            VmBindOp::Unmap {
                va: 0x1_1000,
                size: 2 * MODEL_PAGE_SIZE,
            },
        )
        .unwrap();
        let maps = dev.vm(vm).unwrap().mappings();
        assert_eq!(maps.len(), 2);
        assert_eq!(maps[0].size, MODEL_PAGE_SIZE);
        assert_eq!(maps[1].va, 0x1_3000);
        assert_eq!(dev.vm(vm).unwrap().mapped_bytes(), 2 * MODEL_PAGE_SIZE);
        // The freed hole can be rebound.
        dev.vm_bind(vm, mapping(bo, 0x1_1000, 2 * MODEL_PAGE_SIZE))
            .unwrap();
        assert_eq!(dev.vm(vm).unwrap().mapped_bytes(), 4 * MODEL_PAGE_SIZE);
        // Edge of VA space: last page maps, one past refuses.
        dev.vm_bind(
            vm,
            mapping(bo, (1 << 32) - MODEL_PAGE_SIZE, MODEL_PAGE_SIZE),
        )
        .unwrap();
        assert_eq!(
            dev.vm_bind(vm, mapping(bo, 1 << 32, MODEL_PAGE_SIZE)),
            Err(PanthorError::InvalidArgument)
        );
    }

    #[test]
    fn submit_batch_is_atomic_and_stream_prot_checked() {
        let mut dev = admitted();
        let (vm, bo) = vm_with_bo(&mut dev);
        // Write-only mapping: command-stream fetch needs read.
        dev.vm_bind(
            vm,
            VmBindOp::Map(VmMapping {
                va: 0x1_0000,
                size: 4 * MODEL_PAGE_SIZE,
                bo,
                bo_offset: 0,
                prot: MapProt {
                    read: false,
                    write: true,
                    exec: false,
                },
            }),
        )
        .unwrap();
        let group = dev
            .group_create(
                vm,
                GroupPriority::Medium,
                &[QueueCreate {
                    priority: GroupPriority::Medium,
                    ring_size: MODEL_PAGE_SIZE,
                }],
            )
            .unwrap();
        dev.advance(DeviceState::FirmwareLoaded, true).unwrap();
        dev.advance(DeviceState::Running, true).unwrap();
        let job = Job {
            queue_index: 0,
            stream_va: 0x1_0000,
            stream_size: MODEL_PAGE_SIZE,
        };
        assert_eq!(
            dev.group_submit(group, &[job]),
            Err(PanthorError::InvalidArgument)
        );
        // Readable mapping at another VA; batch with one bad
        // job accounts none of them.
        dev.vm_bind(vm, mapping(bo, 0x2_0000, MODEL_PAGE_SIZE))
            .unwrap();
        let good = Job {
            stream_va: 0x2_0000,
            ..job
        };
        let crossing = Job {
            stream_va: 0x2_0000,
            stream_size: 2 * MODEL_PAGE_SIZE,
            ..job
        };
        assert_eq!(
            dev.group_submit(group, &[good, crossing]),
            Err(PanthorError::InvalidArgument)
        );
        assert_eq!(dev.group(group).unwrap().queues[0].pending_jobs, 0);
        assert_eq!(
            dev.group_submit(
                group,
                &[Job {
                    queue_index: 7,
                    ..good
                }]
            ),
            Err(PanthorError::InvalidArgument)
        );
        dev.group_submit(group, &[good]).unwrap();
        assert_eq!(dev.group(group).unwrap().queues[0].pending_jobs, 1);
    }

    #[test]
    fn schedule_queue_priority_deferred_and_zero_slots() {
        let mut dev = admitted();
        let (vm, bo) = vm_with_bo(&mut dev);
        dev.vm_bind(vm, mapping(bo, 0x1_0000, 4 * MODEL_PAGE_SIZE))
            .unwrap();
        // One group, low queue created before high queue:
        // slot order follows queue priority, not index.
        let group = dev
            .group_create(
                vm,
                GroupPriority::Medium,
                &[
                    QueueCreate {
                        priority: GroupPriority::Low,
                        ring_size: MODEL_PAGE_SIZE,
                    },
                    QueueCreate {
                        priority: GroupPriority::Realtime,
                        ring_size: MODEL_PAGE_SIZE,
                    },
                ],
            )
            .unwrap();
        let other = dev
            .group_create(
                vm,
                GroupPriority::Low,
                &[QueueCreate {
                    priority: GroupPriority::Low,
                    ring_size: MODEL_PAGE_SIZE,
                }],
            )
            .unwrap();
        let idle = dev
            .group_create(
                vm,
                GroupPriority::Realtime,
                &[QueueCreate {
                    priority: GroupPriority::Realtime,
                    ring_size: MODEL_PAGE_SIZE,
                }],
            )
            .unwrap();
        dev.advance(DeviceState::FirmwareLoaded, true).unwrap();
        dev.advance(DeviceState::Running, true).unwrap();
        let job = |queue_index| Job {
            queue_index,
            stream_va: 0x1_0000,
            stream_size: MODEL_PAGE_SIZE,
        };
        dev.group_submit(group, &[job(0), job(1)]).unwrap();
        dev.group_submit(other, &[job(0)]).unwrap();
        // Zero slots is a broken firmware fact, not a plan.
        for slots in [
            FirmwareSlots {
                max_groups: Some(0),
                max_queues_per_group: Some(1),
            },
            FirmwareSlots {
                max_groups: Some(1),
                max_queues_per_group: Some(0),
            },
        ] {
            assert_eq!(dev.schedule(slots), Err(PanthorError::PrerequisiteMissing));
        }
        let plan = dev
            .schedule(FirmwareSlots {
                max_groups: Some(1),
                max_queues_per_group: Some(1),
            })
            .unwrap();
        assert_eq!(plan.runnable, alloc::vec![(group, 1)]);
        // Idle realtime group is not runnable or deferred;
        // the low group with work is deferred.
        assert_eq!(plan.deferred, alloc::vec![other]);
        assert!(!plan.deferred.contains(&idle));
        // Retiring the high queue's work frees the slot for
        // the group's low queue, then for the other group.
        dev.queue_retire(group, 1, 1).unwrap();
        let plan = dev
            .schedule(FirmwareSlots {
                max_groups: Some(2),
                max_queues_per_group: Some(2),
            })
            .unwrap();
        assert_eq!(plan.runnable, alloc::vec![(group, 0), (other, 0)]);
        assert!(plan.deferred.is_empty());
        // A faulted device schedules nothing.
        dev.advance(DeviceState::Faulted, false).unwrap();
        assert_eq!(
            dev.schedule(FirmwareSlots {
                max_groups: Some(1),
                max_queues_per_group: Some(1),
            }),
            Err(PanthorError::WrongState)
        );
    }

    #[test]
    fn handles_are_never_reused() {
        let mut dev = admitted();
        let a = dev.vm_create(MODEL_PAGE_SIZE).unwrap();
        dev.vm_destroy(a).unwrap();
        let b = dev.vm_create(MODEL_PAGE_SIZE).unwrap();
        assert_ne!(a, b);
        assert_eq!(dev.vm(a), None);
    }

    #[test]
    fn gpu_dma_requires_gpu_mmu_domain() {
        assert!(authorize_gpu_dma(None).is_err());
        let sysmmu = narf_io::sysmmu::Domain::for_group(narf_io::sysmmu::GroupId::Dpu, 40)
            .expect("dpu domain");
        assert!(authorize_gpu_dma(Some(&sysmmu)).is_err());
    }
    fn running_group(dev: &mut PanthorDevice, ring_size: u64) -> (u32, Job) {
        let (vm, bo) = vm_with_bo(dev);
        dev.vm_bind(vm, mapping(bo, 0x1_0000, 4 * MODEL_PAGE_SIZE))
            .unwrap();
        let group = dev
            .group_create(
                vm,
                GroupPriority::Medium,
                &[QueueCreate {
                    priority: GroupPriority::Medium,
                    ring_size,
                }],
            )
            .unwrap();
        dev.advance(DeviceState::FirmwareLoaded, true).unwrap();
        dev.advance(DeviceState::Running, true).unwrap();
        (
            group,
            Job {
                queue_index: 0,
                stream_va: 0x1_0000,
                stream_size: MODEL_PAGE_SIZE,
            },
        )
    }

    #[test]
    fn submit_sync_deps_block_schedule_and_retire_until_signalled() {
        let mut dev = admitted();
        let (group, job) = running_group(&mut dev, 4 * MODEL_PAGE_SIZE);
        let gate = dev.sync_create().unwrap();
        let done = dev.sync_create().unwrap();
        let receipts = dev
            .group_submit_jobs(
                group,
                &[JobSubmission {
                    job,
                    in_syncs: alloc::vec![SyncPoint {
                        sync_id: gate,
                        seq: 1,
                    }],
                    out_sync: Some(done),
                }],
            )
            .unwrap();
        assert_eq!(receipts[0].seq, 1);
        assert_eq!(
            receipts[0].out_sync,
            Some(SyncPoint {
                sync_id: done,
                seq: 1
            })
        );
        // Blocked: not runnable, reported blocked, retire refused.
        let plan = dev
            .schedule(FirmwareSlots {
                max_groups: Some(1),
                max_queues_per_group: Some(1),
            })
            .unwrap();
        assert!(plan.runnable.is_empty());
        assert_eq!(plan.blocked, alloc::vec![group]);
        assert_eq!(
            dev.queue_retire(group, 0, 1),
            Err(PanthorError::SyncBlocked)
        );
        assert_eq!(dev.sync_signalled(done), Some(0));
        // Signal the gate: runnable, retire signals out-sync.
        dev.sync_signal(gate, 1).unwrap();
        dev.sync_signal(gate, 0).unwrap(); // monotonic no-op
        assert_eq!(dev.sync_signalled(gate), Some(1));
        let plan = dev
            .schedule(FirmwareSlots {
                max_groups: Some(1),
                max_queues_per_group: Some(1),
            })
            .unwrap();
        assert_eq!(plan.runnable, alloc::vec![(group, 0)]);
        assert!(plan.blocked.is_empty());
        dev.queue_retire(group, 0, 1).unwrap();
        assert_eq!(dev.sync_signalled(done), Some(1));
        assert_eq!(dev.group(group).unwrap().queues[0].retired_seq, 1);
        assert_eq!(dev.group(group).unwrap().queues[0].ring_used, 0);
    }

    #[test]
    fn submit_ring_backpressure_is_atomic() {
        let mut dev = admitted();
        let (group, job) = running_group(&mut dev, 2 * MODEL_PAGE_SIZE);
        // Batch of three into a two-page ring: QueueFull, none queued.
        assert_eq!(
            dev.group_submit(group, &[job, job, job]),
            Err(PanthorError::QueueFull)
        );
        assert_eq!(dev.group(group).unwrap().queues[0].pending_jobs, 0);
        dev.group_submit(group, &[job, job]).unwrap();
        assert_eq!(
            dev.group_submit(group, &[job]),
            Err(PanthorError::QueueFull)
        );
        // Retirement frees ring room.
        dev.queue_retire(group, 0, 1).unwrap();
        dev.group_submit(group, &[job]).unwrap();
        assert_eq!(dev.group(group).unwrap().queues[0].pending_jobs, 2);
        // Unknown sync references refuse the whole batch.
        assert_eq!(
            dev.group_submit_jobs(
                group,
                &[JobSubmission {
                    job,
                    in_syncs: alloc::vec![SyncPoint {
                        sync_id: 9999,
                        seq: 1,
                    }],
                    out_sync: None,
                }],
            ),
            Err(PanthorError::NotFound)
        );
    }

    #[test]
    fn group_fault_drops_work_signals_waiters_and_reset_resumes() {
        let mut dev = admitted();
        let (group, job) = running_group(&mut dev, 4 * MODEL_PAGE_SIZE);
        let done = dev.sync_create().unwrap();
        dev.group_submit_jobs(
            group,
            &[JobSubmission {
                job,
                in_syncs: Vec::new(),
                out_sync: Some(done),
            }],
        )
        .unwrap();
        dev.group_submit(group, &[job]).unwrap();
        assert_eq!(dev.group_fault(group).unwrap(), 2);
        // Waiter unblocked, ring freed, submission refused.
        assert_eq!(dev.sync_signalled(done), Some(1));
        assert_eq!(dev.group(group).unwrap().queues[0].ring_used, 0);
        assert_eq!(
            dev.group_submit(group, &[job]),
            Err(PanthorError::WrongState)
        );
        // Faulted group is neither runnable nor blocked.
        let plan = dev
            .schedule(FirmwareSlots {
                max_groups: Some(1),
                max_queues_per_group: Some(1),
            })
            .unwrap();
        assert!(plan.runnable.is_empty() && plan.blocked.is_empty());
        dev.group_reset(group).unwrap();
        assert_eq!(dev.group_reset(group), Err(PanthorError::WrongState));
        // Sequences continue across reset, never reused.
        let receipts = dev
            .group_submit_jobs(
                group,
                &[JobSubmission {
                    job,
                    in_syncs: Vec::new(),
                    out_sync: None,
                }],
            )
            .unwrap();
        assert_eq!(receipts[0].seq, 3);
    }

    #[test]
    fn retire_is_in_order_past_blocked_job() {
        let mut dev = admitted();
        let (group, job) = running_group(&mut dev, 4 * MODEL_PAGE_SIZE);
        let gate = dev.sync_create().unwrap();
        dev.group_submit(group, &[job]).unwrap();
        dev.group_submit_jobs(
            group,
            &[JobSubmission {
                job,
                in_syncs: alloc::vec![SyncPoint {
                    sync_id: gate,
                    seq: 5,
                }],
                out_sync: None,
            }],
        )
        .unwrap();
        // Retiring both would pass the blocked second job.
        assert_eq!(
            dev.queue_retire(group, 0, 2),
            Err(PanthorError::SyncBlocked)
        );
        assert_eq!(dev.group(group).unwrap().queues[0].pending_jobs, 2);
        dev.queue_retire(group, 0, 1).unwrap();
        assert_eq!(
            dev.queue_retire(group, 0, 1),
            Err(PanthorError::SyncBlocked)
        );
        dev.sync_signal(gate, 5).unwrap();
        dev.queue_retire(group, 0, 1).unwrap();
        assert_eq!(dev.group(group).unwrap().queues[0].retired_seq, 2);
    }

    #[test]
    fn uapi_ioctl_ids_match_grounded_header() {
        for (i, ioctl) in PanthorIoctl::ALL.iter().enumerate() {
            assert_eq!(ioctl.id(), i as u32);
            assert_eq!(PanthorIoctl::from_id(i as u32), Some(*ioctl));
        }
        assert_eq!(PanthorIoctl::from_id(17), None);
        assert_eq!(PanthorIoctl::from_id(u32::MAX), None);
        assert!(PanthorIoctl::GroupSubmit.modelled());
        assert!(!PanthorIoctl::BoSync.modelled());
        assert!(!PanthorIoctl::SetUserMmioOffset.modelled());
        assert_eq!(DevQueryType::from_value(0), Some(DevQueryType::GpuInfo));
        assert_eq!(
            DevQueryType::from_value(3),
            Some(DevQueryType::GroupPrioritiesInfo)
        );
        assert_eq!(DevQueryType::from_value(4), None);
    }

    #[test]
    fn uapi_sync_op_and_obj_array_validation() {
        assert_eq!(
            decode_sync_op(0, 0),
            Ok(SyncOpFlags {
                timeline: false,
                signal: false
            })
        );
        assert_eq!(
            decode_sync_op((1 << 31) | 1, 42),
            Ok(SyncOpFlags {
                timeline: true,
                signal: true
            })
        );
        // MBZ timeline value on a binary syncobj, unknown
        // handle type, and undefined flag bits all refuse.
        assert!(decode_sync_op(0, 1).is_err());
        assert!(decode_sync_op(2, 0).is_err());
        assert!(decode_sync_op(1 << 8, 0).is_err());
        assert_eq!(validate_obj_array(16, 3, 0x1000, 16), Ok(48));
        assert_eq!(validate_obj_array(24, 2, 0x1000, 16), Ok(48));
        assert_eq!(validate_obj_array(16, 0, 0, 16), Ok(0));
        assert!(validate_obj_array(8, 1, 0x1000, 16).is_err());
        assert!(validate_obj_array(16, 1, 0, 16).is_err());
    }
}
