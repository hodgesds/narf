// SPDX-License-Identifier: GPL-2.0-or-later
// SPDX-FileCopyrightText: NARF contributors
// Linux kernel credits: see LICENSES.md.

//! KVM backend wiring: vendor selection, memslot -> EPT/NPT
//! mapping, and the pin validator (programme #3436, wiring
//! lane A, issue #3550).
//!
//! Placement: the `virt/` crate that owns the `/dev/kvm` ABI
//! exists only on the open #3544 branch, so this slice lands
//! as a standalone `arch` module against what is already on
//! main — the SLAT builder (`super::slat`, merged #3465),
//! SVM execution (`super::svm`, merged #3543), and VMX
//! capability decode (`super::vmx`; VMX execution is the open
//! #3545). Types here deliberately mirror #3544's shapes
//! (`Memslot` fields, `Exit` variants, `MAX_MEMSLOTS`) so the
//! rebase onto `virt/` is a move, not a redesign. Nothing
//! here touches those branches.
//!
//! The security boundary is the memslot mapping: a guest may
//! reach exactly the host pages the pin authority pinned for
//! its VMM, and never frame/TCB memory. The order of
//! operations enforces it:
//!
//! 1. The descriptor is validated (slot bound, flags,
//!    alignment, overflow, 48-bit GPA limit) before anything
//!    is pinned.
//! 2. Every page is pinned and every resulting HPA is
//!    checked against the forbidden (frame/TCB) ranges
//!    *before* any leaf is installed, so a refused pin or a
//!    forbidden page leaves no partial mapping. Pages pinned
//!    before a later failure are unpinned again.
//! 3. Leaves are installed as coalesced contiguous runs
//!    (large leaves where GPA/HPA/length alignment allows,
//!    via the SLAT builder); a failure mid-install rolls the
//!    already-mapped runs back and unpins.
//! 4. Removal unmaps, then runs the caller's TLB
//!    invalidation (INVEPT / INVLPGA), and only then unpins:
//!    unpinning while a stale second-level TLB entry could
//!    still reach the page would be a use-after-free the
//!    guest controls.
//!
//! Honest refusals, never silent success: no pin authority
//! wired ([`NoPinAuthority`]) refuses every slot; dirty
//! logging and guest-memfd slots are refused until
//! implemented; nested virtualization and MSR allow-all are
//! refused by [`BackendPolicy::validate`]. MSR access stays
//! default-deny in the vendor dispatch (SVM MSRPM deny-all,
//! `super::svm::init_msrpm_deny_all`).
//!
//! References: Linux `include/uapi/linux/kvm.h`
//! (`kvm_userspace_memory_region`, `KVM_MEM_*`, `KVM_EXIT_*`)
//! and `Documentation/virt/kvm/api.rst` §4.35; Intel SDM
//! EPTP format (via `super::ept::Eptp`); AMD APM Vol. 2
//! §15 (SVM/NPT, via `super::svm`). Hardware untested: this
//! module is fixture-validated only and has never run a
//! guest.

#![allow(dead_code)]

use super::ept::{mem_type, Eptp};
use super::slat::{
    EptCodec, NptCodec, PagePool, Perms, SlatBuilder, SlatCodec, SlatError, EPT_CACHE_WB,
    GPA_LIMIT, PAGE_SIZE,
};
use super::svm::{Exit as SvmExit, IoDirection, NptRoot, SvmCaps};
use super::vmx::{EptVpidCaps, VmxCaps};

/// Which vendor backend a VM runs on. A host CPU is one or
/// the other; both usable at once means the caps snapshots
/// did not come from one machine and selection refuses.
#[derive(Copy, Clone, Debug, PartialEq, Eq)]
pub enum Vendor {
    Svm,
    Vmx,
}

/// Why a backend could not be selected or a root encoded.
#[derive(Copy, Clone, Debug, PartialEq, Eq)]
pub enum BackendError {
    /// Neither SVM nor VMX is advertised.
    NoBackend,
    /// Advertised, but not usable as-is: SVM `SVMDIS` set
    /// and locked (`SVM_LOCK`), or VMXON outside SMX not
    /// permitted by `IA32_FEATURE_CONTROL`. An unlocked
    /// `SVMDIS` is clearable by the enable sequence (Linux
    /// clears it), so it does not refuse selection.
    FirmwareDisabled(Vendor),
    /// Advertised and enabled, but second-level paging is
    /// absent (no AMD NP, no Intel EPT). P1+ always runs
    /// with SLAT so the guest can never reach host physical
    /// memory through its own page tables.
    SlatUnsupported(Vendor),
    /// Both vendors report usable; caps are inconsistent.
    Ambiguous,
    /// Nested virtualization requested. Not implemented;
    /// refused rather than silently ignored.
    NestedUnsupported,
    /// MSR allow-all requested. MSR access is default-deny;
    /// refused rather than silently ignored.
    MsrAllowAllUnsupported,
    /// SLAT root physical address is zero or misaligned.
    RootMisaligned(u64),
    /// EPT write-back paging structures not advertised
    /// (`IA32_VMX_EPT_VPID_CAP` bit 14); the only EPTP
    /// memory type this wiring encodes.
    EptWbUnsupported,
}

/// Validated backend capabilities for one VM. Construction
/// is the gate: a `BackendCaps` value means SLAT is present
/// and firmware has not disabled the vendor.
#[derive(Copy, Clone, Debug, PartialEq, Eq)]
pub struct BackendCaps {
    pub vendor: Vendor,
    /// Second-level paging present (AMD NP / Intel EPT).
    /// Always true in a constructed value; kept explicit so
    /// capability reporting to the VMM is a field read, not
    /// an assumption.
    pub slat: bool,
    /// Intel unrestricted guest. False on SVM, which has no
    /// equivalent mode bit (long-mode guest state is built
    /// directly in the VMCB).
    pub unrestricted_guest: bool,
    /// Interrupt virtualization present (AMD AVIC / Intel
    /// APICv). Reported, not yet wired.
    pub irq_virt: bool,
}

impl BackendCaps {
    pub fn from_svm(caps: &SvmCaps) -> Result<Self, BackendError> {
        if !caps.supported {
            return Err(BackendError::NoBackend);
        }
        if caps.disabled && caps.locked {
            return Err(BackendError::FirmwareDisabled(Vendor::Svm));
        }
        if !caps.np {
            return Err(BackendError::SlatUnsupported(Vendor::Svm));
        }
        Ok(Self {
            vendor: Vendor::Svm,
            slat: true,
            unrestricted_guest: false,
            irq_virt: caps.avic,
        })
    }

    pub fn from_vmx(caps: &VmxCaps) -> Result<Self, BackendError> {
        if !caps.supported {
            return Err(BackendError::NoBackend);
        }
        if !caps.vmxon_outside_smx {
            return Err(BackendError::FirmwareDisabled(Vendor::Vmx));
        }
        if !caps.ept_supported {
            return Err(BackendError::SlatUnsupported(Vendor::Vmx));
        }
        Ok(Self {
            vendor: Vendor::Vmx,
            slat: true,
            unrestricted_guest: caps.unrestricted_guest,
            irq_virt: caps.apicv,
        })
    }

    /// SLAT leaf cache argument for this vendor: EPT memory
    /// type WB (ignore-PAT) on Intel, no PWT/PCD bits on
    /// AMD. See `super::slat::SlatCodec`.
    pub fn cache_byte(&self) -> u8 {
        match self.vendor {
            Vendor::Vmx => EPT_CACHE_WB,
            Vendor::Svm => 0,
        }
    }
}

/// Select the backend from both vendors' caps snapshots.
/// Exactly one usable vendor wins; both usable is
/// [`BackendError::Ambiguous`]; none usable reports the
/// most specific refusal (firmware-disabled beats
/// SLAT-absent beats not-advertised).
pub fn select_backend(
    svm: Option<&SvmCaps>,
    vmx: Option<&VmxCaps>,
) -> Result<BackendCaps, BackendError> {
    let svm_result = svm.map(BackendCaps::from_svm);
    let vmx_result = vmx.map(BackendCaps::from_vmx);
    match (svm_result, vmx_result) {
        (Some(Ok(_)), Some(Ok(_))) => Err(BackendError::Ambiguous),
        (Some(Ok(caps)), _) => Ok(caps),
        (_, Some(Ok(caps))) => Ok(caps),
        (Some(Err(e @ BackendError::FirmwareDisabled(_))), _)
        | (_, Some(Err(e @ BackendError::FirmwareDisabled(_)))) => Err(e),
        (Some(Err(e @ BackendError::SlatUnsupported(_))), _)
        | (_, Some(Err(e @ BackendError::SlatUnsupported(_)))) => Err(e),
        _ => Err(BackendError::NoBackend),
    }
}

/// Per-VM policy gates. The defaults are the only supported
/// values today; asking for anything else is an error, so a
/// VMM (or a future config) can never believe nested
/// virtualization or open MSRs are in effect when they are
/// not.
#[derive(Copy, Clone, Debug, PartialEq, Eq)]
pub struct BackendPolicy {
    pub nested: bool,
    pub msr_default_deny: bool,
}

impl BackendPolicy {
    pub const DEFAULT: Self = Self {
        nested: false,
        msr_default_deny: true,
    };

    pub fn validate(&self) -> Result<(), BackendError> {
        if self.nested {
            return Err(BackendError::NestedUnsupported);
        }
        if !self.msr_default_deny {
            return Err(BackendError::MsrAllowAllUnsupported);
        }
        Ok(())
    }
}

/// Type-level codec selection: the vendor marker types bind
/// a [`Vendor`] to its [`SlatCodec`] so EPT entries can
/// never be installed into an NPT tree or vice versa.
pub trait SlatBackend {
    type Codec: SlatCodec;
    const VENDOR: Vendor;
    const CACHE: u8;
}

/// AMD SVM backend (NPT).
#[derive(Copy, Clone, Debug, Default)]
pub struct SvmBackend;
impl SlatBackend for SvmBackend {
    type Codec = NptCodec;
    const VENDOR: Vendor = Vendor::Svm;
    const CACHE: u8 = 0;
}

/// Intel VMX backend (EPT).
#[derive(Copy, Clone, Debug, Default)]
pub struct VmxBackend;
impl SlatBackend for VmxBackend {
    type Codec = EptCodec;
    const VENDOR: Vendor = Vendor::Vmx;
    const CACHE: u8 = EPT_CACHE_WB;
}

/// A built second-level root, encoded for its vendor: an
/// EPTP value for the VMCS EPT-pointer field, or the NPT
/// root physical address for `VMCB.N_CR3`.
#[derive(Copy, Clone, Debug, PartialEq, Eq)]
pub enum SlatRoot {
    Ept(Eptp),
    Npt(NptRoot),
}

impl SlatRoot {
    /// Encode `root_phys` (from `SlatBuilder::root_phys`)
    /// for `vendor`. EPT encoding is WB paging structures,
    /// 4-level walk, A/D bits off; when EPT/VPID caps are
    /// supplied, WB support is required rather than assumed.
    pub fn encode(
        vendor: Vendor,
        root_phys: u64,
        ept_caps: Option<&EptVpidCaps>,
    ) -> Result<Self, BackendError> {
        if root_phys == 0 || root_phys & (PAGE_SIZE - 1) != 0 {
            return Err(BackendError::RootMisaligned(root_phys));
        }
        match vendor {
            Vendor::Svm => NptRoot::new(root_phys)
                .map(SlatRoot::Npt)
                .map_err(|_| BackendError::RootMisaligned(root_phys)),
            Vendor::Vmx => {
                if let Some(caps) = ept_caps {
                    if !caps.ept_memory_type_wb || !caps.page_walk_length_4 {
                        return Err(BackendError::EptWbUnsupported);
                    }
                }
                let eptp = Eptp {
                    root_phys,
                    mem_type: mem_type::WB,
                    walk_length: 4,
                    accessed_dirty_enable: false,
                    shadow_stack_enforce: false,
                };
                debug_assert!(eptp.is_well_formed());
                Ok(SlatRoot::Ept(eptp))
            }
        }
    }

    pub fn vendor(&self) -> Vendor {
        match self {
            SlatRoot::Ept(_) => Vendor::Vmx,
            SlatRoot::Npt(_) => Vendor::Svm,
        }
    }

    /// The value written to hardware: encoded EPTP, or the
    /// NPT root physical address.
    pub fn hardware_value(&self) -> u64 {
        match self {
            SlatRoot::Ept(eptp) => eptp.encode(),
            SlatRoot::Npt(root) => root.pa(),
        }
    }
}

// Memslot flags, Linux `include/uapi/linux/kvm.h`. Mirrored
// here (and in `compat/linux-kvm-uapi`) because `arch` does
// not depend on the compat crate; the rebase onto `virt/`
// deduplicates.
pub const KVM_MEM_LOG_DIRTY_PAGES: u32 = 1 << 0;
pub const KVM_MEM_READONLY: u32 = 1 << 1;
pub const KVM_MEM_GUEST_MEMFD: u32 = 1 << 2;

/// Slot bound, mirroring #3544's `MAX_MEMSLOTS` (advertised
/// via `KVM_CAP_NR_MEMSLOTS`; a smaller honest limit than
/// Linux x86 is ABI-legal).
pub const MAX_MEMSLOTS: u32 = 128;

/// One memslot descriptor, mirroring #3544's `Memslot` and
/// Linux `kvm_userspace_memory_region`: guest-physical
/// `[guest_phys_addr, +memory_size)` backed by the VMM
/// userspace range at `userspace_addr`.
#[derive(Copy, Clone, Debug, PartialEq, Eq)]
pub struct MemslotDesc {
    pub slot: u32,
    pub flags: u32,
    pub guest_phys_addr: u64,
    pub memory_size: u64,
    pub userspace_addr: u64,
}

impl MemslotDesc {
    pub fn readonly(&self) -> bool {
        self.flags & KVM_MEM_READONLY != 0
    }

    /// Leaf permissions: writable RAM is RWX at the second
    /// level (the guest's own page tables restrict); a
    /// readonly slot drops write so guest writes fault out
    /// to the VMM, per `KVM_MEM_READONLY` semantics.
    pub fn perms(&self) -> Perms {
        if self.readonly() {
            Perms::RX
        } else {
            Perms::RWX
        }
    }

    /// Validate the descriptor alone (no pinning, no
    /// mapping). Returns the page count. A zero-size
    /// descriptor is the ABI's delete encoding and is
    /// refused here: the registry (#3544) handles deletion,
    /// this layer only maps real slots.
    pub fn validate(&self) -> Result<u64, MapError> {
        if self.slot >= MAX_MEMSLOTS {
            return Err(MapError::InvalidSlot(self.slot));
        }
        if self.flags & KVM_MEM_GUEST_MEMFD != 0 {
            return Err(MapError::GuestMemfdUnsupported);
        }
        if self.flags & KVM_MEM_LOG_DIRTY_PAGES != 0 {
            return Err(MapError::DirtyLogUnsupported);
        }
        let known = KVM_MEM_READONLY;
        if self.flags & !known != 0 {
            return Err(MapError::UnknownFlags(self.flags));
        }
        if self.memory_size == 0 {
            return Err(MapError::ZeroSize);
        }
        if self.guest_phys_addr & (PAGE_SIZE - 1) != 0
            || self.memory_size & (PAGE_SIZE - 1) != 0
            || self.userspace_addr & (PAGE_SIZE - 1) != 0
            || self.userspace_addr == 0
        {
            return Err(MapError::BadAlignment);
        }
        let guest_end = self
            .guest_phys_addr
            .checked_add(self.memory_size)
            .ok_or(MapError::Overflow)?;
        if guest_end > GPA_LIMIT {
            return Err(MapError::GpaTooLarge);
        }
        self.userspace_addr
            .checked_add(self.memory_size)
            .ok_or(MapError::Overflow)?;
        Ok(self.memory_size / PAGE_SIZE)
    }
}

/// Why pinning one page was refused.
#[derive(Copy, Clone, Debug, PartialEq, Eq)]
pub enum PinError {
    /// No pin authority is wired yet. The honest default
    /// until the memory manager's pin path lands.
    NoAuthority,
    /// The userspace address is not mapped in the VMM.
    NotMapped(u64),
    /// Mapped, but not writable and the slot is not
    /// readonly.
    NotWritable(u64),
    /// The page is frame/TCB memory, however it is mapped.
    FrameMemory(u64),
}

/// Injected pin authority: the memory domain manager's pin
/// path, when wired. `pin_page` must pin the page at `hva`
/// in the owning VMM process (writable unless `readonly`)
/// and return its host-physical address; returning `Ok` is
/// the assertion the mapping relies on, so it must never
/// succeed on a page it did not actually pin. `unpin_page`
/// releases a page previously pinned by this authority.
pub trait PinAuthority {
    fn pin_page(&mut self, hva: u64, readonly: bool) -> Result<u64, PinError>;
    fn unpin_page(&mut self, hva: u64);
}

/// Pin authority for a host with no pin path wired: every
/// pin is refused, so memslot installation fails honestly
/// instead of recording a mapping nothing pinned.
#[derive(Copy, Clone, Debug, Default)]
pub struct NoPinAuthority;

impl PinAuthority for NoPinAuthority {
    fn pin_page(&mut self, _hva: u64, _readonly: bool) -> Result<u64, PinError> {
        Err(PinError::NoAuthority)
    }
    fn unpin_page(&mut self, _hva: u64) {}
}

/// Forbidden host-physical ranges (frame/TCB memory) that
/// no memslot leaf may ever point at, checked against every
/// pinned HPA even if the pin authority returned it: a VMM
/// mapping that somehow aliases frame memory is refused.
#[derive(Copy, Clone, Debug, Default)]
pub struct PinPolicy<'a> {
    pub forbidden_hpa: &'a [(u64, u64)],
}

impl PinPolicy<'_> {
    pub fn check_hpa(&self, hpa: u64) -> Result<(), MapError> {
        if hpa & (PAGE_SIZE - 1) != 0 {
            return Err(MapError::BadHpa(hpa));
        }
        let hpa_end = hpa.checked_add(PAGE_SIZE).ok_or(MapError::BadHpa(hpa))?;
        for &(start, end) in self.forbidden_hpa {
            if hpa < end && start < hpa_end {
                return Err(MapError::ForbiddenHpa(hpa));
            }
        }
        Ok(())
    }
}

/// Why a memslot could not be mapped or removed.
#[derive(Copy, Clone, Debug, PartialEq, Eq)]
pub enum MapError {
    InvalidSlot(u32),
    UnknownFlags(u32),
    /// Guest-memfd slots need a memfd backing store we do
    /// not have; refused, not reinterpreted.
    GuestMemfdUnsupported,
    /// Dirty logging (EPT PML / NPT dirty bits) is not
    /// implemented; refused rather than silently not
    /// logging.
    DirtyLogUnsupported,
    ZeroSize,
    BadAlignment,
    Overflow,
    /// Guest-physical range escapes the 48-bit SLAT space.
    GpaTooLarge,
    /// Caller scratch slice shorter than the page count.
    ScratchTooSmall {
        need: u64,
        have: usize,
    },
    Pin(PinError),
    /// Pin authority returned a misaligned HPA.
    BadHpa(u64),
    /// Pinned page lies in a forbidden frame/TCB range.
    ForbiddenHpa(u64),
    Slat(SlatError),
}

impl From<SlatError> for MapError {
    fn from(e: SlatError) -> Self {
        MapError::Slat(e)
    }
}

/// A successfully installed memslot mapping.
#[derive(Copy, Clone, Debug, PartialEq, Eq)]
pub struct AppliedMemslot {
    pub slot: u32,
    pub guest_phys_addr: u64,
    pub memory_size: u64,
    pub pages: u64,
    pub perms: Perms,
}

/// Pin every page of `desc`, validate every HPA, then
/// install the leaves into `builder`. `scratch` holds the
/// pinned HPAs (one per page) between the pin and map
/// phases; it must be at least the page count long.
///
/// Precondition: the guest-physical range is currently
/// unmapped (the registry unmaps a replaced slot first, via
/// [`remove_memslot`]) and no vCPU of this VM is running —
/// on failure this function rolls back and unpins without a
/// TLB invalidation, which is only sound if no guest could
/// have cached the rolled-back leaves.
pub fn apply_memslot<C: SlatCodec>(
    builder: &mut SlatBuilder<C>,
    pool: &mut impl PagePool,
    desc: &MemslotDesc,
    authority: &mut dyn PinAuthority,
    policy: &PinPolicy<'_>,
    scratch: &mut [u64],
    cache: u8,
) -> Result<AppliedMemslot, MapError> {
    let pages = desc.validate()?;
    if (scratch.len() as u64) < pages {
        return Err(MapError::ScratchTooSmall {
            need: pages,
            have: scratch.len(),
        });
    }
    // Phase 1: pin and validate everything before any leaf
    // exists. On refusal, unpin what was pinned.
    for i in 0..pages {
        let hva = desc.userspace_addr + i * PAGE_SIZE;
        match authority.pin_page(hva, desc.readonly()) {
            Ok(hpa) => {
                if let Err(e) = policy.check_hpa(hpa) {
                    unpin_range(authority, desc, i);
                    return Err(e);
                }
                scratch[i as usize] = hpa;
            }
            Err(e) => {
                unpin_range(authority, desc, i);
                return Err(MapError::Pin(e));
            }
        }
    }
    // Phase 2: install coalesced contiguous runs so aligned
    // ranges get large leaves from the builder. On failure,
    // roll back the runs already installed and unpin all.
    let perms = desc.perms();
    let mut done = 0u64;
    while done < pages {
        let run = contiguous_run(scratch, done, pages);
        let gpa = desc.guest_phys_addr + done * PAGE_SIZE;
        let hpa = scratch[done as usize];
        if let Err(e) = builder.map_range(pool, gpa, hpa, run * PAGE_SIZE, perms, cache) {
            // The failing run left no leaf (`map_range`); undo
            // the runs before it. Best-effort: the original
            // error is the one reported. A rollback failure
            // here means the tree was not in the documented
            // precondition state (range already mapped).
            let _ = builder.unmap_range(pool, desc.guest_phys_addr, done * PAGE_SIZE);
            unpin_range(authority, desc, pages);
            return Err(MapError::Slat(e));
        }
        done += run;
    }
    Ok(AppliedMemslot {
        slot: desc.slot,
        guest_phys_addr: desc.guest_phys_addr,
        memory_size: desc.memory_size,
        pages,
        perms,
    })
}

/// Length (in pages) of the HPA-contiguous run starting at
/// page `start`.
fn contiguous_run(scratch: &[u64], start: u64, pages: u64) -> u64 {
    let mut run = 1u64;
    while start + run < pages
        && scratch[(start + run) as usize] == scratch[start as usize] + run * PAGE_SIZE
    {
        run += 1;
    }
    run
}

fn unpin_range(authority: &mut dyn PinAuthority, desc: &MemslotDesc, pages: u64) {
    for i in 0..pages {
        authority.unpin_page(desc.userspace_addr + i * PAGE_SIZE);
    }
}

/// Remove an installed memslot: unmap the leaves, run the
/// caller's second-level TLB invalidation, then unpin.
/// The ordering is the contract — see the module header.
pub fn remove_memslot<C: SlatCodec>(
    builder: &mut SlatBuilder<C>,
    pool: &mut impl PagePool,
    desc: &MemslotDesc,
    authority: &mut dyn PinAuthority,
    tlb_flush: &mut dyn FnMut(),
) -> Result<(), MapError> {
    let pages = desc.validate()?;
    builder.unmap_range(pool, desc.guest_phys_addr, desc.memory_size)?;
    tlb_flush();
    unpin_range(authority, desc, pages);
    Ok(())
}

/// `KVM_EXIT_*` reason codes, Linux
/// `include/uapi/linux/kvm.h`. Only the reasons this wiring
/// can produce are named.
pub mod exit_reason {
    pub const UNKNOWN: u32 = 0;
    pub const EXCEPTION: u32 = 1;
    pub const IO: u32 = 2;
    pub const HYPERCALL: u32 = 3;
    pub const HLT: u32 = 5;
    pub const MMIO: u32 = 6;
    pub const IRQ_WINDOW_OPEN: u32 = 7;
    pub const SHUTDOWN: u32 = 8;
    pub const FAIL_ENTRY: u32 = 9;
    pub const INTR: u32 = 10;
    pub const INTERNAL_ERROR: u32 = 17;
    pub const SYSTEM_EVENT: u32 = 24;
}

/// `KVM_EXIT_SYSTEM_EVENT` types, Linux `kvm.h`.
#[derive(Copy, Clone, Debug, PartialEq, Eq)]
#[repr(u32)]
pub enum SystemEvent {
    Shutdown = 1,
    Reset = 2,
    Crash = 3,
    Wakeup = 4,
    Suspend = 5,
}

/// One guest exit in KVM shape, mirroring #3544's `Exit`
/// where the vendor dispatch supplies the fields. MMIO
/// carries fault information only: instruction decode
/// (length, data) is a remainder in both vendor lanes, so
/// this type does not invent it.
#[derive(Copy, Clone, Debug, PartialEq, Eq)]
pub enum BackendExit {
    Io {
        direction_in: bool,
        size: u8,
        port: u16,
        /// String/repeat I/O: the repeat count lives in
        /// guest RCX, which the SVM dispatch does not carry
        /// yet; preserved as flags so marshalling cannot
        /// mistake it for a single access.
        string: bool,
        rep: bool,
        value: u32,
    },
    Mmio {
        guest_phys_addr: u64,
        write: bool,
        insn_fetch: bool,
    },
    Hlt,
    Shutdown,
    FailEntry {
        hardware_entry_failure_reason: u64,
    },
    Intr,
    IrqWindowOpen,
    Hypercall {
        nr: u64,
        arg0: u64,
        arg1: u64,
        arg2: u64,
        /// RSI: carries the ICR word of `KVM_HC_SEND_IPI`.
        arg3: u64,
    },
    SystemEvent {
        event: SystemEvent,
    },
    InternalError {
        /// Vendor exit code preserved verbatim.
        hardware_exit_reason: u64,
    },
    Unknown {
        hardware_exit_reason: u64,
    },
}

impl BackendExit {
    pub fn reason_code(&self) -> u32 {
        match self {
            BackendExit::Io { .. } => exit_reason::IO,
            BackendExit::Mmio { .. } => exit_reason::MMIO,
            BackendExit::Hlt => exit_reason::HLT,
            BackendExit::Shutdown => exit_reason::SHUTDOWN,
            BackendExit::FailEntry { .. } => exit_reason::FAIL_ENTRY,
            BackendExit::Intr => exit_reason::INTR,
            BackendExit::IrqWindowOpen => exit_reason::IRQ_WINDOW_OPEN,
            BackendExit::Hypercall { .. } => exit_reason::HYPERCALL,
            BackendExit::SystemEvent { .. } => exit_reason::SYSTEM_EVENT,
            BackendExit::InternalError { .. } => exit_reason::INTERNAL_ERROR,
            BackendExit::Unknown { .. } => exit_reason::UNKNOWN,
        }
    }
}

/// Translate an SVM dispatch exit into KVM shape. The VMX
/// counterpart lands with #3545's `ExitKind` (not on main
/// yet); the target type is shared so the `virt/` run loop
/// sees one exit vocabulary.
pub fn translate_svm_exit(exit: SvmExit) -> BackendExit {
    match exit {
        SvmExit::Hlt => BackendExit::Hlt,
        SvmExit::Io(io) => BackendExit::Io {
            direction_in: io.direction == IoDirection::In,
            size: io.size,
            port: io.port,
            string: io.string,
            rep: io.rep,
            value: io.value,
        },
        SvmExit::Mmio(npf) => BackendExit::Mmio {
            guest_phys_addr: npf.gpa,
            write: npf.write,
            insn_fetch: npf.insn_fetch,
        },
        // A fault inside RAM the NPT should have mapped is a
        // host bug, never an MMIO exit to emulate.
        SvmExit::NpfInMemslot(npf) => BackendExit::InternalError {
            hardware_exit_reason: npf.error_code,
        },
        SvmExit::Hypercall {
            nr,
            arg0,
            arg1,
            arg2,
            arg3,
        } => BackendExit::Hypercall {
            nr,
            arg0,
            arg1,
            arg2,
            arg3,
        },
        SvmExit::Shutdown => BackendExit::Shutdown,
        SvmExit::Intr => BackendExit::Intr,
        // INIT intercepted: terminal for P1, reported as a
        // reset system event so the VMM decides.
        SvmExit::Init => BackendExit::SystemEvent {
            event: SystemEvent::Reset,
        },
        SvmExit::InterruptWindow => BackendExit::IrqWindowOpen,
        // VMRUN exit_code -1, preserved verbatim.
        SvmExit::InvalidGuestState => BackendExit::FailEntry {
            hardware_entry_failure_reason: u64::MAX,
        },
        SvmExit::Unhandled { exit_code, .. } => BackendExit::Unknown {
            hardware_exit_reason: exit_code,
        },
    }
}

pub mod tests {
    use super::*;
    use crate::x86_64::slat::ENTRIES_PER_TABLE;
    use core::cell::Cell;
    use narf_kernel_test::{kernel_test_in, TestResult};

    const POOL_TABLES: usize = 16;
    const POOL_BASE: u64 = 0x20_0000;

    // Fixture pool in static storage, same shape as the
    // slat fixtures: tables are too large for a kernel-test
    // stack and tests run single-threaded.
    static mut TABLES: [[u64; ENTRIES_PER_TABLE]; POOL_TABLES] =
        [[0; ENTRIES_PER_TABLE]; POOL_TABLES];

    struct FixturePool {
        used: usize,
    }

    impl PagePool for FixturePool {
        fn alloc(&mut self) -> Option<usize> {
            if self.used >= POOL_TABLES {
                return None;
            }
            let idx = self.used;
            self.used += 1;
            Some(idx)
        }
        fn phys(&self, idx: usize) -> u64 {
            POOL_BASE + (idx as u64) * PAGE_SIZE
        }
        fn resolve(&self, phys: u64) -> Option<usize> {
            if phys < POOL_BASE {
                return None;
            }
            let idx = ((phys - POOL_BASE) / PAGE_SIZE) as usize;
            if idx < self.used && phys & (PAGE_SIZE - 1) == 0 {
                Some(idx)
            } else {
                None
            }
        }
        fn table(&self, idx: usize) -> &[u64; ENTRIES_PER_TABLE] {
            // SAFETY: fixture-only static, single-threaded tests.
            unsafe { &*core::ptr::addr_of!(TABLES[idx]) }
        }
        fn table_mut(&mut self, idx: usize) -> &mut [u64; ENTRIES_PER_TABLE] {
            // SAFETY: fixture-only static, single-threaded tests.
            unsafe { &mut *core::ptr::addr_of_mut!(TABLES[idx]) }
        }
    }

    /// Pin authority fixture: HVA `base + n*4K` pins to
    /// `hpa_base + n*4K`, with an optional failing HVA and
    /// pin/unpin accounting.
    struct FixtureAuthority {
        hva_base: u64,
        hpa_base: u64,
        fail_hva: Option<u64>,
        pins: u64,
        unpins: u64,
    }

    impl FixtureAuthority {
        fn new(hva_base: u64, hpa_base: u64) -> Self {
            Self {
                hva_base,
                hpa_base,
                fail_hva: None,
                pins: 0,
                unpins: 0,
            }
        }
    }

    impl PinAuthority for FixtureAuthority {
        fn pin_page(&mut self, hva: u64, _readonly: bool) -> Result<u64, PinError> {
            if self.fail_hva == Some(hva) {
                return Err(PinError::NotMapped(hva));
            }
            self.pins += 1;
            Ok(self.hpa_base + (hva - self.hva_base))
        }
        fn unpin_page(&mut self, _hva: u64) {
            self.unpins += 1;
        }
    }

    fn desc(slot: u32, flags: u32, gpa: u64, size: u64, hva: u64) -> MemslotDesc {
        MemslotDesc {
            slot,
            flags,
            guest_phys_addr: gpa,
            memory_size: size,
            userspace_addr: hva,
        }
    }

    fn smoke_backend_selection_and_policy() -> TestResult {
        let svm_ok = SvmCaps {
            supported: true,
            np: true,
            avic: true,
            ..SvmCaps::default()
        };
        let vmx_ok = VmxCaps {
            supported: true,
            vmxon_outside_smx: true,
            ept_supported: true,
            unrestricted_guest: true,
            ..VmxCaps::default()
        };
        match select_backend(Some(&svm_ok), None) {
            Ok(c) if c.vendor == Vendor::Svm && c.slat && c.irq_virt => {}
            _ => return TestResult::Fail("SVM selection mismatch"),
        }
        match select_backend(None, Some(&vmx_ok)) {
            Ok(c) if c.vendor == Vendor::Vmx && c.unrestricted_guest => {}
            _ => return TestResult::Fail("VMX selection mismatch"),
        }
        if select_backend(Some(&svm_ok), Some(&vmx_ok)) != Err(BackendError::Ambiguous) {
            return TestResult::Fail("both usable must be ambiguous");
        }
        if select_backend(None, None) != Err(BackendError::NoBackend) {
            return TestResult::Fail("no caps must be NoBackend");
        }
        // Unlocked SVMDIS is clearable by the enable
        // sequence, so selection still succeeds; only
        // disabled-and-locked is firmware-disabled.
        let svm_disabled = SvmCaps {
            supported: true,
            disabled: true,
            np: true,
            ..SvmCaps::default()
        };
        match select_backend(Some(&svm_disabled), None) {
            Ok(c) if c.vendor == Vendor::Svm => {}
            _ => return TestResult::Fail("unlocked SVMDIS must select SVM"),
        }
        let svm_disabled_locked = SvmCaps {
            locked: true,
            ..svm_disabled
        };
        if select_backend(Some(&svm_disabled_locked), None)
            != Err(BackendError::FirmwareDisabled(Vendor::Svm))
        {
            return TestResult::Fail("locked SVMDIS must be FirmwareDisabled");
        }
        let svm_no_np = SvmCaps {
            supported: true,
            ..SvmCaps::default()
        };
        if select_backend(Some(&svm_no_np), None) != Err(BackendError::SlatUnsupported(Vendor::Svm))
        {
            return TestResult::Fail("no NP must be SlatUnsupported");
        }
        let vmx_locked_off = VmxCaps {
            supported: true,
            ept_supported: true,
            ..VmxCaps::default()
        };
        if select_backend(None, Some(&vmx_locked_off))
            != Err(BackendError::FirmwareDisabled(Vendor::Vmx))
        {
            return TestResult::Fail("VMX locked off must be FirmwareDisabled");
        }
        if BackendPolicy::DEFAULT.validate().is_err() {
            return TestResult::Fail("default policy must validate");
        }
        let nested = BackendPolicy {
            nested: true,
            ..BackendPolicy::DEFAULT
        };
        if nested.validate() != Err(BackendError::NestedUnsupported) {
            return TestResult::Fail("nested must be refused");
        }
        let open_msr = BackendPolicy {
            msr_default_deny: false,
            ..BackendPolicy::DEFAULT
        };
        if open_msr.validate() != Err(BackendError::MsrAllowAllUnsupported) {
            return TestResult::Fail("MSR allow-all must be refused");
        }
        TestResult::Pass
    }

    fn smoke_memslot_ept_apply_and_refusals() -> TestResult {
        let mut pool = FixturePool { used: 0 };
        let mut builder = match SlatBuilder::<EptCodec>::new(&mut pool) {
            Ok(b) => b,
            Err(_) => return TestResult::Fail("EPT builder root alloc failed"),
        };
        let policy = PinPolicy {
            forbidden_hpa: &[(0x9000_0000, 0x9001_0000)],
        };
        let mut scratch = [0u64; 8];

        // No pin authority: honest refusal, no mapping.
        let slot = desc(0, 0, 0x10_0000, 0x4000, 0x7F00_0000);
        let mut no_pin = NoPinAuthority;
        if apply_memslot(
            &mut builder,
            &mut pool,
            &slot,
            &mut no_pin,
            &policy,
            &mut scratch,
            EPT_CACHE_WB,
        ) != Err(MapError::Pin(PinError::NoAuthority))
            || builder.lookup(&pool, 0x10_0000).is_some()
        {
            return TestResult::Fail("NoPinAuthority must refuse without mapping");
        }

        // Dirty logging / guest-memfd / unknown flags /
        // oversize slot: refused before pinning.
        let mut auth = FixtureAuthority::new(0x7F00_0000, 0x4000_0000);
        for (d, want) in [
            (
                desc(0, KVM_MEM_LOG_DIRTY_PAGES, 0x10_0000, 0x1000, 0x7F00_0000),
                MapError::DirtyLogUnsupported,
            ),
            (
                desc(0, KVM_MEM_GUEST_MEMFD, 0x10_0000, 0x1000, 0x7F00_0000),
                MapError::GuestMemfdUnsupported,
            ),
            (
                desc(0, 1 << 9, 0x10_0000, 0x1000, 0x7F00_0000),
                MapError::UnknownFlags(1 << 9),
            ),
            (
                desc(MAX_MEMSLOTS, 0, 0x10_0000, 0x1000, 0x7F00_0000),
                MapError::InvalidSlot(MAX_MEMSLOTS),
            ),
            (
                desc(0, 0, 0x1234, 0x1000, 0x7F00_0000),
                MapError::BadAlignment,
            ),
            (desc(0, 0, 0x10_0000, 0, 0x7F00_0000), MapError::ZeroSize),
        ] {
            if apply_memslot(
                &mut builder,
                &mut pool,
                &d,
                &mut auth,
                &policy,
                &mut scratch,
                EPT_CACHE_WB,
            ) != Err(want)
            {
                return TestResult::Fail("descriptor refusal mismatch");
            }
        }
        if auth.pins != 0 {
            return TestResult::Fail("refused descriptors must not pin");
        }

        // Scratch too small: refused before pinning.
        let mut tiny = [0u64; 2];
        if apply_memslot(
            &mut builder,
            &mut pool,
            &slot,
            &mut auth,
            &policy,
            &mut tiny,
            EPT_CACHE_WB,
        ) != Err(MapError::ScratchTooSmall { need: 4, have: 2 })
            || auth.pins != 0
        {
            return TestResult::Fail("small scratch must refuse before pinning");
        }

        // Pin failure on page 2: prior pages unpinned, no leaf.
        auth.fail_hva = Some(0x7F00_2000);
        if apply_memslot(
            &mut builder,
            &mut pool,
            &slot,
            &mut auth,
            &policy,
            &mut scratch,
            EPT_CACHE_WB,
        ) != Err(MapError::Pin(PinError::NotMapped(0x7F00_2000)))
            || auth.pins != 2
            || auth.unpins != 2
            || builder.lookup(&pool, 0x10_0000).is_some()
        {
            return TestResult::Fail("mid-slot pin failure must roll back pins");
        }
        auth.fail_hva = None;

        // Forbidden HPA: authority pins into frame range on
        // page 1; refused, prior page unpinned, no leaf.
        let mut bad_auth = FixtureAuthority::new(0x7F00_0000, 0x8FFF_F000);
        if apply_memslot(
            &mut builder,
            &mut pool,
            &slot,
            &mut bad_auth,
            &policy,
            &mut scratch,
            EPT_CACHE_WB,
        ) != Err(MapError::ForbiddenHpa(0x9000_0000))
            || bad_auth.unpins != 1
            || builder.lookup(&pool, 0x10_0000).is_some()
        {
            return TestResult::Fail("forbidden HPA must refuse without mapping");
        }

        // Happy path: 4 pages RWX, then a readonly slot RX.
        let applied = match apply_memslot(
            &mut builder,
            &mut pool,
            &slot,
            &mut auth,
            &policy,
            &mut scratch,
            EPT_CACHE_WB,
        ) {
            Ok(a) => a,
            Err(_) => return TestResult::Fail("EPT memslot apply failed"),
        };
        if applied.pages != 4 || applied.perms != Perms::RWX {
            return TestResult::Fail("applied memslot mismatch");
        }
        match builder.lookup(&pool, 0x10_2345) {
            Some((0x4000_2345, p)) if p == Perms::RWX => {}
            _ => return TestResult::Fail("EPT memslot lookup mismatch"),
        }
        let ro = desc(1, KVM_MEM_READONLY, 0x20_0000, 0x2000, 0x7F01_0000);
        let mut ro_auth = FixtureAuthority::new(0x7F01_0000, 0x5000_0000);
        if apply_memslot(
            &mut builder,
            &mut pool,
            &ro,
            &mut ro_auth,
            &policy,
            &mut scratch,
            EPT_CACHE_WB,
        )
        .is_err()
        {
            return TestResult::Fail("readonly memslot apply failed");
        }
        match builder.lookup(&pool, 0x20_0000) {
            Some((0x5000_0000, p)) if p == Perms::RX => {}
            _ => return TestResult::Fail("readonly slot must map RX"),
        }
        TestResult::Pass
    }

    fn smoke_memslot_npt_large_remove_replace() -> TestResult {
        let mut pool = FixturePool { used: 0 };
        let mut builder = match SlatBuilder::<NptCodec>::new(&mut pool) {
            Ok(b) => b,
            Err(_) => return TestResult::Fail("NPT builder root alloc failed"),
        };
        let policy = PinPolicy::default();
        // 2 MiB slot, GPA/HPA both 2 MiB aligned, contiguous
        // pins: must coalesce into one large leaf.
        let slot = desc(0, 0, 0x4000_0000, 0x20_0000, 0x7F00_0000);
        let mut auth = FixtureAuthority::new(0x7F00_0000, 0x8000_0000);
        let mut scratch = [0u64; 512];
        if apply_memslot(
            &mut builder,
            &mut pool,
            &slot,
            &mut auth,
            &policy,
            &mut scratch,
            SvmBackend::CACHE,
        )
        .is_err()
        {
            return TestResult::Fail("NPT memslot apply failed");
        }
        match builder.lookup(&pool, 0x4000_0000 + 0x1F_FFFF) {
            Some((hpa, p)) if hpa == 0x8000_0000 + 0x1F_FFFF && p == Perms::RWX => {}
            _ => return TestResult::Fail("NPT large lookup mismatch"),
        }
        // Partial unmap of the large leaf refuses, proving
        // the coalescing really produced a large leaf.
        if builder.unmap_range(&mut pool, 0x4000_0000, PAGE_SIZE)
            != Err(SlatError::PartialLargeLeaf)
        {
            return TestResult::Fail("coalesced slot must be a large leaf");
        }

        // Removal order: unmap, flush, unpin. The flush
        // closure records the unpin count it observes; it
        // must run before any unpin.
        let unpins_at_flush = Cell::new(u64::MAX);
        let auth_unpins = &auth.unpins as *const u64;
        let mut flush = || {
            // SAFETY: fixture-only; auth outlives the call
            // and nothing mutates it concurrently.
            unpins_at_flush.set(unsafe { *auth_unpins });
        };
        if remove_memslot(&mut builder, &mut pool, &slot, &mut auth, &mut flush).is_err() {
            return TestResult::Fail("memslot remove failed");
        }
        if unpins_at_flush.get() != 0 || auth.unpins != 512 {
            return TestResult::Fail("flush must run before unpin");
        }
        if builder.lookup(&pool, 0x4000_0000).is_some() {
            return TestResult::Fail("removed slot must not translate");
        }

        // Replacement shape: same slot id/GPA, new backing.
        let slot2 = desc(0, 0, 0x4000_0000, 0x2000, 0x7F02_0000);
        let mut auth2 = FixtureAuthority::new(0x7F02_0000, 0x6000_0000);
        if apply_memslot(
            &mut builder,
            &mut pool,
            &slot2,
            &mut auth2,
            &policy,
            &mut scratch,
            SvmBackend::CACHE,
        )
        .is_err()
        {
            return TestResult::Fail("replacement memslot apply failed");
        }
        match builder.lookup(&pool, 0x4000_1000) {
            Some((0x6000_1000, _)) => {}
            _ => return TestResult::Fail("replacement lookup mismatch"),
        }
        TestResult::Pass
    }

    fn smoke_slat_root_and_exit_translation() -> TestResult {
        // EPTP: root 0x300000 | WB(6) | walk-1=3 <<3 = 0x30001E.
        let caps = EptVpidCaps::decode((1 << 6) | (1 << 14));
        match SlatRoot::encode(Vendor::Vmx, 0x30_0000, Some(&caps)) {
            Ok(root) if root.hardware_value() == 0x30_001E && root.vendor() == Vendor::Vmx => {}
            _ => return TestResult::Fail("EPTP encode mismatch"),
        }
        let no_wb = EptVpidCaps::decode(1 << 6);
        if SlatRoot::encode(Vendor::Vmx, 0x30_0000, Some(&no_wb))
            != Err(BackendError::EptWbUnsupported)
        {
            return TestResult::Fail("EPT without WB must refuse");
        }
        match SlatRoot::encode(Vendor::Svm, 0x30_0000, None) {
            Ok(root) if root.hardware_value() == 0x30_0000 && root.vendor() == Vendor::Svm => {}
            _ => return TestResult::Fail("NPT root encode mismatch"),
        }
        if SlatRoot::encode(Vendor::Svm, 0x30_0123, None)
            != Err(BackendError::RootMisaligned(0x30_0123))
            || SlatRoot::encode(Vendor::Vmx, 0, None) != Err(BackendError::RootMisaligned(0))
        {
            return TestResult::Fail("misaligned root must refuse");
        }

        let io = translate_svm_exit(SvmExit::Io(crate::x86_64::svm::IoExit {
            port: 0x3F8,
            direction: IoDirection::Out,
            size: 1,
            string: false,
            rep: false,
            value: 0x41,
        }));
        match io {
            BackendExit::Io {
                direction_in: false,
                port: 0x3F8,
                value: 0x41,
                ..
            } if io.reason_code() == exit_reason::IO => {}
            _ => return TestResult::Fail("SVM IO exit translation mismatch"),
        }
        if translate_svm_exit(SvmExit::Hlt).reason_code() != exit_reason::HLT
            || translate_svm_exit(SvmExit::Shutdown).reason_code() != exit_reason::SHUTDOWN
            || translate_svm_exit(SvmExit::Intr).reason_code() != exit_reason::INTR
            || translate_svm_exit(SvmExit::InterruptWindow).reason_code()
                != exit_reason::IRQ_WINDOW_OPEN
        {
            return TestResult::Fail("SVM exit reason codes mismatch");
        }
        match translate_svm_exit(SvmExit::InvalidGuestState) {
            BackendExit::FailEntry {
                hardware_entry_failure_reason: u64::MAX,
            } => {}
            _ => return TestResult::Fail("invalid guest state must be FAIL_ENTRY"),
        }
        match translate_svm_exit(SvmExit::Unhandled {
            reason: crate::x86_64::svm::ExitReason::Unknown(0x1234),
            exit_code: 0x1234,
        }) {
            BackendExit::Unknown {
                hardware_exit_reason: 0x1234,
            } => {}
            _ => return TestResult::Fail("unhandled exit must stay Unknown verbatim"),
        }
        TestResult::Pass
    }

    kernel_test_in!("arch/kvm_backend", smoke_backend_selection_and_policy);
    kernel_test_in!("arch/kvm_backend", smoke_memslot_ept_apply_and_refusals);
    kernel_test_in!("arch/kvm_backend", smoke_memslot_npt_large_remove_replace);
    kernel_test_in!("arch/kvm_backend", smoke_slat_root_and_exit_translation);
}
