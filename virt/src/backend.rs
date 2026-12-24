// SPDX-License-Identifier: GPL-2.0-or-later
// SPDX-FileCopyrightText: NARF contributors
// Linux kernel credits: see LICENSES.md.

//! KVM_RUN wiring: vendor backend behind [`VcpuBackend`]
//! (tracker #3436, KVM wiring lane 2).
//!
//! What is wired here, against what has merged:
//!
//! - **SVM live path** ([`SvmRunBackend`]): memslot registry
//!   → NPT leaves synced before every entry
//!   ([`VmSlat::sync`] over `kvm_backend::apply_memslot`,
//!   leaves only from the registry's pinned set, frame/TCB
//!   HPAs refused),
//!   regs/sregs/MSRs synced into the VMCB, pending
//!   IO/MMIO/hypercall completions consumed from the run
//!   page, interrupt injection / interrupt-window arming,
//!   `VMRUN` via `svm::Vcpu::run_once`, exit dispatch via
//!   `svm::dispatch_exit_with` (multi-slot NPF
//!   classification), and exit translation into the
//!   `kvm_run` image ([`crate::vcpu::Exit`]).
//! - **PV guest path** (#4155): both vendor dispatches
//!   accept the KVM paravirt MSR registrations (whole page
//!   in writable RAM or `#GP`); [`PvState`] produces the
//!   pvclock/wall-clock/steal pages into guest memory
//!   through the pin token on every entry and marks steal
//!   preempted on exit to the VMM. CPUID claims
//!   `CLOCKSOURCE|CLOCKSOURCE2|STEAL_TIME|PV_UNHALT|
//!   PV_TLB_FLUSH|PV_SEND_IPI|POLL_CONTROL` (hypercalls
//!   serviced in `host`, #4171).
//! - **VMX**: the run loop, VMX chardev bridge and per-CPU
//!   VMXON live in [`crate::vmx_backend`] and
//!   [`crate::vmx_cpu`]; this module supplies the shared
//!   pieces (vendor selection, the EPT half of memslot sync
//!   — [`VmSlat`] over `EptCodec` — MMIO decode, XSAVE
//!   sync, `kvm_run` error exits).
//! - **MMIO**: an NPF outside every memslot is decoded from
//!   the VMCB decode-assist instruction bytes
//!   ([`decode_mmio_insn`], the common `MOV` forms) into a
//!   Linux `KVM_EXIT_MMIO` with length and write data; the
//!   VMM's read data is written back to the destination
//!   register on the next entry. Anything the decoder does
//!   not cover (string IO, locked/complex MMIO, no decode
//!   assists) is `KVM_EXIT_INTERNAL_ERROR` /
//!   `KVM_INTERNAL_ERROR_EMULATION` — Linux's answer for an
//!   emulation failure — and faults the vCPU until reset,
//!   never a fabricated MMIO exit with invented length/data.
//!
//! The chardev bridge ([`SvmBridge`], seam 1/5 of tracker
//! #3436) now constructs one real [`SvmRunBackend`] per
//! vCPU on the `KVM_CREATE_VCPU` path: it allocates the
//! VMCB/host-VMCB/IOPM/MSRPM/SLAT pages from an injected
//! page source, initialises the permission bitmaps
//! deny-all, and allocates the ASID. The bridge also owns
//! the per-CPU SVM enablement manager
//! ([`crate::svm_cpu`], instantiated with the production
//! HSAVE allocator in [`crate::residency`]) and drives it
//! around every `KVM_RUN`: checkout acquires the residency
//! on the caller's pinned CPU (lazy HSAVE + `EFER.SVME`
//! on first residency there, refcount after), checkin
//! releases it on the same CPU, and the backend is
//! checked out of the bridge for the dispatch so no bridge
//! lock is held across guest entry. Memslot pinning is
//! real: the devfs bridge pins the VMM's pages at
//! `KVM_SET_USER_MEMORY_REGION` through the memory
//! manager's GUP path under an mmu-interval notifier, and
//! [`VmSlat::sync`] installs leaves only from that pinned
//! set — no guest runs on unpinned memory, and a slot
//! whose mapping was invalidated under it is unmapped and
//! refused at entry until re-set. Honest seams that
//! remain: guest entry itself is gated
//! ([`crate::residency::RunGate`]) only on a host
//! without a usable XSAVE mask: pin authority is wired
//! (the production bridge sets that flag; memslots are
//! backed by real MM pins, see above) and backends are
//! constructed with host+guest XSAVE areas (sized for
//! the boot-selected host mask, `xsave::task_xfeatures`)
//! with the stored `kvm_xsave`/`kvm_xcrs` state syncing
//! in/out around entry, so guest vector state neither
//! leaks into nor clobbers the host thread's; where no
//! usable mask exists no areas are allocated, the
//! gate's `xsave_areas` flag stays honestly false, and
//! checkout answers `ENOSYS` before allocating or
//! enabling anything. Residency is per-run under a pin
//! until a scheduler preempt notifier makes load/unload
//! residency sound (see [`crate::residency`]);
//! multi-vCPU VMs (this backend is one vCPU with its own
//! SLAT root; sharing a root across vCPUs, and the
//! shootdowns memslot changes then need, are SMP work);
//! TSC scaling (a stored `KVM_SET_TSC_KHZ` is refused at
//! `KVM_RUN` rather than silently unscaled; the offset is
//! applied).
//!
//! Hardware untested: no guest has run through this wiring
//! on silicon or nested. The fixtures validate translation,
//! state sync, memslot sync and completion logic; the live
//! payload run needs the bridge plus SVM hardware/nesting
//! and skips by [`svm_payload_skip_reason`] where SVM/NP is
//! unavailable.

use alloc::vec::Vec;

use narf_arch::x86_64::kvm_backend::{
    apply_memslot, remove_memslot, select_backend,
    translate_svm_exit as backend_translate_svm_exit, BackendCaps, BackendError, BackendExit,
    BackendPolicy, MapError, MemslotDesc, PinAuthority, PinError, PinPolicy,
    SystemEvent as BackendSystemEvent, Vendor,
};
use narf_arch::x86_64::slat::{
    EptCodec, NptCodec, PagePool, SlatBuilder, SlatCodec, SlatError, ENTRIES_PER_TABLE,
};
use narf_arch::x86_64::svm::{
    self, Dispatch, EventType, Exit as SvmExit, GuestConfig, NptRoot, SvmCaps, Vmcb, VmcbSeg,
    XsaveAreas,
};
use narf_arch::x86_64::vmx::VmxCaps;
use narf_arch::x86_64::xsave;

use crate::abi::{
    get_u32, get_u64, put_u32, put_u64, Errno, KvmResult, MSR_KVM_POLL_CONTROL, MSR_KVM_STEAL_TIME,
    MSR_KVM_SYSTEM_TIME, MSR_KVM_SYSTEM_TIME_NEW, MSR_KVM_WALL_CLOCK, MSR_KVM_WALL_CLOCK_NEW,
};
use crate::clock::{PvclockVcpuTimeInfo, PvclockWallClock, StealTime, TscScaling, VmClock};
use crate::irq::PendingIrq;
use crate::memslot::{Memslot, MemslotRegistry, PinToken};
use crate::residency::{BridgeHsaveAllocator, RunGate};
use crate::svm_cpu::{HardwareSvmOps, HsaveAllocator, SvmCpuEnablement, SvmCpuOps};
use crate::vcpu::{Exit, Regs, Sregs, SystemEvent, Vcpu, VcpuBackend, PIO_DATA_OFFSET};

/// `KVM_INTERNAL_ERROR_EMULATION` (linux/kvm.h,
/// probe-verified against the system UAPI headers).
pub const KVM_INTERNAL_ERROR_EMULATION: u32 = 1;
/// `KVM_INTERNAL_ERROR_UNEXPECTED_EXIT_REASON`.
pub const KVM_INTERNAL_ERROR_UNEXPECTED_EXIT_REASON: u32 = 4;

/// Bounded internal-exit loop per `KVM_RUN`: CPUID/MSR/CR8
/// exits are handled inside dispatch and re-enter without
/// returning to the VMM, but a guest spinning on them must
/// not hold the host CPU forever. On exhaustion the run ends
/// as after a host interrupt: other tasks get the CPU and the
/// guest is entered again (see [`crate::host::KVM_RUN_AGAIN`];
/// Linux needs no bound, since its loop can be preempted).
pub const MAX_INTERNAL_EXITS: u32 = 1024;

// ── Guest-memory access + PV page production (#4155) ───────

/// Read/write host-physical memory. The HPAs handed here
/// come only from installed SLAT leaves / pin tokens
/// (pinned memslot pages), never from guest input; the
/// kernel adapter supplies its direct map. VMX MMIO decode
/// reads through it; PV page production writes through it.
pub trait HostPhysAccess: core::fmt::Debug {
    /// Copy `buf.len()` bytes at host-physical `pa` (never
    /// crossing a page, the caller splits). False if the
    /// address is not readable.
    fn read_phys(&self, pa: u64, buf: &mut [u8]) -> bool;
    /// Write `buf` at host-physical `pa` (never crossing a
    /// page). False if not writable.
    fn write_phys(&self, pa: u64, buf: &[u8]) -> bool;
}

/// No accessor wired: every guest-memory access fails, so
/// MMIO decode reports an emulation error and PV pages are
/// not produced rather than guessed at.
#[derive(Copy, Clone, Debug, Default)]
pub struct NoPhysAccess;

impl HostPhysAccess for NoPhysAccess {
    fn read_phys(&self, _pa: u64, _buf: &mut [u8]) -> bool {
        false
    }
    fn write_phys(&self, _pa: u64, _buf: &[u8]) -> bool {
        false
    }
}

/// What a bridge gives a backend for guest-memory access
/// when none has been set.
pub(crate) static NO_PHYS_ACCESS: NoPhysAccess = NoPhysAccess;

fn read_gpa(
    memslots: &MemslotRegistry,
    phys: &dyn HostPhysAccess,
    gpa: u64,
    buf: &mut [u8],
) -> bool {
    match memslots.hpa_for_gpa(gpa, buf.len() as u64, false) {
        Some(hpa) => phys.read_phys(hpa, buf),
        None => false,
    }
}

fn write_gpa(memslots: &MemslotRegistry, phys: &dyn HostPhysAccess, gpa: u64, buf: &[u8]) -> bool {
    // Writable slots only: production must never write a
    // read-only slot, whatever the guest registered.
    match memslots.hpa_for_gpa(gpa, buf.len() as u64, true) {
        Some(hpa) => phys.write_phys(hpa, buf),
        None => false,
    }
}

/// Per-backend paravirt production state (#4155): the VM
/// clock snapshot handed over at `KVM_RUN` dispatch, the
/// steal schedule-in/out bracket around a run, and the
/// pvclock/wall-clock/steal page writes on entry. Shared
/// by the SVM and VMX backends; the vendor loops call
/// [`Self::on_entry`] before every entry (internal
/// re-entries included, so a registration the guest just
/// wrote is produced before it resumes) and
/// [`Self::on_exit`] when returning to the VMM.
#[derive(Debug, Default)]
pub(crate) struct PvState {
    clock: Option<VmClock>,
    incoming: Option<VmClock>,
    now_ns: u64,
    host_tsc_khz: u32,
    run_start_tsc: u64,
    scheduled_in: bool,
}

impl PvState {
    pub(crate) fn set_run_clock(&mut self, clock: VmClock, now_ns: u64, host_tsc_khz: u32) {
        // Adopt a fresh snapshot only when the VM clock
        // actually changed (SET_CLOCK / first anchor): the
        // backend copy carries the production version
        // counter and the TSC anchor across runs, and
        // re-adopting an identical snapshot would rewind
        // both.
        if self.incoming != Some(clock) {
            self.clock = Some(clock);
            self.incoming = Some(clock);
        }
        self.now_ns = now_ns;
        self.host_tsc_khz = host_tsc_khz;
    }

    pub(crate) fn reset_schedule(&mut self) {
        self.scheduled_in = false;
    }

    fn tsc_khz(&self) -> u32 {
        if self.host_tsc_khz != 0 {
            return self.host_tsc_khz;
        }
        // Platform layer supplied none: the calibrated TSC
        // frequency (HPET cross-check or CPUID 15h/16h).
        let hz = narf_arch::x86_64::tsc::frequency_hz();
        let hz = if hz != 0 {
            hz
        } else {
            narf_arch::x86_64::tsc::calibrate_via_cpuid()
        };
        (hz / 1000) as u32
    }

    fn scaling(&self) -> Option<TscScaling> {
        TscScaling::from_tsc_khz(self.tsc_khz())
    }

    pub(crate) fn on_entry(
        &mut self,
        vcpu: &mut Vcpu,
        memslots: &MemslotRegistry,
        phys: &dyn HostPhysAccess,
    ) -> bool {
        self.on_entry_at(vcpu, memslots, phys, narf_arch::x86_64::tsc::rdtsc())
    }

    /// Entry production at an explicit host TSC (fixtures).
    /// Returns true when the guest requested a TLB flush
    /// while scheduled out (`KVM_VCPU_FLUSH_TLB`); the
    /// caller arms its vendor flush before entry.
    pub(crate) fn on_entry_at(
        &mut self,
        vcpu: &mut Vcpu,
        memslots: &MemslotRegistry,
        phys: &dyn HostPhysAccess,
        host_tsc: u64,
    ) -> bool {
        let pages = vcpu.msrs.pv_pages;
        let mut flush = false;
        if !self.scheduled_in {
            self.scheduled_in = true;
            self.run_start_tsc = host_tsc;
            // Steal schedule-in: read the guest's preempted
            // byte back first — its FLUSH_TLB CAS is the
            // whole point of the byte.
            let mut guest_byte = 0u8;
            if let Some(gpa) = pages.steal_time_gpa {
                let mut b = [0u8; 1];
                if read_gpa(memslots, phys, gpa + 16, &mut b) {
                    guest_byte = b[0];
                }
            }
            flush = vcpu.steal.schedule_in(self.now_ns, guest_byte);
        }
        if pages.system_time_gpa.is_none()
            && pages.wall_clock_gpa.is_none()
            && pages.steal_time_gpa.is_none()
        {
            return flush;
        }
        let scaling = self.scaling();
        let khz = u128::from(self.tsc_khz());
        let clock = self.clock.get_or_insert_with(VmClock::default);
        // Anchor the TSC epoch on first production: a clock
        // SET without KVM_CLOCK_HOST_TSC (or never SET) has
        // host_tsc_at_set == 0, which would make system_time
        // count from TSC zero. Back-date the anchor by the
        // host time elapsed since the SET instead.
        if clock.host_tsc_at_set == 0 {
            let elapsed_ns = match clock.host_ns_at_set {
                Some(anchor) => self.now_ns.saturating_sub(anchor),
                None => 0,
            };
            let elapsed_ticks = (u128::from(elapsed_ns) * khz / 1_000_000) as u64;
            clock.host_tsc_at_set = host_tsc.wrapping_sub(elapsed_ticks);
            if clock.host_ns_at_set.is_none() && self.now_ns != 0 {
                clock.host_ns_at_set = Some(self.now_ns);
            }
        }
        if pages.system_time_gpa.is_some() || pages.wall_clock_gpa.is_some() {
            clock.bump_version();
        }
        if let (Some(gpa), Some(scaling)) = (pages.system_time_gpa, scaling) {
            // No honest page without a TSC frequency: a
            // zero mul would freeze guest time. Wall/steal
            // production below does not need the scaling.
            let guest_tsc = host_tsc.wrapping_add(vcpu.tsc.offset as u64);
            let (updating, stable) = clock.page_images(host_tsc, guest_tsc, scaling);
            let mut buf = [0u8; PvclockVcpuTimeInfo::SIZE];
            updating.write_to(&mut buf);
            if write_gpa(memslots, phys, gpa, &buf) {
                stable.write_to(&mut buf);
                write_gpa(memslots, phys, gpa, &buf);
            }
        }
        if let Some(gpa) = pages.wall_clock_gpa {
            let (updating, stable) = clock.wall_clock_images();
            let mut buf = [0u8; PvclockWallClock::SIZE];
            updating.write_to(&mut buf);
            if write_gpa(memslots, phys, gpa, &buf) {
                stable.write_to(&mut buf);
                write_gpa(memslots, phys, gpa, &buf);
            }
        }
        if let Some(gpa) = pages.steal_time_gpa {
            write_steal_page(&vcpu.steal, memslots, phys, gpa);
        }
        flush
    }

    pub(crate) fn on_exit(
        &mut self,
        vcpu: &mut Vcpu,
        memslots: &MemslotRegistry,
        phys: &dyn HostPhysAccess,
    ) {
        self.on_exit_at(vcpu, memslots, phys, narf_arch::x86_64::tsc::rdtsc())
    }

    /// Exit bracket at an explicit host TSC (fixtures):
    /// mark preempted and produce the steal page so guest
    /// shootdowns take the PV_TLB_FLUSH CAS path while this
    /// vCPU is out. Exit host time is dispatch time plus
    /// the TSC-measured run duration.
    pub(crate) fn on_exit_at(
        &mut self,
        vcpu: &mut Vcpu,
        memslots: &MemslotRegistry,
        phys: &dyn HostPhysAccess,
        host_tsc: u64,
    ) {
        if !self.scheduled_in {
            return;
        }
        self.scheduled_in = false;
        let elapsed_ns = self
            .scaling()
            .map(|s| s.delta_ns(host_tsc.wrapping_sub(self.run_start_tsc)))
            .unwrap_or(0);
        vcpu.steal
            .schedule_out(self.now_ns.wrapping_add(elapsed_ns));
        if let Some(gpa) = vcpu.msrs.pv_pages.steal_time_gpa {
            write_steal_page(&vcpu.steal, memslots, phys, gpa);
        }
    }
}

fn write_steal_page(
    steal: &StealTime,
    memslots: &MemslotRegistry,
    phys: &dyn HostPhysAccess,
    gpa: u64,
) {
    let mut buf = [0u8; StealTime::SIZE];
    steal.write_to(&mut buf);
    write_gpa(memslots, phys, gpa, &buf);
}

pub(crate) fn backend_error_errno(e: BackendError) -> Errno {
    match e {
        BackendError::NoBackend | BackendError::SlatUnsupported(_) => Errno::Enodev,
        BackendError::FirmwareDisabled(_) => Errno::Eperm,
        BackendError::Ambiguous
        | BackendError::NestedUnsupported
        | BackendError::MsrAllowAllUnsupported
        | BackendError::RootMisaligned(_)
        | BackendError::EptWbUnsupported => Errno::Einval,
    }
}

/// Select the vendor backend for a VM from decoded caps,
/// enforcing the default policy (nested off, MSR
/// default-deny). The bridge calls this once per VM; the
/// answer decides which backend object it constructs.
pub fn select_vendor(svm: Option<&SvmCaps>, vmx: Option<&VmxCaps>) -> KvmResult<BackendCaps> {
    BackendPolicy::DEFAULT
        .validate()
        .map_err(backend_error_errno)?;
    select_backend(svm, vmx).map_err(backend_error_errno)
}

/// Why a live SVM payload run must skip on this CPU, or
/// `None` if it may run. Pure over the caps snapshot so the
/// fixture decision is testable without touching hardware
/// (reading the caps themselves is CPL0 work for the
/// bridge/kernel-test harness).
pub fn svm_payload_skip_reason(caps: &SvmCaps) -> Option<&'static str> {
    if !caps.supported {
        Some("SVM not advertised")
    } else if caps.disabled && caps.locked {
        // Unlocked SVMDIS is cleared by the enable sequence
        // (Linux does the same); only locked SVMDIS skips.
        Some("SVM firmware-disabled (VM_CR.SVMDIS locked)")
    } else if !caps.np {
        Some("nested paging (NP) not advertised")
    } else if caps.n_asids < 2 {
        Some("no guest ASID available")
    } else {
        None
    }
}

/// Acquire the per-CPU SVM residency a vCPU needs before
/// its first `KVM_RUN` entry on `cpu` (seam 3/5): lazy
/// HSAVE allocation + `EFER.SVME` enable on first
/// residency, refcount afterwards, honest errno on
/// no-SVM / firmware-disabled / already-owned refusal.
/// The bridge holds the residency until the vCPU leaves
/// the CPU, then calls [`release_svm_residency`].
pub fn ensure_svm_enabled_for_run<O: SvmCpuOps, A: HsaveAllocator>(
    enablement: &mut SvmCpuEnablement<O, A>,
    cpu: u32,
    caps: &SvmCaps,
) -> KvmResult<()> {
    enablement
        .acquire_for_vcpu_run(cpu, caps)
        .map_err(|e| e.errno())
}

/// Release one SVM residency on `cpu`; `true` when SVM
/// was disabled there (last residency, HSAVE freed).
pub fn release_svm_residency<O: SvmCpuOps, A: HsaveAllocator>(
    enablement: &mut SvmCpuEnablement<O, A>,
    cpu: u32,
) -> KvmResult<bool> {
    enablement.release(cpu).map_err(|e| e.errno())
}

// ── Memslot → EPT/NPT live sync ─────────────────────────────

pub(crate) fn map_error_errno(e: MapError) -> Errno {
    match e {
        MapError::Pin(PinError::NoAuthority) => Errno::Enosys,
        MapError::Pin(PinError::FrameMemory(_)) | MapError::ForbiddenHpa(_) => Errno::Eperm,
        MapError::Pin(PinError::NotMapped(_) | PinError::NotWritable(_)) => Errno::Efault,
        MapError::Slat(SlatError::OutOfTables) => Errno::Enomem,
        _ => Errno::Einval,
    }
}

fn desc_from(slot: &Memslot) -> MemslotDesc {
    MemslotDesc {
        slot: slot.slot,
        flags: slot.flags,
        guest_phys_addr: slot.guest_phys_addr,
        memory_size: slot.memory_size,
        userspace_addr: slot.userspace_addr,
    }
}

/// Adapter presenting one slot's already-pinned set to
/// `kvm_backend::apply_memslot`/`remove_memslot`, whose
/// `PinAuthority` shape predates the unified pin path.
/// `pin_page` does not pin: it returns the HPA the registry's
/// token recorded for that HVA at `SET_USER_MEMORY_REGION`
/// time, and refuses an HVA outside the pinned set.
/// `unpin_page` is a no-op because unpinning is dropping the
/// token, which the caller does after unmap + TLB flush.
struct PinnedSetAuthority<'a> {
    userspace_addr: u64,
    token: &'a PinToken,
}

impl PinAuthority for PinnedSetAuthority<'_> {
    fn pin_page(&mut self, hva: u64, _readonly: bool) -> Result<u64, PinError> {
        let offset = hva
            .checked_sub(self.userspace_addr)
            .filter(|offset| offset % 4096 == 0)
            .ok_or(PinError::NotMapped(hva))?;
        self.token
            .hpas()
            .get((offset / 4096) as usize)
            .copied()
            .ok_or(PinError::NotMapped(hva))
    }

    fn unpin_page(&mut self, _hva: u64) {}
}

/// One VM's second-level tables plus the memslot set
/// currently installed in them. Generic over the codec so
/// the SVM (NPT) and VMX (EPT) paths share the sync logic;
/// the cache byte is the vendor's (`BackendCaps::cache_byte`).
///
/// Leaves are installed only from the registry's pinned set
/// (see [`PinToken`]): sync never pins, and the applied set
/// holds a token clone per slot so the pins outlive slot
/// deletion until the leaves are unmapped and flushed.
pub struct VmSlat<C: SlatCodec, P: PagePool> {
    builder: SlatBuilder<C>,
    pool: P,
    forbidden_hpa: Vec<(u64, u64)>,
    applied: Vec<(MemslotDesc, PinToken)>,
    scratch: Vec<u64>,
    cache: u8,
}

impl<C: SlatCodec, P: PagePool> core::fmt::Debug for VmSlat<C, P> {
    fn fmt(&self, f: &mut core::fmt::Formatter<'_>) -> core::fmt::Result {
        f.debug_struct("VmSlat")
            .field("applied_slots", &self.applied.len())
            .field("cache", &self.cache)
            .finish_non_exhaustive()
    }
}

/// SVM/NPT instantiation.
pub type SvmSlat<P> = VmSlat<NptCodec, P>;
/// VMX/EPT instantiation (driven by `vmx_backend`).
pub type VmxSlat<P> = VmSlat<EptCodec, P>;

impl<C: SlatCodec, P: PagePool> VmSlat<C, P> {
    pub fn new(mut pool: P, cache: u8, forbidden_hpa: Vec<(u64, u64)>) -> Result<Self, SlatError> {
        let builder = SlatBuilder::new(&mut pool)?;
        Ok(Self {
            builder,
            pool,
            forbidden_hpa,
            applied: Vec::new(),
            scratch: Vec::new(),
            cache,
        })
    }

    /// Physical address of the SLAT root table (the NPT
    /// root for `VMCB.N_CR3`, or the EPT root the EPTP
    /// encodes via `SlatRoot::encode`).
    pub fn root_phys(&self) -> u64 {
        self.builder.root_phys(&self.pool)
    }

    pub fn applied_len(&self) -> usize {
        self.applied.len()
    }

    /// Software walk for fixtures/diagnostics (not a
    /// hardware translation claim).
    pub fn lookup(&self, gpa: u64) -> Option<(u64, narf_arch::x86_64::slat::Perms)> {
        self.builder.lookup(&self.pool, gpa)
    }

    /// Diff the registry against the applied set and make
    /// the tables match: removed/replaced/invalidated slots
    /// are unmapped (unmap → `tlb_flush` → drop the token
    /// clone, which unpins once the registry's reference is
    /// also gone), new slots are installed from their pinned
    /// HPAs after the forbidden-HPA check. Returns whether
    /// anything changed (the caller then arms a TLB flush
    /// for the next entry). A desired slot whose pin set was
    /// invalidated (the VMM unmapped or downgraded the
    /// backing range) is never installed: sync removes any
    /// leaves it had and answers `EFAULT`, so guest entry is
    /// refused until the VMM deletes or re-sets the slot.
    ///
    /// Sound only while no vCPU of this VM is executing:
    /// `apply_memslot`'s rollback and the deferred flush
    /// both assume no guest can cache a leaf being changed.
    /// On error the applied set still describes exactly what
    /// is installed, so a later sync retries the remainder.
    pub fn sync(
        &mut self,
        registry: &MemslotRegistry,
        tlb_flush: &mut dyn FnMut(),
    ) -> KvmResult<bool> {
        let desired: Vec<(MemslotDesc, PinToken)> = registry
            .iter_pinned()
            .map(|(slot, pin)| (desc_from(slot), pin.clone()))
            .collect();
        let mut changed = false;
        // Removals first: a replaced slot frees its GPA range
        // before the new mapping installs over it. A slot
        // whose token was invalidated is removed even though
        // the registry still lists it.
        let mut i = 0;
        while i < self.applied.len() {
            let (desc, token) = &self.applied[i];
            let still_desired = desired
                .iter()
                .any(|(d, t)| d == desc && !t.is_invalidated() && !token.is_invalidated());
            if still_desired {
                i += 1;
                continue;
            }
            let (desc, token) = self.applied.remove(i);
            let mut authority = PinnedSetAuthority {
                userspace_addr: desc.userspace_addr,
                token: &token,
            };
            remove_memslot(
                &mut self.builder,
                &mut self.pool,
                &desc,
                &mut authority,
                tlb_flush,
            )
            .map_err(map_error_errno)?;
            // Unpin (once the registry reference is gone)
            // only after unmap + flush above.
            drop(token);
            changed = true;
        }
        for (desc, token) in &desired {
            if token.is_invalidated() {
                return Err(Errno::Efault);
            }
            if self.applied.iter().any(|(d, _)| d == desc) {
                continue;
            }
            let pages = (desc.memory_size / 4096) as usize;
            if self.scratch.len() < pages {
                self.scratch.resize(pages, 0);
            }
            let policy = PinPolicy {
                forbidden_hpa: &self.forbidden_hpa,
            };
            let mut authority = PinnedSetAuthority {
                userspace_addr: desc.userspace_addr,
                token,
            };
            apply_memslot(
                &mut self.builder,
                &mut self.pool,
                desc,
                &mut authority,
                &policy,
                &mut self.scratch,
                self.cache,
            )
            .map_err(map_error_errno)?;
            self.applied.push((*desc, token.clone()));
            changed = true;
        }
        Ok(changed)
    }
}

// ── Exit translation ────────────────────────────────────────

pub(crate) fn internal_error(suberror: u32, data: &[u64]) -> Exit {
    let mut words = [0u64; 16];
    let n = data.len().min(16);
    words[..n].copy_from_slice(&data[..n]);
    Exit::InternalError {
        suberror,
        data: words,
        ndata: n as u32,
    }
}

/// Emulation failure: the guest did something this backend
/// cannot emulate and the VMM cannot be handed a faithful
/// device exit for. `data` carries the fault facts for the
/// VMM log; Linux reserves the data layout per suberror, so
/// consumers must not parse it beyond diagnostics.
pub(crate) fn emulation_error(data: &[u64]) -> Exit {
    internal_error(KVM_INTERNAL_ERROR_EMULATION, data)
}

/// Translate a vendor-neutral [`BackendExit`] into the
/// `kvm_run` exit vocabulary. MMIO at this layer has no
/// instruction decode, so it becomes an emulation error;
/// the SVM path enriches it via [`translate_svm_exit`]
/// before calling this for the other variants.
pub fn exit_from_backend(exit: BackendExit, cpu: u32) -> Exit {
    match exit {
        BackendExit::Io {
            direction_in,
            size,
            port,
            string,
            rep,
            value,
        } => {
            if string || rep || !matches!(size, 1 | 2 | 4) {
                // String/repeat IO needs guest-memory access
                // and an RCX count the dispatch does not
                // carry; a count=1 exit would silently drop
                // transfers.
                return emulation_error(&[u64::from(port), u64::from(size)]);
            }
            Exit::Io {
                direction_in,
                size,
                port,
                count: 1,
                data: value.to_le_bytes()[..size as usize].to_vec(),
            }
        }
        BackendExit::Mmio {
            guest_phys_addr,
            write,
            ..
        } => emulation_error(&[guest_phys_addr, u64::from(write)]),
        BackendExit::Hlt => Exit::Hlt,
        BackendExit::Shutdown => Exit::Shutdown,
        BackendExit::FailEntry {
            hardware_entry_failure_reason,
        } => Exit::FailEntry {
            hardware_entry_failure_reason,
            cpu,
        },
        BackendExit::Intr => Exit::Intr,
        BackendExit::IrqWindowOpen => Exit::IrqWindowOpen,
        BackendExit::Hypercall {
            nr,
            arg0,
            arg1,
            arg2,
            arg3,
        } => Exit::Hypercall {
            nr,
            args: [arg0, arg1, arg2, arg3, 0, 0],
            longmode: true,
        },
        BackendExit::SystemEvent { event } => Exit::SystemEvent {
            event: match event {
                BackendSystemEvent::Shutdown => SystemEvent::Shutdown,
                BackendSystemEvent::Reset => SystemEvent::Reset,
                BackendSystemEvent::Crash => SystemEvent::Crash,
                BackendSystemEvent::Wakeup => SystemEvent::Wakeup,
                BackendSystemEvent::Suspend => SystemEvent::Suspend,
            },
            flags: 0,
        },
        BackendExit::InternalError {
            hardware_exit_reason,
        } => internal_error(
            KVM_INTERNAL_ERROR_UNEXPECTED_EXIT_REASON,
            &[hardware_exit_reason],
        ),
        BackendExit::Unknown {
            hardware_exit_reason,
        } => Exit::Unknown {
            hardware_exit_reason,
        },
    }
}

/// Translate an SVM dispatch exit, enriching MMIO with the
/// decoded instruction when the caller decoded one
/// (`mmio` from [`decode_mmio_insn`] over the VMCB
/// decode-assist bytes). A decoded access whose direction
/// disagrees with the NPF error code is distrusted and
/// falls back to the emulation error.
pub fn translate_svm_exit(exit: SvmExit, cpu: u32, mmio: Option<&MmioInsn>) -> Exit {
    if let SvmExit::Mmio(npf) = exit {
        if let Some(insn) = mmio {
            if insn.write == npf.write {
                return Exit::Mmio {
                    phys_addr: npf.gpa,
                    data: insn.data,
                    len: insn.access_len,
                    is_write: insn.write,
                };
            }
        }
        return emulation_error(&[npf.gpa, npf.error_code]);
    }
    exit_from_backend(backend_translate_svm_exit(exit), cpu)
}

// ── MMIO instruction decode ─────────────────────────────────

/// How a completed MMIO read lands in the destination
/// register (Intel SDM, MOV/MOVZX/MOVSX semantics).
#[derive(Copy, Clone, Debug, PartialEq, Eq)]
pub enum MmioExtend {
    /// Byte/word destination: upper bits preserved.
    Preserve,
    /// MOVZX / 32-bit MOV destination: zero-extended to
    /// `result_bits`; above 16 bits the write clears the
    /// rest of the register, at 16 bits it preserves it.
    Zero { result_bits: u8 },
    /// MOVSX: sign-extended from the access size to
    /// `result_bits`, then zero-extended above that.
    Sign { result_bits: u8 },
}

/// One decoded MMIO access. `len` is the whole instruction
/// (RIP advance on completion); `access_len` is the memory
/// operand size the VMM sees in `KVM_EXIT_MMIO.len`.
#[derive(Copy, Clone, Debug, PartialEq, Eq)]
pub struct MmioInsn {
    pub len: u32,
    pub access_len: u32,
    pub write: bool,
    /// Register operand, encoding index (0=RAX, 1=RCX,
    /// 2=RDX, 3=RBX, 4=RSP, 5=RBP, 6=RSI, 7=RDI, 8..15).
    pub reg: u8,
    /// Write data (little-endian, `access_len` bytes);
    /// zero for reads.
    pub data: [u8; 8],
    pub extend: MmioExtend,
}

/// Decode the common MMIO instruction forms from
/// decode-assist bytes: `MOV r/m,r` / `MOV r,r/m`
/// (88/89/8A/8B), `MOV r/m,imm` (C6/C7 /0), `MOVZX` /
/// `MOVSX` (0F B6/B7/BE/BF), `MOVSXD` (63, long mode
/// only — ARPL in 32-bit mode), and moffs `MOV` (A0..A3).
/// `reg_value` supplies guest register values by encoding
/// index for write data. Returns `None` for anything else
/// — the caller reports an emulation error rather than
/// guessing. Encodings are the Intel SDM opcode/ModRM/SIB
/// rules; the effective address itself is never computed
/// (the NPF already supplied the GPA), only the
/// displacement length matters.
pub fn decode_mmio_insn(bytes: &[u8], reg_value: &dyn Fn(u8) -> u64) -> Option<MmioInsn> {
    decode_mmio_insn_mode(bytes, reg_value, true)
}

/// [`decode_mmio_insn`] for a guest in 64-bit mode
/// (`long_mode`) or 32-bit protected mode. In 32-bit mode
/// there is no REX (0x40..0x4F are INC/DEC, not MMIO
/// forms, and decode refuses them), moffs addresses are 4
/// bytes (2 with 0x67), and a 0x67 ModRM form switches to
/// 16-bit addressing (no SIB; disp16 for mod=0 r/m=6 and
/// mod=2, disp8 for mod=1). 16-bit code and real mode are
/// not decoded:
/// their default operand size and ModRM addressing differ,
/// and the caller reports an emulation error.
pub fn decode_mmio_insn_mode(
    bytes: &[u8],
    reg_value: &dyn Fn(u8) -> u64,
    long_mode: bool,
) -> Option<MmioInsn> {
    let mut i = 0usize;
    let mut operand16 = false;
    let mut addr32 = false;
    // Legacy prefixes. LOCK/REP are refused: a locked or
    // repeated MMIO access is not a plain load/store the
    // VMM can be handed.
    loop {
        match *bytes.get(i)? {
            0x66 => operand16 = true,
            0x67 => addr32 = true,
            0x2e | 0x36 | 0x3e | 0x26 | 0x64 | 0x65 => {}
            0xf0 | 0xf2 | 0xf3 => return None,
            _ => break,
        }
        i += 1;
        if i > 4 {
            return None;
        }
    }
    let mut rex = 0u8;
    if long_mode && (0x40..=0x4f).contains(bytes.get(i)?) {
        rex = bytes[i];
        i += 1;
    }
    let rex_w = rex & 0x08 != 0;
    let rex_r = rex & 0x04 != 0;
    let opsize: u32 = if rex_w {
        8
    } else if operand16 {
        2
    } else {
        4
    };
    let opcode = *bytes.get(i)?;
    i += 1;

    // moffs forms: no ModRM, address follows the opcode.
    if (0xa0..=0xa3).contains(&opcode) {
        let addr_len = match (long_mode, addr32) {
            (true, false) => 8,
            (true, true) | (false, false) => 4,
            (false, true) => 2,
        };
        let len = (i + addr_len) as u32;
        if len > 15 || (len as usize) > bytes.len() {
            return None;
        }
        let access_len = if opcode == 0xa0 || opcode == 0xa2 {
            1
        } else {
            opsize
        };
        let write = opcode >= 0xa2;
        let mut data = [0u8; 8];
        if write {
            data = reg_value(0).to_le_bytes();
        }
        return Some(MmioInsn {
            len,
            access_len,
            write,
            reg: 0,
            data,
            extend: extend_for(access_len),
        });
    }

    let (write, access_len, extend, imm_len) = match opcode {
        0x88 => (true, 1, MmioExtend::Preserve, 0),
        0x89 => (true, opsize, MmioExtend::Preserve, 0),
        0x8a => (false, 1, MmioExtend::Preserve, 0),
        0x8b => (false, opsize, extend_for(opsize), 0),
        0xc6 => (true, 1, MmioExtend::Preserve, 1),
        0xc7 => (true, opsize, MmioExtend::Preserve, opsize.min(4)),
        // MOVSXD: source is r/m16 (66) or r/m32, sign-extended
        // to 64 with REX.W, else 32. Long mode only.
        0x63 if long_mode => (
            false,
            if operand16 { 2 } else { 4 },
            MmioExtend::Sign {
                result_bits: if rex_w { 64 } else { 32 },
            },
            0,
        ),
        0x0f => {
            let op2 = *bytes.get(i)?;
            i += 1;
            let result_bits = (opsize * 8) as u8;
            match op2 {
                0xb6 => (false, 1, MmioExtend::Zero { result_bits }, 0),
                0xb7 => (false, 2, MmioExtend::Zero { result_bits }, 0),
                0xbe => (false, 1, MmioExtend::Sign { result_bits }, 0),
                0xbf => (false, 2, MmioExtend::Sign { result_bits }, 0),
                _ => return None,
            }
        }
        _ => return None,
    };

    let modrm = *bytes.get(i)?;
    i += 1;
    let mode = modrm >> 6;
    if mode == 3 {
        return None; // register operand: cannot NPF
    }
    let reg_field = (modrm >> 3) & 0x7;
    if imm_len > 0 && reg_field != 0 {
        return None; // C6/C7 are /0 only
    }
    let reg = reg_field | if rex_r { 8 } else { 0 };
    let rm = modrm & 0x7;
    let mut disp_len = 0usize;
    if addr32 && !long_mode {
        // 16-bit addressing: no SIB, no RIP-relative.
        // mod=0 r/m=6 is a bare disp16; mod=1 disp8;
        // mod=2 disp16.
        disp_len = match mode {
            0 if rm == 6 => 2,
            1 => 1,
            2 => 2,
            _ => 0,
        };
    } else {
        if rm == 4 {
            // SIB byte follows.
            let sib = *bytes.get(i)?;
            i += 1;
            if mode == 0 && sib & 0x7 == 5 {
                disp_len = 4;
            }
        } else if mode == 0 && rm == 5 {
            disp_len = 4; // RIP-relative
        }
        disp_len += match mode {
            1 => 1,
            2 => 4,
            _ => 0,
        };
    }
    let len = (i + disp_len + imm_len as usize) as u32;
    if len > 15 || (len as usize) > bytes.len() {
        return None;
    }
    let mut data = [0u8; 8];
    if write {
        if imm_len > 0 {
            // Immediate is sign-extended to the access size
            // for C7 with REX.W (SDM: imm32 sign-extended).
            let imm_off = i + disp_len;
            let mut imm = [0u8; 8];
            imm[..imm_len as usize].copy_from_slice(&bytes[imm_off..imm_off + imm_len as usize]);
            let value = if imm_len == 4 {
                i32::from_le_bytes([imm[0], imm[1], imm[2], imm[3]]) as i64 as u64
            } else {
                u64::from_le_bytes(imm)
            };
            data = value.to_le_bytes();
        } else {
            data = reg_value(reg).to_le_bytes();
        }
    }
    Some(MmioInsn {
        len,
        access_len,
        write,
        reg,
        data,
        extend,
    })
}

fn extend_for(access_len: u32) -> MmioExtend {
    match access_len {
        1 | 2 => MmioExtend::Preserve,
        _ => MmioExtend::Zero { result_bits: 64 },
    }
}

/// Apply a completed MMIO read (`data` from the VMM) to a
/// register value per the instruction's extension rule.
pub fn mmio_read_writeback(insn: &MmioInsn, old: u64, data: &[u8; 8]) -> u64 {
    let raw = u64::from_le_bytes(*data);
    let mask = if insn.access_len >= 8 {
        u64::MAX
    } else {
        (1u64 << (insn.access_len * 8)) - 1
    };
    match insn.extend {
        MmioExtend::Preserve => (old & !mask) | (raw & mask),
        MmioExtend::Zero { result_bits } => {
            if result_bits >= 32 {
                raw & mask
            } else {
                let result_mask = (1u64 << result_bits) - 1;
                (old & !result_mask) | (raw & mask)
            }
        }
        MmioExtend::Sign { result_bits } => {
            let shift = 64 - insn.access_len * 8;
            let signed = ((raw & mask) << shift) as i64 >> shift;
            if result_bits >= 32 {
                // 32-bit destination zero-extends above it;
                // 64-bit takes the full sign extension.
                if result_bits >= 64 {
                    signed as u64
                } else {
                    (signed as u64) & 0xffff_ffff
                }
            } else {
                let result_mask = (1u64 << result_bits) - 1;
                (old & !result_mask) | ((signed as u64) & result_mask)
            }
        }
    }
}

// ── Register state sync ─────────────────────────────────────

// kvm_regs word indices (linux/kvm.h order).
pub(crate) const R_RAX: usize = 0;
pub(crate) const R_RBX: usize = 1;
pub(crate) const R_RCX: usize = 2;
pub(crate) const R_RDX: usize = 3;
pub(crate) const R_RSI: usize = 4;
pub(crate) const R_RDI: usize = 5;
pub(crate) const R_RSP: usize = 6;
pub(crate) const R_RBP: usize = 7;
// r8..r15 are words 8..16, rip 16, rflags 17.

/// Guest register value by encoding index (for MMIO write
/// data): 0=RAX, 1=RCX, 2=RDX, 3=RBX, 4=RSP, 5=RBP,
/// 6=RSI, 7=RDI, 8..15=R8..R15.
pub fn guest_reg_value(vmcb: &Vmcb, guest: &svm::GuestRegs, index: u8) -> u64 {
    match index {
        0 => vmcb.save.rax,
        1 => guest.rcx,
        2 => guest.rdx,
        3 => guest.rbx,
        4 => vmcb.save.rsp,
        5 => guest.rbp,
        6 => guest.rsi,
        7 => guest.rdi,
        8 => guest.r8,
        9 => guest.r9,
        10 => guest.r10,
        11 => guest.r11,
        12 => guest.r12,
        13 => guest.r13,
        14 => guest.r14,
        _ => guest.r15,
    }
}

fn set_guest_reg(vmcb: &mut Vmcb, guest: &mut svm::GuestRegs, index: u8, value: u64) {
    match index {
        0 => vmcb.save.rax = value,
        1 => guest.rcx = value,
        2 => guest.rdx = value,
        3 => guest.rbx = value,
        4 => vmcb.save.rsp = value,
        5 => guest.rbp = value,
        6 => guest.rsi = value,
        7 => guest.rdi = value,
        8 => guest.r8 = value,
        9 => guest.r9 = value,
        10 => guest.r10 = value,
        11 => guest.r11 = value,
        12 => guest.r12 = value,
        13 => guest.r13 = value,
        14 => guest.r14 = value,
        _ => guest.r15 = value,
    }
}

/// `KVM_SET_REGS` state into the vendor state. RAX/RSP/RIP/
/// RFLAGS live in the VMCB save area; the rest in
/// `GuestRegs` (the entry asm swaps them around VMRUN).
pub fn regs_to_svm(regs: &Regs, vmcb: &mut Vmcb, guest: &mut svm::GuestRegs) {
    let w = &regs.words;
    vmcb.save.rax = w[R_RAX];
    guest.rbx = w[R_RBX];
    guest.rcx = w[R_RCX];
    guest.rdx = w[R_RDX];
    guest.rsi = w[R_RSI];
    guest.rdi = w[R_RDI];
    vmcb.save.rsp = w[R_RSP];
    guest.rbp = w[R_RBP];
    guest.r8 = w[8];
    guest.r9 = w[9];
    guest.r10 = w[10];
    guest.r11 = w[11];
    guest.r12 = w[12];
    guest.r13 = w[13];
    guest.r14 = w[14];
    guest.r15 = w[15];
    vmcb.save.rip = w[16];
    vmcb.save.rflags = w[17];
}

/// Vendor state back into `kvm_regs` order after an exit,
/// so `KVM_GET_REGS` and the run page see post-exit state.
pub fn regs_from_svm(vmcb: &Vmcb, guest: &svm::GuestRegs) -> Regs {
    let mut words = [0u64; 18];
    words[R_RAX] = vmcb.save.rax;
    words[R_RBX] = guest.rbx;
    words[R_RCX] = guest.rcx;
    words[R_RDX] = guest.rdx;
    words[R_RSI] = guest.rsi;
    words[R_RDI] = guest.rdi;
    words[R_RSP] = vmcb.save.rsp;
    words[R_RBP] = guest.rbp;
    words[8] = guest.r8;
    words[9] = guest.r9;
    words[10] = guest.r10;
    words[11] = guest.r11;
    words[12] = guest.r12;
    words[13] = guest.r13;
    words[14] = guest.r14;
    words[15] = guest.r15;
    words[16] = vmcb.save.rip;
    words[17] = vmcb.save.rflags;
    Regs { words }
}

// kvm_sregs image offsets (probe-verified, see vcpu::Sregs):
// segments are 24-byte kvm_segment images in cs, ds, es, fs,
// gs, ss, tr, ldt order; gdt 192, idt 208, cr0 224, cr2 232,
// cr3 240, cr4 248, cr8 256, efer 264, apic_base 272.
pub(crate) const SREG_CS: usize = 0;
pub(crate) const SREG_DS: usize = 24;
pub(crate) const SREG_ES: usize = 48;
pub(crate) const SREG_FS: usize = 72;
pub(crate) const SREG_GS: usize = 96;
pub(crate) const SREG_SS: usize = 120;
pub(crate) const SREG_TR: usize = 144;
pub(crate) const SREG_LDT: usize = 168;
pub(crate) const SREG_GDT: usize = 192;
pub(crate) const SREG_IDT: usize = 208;
pub(crate) const SREG_CR0: usize = 224;
pub(crate) const SREG_CR2: usize = 232;
pub(crate) const SREG_CR3: usize = 240;
pub(crate) const SREG_CR4: usize = 248;
pub(crate) const SREG_CR8: usize = 256;
pub(crate) const SREG_EFER: usize = 264;

/// `kvm_segment` → VMCB segment. Attribute packing is APM
/// Table B-2: type[3:0], S[4], DPL[6:5], P[7], AVL[8],
/// L[9], D/B[10], G[11]. An unusable segment marshals with
/// P clear, which is how the CPU sees it.
fn seg_to_vmcb(image: &[u8], off: usize) -> VmcbSeg {
    let base = get_u64(image, off);
    let limit = get_u32(image, off + 8);
    let selector = u16::from_le_bytes([image[off + 12], image[off + 13]]);
    let type_ = u16::from(image[off + 14] & 0xf);
    let present = image[off + 15] != 0 && image[off + 22] == 0;
    let dpl = u16::from(image[off + 16] & 0x3);
    let db = u16::from(image[off + 17] & 1);
    let s = u16::from(image[off + 18] & 1);
    let l = u16::from(image[off + 19] & 1);
    let g = u16::from(image[off + 20] & 1);
    let avl = u16::from(image[off + 21] & 1);
    VmcbSeg {
        selector,
        attrib: type_
            | (s << 4)
            | (dpl << 5)
            | (u16::from(present) << 7)
            | (avl << 8)
            | (l << 9)
            | (db << 10)
            | (g << 11),
        limit,
        base,
    }
}

fn seg_from_vmcb(seg: VmcbSeg, image: &mut [u8], off: usize) {
    put_u64(image, off, seg.base);
    put_u32(image, off + 8, seg.limit);
    image[off + 12..off + 14].copy_from_slice(&seg.selector.to_le_bytes());
    let a = seg.attrib;
    image[off + 14] = (a & 0xf) as u8;
    image[off + 15] = u8::from(a & (1 << 7) != 0);
    image[off + 16] = ((a >> 5) & 0x3) as u8;
    image[off + 17] = ((a >> 10) & 1) as u8;
    image[off + 18] = ((a >> 4) & 1) as u8;
    image[off + 19] = ((a >> 9) & 1) as u8;
    image[off + 20] = ((a >> 11) & 1) as u8;
    image[off + 21] = ((a >> 8) & 1) as u8;
    image[off + 22] = u8::from(a & (1 << 7) == 0);
    image[off + 23] = 0;
}

/// `KVM_SET_SREGS` state into the VMCB. EFER.SVME is forced
/// on in the VMCB (host-owned bit: without it VMMCALL
/// #UDs instead of exiting as a hypercall; Linux does the
/// same) and masked back out on sync-out, so the VMM never
/// sees it flip. `apic_base` has no VMCB home without AVIC
/// and stays in the sregs image only. CPL comes from the CS
/// DPL the VMM installed.
pub fn sregs_to_svm(sregs: &Sregs, vmcb: &mut Vmcb, cr8: &mut u64) {
    let image = &sregs.image;
    vmcb.save.cs = seg_to_vmcb(image, SREG_CS);
    vmcb.save.ds = seg_to_vmcb(image, SREG_DS);
    vmcb.save.es = seg_to_vmcb(image, SREG_ES);
    vmcb.save.fs = seg_to_vmcb(image, SREG_FS);
    vmcb.save.gs = seg_to_vmcb(image, SREG_GS);
    vmcb.save.ss = seg_to_vmcb(image, SREG_SS);
    vmcb.save.tr = seg_to_vmcb(image, SREG_TR);
    vmcb.save.ldtr = seg_to_vmcb(image, SREG_LDT);
    vmcb.save.gdtr = VmcbSeg {
        selector: 0,
        attrib: 0,
        limit: u32::from(u16::from_le_bytes([
            image[SREG_GDT + 8],
            image[SREG_GDT + 9],
        ])),
        base: get_u64(image, SREG_GDT),
    };
    vmcb.save.idtr = VmcbSeg {
        selector: 0,
        attrib: 0,
        limit: u32::from(u16::from_le_bytes([
            image[SREG_IDT + 8],
            image[SREG_IDT + 9],
        ])),
        base: get_u64(image, SREG_IDT),
    };
    vmcb.save.cr0 = get_u64(image, SREG_CR0);
    vmcb.save.cr2 = get_u64(image, SREG_CR2);
    vmcb.save.cr3 = get_u64(image, SREG_CR3);
    vmcb.save.cr4 = get_u64(image, SREG_CR4);
    *cr8 = get_u64(image, SREG_CR8) & 0xf;
    vmcb.save.efer = get_u64(image, SREG_EFER) | svm::EFER_SVME;
    vmcb.save.cpl = image[SREG_CS + 16] & 0x3;
    // Everything the sync touched is dirty: clean bits zero
    // so the CPU reloads it (APM VmcbClean semantics).
    vmcb.control.clean = 0;
}

/// VMCB state back into the sregs image after an exit.
/// `apic_base` and the interrupt bitmap are preserved from
/// the current image (no VMCB source for either).
pub fn sregs_from_svm(vmcb: &Vmcb, cr8: u64, current: &Sregs) -> Sregs {
    let mut image = current.image;
    seg_from_vmcb(vmcb.save.cs, &mut image, SREG_CS);
    seg_from_vmcb(vmcb.save.ds, &mut image, SREG_DS);
    seg_from_vmcb(vmcb.save.es, &mut image, SREG_ES);
    seg_from_vmcb(vmcb.save.fs, &mut image, SREG_FS);
    seg_from_vmcb(vmcb.save.gs, &mut image, SREG_GS);
    seg_from_vmcb(vmcb.save.ss, &mut image, SREG_SS);
    seg_from_vmcb(vmcb.save.tr, &mut image, SREG_TR);
    seg_from_vmcb(vmcb.save.ldtr, &mut image, SREG_LDT);
    let gdtr = vmcb.save.gdtr;
    put_u64(&mut image, SREG_GDT, gdtr.base);
    image[SREG_GDT + 8..SREG_GDT + 10].copy_from_slice(&(gdtr.limit as u16).to_le_bytes());
    let idtr = vmcb.save.idtr;
    put_u64(&mut image, SREG_IDT, idtr.base);
    image[SREG_IDT + 8..SREG_IDT + 10].copy_from_slice(&(idtr.limit as u16).to_le_bytes());
    put_u64(&mut image, SREG_CR0, vmcb.save.cr0);
    put_u64(&mut image, SREG_CR2, vmcb.save.cr2);
    put_u64(&mut image, SREG_CR3, vmcb.save.cr3);
    put_u64(&mut image, SREG_CR4, vmcb.save.cr4);
    put_u64(&mut image, SREG_CR8, cr8);
    put_u64(&mut image, SREG_EFER, vmcb.save.efer & !svm::EFER_SVME);
    Sregs { image }
}

// Allowlisted MSRs with a VMCB save-area home (Linux
// asm/msr-index.h numbers; the allowlist itself is
// vcpu::MSR_ALLOWLIST). Paravirt page MSRs and TSC/APIC
// base have no save field: the clock/steal production in
// crate::clock owns the pages, and TSC is offset-based.
pub(crate) const MSR_SYSENTER_CS: u32 = 0x0000_0174;
pub(crate) const MSR_SYSENTER_ESP: u32 = 0x0000_0175;
pub(crate) const MSR_SYSENTER_EIP: u32 = 0x0000_0176;
pub(crate) const MSR_PAT: u32 = 0x0000_0277;
pub(crate) const MSR_SPEC_CTRL: u32 = 0x0000_0048;
pub(crate) const MSR_STAR: u32 = 0xc000_0081;
pub(crate) const MSR_LSTAR: u32 = 0xc000_0082;
pub(crate) const MSR_CSTAR: u32 = 0xc000_0083;
pub(crate) const MSR_SFMASK: u32 = 0xc000_0084;
pub(crate) const MSR_FS_BASE: u32 = 0xc000_0100;
pub(crate) const MSR_GS_BASE: u32 = 0xc000_0101;
pub(crate) const MSR_KERNEL_GS_BASE: u32 = 0xc000_0102;
pub(crate) const MSR_TSC_AUX: u32 = 0xc000_0103;

/// VMM-set MSRs into the VMCB (only explicitly set values;
/// see [`crate::vcpu::MsrState::iter`]).
pub fn msrs_to_svm(vcpu: &Vcpu, vmcb: &mut Vmcb) {
    for (index, value) in vcpu.msrs.iter() {
        match index {
            MSR_STAR => vmcb.save.star = value,
            MSR_LSTAR => vmcb.save.lstar = value,
            MSR_CSTAR => vmcb.save.cstar = value,
            MSR_SFMASK => vmcb.save.sfmask = value,
            MSR_FS_BASE => vmcb.save.fs.base = value,
            MSR_GS_BASE => vmcb.save.gs.base = value,
            MSR_KERNEL_GS_BASE => vmcb.save.kernel_gs_base = value,
            MSR_SYSENTER_CS => vmcb.save.sysenter_cs = value & 0xffff,
            MSR_SYSENTER_ESP => vmcb.save.sysenter_esp = value,
            MSR_SYSENTER_EIP => vmcb.save.sysenter_eip = value,
            MSR_PAT => vmcb.save.g_pat = value,
            // Guest SPEC_CTRL: hardware swaps the VMCB field
            // around VMRUN under V_SPEC_CTRL (#4424).
            MSR_SPEC_CTRL => vmcb.save.spec_ctrl = value,
            _ => {}
        }
    }
}

/// Guest-written MSRs back into the vCPU state after an
/// exit, so `KVM_GET_MSRS` sees what the guest set.
pub fn msrs_from_svm(vmcb: &Vmcb, vcpu: &mut Vcpu) {
    let pairs = [
        (MSR_STAR, vmcb.save.star),
        (MSR_LSTAR, vmcb.save.lstar),
        (MSR_CSTAR, vmcb.save.cstar),
        (MSR_SFMASK, vmcb.save.sfmask),
        (MSR_FS_BASE, vmcb.save.fs.base),
        (MSR_GS_BASE, vmcb.save.gs.base),
        (MSR_KERNEL_GS_BASE, vmcb.save.kernel_gs_base),
        (MSR_SYSENTER_CS, vmcb.save.sysenter_cs),
        (MSR_SYSENTER_ESP, vmcb.save.sysenter_esp),
        (MSR_SYSENTER_EIP, vmcb.save.sysenter_eip),
        (MSR_PAT, vmcb.save.g_pat),
        (MSR_SPEC_CTRL, vmcb.save.spec_ctrl),
    ];
    for (index, value) in pairs {
        vcpu.msrs.record(index, value);
    }
}

/// Stored `kvm_debugregs` DR6/DR7 into the VMCB save area
/// (#3436): the two debug registers SVM swaps in hardware.
/// DR0..DR3 have no VMCB home — loading them into the host
/// DRs around VMRUN (and restoring the host's) is the
/// remainder, so breakpoints cannot fire yet and
/// `KVM_CAP_DEBUGREGS` stays 0; what this closes is
/// SET_DEBUGREGS DR6/DR7 silently never reaching the guest.
pub fn debugregs_to_svm(vcpu: &Vcpu, vmcb: &mut Vmcb) {
    vmcb.save.dr6 = vcpu.debugregs.dr6;
    vmcb.save.dr7 = vcpu.debugregs.dr7;
}

/// Guest DR6/DR7 back into stored state after an exit, so
/// `KVM_GET_DEBUGREGS` sees what the guest (or a #DB)
/// left there.
pub fn debugregs_from_svm(vmcb: &Vmcb, vcpu: &mut Vcpu) {
    vcpu.debugregs.dr6 = vmcb.save.dr6;
    vcpu.debugregs.dr7 = vmcb.save.dr7;
}

/// VMM-set PV registrations into the SVM guest state.
/// Only explicitly set values sync in, as with
/// [`msrs_to_svm`]; a guest registration from a previous
/// run is already in `vcpu.msrs` via [`pv_msrs_from_svm`].
pub(crate) fn pv_msrs_to_svm(vcpu: &Vcpu, pv: &mut svm::PvMsrs) {
    for (index, value) in vcpu.msrs.iter() {
        match index {
            MSR_KVM_WALL_CLOCK => pv.wall_clock = value,
            MSR_KVM_SYSTEM_TIME => pv.system_time = value,
            MSR_KVM_WALL_CLOCK_NEW => pv.wall_clock_new = value,
            MSR_KVM_SYSTEM_TIME_NEW => pv.system_time_new = value,
            MSR_KVM_STEAL_TIME => pv.steal_time = value,
            MSR_KVM_POLL_CONTROL => pv.poll_control = value,
            _ => {}
        }
    }
}

/// Guest PV registrations back into vCPU state, so
/// `KVM_GET_MSRS` and page production see what the guest
/// registered. Called before every entry production and
/// on sync-out.
pub(crate) fn pv_msrs_from_svm(pv: &svm::PvMsrs, vcpu: &mut Vcpu) {
    for (index, value) in [
        (MSR_KVM_WALL_CLOCK, pv.wall_clock),
        (MSR_KVM_SYSTEM_TIME, pv.system_time),
        (MSR_KVM_WALL_CLOCK_NEW, pv.wall_clock_new),
        (MSR_KVM_SYSTEM_TIME_NEW, pv.system_time_new),
        (MSR_KVM_STEAL_TIME, pv.steal_time),
        (MSR_KVM_POLL_CONTROL, pv.poll_control),
    ] {
        // Only record registrations that exist: writing a
        // zero for a never-registered MSR would make it
        // "explicitly set" and sync-in would then clobber
        // a later guest registration with zero.
        if value != 0 || vcpu.msrs.get(index).unwrap_or(0) != 0 {
            let _ = vcpu.msrs.set(index, value);
        }
    }
}

// ── SVM run backend ─────────────────────────────────────────

/// Completion owed to the guest on the next entry, from
/// the exit last returned to the VMM.
#[derive(Copy, Clone, Debug, PartialEq, Eq)]
pub(crate) enum PendingCompletion {
    None,
    /// IO exit returned; consume PIO data (IN) and advance
    /// RIP via `svm::complete_io`.
    Io,
    /// MMIO exit returned; write back read data (if read)
    /// and advance RIP past the instruction.
    Mmio(MmioInsn),
    /// Hypercall exit returned; load `hypercall.ret` from
    /// the run page into guest RAX.
    Hypercall,
}

/// Apply a pending completion from the run page. Pure over
/// the vendor state so fixtures can drive the exact
/// post-exit sequence without VMRUN. Returns false when
/// the completion could not be applied (unknown IO
/// instruction length) — the caller faults the vCPU rather
/// than re-entering at a guessed RIP.
fn complete_pending(
    pending: PendingCompletion,
    vmcb: &mut Vmcb,
    guest: &mut svm::Vcpu,
    run_area: &[u8],
) -> bool {
    match pending {
        PendingCompletion::None => true,
        PendingCompletion::Io => {
            let mut buf = [0u8; 4];
            buf.copy_from_slice(&run_area[PIO_DATA_OFFSET..PIO_DATA_OFFSET + 4]);
            svm::complete_io(vmcb, guest, u32::from_le_bytes(buf))
        }
        PendingCompletion::Mmio(insn) => {
            if !insn.write {
                let mut data = [0u8; 8];
                // kvm_run.mmio.data at union offset 8.
                data.copy_from_slice(&run_area[32 + 8..32 + 16]);
                let old = guest_reg_value(vmcb, &guest.regs, insn.reg);
                let value = mmio_read_writeback(&insn, old, &data);
                // RSP as MMIO destination would corrupt the
                // guest stack pointer the VMM just set; the
                // decoder accepts it (it is encodable), the
                // writeback still applies — Linux emulates
                // it the same way.
                set_guest_reg(vmcb, &mut guest.regs, insn.reg, value);
            }
            vmcb.save.rip = vmcb.save.rip.wrapping_add(u64::from(insn.len));
            true
        }
        PendingCompletion::Hypercall => {
            // hypercall.ret at union offset 56.
            vmcb.save.rax = get_u64(run_area, 32 + 56);
            true
        }
    }
}

/// The SVM `KVM_RUN` backend for one vCPU. Constructed by
/// the chardev bridge with caller-pinned pages; see the
/// module header for the seams around it.
pub struct SvmRunBackend<P: PagePool> {
    caps: SvmCaps,
    slat: SvmSlat<P>,
    vmcb: *mut Vmcb,
    vmcb_pa: u64,
    host_vmcb_pa: u64,
    iopm_pa: u64,
    msrpm_pa: u64,
    asid: u32,
    xsave: Option<XsaveAreas>,
    guest: Option<svm::Vcpu>,
    built: bool,
    pending: PendingCompletion,
    tlb_flush_pending: bool,
    phys: &'static (dyn HostPhysAccess + Sync),
    pv: PvState,
}

impl<P: PagePool> core::fmt::Debug for SvmRunBackend<P> {
    fn fmt(&self, f: &mut core::fmt::Formatter<'_>) -> core::fmt::Result {
        f.debug_struct("SvmRunBackend")
            .field("asid", &self.asid)
            .field("built", &self.built)
            .field("pending", &self.pending)
            .finish_non_exhaustive()
    }
}

// SAFETY: the raw pointers (`vmcb`, the XSAVE areas inside
// `xsave`/`guest`) name pinned pages the unsafe constructor
// requires to be exclusively owned for the backend's whole
// life, so moving the backend transfers that exclusive
// ownership and creates no alias; every access is through
// `&mut self`, which excludes concurrent entry. Ownership is
// not thread- or CPU-affine: the SVM residency precondition
// attaches to each `run` on the calling CPU (constructor
// contract), and `Send` does not discharge it — the bridge
// only hands a backend out through residency checkout
// (module header), so no `VMRUN` can execute on a CPU
// where residency was not acquired. The
// backend stays `!Sync`: sharing `&Self` across threads is
// still refused.
unsafe impl<P: PagePool + Send> Send for SvmRunBackend<P> {}

impl<P: PagePool> SvmRunBackend<P> {
    /// # Safety
    /// CPL0 with an SVM residency acquired on the calling
    /// CPU via [`ensure_svm_enabled_for_run`] and held for
    /// every `run` (released only on migration/teardown);
    /// `vmcb`
    /// points at a pinned, exclusively-owned 4 KiB page
    /// whose physical address is `vmcb_pa`; `host_vmcb_pa`,
    /// `iopm_pa` (12 KiB, deny-all initialised) and
    /// `msrpm_pa` (8 KiB, deny-all initialised) are pinned
    /// physical pages owned for the backend's lifetime; the
    /// SLAT pool pages stay pinned while installed (memslot
    /// pages are pinned by the registry's tokens);
    /// `xsave` areas, when supplied, meet the
    /// `svm::XsaveAreas` contract (required for a general
    /// guest — without them guest vector state is neither
    /// saved nor isolated).
    #[allow(clippy::too_many_arguments)]
    pub unsafe fn new(
        caps: SvmCaps,
        slat: SvmSlat<P>,
        vmcb: *mut Vmcb,
        vmcb_pa: u64,
        host_vmcb_pa: u64,
        iopm_pa: u64,
        msrpm_pa: u64,
        asid: u32,
        xsave: Option<XsaveAreas>,
    ) -> KvmResult<Self> {
        BackendCaps::from_svm(&caps).map_err(backend_error_errno)?;
        BackendPolicy::DEFAULT
            .validate()
            .map_err(backend_error_errno)?;
        let aligned = |pa: u64| pa != 0 && pa & 0xfff == 0;
        if vmcb.is_null()
            || !aligned(vmcb_pa)
            || !aligned(host_vmcb_pa)
            || !aligned(iopm_pa)
            || !aligned(msrpm_pa)
            || asid == 0
            || asid >= caps.n_asids
        {
            return Err(Errno::Einval);
        }
        Ok(Self {
            caps,
            slat,
            vmcb,
            vmcb_pa,
            host_vmcb_pa,
            iopm_pa,
            msrpm_pa,
            asid,
            xsave,
            guest: None,
            built: false,
            pending: PendingCompletion::None,
            tlb_flush_pending: false,
            phys: &NO_PHYS_ACCESS,
            pv: PvState::default(),
        })
    }

    /// Reset to a never-entered vCPU: the next run rebuilds
    /// the VMCB from the then-current regs/sregs. The bridge
    /// calls this on the VMM's reset path (after a shutdown
    /// or emulation fault, `KVM_RUN` alone does not reset —
    /// Linux semantics).
    pub fn reset(&mut self) {
        // The guest XSAVE area returns to the XRSTOR init
        // image (all zero = every component in init state)
        // so a reset vCPU cannot observe the previous
        // incarnation's vector registers. The host area is
        // rewritten by XSAVE on every entry and needs no
        // clearing. The stored `kvm_xsave` image is the
        // VMM's to reset via SET_XSAVE/SET_FPU, as in Linux.
        if let Some(areas) = self.xsave {
            // SAFETY: areas meet the constructor contract;
            // the guest area is at least one page (bridge
            // allocation / `svm::XsaveAreas` sizing), and
            // only the 4096-byte `kvm_xsave` image is
            // cleared.
            unsafe { core::ptr::write_bytes(areas.guest, 0, 4096) };
        }
        self.guest = None;
        self.built = false;
        self.pending = PendingCompletion::None;
        self.tlb_flush_pending = true;
        self.pv.reset_schedule();
    }

    /// Install the guest-memory accessor PV production
    /// writes through (the bridge's direct map).
    ///
    /// # Safety
    /// The accessor may only be handed HPAs from pinned
    /// memslot pages — which is all production ever passes
    /// it (see `MemslotRegistry::hpa_for_gpa`) — and must
    /// stay valid for the backend's life (`'static`).
    pub unsafe fn set_phys_access(&mut self, phys: &'static (dyn HostPhysAccess + Sync)) {
        self.phys = phys;
    }

    /// The vCPU is about to enter on a different CPU than
    /// its last entry (or its first entry ever): the ASID's
    /// TLB entries on the new CPU are not this guest's, so
    /// the next `VMRUN` must flush the ASID
    /// (`VMCB.TLB_CTL` flush-all-ASID) before trusting
    /// them. Linux parity: `kvm_vcpu_load` marks
    /// `KVM_REQ_TLB_FLUSH` when the vCPU changes CPU
    /// (arch/x86/kvm/x86.c). The bridge calls this at
    /// checkout when the residency CPU changes.
    pub fn note_cpu_migration(&mut self) {
        self.tlb_flush_pending = true;
    }

    /// Whether the next entry will flush the ASID, for
    /// fixtures and diagnostics.
    pub fn tlb_flush_pending(&self) -> bool {
        self.tlb_flush_pending
    }

    pub fn slat(&self) -> &SvmSlat<P> {
        &self.slat
    }

    /// The XSAVE areas this backend swaps around entry, if
    /// constructed with them, for fixtures and diagnostics.
    pub fn xsave_areas(&self) -> Option<XsaveAreas> {
        self.xsave
    }
}

/// Pages one XSAVE area needs for `host_mask`, or `None`
/// when the mask cannot isolate a general guest: no XSAVE
/// (mask 0, the FXSAVE-fallback host), a mask without the
/// x87+SSE baseline every guest may touch, or an area past
/// a sanity bound (the boot-selected mask already fits one
/// page — `xsave::init_task_fpu` refuses larger — so a
/// multi-page answer means a mask this layer should not
/// trust). The bridge allocates this many pages for each
/// of the host and guest areas and flips the run gate's
/// `xsave_areas` flag only on `Some`.
pub fn xsave_area_pages(host_mask: u64) -> Option<usize> {
    if host_mask & 0b11 != 0b11 {
        return None;
    }
    let bytes = xsave::area_size_for_mask(host_mask).max(576);
    let pages = bytes.div_ceil(4096);
    (pages <= 4).then_some(pages)
}

/// The XCR0 a guest actually enters with, given the stored
/// `kvm_xcrs` value and the host mask, or `None` for a
/// value entry must refuse (`EINVAL`, before any state is
/// touched — the storage layer has no host mask, so this
/// is where Linux's `SET_XCRS` validation lands).
/// Without one the guest enters with the reset value, x87 alone.
/// The rules are those of the guest's own XSETBV
/// (`xsave::xcr0_valid`, Linux `__kvm_set_xcr`).
pub fn effective_guest_xcr0(stored: Option<u64>, host_mask: u64) -> Option<u64> {
    let value = stored.unwrap_or(xsave::XSAVE_X87);
    xsave::xcr0_valid(value, host_mask).then_some(value)
}

/// Sync the stored `kvm_xsave`/`kvm_xcrs` state into the
/// guest XSAVE area before entry; returns the effective
/// guest XCR0 for `svm::Vcpu::guest_xcr0`. Refuses
/// (`EINVAL`) a stored XCR0 outside the host mask and a
/// compacted-format image (`xcomp_bv` nonzero — XRSTOR in
/// standard format would #GP; Linux stores the standard
/// format for `kvm_xsave` too). The copied header's
/// `xstate_bv` is masked to the host mask, which the area is
/// loaded with whatever the guest's XCR0 is, so XRSTOR
/// never sees a component bit outside its RFBM, and its
/// MXCSR to the bits this CPU has, for the same reason; the
/// stored image itself is untouched.
///
/// # Safety
/// `areas` meets the `svm::XsaveAreas` contract and the
/// guest area is at least 4096 bytes (bridge allocation:
/// [`xsave_area_pages`] pages, minimum one).
pub(crate) unsafe fn sync_in_xsave(vcpu: &Vcpu, areas: XsaveAreas) -> KvmResult<u64> {
    let xcr0 = effective_guest_xcr0(vcpu.xcrs.xcr0(), areas.host_mask).ok_or(Errno::Einval)?;
    if get_u64(&vcpu.xsave.image, 520) != 0 {
        return Err(Errno::Einval);
    }
    // SAFETY: caller contract above; the image is exactly
    // the 4096-byte `kvm_xsave` region.
    unsafe {
        core::ptr::copy_nonoverlapping(vcpu.xsave.image.as_ptr(), areas.guest, 4096);
        let bv = get_u64(&vcpu.xsave.image, 512) & areas.host_mask;
        core::ptr::copy_nonoverlapping(bv.to_le_bytes().as_ptr(), areas.guest.add(512), 8);
        let mxcsr = get_u32(&vcpu.xsave.image, 24) & xsave::mxcsr_mask();
        core::ptr::copy_nonoverlapping(mxcsr.to_le_bytes().as_ptr(), areas.guest.add(24), 4);
    }
    Ok(xcr0)
}

/// Sync the guest XSAVE area back into the stored
/// `kvm_xsave` image after exit, and record the guest's
/// current XCR0 (XSETBV may have moved it) in `kvm_xcrs`,
/// so GET_XSAVE/GET_FPU/GET_XCRS observe exactly what the
/// guest left — Linux's one-guest-FPU-state rule.
///
/// # Safety
/// As [`sync_in_xsave`].
pub(crate) unsafe fn sync_out_xsave(vcpu: &mut Vcpu, areas: XsaveAreas, guest_xcr0: u64) {
    // SAFETY: caller contract above.
    unsafe {
        core::ptr::copy_nonoverlapping(areas.guest, vcpu.xsave.image.as_mut_ptr(), 4096);
    }
    vcpu.xcrs.set_xcr0(guest_xcr0);
}

impl<P: PagePool> VcpuBackend for SvmRunBackend<P> {
    fn owes_completion(&self) -> bool {
        !matches!(self.pending, PendingCompletion::None)
    }

    fn set_run_clock(&mut self, clock: VmClock, now_ns: u64, host_tsc_khz: u32) {
        self.pv.set_run_clock(clock, now_ns, host_tsc_khz);
    }

    fn run(&mut self, vcpu: &mut Vcpu, memslots: &MemslotRegistry) -> KvmResult<Exit> {
        if vcpu.tsc.guest_tsc_khz != 0 {
            // TSC scaling (MSR_TSC_RATIO) is not applied yet
            // and KVM_CAP_TSC_CONTROL answers 0; refuse
            // rather than run at the wrong frequency.
            return Err(Errno::Enosys);
        }
        // Terminal states re-report until reset().
        if let Some(guest) = &self.guest {
            match guest.state {
                svm::VcpuState::Shutdown => return Ok(Exit::Shutdown),
                svm::VcpuState::Faulted => {
                    return Ok(Exit::FailEntry {
                        hardware_entry_failure_reason: u64::MAX,
                        cpu: vcpu.id,
                    })
                }
                _ => {}
            }
        }
        // Memslot → NPT sync before entry. The flush
        // callback only records intent: the actual
        // invalidation is the tlb_ctl flush consumed by the
        // next VMRUN on this CPU, and no guest executes on
        // this CPU between unpin and that flush. Other CPUs
        // running this VM are the bridge's shootdown problem
        // (module header).
        let mut flush = false;
        let changed = match self.slat.sync(memslots, &mut || flush = true) {
            Ok(changed) => changed,
            Err(e) => {
                // Removals may already have unmapped leaves;
                // the next entry must flush regardless.
                self.tlb_flush_pending = true;
                return Err(e);
            }
        };
        if changed || flush {
            self.tlb_flush_pending = true;
        }
        // XSAVE sync-in before any other state moves: a
        // stored XCR0/image the host cannot enter with is
        // EINVAL with regs/sregs/completions untouched.
        // With areas present the guest's vector state is
        // swapped around every VMRUN by `svm::Vcpu::run_once`
        // (host XSAVE, guest XRSTOR, and the mirror on
        // exit), so it can neither leak host state into the
        // guest nor clobber the host thread's on return.
        // Without areas (no usable host XSAVE mask) the run
        // gate keeps production checkout closed; a fixture
        // backend built that way enters nothing.
        let guest_xcr0 = match self.xsave {
            // SAFETY: constructor contract — areas are
            // pinned, exclusively owned, at least one page
            // each (bridge allocation).
            Some(areas) => Some(unsafe { sync_in_xsave(vcpu, areas) }?),
            None => None,
        };
        let npt = NptRoot::new(self.slat.root_phys()).map_err(|_| Errno::Einval)?;

        // SAFETY: constructor contract — pinned, owned VMCB
        // page; this backend is the only accessor.
        let vmcb = unsafe { &mut *self.vmcb };
        if !self.built {
            let cfg = GuestConfig {
                asid: self.asid,
                entry_rip: vcpu.regs.words[16],
                entry_rsp: vcpu.regs.words[R_RSP],
                entry_rax: vcpu.regs.words[R_RAX],
                cr3_gpa: vcpu.sregs.cr3(),
                iopm_pa: self.iopm_pa,
                msrpm_pa: self.msrpm_pa,
                npt: Some(npt),
                tsc_offset: vcpu.tsc.offset as u64,
                pause_filter_thresh: 0,
            };
            svm::build_vmcb(vmcb, &self.caps, &cfg).map_err(|_| Errno::Einval)?;
            self.guest = Some(
                svm::Vcpu::new(self.vmcb_pa, self.host_vmcb_pa, &self.caps, self.xsave)
                    .map_err(|_| Errno::Einval)?,
            );
            self.built = true;
            self.tlb_flush_pending = true;
        }
        let guest = self.guest.as_mut().ok_or(Errno::Einval)?;
        if guest.state == svm::VcpuState::Halted {
            // run_once only reaches the backend from HLT when
            // an interrupt is pending (or forced exit, handled
            // there); wake so entry proceeds to injection.
            guest.wake();
        }

        if let Some(xcr0) = guest_xcr0 {
            guest.guest_xcr0 = xcr0;
        }
        // State sync-in, then the owed completion on top.
        regs_to_svm(&vcpu.regs, vmcb, &mut guest.regs);
        sregs_to_svm(&vcpu.sregs, vmcb, &mut guest.cr8);
        msrs_to_svm(vcpu, vmcb);
        // TSC_AUX has no VMCB home; it lives in the SVM
        // vCPU (RDTSCP/MSR dispatch). Only an explicitly
        // VMM-set value syncs in, so guest writes survive.
        if let Some((_, value)) = vcpu.msrs.iter().find(|(i, _)| *i == MSR_TSC_AUX) {
            guest.tsc_aux = value as u32;
        }
        debugregs_to_svm(vcpu, vmcb);
        pv_msrs_to_svm(vcpu, &mut guest.pv_msrs);
        vmcb.control.nested_cr3 = npt.pa();
        vmcb.control.misc_ctl |= svm::misc_ctl::NP_ENABLE;
        vmcb.control.tsc_offset = vcpu.tsc.offset as u64;
        if self.tlb_flush_pending {
            vmcb.control.tlb_ctl = svm::tlb_ctl::FLUSH_ALL_ASID;
            self.tlb_flush_pending = false;
        }
        let pending = core::mem::replace(&mut self.pending, PendingCompletion::None);
        if !complete_pending(pending, vmcb, guest, &vcpu.run_area) {
            guest.state = svm::VcpuState::Faulted;
            return Ok(emulation_error(&[vmcb.save.rip]));
        }
        if vcpu.stop_before_entry() {
            // The owed instruction is finished; the guest is not
            // entered.
            sync_out(vcpu, vmcb, guest, self.xsave);
            return Ok(Exit::Intr);
        }

        // Entry loop: internal exits re-enter; exits for the
        // VMM sync state out and return.
        for _ in 0..MAX_INTERNAL_EXITS {
            // Linux `kvm_vcpu_exit_request`. Interrupts stay
            // masked into the guest, where the next one ends its
            // turn: nothing that the host asks for is missed. No
            // event is taken from the queue for an entry that
            // does not happen.
            let quiet = HostInterruptsOff::new();
            if (vcpu.host_wants_cpu)() {
                break;
            }
            inject_pending(vmcb, guest, vcpu);
            // Internal re-entry modifications since the last
            // exit (dispatch WRMSR EFER/PAT, interrupt-window
            // clear/inject) do not clear VMCB clean bits, and
            // sync-in only zeroes them before the first entry.
            // Zero before every entry so the CPU reloads all
            // state instead of trusting stale clean bits.
            vmcb.control.clean = 0;
            // PV production before every entry (#4155): a
            // registration written on the last internal exit
            // is produced before the guest resumes, and the
            // steal schedule-in flush request arms here.
            pv_msrs_from_svm(&guest.pv_msrs, vcpu);
            let phys = self.phys;
            if self.pv.on_entry(vcpu, memslots, phys) {
                vmcb.control.tlb_ctl = svm::tlb_ctl::FLUSH_ALL_ASID;
            }
            // SAFETY: constructor contract (SVM enabled on
            // this CPU, VMCB/IOPM/MSRPM/NPT/memslot pages
            // pinned and live, `KVM_RUN` made the caller's
            // FPU state live). The next host interrupt ends the
            // guest's turn whatever the guest does with its own
            // interrupt flag.
            unsafe { guest.run_once(core::ptr::from_ref(vmcb)) };
            drop(quiet);
            // CPUID exits consult the VMM's installed
            // SET_CPUID2 table first (filtered at install),
            // falling back to the arch policy filter for
            // leaves the table does not carry.
            let dispatch = svm::dispatch_exit_full(
                vmcb,
                guest,
                &|gpa| match memslots.lookup_gpa(gpa) {
                    Some(slot) => svm::GpaKind::Ram {
                        writable: !slot.readonly(),
                    },
                    None => svm::GpaKind::Mmio,
                },
                &|leaf, subleaf| crate::vcpu::lookup_cpuid(&vcpu.cpuid, leaf, subleaf),
            );
            // An interrupt or NMI that an exception of the guest's
            // own interrupted waits again, to follow it.
            if let Some(event) = guest.take_displaced() {
                vcpu.pending.push(match event.ty {
                    EventType::Nmi => PendingIrq::Nmi,
                    _ => PendingIrq::Vector(event.vector),
                });
            }
            let exit = match dispatch {
                Dispatch::Reenter => continue,
                Dispatch::Exit(exit) => exit,
            };
            // Interrupt window: inject what waits and re-enter;
            // the VMM gets the window if it asked for it and
            // nothing goes first.
            if exit == SvmExit::InterruptWindow {
                if inject_pending(vmcb, guest, vcpu)
                    || vcpu.pending.vector().is_some()
                    || !vcpu.interrupt_window_requested()
                {
                    continue;
                }
                pv_msrs_from_svm(&guest.pv_msrs, vcpu);
                let phys = self.phys;
                self.pv.on_exit(vcpu, memslots, phys);
                sync_out(vcpu, vmcb, guest, self.xsave);
                return Ok(Exit::IrqWindowOpen);
            }
            let mmio = match exit {
                SvmExit::Mmio(_) if self.caps.decode_assists => {
                    let bytes = vmcb.control.insn_bytes;
                    decode_mmio_insn(&bytes, &|index| guest_reg_value(vmcb, &guest.regs, index))
                }
                _ => None,
            };
            let translated = translate_svm_exit(exit, vcpu.id, mmio.as_ref());
            self.pending = match (&exit, &translated) {
                (SvmExit::Io(io), Exit::Io { .. }) if !io.string && !io.rep => {
                    PendingCompletion::Io
                }
                (SvmExit::Mmio(_), Exit::Mmio { .. }) => {
                    PendingCompletion::Mmio(mmio.expect("decoded MMIO"))
                }
                (SvmExit::Hypercall { .. }, Exit::Hypercall { .. }) => PendingCompletion::Hypercall,
                _ => PendingCompletion::None,
            };
            if matches!(translated, Exit::InternalError { .. })
                && matches!(exit, SvmExit::Io(_) | SvmExit::Mmio(_))
            {
                // Emulation failure at an instruction we
                // cannot skip: re-entry would re-fault
                // forever. Fault until the VMM resets.
                guest.state = svm::VcpuState::Faulted;
            }
            pv_msrs_from_svm(&guest.pv_msrs, vcpu);
            let phys = self.phys;
            self.pv.on_exit(vcpu, memslots, phys);
            sync_out(vcpu, vmcb, guest, self.xsave);
            return Ok(translated);
        }
        pv_msrs_from_svm(&guest.pv_msrs, vcpu);
        let phys = self.phys;
        self.pv.on_exit(vcpu, memslots, phys);
        sync_out(vcpu, vmcb, guest, self.xsave);
        Ok(Exit::Intr)
    }
}

/// Host interrupts masked from the last look at what the host
/// wants ([`Vcpu::host_wants_cpu`]) until the guest runs, and as
/// they were before once this is dropped.
#[derive(Debug)]
pub(crate) struct HostInterruptsOff {
    were_on: bool,
}

impl HostInterruptsOff {
    pub(crate) fn new() -> Self {
        // The hosted tests run in user mode, where CLI faults.
        let were_on = !cfg!(test) && narf_arch::interrupts_enabled();
        if were_on {
            // SAFETY: CPL 0; undone when this is dropped, a few
            // hundred instructions and one guest entry later.
            unsafe { narf_arch::disable_interrupts() };
        }
        Self { were_on }
    }
}

impl Drop for HostInterruptsOff {
    fn drop(&mut self) {
        if self.were_on {
            // SAFETY: CPL 0, and they were on when this was made.
            unsafe { narf_arch::enable_interrupts() };
        }
    }
}

/// Inject the next waiting interrupt if the guest can take it:
/// the one of `KVM_INTERRUPT`, an NMI, which RFLAGS.IF does not
/// hold back, or the highest other vector, in this order (Linux
/// `kvm_check_and_inject_events`). The interrupt window is armed
/// while anything still waits that it can let in, or the VMM
/// asks for it. Returns whether an event was queued for entry.
fn inject_pending(vmcb: &mut Vmcb, guest: &mut svm::Vcpu, vcpu: &mut Vcpu) -> bool {
    if guest.nmi_masked() {
        vcpu.pending.nmi_in_progress();
    }
    // Each is refused while an event is queued, the one before it
    // included.
    let mut injected = vcpu.pending.external() && inject_vector(vmcb, vcpu);
    if vcpu.pending.nmi() && svm::inject_nmi(vmcb, guest) {
        vcpu.pending.take_nmi();
        injected = true;
    }
    injected |= inject_vector(vmcb, vcpu);
    let interrupts_on = vmcb.save.rflags & (1 << 9) != 0;
    // An NMI that waits for the end of the handler for the last
    // one needs no window: the handler's IRET exits. The window
    // then opens right after that IRET, which turns interrupts
    // on. If they are on already the window would open before it,
    // again and again, so the NMI goes in at the exit after it.
    let nmi_waits =
        vcpu.pending.nmi() && (!guest.nmi_masked() || (guest.awaits_iret() && !interrupts_on));
    if nmi_waits || vcpu.pending.vector().is_some() || vcpu.interrupt_window_requested() {
        svm::request_interrupt_window(vmcb);
    }
    injected
}

/// Inject the next waiting vector if the guest's interrupts are
/// on and no event is queued.
fn inject_vector(vmcb: &mut Vmcb, vcpu: &mut Vcpu) -> bool {
    let Some(vector) = vcpu.pending.vector() else {
        return false;
    };
    let injected = vmcb.save.rflags & (1 << 9) != 0
        && !svm::interrupt_shadow(vmcb)
        && svm::inject_event(vmcb, vector, EventType::ExternalInterrupt, None);
    if injected {
        vcpu.pending.take_vector(vector);
    }
    injected
}

fn sync_out(vcpu: &mut Vcpu, vmcb: &Vmcb, guest: &svm::Vcpu, xsave: Option<XsaveAreas>) {
    vcpu.regs = regs_from_svm(vmcb, &guest.regs);
    vcpu.sregs = sregs_from_svm(vmcb, guest.cr8, &vcpu.sregs);
    msrs_from_svm(vmcb, vcpu);
    let _ = vcpu.msrs.set(MSR_TSC_AUX, u64::from(guest.tsc_aux));
    debugregs_from_svm(vmcb, vcpu);
    pv_msrs_from_svm(&guest.pv_msrs, vcpu);
    vcpu.interrupt_blocked = svm::interrupt_shadow(vmcb) || vmcb.control.event_inj & (1 << 31) != 0;
    if let Some(areas) = xsave {
        // SAFETY: constructor contract, as sync-in; the
        // guest area holds the image `run_once` XSAVEd on
        // the final exit.
        unsafe { sync_out_xsave(vcpu, areas, guest.guest_xcr0) };
    }
}

// ── Chardev bridge: constructing the backend (seam 1/5) ─────

/// SLAT table pages allocated per vCPU at construction.
/// Memslot sync that outgrows the pool answers `ENOMEM`
/// (`SlatError::OutOfTables`) rather than allocating under
/// the run lock; growing it is follow-up work.
pub const BRIDGE_SLAT_PAGES: usize = 32;

/// One contiguous block of pinned, exclusively-owned pages
/// from a [`BridgePageSource`]. The bridge owns every block
/// for the backend's lifetime and returns it to the source
/// on removal, after the backend is dropped.
#[derive(Debug)]
pub struct BridgePages {
    ptr: *mut u8,
    pa: u64,
    pages: usize,
}

// SAFETY: an exclusively-owned block of pinned pages (unsafe
// constructor contract); the pointer is not thread-affine and
// moving the handle transfers exclusive ownership without
// aliasing. Mutation is `&mut self`-only (`zero`), and the
// bridge touches the pages only under its lock, dropping the
// backend before returning the block to the source. Stays
// `!Sync`.
unsafe impl Send for BridgePages {}

impl BridgePages {
    /// # Safety
    /// `ptr` must point at `pages` contiguous 4 KiB pages
    /// whose physical base is `pa` (page-aligned, nonzero),
    /// exclusively owned by the caller and mapped writable
    /// in the kernel until handed back to `free_pages`. No
    /// other owner may alias the pages while the bridge
    /// holds them: the VMCB/NPT roots inside are
    /// hardware-visible state.
    pub unsafe fn new(ptr: *mut u8, pa: u64, pages: usize) -> Self {
        Self { ptr, pa, pages }
    }

    pub fn ptr(&self) -> *mut u8 {
        self.ptr
    }

    pub fn pa(&self) -> u64 {
        self.pa
    }

    pub fn pages(&self) -> usize {
        self.pages
    }

    pub(crate) fn zero(&mut self) {
        // SAFETY: constructor contract — owned, writable,
        // `pages * 4096` bytes at `ptr`.
        unsafe { core::ptr::write_bytes(self.ptr, 0, self.pages * 4096) };
    }
}

/// Where the bridge gets pinned pages. Production is the
/// frame allocator (filesystem adapter); fixtures supply
/// boxed buffers with invented physical addresses, sound
/// because construction never executes `VMRUN` — only the
/// enablement seam may enter a guest, and it owns proving
/// the pages are real.
pub trait BridgePageSource: core::fmt::Debug {
    /// Allocate `pages` contiguous pinned pages, or `None`
    /// for `ENOMEM`. Contents unspecified; the bridge
    /// zeroes/initialises everything hardware-visible.
    fn alloc_pages(&mut self, pages: usize) -> Option<BridgePages>;
    /// Return a block allocated here, exactly once, after
    /// its backend is gone.
    fn free_pages(&mut self, pages: BridgePages);
}

/// [`PagePool`] over one bridge-allocated block: table `i`
/// is page `i`, physical address `pa + i * 4096`. The block
/// outlives the pool (the entry owns both, backend first).
#[derive(Debug)]
pub struct BridgeSlatPool {
    ptr: *mut u8,
    pa: u64,
    capacity: usize,
    used: usize,
}

// SAFETY: `ptr` aliases the `BridgePages` block the same
// `BridgeEntry` owns alongside the backend holding this pool;
// the block outlives the pool (backend dropped first, pages
// returned after) and is not touched while the backend lives,
// so the pool is the pages' only accessor. Construction is
// bridge-private, access is through the backend's `&mut self`
// under the bridge lock, and moving the pool with its backend
// creates no second accessor. Stays `!Sync`.
unsafe impl Send for BridgeSlatPool {}

impl BridgeSlatPool {
    pub(crate) fn new(block: &BridgePages) -> Self {
        Self {
            ptr: block.ptr,
            pa: block.pa,
            capacity: block.pages,
            used: 0,
        }
    }
}

impl PagePool for BridgeSlatPool {
    fn alloc(&mut self) -> Option<usize> {
        if self.used >= self.capacity {
            return None;
        }
        let idx = self.used;
        self.used += 1;
        Some(idx)
    }

    fn phys(&self, idx: usize) -> u64 {
        self.pa + (idx as u64) * 4096
    }

    fn resolve(&self, phys: u64) -> Option<usize> {
        if phys < self.pa || phys & 0xfff != 0 {
            return None;
        }
        let idx = ((phys - self.pa) / 4096) as usize;
        (idx < self.used).then_some(idx)
    }

    fn table(&self, idx: usize) -> &[u64; ENTRIES_PER_TABLE] {
        // SAFETY: `idx` comes from `alloc`/`resolve`, naming
        // a page inside the owned, exclusively-held block.
        unsafe { &*self.ptr.add(idx * 4096).cast::<[u64; ENTRIES_PER_TABLE]>() }
    }

    fn table_mut(&mut self, idx: usize) -> &mut [u64; ENTRIES_PER_TABLE] {
        // SAFETY: as `table`; `&mut self` excludes aliasing.
        unsafe { &mut *self.ptr.add(idx * 4096).cast::<[u64; ENTRIES_PER_TABLE]>() }
    }
}

/// One constructed vCPU backend plus what it borrows: page
/// blocks (returned after the backend drops) and its ASID.
///
/// The backend is an `Option` because `KVM_RUN` checks it
/// out of the bridge for the dispatch (see
/// [`SvmBridge::checkout_run`]): while checked out, the
/// entry retains the page blocks the backend's raw
/// pointers name, so removal must defer freeing them until
/// checkin (`destroy_pending`) — the same lifetime rule as
/// Linux freeing a vCPU only after the last fd reference,
/// including a `KVM_RUN` in flight, drops.
struct BridgeEntry {
    vm: u32,
    vcpu: u32,
    asid: u32,
    backend: Option<SvmRunBackend<BridgeSlatPool>>,
    blocks: Vec<BridgePages>,
    /// Constructed with host+guest XSAVE areas (the last
    /// two blocks). Recorded on the entry, not read off the
    /// backend, so it stays answerable while the backend is
    /// checked out for a run.
    xsave_areas: bool,
    /// CPU of the last checkout; a different CPU at the
    /// next checkout arms the ASID TLB flush.
    last_run_cpu: Option<u32>,
    /// Removal requested while checked out: pages and ASID
    /// retire at checkin, not under the running guest.
    destroy_pending: bool,
}

impl core::fmt::Debug for BridgeEntry {
    fn fmt(&self, f: &mut core::fmt::Formatter<'_>) -> core::fmt::Result {
        f.debug_struct("BridgeEntry")
            .field("vm", &self.vm)
            .field("vcpu", &self.vcpu)
            .field("asid", &self.asid)
            .field("checked_out", &self.backend.is_none())
            .field("xsave_areas", &self.xsave_areas)
            .field("last_run_cpu", &self.last_run_cpu)
            .field("destroy_pending", &self.destroy_pending)
            .finish_non_exhaustive()
    }
}

/// A backend checked out of the bridge for one `KVM_RUN`
/// dispatch, with the SVM residency on `cpu` held for its
/// whole life. The caller must be pinned to `cpu`
/// (preemption disabled) from checkout through
/// [`SvmBridge::checkin_run`], so enable, entry and
/// disable execute on one CPU (see [`crate::residency`]).
/// Dropping without checkin leaks the residency and the
/// backend slot — the bridge then refuses further
/// checkouts of this vCPU with `EBUSY` rather than
/// double-entering it — so checkin is not optional.
pub struct CheckedOutBackend {
    vm: u32,
    vcpu: u32,
    cpu: u32,
    backend: SvmRunBackend<BridgeSlatPool>,
}

impl core::fmt::Debug for CheckedOutBackend {
    fn fmt(&self, f: &mut core::fmt::Formatter<'_>) -> core::fmt::Result {
        f.debug_struct("CheckedOutBackend")
            .field("vm", &self.vm)
            .field("vcpu", &self.vcpu)
            .field("cpu", &self.cpu)
            .finish_non_exhaustive()
    }
}

impl CheckedOutBackend {
    pub fn vm(&self) -> u32 {
        self.vm
    }

    pub fn vcpu(&self) -> u32 {
        self.vcpu
    }

    /// CPU the residency is held on; checkin must run here.
    pub fn cpu(&self) -> u32 {
        self.cpu
    }

    /// Whether the next entry flushes the ASID (migration
    /// or first entry), for fixtures and diagnostics.
    pub fn tlb_flush_pending(&self) -> bool {
        self.backend.tlb_flush_pending()
    }
}

impl VcpuBackend for CheckedOutBackend {
    fn owes_completion(&self) -> bool {
        self.backend.owes_completion()
    }

    fn set_run_clock(&mut self, clock: VmClock, now_ns: u64, host_tsc_khz: u32) {
        self.backend.set_run_clock(clock, now_ns, host_tsc_khz);
    }

    fn run(&mut self, vcpu: &mut Vcpu, memslots: &MemslotRegistry) -> KvmResult<Exit> {
        self.backend.run(vcpu, memslots)
    }
}

/// The chardev bridge's backend registry: one real
/// [`SvmRunBackend`] per created vCPU, constructed on the
/// `KVM_CREATE_VCPU` path, destroyed with the vCPU/VM.
///
/// Construction is where vendor honesty lives: SVM
/// selectable constructs (allocation failure is `ENOMEM`
/// with pages and ASID rolled back); a VMX-only host is
/// `ENOSYS` here (that host's vCPUs belong to
/// [`crate::vmx_backend::VmxBridge`]); no usable
/// backend is the selection errno (`ENODEV` absent,
/// `EPERM` firmware-disabled).
///
/// `KVM_RUN` reaches a backend only through
/// [`Self::checkout_run`], which acquires the per-CPU SVM
/// residency (HSAVE/`EFER.SVME` via the enablement manager
/// this bridge owns) and hands the backend out so no
/// bridge lock is held across dispatch. Checkout is gated
/// ([`RunGate`]): both preconditions are wired — pin
/// authority (#3701, memslots backed by real MM pins)
/// and XSAVE areas (constructed per vCPU below, flag
/// derived from the host mask) — so checkout proceeds
/// past the gate on a host with a usable XSAVE mask,
/// and still answers `ENOSYS` before allocating or
/// enabling anything where the mask is unusable: a
/// constructed backend is necessary, not sufficient,
/// to execute `VMRUN` soundly, and this seam does not
/// fake it.
#[derive(Debug)]
pub struct SvmBridge<
    S: BridgePageSource,
    O: SvmCpuOps = HardwareSvmOps,
    A: HsaveAllocator = BridgeHsaveAllocator<S>,
> {
    source: S,
    entries: Vec<BridgeEntry>,
    used_asids: Vec<u32>,
    /// Per-CPU SVM enablement, instantiated here so
    /// production actually owns one: lazy HSAVE allocation
    /// on first residency per CPU, disabled and freed at
    /// last release. Nothing is allocated or enabled at
    /// construction (lazy-use rule).
    enablement: SvmCpuEnablement<O, A>,
    gate: RunGate,
    /// Boot-selected host XSAVE mask
    /// (`xsave::task_xfeatures` in production, injected in
    /// fixtures). Zero/invalid means backends are
    /// constructed without XSAVE areas and the gate's
    /// `xsave_areas` flag must stay false.
    host_xsave_mask: u64,
    /// Guest-memory accessor handed to constructed
    /// backends for PV page production (#4155);
    /// [`NoPhysAccess`] until the adapter installs its
    /// direct map.
    phys: &'static (dyn HostPhysAccess + Sync),
}

impl<S: BridgePageSource> SvmBridge<S> {
    /// Production bridge: hardware enablement ops and the
    /// HSAVE allocator over a second instance of the page
    /// source (the production source is the stateless frame
    /// allocator; see [`BridgeHsaveAllocator`]). The run
    /// gate's flags are both set here, each in the slice
    /// that wired it: `pin_authority` because pin
    /// authority is wired end to end (devfs pins at
    /// `KVM_SET_USER_MEMORY_REGION`, [`VmSlat::sync`]
    /// installs only from the pinned set), and
    /// `xsave_areas` derived from the boot-selected host
    /// XSAVE mask — areas are allocated per vCPU in
    /// [`Self::create_vcpu`] exactly when
    /// [`xsave_area_pages`] accepts the mask, so the flag
    /// and the construction cannot disagree. The gate is
    /// therefore open exactly on hosts with a usable
    /// XSAVE mask.
    ///
    /// # Safety
    /// Every checkout/checkin pair must run at CPL 0 pinned
    /// to the named CPU (preemption disabled across the
    /// pair), with page-source blocks pinned, exclusively
    /// owned and mapped writable in the kernel for their
    /// whole life — the [`HardwareSvmOps`] and
    /// [`BridgePages`] contracts, discharged by the devfs
    /// adapter's pin and frame allocator.
    pub unsafe fn new(source: S, hsave_source: S) -> Self {
        // SAFETY: constructor contract above — CPL 0,
        // pinned to the named CPU, HSAVE pages owned and
        // pinned by the allocator for the residency.
        let ops = unsafe { HardwareSvmOps::new() };
        let host_xsave_mask = xsave::task_xfeatures();
        Self::new_with(
            source,
            ops,
            BridgeHsaveAllocator::new(hsave_source),
            RunGate {
                pin_authority: true,
                xsave_areas: xsave_area_pages(host_xsave_mask).is_some(),
            },
            host_xsave_mask,
        )
    }
}

impl<S: BridgePageSource, O: SvmCpuOps, A: HsaveAllocator> SvmBridge<S, O, A> {
    /// Bridge with injected enablement ops, HSAVE allocator,
    /// run gate and host XSAVE mask: fixtures drive
    /// residency against fake ops with the gate open,
    /// without touching MSRs. The caller owns gate honesty:
    /// `gate.xsave_areas` may be true only when
    /// [`xsave_area_pages`] accepts `host_xsave_mask`, as
    /// the production constructor derives it.
    pub fn new_with(
        source: S,
        ops: O,
        hsave_alloc: A,
        gate: RunGate,
        host_xsave_mask: u64,
    ) -> Self {
        Self {
            source,
            entries: Vec::new(),
            used_asids: Vec::new(),
            enablement: SvmCpuEnablement::new(ops, hsave_alloc),
            gate,
            host_xsave_mask,
            phys: &NO_PHYS_ACCESS,
        }
    }

    /// Install the guest-memory accessor constructed
    /// backends produce PV pages through. Call before
    /// creating vCPUs; existing backends keep the accessor
    /// they were constructed with.
    ///
    /// # Safety
    /// As [`SvmRunBackend::set_phys_access`].
    pub unsafe fn set_phys_access(&mut self, phys: &'static (dyn HostPhysAccess + Sync)) {
        self.phys = phys;
    }

    /// The current run gate. On main today both
    /// preconditions are wired: `pin_authority` is set
    /// (#3701) and `xsave_areas` follows the host mask.
    pub fn run_gate(&self) -> RunGate {
        self.gate
    }

    /// The host XSAVE mask backends are constructed with.
    pub fn host_xsave_mask(&self) -> u64 {
        self.host_xsave_mask
    }

    /// Whether a constructed vCPU has host+guest XSAVE
    /// areas, for fixtures and diagnostics.
    pub fn vcpu_has_xsave_areas(&self, vm: u32, vcpu: u32) -> bool {
        self.entries
            .iter()
            .find(|e| e.vm == vm && e.vcpu == vcpu)
            .is_some_and(|e| e.xsave_areas)
    }

    /// Open or close the run gate. The bridge owner calls
    /// this only when a precondition is wired end to end
    /// (pin authority landed with #3701; XSAVE areas are
    /// derived at construction); closing it again refuses
    /// new checkouts without disturbing a run in flight.
    pub fn set_run_gate(&mut self, gate: RunGate) {
        self.gate = gate;
    }

    /// CPUs with SVM currently enabled by this bridge, for
    /// fixtures and diagnostics. Zero until the first
    /// checkout with the gate open.
    pub fn svm_enabled_cpus(&self) -> usize {
        self.enablement.enabled_count()
    }

    pub fn len(&self) -> usize {
        self.entries.len()
    }

    pub fn is_empty(&self) -> bool {
        self.entries.is_empty()
    }

    pub fn contains(&self, vm: u32, vcpu: u32) -> bool {
        self.entries.iter().any(|e| e.vm == vm && e.vcpu == vcpu)
    }

    /// ASID of a constructed vCPU, for fixtures/reporting.
    pub fn asid(&self, vm: u32, vcpu: u32) -> Option<u32> {
        self.entries
            .iter()
            .find(|e| e.vm == vm && e.vcpu == vcpu)
            .map(|e| e.asid)
    }

    fn alloc_asid(&self, n_asids: u32) -> Option<u32> {
        // ASID 0 is the host's; guests use 1..n_asids.
        (1..n_asids).find(|a| !self.used_asids.contains(a))
    }

    /// Construct the backend for a just-created vCPU.
    /// Selection is [`select_vendor`]'s, so the bridge and
    /// the devfs node-visibility predicate never disagree
    /// about whether a backend exists.
    pub fn create_vcpu(
        &mut self,
        vm: u32,
        vcpu: u32,
        svm: Option<&SvmCaps>,
        vmx: Option<&VmxCaps>,
    ) -> KvmResult<()> {
        if self.contains(vm, vcpu) {
            return Err(Errno::Eexist);
        }
        let caps = select_vendor(svm, vmx)?;
        if caps.vendor != Vendor::Svm {
            return Err(Errno::Enosys);
        }
        let svm_caps = svm.copied().ok_or(Errno::Enodev)?;
        let asid = self.alloc_asid(svm_caps.n_asids).ok_or(Errno::Enospc)?;

        // Allocate every block first; any failure rolls the
        // whole construction back (pages returned, ASID
        // never recorded). With a usable host XSAVE mask
        // the last two blocks are the host and guest XSAVE
        // areas, zeroed like every block (guest zero =
        // XRSTOR init state; host is rewritten by XSAVE on
        // each entry) and page-aligned, so the 64-byte
        // XSAVE alignment holds.
        let xsave_pages = xsave_area_pages(self.host_xsave_mask);
        let mut sizes = alloc::vec![
            1,                      // VMCB
            1,                      // host VMCB
            svm::IOPM_SIZE / 4096,  // IOPM (12 KiB)
            svm::MSRPM_SIZE / 4096, // MSRPM (8 KiB)
            BRIDGE_SLAT_PAGES,      // NPT tables
        ];
        if let Some(pages) = xsave_pages {
            sizes.push(pages); // host XSAVE area
            sizes.push(pages); // guest XSAVE area
        }
        let mut blocks: Vec<BridgePages> = Vec::new();
        for pages in sizes {
            match self.source.alloc_pages(pages) {
                Some(mut block) => {
                    block.zero();
                    blocks.push(block);
                }
                None => {
                    for block in blocks {
                        self.source.free_pages(block);
                    }
                    return Err(Errno::Enomem);
                }
            }
        }
        // Permission bitmaps deny-all before any entry can
        // exist: default-deny is the construction state.
        // SAFETY: blocks[2]/[3] are the owned IOPM/MSRPM
        // allocations, exactly IOPM_SIZE/MSRPM_SIZE.
        unsafe {
            svm::init_iopm_deny_all(&mut *blocks[2].ptr.cast::<[u8; svm::IOPM_SIZE]>());
            svm::init_msrpm_deny_all(&mut *blocks[3].ptr.cast::<[u8; svm::MSRPM_SIZE]>());
        }
        let slat = match SvmSlat::new(
            BridgeSlatPool::new(&blocks[4]),
            caps.cache_byte(),
            Vec::new(),
        ) {
            Ok(slat) => slat,
            Err(_) => {
                for block in blocks {
                    self.source.free_pages(block);
                }
                return Err(Errno::Enomem);
            }
        };
        let xsave_areas = xsave_pages.map(|_| XsaveAreas {
            host: blocks[5].ptr,
            guest: blocks[6].ptr,
            host_mask: self.host_xsave_mask,
        });
        // SAFETY: blocks are pinned, exclusively owned and
        // held in the entry for the backend's whole life;
        // bitmaps deny-all above; ASID allocated and unique;
        // XSAVE areas (when present) are the zeroed,
        // page-aligned blocks[5]/[6], sized by
        // `xsave_area_pages` for the host mask. SVM
        // enablement on the executing CPU is a precondition
        // of `run`, discharged by residency checkout before
        // the backend is handed out; the run gate withholds
        // checkout only where the host XSAVE mask is
        // unusable (pin authority is wired, #3701), so no
        // `VMRUN` executes against this construction
        // without the residency checkout first acquiring
        // SVM enablement on the executing CPU.
        let backend = unsafe {
            SvmRunBackend::new(
                svm_caps,
                slat,
                blocks[0].ptr.cast::<Vmcb>(),
                blocks[0].pa,
                blocks[1].pa,
                blocks[2].pa,
                blocks[3].pa,
                asid,
                xsave_areas,
            )
        };
        let mut backend = match backend {
            Ok(backend) => backend,
            Err(e) => {
                for block in blocks {
                    self.source.free_pages(block);
                }
                return Err(e);
            }
        };
        // SAFETY: bridge phys contract (set_phys_access);
        // production only passes pinned-memslot HPAs.
        unsafe { backend.set_phys_access(self.phys) };
        self.used_asids.push(asid);
        self.entries.push(BridgeEntry {
            vm,
            vcpu,
            asid,
            backend: Some(backend),
            blocks,
            xsave_areas: xsave_pages.is_some(),
            last_run_cpu: None,
            destroy_pending: false,
        });
        Ok(())
    }

    /// Destroy one vCPU's backend (close / install
    /// rollback): backend dropped first, then pages return
    /// to the source and the ASID frees for reuse. A vCPU
    /// checked out for `KVM_RUN` is only marked
    /// `destroy_pending` — its pages back the running
    /// guest and retire at checkin — and still counts as
    /// removed: no new checkout can name it.
    pub fn remove_vcpu(&mut self, vm: u32, vcpu: u32) -> bool {
        let Some(pos) = self
            .entries
            .iter()
            .position(|e| e.vm == vm && e.vcpu == vcpu)
        else {
            return false;
        };
        if self.entries[pos].backend.is_none() {
            self.entries[pos].destroy_pending = true;
            return true;
        }
        let entry = self.entries.remove(pos);
        self.used_asids.retain(|a| *a != entry.asid);
        let BridgeEntry {
            backend, blocks, ..
        } = entry;
        drop(backend);
        for block in blocks {
            self.source.free_pages(block);
        }
        true
    }

    /// Destroy every backend of a VM. Returns the count.
    pub fn remove_vm(&mut self, vm: u32) -> usize {
        let vcpus: Vec<u32> = self
            .entries
            .iter()
            .filter(|e| e.vm == vm)
            .map(|e| e.vcpu)
            .collect();
        let count = vcpus.len();
        for vcpu in vcpus {
            self.remove_vcpu(vm, vcpu);
        }
        count
    }

    /// Check a vCPU's backend out for one `KVM_RUN`
    /// dispatch on `cpu`, acquiring the SVM residency
    /// there. The caller must be pinned to `cpu`
    /// (preemption disabled) and stay pinned through
    /// [`Self::checkin_run`], so the enable sequence, guest
    /// entry and disable all execute on the CPU whose
    /// `EFER.SVME`/`MSR_VM_HSAVE_PA` they program — Linux
    /// gets this from the preempt notifier's load/unload
    /// pair; the pin is the sound subset until NARF has
    /// one (see [`crate::residency`]).
    ///
    /// Refusals, in order, none of which allocate or
    /// enable anything: run gate closed → `ENOSYS` (only
    /// on a host with no usable XSAVE mask now that pin
    /// authority is wired — before any other check so a
    /// VMM cannot probe entry state through errno
    /// ordering);
    /// unknown or destroy-pending vCPU → `EINVAL`; already
    /// checked out (concurrent `KVM_RUN` on one vCPU) →
    /// `EBUSY`. Then residency acquire: no SVM → `ENODEV`,
    /// firmware-locked or already-owned SVM → `EPERM`,
    /// HSAVE exhaustion → `ENOMEM` (the
    /// [`crate::svm_cpu`] errno mapping). A checkout on a
    /// different CPU than the last entry arms the ASID TLB
    /// flush for the next `VMRUN`.
    pub fn checkout_run(
        &mut self,
        vm: u32,
        vcpu: u32,
        cpu: u32,
        caps: &SvmCaps,
    ) -> KvmResult<CheckedOutBackend> {
        if let Some(closed) = self.gate.closed_reason() {
            return Err(closed.errno());
        }
        let Some(pos) = self
            .entries
            .iter()
            .position(|e| e.vm == vm && e.vcpu == vcpu)
        else {
            return Err(Errno::Einval);
        };
        if self.entries[pos].destroy_pending {
            return Err(Errno::Einval);
        }
        if self.entries[pos].backend.is_none() {
            return Err(Errno::Ebusy);
        }
        // Acquire before taking the backend out: a refused
        // residency leaves the entry untouched and runnable
        // by a later checkout.
        ensure_svm_enabled_for_run(&mut self.enablement, cpu, caps)?;
        let entry = &mut self.entries[pos];
        let mut backend = entry.backend.take().expect("checked present above");
        if entry.last_run_cpu != Some(cpu) {
            backend.note_cpu_migration();
            entry.last_run_cpu = Some(cpu);
        }
        Ok(CheckedOutBackend {
            vm,
            vcpu,
            cpu,
            backend,
        })
    }

    /// Return a checked-out backend after dispatch and
    /// release its residency. Must run on the checkout CPU
    /// (the caller's pin guarantees it): releasing from
    /// another CPU would clear that CPU's `EFER.SVME`, not
    /// the residency's. If removal was requested while
    /// checked out, the entry retires here — backend
    /// dropped, pages returned, ASID freed — after the
    /// residency release, so SVM is disabled before the
    /// VMCB/NPT pages can be recycled.
    pub fn checkin_run(&mut self, checked: CheckedOutBackend) -> KvmResult<()> {
        let CheckedOutBackend {
            vm,
            vcpu,
            cpu,
            backend,
        } = checked;
        // Release first, while the backend still exists but
        // no guest is executing: the last release disables
        // SVM and frees the HSAVE page on this CPU.
        let released = release_svm_residency(&mut self.enablement, cpu);
        let Some(pos) = self
            .entries
            .iter()
            .position(|e| e.vm == vm && e.vcpu == vcpu)
        else {
            // Entry vanished under a checked-out backend:
            // removal defers to checkin, so this is a bridge
            // bug, not guest input. Drop the backend (its
            // pages leak with the missing entry rather than
            // being freed under hardware state) and report.
            drop(backend);
            return Err(Errno::Einval);
        };
        if self.entries[pos].destroy_pending {
            let entry = self.entries.remove(pos);
            self.used_asids.retain(|a| *a != entry.asid);
            drop(backend);
            for block in entry.blocks {
                self.source.free_pages(block);
            }
        } else {
            self.entries[pos].backend = Some(backend);
        }
        released.map(|_| ())
    }
}

#[cfg(test)]
mod tests {
    use super::*;
    use crate::abi::get_u32;
    use crate::memslot::RangePinValidator;
    use crate::vcpu::{ExitReason, PIO_DATA_OFFSET};
    use alloc::vec;
    use narf_arch::x86_64::slat::{Perms, ENTRIES_PER_TABLE};
    use narf_arch::x86_64::svm::{IoDirection, IoExit, NpfExit};

    fn io_exit(direction: IoDirection, size: u8, value: u32) -> SvmExit {
        SvmExit::Io(IoExit {
            port: 0x3f8,
            direction,
            size,
            string: false,
            rep: false,
            value,
        })
    }

    #[test]
    fn svm_exit_translation_matrix() {
        assert_eq!(
            translate_svm_exit(io_exit(IoDirection::Out, 1, b'N' as u32), 0, None),
            Exit::Io {
                direction_in: false,
                size: 1,
                port: 0x3f8,
                count: 1,
                data: vec![b'N'],
            }
        );
        // String IO is an emulation error, never count=1.
        let mut string_io = io_exit(IoDirection::Out, 1, 0);
        if let SvmExit::Io(io) = &mut string_io {
            io.string = true;
            io.rep = true;
        }
        assert!(matches!(
            translate_svm_exit(string_io, 0, None),
            Exit::InternalError {
                suberror: KVM_INTERNAL_ERROR_EMULATION,
                ..
            }
        ));
        assert_eq!(translate_svm_exit(SvmExit::Hlt, 0, None), Exit::Hlt);
        assert_eq!(
            translate_svm_exit(SvmExit::Shutdown, 0, None),
            Exit::Shutdown
        );
        assert_eq!(translate_svm_exit(SvmExit::Intr, 0, None), Exit::Intr);
        assert_eq!(
            translate_svm_exit(SvmExit::InterruptWindow, 0, None),
            Exit::IrqWindowOpen
        );
        assert_eq!(
            translate_svm_exit(
                SvmExit::Hypercall {
                    nr: 7,
                    arg0: 1,
                    arg1: 2,
                    arg2: 3,
                    arg3: 4
                },
                0,
                None
            ),
            Exit::Hypercall {
                nr: 7,
                args: [1, 2, 3, 4, 0, 0],
                longmode: true
            }
        );
        assert_eq!(
            translate_svm_exit(SvmExit::Init, 0, None),
            Exit::SystemEvent {
                event: SystemEvent::Reset,
                flags: 0
            }
        );
        assert_eq!(
            translate_svm_exit(SvmExit::InvalidGuestState, 3, None),
            Exit::FailEntry {
                hardware_entry_failure_reason: u64::MAX,
                cpu: 3
            }
        );
        // NPF inside RAM: internal error, never MMIO.
        let npf = NpfExit {
            gpa: 0x1000,
            error_code: 0x7,
            present: true,
            write: true,
            user: true,
            reserved_bit: false,
            insn_fetch: false,
        };
        assert!(matches!(
            translate_svm_exit(SvmExit::NpfInMemslot(npf), 0, None),
            Exit::InternalError {
                suberror: KVM_INTERNAL_ERROR_UNEXPECTED_EXIT_REASON,
                ..
            }
        ));
        // MMIO without a decoded instruction: emulation
        // error; with one: faithful MMIO exit.
        assert!(matches!(
            translate_svm_exit(SvmExit::Mmio(npf), 0, None),
            Exit::InternalError {
                suberror: KVM_INTERNAL_ERROR_EMULATION,
                ..
            }
        ));
        let insn = decode_mmio_insn(&[0x89, 0x08], &|_| 0xdead_beef).unwrap();
        assert_eq!(
            translate_svm_exit(SvmExit::Mmio(npf), 0, Some(&insn)),
            Exit::Mmio {
                phys_addr: 0x1000,
                data: [0xef, 0xbe, 0xad, 0xde, 0, 0, 0, 0],
                len: 4,
                is_write: true,
            }
        );
        // Direction disagreement is distrusted.
        let read_insn = decode_mmio_insn(&[0x8b, 0x03], &|_| 0).unwrap();
        assert!(matches!(
            translate_svm_exit(SvmExit::Mmio(npf), 0, Some(&read_insn)),
            Exit::InternalError { .. }
        ));
    }

    #[test]
    fn hypercall_and_internal_marshalling_offsets() {
        let mut vcpu = Vcpu::new(0);
        vcpu.marshal_exit(&Exit::Hypercall {
            nr: 9,
            args: [1, 2, 3, 0, 0, 0],
            longmode: true,
        });
        assert_eq!(get_u32(&vcpu.run_area, 8), ExitReason::Hypercall as u32);
        assert_eq!(get_u64(&vcpu.run_area, 32), 9);
        assert_eq!(get_u64(&vcpu.run_area, 40), 1);
        assert_eq!(get_u64(&vcpu.run_area, 48), 2);
        assert_eq!(get_u64(&vcpu.run_area, 88), 0); // ret
        assert_eq!(vcpu.run_area[96], 1); // longmode
        vcpu.marshal_exit(&emulation_error(&[0x1000, 1]));
        assert_eq!(get_u32(&vcpu.run_area, 8), ExitReason::InternalError as u32);
        assert_eq!(get_u32(&vcpu.run_area, 32), KVM_INTERNAL_ERROR_EMULATION);
        assert_eq!(get_u32(&vcpu.run_area, 36), 2);
        assert_eq!(get_u64(&vcpu.run_area, 40), 0x1000);
        vcpu.marshal_exit(&Exit::IrqWindowOpen);
        assert_eq!(get_u32(&vcpu.run_area, 8), ExitReason::IrqWindowOpen as u32);
    }

    #[test]
    fn mmio_decode_forms() {
        // mov [rax], ecx
        let insn =
            decode_mmio_insn(&[0x89, 0x08], &|r| if r == 1 { 0x1122_3344 } else { 0 }).unwrap();
        assert_eq!(
            (insn.len, insn.access_len, insn.write, insn.reg),
            (2, 4, true, 1)
        );
        assert_eq!(&insn.data[..4], &[0x44, 0x33, 0x22, 0x11]);
        // mov eax, [rbx] — read, zero-extends.
        let insn = decode_mmio_insn(&[0x8b, 0x03], &|_| 0).unwrap();
        assert_eq!((insn.access_len, insn.write, insn.reg), (4, false, 0));
        assert_eq!(insn.extend, MmioExtend::Zero { result_bits: 64 });
        // REX.W mov [r8], rax
        let insn = decode_mmio_insn(&[0x49, 0x89, 0x00], &|_| 0x0102_0304_0506_0708).unwrap();
        assert_eq!((insn.len, insn.access_len), (3, 8));
        assert_eq!(insn.data, 0x0102_0304_0506_0708u64.to_le_bytes());
        // mov byte [rip+0x10], 0x5a
        let insn = decode_mmio_insn(&[0xc6, 0x05, 0x10, 0, 0, 0, 0x5a], &|_| 0).unwrap();
        assert_eq!((insn.len, insn.access_len, insn.data[0]), (7, 1, 0x5a));
        // movzx eax, byte [rcx]
        let insn = decode_mmio_insn(&[0x0f, 0xb6, 0x01], &|_| 0).unwrap();
        assert_eq!(
            (insn.len, insn.access_len, insn.extend),
            (3, 1, MmioExtend::Zero { result_bits: 32 })
        );
        // movsx rax, word [rdx+8]
        let insn = decode_mmio_insn(&[0x48, 0x0f, 0xbf, 0x42, 0x08], &|_| 0).unwrap();
        assert_eq!(
            (insn.len, insn.access_len, insn.extend),
            (5, 2, MmioExtend::Sign { result_bits: 64 })
        );
        let mut data = [0u8; 8];
        data[..2].copy_from_slice(&0x8000u16.to_le_bytes());
        assert_eq!(mmio_read_writeback(&insn, 0, &data), 0xffff_ffff_ffff_8000);
        // SIB + disp32: mov [rax+rcx*4+0x1000], edx
        let insn = decode_mmio_insn(&[0x89, 0x94, 0x88, 0x00, 0x10, 0x00, 0x00], &|_| 7).unwrap();
        assert_eq!(insn.len, 7);
        // movsxd rax, dword [rbx]
        let insn = decode_mmio_insn(&[0x48, 0x63, 0x03], &|_| 0).unwrap();
        assert_eq!(
            (insn.len, insn.access_len, insn.extend),
            (3, 4, MmioExtend::Sign { result_bits: 64 })
        );
        let mut data = [0u8; 8];
        data[..4].copy_from_slice(&0x8000_0000u32.to_le_bytes());
        assert_eq!(mmio_read_writeback(&insn, 0, &data), 0xffff_ffff_8000_0000);
        // 16-bit addressing in 32-bit mode: mov eax, [bx+si+0x1234]
        // (67 8b 80 34 12) and bare disp16 (67 8b 06 34 12).
        let insn = decode_mmio_insn_mode(&[0x67, 0x8b, 0x80, 0x34, 0x12], &|_| 0, false).unwrap();
        assert_eq!((insn.len, insn.access_len), (5, 4));
        let insn = decode_mmio_insn_mode(&[0x67, 0x8b, 0x06, 0x34, 0x12], &|_| 0, false).unwrap();
        assert_eq!(insn.len, 5);
        let insn = decode_mmio_insn_mode(&[0x67, 0x8b, 0x40, 0x08], &|_| 0, false).unwrap();
        assert_eq!(insn.len, 4);
        // Refusals: register operand, LOCK, ARPL (63 in
        // 32-bit mode), truncated displacement.
        assert!(decode_mmio_insn(&[0x89, 0xc8], &|_| 0).is_none());
        assert!(decode_mmio_insn(&[0xf0, 0x89, 0x08], &|_| 0).is_none());
        assert!(decode_mmio_insn_mode(&[0x63, 0x03], &|_| 0, false).is_none());
        assert!(decode_mmio_insn(&[0x8b, 0x83, 0x00], &|_| 0).is_none());
    }

    fn fixture_caps() -> SvmCaps {
        SvmCaps {
            supported: true,
            np: true,
            n_asids: 512,
            nrip_save: true,
            decode_assists: true,
            ..SvmCaps::default()
        }
    }

    #[test]
    fn regs_sregs_msr_sync_roundtrip() {
        let caps = fixture_caps();
        let mut vmcb = Vmcb::zeroed();
        let cfg = GuestConfig {
            asid: 1,
            entry_rip: 0x4000,
            entry_rsp: 0x1_0000,
            entry_rax: 0,
            cr3_gpa: 0x1000,
            iopm_pa: 0x20_0000,
            msrpm_pa: 0x21_0000,
            npt: Some(NptRoot::new(0x22_0000).unwrap()),
            tsc_offset: 0,
            pause_filter_thresh: 0,
        };
        svm::build_vmcb(&mut vmcb, &caps, &cfg).unwrap();
        let mut guest = svm::GuestRegs::default();
        let mut regs = Regs::default();
        for (i, w) in regs.words.iter_mut().enumerate() {
            *w = 0x1000 + i as u64;
        }
        regs.words[17] = 0x202;
        regs_to_svm(&regs, &mut vmcb, &mut guest);
        assert_eq!(regs_from_svm(&vmcb, &guest), regs);

        // Flat long-mode sregs image, as a VMM installs it.
        let mut sregs = Sregs::default();
        let seg = |image: &mut [u8; 312], off: usize, sel: u16, type_: u8, l: u8| {
            put_u32(image, off + 8, 0xffff_ffff);
            image[off + 12..off + 14].copy_from_slice(&sel.to_le_bytes());
            image[off + 14] = type_;
            image[off + 15] = 1; // present
            image[off + 17] = 1; // db
            image[off + 18] = 1; // s
            image[off + 19] = l;
            image[off + 20] = 1; // g
        };
        seg(&mut sregs.image, SREG_CS, 0x08, 0xb, 1);
        seg(&mut sregs.image, SREG_DS, 0x10, 0x3, 0);
        put_u64(&mut sregs.image, SREG_CR0, svm::GUEST_CR0_LONG_MODE);
        put_u64(&mut sregs.image, SREG_CR3, 0x1000);
        put_u64(&mut sregs.image, SREG_CR4, svm::GUEST_CR4_LONG_MODE);
        put_u64(&mut sregs.image, SREG_CR8, 5);
        put_u64(&mut sregs.image, SREG_EFER, 0xd00);
        let mut cr8 = 0;
        sregs_to_svm(&sregs, &mut vmcb, &mut cr8);
        assert_eq!(cr8, 5);
        // SVME forced in the VMCB, masked on the way out.
        assert_ne!({ vmcb.save.efer } & svm::EFER_SVME, 0);
        let back = sregs_from_svm(&vmcb, cr8, &sregs);
        assert_eq!(get_u64(&back.image, SREG_EFER), 0xd00);
        assert_eq!(get_u64(&back.image, SREG_CR3), 0x1000);
        assert_eq!(back.image[SREG_CS + 19], 1); // CS.L
        assert_eq!(back.image[SREG_CS + 14], 0xb); // CS type

        let mut vcpu = Vcpu::new(0);
        vcpu.msrs.set(MSR_LSTAR, 0xffff_8000_0000_1000).unwrap();
        msrs_to_svm(&vcpu, &mut vmcb);
        assert_eq!({ vmcb.save.lstar }, 0xffff_8000_0000_1000);
        vmcb.save.star = 0x23;
        msrs_from_svm(&vmcb, &mut vcpu);
        assert_eq!(vcpu.msrs.get(MSR_STAR), Ok(0x23));

        // DEBUGREGS DR6/DR7 sync through the VMCB save
        // area both ways (#3436); DR0..DR3 stay stored.
        vcpu.debugregs.dr6 = 0xffff_0ff1;
        vcpu.debugregs.dr7 = 0x401;
        debugregs_to_svm(&vcpu, &mut vmcb);
        assert_eq!({ vmcb.save.dr6 }, 0xffff_0ff1);
        assert_eq!({ vmcb.save.dr7 }, 0x401);
        vmcb.save.dr6 = 0xffff_0ff0;
        debugregs_from_svm(&vmcb, &mut vcpu);
        assert_eq!(vcpu.debugregs.dr6, 0xffff_0ff0);
        assert_eq!(vcpu.debugregs.dr7, 0x401);
    }

    /// Fixture guest RAM behind synthetic HPAs
    /// (FIXTURE_HPA_BASE + GPA for the slot below).
    #[derive(Debug)]
    struct FixturePhys {
        mem: Vec<core::sync::atomic::AtomicU8>,
    }

    impl FixturePhys {
        fn new(size: usize) -> Self {
            Self {
                mem: (0..size)
                    .map(|_| core::sync::atomic::AtomicU8::new(0))
                    .collect(),
            }
        }
        fn read(&self, gpa: usize, buf: &mut [u8]) {
            for (i, b) in buf.iter_mut().enumerate() {
                *b = self.mem[gpa + i].load(core::sync::atomic::Ordering::Relaxed);
            }
        }
    }

    impl HostPhysAccess for FixturePhys {
        fn read_phys(&self, pa: u64, buf: &mut [u8]) -> bool {
            let Some(off) = pa.checked_sub(0x80_0000) else {
                return false;
            };
            let off = off as usize;
            if off + buf.len() > self.mem.len() {
                return false;
            }
            self.read(off, buf);
            true
        }
        fn write_phys(&self, pa: u64, buf: &[u8]) -> bool {
            let Some(off) = pa.checked_sub(0x80_0000) else {
                return false;
            };
            let off = off as usize;
            if off + buf.len() > self.mem.len() {
                return false;
            }
            for (i, b) in buf.iter().enumerate() {
                self.mem[off + i].store(*b, core::sync::atomic::Ordering::Relaxed);
            }
            true
        }
    }

    #[test]
    fn pv_pages_produced_on_entry_and_steal_brackets_run() {
        let reg = registry_with(&[(0, 0, 0, 0x1_0000, 0x1000_0000)]);
        let phys = FixturePhys::new(0x1_0000);
        let mut vcpu = Vcpu::new(0);
        vcpu.msrs.set(MSR_KVM_SYSTEM_TIME_NEW, 0x8001).unwrap();
        vcpu.msrs.set(MSR_KVM_WALL_CLOCK_NEW, 0x9001).unwrap();
        vcpu.msrs.set(MSR_KVM_STEAL_TIME, 0xA001).unwrap();

        // SET_CLOCK 2.5s at host TSC 3e9 / now 10ms, with
        // realtime; entry 1ms later at 3 GHz.
        let mut clock = VmClock::default();
        clock.set_clock_at(2_500_000_000, 3_000_000_000, Some(10_000_000));
        clock.set_realtime(1_700_000_002_500_000_000);
        let mut pv = PvState::default();
        pv.set_run_clock(clock, 11_000_000, 3_000_000);
        assert!(!pv.on_entry_at(&mut vcpu, &reg, &phys, 3_003_000_000));

        let mut buf = [0u8; PvclockVcpuTimeInfo::SIZE];
        phys.read(0x8000, &mut buf);
        let page = PvclockVcpuTimeInfo::read_from(&buf);
        assert_eq!(page.version & 1, 0);
        assert_ne!(page.version, 0);
        assert_eq!(page.tsc_timestamp, 3_003_000_000);
        assert_eq!(page.system_time, 2_501_000_000);
        // Guest read 1ms of TSC later ticks 1ms.
        assert_eq!(page.system_time_at(3_006_000_000), Some(2_502_000_000));
        let mut wall = [0u8; PvclockWallClock::SIZE];
        phys.read(0x9000, &mut wall);
        assert_eq!(get_u32(&wall, 0) & 1, 0);
        assert_eq!(get_u32(&wall, 4), 1_700_000_000);
        assert_eq!(get_u32(&wall, 8), 0);
        // Steal page: scheduled in, not preempted.
        let mut steal = [0u8; StealTime::SIZE];
        phys.read(0xA000, &mut steal);
        assert_eq!(steal[16], 0);

        // Exit after 1ms of guest run: preempted set.
        pv.on_exit_at(&mut vcpu, &reg, &phys, 3_006_000_000);
        phys.read(0xA000, &mut steal);
        assert_eq!(steal[16], crate::clock::KVM_VCPU_PREEMPTED);

        // Guest CASes FLUSH_TLB while out; next entry 8ms
        // after schedule-out accumulates steal and reports
        // the flush request.
        phys.mem[0xA010].store(
            crate::clock::KVM_VCPU_PREEMPTED | crate::clock::KVM_VCPU_FLUSH_TLB,
            core::sync::atomic::Ordering::Relaxed,
        );
        pv.set_run_clock(clock, 20_000_000, 3_000_000);
        assert!(pv.on_entry_at(&mut vcpu, &reg, &phys, 3_030_000_000));
        assert_eq!(vcpu.steal.steal_ns, 8_000_000);
        phys.read(0xA000, &mut steal);
        assert_eq!(steal[16], 0);
        assert_eq!(get_u64(&steal, 0), 8_000_000);
        // Version moved between productions.
        phys.read(0x8000, &mut buf);
        assert_ne!(PvclockVcpuTimeInfo::read_from(&buf).version, page.version);
    }

    #[test]
    fn pv_production_refuses_readonly_slot() {
        // flags 2 = KVM_MEM_READONLY.
        let reg = registry_with(&[(0, 2, 0, 0x1_0000, 0x1000_0000)]);
        let phys = FixturePhys::new(0x1_0000);
        let mut vcpu = Vcpu::new(0);
        vcpu.msrs.set(MSR_KVM_SYSTEM_TIME_NEW, 0x8001).unwrap();
        let mut pv = PvState::default();
        pv.set_run_clock(VmClock::default(), 1_000_000, 3_000_000);
        pv.on_entry_at(&mut vcpu, &reg, &phys, 3_000_000_000);
        let mut buf = [0xFFu8; 32];
        phys.read(0x8000, &mut buf);
        assert!(buf.iter().all(|&b| b == 0), "readonly page untouched");
    }

    // Fixture SLAT pool, same shape as the kvm_backend
    // fixtures. Fixture tokens carry synthetic HPAs at
    // FIXTURE_HPA_BASE + (hva - 0x1000_0000).
    struct FixturePool {
        tables: Vec<[u64; ENTRIES_PER_TABLE]>,
        used: usize,
        base: u64,
    }
    impl FixturePool {
        fn new() -> Self {
            Self {
                tables: vec![[0; ENTRIES_PER_TABLE]; 32],
                used: 0,
                base: 0x40_0000,
            }
        }
    }
    impl PagePool for FixturePool {
        fn alloc(&mut self) -> Option<usize> {
            if self.used >= self.tables.len() {
                return None;
            }
            let idx = self.used;
            self.used += 1;
            self.tables[idx].fill(0);
            Some(idx)
        }
        fn phys(&self, idx: usize) -> u64 {
            self.base + idx as u64 * 4096
        }
        fn resolve(&self, phys: u64) -> Option<usize> {
            if phys < self.base || phys & 0xfff != 0 {
                return None;
            }
            let idx = ((phys - self.base) / 4096) as usize;
            (idx < self.used).then_some(idx)
        }
        fn table(&self, idx: usize) -> &[u64; ENTRIES_PER_TABLE] {
            &self.tables[idx]
        }
        fn table_mut(&mut self, idx: usize) -> &mut [u64; ENTRIES_PER_TABLE] {
            &mut self.tables[idx]
        }
    }

    fn registry_with(slots: &[(u32, u32, u64, u64, u64)]) -> MemslotRegistry {
        let validator = RangePinValidator {
            allowed: vec![(0x1000_0000, 0x2000_0000)],
            forbidden: vec![],
        };
        let mut reg = MemslotRegistry::new();
        for &(slot, flags, gpa, size, hva) in slots {
            reg.set(
                Memslot {
                    slot,
                    flags,
                    guest_phys_addr: gpa,
                    memory_size: size,
                    userspace_addr: hva,
                },
                &validator,
            )
            .unwrap();
        }
        reg
    }

    #[test]
    fn memslot_sync_npt_and_ept() {
        for vendor in [Vendor::Svm, Vendor::Vmx] {
            let cache = match vendor {
                Vendor::Svm => 0,
                Vendor::Vmx => narf_arch::x86_64::slat::EPT_CACHE_WB,
            };
            // Two slots with a hole between them, one readonly.
            let reg = registry_with(&[
                (0, 0, 0, 0x10_0000, 0x1000_0000),
                (1, 2, 0x20_0000, 0x10_0000, 0x1010_0000),
            ]);
            let mut flushes = 0;
            match vendor {
                Vendor::Svm => {
                    let mut slat = SvmSlat::new(FixturePool::new(), cache, vec![]).unwrap();
                    assert!(slat.sync(&reg, &mut || flushes += 1).unwrap());
                    assert_eq!(slat.applied_len(), 2);
                    assert_eq!(slat.lookup(0x8000), Some((0x80_8000, Perms::RWX)));
                    assert_eq!(slat.lookup(0x20_8000), Some((0x90_8000, Perms::RX)));
                    assert!(slat.lookup(0x18_0000).is_none()); // hole
                                                               // Idempotent re-sync: no change, no flush.
                    assert!(!slat.sync(&reg, &mut || flushes += 1).unwrap());
                    // Delete slot 1: unmap + flush + unpin.
                    let reg2 = registry_with(&[(0, 0, 0, 0x10_0000, 0x1000_0000)]);
                    assert!(slat.sync(&reg2, &mut || flushes += 1).unwrap());
                    assert_eq!(flushes, 1);
                    assert!(slat.lookup(0x20_8000).is_none());
                }
                Vendor::Vmx => {
                    let mut slat = VmxSlat::new(FixturePool::new(), cache, vec![]).unwrap();
                    assert!(slat.sync(&reg, &mut || {}).unwrap());
                    assert_eq!(slat.lookup(0x8000), Some((0x80_8000, Perms::RWX)));
                    assert_eq!(slat.lookup(0x20_8000), Some((0x90_8000, Perms::RX)));
                    // EPTP encodes from the synced root.
                    let root = narf_arch::x86_64::kvm_backend::SlatRoot::encode(
                        Vendor::Vmx,
                        slat.root_phys(),
                        None,
                    )
                    .unwrap();
                    assert_eq!(root.vendor(), Vendor::Vmx);
                    assert_ne!(root.hardware_value() & !0xfff, 0);
                }
            }
        }
        // Forbidden HPA range: refused even though the slot
        // is pinned.
        let reg = registry_with(&[(0, 0, 0, 0x10_000, 0x1000_0000)]);
        let mut slat = SvmSlat::new(FixturePool::new(), 0, vec![(0x80_0000, 0x81_0000)]).unwrap();
        assert_eq!(slat.sync(&reg, &mut || {}), Err(Errno::Eperm));
        assert_eq!(slat.applied_len(), 0);
        assert!(slat.lookup(0).is_none());
    }

    #[test]
    fn failed_slot_map_leaves_no_leaf_behind() {
        // The root and one table of each lower level: a slot
        // that crosses a 2 MiB boundary runs out part-way
        // through its one contiguous run.
        let mut pool = FixturePool::new();
        pool.tables.truncate(4);
        let mut slat = SvmSlat::new(pool, 0, vec![]).unwrap();
        let reg = registry_with(&[(0, 0, 0x1F_E000, 0x4000, 0x1000_0000)]);
        assert_eq!(slat.sync(&reg, &mut || {}), Err(Errno::Enomem));
        assert_eq!(slat.applied_len(), 0);
        for page in 0..4 {
            assert!(slat.lookup(0x1F_E000 + page * 4096).is_none());
        }
        // The VMM replaces the slot with one that fits.
        let smaller = registry_with(&[(0, 0, 0x1F_E000, 0x2000, 0x1000_0000)]);
        assert!(slat.sync(&smaller, &mut || {}).unwrap());
        assert_eq!(slat.lookup(0x1F_F000), Some((0x80_1000, Perms::RWX)));
        assert!(slat.lookup(0x20_0000).is_none());
    }

    #[test]
    fn invalidated_slot_unmapped_and_entry_refused() {
        use crate::memslot::PinValidator;
        use alloc::boxed::Box;
        use alloc::sync::Arc;
        use core::sync::atomic::{AtomicBool, Ordering};
        struct FixedToken(core::cell::RefCell<Option<PinToken>>);
        impl PinValidator for FixedToken {
            fn validate_and_pin(
                &self,
                _userspace_addr: u64,
                _memory_size: u64,
                _readonly: bool,
            ) -> KvmResult<PinToken> {
                self.0.borrow_mut().take().ok_or(Errno::Enosys)
            }
        }
        let invalidated = Arc::new(AtomicBool::new(false));
        let token = PinToken::from_pinned(
            vec![0x80_0000, 0x80_1000],
            Box::new(()),
            Arc::clone(&invalidated),
        )
        .unwrap();
        let mut reg = MemslotRegistry::new();
        reg.set(
            Memslot {
                slot: 0,
                flags: 0,
                guest_phys_addr: 0,
                memory_size: 0x2000,
                userspace_addr: 0x1000_0000,
            },
            &FixedToken(core::cell::RefCell::new(Some(token))),
        )
        .unwrap();
        let mut slat = SvmSlat::new(FixturePool::new(), 0, vec![]).unwrap();
        let mut flushes = 0;
        assert!(slat.sync(&reg, &mut || flushes += 1).unwrap());
        assert_eq!(slat.lookup(0x1000), Some((0x80_1000, Perms::RWX)));
        // The VMM unmaps the backing range: the notifier
        // fires, and the next sync removes the leaves,
        // flushes, and refuses entry with EFAULT.
        invalidated.store(true, Ordering::Release);
        assert_eq!(slat.sync(&reg, &mut || flushes += 1), Err(Errno::Efault));
        assert_eq!(flushes, 1);
        assert_eq!(slat.applied_len(), 0);
        assert!(slat.lookup(0x1000).is_none());
        // Still refused until the slot is deleted or re-set.
        assert_eq!(slat.sync(&reg, &mut || flushes += 1), Err(Errno::Efault));
        assert_eq!(flushes, 1);
    }

    #[test]
    fn vendor_selection_policy() {
        let caps = VmxCaps {
            supported: true,
            vmxon_outside_smx: true,
            ept_supported: true,
            ..VmxCaps::default()
        };
        assert_eq!(
            select_vendor(None, Some(&caps)).unwrap().vendor,
            Vendor::Vmx
        );
        // Selection: SVM wins when usable; both usable is
        // ambiguous; neither is ENODEV.
        let svm_caps = fixture_caps();
        assert_eq!(
            select_vendor(Some(&svm_caps), None).unwrap().vendor,
            Vendor::Svm
        );
        assert_eq!(
            select_vendor(Some(&svm_caps), Some(&caps)),
            Err(Errno::Einval)
        );
        assert_eq!(select_vendor(None, None), Err(Errno::Enodev));
    }

    #[test]
    fn svm_residency_helpers_map_refusals_to_errno() {
        use crate::svm_cpu::{HsaveAllocator, SvmCpuEnablement, SvmCpuOps};
        use narf_arch::x86_64::svm::EnableError;

        #[derive(Debug)]
        struct Ops;
        impl SvmCpuOps for Ops {
            type State = u64;
            fn enable(&mut self, _cpu: u32, pa: u64) -> Result<u64, EnableError> {
                Ok(pa)
            }
            fn disable(&mut self, _cpu: u32, _state: &mut u64) {}
        }
        #[derive(Debug)]
        struct Alloc;
        impl HsaveAllocator for Alloc {
            fn alloc_hsave(&mut self, _cpu: u32) -> Option<u64> {
                Some(0x30_0000)
            }
            fn free_hsave(&mut self, _cpu: u32, _pa: u64) {}
        }

        let mut m = SvmCpuEnablement::new(Ops, Alloc);
        // No SVM: ENODEV, nothing enabled.
        assert_eq!(
            ensure_svm_enabled_for_run(&mut m, 0, &SvmCaps::default()),
            Err(Errno::Enodev)
        );
        assert_eq!(m.enabled_count(), 0);
        // Firmware-disabled-and-locked: EPERM.
        let mut caps = fixture_caps();
        caps.disabled = true;
        caps.locked = true;
        assert_eq!(
            ensure_svm_enabled_for_run(&mut m, 0, &caps),
            Err(Errno::Eperm)
        );
        // Usable caps: lazy enable, refcounted release.
        let caps = fixture_caps();
        ensure_svm_enabled_for_run(&mut m, 0, &caps).unwrap();
        ensure_svm_enabled_for_run(&mut m, 0, &caps).unwrap();
        assert_eq!(release_svm_residency(&mut m, 0), Ok(false));
        assert_eq!(release_svm_residency(&mut m, 0), Ok(true));
        assert_eq!(release_svm_residency(&mut m, 0), Err(Errno::Einval));
    }

    #[test]
    fn payload_skip_decisions() {
        assert_eq!(svm_payload_skip_reason(&fixture_caps()), None);
        assert!(svm_payload_skip_reason(&SvmCaps::default()).is_some());
        let mut caps = fixture_caps();
        // Unlocked SVMDIS is clearable: no skip. Locked: skip.
        caps.disabled = true;
        assert_eq!(svm_payload_skip_reason(&caps), None);
        caps.locked = true;
        assert!(svm_payload_skip_reason(&caps).is_some());
        caps = fixture_caps();
        caps.np = false;
        assert!(svm_payload_skip_reason(&caps).is_some());
    }

    /// Scripted payload-shape run through the exact
    /// post-exit sequence the live loop uses (dispatch →
    /// translate → marshal → VMM completion), without
    /// VMRUN: serial OUTs, an IN completion, hypercall
    /// return, HLT. The live run itself needs SVM hardware
    /// and the bridge; this pins the wiring around it.
    #[test]
    fn scripted_payload_exit_sequence() {
        let caps = fixture_caps();
        let mut vmcb = Vmcb::zeroed();
        let cfg = GuestConfig {
            asid: 1,
            entry_rip: 0x4000,
            entry_rsp: 0x1_0000,
            entry_rax: 0,
            cr3_gpa: 0x1000,
            iopm_pa: 0x20_0000,
            msrpm_pa: 0x21_0000,
            npt: Some(NptRoot::new(0x22_0000).unwrap()),
            tsc_offset: 0,
            pause_filter_thresh: 0,
        };
        svm::build_vmcb(&mut vmcb, &caps, &cfg).unwrap();
        let mut guest = svm::Vcpu::new(0x23_0000, 0x24_0000, &caps, None).unwrap();
        let mut vcpu = Vcpu::new(0);
        let in_memslot = |gpa: u64| gpa < 0x10_0000;

        // OUT 0x3f8, 'N' — exit_code for IOIO intercept.
        vmcb.control.exit_code = 0x7b;
        vmcb.control.exit_info_1 = (0x3f8 << 16) | (1 << 4);
        vmcb.save.rax = b'N' as u64;
        vmcb.control.next_rip = vmcb.save.rip + 1;
        let dispatch = svm::dispatch_exit_with(&mut vmcb, &mut guest, &in_memslot);
        let exit = match dispatch {
            Dispatch::Exit(e) => e,
            Dispatch::Reenter => panic!("IO must exit"),
        };
        let translated = translate_svm_exit(exit, 0, None);
        vcpu.marshal_exit(&translated);
        assert_eq!(get_u32(&vcpu.run_area, 8), ExitReason::Io as u32);
        assert_eq!(vcpu.run_area[PIO_DATA_OFFSET], b'N');
        // VMM handled the OUT; completion advances RIP.
        let rip_before = vmcb.save.rip;
        assert!(complete_pending(
            PendingCompletion::Io,
            &mut vmcb,
            &mut guest,
            &vcpu.run_area
        ));
        assert_eq!({ vmcb.save.rip }, rip_before + 1);

        // IN al, 0x3f8 — VMM supplies 0x41 in the PIO page.
        vmcb.control.exit_code = 0x7b;
        vmcb.control.exit_info_1 = (0x3f8 << 16) | (1 << 4) | 1;
        vmcb.save.rax = 0x1200;
        vmcb.control.next_rip = vmcb.save.rip + 1;
        let dispatch = svm::dispatch_exit_with(&mut vmcb, &mut guest, &in_memslot);
        let exit = match dispatch {
            Dispatch::Exit(e) => e,
            Dispatch::Reenter => panic!("IO must exit"),
        };
        vcpu.marshal_exit(&translate_svm_exit(exit, 0, None));
        vcpu.run_area[PIO_DATA_OFFSET] = 0x41;
        assert!(complete_pending(
            PendingCompletion::Io,
            &mut vmcb,
            &mut guest,
            &vcpu.run_area
        ));
        assert_eq!({ vmcb.save.rax }, 0x1241);

        // Hypercall return lands in RAX.
        vcpu.marshal_exit(&Exit::Hypercall {
            nr: 1,
            args: [0; 6],
            longmode: true,
        });
        crate::abi::put_u64(&mut vcpu.run_area, 32 + 56, 0xcafe);
        assert!(complete_pending(
            PendingCompletion::Hypercall,
            &mut vmcb,
            &mut guest,
            &vcpu.run_area
        ));
        assert_eq!({ vmcb.save.rax }, 0xcafe);

        // MMIO read completion: mov eax, [rbx]; VMM data
        // 0x11223344 zero-extends into RAX, RIP advances.
        let insn = decode_mmio_insn(&[0x8b, 0x03], &|_| 0).unwrap();
        vmcb.save.rax = u64::MAX;
        let rip_before = vmcb.save.rip;
        vcpu.marshal_exit(&Exit::Mmio {
            phys_addr: 0xfee0_0000,
            data: [0; 8],
            len: 4,
            is_write: false,
        });
        vcpu.run_area[40..44].copy_from_slice(&0x1122_3344u32.to_le_bytes());
        assert!(complete_pending(
            PendingCompletion::Mmio(insn),
            &mut vmcb,
            &mut guest,
            &vcpu.run_area
        ));
        assert_eq!({ vmcb.save.rax }, 0x1122_3344);
        assert_eq!({ vmcb.save.rip }, rip_before + 2);
    }

    /// Fixture page source: boxed buffers, invented PAs,
    /// alloc/free accounting so rollback is observable.
    #[derive(Debug, Default)]
    struct FixtureSource {
        next_pa: u64,
        calls: usize,
        fail_on_call: Option<usize>,
        frees: usize,
        live_pages: usize,
    }

    impl BridgePageSource for FixtureSource {
        fn alloc_pages(&mut self, pages: usize) -> Option<BridgePages> {
            let call = self.calls;
            self.calls += 1;
            if self.fail_on_call == Some(call) {
                return None;
            }
            if self.next_pa == 0 {
                self.next_pa = 0x1000_0000;
            }
            let pa = self.next_pa;
            self.next_pa += (pages as u64) * 4096;
            self.live_pages += pages;
            let buf = alloc::vec![0u64; pages * 512].into_boxed_slice();
            let ptr = alloc::boxed::Box::leak(buf).as_mut_ptr().cast::<u8>();
            // SAFETY: leaked boxed buffer of `pages * 4096`
            // bytes, exclusively owned until `free_pages`
            // reconstructs and drops it; PA is invented but
            // construction never executes VMRUN.
            Some(unsafe { BridgePages::new(ptr, pa, pages) })
        }

        fn free_pages(&mut self, pages: BridgePages) {
            self.frees += 1;
            self.live_pages -= pages.pages;
            // SAFETY: reconstructs the exact boxed slice
            // leaked in `alloc_pages`, once.
            drop(unsafe {
                alloc::boxed::Box::from_raw(core::ptr::slice_from_raw_parts_mut(
                    pages.ptr.cast::<u64>(),
                    pages.pages * 512,
                ))
            });
        }
    }

    /// Fake enablement ops for residency fixtures: records
    /// enable/disable per CPU, never touches an MSR.
    #[derive(Debug, Default)]
    struct FakeOps {
        enables: Vec<(u32, u64)>,
        disables: Vec<u32>,
    }

    impl SvmCpuOps for FakeOps {
        type State = u64;

        fn enable(
            &mut self,
            cpu: u32,
            hsave_pa: u64,
        ) -> Result<u64, narf_arch::x86_64::svm::EnableError> {
            self.enables.push((cpu, hsave_pa));
            Ok(hsave_pa)
        }

        fn disable(&mut self, cpu: u32, _state: &mut u64) {
            self.disables.push(cpu);
        }
    }

    type FixtureBridge = SvmBridge<FixtureSource, FakeOps, BridgeHsaveAllocator<FixtureSource>>;

    fn fixture_bridge(gate: RunGate) -> FixtureBridge {
        fixture_bridge_with_mask(gate, 0)
    }

    fn fixture_bridge_with_mask(gate: RunGate, host_xsave_mask: u64) -> FixtureBridge {
        SvmBridge::new_with(
            FixtureSource::default(),
            FakeOps::default(),
            BridgeHsaveAllocator::new(FixtureSource::default()),
            gate,
            host_xsave_mask,
        )
    }

    /// Guest payload fixture, state half: a fresh vCPU's
    /// reset image syncs into the VMCB as the architectural
    /// reset state (not the old zeros), and the VMM's
    /// payload setup — flat long-mode sregs + entry regs,
    /// the shape a minimal VMM installs for the serial/HLT
    /// payload — replaces it wholesale with no reset
    /// residue. Fixture only: no VMRUN, no hardware claim;
    /// the live payload run still needs SVM silicon/
    /// nesting (see `svm_payload_skip_reason`).
    #[test]
    fn reset_image_then_payload_setup_syncs_to_vmcb() {
        let mut vcpu = Vcpu::new(0);
        let mut vmcb = Vmcb::zeroed();
        let mut guest = svm::GuestRegs::default();
        let mut cr8 = 0;
        regs_to_svm(&vcpu.regs, &mut vmcb, &mut guest);
        sregs_to_svm(&vcpu.sregs, &mut vmcb, &mut cr8);
        assert_eq!({ vmcb.save.rip }, 0xfff0);
        assert_eq!({ vmcb.save.rflags }, 0x2);
        assert_eq!({ vmcb.save.rsp }, 0);
        assert_eq!({ vmcb.save.cs.selector }, 0xf000);
        assert_eq!({ vmcb.save.cs.base }, 0xffff_0000);
        assert_eq!({ vmcb.save.cs.limit }, 0xffff);
        assert_eq!({ vmcb.save.cs.attrib }, 0x9b);
        assert_eq!({ vmcb.save.ds.attrib }, 0x93);
        assert_eq!({ vmcb.save.ss.attrib }, 0x93);
        assert_eq!({ vmcb.save.tr.attrib }, 0x8b);
        assert_eq!({ vmcb.save.ldtr.attrib }, 0x82);
        assert_eq!({ vmcb.save.gdtr.limit }, 0xffff);
        assert_eq!({ vmcb.save.idtr.limit }, 0xffff);
        assert_eq!({ vmcb.save.cr0 }, 0x6000_0010);
        assert_eq!({ vmcb.save.cr3 }, 0);
        assert_eq!({ vmcb.save.cr4 }, 0);
        // EFER reset zero; SVME is the host-owned forced bit.
        assert_eq!({ vmcb.save.efer }, svm::EFER_SVME);
        assert_eq!({ vmcb.save.cpl }, 0);
        // Sync-out round-trips the reset image, apic_base
        // preserved from the stored image.
        let back = sregs_from_svm(&vmcb, cr8, &vcpu.sregs);
        assert_eq!(back, vcpu.sregs);

        // VMM payload setup: entry at 0x4000, stack top
        // 0x1_0000, flat long-mode segments + paging CRs.
        vcpu.regs.words[16] = 0x4000; // rip
        vcpu.regs.words[R_RSP] = 0x1_0000;
        vcpu.regs.words[17] = 0x2;
        let mut sregs = Sregs::default();
        let seg = |image: &mut [u8; 312], off: usize, sel: u16, type_: u8, l: u8| {
            put_u32(image, off + 8, 0xffff_ffff);
            image[off + 12..off + 14].copy_from_slice(&sel.to_le_bytes());
            image[off + 14] = type_;
            image[off + 15] = 1; // present
            image[off + 17] = 1; // db
            image[off + 18] = 1; // s
            image[off + 19] = l;
            image[off + 20] = 1; // g
        };
        seg(&mut sregs.image, SREG_CS, 0x08, 0xb, 1);
        seg(&mut sregs.image, SREG_DS, 0x10, 0x3, 0);
        seg(&mut sregs.image, SREG_SS, 0x10, 0x3, 0);
        put_u64(&mut sregs.image, SREG_CR0, svm::GUEST_CR0_LONG_MODE);
        put_u64(&mut sregs.image, SREG_CR3, 0x1000);
        put_u64(&mut sregs.image, SREG_CR4, svm::GUEST_CR4_LONG_MODE);
        put_u64(&mut sregs.image, SREG_EFER, 0xd00);
        vcpu.sregs = sregs;
        regs_to_svm(&vcpu.regs, &mut vmcb, &mut guest);
        sregs_to_svm(&vcpu.sregs, &mut vmcb, &mut cr8);
        assert_eq!({ vmcb.save.rip }, 0x4000);
        assert_eq!({ vmcb.save.rsp }, 0x1_0000);
        // No reset residue: CS base/selector/limit are the
        // payload's flat segment, not F000/FFFF0000/FFFF.
        assert_eq!({ vmcb.save.cs.selector }, 0x08);
        assert_eq!({ vmcb.save.cs.base }, 0);
        assert_eq!({ vmcb.save.cs.limit }, 0xffff_ffff);
        assert_eq!({ vmcb.save.cs.attrib }, 0x0a9b);
        assert_eq!({ vmcb.save.cr0 }, svm::GUEST_CR0_LONG_MODE);
        assert_eq!({ vmcb.save.cr3 }, 0x1000);
        assert_eq!({ vmcb.save.efer }, 0xd00 | svm::EFER_SVME);
    }

    #[test]
    fn bridge_constructs_real_svm_backend_per_vcpu() {
        let caps = fixture_caps();
        let mut bridge = fixture_bridge(RunGate::CLOSED);
        bridge.create_vcpu(0, 0, Some(&caps), None).unwrap();
        bridge.create_vcpu(0, 1, Some(&caps), None).unwrap();
        assert_eq!(bridge.len(), 2);
        // Distinct nonzero ASIDs; duplicate creation refused.
        assert_eq!(bridge.asid(0, 0), Some(1));
        assert_eq!(bridge.asid(0, 1), Some(2));
        assert_eq!(
            bridge.create_vcpu(0, 0, Some(&caps), None),
            Err(Errno::Eexist)
        );
        // Constructed but not runnable while the run gate
        // is closed: checkout is ENOSYS and enables nothing.
        assert_eq!(
            bridge.checkout_run(0, 0, 0, &caps).unwrap_err(),
            Errno::Enosys
        );
        assert_eq!(bridge.svm_enabled_cpus(), 0);
        // Removal frees pages and the ASID for reuse.
        let live_before = bridge.source.live_pages;
        assert!(bridge.remove_vcpu(0, 0));
        assert!(!bridge.remove_vcpu(0, 0));
        assert!(bridge.source.live_pages < live_before);
        bridge.create_vcpu(1, 0, Some(&caps), None).unwrap();
        assert_eq!(bridge.asid(1, 0), Some(1), "ASID reused");
        assert_eq!(bridge.remove_vm(0), 1);
        assert_eq!(bridge.remove_vm(1), 1);
        assert!(bridge.is_empty());
        assert_eq!(bridge.source.live_pages, 0, "no leaked pages");
    }

    #[test]
    fn bridge_refuses_honestly_without_svm() {
        let mut bridge = fixture_bridge(RunGate::CLOSED);
        // Nothing probed / SVM absent: ENODEV, no entry.
        assert_eq!(bridge.create_vcpu(0, 0, None, None), Err(Errno::Enodev));
        let absent = SvmCaps::default();
        assert_eq!(
            bridge.create_vcpu(0, 0, Some(&absent), None),
            Err(Errno::Enodev)
        );
        // Firmware-disabled-and-locked SVM: EPERM (unlocked
        // SVMDIS is clearable and selects). NP absent: ENODEV.
        let disabled = SvmCaps {
            disabled: true,
            locked: true,
            ..fixture_caps()
        };
        assert_eq!(
            bridge.create_vcpu(0, 0, Some(&disabled), None),
            Err(Errno::Eperm)
        );
        let no_np = SvmCaps {
            np: false,
            ..fixture_caps()
        };
        assert_eq!(
            bridge.create_vcpu(0, 0, Some(&no_np), None),
            Err(Errno::Enodev)
        );
        // VMX-only host: ENOSYS here (VmxBridge's job), no entry.
        let vmx = VmxCaps {
            supported: true,
            vmxon_outside_smx: true,
            ept_supported: true,
            ..VmxCaps::default()
        };
        assert_eq!(
            bridge.create_vcpu(0, 0, None, Some(&vmx)),
            Err(Errno::Enosys)
        );
        assert!(bridge.is_empty());
        assert_eq!(bridge.source.live_pages, 0);
    }

    #[test]
    fn bridge_alloc_failure_rolls_back_pages_and_asid() {
        let caps = fixture_caps();
        // Fail the third block (IOPM): the first two blocks
        // must return to the source, no entry, ASID 1 free.
        let mut bridge = SvmBridge::new_with(
            FixtureSource {
                fail_on_call: Some(2),
                ..FixtureSource::default()
            },
            FakeOps::default(),
            BridgeHsaveAllocator::new(FixtureSource::default()),
            RunGate::CLOSED,
            0,
        );
        assert_eq!(
            bridge.create_vcpu(0, 0, Some(&caps), None),
            Err(Errno::Enomem)
        );
        assert!(bridge.is_empty());
        assert_eq!(bridge.source.live_pages, 0);
        assert_eq!(bridge.source.frees, 2);
        bridge.source.fail_on_call = None;
        bridge.create_vcpu(0, 0, Some(&caps), None).unwrap();
        assert_eq!(bridge.asid(0, 0), Some(1));
    }

    #[test]
    fn bridge_asid_exhaustion_is_enospc() {
        // n_asids = 2 leaves exactly one guest ASID.
        let caps = SvmCaps {
            n_asids: 2,
            ..fixture_caps()
        };
        let mut bridge = fixture_bridge(RunGate::CLOSED);
        bridge.create_vcpu(0, 0, Some(&caps), None).unwrap();
        assert_eq!(
            bridge.create_vcpu(0, 1, Some(&caps), None),
            Err(Errno::Enospc)
        );
        assert_eq!(bridge.len(), 1);
    }

    #[test]
    fn checkout_gate_closed_enables_and_allocates_nothing() {
        let caps = fixture_caps();
        let mut bridge = fixture_bridge(RunGate::CLOSED);
        bridge.create_vcpu(0, 0, Some(&caps), None).unwrap();
        // Gate closed is ENOSYS even for a constructed
        // vCPU, and for an unknown one too (no errno
        // probing of entry state).
        assert_eq!(
            bridge.checkout_run(0, 0, 2, &caps).unwrap_err(),
            Errno::Enosys
        );
        assert_eq!(
            bridge.checkout_run(9, 9, 2, &caps).unwrap_err(),
            Errno::Enosys
        );
        // Nothing enabled, no HSAVE record created.
        assert_eq!(bridge.svm_enabled_cpus(), 0);
        assert!(bridge.enablement.snapshot(2).is_none());
        // Pin authority alone does not open the gate:
        // XSAVE areas are still missing.
        bridge.set_run_gate(RunGate {
            pin_authority: true,
            xsave_areas: false,
        });
        assert_eq!(
            bridge.checkout_run(0, 0, 2, &caps).unwrap_err(),
            Errno::Enosys
        );
        assert_eq!(bridge.svm_enabled_cpus(), 0);
    }

    #[test]
    fn checkout_acquires_residency_checkin_releases_it() {
        let caps = fixture_caps();
        let mut bridge = fixture_bridge(RunGate::OPEN);
        bridge.create_vcpu(0, 0, Some(&caps), None).unwrap();
        bridge.create_vcpu(0, 1, Some(&caps), None).unwrap();

        // Unknown vCPU with the gate open: EINVAL, nothing
        // enabled.
        assert_eq!(
            bridge.checkout_run(0, 7, 2, &caps).unwrap_err(),
            Errno::Einval
        );
        assert_eq!(bridge.svm_enabled_cpus(), 0);

        // First checkout on CPU 2: HSAVE allocated, SVM
        // enabled once, first-entry TLB flush armed.
        let checked = bridge.checkout_run(0, 0, 2, &caps).unwrap();
        assert_eq!(checked.cpu(), 2);
        assert!(checked.tlb_flush_pending());
        let snap = bridge.enablement.snapshot(2).unwrap();
        assert!(snap.enabled && snap.users == 1 && snap.enables == 1);
        assert!(snap.hsave_pa.is_some());
        assert_eq!(bridge.svm_enabled_cpus(), 1);

        // Concurrent checkout of the same vCPU: EBUSY, and
        // the residency count is untouched.
        assert_eq!(
            bridge.checkout_run(0, 0, 2, &caps).unwrap_err(),
            Errno::Ebusy
        );
        assert_eq!(bridge.enablement.snapshot(2).unwrap().users, 1);

        // A second vCPU on the same CPU shares the
        // residency: refcount only, no second enable/HSAVE.
        let checked2 = bridge.checkout_run(0, 1, 2, &caps).unwrap();
        let snap = bridge.enablement.snapshot(2).unwrap();
        assert_eq!(snap.users, 2);
        assert_eq!(snap.enables, 1);

        // Checkin down: disable only at the last release,
        // HSAVE freed with it.
        bridge.checkin_run(checked).unwrap();
        assert!(bridge.enablement.snapshot(2).unwrap().enabled);
        bridge.checkin_run(checked2).unwrap();
        let snap = bridge.enablement.snapshot(2).unwrap();
        assert!(!snap.enabled && snap.users == 0);
        assert!(snap.hsave_pa.is_none());
        assert_eq!(snap.disables, 1);
        assert_eq!(bridge.svm_enabled_cpus(), 0);
    }

    #[test]
    fn checkout_migration_arms_tlb_flush_and_moves_residency() {
        let caps = fixture_caps();
        let mut bridge = fixture_bridge(RunGate::OPEN);
        bridge.create_vcpu(0, 0, Some(&caps), None).unwrap();

        let checked = bridge.checkout_run(0, 0, 2, &caps).unwrap();
        bridge.checkin_run(checked).unwrap();
        // Same CPU again: residency re-acquired there.
        let checked = bridge.checkout_run(0, 0, 2, &caps).unwrap();
        bridge.checkin_run(checked).unwrap();
        assert_eq!(bridge.enablement.snapshot(2).unwrap().enables, 2);

        // Different CPU: enablement moves (old CPU stays
        // disabled — per-run residency holds nothing across
        // runs), flush armed for the new CPU's ASID TLB.
        let checked = bridge.checkout_run(0, 0, 5, &caps).unwrap();
        assert!(checked.tlb_flush_pending());
        assert!(bridge.enablement.snapshot(5).unwrap().enabled);
        assert!(!bridge.enablement.snapshot(2).unwrap().enabled);
        bridge.checkin_run(checked).unwrap();
        assert_eq!(bridge.svm_enabled_cpus(), 0);
    }

    #[test]
    fn checkout_refused_residency_leaves_entry_runnable() {
        let caps = fixture_caps();
        let mut bridge = fixture_bridge(RunGate::OPEN);
        bridge.create_vcpu(0, 0, Some(&caps), None).unwrap();
        // SVME already owned by someone else: EPERM, no
        // allocation, backend still in the entry.
        let owned = SvmCaps {
            efer_svme: true,
            ..caps
        };
        assert_eq!(
            bridge.checkout_run(0, 0, 0, &owned).unwrap_err(),
            Errno::Eperm
        );
        assert_eq!(bridge.svm_enabled_cpus(), 0);
        let checked = bridge.checkout_run(0, 0, 0, &caps).unwrap();
        bridge.checkin_run(checked).unwrap();
    }

    #[test]
    fn remove_while_checked_out_defers_to_checkin() {
        let caps = fixture_caps();
        let mut bridge = fixture_bridge(RunGate::OPEN);
        bridge.create_vcpu(0, 0, Some(&caps), None).unwrap();
        let live_before = bridge.source.live_pages;
        let checked = bridge.checkout_run(0, 0, 1, &caps).unwrap();
        // Removal during the run: accepted, but pages and
        // ASID retire only at checkin.
        assert!(bridge.remove_vcpu(0, 0));
        assert_eq!(bridge.source.live_pages, live_before);
        assert_eq!(bridge.asid(0, 0), Some(1));
        bridge.checkin_run(checked).unwrap();
        assert!(bridge.is_empty());
        assert_eq!(bridge.source.live_pages, 0);
        assert_eq!(bridge.svm_enabled_cpus(), 0);
        // ASID freed for reuse after the deferred retire.
        bridge.create_vcpu(1, 0, Some(&caps), None).unwrap();
        assert_eq!(bridge.asid(1, 0), Some(1));
    }

    #[test]
    fn xsave_area_pages_requires_x87_sse_baseline() {
        // No XSAVE / missing baseline: no areas, gate flag
        // must stay false.
        assert_eq!(xsave_area_pages(0), None);
        assert_eq!(xsave_area_pages(0b01), None);
        assert_eq!(xsave_area_pages(0b10), None);
        // x87+SSE standard image is 576 bytes: one page.
        assert_eq!(xsave_area_pages(0b11), Some(1));
        assert_eq!(xsave_area_pages(0b111), Some(1));
    }

    #[test]
    fn effective_guest_xcr0_validation() {
        // Host mask: x87 + SSE + AVX. Values inside it pass,
        // x87 alone too; an absent entry is the reset value.
        let host = 0b111;
        assert_eq!(effective_guest_xcr0(Some(1), host), Some(1));
        assert_eq!(effective_guest_xcr0(None, host), Some(1));
        assert_eq!(effective_guest_xcr0(Some(0b10), host), None);
        assert_eq!(effective_guest_xcr0(Some(0b111), host), Some(0b111));
        // Outside the host mask: refused.
        assert_eq!(effective_guest_xcr0(Some(1 << 9), host), None);
        assert_eq!(effective_guest_xcr0(Some(0b111), 0b011), None);
        // AVX-512 group is all-or-none and needs AVX.
        let host512 = 0b11 | xsave::XSAVE_AVX | xsave::XSAVE_AVX512_GROUP;
        assert_eq!(effective_guest_xcr0(Some(host512), host512), Some(host512));
        assert_eq!(
            effective_guest_xcr0(Some(0b11 | xsave::XSAVE_AVX512_OPMASK), host512),
            None
        );
        assert_eq!(
            effective_guest_xcr0(Some(0b11 | xsave::XSAVE_AVX512_GROUP), host512),
            None
        );
    }

    #[test]
    fn bridge_constructs_xsave_areas_with_usable_mask() {
        let caps = fixture_caps();
        let gate = RunGate {
            pin_authority: false,
            xsave_areas: true,
        };
        let mut bridge = fixture_bridge_with_mask(gate, 0b11);
        bridge.create_vcpu(0, 0, Some(&caps), None).unwrap();
        assert!(bridge.vcpu_has_xsave_areas(0, 0));
        assert_eq!(bridge.host_xsave_mask(), 0b11);
        // Base blocks + host area + guest area, one page
        // each at the x87+SSE mask; removal frees all.
        let with_areas = bridge.source.live_pages;
        assert!(bridge.remove_vcpu(0, 0));
        assert_eq!(bridge.source.live_pages, 0, "no leaked pages");
        // Same construction without a usable mask: no
        // areas, exactly two fewer pages.
        let mut bridge = fixture_bridge_with_mask(RunGate::CLOSED, 0);
        bridge.create_vcpu(0, 0, Some(&caps), None).unwrap();
        assert!(!bridge.vcpu_has_xsave_areas(0, 0));
        assert_eq!(bridge.source.live_pages + 2, with_areas);
        assert!(bridge.remove_vcpu(0, 0));
        assert_eq!(bridge.source.live_pages, 0);
    }

    #[test]
    fn bridge_xsave_alloc_failure_rolls_back() {
        let caps = fixture_caps();
        // Fail the guest XSAVE area (call 6: five base
        // blocks, host area, guest area): everything before
        // it returns to the source, no entry, ASID free.
        let mut bridge = SvmBridge::new_with(
            FixtureSource {
                fail_on_call: Some(6),
                ..FixtureSource::default()
            },
            FakeOps::default(),
            BridgeHsaveAllocator::new(FixtureSource::default()),
            RunGate {
                pin_authority: false,
                xsave_areas: true,
            },
            0b11,
        );
        assert_eq!(
            bridge.create_vcpu(0, 0, Some(&caps), None),
            Err(Errno::Enomem)
        );
        assert!(bridge.is_empty());
        assert_eq!(bridge.source.live_pages, 0);
        assert_eq!(bridge.source.frees, 6);
        bridge.source.fail_on_call = None;
        bridge.create_vcpu(0, 0, Some(&caps), None).unwrap();
        assert_eq!(bridge.asid(0, 0), Some(1));
        assert!(bridge.vcpu_has_xsave_areas(0, 0));
    }

    #[test]
    fn xsave_sync_in_out_round_trip() {
        // Boxed host/guest areas; sync is a pure copy plus
        // header masking, no XSAVE instruction executes.
        let mut host = alloc::vec![0u8; 4096];
        let mut guest = alloc::vec![0u8; 4096];
        let areas = XsaveAreas {
            host: host.as_mut_ptr(),
            guest: guest.as_mut_ptr(),
            host_mask: 0b111,
        };
        let mut vcpu = Vcpu::new(0);
        vcpu.xsave.image[160] = 0x5a; // xmm0 low byte
        crate::abi::put_u64(&mut vcpu.xsave.image, 512, 0b1111);
        crate::abi::put_u32(&mut vcpu.xsave.image, 24, u32::MAX);
        // SAFETY: boxed 4096-byte areas above.
        let xcr0 = unsafe { sync_in_xsave(&vcpu, areas) }.unwrap();
        assert_eq!(xcr0, 1, "reset XCR0");
        assert_eq!(guest[160], 0x5a);
        // xstate_bv masked to the host mask in the guest
        // copy; the stored image is untouched.
        assert_eq!(get_u64(&guest, 512), 0b111);
        assert_eq!(vcpu.xsave.xstate_bv(), 0b1111);
        // So is MXCSR, to the bits the CPU has; one it has
        // enters as stored.
        assert_eq!(get_u32(&guest, 24), xsave::mxcsr_mask());
        assert_eq!(get_u32(&vcpu.xsave.image, 24), u32::MAX);
        crate::abi::put_u32(&mut vcpu.xsave.image, 24, 0x1f80);
        // SAFETY: as above.
        assert_eq!(unsafe { sync_in_xsave(&vcpu, areas) }, Ok(1));
        assert_eq!(get_u32(&guest, 24), 0x1f80);
        // Guest ran and XSETBV'd to AVX: sync-out lands
        // both the image and the live XCR0 in storage.
        guest[160] = 0xa5;
        crate::abi::put_u64(&mut guest, 512, 0b111);
        // SAFETY: as above.
        unsafe { sync_out_xsave(&mut vcpu, areas, 0b111) };
        assert_eq!(vcpu.xsave.image[160], 0xa5);
        assert_eq!(vcpu.xsave.xstate_bv(), 0b111);
        assert_eq!(vcpu.xcrs.xcr0(), Some(0b111));
        // Compacted-format image and out-of-mask XCR0 are
        // refused at sync-in, before entry.
        crate::abi::put_u64(&mut vcpu.xsave.image, 520, 1 << 63);
        // SAFETY: as above.
        assert_eq!(unsafe { sync_in_xsave(&vcpu, areas) }, Err(Errno::Einval));
        crate::abi::put_u64(&mut vcpu.xsave.image, 520, 0);
        vcpu.xcrs.set_xcr0(1 << 9);
        // SAFETY: as above.
        assert_eq!(unsafe { sync_in_xsave(&vcpu, areas) }, Err(Errno::Einval));
    }
}
