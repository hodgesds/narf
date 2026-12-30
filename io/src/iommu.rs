// SPDX-License-Identifier: GPL-2.0-or-later
// SPDX-FileCopyrightText: NARF contributors
// Linux kernel credits: see LICENSES.md.

//! IOMMU detection + identity-mapping backend.
//!
//! Stage-3 Wave-3b: probe the platform for an IOMMU (AMD-Vi via
//! IVRS or Intel VT-d via DMAR), read its capabilities so the
//! kernel knows what it's dealing with, and switch every
//! `IommuContext::map` from a stub counter into an identity
//! pass-through (`iova == phys`). This is the equivalent of
//! Linux's `iommu=pt` mode: every device sees the host-physical
//! address space, but the IOMMU is enabled, the device table is
//! programmed, and a future change can flip individual devices
//! into per-domain page tables without disrupting drivers.
//!
//! Per-domain translation ([`IommuMode::PerDomain`]): a registered
//! hardware backend ([`IommuHw`], via [`enable_per_domain`]) plus
//! NARF-owned 4-level page tables in the backend's format
//! ([`PageTableFormat`]: AMD-Vi v1 or VT-d second-stage, Linux
//! `generic_pt/fmt/{amdv1,vtdss}.h`) and a per-domain IOVA allocator
//! ([`crate::iova`], Linux `iova.c`). Unmap is strict, as Linux
//! `iommu.strict=1`: clear PTEs → backend IOTLB invalidation +
//! completion wait → free IOVA → caller frees frames. `init` selects
//! translated by default (Linux polarity, #4014): passthrough is the
//! opt-in (`iommu=pt` / `iommu.passthrough=1`); AMD-Vi and Intel VT-d
//! then bring up a hardware
//! DMA backend and enter `PerDomain`. Entering `PerDomain` first blocks
//! every requester ID nobody has attached ([`IommuHw::block_unattached`],
//! Linux's blocking domain): attach is what grants DMA, not what restricts
//! it. Daniel's most-secure call (#4014) flipped the polarity, and
//! DMA entry is fail-closed: a backend that fails to come up (or no
//! backend at all: no tables, no units, dead MMIO) leaves the
//! outcome in [`per_domain_opt_in`] and the mode
//! [`IommuMode::Blocked`] — bus mastering refused, DMA allocation
//! and mapping refused, stated loudly in the boot log. Identity
//! DMA exists only under the explicit `iommu=pt` /
//! `iommu.passthrough=1` / `iommu=off` opt-in, which is the
//! hardware bring-up escape (a root disk behind no working IOMMU
//! needs it, by name, on the command line). Interrupt remapping
//! (`crate::irq_remap`, x86_64) is separate and on by default: `init`
//! brings it up on VT-d or AMD-Vi whatever the DMA mode, unless
//! `intremap=off`.
//!
//! Specs:
//! - AMD I/O Virtualization Technology (IOMMU) Specification,
//!   rev 3.10 (Pub 48882): IVHD entry layout, MMIO register block
//!   at IVRS-reported `base`, control / status / device-table
//!   base / command queue base / event-log base registers.
//! - Intel Virtualization Technology for Directed I/O, rev 4.1:
//!   DMAR table (chap 8), DRHD register base layout (§10), root
//!   table format (§9.1).
//! - ACPI 6.5: §5.2.21.1 (DMAR), §5.2.31 (IVRS).

use core::fmt;
use core::sync::atomic::{AtomicBool, AtomicU64, AtomicU8, Ordering};

use narf_lib::sync::IrqSafeSpinLock;
use narf_lib::tcb_arena::TcbVec;

use crate::IoError;

/// Which IOMMU vendor — if any — the platform exposes.
#[derive(Copy, Clone, Debug, PartialEq, Eq)]
#[repr(u8)]
pub enum IommuVendor {
    /// No IOMMU detected (or detection hasn't run).
    None = 0,
    /// AMD I/O Virtualization Technology (AMD-Vi).
    AmdVi = 1,
    /// Intel Virtualization Technology for Directed I/O (VT-d).
    IntelVtd = 2,
    /// Arm SMMUv3 (stage-2 only; see `crate::smmuv3`).
    ArmSmmuV3 = 3,
}

/// Outcome of [`init`]. Stored alongside the active backend.
#[derive(Copy, Clone, Debug, PartialEq, Eq)]
pub enum IommuMode {
    /// No IOMMU present or `init` hasn't run. `map` returns the
    /// requested IOVA verbatim — drivers must drive their own
    /// identity-equivalence assumption.
    Disabled,
    /// IOMMU detected + initialised in pass-through (identity)
    /// mode. Every device sees host-physical addresses; the
    /// IOMMU is on the bus path but the device table maps every
    /// PCI BDF to the identity domain.
    Identity,
    /// Per-device translation through [`IommuDomain`] page tables,
    /// entered only by [`enable_per_domain`] with a hardware backend.
    /// DMA addresses are IOVAs from the device's domain; device-less
    /// [`map_phys`] / [`unmap_iova`] fail (`NotMapped`).
    PerDomain,
    /// Translated DMA was requested (the default) but no backend
    /// came up: no IOMMU tables/units, dead MMIO, bring-up failure,
    /// or DMA already handed out identity. Fail-closed: no device
    /// may DMA. Bus mastering is refused
    /// ([`bus_mastering_refused`]), DMA configuration, coherent
    /// allocation and mapping all fail `NotMapped`. The only exits
    /// are a probed backend flipping to [`IommuMode::PerDomain`]
    /// (virtio-iommu, via the single backend bring-up claim) or
    /// rebooting with the explicit `iommu=pt` opt-in.
    Blocked,
}

impl IommuMode {
    /// Whether identity (physical) DMA addresses may be handed out
    /// in this mode: the explicit passthrough opt-in
    /// ([`IommuMode::Identity`]) or the pre-`init` window
    /// ([`IommuMode::Disabled`], before any driver probes; an
    /// address handed out there is recorded and forces
    /// [`IommuMode::Blocked`] at `init` instead of a late flip).
    /// Every `mode() != PerDomain` identity fallback must use this
    /// predicate, never the bare inequality: `Blocked` is not
    /// identity.
    pub const fn identity_dma_allowed(self) -> bool {
        matches!(self, IommuMode::Disabled | IommuMode::Identity)
    }

    /// Whether DMA entry is refused outright in this mode.
    pub const fn dma_blocked(self) -> bool {
        matches!(self, IommuMode::Blocked)
    }
}

/// Capability snapshot from the active IOMMU's MMIO header.
/// Numeric fields are vendor-specific — interpret via `vendor`.
#[derive(Copy, Clone, Debug, Default)]
pub struct IommuCaps {
    pub vendor: u8,
    /// Raw capability dword (AMD: EFR low; Intel: CAP register low).
    pub raw_caps_lo: u32,
    /// Raw capability dword (AMD: EFR high; Intel: CAP high).
    pub raw_caps_hi: u32,
    /// Hardware-reported maximum IOVA bits (39 / 48 / 52 / 57). 0
    /// when unknown. Drivers shouldn't issue a mapping past this
    /// boundary.
    pub max_iova_bits: u8,
    /// `true` if the IOMMU exposes interrupt-remapping support
    /// (AMD-Vi: IVRS flag bit 1; Intel VT-d: DMAR flag bit 0 +
    /// CAP.IR bit). Diagnostic — the kernel doesn't program IR
    /// yet.
    pub interrupt_remap: bool,
}

#[derive(Debug)]
struct IommuState {
    vendor: AtomicU8,
    initialised: AtomicBool,
    mode: IrqSafeSpinLock<IommuMode>,
    caps: IrqSafeSpinLock<IommuCaps>,
    /// Number of physical IOMMU units the platform exposes
    /// (e.g. one per NUMA node on multi-socket Intel boxes).
    /// We only program the first one in this pass.
    units: AtomicU8,
    /// Primary IOMMU unit's MMIO base address (from the first
    /// IVRS/DMAR entry). 0 until [`init`] succeeds.
    primary_mmio_base: AtomicU64,
    /// Inherited-translation audit (#4268): units whose
    /// translation-enable state was read at init, units found
    /// translating under a previous kernel/firmware, and units
    /// whose diagnostic mapping failed (state unknown — never
    /// counted as clean).
    inherited_seen: AtomicU8,
    inherited_translating: AtomicU8,
    inherited_unreadable: AtomicU8,
    inherited_recorded: AtomicBool,
}

static STATE: IommuState = IommuState {
    vendor: AtomicU8::new(IommuVendor::None as u8),
    initialised: AtomicBool::new(false),
    mode: IrqSafeSpinLock::new(IommuMode::Disabled),
    caps: IrqSafeSpinLock::new(IommuCaps {
        vendor: 0,
        raw_caps_lo: 0,
        raw_caps_hi: 0,
        max_iova_bits: 0,
        interrupt_remap: false,
    }),
    units: AtomicU8::new(0),
    primary_mmio_base: AtomicU64::new(0),
    inherited_seen: AtomicU8::new(0),
    inherited_translating: AtomicU8::new(0),
    inherited_unreadable: AtomicU8::new(0),
    inherited_recorded: AtomicBool::new(false),
};

/// Why [`init`] gave up.
#[derive(Copy, Clone, Debug, PartialEq, Eq)]
pub enum IommuInitError {
    /// `init` was called twice. Idempotent re-init isn't supported
    /// because flipping the device-table mid-flight would race
    /// active DMA.
    AlreadyInitialised,
    /// Neither IVRS nor DMAR was parsed at boot, so we don't know
    /// where the IOMMU MMIO lives. Caller should `parse_dmar` /
    /// `parse_ivrs` first.
    NoTablesParsed,
    /// Tables parsed but enumerated zero IOMMUs.
    NoIommusFound,
    /// MMIO read returned an obviously-wrong value (all-zeros or
    /// all-ones), suggesting the BIOS lied about the base or the
    /// page isn't identity-mapped.
    DeadMmio,
}

/// Inherited IOMMU translation state at [`init`] (#4268): what
/// the previous kernel (Linux, across kexec) or firmware left
/// programmed, recorded as data instead of only a boot-log
/// line. Config/MMIO state survives kexec, so a unit left
/// translating walks tables pointing at the previous kernel's
/// memory; identity DMA issued under it is not verified
/// passthrough, and callers deciding whether to re-enable bus
/// mastering need the verdict, not a grep of the log.
#[derive(Copy, Clone, Debug, Default, PartialEq, Eq)]
pub struct InheritedTranslation {
    /// The audit ran (identity-mode init read the units).
    /// `false` before init, in per-domain mode (which
    /// reprograms the units), or with no IOMMU present.
    pub recorded: bool,
    /// Units whose translation-enable state was read.
    pub units_seen: u8,
    /// Units found with translation enabled by the previous
    /// owner (AMD-Vi `IommuEn`, VT-d `TES`).
    pub units_translating: u8,
    /// Units whose diagnostic mapping failed: state unknown.
    /// Unknown is never folded into clean.
    pub units_unreadable: u8,
}

/// What identity-mode DMA may honestly claim, given the
/// inherited state and the active mode.
#[derive(Copy, Clone, Debug, PartialEq, Eq)]
pub enum IdentityDmaHonesty {
    /// No IOMMU, or per-domain translation owns the units:
    /// identity claims are not in play.
    NotIdentity,
    /// Audit ran, every unit read clean: identity DMA is
    /// verified passthrough as far as translation state goes.
    VerifiedPassthrough,
    /// A previous owner left translation enabled: identity
    /// DMA may walk stale tables. Bus mastering re-enable
    /// under this verdict is the #4268 exposure; per-domain
    /// mode (reprogramming) or translated-by-default (#1286,
    /// Daniel's call) is the fix path, not silence.
    StaleTranslation,
    /// Audit did not run or a unit could not be read: the
    /// state is unknown and must be reported as such.
    Unknown,
}

impl InheritedTranslation {
    /// The honesty verdict for `mode` under this record.
    pub const fn honesty(&self, mode: IommuMode) -> IdentityDmaHonesty {
        match mode {
            IommuMode::Disabled | IommuMode::PerDomain | IommuMode::Blocked => {
                IdentityDmaHonesty::NotIdentity
            }
            IommuMode::Identity => {
                if !self.recorded || self.units_unreadable != 0 {
                    IdentityDmaHonesty::Unknown
                } else if self.units_translating != 0 {
                    IdentityDmaHonesty::StaleTranslation
                } else {
                    IdentityDmaHonesty::VerifiedPassthrough
                }
            }
        }
    }
}

fn record_inherited(translating: Option<bool>) {
    STATE.inherited_recorded.store(true, Ordering::Release);
    match translating {
        Some(true) => {
            STATE.inherited_seen.fetch_add(1, Ordering::Relaxed);
            STATE.inherited_translating.fetch_add(1, Ordering::Relaxed);
        }
        Some(false) => {
            STATE.inherited_seen.fetch_add(1, Ordering::Relaxed);
        }
        None => {
            STATE.inherited_unreadable.fetch_add(1, Ordering::Relaxed);
        }
    }
}

/// The inherited-translation record from [`init`].
pub fn inherited_translation() -> InheritedTranslation {
    InheritedTranslation {
        recorded: STATE.inherited_recorded.load(Ordering::Acquire),
        units_seen: STATE.inherited_seen.load(Ordering::Relaxed),
        units_translating: STATE.inherited_translating.load(Ordering::Relaxed),
        units_unreadable: STATE.inherited_unreadable.load(Ordering::Relaxed),
    }
}

/// [`IdentityDmaHonesty`] for the active mode and record.
pub fn identity_dma_honesty() -> IdentityDmaHonesty {
    inherited_translation().honesty(mode())
}

impl InheritedTranslation {
    /// Whether bus mastering must be refused under `mode`
    /// (#4268): identity mode over a unit the previous owner
    /// left translating, or one whose state could not be read,
    /// means a re-enabled bus master DMAs through tables this
    /// kernel does not own. Fail closed until per-domain mode
    /// reprograms the units. A record that never ran (no
    /// audit on this path, e.g. SMMUv3 identity) is not a
    /// refusal: it is the pre-existing `Unknown` honesty
    /// verdict, not evidence of stale tables.
    pub const fn mastering_refused(&self, mode: IommuMode) -> bool {
        // Blocked is fail-closed entry: no mastering at all,
        // whatever the inherited record says. The single backend
        // bring-up claim (virtio-iommu probing itself) is layered
        // on top in `bus_mastering_refused`, not here, so this
        // verdict stays a pure function of mode + record.
        matches!(mode, IommuMode::Blocked)
            || (matches!(mode, IommuMode::Identity)
                && self.recorded
                && (self.units_translating != 0 || self.units_unreadable != 0))
    }
}

/// Whether the bus must refuse a bus-master grant right now
/// (#4268). The consumer of [`identity_dma_honesty`]'s record:
/// `narf_bus::pci` gates every `BUS_MASTER` enable on this.
pub fn bus_mastering_refused() -> bool {
    pre_init_blocked() || inherited_translation().mastering_refused(mode())
}

/// [`bus_mastering_refused`] for one endpoint: the backend
/// bring-up claimant (and only it) may master while its claim is
/// held. `endpoint` is the PCI requester the grant is for (bridge
/// forwarding grants pass the endpoint behind the bridge).
pub fn bus_mastering_refused_for(endpoint: Option<Bdf>) -> bool {
    if endpoint.is_some() && endpoint == backend_bringup_claimant() {
        return false;
    }
    bus_mastering_refused()
}

/// DMA entry before [`init`] has run, under the default
/// (translated) policy: refused. Drivers probe after `init`, so
/// nothing legitimate needs a DMA address or bus mastering
/// before it; an early grant would be identity DMA the policy
/// never approved. Under the `iommu=pt` opt-in this is `false`.
pub fn pre_init_blocked() -> bool {
    !INIT_DONE.load(Ordering::Acquire) && per_domain_requested_in(narf_boot::cmdline())
}

static INIT_DONE: AtomicBool = AtomicBool::new(false);

/// Log the first DMA-entry refusal under fail-closed policy, so
/// a boot that stops at a missing root disk / NIC names why
/// instead of only listing unbound devices.
pub fn log_dma_refusal_once(what: &str) {
    use core::fmt::Write;
    if REFUSAL_LOGGED
        .compare_exchange(false, true, Ordering::AcqRel, Ordering::Acquire)
        .is_ok()
    {
        let _ = writeln!(
            narf_console::Writer,
            "[iommu] DMA entry refused ({what}): fail-closed, no IOMMU backend; \
             reboot with iommu=pt to opt into identity DMA"
        );
    }
}

static REFUSAL_LOGGED: AtomicBool = AtomicBool::new(false);

/// Whether DMA entry is fail-closed right now
/// ([`IommuMode::Blocked`] without the backend bring-up claim).
/// The central predicate for DMA configuration / allocation /
/// mapping gates outside this module.
pub fn dma_blocked() -> bool {
    pre_init_blocked() || mode().dma_blocked()
}

/// [`dma_blocked`] for one requester: the backend bring-up
/// claimant is exempt, every other requester is not.
pub fn dma_blocked_for(bdf: Bdf) -> bool {
    dma_blocked() && backend_bringup_claimant() != Some(bdf)
}

// ── Backend bring-up claim (virtio-iommu chicken-and-egg) ────────
//
// A virtio-iommu endpoint is not behind itself: its own queues DMA
// untranslated, and it is discovered by probing, after `init` has
// already failed closed for want of a silicon backend. Without a
// claim it could never probe, so `Blocked` would also block the
// one device that can lift it. The claim is single-use per boot,
// only claimable in `Blocked`, and only lifts the software gates
// (bus mastering, DMA configuration, coherent allocation) while
// held; the claimant must flip to `PerDomain` via
// `enable_per_domain_if_requested` and release, or park its
// function and release. It is a kernel-internal API: no module
// KABI exposes it, and a second claim is refused, so it cannot
// become a general identity-DMA escape.
static BACKEND_BRINGUP_CLAIMED: AtomicBool = AtomicBool::new(false);
/// Claimant requester while the window is held (`u32::MAX` = none).
static BACKEND_BRINGUP_CLAIMANT: core::sync::atomic::AtomicU32 =
    core::sync::atomic::AtomicU32::new(u32::MAX);

/// Claim the single backend bring-up window for requester `bdf`.
/// `true` only in [`IommuMode::Blocked`] and only for the first
/// claimant. The exemption is scoped to `bdf`: every other
/// requester stays refused while the window is held.
pub fn claim_backend_bringup(bdf: Bdf) -> bool {
    if mode() != IommuMode::Blocked {
        return false;
    }
    if BACKEND_BRINGUP_CLAIMED
        .compare_exchange(false, true, Ordering::AcqRel, Ordering::Acquire)
        .is_err()
    {
        return false;
    }
    BACKEND_BRINGUP_CLAIMANT.store(u32::from(bdf.raw()), Ordering::Release);
    true
}

/// Release the backend bring-up window (after the flip attempt,
/// success or failure). The claim stays spent.
pub fn release_backend_bringup() {
    BACKEND_BRINGUP_CLAIMANT.store(u32::MAX, Ordering::Release);
}

/// The requester holding the backend bring-up window, if any.
pub fn backend_bringup_claimant() -> Option<Bdf> {
    match BACKEND_BRINGUP_CLAIMANT.load(Ordering::Acquire) {
        u32::MAX => None,
        raw => Some(Bdf(raw as u16)),
    }
}

/// Whether the backend bring-up window is currently held.
pub fn backend_bringup_active() -> bool {
    backend_bringup_claimant().is_some()
}

/// Tear down IOMMU translation + interrupt remapping for a
/// kexec execute (#4274): the next kernel must not inherit
/// units walking this kernel's tables, and no device may DMA
/// through a stale translation while purgatory copies. The
/// caller parks bus mastering first; this disables every unit
/// the ACPI tables named (not only the primary), readback-
/// verified, and reports how many units were disabled. A unit
/// that cannot be mapped or does not report disabled is an
/// error — execute aborts before AP parking, never jumps over
/// a live translation. Mode is recorded `Disabled` so no
/// later code in this kernel claims translation it tore down.
pub fn teardown_for_kexec() -> Result<usize, IommuInitError> {
    let mut disabled = 0usize;
    match vendor() {
        IommuVendor::None => {}
        IommuVendor::ArmSmmuV3 => {
            // aarch64 kexec execute is not wired; refuse rather
            // than claim a teardown this path did not perform.
            return Err(IommuInitError::NoIommusFound);
        }
        IommuVendor::AmdVi => {
            use crate::amd_vi::{
                AmdViRegs, MmioRegs, CONTROL_CMDBUF_EN, CONTROL_EVT_LOG_EN, CONTROL_IOMMU_EN,
                CONTROL_PPRLOG_EN, MMIO_CONTROL,
            };
            let mut units = [narf_acpi::IvrsIommu::default(); narf_acpi::MAX_IVRS_IOMMUS];
            let count = narf_acpi::copy_ivrs_iommus(&mut units);
            for unit in &units[..count] {
                // SAFETY: IVRS-reported AMD-Vi register window;
                // the execute path owns the machine (devices
                // parked, APs about to park).
                let regs = unsafe { MmioRegs::map(unit.base) }.ok_or(IommuInitError::DeadMmio)?;
                let control = regs.read64(MMIO_CONTROL);
                let clear = (1u64 << CONTROL_IOMMU_EN)
                    | (1u64 << CONTROL_CMDBUF_EN)
                    | (1u64 << CONTROL_EVT_LOG_EN)
                    | (1u64 << CONTROL_PPRLOG_EN);
                if control & clear != 0 {
                    regs.write64(MMIO_CONTROL, control & !clear);
                    if regs.read64(MMIO_CONTROL) & (1u64 << CONTROL_IOMMU_EN) != 0 {
                        return Err(IommuInitError::DeadMmio);
                    }
                    disabled += 1;
                }
            }
        }
        IommuVendor::IntelVtd => {
            #[cfg(target_arch = "x86_64")]
            {
                use crate::irq_remap::vtd::{
                    MmioRegs, VtdRegs, DMAR_GCMD_REG, DMAR_GSTS_REG, DMA_GSTS_IRES, DMA_GSTS_QIES,
                    DMA_GSTS_TES,
                };
                let mut units = [narf_acpi::DmarDrhd::default(); narf_acpi::MAX_DMAR_DRHDS];
                let count = narf_acpi::copy_dmar_drhds(&mut units);
                for unit in &units[..count] {
                    // SAFETY: DMAR-reported VT-d register window;
                    // execute-path ownership as above.
                    let regs = unsafe { MmioRegs::map(unit.register_base, 4096) }
                        .ok_or(IommuInitError::DeadMmio)?;
                    let live = DMA_GSTS_TES | DMA_GSTS_IRES | DMA_GSTS_QIES;
                    if regs.read32(DMAR_GSTS_REG) & live != 0 {
                        // GCMD with TE/IRE/QIE/CFI all clear:
                        // translation, interrupt remapping and
                        // queued invalidation stop together.
                        regs.write32(DMAR_GCMD_REG, 0);
                        let mut spins = 0u32;
                        while regs.read32(DMAR_GSTS_REG) & live != 0 {
                            spins += 1;
                            if spins > 1_000_000 {
                                return Err(IommuInitError::DeadMmio);
                            }
                            core::hint::spin_loop();
                        }
                        disabled += 1;
                    }
                }
            }
            #[cfg(not(target_arch = "x86_64"))]
            return Err(IommuInitError::NoIommusFound);
        }
    }
    // Fail-closed if execute aborts after teardown and this kernel
    // keeps running: translation is gone, so identity DMA must not
    // silently resume under the translated-by-default policy.
    *STATE.mode.lock() = if per_domain_requested_in(narf_boot::cmdline()) {
        IommuMode::Blocked
    } else {
        IommuMode::Disabled
    };
    Ok(disabled)
}

/// Enter [`IommuMode::Blocked`]: translated DMA was requested but
/// no backend is up. Records `outcome`, logs loudly (this is the
/// line that tells the operator their root disk / NIC / GPU will
/// not probe and names the escape), and returns the mode. The
/// hardware may still hold passthrough entries (interrupt
/// remapping enables AMD-Vi units that way); the entry gate is
/// software — bus mastering, DMA configuration, allocation and
/// mapping all refuse — until a probed backend flips the mode.
fn fail_closed(outcome: PerDomainOptIn, reason: &str) -> IommuMode {
    use core::fmt::Write;
    *STATE.mode.lock() = IommuMode::Blocked;
    *OPT_IN.lock() = outcome;
    let _ = writeln!(
        narf_console::Writer,
        "[iommu] DMA FAIL-CLOSED: {reason} (opt-in {outcome:?}); \
         no device may DMA. Reboot with iommu=pt to opt into \
         identity DMA for bring-up / a root disk behind no IOMMU."
    );
    if narf_boot::cmdline()
        .split_whitespace()
        .any(|t| t.starts_with("root="))
    {
        let _ = writeln!(
            narf_console::Writer,
            "[iommu] DMA FAIL-CLOSED: root= is set but the root disk cannot DMA \
             without a backend; boot will stop before root mount unless \
             iommu=pt is added or the IOMMU is fixed"
        );
    }
    hardware_block_attempt();
    IommuMode::Blocked
}

/// Best-effort hardware blocking behind the software gate: where
/// a backend object exists (or can still be brought up), program
/// blocking entries for every requester so even a device firmware
/// left mastering faults instead of reaching RAM. Failure is
/// logged, never silent; the software gates refuse entry either
/// way. Interrupt remapping already enabled on AMD-Vi/VT-d is
/// preserved (blocking DTEs keep interrupt fields; VT-d root
/// tables do not touch the IR table).
fn hardware_block_attempt() {
    use core::fmt::Write;
    let result: Result<&str, &str> = match vendor() {
        IommuVendor::AmdVi => match crate::amd_vi::boot_enable() {
            Ok(hw) => match hw.block_unattached() {
                Ok(()) => Ok("AMD-Vi DTEs blocked"),
                Err(_) => Err("AMD-Vi block_unattached failed"),
            },
            Err(_) => Err("AMD-Vi backend unavailable to block DTEs"),
        },
        IommuVendor::IntelVtd => {
            #[cfg(target_arch = "x86_64")]
            {
                crate::irq_remap::vtd::dma::block_all()
                    .map(|()| "VT-d contexts blocked (absent entries, TE on)")
                    .map_err(|_| "VT-d blocking root programming failed")
            }
            #[cfg(not(target_arch = "x86_64"))]
            Err("VT-d on non-x86_64")
        }
        IommuVendor::ArmSmmuV3 => {
            #[cfg(target_arch = "aarch64")]
            {
                crate::smmuv3::block_all()
                    .map(|()| "SMMUv3 streams aborted")
                    .map_err(|_| "SMMUv3 abort programming failed")
            }
            #[cfg(not(target_arch = "aarch64"))]
            Err("SMMUv3 on non-aarch64")
        }
        IommuVendor::None => {
            #[cfg(target_arch = "aarch64")]
            {
                if crate::smmuv3::has_units() {
                    crate::smmuv3::block_all()
                        .map(|()| "SMMUv3 streams aborted")
                        .map_err(|_| "SMMUv3 abort programming failed")
                } else {
                    Ok("no IOMMU hardware present to block")
                }
            }
            #[cfg(not(target_arch = "aarch64"))]
            Ok("no IOMMU hardware present to block")
        }
    };
    match result {
        Ok(what) => {
            let _ = writeln!(narf_console::Writer, "[iommu] hardware blocking: {what}");
        }
        Err(what) => {
            let _ = writeln!(
                narf_console::Writer,
                "[iommu] hardware blocking unavailable: {what}; \
                 software entry gates still refuse all DMA"
            );
        }
    }
}

/// Probe the platform for an IOMMU. Reads ACPI tables (which
/// must already be parsed via `narf_acpi::parse_dmar` /
/// `parse_ivrs`) and inspects the first reported unit.
///
/// Translated by default (#4014), fail-closed on entry: a
/// supported platform whose devices have not yet been handed any
/// DMA address starts the corresponding [`IommuHw`] backend and
/// enters [`IommuMode::PerDomain`]; every other outcome under the
/// default policy — no tables, no units, dead MMIO, no backend,
/// bring-up failure, DMA already handed out — enters
/// [`IommuMode::Blocked`] and returns `Ok(Blocked)`, never
/// identity. [`per_domain_opt_in`] reports the outcome.
/// Passthrough is the explicit opt-in: `iommu=pt`, `iommu=off`,
/// or `iommu.passthrough=1` keeps DMA in identity mode (or
/// `Disabled` with no IOMMU present), and only then do the
/// no-tables / no-units / dead-MMIO paths return `Err`. On x86_64
/// interrupt remapping comes up either way
/// (`crate::irq_remap::enable`), which on AMD-Vi enables the
/// units with every DTE passing DMA through; in `Blocked` the
/// software entry gates are what refuse DMA.
///
/// Idempotent only in the passthrough failure case: a successful
/// or fail-closed init records the outcome and rejects
/// subsequent calls.
pub fn init() -> Result<IommuMode, IommuInitError> {
    if STATE
        .initialised
        .compare_exchange(false, true, Ordering::AcqRel, Ordering::Acquire)
        .is_err()
    {
        return Err(IommuInitError::AlreadyInitialised);
    }
    let bail = |e: IommuInitError| -> IommuInitError {
        STATE.initialised.store(false, Ordering::Release);
        e
    };

    INIT_DONE.store(true, Ordering::Release);
    let per_domain = per_domain_requested_in(narf_boot::cmdline());

    // Detection priority: AMD IVRS first (Zen2 boxes always use
    // AMD-Vi; we never see VT-d on those), then Intel DMAR. A
    // platform that exposes neither is `Blocked` under the
    // default policy; only the `iommu=pt` opt-in keeps the
    // pre-IOMMU identity-equivalence behaviour.
    let amd_present = narf_acpi::is_ivrs_known() && {
        let mut buf = [narf_acpi::IvrsIommu::default(); narf_acpi::MAX_IVRS_IOMMUS];
        narf_acpi::copy_ivrs_iommus(&mut buf) > 0
    };
    let intel_present = narf_acpi::is_dmar_known() && {
        let mut buf = [narf_acpi::DmarDrhd::default(); narf_acpi::MAX_DMAR_DRHDS];
        narf_acpi::copy_dmar_drhds(&mut buf) > 0
    };

    if !amd_present && !intel_present {
        // aarch64 has no IVRS/DMAR: discovery is Devicetree
        // (`arm,smmu-v3` node + PCI `iommu-map`), which lives in
        // `narf_bus` (the FDT owner) and registers the unit + SID map
        // here through `crate::smmuv3::register_dt_unit`, or ACPI
        // IORT (SMMUv3 node + ID mappings, parsed into `narf_acpi`
        // by the boot path before this runs), registered here
        // through `crate::smmuv3::register_iort_from_acpi`. Without
        // a registered unit there is no backend and DMA stays
        // identity — stated, not silent: `per_domain_opt_in`
        // reports NoBackend when translation was requested.
        #[cfg(target_arch = "aarch64")]
        {
            if crate::smmuv3::dt_unit().is_none() {
                let _ = crate::smmuv3::register_iort_from_acpi();
            }
            if let Some(unit) = crate::smmuv3::dt_unit() {
                return init_smmuv3(unit, bail);
            }
        }
        if per_domain {
            return Ok(fail_closed(
                PerDomainOptIn::NoBackend,
                "no IOMMU backend (no IVRS/DMAR units, no SMMUv3 unit)",
            ));
        }
        if !narf_acpi::is_ivrs_known() && !narf_acpi::is_dmar_known() {
            return Err(bail(IommuInitError::NoTablesParsed));
        }
        return Err(bail(IommuInitError::NoIommusFound));
    }

    let (vendor, mmio_base, n_units, ir_supported) = if amd_present {
        let mut buf = [narf_acpi::IvrsIommu::default(); narf_acpi::MAX_IVRS_IOMMUS];
        let n = narf_acpi::copy_ivrs_iommus(&mut buf);
        (IommuVendor::AmdVi, buf[0].base, n as u8, false)
    } else {
        let mut buf = [narf_acpi::DmarDrhd::default(); narf_acpi::MAX_DMAR_DRHDS];
        let n = narf_acpi::copy_dmar_drhds(&mut buf);
        (
            IommuVendor::IntelVtd,
            buf[0].register_base,
            n as u8,
            narf_acpi::dmar_intr_remap_supported(),
        )
    };

    let caps = match vendor {
        // SAFETY: `mmio_base` is `buf[0].base` copied from the IVRS
        // table parsed by `narf_acpi`, and this arm only runs when
        // `amd_present` selected the AMD-Vi vendor, so the base
        // belongs to an AMD-Vi unit. IOMMU MMIO is identity-mapped
        // (HPET-style); `read_amd_caps` validates the read and
        // returns `None` if the BIOS-reported base is dead (0/!0).
        // SAFETY: Valid memory or trusted environment
        IommuVendor::AmdVi => unsafe { read_amd_caps(mmio_base) },
        // SAFETY: `mmio_base` is `buf[0].register_base` copied from
        // the DMAR table parsed by `narf_acpi`, reached only on the
        // Intel branch where `amd_present` was false and DMAR DRHDs
        // were found, so the base belongs to a VT-d unit.
        IommuVendor::IntelVtd => unsafe { read_vtd_caps(mmio_base) },
        // SMMUv3 takes the init_smmuv3 path above, never this one.
        IommuVendor::None | IommuVendor::ArmSmmuV3 => unreachable!(),
    };
    let caps = match caps {
        Some(c) => c,
        None => {
            if per_domain {
                STATE.vendor.store(vendor as u8, Ordering::Release);
                STATE.units.store(n_units, Ordering::Release);
                STATE.primary_mmio_base.store(mmio_base, Ordering::Release);
                return Ok(fail_closed(
                    PerDomainOptIn::NoBackend,
                    "IOMMU MMIO dead (capability read all-zeros/all-ones)",
                ));
            }
            return Err(bail(IommuInitError::DeadMmio));
        }
    };

    let mut effective_caps = caps;
    if ir_supported {
        effective_caps.interrupt_remap = true;
    }

    *STATE.caps.lock() = effective_caps;
    STATE.vendor.store(vendor as u8, Ordering::Release);
    STATE.units.store(n_units, Ordering::Release);
    STATE.primary_mmio_base.store(mmio_base, Ordering::Release);
    *STATE.mode.lock() = IommuMode::Identity;

    if !per_domain {
        // Identity is the software address contract; this branch does not
        // program the units. Record firmware's actual translation state so
        // a DMA failure cannot mistake detection for verified passthrough.
        if vendor == IommuVendor::AmdVi {
            use crate::amd_vi::{
                AmdViRegs, MmioRegs, CONTROL_IOMMU_EN, CONTROL_PASSPW_EN, MMIO_CONTROL,
                MMIO_DEV_TABLE,
            };
            use core::fmt::Write;
            let mut units = [narf_acpi::IvrsIommu::default(); narf_acpi::MAX_IVRS_IOMMUS];
            let count = narf_acpi::copy_ivrs_iommus(&mut units);
            for (index, unit) in units[..count].iter().enumerate() {
                // IVRS reports device MMIO, which need not be covered by the
                // RAM direct map. Use the backend's checked Device mapping;
                // a failed diagnostic map must not prevent normal boot.
                // SAFETY: this is an IVRS-reported AMD-Vi register window;
                // the boot path owns it and these accesses perform no writes.
                let Some(regs) = (unsafe { MmioRegs::map(unit.base) }) else {
                    record_inherited(None);
                    let _ = writeln!(narf_console::Writer,
                        "[iommu] AMD-Vi inherited unit{index} base={:#x}: diagnostic mapping unavailable (hardware unchanged)",
                        unit.base);
                    continue;
                };
                let control = regs.read64(MMIO_CONTROL);
                let table = regs.read64(MMIO_DEV_TABLE);
                let iommu_en = control & (1u64 << CONTROL_IOMMU_EN) != 0;
                let pass_pw = control & (1u64 << CONTROL_PASSPW_EN) != 0;
                let _ = writeln!(narf_console::Writer,
                    "[iommu] AMD-Vi inherited unit{index} base={:#x} control={control:#x} dev_table={table:#x} iommu_en={iommu_en} pass_pw={pass_pw}",
                    unit.base);
                // Parity with the VT-d TES warning below (#4158):
                // a unit the previous kernel left translating
                // walks its device table, so identity DMA is
                // not verified passthrough until per-domain
                // mode reprograms it. PassPw alone still
                // forwards password-protected requests past
                // translation, which is likewise inherited
                // policy, not this kernel's choice.
                record_inherited(Some(iommu_en));
                if iommu_en {
                    let _ = writeln!(narf_console::Writer,
                        "[iommu] WARNING: AMD-Vi unit{index} translation left enabled by previous kernel/firmware; identity DMA is not verified passthrough until per-domain mode reprograms it");
                }
            }
        }
    }
    #[cfg(target_arch = "x86_64")]
    if !per_domain && vendor == IommuVendor::IntelVtd {
        // Mirror of the AMD-Vi inherited diagnostic above, for the
        // kexec case (#4268): config/MMIO state survives the
        // previous kernel, so record whether VT-d translation /
        // queued invalidation / interrupt remapping were left
        // enabled before interrupt remapping reprograms its half.
        // A stale TES means DMA from a re-enabled bus-mastering
        // device would walk the previous kernel's tables; naming
        // it in the log is the audit evidence, and per-domain
        // mode (which reprograms the units) is the fix path.
        use crate::irq_remap::vtd::{
            MmioRegs, VtdRegs, DMAR_GSTS_REG, DMAR_RTADDR_REG, DMA_GSTS_IRES, DMA_GSTS_QIES,
            DMA_GSTS_TES,
        };
        use core::fmt::Write;
        let mut units = [narf_acpi::DmarDrhd::default(); narf_acpi::MAX_DMAR_DRHDS];
        let count = narf_acpi::copy_dmar_drhds(&mut units);
        for (index, unit) in units[..count].iter().enumerate() {
            // SAFETY: DMAR-reported VT-d register window; read-only.
            let Some(regs) = (unsafe { MmioRegs::map(unit.register_base, 4096) }) else {
                record_inherited(None);
                let _ = writeln!(narf_console::Writer,
                    "[iommu] VT-d inherited unit{index} base={:#x}: diagnostic mapping unavailable (hardware unchanged)",
                    unit.register_base);
                continue;
            };
            let gsts = regs.read32(DMAR_GSTS_REG);
            let rtaddr = regs.read64(DMAR_RTADDR_REG);
            let _ = writeln!(narf_console::Writer,
                "[iommu] VT-d inherited unit{index} base={:#x} gsts={gsts:#x} rtaddr={rtaddr:#x} tes={} qies={} ires={}",
                unit.register_base,
                gsts & DMA_GSTS_TES != 0,
                gsts & DMA_GSTS_QIES != 0,
                gsts & DMA_GSTS_IRES != 0);
            record_inherited(Some(gsts & DMA_GSTS_TES != 0));
            if gsts & DMA_GSTS_TES != 0 {
                let _ = writeln!(narf_console::Writer,
                    "[iommu] WARNING: VT-d unit{index} translation left enabled by previous kernel/firmware; identity DMA is not verified passthrough until per-domain mode reprograms it");
            }
        }
    }
    // Interrupt remapping comes up whatever the DMA mode (Linux
    // `irq_remapping_enable`, from `enable_IR_x2apic`, before any driver
    // probes). On AMD-Vi that enables the units, every DTE passing DMA
    // through untranslated until per-domain mode attaches a device.
    #[cfg(target_arch = "x86_64")]
    crate::irq_remap::enable(vendor == IommuVendor::AmdVi);
    if !per_domain {
        *OPT_IN.lock() = PerDomainOptIn::NotRequested;
        return Ok(IommuMode::Identity);
    }
    let outcome = if IDENTITY_DMA_ISSUED.load(Ordering::Acquire) {
        // A device already holds a physical DMA address; attaching it
        // later would make that address fault. Linux decides the default
        // domain type before any driver probes.
        PerDomainOptIn::DmaAlreadyHandedOut
    } else {
        let hw: Result<&'static dyn IommuHw, PerDomainOptIn> = match vendor {
            IommuVendor::AmdVi => crate::amd_vi::boot_enable()
                .map(|hw| hw as &dyn IommuHw)
                .map_err(PerDomainOptIn::Failed),
            #[cfg(target_arch = "x86_64")]
            IommuVendor::IntelVtd => {
                crate::irq_remap::vtd::dma::enable().map_err(PerDomainOptIn::VtdFailed)
            }
            _ => Err(PerDomainOptIn::NoBackend),
        };
        match hw {
            Ok(hw) => match enable_per_domain(hw) {
                Ok(()) => PerDomainOptIn::Enabled,
                Err(IoError::DomainMismatch) => PerDomainOptIn::AlreadyPerDomain,
                Err(e) => PerDomainOptIn::BlockingFailed(e),
            },
            Err(outcome) => outcome,
        }
    };
    if matches!(
        outcome,
        PerDomainOptIn::Enabled | PerDomainOptIn::AlreadyPerDomain
    ) {
        *OPT_IN.lock() = outcome;
        Ok(mode())
    } else {
        Ok(fail_closed(outcome, "IOMMU backend bring-up failed"))
    }
}

/// aarch64 SMMUv3 arm of [`init`]: identity only under the
/// passthrough opt-in; otherwise the DT-registered unit is
/// brought up as the [`IommuHw`] backend and bring-up failure is
/// fail-closed ([`IommuMode::Blocked`]).
#[cfg(target_arch = "aarch64")]
fn init_smmuv3(
    unit: crate::smmuv3::DtUnit,
    bail: impl Fn(IommuInitError) -> IommuInitError,
) -> Result<IommuMode, IommuInitError> {
    let _ = bail;
    *STATE.caps.lock() = IommuCaps {
        vendor: IommuVendor::ArmSmmuV3 as u8,
        raw_caps_lo: 0,
        raw_caps_hi: 0,
        max_iova_bits: PT_IOVA_BITS,
        interrupt_remap: false,
    };
    STATE
        .vendor
        .store(IommuVendor::ArmSmmuV3 as u8, Ordering::Release);
    STATE.units.store(1, Ordering::Release);
    STATE
        .primary_mmio_base
        .store(unit.reg_base, Ordering::Release);
    *STATE.mode.lock() = IommuMode::Identity;
    if !per_domain_requested_in(narf_boot::cmdline()) {
        *OPT_IN.lock() = PerDomainOptIn::NotRequested;
        return Ok(IommuMode::Identity);
    }
    let outcome = if IDENTITY_DMA_ISSUED.load(Ordering::Acquire) {
        PerDomainOptIn::DmaAlreadyHandedOut
    } else {
        match crate::smmuv3::boot_enable() {
            Ok(hw) => match enable_per_domain(hw) {
                Ok(()) => PerDomainOptIn::Enabled,
                Err(IoError::DomainMismatch) => PerDomainOptIn::AlreadyPerDomain,
                Err(e) => PerDomainOptIn::BlockingFailed(e),
            },
            Err(_) => PerDomainOptIn::NoBackend,
        }
    };
    if matches!(
        outcome,
        PerDomainOptIn::Enabled | PerDomainOptIn::AlreadyPerDomain
    ) {
        *OPT_IN.lock() = outcome;
        Ok(mode())
    } else {
        Ok(fail_closed(outcome, "SMMUv3 backend bring-up failed"))
    }
}

/// Boot switch for per-domain translation: Linux
/// `iommu.passthrough=0` (default DMA domains instead of identity).
/// Absent ⇒ translated (#4014); `iommu.passthrough=1` / `iommu=pt`
/// is the passthrough opt-in.
pub const PER_DOMAIN_CMDLINE_KEY: &str = "iommu.passthrough";

/// Whether `cmdline` wants per-domain translation. Default `true`
/// (Linux polarity); the last recognised polarity token wins:
/// `iommu=pt` / `iommu=off` / `iommu.passthrough=` `1|y|Y|yes|on|true`
/// opts out to identity, `iommu.passthrough=` `0|n|N|no|off|false`
/// (the false spellings of Linux `kstrtobool`) opts back in.
pub fn per_domain_requested_in(cmdline: &str) -> bool {
    let mut requested = true;
    for token in cmdline.split_whitespace() {
        match token {
            "iommu=pt" | "iommu=off" => requested = false,
            _ => {
                if let Some(v) = token.strip_prefix("iommu.passthrough=") {
                    match v {
                        "1" | "y" | "Y" | "yes" | "on" | "true" => requested = false,
                        "0" | "n" | "N" | "no" | "off" | "false" => requested = true,
                        _ => {}
                    }
                }
            }
        }
    }
    requested
}

/// Outcome of the translated-by-default request (passthrough is
/// the opt-in), for boot diagnostics. Name kept from the opt-in era.
#[derive(Copy, Clone, Debug, PartialEq, Eq)]
pub enum PerDomainOptIn {
    /// [`init`] has not run.
    Unknown,
    /// Passthrough opted in (`iommu=pt` / `iommu.passthrough=1`):
    /// identity mode, IOMMU hardware untouched for DMA.
    NotRequested,
    /// Silicon backend up, [`IommuMode::PerDomain`] active.
    Enabled,
    /// Requested on a platform without a silicon backend.
    NoBackend,
    /// Requested, but [`init`] ran after a DMA buffer was already handed
    /// out with a physical address; mode is `Blocked`.
    DmaAlreadyHandedOut,
    /// Per-domain mode was already active (test harness).
    AlreadyPerDomain,
    /// Blocking unattached requester IDs did not complete, so per-domain
    /// mode was not entered (the backend may be partly blocked, which is
    /// the safe side); mode is `Blocked` in software.
    BlockingFailed(IoError),
    /// AMD-Vi bring-up failed; mode is `Blocked`.
    Failed(crate::amd_vi::EnableError),
    /// VT-d DMA bring-up failed; the failure identifies the unavailable
    /// hardware or firmware prerequisite.
    #[cfg(target_arch = "x86_64")]
    VtdFailed(crate::irq_remap::vtd::dma::EnableError),
}

static OPT_IN: IrqSafeSpinLock<PerDomainOptIn> = IrqSafeSpinLock::new(PerDomainOptIn::Unknown);

/// Set once any DMA address is handed out before per-domain mode.
static IDENTITY_DMA_ISSUED: AtomicBool = AtomicBool::new(false);

/// What the per-domain request did.
pub fn per_domain_opt_in() -> PerDomainOptIn {
    *OPT_IN.lock()
}

/// Record that a device received a DMA address outside per-domain mode.
#[inline]
pub(crate) fn note_dma_issued() {
    if !IDENTITY_DMA_ISSUED.load(Ordering::Relaxed) {
        IDENTITY_DMA_ISSUED.store(true, Ordering::Release);
    }
}

/// Currently-active vendor.
#[inline]
pub fn vendor() -> IommuVendor {
    match STATE.vendor.load(Ordering::Acquire) {
        1 => IommuVendor::AmdVi,
        2 => IommuVendor::IntelVtd,
        3 => IommuVendor::ArmSmmuV3,
        _ => IommuVendor::None,
    }
}

/// Active mode. `Disabled` until [`init`] runs (or after a
/// failed init).
#[inline]
pub fn mode() -> IommuMode {
    *STATE.mode.lock()
}

/// `true` when the IOMMU is online — identity (opt-in) or
/// per-domain. `Blocked` is not active: no translation exists and
/// DMA entry is refused. Drivers gate IOMMU-specific paths on this.
#[inline]
pub fn is_active() -> bool {
    !matches!(mode(), IommuMode::Disabled)
}

/// Capability snapshot of the active IOMMU. Returns the
/// default (zeroed) struct when the IOMMU is disabled.
#[inline]
pub fn caps() -> IommuCaps {
    *STATE.caps.lock()
}

/// Number of IOMMU units the platform reports (we only
/// program the first one in this pass).
#[inline]
pub fn unit_count() -> u8 {
    STATE.units.load(Ordering::Acquire)
}

/// MMIO base of the primary (first-enumerated) IOMMU unit. Returns
/// 0 when [`init`] hasn't run, the IOMMU isn't present, or `init`
/// failed. Boot diagnostics use this to print where the IOMMU
/// register block lives.
#[inline]
pub fn primary_mmio_base() -> u64 {
    STATE.primary_mmio_base.load(Ordering::Acquire)
}

/// Translate a host-physical address into an IOVA the device
/// can DMA against. In `Identity` mode this is a pass-through
/// — every IOVA equals its phys. The map count is bumped so
/// drivers + tests can assert mapping balance.
///
/// Per-domain mode has no device to pick a domain from, so it
/// fails (`NotMapped`); use [`IommuDomain::map_below`] /
/// `alloc_coherent_for` with a domain-carrying `DmaDevice`.
pub fn map_phys(phys: u64) -> Result<u64, IoError> {
    if pre_init_blocked() {
        return Err(IoError::NotMapped);
    }
    match mode() {
        IommuMode::Disabled => Ok(phys),
        IommuMode::Identity => Ok(phys),
        IommuMode::PerDomain | IommuMode::Blocked => Err(IoError::NotMapped),
    }
}

/// Inverse of [`map_phys`]. In identity mode, IOVA == phys.
pub fn unmap_iova(iova: u64) -> Result<u64, IoError> {
    match mode() {
        IommuMode::Disabled => Ok(iova),
        IommuMode::Identity => Ok(iova),
        // Teardown of a mapping made before the block must not
        // fail; unmapping grants no DMA.
        IommuMode::Blocked => Ok(iova),
        IommuMode::PerDomain => Err(IoError::NotMapped),
    }
}

// ── Vendor MMIO probes ─────────────────────────────────────────────

// AMD-Vi MMIO register layout (subset, AMD IOMMU spec §3.5).
// All offsets relative to the IVRS-reported `base`. Most are
// reserved here for the per-domain backend that lands later;
// only EFR is read in this pass.
#[allow(dead_code)]
const AMD_REG_DEV_TABLE_BASE: u64 = 0x0000;
#[allow(dead_code)]
const AMD_REG_CMD_BUF_BASE: u64 = 0x0008;
#[allow(dead_code)]
const AMD_REG_EVT_LOG_BASE: u64 = 0x0010;
#[allow(dead_code)]
const AMD_REG_CONTROL: u64 = 0x0018;
#[allow(dead_code)]
const AMD_REG_EXCL_BASE: u64 = 0x0020;
#[allow(dead_code)]
const AMD_REG_EXCL_LIMIT: u64 = 0x0028;
/// Extended Feature Register — caps live here. AMD spec §3.5.1.21.
const AMD_REG_EFR: u64 = 0x0030;

/// # Safety
/// `base` must be identity-mapped MMIO for an AMD-Vi unit.
unsafe fn read_amd_caps(base: u64) -> Option<IommuCaps> {
    // SAFETY: caller-asserted identity-mapped MMIO. EFR is always
    // present on any AMD-Vi unit since rev 1.0 (the bit is
    // architectural).
    // SAFETY: Valid memory or trusted environment
    let efr = unsafe { read_u64(base + AMD_REG_EFR) };
    if efr == 0 || efr == u64::MAX {
        return None;
    }
    // EFR[11:10] HATS (Linux `FEATURE_HATS`): max host levels = HATS + 4
    // (`amd_iommu_hpt_level`); 3 is reserved.
    let hats = ((efr >> crate::amd_vi::FEATURE_HATS_SHIFT) & 0x3) as u8;
    let max_iova_bits = match hats {
        0 => 48,
        1 | 2 => 57,
        _ => 48, // reserved: safe default
    };
    Some(IommuCaps {
        vendor: IommuVendor::AmdVi as u8,
        raw_caps_lo: efr as u32,
        raw_caps_hi: (efr >> 32) as u32,
        max_iova_bits,
        interrupt_remap: false, // IVRS flag handled by caller
    })
}

// Intel VT-d MMIO register layout (subset, VT-d spec §10.4).
// Same one-pass-only set as AMD — others reserved for the
// per-domain backend.
/// # Safety
/// `base` must be a DRHD register address from the firmware DMAR.
#[cfg(target_arch = "x86_64")]
unsafe fn read_vtd_caps(base: u64) -> Option<IommuCaps> {
    use crate::irq_remap::vtd::{MmioRegs, VtdRegs, DMAR_CAP_REG, DMAR_ECAP_REG};
    // SAFETY: caller assertion. The initial capability registers are in
    // the first page of the DMAR-described Device window.
    let regs = unsafe { MmioRegs::map(base, 4096) }?;
    let ver = regs.read32(0);
    if ver == 0 || ver == u32::MAX {
        return None;
    }
    let cap = regs.read64(DMAR_CAP_REG);
    let ecap = regs.read64(DMAR_ECAP_REG);
    // CAP register (§10.4.2):
    //   [16..21] MGAW — max guest address width (0..n means n+1
    //                    bits supported, max 57).
    let mgaw = ((cap >> 16) & 0x3F) as u8;
    let max_iova_bits = mgaw + 1;
    // ECAP[3] = IR (interrupt remapping support). Caller may
    // also OR in the DMAR-flag IR bit.
    let interrupt_remap = (ecap & (1 << 3)) != 0;
    Some(IommuCaps {
        vendor: IommuVendor::IntelVtd as u8,
        raw_caps_lo: cap as u32,
        raw_caps_hi: (cap >> 32) as u32,
        max_iova_bits,
        interrupt_remap,
    })
}

#[cfg(not(target_arch = "x86_64"))]
unsafe fn read_vtd_caps(_base: u64) -> Option<IommuCaps> {
    None
}

#[cfg(target_arch = "x86_64")]
#[inline]
unsafe fn read_u64(phys: u64) -> u64 {
    // SAFETY: caller-asserted identity-mapped MMIO.
    unsafe { core::ptr::read_volatile(narf_memory::PhysAddr::new(phys).kernel_ptr::<u64>()) }
}

#[cfg(not(target_arch = "x86_64"))]
#[inline]
unsafe fn read_u64(_phys: u64) -> u64 {
    0
}

impl fmt::Display for IommuVendor {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        match self {
            IommuVendor::None => f.write_str("none"),
            IommuVendor::AmdVi => f.write_str("AMD-Vi"),
            IommuVendor::IntelVtd => f.write_str("Intel VT-d"),
            IommuVendor::ArmSmmuV3 => f.write_str("Arm SMMUv3"),
        }
    }
}

#[doc(hidden)]
pub fn __reset_for_test() {
    STATE.initialised.store(false, Ordering::Release);
    STATE.vendor.store(0, Ordering::Release);
    STATE.units.store(0, Ordering::Release);
    STATE.primary_mmio_base.store(0, Ordering::Release);
    *STATE.mode.lock() = IommuMode::Disabled;
    *STATE.caps.lock() = IommuCaps::default();
    *BACKEND.lock() = None;
    let defaults = core::mem::take(&mut *DEFAULT_DOMAINS.lock());
    for entry in defaults {
        for (bdf, _) in entry.members {
            let _ = entry.domain.detach(bdf);
        }
    }
    GROUP_OF.lock().clear();
    ATTACHED.lock().clear();
    BACKEND_BRINGUP_CLAIMED.store(false, Ordering::Release);
    BACKEND_BRINGUP_CLAIMANT.store(u32::MAX, Ordering::Release);
    INIT_DONE.store(true, Ordering::Release);
}

/// Force [`IommuMode::Blocked`] for gate tests, without hardware.
#[doc(hidden)]
pub fn __force_blocked_for_test() {
    STATE.initialised.store(true, Ordering::Release);
    BACKEND_BRINGUP_CLAIMED.store(false, Ordering::Release);
    BACKEND_BRINGUP_CLAIMANT.store(u32::MAX, Ordering::Release);
    INIT_DONE.store(true, Ordering::Release);
    *STATE.mode.lock() = IommuMode::Blocked;
}

#[doc(hidden)]
pub fn __force_identity_for_test() {
    STATE.initialised.store(true, Ordering::Release);
    STATE
        .vendor
        .store(IommuVendor::AmdVi as u8, Ordering::Release);
    STATE.units.store(1, Ordering::Release);
    *STATE.mode.lock() = IommuMode::Identity;
}

// ── Per-device IOVA mapping API ──────────────────────────────────
//
// `IommuDomain` is the per-driver / per-device abstraction over the
// IOMMU's page tables. In Identity mode every domain resolves
// `iova == phys`; in PerDomain mode `domain.map` returns an IOVA
// from the domain's own page table, with no driver change.
//
// `iommu_map(bdf, iova, phys, len, perms)` is the free-function form
// for drivers that don't construct their own domain: identity mode
// passes through, per-domain mode uses the device's default domain.

/// Permission bits on an `iommu_map`. Backed by AMD-Vi DTE IR/IW
/// and Intel VT-d SL_PTE READ/WRITE. The bit values are the same
/// across both vendors and they are also identical to
/// `arch::x86_64::amd_vi::PERM_*`.
#[derive(Copy, Clone, Debug, PartialEq, Eq)]
pub struct IommuPerms(u8);

impl IommuPerms {
    pub const NONE: IommuPerms = IommuPerms(0);
    pub const READ: IommuPerms = IommuPerms(0b01);
    pub const WRITE: IommuPerms = IommuPerms(0b10);
    pub const READ_WRITE: IommuPerms = IommuPerms(0b11);
    /// With one of the above: what is mapped are registers and no memory
    /// (Linux `IOMMU_MMIO`). A unit whose tables have no memory type ignores
    /// it.
    pub const MMIO: IommuPerms = IommuPerms(0b100);

    #[inline]
    pub const fn from_bits(bits: u8) -> Self {
        IommuPerms(bits & 0b11)
    }

    #[inline]
    pub const fn bits(self) -> u8 {
        self.0
    }

    #[inline]
    pub const fn read(self) -> bool {
        self.0 & 0b01 != 0
    }

    #[inline]
    pub const fn write(self) -> bool {
        self.0 & 0b10 != 0
    }

    #[inline]
    pub const fn mmio(self) -> bool {
        self.0 & Self::MMIO.0 != 0
    }

    /// The same access, to registers if `mmio`.
    const fn with_mmio(self, mmio: bool) -> Self {
        if mmio {
            IommuPerms(self.0 | Self::MMIO.0)
        } else {
            self
        }
    }
}

impl core::ops::BitOr for IommuPerms {
    type Output = Self;
    #[inline]
    fn bitor(self, rhs: Self) -> Self {
        IommuPerms(self.0 | rhs.0)
    }
}

/// PCI Bus/Device/Function identifier, packed as `bus<<8 | dev<<3
/// | func`. Indexes both AMD-Vi device tables and Intel VT-d
/// root/context lookup.
#[derive(Copy, Clone, Debug, PartialEq, Eq, PartialOrd, Ord, Hash)]
pub struct Bdf(pub u16);

impl Bdf {
    #[inline]
    pub const fn new(bus: u8, dev: u8, func: u8) -> Self {
        Bdf(((bus as u16) << 8) | (((dev & 0x1F) as u16) << 3) | ((func & 0x7) as u16))
    }

    #[inline]
    pub const fn raw(self) -> u16 {
        self.0
    }

    #[inline]
    pub const fn bus(self) -> u8 {
        (self.0 >> 8) as u8
    }

    #[inline]
    pub const fn devfn(self) -> u8 {
        (self.0 & 0xFF) as u8
    }
}

// ── Per-domain translation (IommuMode::PerDomain) ────────────────
//
// Linux splits this across `drivers/iommu/iommu.c` (domains, attach),
// the vendor page-table code (`generic_pt/fmt/amdv1.h`,
// `generic_pt/fmt/vtdss.h`), `dma-iommu.c` (IOVA allocation + the strict
// unmap ordering) and the vendor drivers' invalidation queues. NARF keeps
// the page tables and IOVA space here and asks a registered hardware
// backend ([`IommuHw`]) for the three things only silicon can do:
// pointing a requester ID at a page-table root, removing it again, and
// invalidating cached translations with a completion wait.

/// In-memory page-table format the hardware walks.
#[derive(Copy, Clone, Debug, PartialEq, Eq)]
pub enum PageTableFormat {
    /// AMD-Vi host page table v1 (Linux `generic_pt/fmt/amdv1.h`).
    AmdV1,
    /// Intel VT-d second-stage table (Linux `generic_pt/fmt/vtdss.h`).
    VtdSecondStage,
    /// Arm VMSAv8-64 stage-2 table, 4 KiB granule (Linux
    /// `io-pgtable-arm.c` `ARM_64_LPAE_S2`): type `0b11` table/page,
    /// MemAttr OIWB, S2AP at bits 7:6, inner-shareable, AF set, XN.
    ArmS2,
    /// virtio-iommu: no guest page table is walked by the device;
    /// mappings are pushed with MAP/UNMAP requests via
    /// [`IommuHw::map_range`]. The in-memory table is bookkeeping
    /// (software translate / direct-mapping checks) in VT-d leaf
    /// encoding.
    Virtio,
}

/// Levels of every NARF per-domain table: 4 × 9 index bits + 12-bit
/// page offset = 48-bit IOVA (AMD DTE `Mode = 4`, VT-d `AW = 2`).
pub const PT_LEVELS: u8 = 4;
/// IOVA width translated by a [`PT_LEVELS`]-level table.
pub const PT_IOVA_BITS: u8 = 48;

// AMD v1 bits (Linux `generic_pt/fmt/amdv1.h`).
const AMDV1_PR: u64 = 1 << 0;
const AMDV1_NEXT_LEVEL_SHIFT: u32 = 9;
const AMDV1_FC: u64 = 1 << 60;
const AMDV1_IR: u64 = 1 << 61;
const AMDV1_IW: u64 = 1 << 62;
// VT-d second-stage bits (Linux `generic_pt/fmt/vtdss.h`).
const VTDSS_R: u64 = 1 << 0;
const VTDSS_W: u64 = 1 << 1;
// Arm stage-2 descriptor bits (Linux io-pgtable-arm.c).
const ARMS2_TYPE_TABLE: u64 = 0b11;
const ARMS2_MEMATTR_MASK: u64 = 0xF << 2;
const ARMS2_MEMATTR_OIWB: u64 = 0xF << 2;
const ARMS2_MEMATTR_DEV: u64 = 0x1 << 2;
const ARMS2_S2AP_READ: u64 = 0b01 << 6;
const ARMS2_S2AP_WRITE: u64 = 0b10 << 6;
const ARMS2_SH_INNER: u64 = 0b11 << 8;
const ARMS2_SH_OUTER: u64 = 0b10 << 8;
const ARMS2_AF: u64 = 1 << 10;
const ARMS2_XN: u64 = 0b11 << 53;
/// Of the bookkeeping table of a [`PageTableFormat::Virtio`] unit, which no
/// hardware reads: the MAP request said that these are registers.
const VIRTIO_SOFT_MMIO: u64 = 1 << 62;
/// Output-address field shared by both formats (bits 51:12).
const PTE_OA_MASK: u64 = 0x000F_FFFF_FFFF_F000;

impl PageTableFormat {
    /// Whether `pte` is a live entry (AMD `PR`; VT-d `R|W`, Linux
    /// `dma_pte_present`).
    #[inline]
    pub const fn present(self, pte: u64) -> bool {
        match self {
            PageTableFormat::AmdV1 => pte & AMDV1_PR != 0,
            PageTableFormat::VtdSecondStage => pte & (VTDSS_R | VTDSS_W) != 0,
            PageTableFormat::ArmS2 => pte & 0b11 == ARMS2_TYPE_TABLE,
            PageTableFormat::Virtio => pte & (VTDSS_R | VTDSS_W) != 0,
        }
    }

    /// Non-leaf entry in a table of 1-based `level` pointing at the next
    /// table (Linux `amdv1pt_install_table`: `NextLevel = level - 1`,
    /// IR|IW always set because permissions are ANDed down the walk;
    /// `vtdss_pt_install_table`: R|W).
    #[inline]
    pub const fn table_entry(self, level: u8, table_phys: u64) -> u64 {
        let oa = table_phys & PTE_OA_MASK;
        match self {
            PageTableFormat::AmdV1 => {
                AMDV1_PR
                    | (((level - 1) as u64) << AMDV1_NEXT_LEVEL_SHIFT)
                    | oa
                    | AMDV1_IR
                    | AMDV1_IW
            }
            PageTableFormat::VtdSecondStage => VTDSS_R | VTDSS_W | oa,
            PageTableFormat::ArmS2 => ARMS2_TYPE_TABLE | oa,
            PageTableFormat::Virtio => VTDSS_R | VTDSS_W | oa,
        }
    }

    /// 4 KiB leaf (Linux `amdv1pt_install_leaf_entry` with
    /// `NextLevel = AMDV1PT_FMT_NL_DEFAULT` and the `IOMMU_CACHE` → FC
    /// descriptor bit of `amdv1pt_iommu_set_prot`;
    /// `vtdss_pt_install_leaf_entry` at level 0).
    #[inline]
    pub const fn leaf_entry(self, phys: u64, perms: IommuPerms) -> u64 {
        let oa = phys & PTE_OA_MASK;
        match self {
            PageTableFormat::AmdV1 => {
                let mut e = AMDV1_PR | AMDV1_FC | oa;
                if perms.read() {
                    e |= AMDV1_IR;
                }
                if perms.write() {
                    e |= AMDV1_IW;
                }
                e
            }
            PageTableFormat::VtdSecondStage => {
                let mut e = oa;
                if perms.read() {
                    e |= VTDSS_R;
                }
                if perms.write() {
                    e |= VTDSS_W;
                }
                e
            }
            PageTableFormat::Virtio => {
                let mut e = oa;
                if perms.read() {
                    e |= VTDSS_R;
                }
                if perms.write() {
                    e |= VTDSS_W;
                }
                if perms.mmio() {
                    e |= VIRTIO_SOFT_MMIO;
                }
                e
            }
            PageTableFormat::ArmS2 => {
                // `arm_lpae_prot_to_pte` for `IOMMU_MMIO` and `IOMMU_CACHE`.
                let memory = if perms.mmio() {
                    ARMS2_MEMATTR_DEV | ARMS2_SH_OUTER
                } else {
                    ARMS2_MEMATTR_OIWB | ARMS2_SH_INNER
                };
                let mut e = ARMS2_TYPE_TABLE | memory | ARMS2_AF | ARMS2_XN | oa;
                if perms.read() {
                    e |= ARMS2_S2AP_READ;
                }
                if perms.write() {
                    e |= ARMS2_S2AP_WRITE;
                }
                e
            }
        }
    }

    /// Permissions of a leaf entry.
    #[inline]
    pub const fn leaf_perms(self, pte: u64) -> IommuPerms {
        match self {
            PageTableFormat::AmdV1 => IommuPerms::from_bits(
                ((pte & AMDV1_IR != 0) as u8) | (((pte & AMDV1_IW != 0) as u8) << 1),
            ),
            PageTableFormat::VtdSecondStage => IommuPerms::from_bits((pte & 0b11) as u8),
            PageTableFormat::ArmS2 => IommuPerms::from_bits(
                ((pte & ARMS2_S2AP_READ != 0) as u8) | (((pte & ARMS2_S2AP_WRITE != 0) as u8) << 1),
            )
            .with_mmio(pte & ARMS2_MEMATTR_MASK == ARMS2_MEMATTR_DEV),
            PageTableFormat::Virtio => {
                IommuPerms::from_bits((pte & 0b11) as u8).with_mmio(pte & VIRTIO_SOFT_MMIO != 0)
            }
        }
    }
}

/// Hardware half of per-domain translation: one implementation per
/// IOMMU unit type. Every method must complete on the hardware before
/// returning (Linux pairs each invalidation with `COMPLETION_WAIT` /
/// an invalidation-wait descriptor); `flush_iotlb` returning `Ok`
/// is the proof that no IOTLB or device-TLB entry for the range
/// survives, which is what lets the IOVA be reused.
pub trait IommuHw: Send + Sync {
    /// Diagnostic name.
    fn name(&self) -> &'static str;
    /// Page-table format the unit walks.
    fn format(&self) -> PageTableFormat;
    /// Whether the table walker snoops CPU caches (AMD-Vi: always;
    /// VT-d: `ECAP.C`). When `false` every PTE store is cleaned to the
    /// point of coherency (Linux `domain_flush_cache` / `clflush_cache_range`).
    fn coherent_walk(&self) -> bool;
    /// Usable IOVA width, possibly smaller than the page-table geometry.
    fn iova_bits(&self) -> u8 {
        PT_IOVA_BITS
    }
    /// Point `bdf` at `root` for `domain_id` and invalidate the cached
    /// device entry (AMD: DTE + `INVALIDATE_DEVTAB_ENTRY`; VT-d:
    /// context entry + context-cache invalidation). A timeout means
    /// hardware may still reference the root even though attach failed.
    fn attach(&self, bdf: Bdf, domain_id: u16, root: u64, levels: u8) -> Result<(), IoError>;
    /// Block every requester ID not attached to a domain (Linux's
    /// blocking domain, `init_device_table_dma` / blocked default):
    /// a device nobody attaches must fault on DMA, not pass through to
    /// all of RAM. Called once by [`enable_per_domain`] before the mode
    /// flips and before any attach, so an implementation may instead
    /// build its tables blocked from the start (VT-d) as long as
    /// [`Self::detach`] also leaves a blocking entry. Must complete on
    /// the hardware (invalidation + wait) before returning `Ok`; an
    /// error keeps the kernel out of `PerDomain` entirely. After this
    /// returns `Ok`, no path may restore a passthrough/identity entry
    /// for an unattached device while per-domain mode is active.
    fn block_unattached(&self) -> Result<(), IoError>;
    /// Block `bdf` (DTE/context entry cleared or set to a blocking
    /// domain), then invalidate its device entry and its domain's IOTLB.
    fn detach(&self, bdf: Bdf, domain_id: u16) -> Result<(), IoError>;
    /// Invalidate `[iova, iova + len)` for `domain_id` and wait for the
    /// invalidation to complete (AMD `INVALIDATE_IOMMU_PAGES` +
    /// `COMPLETION_WAIT`; VT-d `iotlb_inv_dsc` + `inv_wait_dsc`).
    fn flush_iotlb(&self, domain_id: u16, iova: u64, len: u64) -> Result<(), IoError>;
    /// Called after new PTEs become visible (VT-d caching mode needs an
    /// invalidation even for non-present → present, Linux
    /// `intel_iommu_iotlb_sync_map`). Default: nothing to do.
    fn sync_map(&self, _domain_id: u16, _iova: u64, _len: u64) -> Result<(), IoError> {
        Ok(())
    }
    /// Firmware-mandated identity ranges for `bdf` (AMD IVMD unity /
    /// exclusion ranges, VT-d RMRR; Linux `IOMMU_RESV_DIRECT` from
    /// `get_resv_regions`). [`IommuDomain::attach`] reserves each range in
    /// the domain's IOVA space and maps it 1:1 before pointing the device
    /// at the table (Linux `iommu_create_device_direct_mappings`).
    /// Default: none.
    fn direct_mappings(&self, _bdf: Bdf) -> alloc::vec::Vec<DirectMapping> {
        alloc::vec::Vec::new()
    }
    /// Addresses that `bdf` may not use for DMA, although nothing is mapped
    /// there for it: the device behind the unit decodes them itself (Linux
    /// `IOMMU_RESV_RESERVED` and `IOMMU_RESV_MSI` of `get_resv_regions`).
    /// [`IommuDomain::attach`] keeps them out of the domain's DMA addresses,
    /// and fails when the unit does not tell. The windows that belong to an
    /// architecture are not listed here. Default: none.
    fn reserved_ranges(&self, _bdf: Bdf) -> Result<alloc::vec::Vec<ReservedRange>, IoError> {
        Ok(alloc::vec::Vec::new())
    }
    /// Whether the unit keeps the mappings of a domain itself, from
    /// [`Self::map_range`], and forgets them with the domain's last
    /// requester (virtio-iommu). [`IommuDomain::attach`] sends them again
    /// then (Linux `viommu_replay_mappings`). Such a unit answers
    /// `map_range` without an interrupt, because it may be asked with the
    /// domain locked. Default: the unit walks the domain's page table.
    fn holds_mappings(&self) -> bool {
        false
    }
    /// Push one mapping to a request-based backend (virtio-iommu
    /// MAP). Page-table backends ignore this: their PTEs are the
    /// mapping. Called after the bookkeeping PTEs are visible.
    fn map_range(
        &self,
        _domain_id: u16,
        _iova: u64,
        _phys: u64,
        _len: u64,
        _perms: IommuPerms,
    ) -> Result<(), IoError> {
        Ok(())
    }
    /// [`Self::map_range`] for a mapping that the unit may have already,
    /// which then is no error.
    fn map_range_again(
        &self,
        domain_id: u16,
        iova: u64,
        phys: u64,
        len: u64,
        perms: IommuPerms,
    ) -> Result<(), IoError> {
        self.map_range(domain_id, iova, phys, len, perms)
    }
    /// Remove one mapping from a request-based backend
    /// (virtio-iommu UNMAP, which also invalidates). Called from
    /// teardown before `flush_iotlb`. A domain that the unit no longer
    /// has translates nothing, so that is no error.
    fn unmap_range(&self, _domain_id: u16, _iova: u64, _len: u64) -> Result<(), IoError> {
        Ok(())
    }
}

/// One identity-mapped range `[start, end)` (page aligned) a device must
/// keep reaching after it is attached to a translating domain.
#[derive(Copy, Clone, Debug, PartialEq, Eq)]
pub struct DirectMapping {
    pub start: u64,
    pub end: u64,
    pub perms: IommuPerms,
}

/// The page that takes the interrupt messages of a device whose writes the
/// unit translates without an exception: the doorbell of the GIC's ITS. A unit
/// lists it in [`IommuHw::direct_mappings`]. It keeps its physical address,
/// which the messages are sent to; Linux maps it at an address of the
/// domain's and rewrites the message (`iommu_dma_get_msi_page`, in the window
/// that `IOMMU_RESV_SW_MSI` leaves).
///
/// `None` without an ITS, where nothing takes messages at that address, and on
/// x86_64, where they go to a window that no IOMMU translates.
pub fn msi_page() -> Option<DirectMapping> {
    #[cfg(target_arch = "aarch64")]
    {
        use narf_interrupts::aarch64::its;
        its::status()?;
        Some(msi_page_at(its::doorbell_pa()))
    }
    #[cfg(not(target_arch = "aarch64"))]
    {
        None
    }
}

/// [`msi_page`] for a doorbell at `doorbell`: the page around it, to be
/// written as registers (`IOMMU_WRITE | IOMMU_NOEXEC | IOMMU_MMIO`).
pub fn msi_page_at(doorbell: u64) -> DirectMapping {
    let start = doorbell & !0xfff;
    DirectMapping {
        start,
        end: start + 0x1000,
        perms: IommuPerms::WRITE | IommuPerms::MMIO,
    }
}

/// Addresses that a device cannot use for DMA ([`IommuHw::reserved_ranges`]).
#[derive(Copy, Clone, Debug, PartialEq, Eq)]
pub struct ReservedRange {
    pub start: u64,
    /// The last address, not the one after it.
    pub last: u64,
    /// The device's interrupt messages go here, past the translation.
    pub msi: bool,
}

static BACKEND: IrqSafeSpinLock<Option<&'static dyn IommuHw>> = IrqSafeSpinLock::new(None);

/// Domain IDs handed to default domains. 0 is reserved (AMD-Vi and
/// VT-d with caching mode treat domain 0 specially). IDs are never
/// recycled, so a stale IOTLB entry tagged with a freed ID cannot hit a
/// new domain.
static NEXT_DOMAIN_ID: core::sync::atomic::AtomicU32 = core::sync::atomic::AtomicU32::new(1);

/// BDFs currently pointed at a page table, with their domain ID.
static ATTACHED: IrqSafeSpinLock<TcbVec<(Bdf, u16)>> = IrqSafeSpinLock::new(TcbVec::new());

/// Ensure `lock`'s arena vec can take `additional` more
/// elements without allocating under the lock (the tip
/// pre-reserved shape, on arena storage): spare storage is
/// allocated unlocked, elements move into it under the lock,
/// and the emptied old storage drops after release. Bounded;
/// on arena exhaustion the caller's push takes the ordinary
/// allocating path.
fn tcb_reserve_outside_lock<T>(lock: &IrqSafeSpinLock<TcbVec<T>>, additional: usize) {
    for _ in 0..4 {
        let (len, capacity) = {
            let guard = lock.lock();
            (guard.len(), guard.capacity())
        };
        let want = len.saturating_add(additional);
        if capacity >= want {
            return;
        }
        let mut spare = TcbVec::new();
        if spare
            .try_reserve_exact(want.max(capacity.saturating_mul(2)).max(4))
            .is_err()
        {
            return;
        }
        let old = {
            let mut guard = lock.lock();
            if guard.capacity() >= guard.len().saturating_add(additional) {
                return;
            }
            if spare.capacity() < guard.len().saturating_add(additional) {
                continue;
            }
            spare.append(&mut guard);
            core::mem::replace(&mut *guard, spare)
        };
        drop(old);
        return;
    }
}

/// ACS/IOMMU group of each requester, registered by `narf_bus`
/// (`bus/src/iommu_group.rs`, the ACS topology owner) as groups are
/// computed. `narf_io` cannot depend on `narf_bus`, so the grouping is
/// pushed down here; a requester with no registered group is its own
/// singleton group.
static GROUP_OF: IrqSafeSpinLock<TcbVec<(Bdf, u32)>> = IrqSafeSpinLock::new(TcbVec::new());

/// Record `bdf`'s IOMMU group (Linux `iommu_group_add_device`).
/// Re-registering replaces the group; callers must do this before the
/// device's first [`default_domain`] so the shared domain is the one
/// created.
pub fn register_group_member(bdf: Bdf, group: u32) {
    for attempt in 0..4 {
        {
            let mut g = GROUP_OF.lock();
            if let Some(slot) = g.iter_mut().find(|(b, _)| *b == bdf) {
                slot.1 = group;
                return;
            }
            if g.len() < g.capacity() || attempt == 3 {
                g.push((bdf, group));
                return;
            }
        }
        // Storage allocated with the registry lock released, then
        // the insert re-claimed under it.
        tcb_reserve_outside_lock(&GROUP_OF, 1);
    }
}

/// Forget `bdf`'s group (device removal).
pub fn unregister_group_member(bdf: Bdf) {
    GROUP_OF.lock().retain(|(b, _)| *b != bdf);
}

/// `bdf`'s registered IOMMU group, if any.
pub fn group_of(bdf: Bdf) -> Option<u32> {
    GROUP_OF
        .lock()
        .iter()
        .find(|(b, _)| *b == bdf)
        .map(|(_, g)| *g)
}

/// One group's default DMA domain and the members attached through it.
#[derive(Debug)]
struct DefaultDomain {
    /// Group id, or `None` for a singleton (unregistered) requester.
    group: Option<u32>,
    domain: alloc::sync::Arc<IommuDomain>,
    /// `(requester, attach published)`: a member is claimed with
    /// `false` before its hardware attach runs unlocked, and only
    /// the claiming caller attaches it; peers wait for `true`.
    members: TcbVec<(Bdf, bool)>,
}

/// Default DMA domain per IOMMU group (Linux
/// `iommu_group::default_domain`): functions the hardware cannot
/// distinguish (one ACS-alias group) share one page table, because
/// separate tables would advertise an isolation boundary the topology
/// does not provide (#4016).
static DEFAULT_DOMAINS: IrqSafeSpinLock<TcbVec<DefaultDomain>> =
    IrqSafeSpinLock::new(TcbVec::new());

/// Claim flag for the per-domain mode flip: exactly one caller runs
/// the backend's `block_unattached` invalidation wait, and it runs
/// with no mode/registry lock held.
static ENABLE_CLAIM: core::sync::atomic::AtomicBool = core::sync::atomic::AtomicBool::new(false);

/// Switch to [`IommuMode::PerDomain`] with `hw` as the translation
/// backend. Must run before any device is handed a DMA address: buffers
/// allocated earlier keep their physical (identity) DMA address.
///
/// Errors: `DomainMismatch` if per-domain mode is already active.
pub fn enable_per_domain(hw: &'static dyn IommuHw) -> Result<(), IoError> {
    if mode() == IommuMode::PerDomain {
        return Err(IoError::DomainMismatch);
    }
    // Claim the flip, then block with no lock held: the invalidation
    // wait must not run under the mode lock (IRQs masked, completion
    // interrupt stranded, peers spinning on `mode()`).
    if ENABLE_CLAIM
        .compare_exchange(false, true, Ordering::AcqRel, Ordering::Acquire)
        .is_err()
    {
        return Err(IoError::DomainMismatch);
    }
    // Block first, flip second: if blocking cannot be confirmed the
    // kernel never claims per-domain isolation it does not have.
    let blocked = hw.block_unattached();
    let result = blocked.and_then(|()| {
        let mut mode = STATE.mode.lock();
        if *mode == IommuMode::PerDomain {
            return Err(IoError::DomainMismatch);
        }
        *BACKEND.lock() = Some(hw);
        *mode = IommuMode::PerDomain;
        Ok(())
    });
    ENABLE_CLAIM.store(false, Ordering::Release);
    result
}

/// The registered per-domain backend, if any.
pub fn backend() -> Option<&'static dyn IommuHw> {
    *BACKEND.lock()
}

/// Whether any DMA address has been handed out outside per-domain
/// mode. A backend discovered by probing (virtio-iommu) snapshots
/// this before its own bring-up allocates its queues, so the late
/// flip guard below measures other devices, not itself.
pub fn identity_dma_issued() -> bool {
    IDENTITY_DMA_ISSUED.load(Ordering::Acquire)
}

/// [`enable_per_domain`] under the boot policy, for a backend that
/// is discovered by probing a device rather than by [`init`]
/// (virtio-iommu): `iommu=pt` / `iommu.passthrough=1` keeps DMA
/// identity (the probe must not override the operator's opt-out),
/// and a flip after another device already holds a physical DMA
/// address is refused — attaching it later would fault that
/// address, so translation stays off rather than breaking a live
/// device. `identity_issued_before` is [`identity_dma_issued`]
/// snapshotted before the probing driver's own queue allocations.
/// The outcome is recorded in [`per_domain_opt_in`], as in [`init`].
pub fn enable_per_domain_if_requested(
    hw: &'static dyn IommuHw,
    identity_issued_before: bool,
) -> PerDomainOptIn {
    let outcome = if mode() == IommuMode::PerDomain {
        PerDomainOptIn::AlreadyPerDomain
    } else if !per_domain_requested_in(narf_boot::cmdline()) {
        PerDomainOptIn::NotRequested
    } else if identity_issued_before {
        PerDomainOptIn::DmaAlreadyHandedOut
    } else {
        match enable_per_domain(hw) {
            Ok(()) => PerDomainOptIn::Enabled,
            Err(IoError::DomainMismatch) => PerDomainOptIn::AlreadyPerDomain,
            Err(e) => PerDomainOptIn::BlockingFailed(e),
        }
    };
    if per_domain_requested_in(narf_boot::cmdline())
        && !matches!(
            outcome,
            PerDomainOptIn::Enabled
                | PerDomainOptIn::AlreadyPerDomain
                | PerDomainOptIn::NotRequested
        )
        && mode() != IommuMode::PerDomain
    {
        // A probed backend that could not flip the mode must not
        // leave identity DMA behind it under the default policy.
        let _ = fail_closed(
            outcome,
            "probed IOMMU backend could not enter per-domain mode",
        );
    } else {
        *OPT_IN.lock() = outcome;
    }
    outcome
}

fn alloc_domain_id() -> Result<u16, IoError> {
    let id = NEXT_DOMAIN_ID.fetch_add(1, Ordering::Relaxed);
    u16::try_from(id).map_err(|_| IoError::NoMemory)
}

/// Linux `iommu_get_dma_domain`: the device's default DMA domain,
/// created and attached on first use. Functions in one registered
/// IOMMU group share the group's domain (each still gets its own
/// hardware attach pointing at the shared root). Only valid in
/// [`IommuMode::PerDomain`] (`NotMapped` otherwise).
pub fn default_domain(bdf: Bdf) -> Result<alloc::sync::Arc<IommuDomain>, IoError> {
    if mode() != IommuMode::PerDomain {
        return Err(IoError::NotMapped);
    }
    // Claim/install: the registry entry (and the member slot) is
    // claimed under the registry lock with pre-reserved storage,
    // the hardware attach runs with no registry lock held, and a
    // failed attach removes the claim. Two functions of one group
    // racing their first DMA setup therefore share one domain, and
    // a caller that finds its own member claim still attaching
    // waits for that attach instead of handing out a DMA address
    // the device cannot translate yet.
    loop {
        let group = group_of(bdf);
        let existing = {
            let defaults = DEFAULT_DOMAINS.lock();
            defaults
                .iter()
                .find(|e| match (e.group, group) {
                    (Some(a), Some(b)) => a == b,
                    (None, None) => e.members.iter().any(|(b, _)| *b == bdf),
                    _ => false,
                })
                .map(|e| {
                    (
                        e.domain.clone(),
                        e.members
                            .iter()
                            .find(|(b, _)| *b == bdf)
                            .map(|(_, live)| *live),
                    )
                })
        };
        if let Some((domain, member)) = existing {
            match member {
                Some(true) => match domain.attach_state(bdf) {
                    Some(AttachState::Pending | AttachState::Detaching) => {
                        narf_lib::sync::service_masked_spin();
                        core::hint::spin_loop();
                        continue;
                    }
                    // Live, or blocked by `block_device_dma` (the
                    // retained-domain state restore re-attaches).
                    _ => return Ok(domain),
                },
                Some(false) => {
                    // Another caller claimed this member and is in
                    // the backend attach wait unlocked.
                    narf_lib::sync::service_masked_spin();
                    core::hint::spin_loop();
                    continue;
                }
                None => {}
            }
            // New member of a group domain: claim the member slot
            // (storage pre-reserved unlocked), then attach unlocked.
            if !claim_default_member(group, bdf) {
                continue;
            }
            match domain.attach(bdf) {
                Ok(()) => {
                    mark_default_member_live(bdf);
                    return Ok(domain);
                }
                Err(e) => {
                    remove_default_member(bdf);
                    return Err(e);
                }
            }
        }
        // No domain yet: build it unlocked, claim the registry slot
        // with pre-reserved storage, then attach unlocked.
        // Shared: every driver with a device in the group maps through it.
        let domain = narf_lib::sync::shared_arc(IommuDomain::new(alloc_domain_id()?));
        tcb_reserve_outside_lock(&DEFAULT_DOMAINS, 1);
        let claimed = {
            let mut defaults = DEFAULT_DOMAINS.lock();
            let raced = defaults.iter().any(|e| match (e.group, group) {
                (Some(a), Some(b)) => a == b,
                (None, None) => e.members.iter().any(|(b, _)| *b == bdf),
                _ => false,
            });
            if raced {
                false
            } else {
                // Storage was pre-reserved above; if a peer consumed
                // it (or the heap could not reserve), this push is
                // the bounded allocating fallback, not a retry loop.
                let mut members = TcbVec::new();
                // Member storage for the group, allocated before the
                // push; a reserve failure leaves a vec that grows
                // on a later claim instead of failing creation.
                let _ = members.try_reserve_exact(4);
                members.push((bdf, false));
                defaults.push(DefaultDomain {
                    group,
                    domain: domain.clone(),
                    members,
                });
                true
            }
        };
        if !claimed {
            // Lost the creation race (or the reservation was
            // consumed): drop our unattached domain unlocked and
            // take the winner's.
            drop(domain);
            continue;
        }
        match domain.attach(bdf) {
            Ok(()) => {
                mark_default_member_live(bdf);
                return Ok(domain);
            }
            Err(e) => {
                remove_default_member(bdf);
                return Err(e);
            }
        }
    }
}

/// Publish a claimed member's completed attach.
fn mark_default_member_live(bdf: Bdf) {
    let mut defaults = DEFAULT_DOMAINS.lock();
    for entry in defaults.iter_mut() {
        if let Some(slot) = entry.members.iter_mut().find(|(b, _)| *b == bdf) {
            slot.1 = true;
        }
    }
}

/// Claim `bdf`'s member slot in `group`'s default domain, growing
/// the members storage outside the registry lock. `false` asks the
/// caller to retry (the entry vanished or storage ran short).
fn claim_default_member(group: Option<u32>, bdf: Bdf) -> bool {
    loop {
        let spare_needed = {
            let mut defaults = DEFAULT_DOMAINS.lock();
            let Some(entry) = defaults
                .iter_mut()
                .find(|e| e.group == group && group.is_some())
            else {
                return false;
            };
            if entry.members.iter().any(|(b, _)| *b == bdf) {
                return true;
            }
            if entry.members.len() < entry.members.capacity() {
                entry.members.push((bdf, false));
                return true;
            }
            entry.members.len()
        };
        let mut spare = TcbVec::new();
        if spare
            .try_reserve_exact(spare_needed.saturating_mul(2).max(4))
            .is_err()
        {
            // Heap exhaustion: claim with the old allocating push
            // rather than retrying a reservation that cannot be made.
            let mut defaults = DEFAULT_DOMAINS.lock();
            let Some(entry) = defaults
                .iter_mut()
                .find(|e| e.group == group && group.is_some())
            else {
                return false;
            };
            if !entry.members.iter().any(|(b, _)| *b == bdf) {
                entry.members.push((bdf, false));
            }
            return true;
        }
        let old = {
            let mut defaults = DEFAULT_DOMAINS.lock();
            match defaults
                .iter_mut()
                .find(|e| e.group == group && group.is_some())
            {
                Some(entry)
                    if spare.capacity() > entry.members.len()
                        && entry.members.len() >= entry.members.capacity() =>
                {
                    spare.append(&mut entry.members);
                    Some(core::mem::replace(&mut entry.members, spare))
                }
                _ => None,
            }
        };
        drop(old);
    }
}

/// Remove `bdf`'s member claim, dropping any emptied domain entry
/// with the registry lock released (its `Arc` drop can free page
/// tables).
fn remove_default_member(bdf: Bdf) {
    let removed = {
        let mut defaults = DEFAULT_DOMAINS.lock();
        for entry in defaults.iter_mut() {
            entry.members.retain(|(b, _)| *b != bdf);
        }
        let mut removed = TcbVec::new();
        let mut i = 0;
        while i < defaults.len() {
            if defaults[i].members.is_empty() {
                removed.push(defaults.swap_remove(i));
            } else {
                i += 1;
            }
        }
        removed
    };
    drop(removed);
}

/// Detach `bdf` from its (possibly group-shared) default domain and
/// forget its membership. The shared domain survives until its last
/// member is released. Buffers still holding the domain keep it (and
/// its page table) alive until they are freed; the device can no
/// longer reach them.
pub fn release_default_domain(bdf: Bdf) -> Result<(), IoError> {
    let domain = default_domain_of(bdf).ok_or(IoError::NotMapped)?;
    domain.detach(bdf)?;
    remove_default_member(bdf);
    Ok(())
}

/// Outcome of [`block_device_dma`].
#[derive(Copy, Clone, Debug, PartialEq, Eq)]
pub enum DmaBlock {
    /// Not [`IommuMode::PerDomain`]: DMA addresses are physical and the
    /// IOMMU cannot stop the device, so DMA quiescence rests on
    /// device-side evidence alone (bus-master clear, device handshakes).
    Untranslated,
    /// The device's requester ID is blocked ([`IommuHw::detach`]: blocking
    /// DTE / context entry, device-entry and domain IOTLB invalidation,
    /// completion wait). Its default domain stays recorded, so buffers
    /// still mapped there unmap (and invalidate) normally.
    Blocked,
}

fn attached_domain_id(bdf: Bdf) -> Option<u16> {
    ATTACHED
        .lock()
        .iter()
        .find(|(b, _)| *b == bdf)
        .map(|(_, d)| *d)
}

/// Driver-neutral DMA quiescence through the IOMMU (Linux
/// `pci_dev_reset_iommu_prepare`: attach the requester to the group's
/// blocking domain while `group->domain` stays intact; on removal
/// `iommu_deinit_device` → `release_domain`/blocked domain). In
/// `PerDomain` the device is detached from its default domain, which per
/// the [`IommuHw::detach`] contract returns only after the blocking entry
/// and its invalidations completed: from then on no device transaction
/// translates, so memory previously mapped for it may be released (each
/// [`crate::DmaBuffer`] still runs its own strict unmap → invalidate →
/// wait before its frames are freed).
///
/// Idempotent: in `PerDomain` every unattached requester is blocked by
/// construction ([`IommuHw::block_unattached`] at mode entry, blocking
/// entry on detach), so a device with no default domain — never
/// attached — is `Blocked`, as is one detached by an earlier call.
///
/// Errors: `DomainMismatch` (attached to some domain other than its
/// default, or attached with no default domain), or the backend's
/// detach error (`Timeout`): the device must then be treated as still
/// able to DMA.
pub fn block_device_dma(bdf: Bdf) -> Result<DmaBlock, IoError> {
    if mode() != IommuMode::PerDomain {
        // Including `Blocked`: entry is refused software-side, but
        // that is not proof a device firmware left mastering has
        // stopped, so quiescence still rests on device evidence.
        return Ok(DmaBlock::Untranslated);
    }
    match (default_domain_of(bdf), attached_domain_id(bdf)) {
        (_, None) => Ok(DmaBlock::Blocked),
        (Some(domain), Some(id)) if id == domain.domain_id() => {
            domain.detach(bdf)?;
            Ok(DmaBlock::Blocked)
        }
        _ => Err(IoError::DomainMismatch),
    }
}

/// Inverse of [`block_device_dma`] (Linux `pci_dev_reset_iommu_done`):
/// re-attach the device to its retained default domain so a fresh
/// generation's buffers translate. A no-op outside `PerDomain` or when
/// already attached to that domain. Callers must only restore a device
/// whose own reset/stop proof they hold: restoring re-opens every IOVA
/// still mapped in the domain to the device.
pub fn restore_device_dma(bdf: Bdf) -> Result<(), IoError> {
    if mode() != IommuMode::PerDomain {
        return Ok(());
    }
    let domain = default_domain_of(bdf).ok_or(IoError::NotMapped)?;
    match attached_domain_id(bdf) {
        Some(id) if id == domain.domain_id() => Ok(()),
        Some(_) => Err(IoError::DomainMismatch),
        None => domain.attach(bdf),
    }
}

/// Whether `bdf` is currently blocked: in `PerDomain` unattached
/// requesters are blocked by construction; in `Blocked` every
/// requester is refused entry.
pub fn device_dma_blocked(bdf: Bdf) -> bool {
    mode() == IommuMode::Blocked
        || (mode() == IommuMode::PerDomain && attached_domain_id(bdf).is_none())
}

fn default_domain_of(bdf: Bdf) -> Option<alloc::sync::Arc<IommuDomain>> {
    DEFAULT_DOMAINS
        .lock()
        .iter()
        .find(|e| e.members.iter().any(|(b, _)| *b == bdf))
        .map(|e| e.domain.clone())
}

#[inline]
fn pt_ptr(phys: u64) -> *mut u64 {
    narf_memory::PhysAddr::new(phys).kernel_mut_ptr::<u64>()
}

#[inline]
fn pt_index(iova: u64, level: u8) -> usize {
    ((iova >> (12 + 9 * (level as u32 - 1))) & 0x1FF) as usize
}

/// Software walk of a [`PT_LEVELS`]-level table rooted at `root`:
/// the leaf PTE translating `iova`, if present. Lock-free read of
/// hardware-visible memory (what the IOMMU would see), for backends
/// and tests.
pub fn walk(format: PageTableFormat, root: u64, iova: u64) -> Option<u64> {
    let mut table = root;
    let mut level = PT_LEVELS;
    loop {
        // SAFETY: `table` is a page-table frame owned by a live
        // `IoPageTable` (callers pass a root they hold), reached
        // through the kernel direct map; index < 512.
        let pte = unsafe { core::ptr::read_volatile(pt_ptr(table).add(pt_index(iova, level))) };
        if !format.present(pte) {
            return None;
        }
        if level == 1 {
            return Some(pte);
        }
        table = pte & PTE_OA_MASK;
        level -= 1;
    }
}

/// One domain's page table: frames owned here, freed on drop.
#[derive(Debug)]
struct IoPageTable {
    format: PageTableFormat,
    coherent: bool,
    root: u64,
    /// Every table frame including `root`, for teardown.
    frames: TcbVec<u64>,
}

impl IoPageTable {
    fn new(format: PageTableFormat, coherent: bool) -> Result<Self, IoError> {
        // Built with no paging lock held (see `ensure_paging`): the
        // root frame and the frames Vec storage allocate here.
        let root = Self::alloc_table_frame(coherent)?;
        let mut frames = TcbVec::new();
        if frames.try_reserve_exact(16).is_err() {
            free_table_frames(alloc::vec![root]);
            return Err(IoError::NoMemory);
        }
        frames.push(root);
        Ok(Self {
            format,
            coherent,
            root,
            frames,
        })
    }

    /// Allocate and zero one page-table frame. Callers run this with
    /// no paging lock held: `alloc_pages_on` may drain frame caches
    /// or compact, and neither may run under an IRQ-safe metadata
    /// lock (the allocator gates both, so under the lock this could
    /// also simply fail where it would succeed unlocked).
    fn alloc_table_frame(coherent: bool) -> Result<u64, IoError> {
        let frame = narf_memory::alloc_pages_on(0, 0)?;
        narf_memory::vmstat::count_secondary_tables(frame.start_address(), 1, true);
        let phys = frame.start_address().raw();
        let ptr = pt_ptr(phys);
        // SAFETY: freshly allocated, exclusively owned 4 KiB frame.
        unsafe { core::ptr::write_bytes(ptr as *mut u8, 0, 4096) };
        if !coherent {
            crate::cache_clean(ptr as usize, ptr as usize + 4096);
        }
        Ok(phys)
    }

    fn store(&self, table: u64, index: usize, pte: u64) {
        // SAFETY: `table` is one of `self.frames`; index < 512.
        let slot = unsafe { pt_ptr(table).add(index) };
        // SAFETY: as above; a single aligned 64-bit store is atomic to
        // the walker (Linux `WRITE_ONCE`).
        unsafe { core::ptr::write_volatile(slot, pte) };
        if !self.coherent {
            crate::cache_clean(slot as usize, slot as usize + 8);
        }
    }

    fn load(table: u64, index: usize) -> u64 {
        // SAFETY: `table` is an owned table frame; index < 512.
        unsafe { core::ptr::read_volatile(pt_ptr(table).add(index)) }
    }

    /// Exact intermediate tables a contiguous range of `pages`
    /// leaves at `pfn` still needs: one per absent table node the
    /// range touches, shared intermediates counted once. Counted
    /// under the paging lock at claim time.
    fn missing_tables_range(&self, pfn: u64, pages: u64) -> usize {
        if pages == 0 {
            return 0;
        }
        let mut missing = 0usize;
        // A table node at `level - 1` covers `512^(level-1)` pages.
        // It is missing when its entry at `level` is absent or an
        // ancestor is absent (the ancestor counts at its own level;
        // this node is still needed once the ancestor exists).
        for level in 2..=PT_LEVELS {
            let span = 1u64 << (9 * (level as u32 - 1));
            let first = pfn & !(span - 1);
            let last = (pfn + pages - 1) & !(span - 1);
            let mut block = first;
            loop {
                let iova = block << 12;
                let mut table = self.root;
                let mut present = true;
                let mut walk_level = PT_LEVELS;
                while walk_level > level {
                    let pte = Self::load(table, pt_index(iova, walk_level));
                    if !self.format.present(pte) {
                        present = false;
                        break;
                    }
                    table = pte & PTE_OA_MASK;
                    walk_level -= 1;
                }
                if present {
                    let pte = Self::load(table, pt_index(iova, level));
                    present = self.format.present(pte);
                }
                if !present {
                    missing += 1;
                }
                if block == last {
                    break;
                }
                block += span;
            }
        }
        missing
    }

    /// Swap in `spare` as the frames storage when it can hold the
    /// live frames plus `additional` more and the current storage
    /// cannot. Returns the emptied old storage for the caller to
    /// free after releasing the paging lock, or `None` (spare handed
    /// back in the second element) when no swap was needed or the
    /// spare is too small — the caller then allocates a bigger spare
    /// unlocked and retries the install.
    fn adopt_frames_storage(
        &mut self,
        spare: TcbVec<u64>,
        additional: usize,
    ) -> (Option<TcbVec<u64>>, Option<TcbVec<u64>>) {
        if self.frames.capacity() >= self.frames.len().saturating_add(additional) {
            return (None, Some(spare));
        }
        if spare.capacity() < self.frames.len().saturating_add(additional) {
            return (None, Some(spare));
        }
        let mut spare = spare;
        spare.append(&mut self.frames);
        (Some(core::mem::replace(&mut self.frames, spare)), None)
    }

    /// Whether installing `additional` more table frames would
    /// allocate under the paging lock.
    fn frames_storage_short(&self, additional: usize) -> bool {
        self.frames.capacity() < self.frames.len().saturating_add(additional)
    }

    /// Install one 4 KiB leaf from pre-allocated intermediate frames
    /// (`spare`, allocated unlocked at claim time). The caller has
    /// reserved frames-storage capacity for every frame this can
    /// consume, so nothing here allocates. `NotMapped` if a leaf
    /// already exists; `NoMemory` if `spare` ran dry (a peer's
    /// install changed the tree shape since the claim count).
    fn map_page_prealloc(
        &mut self,
        iova: u64,
        phys: u64,
        perms: IommuPerms,
        spare: &mut alloc::vec::Vec<u64>,
    ) -> Result<(), IoError> {
        let mut table = self.root;
        let mut level = PT_LEVELS;
        while level > 1 {
            let idx = pt_index(iova, level);
            let pte = Self::load(table, idx);
            table = if self.format.present(pte) {
                pte & PTE_OA_MASK
            } else {
                let next = spare.pop().ok_or(IoError::NoMemory)?;
                debug_assert!(self.frames.len() < self.frames.capacity());
                self.frames.push(next);
                // The zeroed child is visible before the parent points
                // at it (store ordering + clean at allocation).
                core::sync::atomic::fence(Ordering::Release);
                self.store(table, idx, self.format.table_entry(level, next));
                next
            };
            level -= 1;
        }
        let idx = pt_index(iova, 1);
        if self.format.present(Self::load(table, idx)) {
            return Err(IoError::NotMapped);
        }
        self.store(table, idx, self.format.leaf_entry(phys, perms));
        Ok(())
    }

    /// Clear one leaf; `true` if it was present. Intermediate tables are
    /// kept until the domain is destroyed, so a concurrent walk never
    /// follows a freed table (Linux frees them only through the gather
    /// freelist after the IOTLB sync).
    fn unmap_page(&mut self, iova: u64) -> bool {
        let mut table = self.root;
        let mut level = PT_LEVELS;
        while level > 1 {
            let pte = Self::load(table, pt_index(iova, level));
            if !self.format.present(pte) {
                return false;
            }
            table = pte & PTE_OA_MASK;
            level -= 1;
        }
        let idx = pt_index(iova, 1);
        let present = self.format.present(Self::load(table, idx));
        if present {
            self.store(table, idx, 0);
        }
        present
    }
}

/// Free pre-allocated page-table frames that were never installed.
/// Runs with no paging lock held.
fn free_table_frames(frames: alloc::vec::Vec<u64>) {
    for phys in frames {
        free_table_frame(phys);
    }
}

/// Free a frame of [`IoPageTable::alloc_table_frame`] that no table uses.
fn free_table_frame(phys: u64) {
    let phys = narf_memory::PhysAddr::new(phys);
    narf_memory::vmstat::count_secondary_tables(phys, -1, true);
    narf_memory::free_pages(narf_memory::PhysFrame::new(phys), 0);
}

/// Allocate `count` zeroed page-table frames with no lock held. On
/// failure the frames already taken are freed before returning.
fn alloc_table_frames(coherent: bool, count: usize) -> Result<alloc::vec::Vec<u64>, IoError> {
    let mut frames = alloc::vec::Vec::new();
    if frames.try_reserve_exact(count).is_err() {
        return Err(IoError::NoMemory);
    }
    for _ in 0..count {
        match IoPageTable::alloc_table_frame(coherent) {
            Ok(phys) => frames.push(phys),
            Err(e) => {
                free_table_frames(frames);
                return Err(e);
            }
        }
    }
    Ok(frames)
}

impl Drop for IoPageTable {
    fn drop(&mut self) {
        for &phys in &self.frames {
            free_table_frame(phys);
        }
    }
}

/// Attachment lifecycle of one requester in a domain. `Pending` is
/// claimed under the paging lock before the backend attach (a
/// hardware invalidation wait) runs unlocked; `Detaching` likewise
/// brackets the backend detach. A second attach/detach of the same
/// requester while either is in flight is refused rather than
/// racing the hardware operation.
#[derive(Copy, Clone, Debug, PartialEq, Eq)]
enum AttachState {
    Pending,
    Live,
    Detaching,
}

/// Live per-domain translation state.
#[derive(Debug)]
struct Paging {
    hw: HwRef,
    pt: IoPageTable,
    iova: crate::iova::IovaAllocator,
    iova_bits: u8,
    retain_tables: bool,
    attached: TcbVec<(Bdf, AttachState)>,
    /// For a unit that [`IommuHw::holds_mappings`]: which of the domains it
    /// has had under this ID it has now, or 0 while it has none. Every one
    /// starts with the mappings that are live at that moment.
    on_unit: u64,
    /// The last value of `on_unit` other than 0.
    unit_domains: u64,
}

#[derive(Clone, Copy)]
struct HwRef(&'static dyn IommuHw);

impl fmt::Debug for HwRef {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        f.write_str(self.0.name())
    }
}

impl Paging {
    fn new(hw: &'static dyn IommuHw) -> Result<Self, IoError> {
        let pt = IoPageTable::new(hw.format(), hw.coherent_walk())?;
        let iova_bits = hw.iova_bits().clamp(32, PT_IOVA_BITS);
        let mut iova = crate::iova::IovaAllocator::new(1, 1u64 << (iova_bits - 12));
        // Linux `iommu_dma_get_resv_regions` / vendor `get_resv_regions`:
        // the x86 interrupt window 0xfee0_0000..=0xfeef_ffff is never DMA
        // (AMD `MSI_RANGE_START/END`, Intel `IOAPIC_RANGE_START/END`).
        iova.reserve(0xfee0_0000 >> 12, 0xfeef_ffff >> 12);
        if hw.format() == PageTableFormat::AmdV1 {
            // AMD `HT_RANGE_START/END`: HyperTransport reserved window.
            iova.reserve(0xfd_0000_0000 >> 12, 0xff_ffff_ffff >> 12);
        }
        Ok(Self {
            hw: HwRef(hw),
            pt,
            iova,
            iova_bits,
            retain_tables: false,
            attached: TcbVec::new(),
            on_unit: 0,
            unit_domains: 0,
        })
    }

    /// Keep `range` out of the DMA addresses (Linux
    /// `iova_reserve_iommu_regions`). Fails when a mapping of the domain is
    /// there already: the requester that joins could not use it.
    fn reserve_range(&mut self, range: ReservedRange) -> Result<(), IoError> {
        let pages = 1u64 << (self.iova_bits - 12);
        let (lo, hi) = (range.start >> 12, (range.last >> 12).min(pages - 1));
        if lo > hi || self.iova.try_reserve(lo, hi) {
            Ok(())
        } else {
            Err(IoError::DomainMismatch)
        }
    }

    /// Give a unit that holds mappings itself what it does not have yet, after
    /// a requester was attached: `direct` are the identity ranges of that
    /// requester, and `fresh` those of them that no other had before.
    ///
    /// The unit forgets a domain with its last requester, so the first one
    /// that is attached brings all live mappings with it. No mapping may go
    /// meanwhile, or the unit would keep one of freed memory. The caller
    /// holds the domain's lock for that, as Linux holds `mappings_lock`.
    fn send_mappings(
        &mut self,
        domain_id: u16,
        direct: &[DirectMapping],
        fresh: &[DirectMapping],
    ) -> Result<(), IoError> {
        let hw = self.hw.0;
        let first = self.on_unit == 0;
        for m in if first { direct } else { fresh } {
            hw.map_range(domain_id, m.start, m.start, m.end - m.start, m.perms)?;
        }
        if first {
            for (pfn, pages) in self.iova.live_ranges() {
                let iova = pfn << 12;
                let pte = walk(self.pt.format, self.pt.root, iova).ok_or(IoError::NotMapped)?;
                hw.map_range(
                    domain_id,
                    iova,
                    pte & PTE_OA_MASK,
                    pages << 12,
                    self.pt.format.leaf_perms(pte),
                )?;
            }
            self.unit_domains += 1;
            self.on_unit = self.unit_domains;
        }
        Ok(())
    }

    /// `bdf` is not attached any more, or never was.
    fn forget_requester(&mut self, bdf: Bdf) {
        self.attached.retain(|(b, _)| *b != bdf);
        if self.attached.is_empty() {
            self.on_unit = 0;
        }
    }

    /// Validate a direct mapping and reserve its IOVA range (the
    /// claim half of [`Self::map_direct_install`]). Returns the page
    /// count, or `None` for an empty/permless range.
    fn map_direct_claim(&mut self, m: DirectMapping) -> Result<Option<usize>, IoError> {
        if m.end <= m.start || m.perms == IommuPerms::NONE {
            return Ok(None);
        }
        let (lo, hi) = (m.start >> 12, (m.end - 1) >> 12);
        if hi >= 1u64 << (self.iova_bits - 12) {
            return Err(IoError::OutOfIova);
        }
        if m.end - m.start > crate::amd_vi::MAX_DIRECT_MAP_BYTES {
            return Err(IoError::NoMemory);
        }
        if !self.iova.try_reserve(lo, hi) {
            return Err(IoError::DomainMismatch);
        }
        Ok(Some(self.pt.missing_tables_range(lo, hi - lo + 1)))
    }

    /// Install a claimed direct mapping 1:1 from pre-allocated table
    /// frames (pages already mapped identically are kept). Returns whether
    /// a page was new. A request-based backend gets the range afterwards,
    /// from [`Self::send_mappings`].
    fn map_direct_install(
        &mut self,
        m: DirectMapping,
        spare: &mut alloc::vec::Vec<u64>,
    ) -> Result<bool, IoError> {
        let (lo, hi) = (m.start >> 12, (m.end - 1) >> 12);
        let mut fresh = false;
        for pfn in lo..=hi {
            let iova = pfn << 12;
            if let Some(pte) = walk(self.pt.format, self.pt.root, iova) {
                if pte & PTE_OA_MASK == iova {
                    continue;
                }
                return Err(IoError::DomainMismatch);
            }
            self.pt.map_page_prealloc(iova, iova, m.perms, spare)?;
            fresh = true;
        }
        Ok(fresh)
    }
}

/// The turn to change who is attached to a domain whose mappings its unit
/// holds (Linux `group->mutex`): the unit makes and drops such a domain with
/// its requesters, so what one attach has to send depends on the others.
struct MembershipTurn<'a>(&'a core::sync::atomic::AtomicBool);

impl<'a> MembershipTurn<'a> {
    fn take(taken: &'a core::sync::atomic::AtomicBool) -> Self {
        while taken.swap(true, Ordering::Acquire) {
            narf_lib::sync::service_masked_spin();
            core::hint::spin_loop();
        }
        Self(taken)
    }
}

impl Drop for MembershipTurn<'_> {
    fn drop(&mut self) {
        self.0.store(false, Ordering::Release);
    }
}

/// Per-domain IOVA → phys page-table state.
///
/// In `Disabled` / `Identity` mode the domain is a thin counter — every
/// `map` returns `iova == phys`. In [`IommuMode::PerDomain`] the first
/// `map`/`attach` builds a page table in the registered backend's
/// [`PageTableFormat`] and an [`crate::iova::IovaAllocator`]; `map`
/// then returns a real IOVA and `unmap` runs
/// unmap → invalidate → wait → free IOVA.
#[derive(Debug)]
pub struct IommuDomain {
    /// Per-IOMMU domain ID (16-bit AMD-Vi / Intel VT-d field).
    domain_id: u16,
    /// Number of live `map` operations. Tests assert balance.
    mappings: core::sync::atomic::AtomicUsize,
    /// Attached device count.
    devices: core::sync::atomic::AtomicU32,
    /// Per-domain translation, built lazily in `PerDomain` mode.
    paging: IrqSafeSpinLock<Option<Paging>>,
    /// Taken by a [`MembershipTurn`].
    membership: core::sync::atomic::AtomicBool,
}

impl IommuDomain {
    /// Build a fresh domain with the given 16-bit ID. Per-domain
    /// callers normally use [`default_domain`], which allocates a
    /// never-recycled ID.
    pub const fn new(domain_id: u16) -> Self {
        IommuDomain {
            domain_id,
            mappings: core::sync::atomic::AtomicUsize::new(0),
            devices: core::sync::atomic::AtomicU32::new(0),
            paging: IrqSafeSpinLock::new(None),
            membership: core::sync::atomic::AtomicBool::new(false),
        }
    }

    #[inline]
    pub fn domain_id(&self) -> u16 {
        self.domain_id
    }

    #[inline]
    pub fn mapping_count(&self) -> usize {
        self.mappings.load(Ordering::Relaxed)
    }

    #[inline]
    pub fn device_count(&self) -> u32 {
        self.devices.load(Ordering::Relaxed)
    }

    /// Physical address of this domain's top-level table, once
    /// per-domain translation is live.
    pub fn page_table_root(&self) -> Option<(PageTableFormat, u64)> {
        self.paging
            .lock()
            .as_ref()
            .map(|p| (p.pt.format, p.pt.root))
    }

    /// Software translation of `iova` through this domain's table
    /// (`None` when not present). Page offset is preserved.
    pub fn translate(&self, iova: u64) -> Option<(u64, IommuPerms)> {
        let guard = self.paging.lock();
        let p = guard.as_ref()?;
        let pte = walk(p.pt.format, p.pt.root, iova)?;
        Some((
            (pte & PTE_OA_MASK) | (iova & 0xFFF),
            p.pt.format.leaf_perms(pte),
        ))
    }

    /// IOVA pages parked because their invalidation did not complete.
    pub fn quarantined_pages(&self) -> u64 {
        self.paging
            .lock()
            .as_ref()
            .map_or(0, |p| p.iova.quarantined_pages())
    }

    /// Build the per-domain paging state if absent. The page table
    /// (root frame, IOVA allocator) is allocated with no paging lock
    /// held and installed under it; a racing builder's loser state
    /// is dropped unlocked. Claim/install, like every operation
    /// below: allocation and hardware waits never run under the
    /// paging lock, because both can take locks (allocator drain /
    /// compaction, backend command queues) whose holders may be
    /// waiting for this lock — and a flush wait with IRQs masked by
    /// the lock cannot take its own completion interrupt.
    fn ensure_paging(&self) -> Result<(), IoError> {
        if self.domain_id == 0 {
            return Err(IoError::DomainMismatch);
        }
        if self.paging.lock().is_some() {
            return Ok(());
        }
        let hw = backend().ok_or(IoError::NotMapped)?;
        let built = Paging::new(hw)?;
        let loser = {
            let mut guard = self.paging.lock();
            if guard.is_none() {
                *guard = Some(built);
                None
            } else {
                Some(built)
            }
        };
        drop(loser);
        Ok(())
    }

    /// The backend and page-table root of the live paging state.
    fn paging_hw_root(&self) -> Option<(&'static dyn IommuHw, u64)> {
        self.paging.lock().as_ref().map(|p| (p.hw.0, p.pt.root))
    }

    /// Test probe: whether the paging lock is currently held (by
    /// anyone). Backends record this from their attach/flush
    /// callbacks to prove those waits run unlocked.
    #[doc(hidden)]
    pub fn paging_lock_held_for_test(&self) -> bool {
        self.paging.try_lock().is_none()
    }

    /// Attachment state of `bdf` in this domain, if claimed.
    fn attach_state(&self, bdf: Bdf) -> Option<AttachState> {
        self.paging
            .lock()
            .as_ref()
            .and_then(|p| p.attached.iter().find(|(b, _)| *b == bdf).map(|(_, s)| *s))
    }

    /// Install pre-allocated table frames for `pages` leaves starting
    /// at `pfn`, growing the frames storage from `storage` (allocated
    /// unlocked) when needed. `Err(())` means the storage spare was
    /// too small and nothing was installed: allocate a bigger spare
    /// unlocked and retry. The emptied old storage, if swapped, is
    /// returned for freeing unlocked.
    fn install_leaves(
        &self,
        pfn: u64,
        phys_base: u64,
        pages: u64,
        perms: IommuPerms,
        spare: &mut alloc::vec::Vec<u64>,
        storage: &mut Option<TcbVec<u64>>,
    ) -> Result<Result<(), IoError>, ()> {
        let mut guard = self.paging.lock();
        let Some(p) = guard.as_mut() else {
            return Ok(Err(IoError::NotMapped));
        };
        let missing = p.pt.missing_tables_range(pfn, pages);
        if missing > spare.len() {
            // The tree shape changed since the claim count (a peer
            // installed tables this range now shares, or the claim
            // undercounted shared intermediates): top up unlocked.
            return Err(());
        }
        let mut old_storage = None;
        if p.pt.frames_storage_short(missing) {
            let Some(spare_storage) = storage.take() else {
                return Err(());
            };
            let (old, back) = p.pt.adopt_frames_storage(spare_storage, missing);
            *storage = back;
            if p.pt.frames_storage_short(missing) {
                return Err(());
            }
            old_storage = old;
        }
        let mut result = Ok(());
        for i in 0..pages {
            if let Err(e) =
                p.pt.map_page_prealloc((pfn + i) << 12, phys_base + (i << 12), perms, spare)
            {
                result = Err(e);
                break;
            }
        }
        drop(guard);
        drop(old_storage);
        Ok(result)
    }

    /// Claim `pfn`'s range for teardown and clear its leaves under
    /// the paging lock. Returns `(pages, hw)` for the unlocked
    /// invalidation in [`Self::finish_teardown`], or `None` when the
    /// range is absent, pending, already tearing down, or
    /// quarantined. `rollback` additionally claims a still-pending
    /// range (the map path unwinding its own claim).
    fn claim_teardown(&self, pfn: u64, rollback: bool) -> Option<(u64, &'static dyn IommuHw)> {
        let mut guard = self.paging.lock();
        let p = guard.as_mut()?;
        let pages = if rollback {
            p.iova.claim_rollback(pfn)?
        } else {
            p.iova.claim_teardown(pfn)?
        };
        for i in 0..pages {
            p.pt.unmap_page((pfn + i) << 12);
        }
        Some((pages, p.hw.0))
    }

    /// Invalidate a claimed teardown with no paging lock held, then
    /// free or quarantine the IOVA under it. Linux
    /// `__iommu_dma_unmap` (strict): `iommu_unmap_fast` →
    /// `iommu_iotlb_sync` → `iommu_dma_free_iova`. A failed flush
    /// quarantines the IOVA instead of freeing it.
    fn finish_teardown(
        &self,
        pfn: u64,
        pages: u64,
        hw: &'static dyn IommuHw,
    ) -> Result<(), IoError> {
        // PTE stores are globally visible before the invalidation
        // command is queued (invariant #4 style ordering).
        core::sync::atomic::fence(Ordering::SeqCst);
        let result = hw
            .unmap_range(self.domain_id, pfn << 12, pages << 12)
            .and_then(|()| hw.flush_iotlb(self.domain_id, pfn << 12, pages << 12));
        let mut guard = self.paging.lock();
        if let Some(p) = guard.as_mut() {
            match result {
                Ok(()) => {
                    p.iova.free(pfn);
                }
                Err(_) => {
                    p.iova.quarantine(pfn);
                }
            }
        }
        result
    }

    /// Roll back a claimed map range: claim its teardown, clear any
    /// leaves installed, and invalidate unlocked. A range whose
    /// leaves were never installed needs no invalidation; its IOVA
    /// is freed directly.
    fn rollback_map(&self, pfn: u64, installed: bool) -> Result<(), IoError> {
        match self.claim_teardown(pfn, true) {
            Some((pages, hw)) => {
                if installed {
                    self.finish_teardown(pfn, pages, hw)
                } else {
                    let mut guard = self.paging.lock();
                    if let Some(p) = guard.as_mut() {
                        p.iova.free(pfn);
                    }
                    Ok(())
                }
            }
            None => Ok(()),
        }
    }

    /// Attach a device to this domain. In identity mode this is
    /// bookkeeping. In per-domain mode the backend points the device's
    /// DTE / context entry at this domain's page-table root and
    /// invalidates its cached entry before this returns (Linux
    /// `amd_iommu_attach_device` / `intel_iommu_attach_device`). A
    /// device already attached to any domain is `DomainMismatch`.
    /// The requester is claimed (`Pending`) under the paging lock;
    /// direct-mapping table frames and the backend attach wait run
    /// with it released.
    pub fn attach(&self, bdf: Bdf) -> Result<(), IoError> {
        if mode() == IommuMode::Blocked || pre_init_blocked() {
            return Err(IoError::NotMapped);
        }
        if mode() == IommuMode::PerDomain {
            self.ensure_paging()?;
            let (hw, root) = self.paging_hw_root().ok_or(IoError::NotMapped)?;
            // Backend queries (they allocate their answer) unlocked.
            let reserved = hw.reserved_ranges(bdf)?;
            let direct = hw.direct_mappings(bdf);
            let _turn = hw
                .holds_mappings()
                .then(|| MembershipTurn::take(&self.membership));
            // The direct mappings that were not in the domain yet.
            let mut fresh = alloc::vec::Vec::with_capacity(direct.len());
            // Pre-reserve registry storage unlocked so the claim
            // pushes below do not allocate under either lock.
            tcb_reserve_outside_lock(&ATTACHED, 1);
            let mut attached_storage: Option<TcbVec<(Bdf, AttachState)>> = None;
            let mut claim_attempts = 0u32;
            loop {
                claim_attempts += 1;
                let claim = {
                    let mut guard = self.paging.lock();
                    let Some(p) = guard.as_mut() else {
                        return Err(IoError::NotMapped);
                    };
                    if p.attached.iter().any(|(b, _)| *b == bdf) {
                        return Err(IoError::DomainMismatch);
                    }
                    let mut attached = ATTACHED.lock();
                    if attached.iter().any(|(b, _)| *b == bdf) {
                        return Err(IoError::DomainMismatch);
                    }
                    if claim_attempts < 4
                        && (attached.len() >= attached.capacity()
                            || p.attached.len() >= p.attached.capacity())
                    {
                        // A peer consumed the reservation; grow
                        // unlocked and re-claim. Bounded: after a
                        // few attempts (or under heap exhaustion,
                        // where the reservation cannot be made) the
                        // push below takes the old allocating path
                        // rather than spinning.
                        None
                    } else {
                        attached.push((bdf, self.domain_id));
                        p.attached.push((bdf, AttachState::Pending));
                        Some(())
                    }
                };
                if claim.is_some() {
                    break;
                }
                tcb_reserve_outside_lock(&ATTACHED, 1);
                // Grow the domain's attached storage the same way:
                // swap in a bigger vec allocated unlocked.
                if attached_storage.is_none() {
                    let len = self.paging.lock().as_ref().map_or(0, |p| p.attached.len());
                    let mut spare = TcbVec::new();
                    if spare
                        .try_reserve_exact(len.saturating_mul(2).max(4))
                        .is_ok()
                    {
                        attached_storage = Some(spare);
                    }
                }
                if let Some(spare) = attached_storage.take() {
                    let old = {
                        let mut guard = self.paging.lock();
                        match guard.as_mut() {
                            Some(p)
                                if spare.capacity() > p.attached.len()
                                    && p.attached.len() >= p.attached.capacity() =>
                            {
                                let mut spare = spare;
                                spare.append(&mut p.attached);
                                Some(core::mem::replace(&mut p.attached, spare))
                            }
                            _ => None,
                        }
                    };
                    drop(old);
                }
            }
            // Direct mappings: claim each range, allocate its table
            // frames unlocked, install under the lock.
            let direct_result = (|| -> Result<(), IoError> {
                for range in reserved {
                    let mut guard = self.paging.lock();
                    let p = guard.as_mut().ok_or(IoError::NotMapped)?;
                    p.reserve_range(range)?;
                }
                for &m in &direct {
                    let missing = {
                        let mut guard = self.paging.lock();
                        let Some(p) = guard.as_mut() else {
                            return Err(IoError::NotMapped);
                        };
                        match p.map_direct_claim(m)? {
                            Some(missing) => missing,
                            None => continue,
                        }
                    };
                    let coherent = self.paging.lock().as_ref().is_some_and(|p| p.pt.coherent);
                    // Exact intermediate-table count from the claim;
                    // unused frames (a peer installed some) are
                    // freed unlocked.
                    let worst = missing;
                    let mut spare = alloc_table_frames(coherent, worst)?;
                    let mut storage = None;
                    let result = loop {
                        match self.install_direct(m, &mut spare, &mut storage) {
                            Ok(result) => break result,
                            Err(()) => {
                                // Frames-storage spare too small:
                                // allocate a bigger one unlocked.
                                let len =
                                    self.paging.lock().as_ref().map_or(0, |p| p.pt.frames.len());
                                let mut bigger = TcbVec::new();
                                if bigger
                                    .try_reserve_exact(len.saturating_add(worst).max(16))
                                    .is_err()
                                {
                                    break Err(IoError::NoMemory);
                                }
                                storage = Some(bigger);
                            }
                        }
                    };
                    free_table_frames(spare);
                    if result? {
                        fresh.push(m);
                    }
                }
                Ok(())
            })();
            if let Err(e) = direct_result {
                self.release_attach_claim(bdf, false);
                return Err(e);
            }
            core::sync::atomic::fence(Ordering::SeqCst);
            // Hardware attach + invalidation wait, unlocked.
            if let Err(error) = hw.attach(bdf, self.domain_id, root, PT_LEVELS) {
                self.release_attach_claim(bdf, error == IoError::Timeout);
                return Err(error);
            }
            if hw.holds_mappings() {
                let sent = match self.paging.lock().as_mut() {
                    Some(p) => p.send_mappings(self.domain_id, &direct, &fresh),
                    None => Err(IoError::NotMapped),
                };
                if let Err(error) = sent {
                    let blocked = hw.detach(bdf, self.domain_id).is_ok();
                    self.release_attach_claim(bdf, !blocked);
                    return Err(error);
                }
            }
            {
                let mut guard = self.paging.lock();
                if let Some(p) = guard.as_mut() {
                    if let Some(slot) = p.attached.iter_mut().find(|(b, _)| *b == bdf) {
                        slot.1 = AttachState::Live;
                    }
                }
            }
        }
        self.devices.fetch_add(1, Ordering::Relaxed);
        Ok(())
    }

    /// Install one claimed direct mapping; `Err(())` asks the caller
    /// for a bigger frames-storage spare (nothing installed yet is
    /// not guaranteed for direct ranges — already-identical pages
    /// are kept and re-installing them is a no-op, so retry is
    /// idempotent).
    fn install_direct(
        &self,
        m: DirectMapping,
        spare: &mut alloc::vec::Vec<u64>,
        storage: &mut Option<TcbVec<u64>>,
    ) -> Result<Result<bool, IoError>, ()> {
        let mut guard = self.paging.lock();
        let Some(p) = guard.as_mut() else {
            return Ok(Err(IoError::NotMapped));
        };
        if p.pt.frames_storage_short(spare.len()) {
            let Some(spare_storage) = storage.take() else {
                return Err(());
            };
            let (old, back) = p.pt.adopt_frames_storage(spare_storage, spare.len());
            *storage = back;
            if p.pt.frames_storage_short(spare.len()) {
                return Err(());
            }
            drop(guard);
            drop(old);
            guard = self.paging.lock();
            let Some(p) = guard.as_mut() else {
                return Ok(Err(IoError::NotMapped));
            };
            return Ok(p.map_direct_install(m, spare));
        }
        Ok(p.map_direct_install(m, spare))
    }

    /// Undo an attach claim after a failed direct-map install or
    /// backend attach. `retain` keeps the tables leak-on-drop when
    /// the hardware may still walk them (attach timeout).
    fn release_attach_claim(&self, bdf: Bdf, retain: bool) {
        {
            let mut guard = self.paging.lock();
            if let Some(p) = guard.as_mut() {
                p.retain_tables |= retain;
                p.forget_requester(bdf);
            }
        }
        ATTACHED.lock().retain(|(b, _)| *b != bdf);
    }

    /// Inverse of [`Self::attach`]. In per-domain mode the backend
    /// blocks the device and flushes its device entry + IOTLB before the
    /// device is forgotten. The requester is claimed (`Detaching`)
    /// under the paging lock; the backend detach wait runs unlocked,
    /// and a failed detach restores the live claim.
    pub fn detach(&self, bdf: Bdf) -> Result<(), IoError> {
        let holds_mappings = self
            .paging_hw_root()
            .is_some_and(|(hw, _)| hw.holds_mappings());
        let _turn = holds_mappings.then(|| MembershipTurn::take(&self.membership));
        let claimed = {
            let mut guard = self.paging.lock();
            match guard.as_mut() {
                Some(p) => match p.attached.iter_mut().find(|(b, _)| *b == bdf) {
                    Some(slot) if slot.1 == AttachState::Live => {
                        slot.1 = AttachState::Detaching;
                        Some(p.hw.0)
                    }
                    _ => return Err(IoError::NotMapped),
                },
                None => None,
            }
        };
        if let Some(hw) = claimed {
            if let Err(e) = hw.detach(bdf, self.domain_id) {
                let mut guard = self.paging.lock();
                if let Some(p) = guard.as_mut() {
                    if let Some(slot) = p.attached.iter_mut().find(|(b, _)| *b == bdf) {
                        slot.1 = AttachState::Live;
                    }
                }
                return Err(e);
            }
            {
                let mut guard = self.paging.lock();
                if let Some(p) = guard.as_mut() {
                    p.forget_requester(bdf);
                }
            }
            ATTACHED.lock().retain(|(b, _)| *b != bdf);
        }
        let prev = self.devices.fetch_sub(1, Ordering::Relaxed);
        if prev == 0 {
            self.devices.fetch_add(1, Ordering::Relaxed);
            return Err(IoError::NotMapped);
        }
        Ok(())
    }

    /// Map `len` bytes at host-physical `phys` into IOVA `iova`
    /// with the given perms. Identity mode requires
    /// `iova == phys` (or `iova == 0` meaning "let the IOMMU pick"
    /// — we resolve that to `phys` too). Per-domain mode: `iova == 0`
    /// allocates an IOVA (see [`Self::map_below`]); a non-zero `iova`
    /// must be free and page-aligned with the same page offset as
    /// `phys`. Returns the actual IOVA the caller should hand to the
    /// device.
    /// On `Timeout`, the caller must keep the backing frames pinned.
    pub fn map(&self, iova: u64, phys: u64, len: u64, perms: IommuPerms) -> Result<u64, IoError> {
        if len == 0 {
            return Err(IoError::NotMapped);
        }
        if perms == IommuPerms::NONE {
            return Err(IoError::NotMapped);
        }
        if pre_init_blocked() {
            return Err(IoError::NotMapped);
        }
        let resolved = match mode() {
            IommuMode::Disabled => phys,
            IommuMode::Identity => {
                // In identity mode the IOVA *is* the physical
                // address. `iova == 0` means "let the IOMMU pick".
                if iova != 0 && iova != phys {
                    return Err(IoError::NotMapped);
                }
                phys
            }
            IommuMode::PerDomain => return self.map_paged(iova, phys, len, perms, u64::MAX, false),
            IommuMode::Blocked => return Err(IoError::NotMapped),
        };
        self.mappings.fetch_add(1, Ordering::Relaxed);
        Ok(resolved)
    }

    /// Per-domain `map` with an IOVA allocated so the whole range lies at
    /// or below `dma_mask` (Linux `iommu_dma_alloc_iova`). For PCI
    /// devices (`pci = true`) a 32-bit IOVA is tried first, as Linux does
    /// unless `iommu.forcedac`. Outside `PerDomain` this is
    /// [`Self::map`] with `iova = 0`. A timeout has the same backing
    /// lifetime requirements as [`Self::map`].
    pub fn map_below(
        &self,
        phys: u64,
        len: u64,
        perms: IommuPerms,
        dma_mask: u64,
        pci: bool,
    ) -> Result<u64, IoError> {
        if mode() != IommuMode::PerDomain {
            return self.map(0, phys, len, perms);
        }
        if len == 0 || perms == IommuPerms::NONE {
            return Err(IoError::NotMapped);
        }
        self.map_paged(0, phys, len, perms, dma_mask, pci)
    }

    fn map_paged(
        &self,
        iova: u64,
        phys: u64,
        len: u64,
        perms: IommuPerms,
        dma_mask: u64,
        pci: bool,
    ) -> Result<u64, IoError> {
        let offset = phys & 0xFFF;
        let pages = (offset.checked_add(len).ok_or(IoError::OutOfIova)?).div_ceil(4096);
        let phys_base = phys & !0xFFF;
        self.ensure_paging()?;
        // Claim: allocate the IOVA (pending) and count the table
        // frames the install needs, under the paging lock. Nothing
        // here waits on hardware or the frame allocator; the claim
        // makes the range unreusable and un-unmappable until it is
        // published live or rolled back.
        let (pfn, missing, coherent, hw) = {
            let mut guard = self.paging.lock();
            let p = guard.as_mut().ok_or(IoError::NotMapped)?;
            let pfn = if iova != 0 {
                if iova & 0xFFF != offset || !p.iova.alloc_fixed(iova >> 12, pages) {
                    return Err(IoError::OutOfIova);
                }
                iova >> 12
            } else {
                let limit = dma_mask >> 12;
                let low = if pci && limit > (u32::MAX as u64 >> 12) {
                    p.iova.alloc(pages, u32::MAX as u64 >> 12, true)
                } else {
                    None
                };
                low.or_else(|| p.iova.alloc(pages, limit, true))
                    .ok_or(IoError::OutOfIova)?
            };
            let missing = p.pt.missing_tables_range(pfn, pages);
            (pfn, missing, p.pt.coherent, p.hw.0)
        };
        // Allocate the intermediate table frames unlocked.
        let mut spare = match alloc_table_frames(coherent, missing) {
            Ok(spare) => spare,
            Err(e) => {
                let _ = self.rollback_map(pfn, false);
                return Err(e);
            }
        };
        // Install the leaves under the lock, from pre-allocated
        // frames and pre-reserved frames storage.
        let mut storage: Option<TcbVec<u64>> = None;
        let installed = loop {
            match self.install_leaves(pfn, phys_base, pages, perms, &mut spare, &mut storage) {
                Ok(result) => break result,
                Err(()) => {
                    // Spare table frames or frames storage ran short
                    // (tree shape changed since the claim): top up
                    // unlocked and retry. Leaves may be partially
                    // installed; re-installing an identical leaf is
                    // refused by `map_page_prealloc`, so first clear
                    // this range's leaves under the lock — the range
                    // is still pending and unpublished, so no device
                    // can be translating through them yet beyond what
                    // the rollback invalidation below covers.
                    let (need_tables, frames_len) = {
                        let mut guard = self.paging.lock();
                        match guard.as_mut() {
                            Some(p) => {
                                for i in 0..pages {
                                    p.pt.unmap_page((pfn + i) << 12);
                                }
                                let need = p.pt.missing_tables_range(pfn, pages);
                                (need, p.pt.frames.len())
                            }
                            None => (0, 0),
                        }
                    };
                    if need_tables > spare.len() {
                        match alloc_table_frames(coherent, need_tables - spare.len()) {
                            Ok(mut more) => spare.append(&mut more),
                            Err(e) => break Err(e),
                        }
                    }
                    let mut bigger = TcbVec::new();
                    if bigger
                        .try_reserve_exact(frames_len.saturating_add(need_tables).max(16))
                        .is_err()
                    {
                        break Err(IoError::NoMemory);
                    }
                    storage = Some(bigger);
                }
            }
        };
        free_table_frames(spare);
        if let Err(e) = installed {
            // Undo the pages already made visible: clear, invalidate
            // unlocked, then release (or quarantine) the IOVA. A
            // teardown error outranks the install error: it means a
            // translation may still be live.
            self.rollback_map(pfn, true)?;
            return Err(e);
        }
        core::sync::atomic::fence(Ordering::SeqCst);
        // Publish to request-based backends and sync caching-mode
        // units, unlocked: both may wait on hardware completion.
        // A unit that holds mappings itself and has no such domain now gets
        // this one with the others, when a requester is attached.
        let holds_mappings = hw.holds_mappings();
        let sent_to = if holds_mappings {
            self.paging.lock().as_ref().map_or(0, |p| p.on_unit)
        } else {
            0
        };
        let mut published = Ok(());
        if !holds_mappings || sent_to != 0 {
            published = hw.map_range(self.domain_id, pfn << 12, phys_base, pages << 12, perms);
        }
        let published =
            published.and_then(|()| hw.sync_map(self.domain_id, pfn << 12, pages << 12));
        if let Err(e) = published {
            self.rollback_map(pfn, true)?;
            return Err(e);
        }
        let live = {
            let mut guard = self.paging.lock();
            guard.as_mut().ok_or(IoError::NotMapped).and_then(|p| {
                // A requester was attached since: what it brought did not
                // include this mapping, which was not live yet.
                if p.on_unit != 0 && p.on_unit != sent_to {
                    hw.map_range_again(self.domain_id, pfn << 12, phys_base, pages << 12, perms)?;
                }
                if p.iova.mark_live(pfn) {
                    Ok(())
                } else {
                    Err(IoError::NotMapped)
                }
            })
        };
        if let Err(e) = live {
            self.rollback_map(pfn, true)?;
            return Err(e);
        }
        self.mappings.fetch_add(1, Ordering::Relaxed);
        Ok((pfn << 12) | offset)
    }

    /// Unmap the mapping that starts at IOVA `iova`. Identity mode
    /// just decrements the counter. Per-domain mode claims the range
    /// and clears the PTEs under the paging lock, invalidates the
    /// IOTLB and waits for completion with the lock released, and
    /// only then frees the IOVA; if the invalidation fails the IOVA
    /// is quarantined and the error returned — the caller must then
    /// also keep the backing frames out of reuse. `len` is ignored in
    /// per-domain mode: the allocator records the mapping's size
    /// (Linux `iova_size`).
    pub fn unmap(&self, iova: u64, _len: u64) -> Result<(), IoError> {
        if mode() == IommuMode::PerDomain {
            let pfn = iova >> 12;
            let (pages, hw) = self.claim_teardown(pfn, false).ok_or(IoError::NotMapped)?;
            self.finish_teardown(pfn, pages, hw)?;
        }
        let prev = self.mappings.fetch_sub(1, Ordering::Relaxed);
        if prev == 0 {
            self.mappings.fetch_add(1, Ordering::Relaxed);
            return Err(IoError::NotMapped);
        }
        Ok(())
    }
}

impl Drop for IommuDomain {
    fn drop(&mut self) {
        // A domain with attached devices must not lose its tables: the
        // hardware may still walk them. Leak instead (fail closed).
        let paging = self.paging.lock().take();
        if let Some(p) = paging {
            if p.retain_tables || !p.attached.is_empty() {
                core::mem::forget(p);
            }
        }
    }
}

/// Free-function map for code that doesn't yet hold an
/// `IommuDomain`. Identity mode: returns `phys`. Per-domain mode maps
/// through `bdf`'s default domain ([`default_domain`]); `NotMapped` if
/// the device has none.
pub fn iommu_map(
    bdf: Bdf,
    iova: u64,
    phys: u64,
    len: u64,
    perms: IommuPerms,
) -> Result<u64, IoError> {
    if len == 0 {
        return Err(IoError::NotMapped);
    }
    if pre_init_blocked() {
        return Err(IoError::NotMapped);
    }
    match mode() {
        IommuMode::Disabled => Ok(phys),
        IommuMode::Identity => {
            if iova != 0 && iova != phys {
                return Err(IoError::NotMapped);
            }
            Ok(phys)
        }
        IommuMode::PerDomain => default_domain_of(bdf)
            .ok_or(IoError::NotMapped)?
            .map(iova, phys, len, perms),
        IommuMode::Blocked => Err(IoError::NotMapped),
    }
}

/// Free-function unmap. In identity mode this is a no-op; in
/// per-domain mode it unmaps from `bdf`'s default domain with the
/// unmap → invalidate → wait → free-IOVA ordering.
pub fn iommu_unmap(bdf: Bdf, iova: u64, len: u64) -> Result<(), IoError> {
    match mode() {
        IommuMode::Disabled | IommuMode::Identity => Ok(()),
        IommuMode::PerDomain => default_domain_of(bdf)
            .ok_or(IoError::NotMapped)?
            .unmap(iova, len),
        // Nothing was ever mapped in Blocked; unmap is a no-op so
        // teardown paths do not fail on a device that never DMA'd.
        IommuMode::Blocked => Ok(()),
    }
}

/// Attach `device` (PCI BDF) to `domain` — mirrors
/// `iommu::attach(domain, device)` in the brief. Forwards to
/// [`IommuDomain::attach`]; the free-function form is the
/// shape drivers see when they get a domain handle from the
/// kernel allocator.
pub fn attach(domain: &IommuDomain, device: Bdf) -> Result<(), IoError> {
    domain.attach(device)
}

/// Inverse of [`attach`].
pub fn detach(domain: &IommuDomain, device: Bdf) -> Result<(), IoError> {
    domain.detach(device)
}
