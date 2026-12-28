// SPDX-License-Identifier: GPL-2.0-or-later
// SPDX-FileCopyrightText: NARF contributors
// Linux kernel credits: see LICENSES.md.

//! PCID-based domain enforcer — x86_64 fallback when CR4.PKS is
//! unavailable (AMD silicon, pre-SPR Intel).
//!
//! ## Model
//!
//! Each of the 16 NARF driver domains is mapped to a hardware PCID:
//!
//!   `PCID(domain) = domain + 1`
//!
//! PCID 0 stays as the "no-PCID-active" default that pre-PCIDE code
//! observed; we never assign it to a domain. Domain 0 (`FRAME`) gets
//! PCID 1, domain 15 gets PCID 16. The architecture allows up to 4096
//! PCIDs; capping at 16 keeps the map 1-to-1 with our domain count and
//! makes CR3 inspection trivial.
//!
//! Each domain has its own PML4: at boot (`setup_pcid_domains`
//! in `frame/`) all 16 domains get kernel-half clones registered
//! here, with a private PDPT installed only in the owning
//! domain's clone (slots 256..=271) and the BPF text/arena slots
//! confined to FRAME+BPF. The registry fallback remains for
//! robustness: a domain with no registered PML4 (clone
//! allocation failed, or PCIDE unavailable and the enforcer
//! reported `Unenforced`) enters on the bootstrap PML4 — the
//! CR3 swap is then nominal, not isolation, and the boot log
//! says so.
//!
//! ## CR3 layout under PCIDE
//!
//! ```text
//!   bit 63           noflush — preserve previous PCID's TLB on write
//!   bits 51..=12     PML4 physical base (4 KiB-aligned)
//!   bits 11..=0      PCID (0..=4095)
//! ```
//!
//! `enter_domain` reads CR3, saves it, writes
//! `(target_pml4 & PML4_MASK) | (pcid as u64) | NOFLUSH`. `exit_domain`
//! writes the saved value back, again with `NOFLUSH` so the inner
//! domain's TLB stays warm for a re-entry.
//!
//! ## State
//!
//!   * Per-domain PML4 clones, private PDPTs and confined shared
//!     slots are installed at boot (above); AP bring-up calls
//!     `enable_pcide` per CPU, and a CPU that declines is
//!     reported rather than silently unenforced.
//!   * Cross-CPU TLB shootdown is `memory::tlb_shootdown`
//!     (PCID/ASID-filtered IPI fan-out).
//!   * Hard-IRQ handlers swap to their declared domain's clone
//!     (`enter_irq_scope`, only from a kernel/domain clone — a
//!     live user root is never stripped, and the skip is counted).
//!   * What PCID cannot express is FRAME closure: the shared
//!     kernel-half slots are in every clone by construction, so
//!     `enter_domain_only` refuses on this backend
//!     (`docs/BOUNDARY_DISCIPLINE.md`). Spatial isolation covers
//!     the private/confined slots, not ordinary kernel memory.

use core::fmt;
use core::sync::atomic::{AtomicBool, AtomicU64, Ordering};
use narf_lib::cpumask::{AtomicCpuMask, CpuMask};

use super::cr;

const PML4_MASK: u64 = 0x000F_FFFF_FFFF_F000; // bits 51..=12
const PCID_MASK: u64 = 0x0000_0000_0000_0FFF; // bits 11..=0
const NOFLUSH: u64 = 1u64 << 63;

const NUM_DOMAINS: usize = 16;

/// "Active" flag — set by `init` once the bootstrap PML4 has been
/// recorded. Until then, `enter_domain` / `save` / `restore` behave as
/// no-ops (returning a sentinel) so very-early-boot code is safe to
/// link against the trait.
static ACTIVE: AtomicBool = AtomicBool::new(false);

/// CPUs capable of the complete process-PCID contract: CR4.PCIDE is enabled
/// and INVPCID can retire an inactive context before tag reuse.
static PROCESS_PCID_CAPABLE: AtomicCpuMask = AtomicCpuMask::new();

/// Global process-PCID gate, finalized only after SMP bring-up proves every
/// online CPU can install and retire a nonzero process tag.
static PROCESS_PCID_READY: AtomicBool = AtomicBool::new(false);

/// Finalize per-process PCID support after the online CPU set is stable.
pub fn finalize_process_pcid(online_cpu_mask: &CpuMask) {
    PROCESS_PCID_READY.store(
        !online_cpu_mask.is_empty()
            && PROCESS_PCID_CAPABLE.contains_all(online_cpu_mask, Ordering::Acquire),
        Ordering::Release,
    );
}

/// Whether every online CPU can safely participate in process-PCID reuse.
#[inline]
pub fn process_pcid_ready() -> bool {
    PROCESS_PCID_READY.load(Ordering::Acquire)
}

/// Number of CPUs that enabled PCIDE and advertise INVPCID.
pub fn process_pcid_cpu_count() -> u64 {
    PROCESS_PCID_CAPABLE.count(Ordering::Acquire) as u64
}

/// Bootstrap PML4 physical address (PML4_MASK bits only). Set by
/// `init`. Used as the fallback when a domain has no registered PML4.
// Read by the trap-entry assembly to enter the neutral FRAME address space
// before any Rust executes. This is a linker-private architecture ABI, not a
// supported Rust interface.
#[unsafe(no_mangle)]
pub(crate) static NARF_X86_FRAME_PML4: AtomicU64 = AtomicU64::new(0);

/// Range of [`NARF_X86_FRAME_PML4`], for `FRAME_TCB` tagging
/// (frame/ `tcb`): trap/syscall/`kernel_switch` entry read it
/// before neutralising rights, in the same prefix as the CR4
/// cache (`cr::tcb_ranges`), so it carries the same key.
pub fn tcb_range() -> (&'static str, u64, u64) {
    (
        "FRAME PML4",
        core::ptr::addr_of!(NARF_X86_FRAME_PML4) as u64,
        core::mem::size_of_val(&NARF_X86_FRAME_PML4) as u64,
    )
}

/// Per-domain PML4 registry. Zero = "no per-domain PML4; fall back to
/// bootstrap." Populated lazily by `set_domain_pml4` once `memory/`
/// can hand back cloned PML4s.
static PER_DOMAIN_PML4: [AtomicU64; NUM_DOMAINS] = [
    AtomicU64::new(0),
    AtomicU64::new(0),
    AtomicU64::new(0),
    AtomicU64::new(0),
    AtomicU64::new(0),
    AtomicU64::new(0),
    AtomicU64::new(0),
    AtomicU64::new(0),
    AtomicU64::new(0),
    AtomicU64::new(0),
    AtomicU64::new(0),
    AtomicU64::new(0),
    AtomicU64::new(0),
    AtomicU64::new(0),
    AtomicU64::new(0),
    AtomicU64::new(0),
];

/// Saved enforcer state — opaque CR3 snapshot.
#[derive(Copy, Clone, PartialEq, Eq, Debug, Default)]
#[repr(transparent)]
pub struct SavedPcid(pub u64);

/// Per-domain rights, mirroring the PKS shape so trait users see the
/// same surface regardless of backend. The rights vocabulary maps to
/// per-PTE flags in the per-domain PML4 once divergent PTs land; today
/// the registry is empty, so rights are observed as ALLOW_ALL.
#[derive(Copy, Clone, Debug, PartialEq, Eq, Default)]
pub struct DomainRights {
    pub no_write: bool,
    pub no_access: bool,
}

impl DomainRights {
    pub const ALLOW_ALL: Self = Self {
        no_write: false,
        no_access: false,
    };
    pub const READ_ONLY: Self = Self {
        no_write: true,
        no_access: false,
    };
    pub const DENY_ALL: Self = Self {
        no_write: true,
        no_access: true,
    };
}

impl fmt::Display for DomainRights {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        match (self.no_access, self.no_write) {
            (true, _) => f.write_str("deny"),
            (false, true) => f.write_str("r-"),
            (false, false) => f.write_str("rw"),
        }
    }
}

/// Enable CR4.PCIDE on the current CPU. Must be called exactly once
/// per CPU before any `enter_domain`/`exit_domain` call on that CPU,
/// and only after CR3 has been written with PCID = 0 (CR4.PCIDE=1
/// while CR3.PCID != 0 is a `#GP`).
///
/// # Safety
/// CPU must support PCID (Intel: CPUID.(EAX=1).ECX[17] = 1; AMD: same
/// bit, exposed since Zen). Caller must have ensured the current CR3
/// has PCID = 0 in its low 12 bits.
pub unsafe fn enable_pcide() {
    // A CPU joining after process tags became live may retain translations
    // from an earlier online epoch. It must flush every context before it is
    // published online again; an incapable CPU must fail before publication.
    let process_pcids_active = process_pcid_ready();
    // CPUID.01H:ECX.PCID[bit 17] reports support. Skip the
    // CR4.PCIDE write entirely on a CPU that doesn't advertise
    // PCID — setting the bit would #GP. All Zen / modern Intel
    // expose this; a missing bit means we're on truly legacy
    // silicon (or a hypervisor masking the feature).
    //
    // SAFETY: `__cpuid` is always legal at CPL=0; leaf 1 exists
    // on every x86_64 CPU.
    // SAFETY: Valid memory or trusted environment
    let leaf1 = unsafe { core::arch::x86_64::__cpuid(1) };
    if leaf1.ecx & (1u32 << 17) == 0 {
        // Record it. Declining is correct -- writing CR4.PCIDE without CPUID
        // support #GPs -- but it leaves this CPU unable to confine: with
        // CR4.PCIDE clear, `enter_domain` returns an inert guard and whatever
        // it was meant to sandbox runs with the kernel's own CR3. That is not
        // hypothetical: under QEMU `-cpu max` + KVM the BSP sees this bit set
        // while APs see it clear, so the machine boots reporting the PCID
        // enforcer while every AP silently enforces nothing.
        mark_pcide_missing();
        assert!(
            !process_pcids_active,
            "cannot online a CPU without PCID after process PCIDs are active"
        );
        return;
    }

    // Intel SDM Vol 3 §4.10.1: setting CR4.PCIDE faults #GP if CR3
    // has any non-zero bits in 11:0. Bootloaders (Limine, real
    // UEFI loaders) sometimes leave the legacy CR3 PWT (bit 3) or
    // PCD (bit 4) bits set; QEMU TCG happens to clear them, which
    // is why this only manifests on real HW. Re-write CR3 with the
    // low 12 bits masked off before enabling PCIDE so the write
    // succeeds. Same physical PML4, just a clean CR3.
    //
    // SAFETY: BSP boot path; caller verified PCID support.
    unsafe {
        let cr3 = cr::read_cr3();
        cr::write_cr3(cr3 & !0xFFFu64);
        let cr4 = cr::read_cr4();
        cr::write_cr4(cr4 | cr::CR4_PCIDE);
    }
    if invpcid_supported() {
        if process_pcids_active {
            // SAFETY: CR4.PCIDE is enabled above and CPUID advertised INVPCID.
            // Type 2 also retires global entries, which is conservative for a
            // CPU rejoining after it may have missed offline shootdowns.
            unsafe { invpcid_all_with_globals() };
        }
        let cpu = crate::current_cpu_id().raw() as usize;
        PROCESS_PCID_CAPABLE.set(cpu, Ordering::AcqRel);
    } else {
        assert!(
            !process_pcids_active,
            "cannot online a CPU without INVPCID after process PCIDs are active"
        );
    }
}

/// Record the bootstrap PML4 phys address (the one CR3 currently
/// references) and arm the enforcer. After this call, `enter_domain`
/// performs a real CR3 swap.
///
/// # Safety
/// Must be called once on the BSP after `enable_pcide` and before any
/// `enter_domain` use. The CR3 read here captures the current PML4 as
/// the fallback for unregistered domains.
pub unsafe fn init() {
    // SAFETY: caller ordering above.
    let cr3 = unsafe { cr::read_cr3() };
    NARF_X86_FRAME_PML4.store(cr3 & PML4_MASK, Ordering::Relaxed);
    ACTIVE.store(true, Ordering::Release);
}

/// Register a per-domain PML4. The address is masked to its 4 KiB
/// frame; the PCID for the domain is implicit (`domain + 1`). Pass
/// `0` to clear the registry slot back to "fall back to bootstrap."
///
/// # Safety
/// `pml4_phys` must be the physical base of a valid 4 KiB-aligned
/// PML4 page mapped writable in the current address space, and its
/// lower-half entries (kernel-shared mappings) must remain
/// bit-identical to the bootstrap PML4 for the same-VA invariant to
/// hold. `domain` must be in 0..=15.
pub unsafe fn set_domain_pml4(domain: u8, pml4_phys: u64) {
    debug_assert!((domain as usize) < NUM_DOMAINS);
    PER_DOMAIN_PML4[domain as usize].store(pml4_phys & PML4_MASK, Ordering::Relaxed);
}

/// Read back the registered PML4 for a domain (0 if unregistered).
/// Used by tests and diagnostics.
pub fn get_domain_pml4(domain: u8) -> u64 {
    debug_assert!((domain as usize) < NUM_DOMAINS);
    PER_DOMAIN_PML4[domain as usize].load(Ordering::Relaxed)
}

/// True after `init()` has run. Tests and the Pks-delegation path
/// consult this to decide whether the swap machinery is live.
pub fn is_active() -> bool {
    ACTIVE.load(Ordering::Acquire)
}

/// Compute the CR3 value that points the current CPU at `domain`'s
/// page tables with the matching PCID and the noflush bit set.
fn cr3_for_domain(domain: u8) -> u64 {
    let pml4 = {
        let registered = PER_DOMAIN_PML4[domain as usize].load(Ordering::Relaxed);
        if registered != 0 {
            registered
        } else {
            NARF_X86_FRAME_PML4.load(Ordering::Relaxed)
        }
    };
    let pcid = (domain as u64 + 1) & PCID_MASK;
    (pml4 & PML4_MASK) | pcid | NOFLUSH
}

/// Snapshot CR3 for later restore.
///
/// # Safety
/// CPL=0; if PCID is enabled, the value will carry the live PCID and
/// the saved value can be written back via `restore`.
#[inline]
pub unsafe fn save() -> SavedPcid {
    // Per-CPU PCIDE gate: a CR3 write with NOFLUSH (bit 63) #GPs when
    // CR4.PCIDE=0, and a hypervisor can leave PCIDE off on some CPUs (see
    // `pcide_enabled`). No PCIDE ⟹ no PCID-tagged CR3 to preserve ⟹ no-op.
    if !is_active() || !pcide_enabled() {
        return SavedPcid(0);
    }
    // SAFETY: CR3 read at CPL=0.
    SavedPcid(unsafe { cr::read_cr3() })
}

/// The root to run the kernel's own work on: FRAME's in place of another
/// domain's clone, whose foreign slots are unmapped. Any other root stays, a
/// process's above all, whose user half the interrupted code still needs.
///
/// # Safety
/// As [`save`].
#[inline]
pub unsafe fn neutral() -> SavedPcid {
    // SAFETY: the caller's contract.
    let live = unsafe { save() };
    // Domain `d` runs with PCID `d + 1` (`cr3_for_domain`).
    match live.0 & PCID_MASK {
        2..=16 => SavedPcid(cr3_for_domain(0) & !NOFLUSH),
        _ => live,
    }
}

/// Restore a previously-saved CR3. The noflush bit is added so the
/// destination PCID's TLB entries are preserved.
///
/// # Safety
/// `s` must originate from `save` on this CPU during the same CR4.PCIDE
/// epoch (i.e. PCIDE has not been toggled off + on between save and
/// restore).
#[inline]
pub unsafe fn restore(s: SavedPcid) {
    // Per-CPU PCIDE gate (see `save`): NOFLUSH CR3 writes #GP when PCIDE=0.
    if !is_active() || !pcide_enabled() || s.0 == 0 {
        return;
    }
    // SAFETY: write back the snapshot CR3 with NOFLUSH set so the
    // outer domain's TLB does not get nuked.
    // SAFETY: Valid memory or trusted environment
    unsafe {
        cr::write_cr3(s.0 | NOFLUSH);
    }
}

/// Rights probe. Until per-domain PML4 divergence lands, every domain
/// reads as ALLOW_ALL.
///
/// # Safety
/// `domain` must be a valid domain index (`< NUM_DOMAINS`). Once this reads
/// real per-domain page-table state it will also require CR4.PCIDE enabled.
#[inline]
pub unsafe fn get_rights(domain: u8) -> DomainRights {
    debug_assert!((domain as usize) < NUM_DOMAINS);
    DomainRights::ALLOW_ALL
}

/// Rights mutation. Land-site for the future "tighten PTEs in domain N's
/// PML4" path. Today: no-op.
///
/// # Safety
/// `domain` must be a valid domain index (`< NUM_DOMAINS`). Once this mutates
/// real per-domain page-table state it will also require CR4.PCIDE enabled and
/// exclusive access to that domain's PML4.
#[inline]
pub unsafe fn set_rights(domain: u8, _rights: DomainRights) {
    debug_assert!((domain as usize) < NUM_DOMAINS);
}

/// Enter a domain scope: swap CR3 to the target domain's PML4 + PCID.
/// Returns the saved CR3 for `exit_domain`.
///
/// `kernel_domain` is currently advisory — under PCID, only one CR3
/// is live at a time, so the kernel's (FRAME) view is whatever the
/// driver's PML4 inherits in its lower half. Once divergent PML4s land
/// the kernel-domain hint will pick which lower-half template to use.
///
/// # Safety
/// CPL=0; CR4.PCIDE must be enabled (`init` was called). Both domain
/// numbers must be in 0..=15.
#[inline]
pub unsafe fn enter_domain(kernel_domain: u8, driver_domain: u8) -> SavedPcid {
    debug_assert!((kernel_domain as usize) < NUM_DOMAINS);
    debug_assert!((driver_domain as usize) < NUM_DOMAINS);
    // Per-CPU PCIDE gate (see `save`): the CR3 write below sets NOFLUSH, which
    // #GPs when CR4.PCIDE=0. A PCIDE-off CPU can't do PCID isolation anyway, so
    // skip the domain switch (no-op) rather than fault.
    if !is_active() || !pcide_enabled() {
        return SavedPcid(0);
    }
    // SAFETY: CR3 read+write at CPL=0; PCIDE on; PML4 phys mapped.
    let saved = unsafe { cr::read_cr3() };
    let next = cr3_for_domain(driver_domain);
    // SAFETY: see above; NOFLUSH set inside cr3_for_domain.
    unsafe {
        cr::write_cr3(next);
    }
    SavedPcid(saved)
}

/// Exit a domain scope; restore the CR3 captured by `enter_domain`.
///
/// # Safety
/// Same epoch as the matching `enter_domain`.
#[inline]
pub unsafe fn exit_domain(saved: SavedPcid) {
    // SAFETY: see restore.
    unsafe {
        restore(saved);
    }
}

// ── INVPCID instruction wrappers ───────────────────────────────────
//
// Spec: `memory/specification/asid-pcid-isolation.md` §3.1.
//
// Per SDM Vol 2 INVPCID layout: INVPCID r64, m128 — RAX is the
// type field, XMM/m128 carries (PCID in low 12 bits, linear
// address in next 64 bits).

#[repr(C, align(16))]
struct InvpcidDescriptor {
    pcid: u64,
    addr: u64,
}

#[inline]
unsafe fn invpcid_raw(typ: u64, desc: &InvpcidDescriptor) {
    use core::sync::atomic::{compiler_fence, Ordering};

    compiler_fence(Ordering::SeqCst);
    // SAFETY: caller-asserted CPL=0 + INVPCID supported (CPUID(7).EBX[10]).
    unsafe {
        core::arch::asm!(
            "invpcid {t}, [{d}]",
            t = in(reg) typ,
            d = in(reg) desc,
            options(nostack, preserves_flags),
        );
    }
    compiler_fence(Ordering::SeqCst);
}

/// Type 0: invalidate the TLB entry for `addr` tagged with `pcid`.
///
/// # Safety
/// CPL = 0; INVPCID supported.
#[inline]
pub unsafe fn invpcid_addr(pcid: u16, addr: u64) {
    let d = InvpcidDescriptor {
        pcid: pcid as u64 & 0xFFF,
        addr,
    };
    // SAFETY: caller-asserted.
    unsafe {
        invpcid_raw(0, &d);
    }
}

/// Type 1: invalidate every TLB entry tagged with `pcid` on this CPU.
///
/// # Safety
/// CPL = 0; INVPCID supported.
#[inline]
pub unsafe fn invpcid_single(pcid: u16) {
    let d = InvpcidDescriptor {
        pcid: pcid as u64 & 0xFFF,
        addr: 0,
    };
    // SAFETY: caller-asserted.
    unsafe {
        invpcid_raw(1, &d);
    }
}

/// Type 2: invalidate every TLB entry on this CPU including globals.
///
/// # Safety
/// CPL = 0; INVPCID supported.
#[inline]
pub unsafe fn invpcid_all_with_globals() {
    let d = InvpcidDescriptor { pcid: 0, addr: 0 };
    // SAFETY: caller-asserted.
    unsafe {
        invpcid_raw(2, &d);
    }
}

/// Type 3: invalidate every TLB entry on this CPU excluding globals.
///
/// # Safety
/// CPL = 0; INVPCID supported.
#[inline]
pub unsafe fn invpcid_all_without_globals() {
    let d = InvpcidDescriptor { pcid: 0, addr: 0 };
    // SAFETY: caller-asserted.
    unsafe {
        invpcid_raw(3, &d);
    }
}

/// `true` iff the CPU supports the INVPCID instruction
/// (CPUID(7, 0).EBX[10]).
pub fn invpcid_supported() -> bool {
    // SAFETY: leaf 7 always defined.
    let (_, ebx, _, _) = unsafe { crate::x86_64::cpuid::cpuid(7, 0) };
    ebx & (1 << 10) != 0
}

/// CPUs where [`enable_pcide`] declined because the CPU does not advertise
/// PCID, one bit per logical CPU slot.
static PCIDE_MISSING: AtomicCpuMask = AtomicCpuMask::new();

/// Flag the executing CPU as unable to enable PCIDE.
fn mark_pcide_missing() {
    let cpu = crate::current_cpu_id().raw() as usize;
    PCIDE_MISSING.set(cpu, Ordering::Release);
}

/// CPUs that could not enable CR4.PCIDE.
///
/// Non-zero while the PCID backend is the active enforcer means those CPUs
/// run domain-confined code unconfined. Callers report it; nothing here can
/// fix it, since the CPU genuinely lacks the feature.
pub fn cpus_without_pcide() -> CpuMask {
    PCIDE_MISSING.load(Ordering::Acquire)
}

/// `true` iff CR4.PCIDE is set on THIS CPU. Distinct from
/// [`invpcid_supported`] (the INVPCID *instruction*, CPUID(7).EBX[10]) and
/// from PCID *support* (CPUID(1).ECX[17], gated in [`enable_pcide`]): a
/// hypervisor can expose INVPCID-the-instruction on a vCPU while NOT
/// advertising PCID — observed under QEMU `-cpu max`+KVM, where the BSP sees
/// CPUID(1).ECX[17]=1 (PCIDE enabled) but APs see it 0 (so `enable_pcide`
/// no-op'd and CR4.PCIDE stayed 0). Executing INVPCID with a NON-ZERO PCID
/// descriptor #GPs whenever CR4.PCIDE=0, so any shootdown that issues a
/// tagged INVPCID must check this on the executing CPU first.
#[inline]
pub fn pcide_enabled() -> bool {
    cr::cached_cr4() & cr::CR4_PCIDE != 0
}

/// IRQ scope skipped because a live user root was installed.
pub static IRQ_SCOPE_SKIPPED_USER_ROOT: core::sync::atomic::AtomicU64 =
    core::sync::atomic::AtomicU64::new(0);
/// Conditional per-handler clone swap: only from a kernel/domain
/// clone (PCID tag <=16); a live user root is never stripped.
/// # Safety
/// CPL0, hardirq stack, restore via exit_domain.
pub unsafe fn enter_irq_scope(domain: u8) -> Option<SavedPcid> {
    if !is_active() || !pcide_enabled() {
        return None;
    }
    // SAFETY: CR3 read at CPL0.
    let saved = unsafe { cr::read_cr3() };
    if saved & PCID_MASK > 16 {
        IRQ_SCOPE_SKIPPED_USER_ROOT.fetch_add(1, Ordering::Relaxed);
        return None;
    }
    // SAFETY: domain clone, NOFLUSH inside.
    unsafe { cr::write_cr3(cr3_for_domain(domain)) };
    Some(SavedPcid(saved))
}
