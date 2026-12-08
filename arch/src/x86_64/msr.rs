// SPDX-License-Identifier: GPL-2.0-or-later
// SPDX-FileCopyrightText: NARF contributors
// Linux kernel credits: see LICENSES.md.

//! Model-specific register access. Every entry point carries the
//! `compiler_fence(SeqCst)` pair discipline from `arch/` §4.

use core::arch::asm;
use core::sync::atomic::{compiler_fence, Ordering};

/// MSR index: `IA32_EFER`.
pub const IA32_EFER: u32 = 0xC000_0080;
/// `IA32_EFER.NXE` — NX-bit enable. When set, PTE bit 63 becomes the
/// "no-execute" bit; otherwise it's reserved-zero.
pub const IA32_EFER_NXE: u64 = 1 << 11;
/// MSR index: `IA32_PKRS` — protection-key rights for supervisor.
/// Accessible only when `CR4.PKS = 1`.
pub const IA32_PKRS: u32 = 0x0000_06E1;

/// Set `IA32_EFER.NXE = 1`. After this, PTE bit 63 is interpreted as
/// no-execute; without it the bit is reserved and any PTE walk that
/// reaches an entry with bit 63 set raises a reserved-bit `#PF`
/// (PFEC.RSVD=1). Linux, Windows, the BSDs, and Limine all set this
/// during early long-mode bring-up — but Limine's path only enables
/// NXE if CPUID reports the bit, and some real-HW UEFI fast-paths
/// (older Phoenix / Renoir firmware) skip the wrmsr entirely. QEMU
/// TCG is lax about reserved-bit checks, so a kernel that relies on
/// NXE-from-firmware boots fine in QEMU and then page-faults on
/// every user-mode data/stack access on real silicon.
///
/// Idempotent: re-OR'ing the bit when it's already set is a no-op.
/// CPUID gates the bit; if the CPU doesn't advertise NX
/// (`CPUID.8000_0001:EDX[20]`), the wrmsr is skipped — long-mode
/// silicon without NX hasn't shipped since the Athlon 64.
///
/// # Safety
/// Must run at CPL=0 before any user-mode PTE with bit 63 set is
/// installed (i.e., before the first `AddressSpace::materialize()`
/// touches a user data/stack region).
pub unsafe fn enable_nxe() {
    // CPUID gate. `EDX.NX = bit 20` of extended leaf 0x80000001.
    // SAFETY: leaf 0x80000000 always defined; result drives whether
    // we even attempt the wrmsr.
    // SAFETY: Valid memory or trusted environment
    let max_ext = unsafe { crate::x86_64::cpuid::cpuid(0x8000_0000, 0).0 };
    if max_ext < 0x8000_0001 {
        return;
    }
    // SAFETY: extended leaf 1 valid per max_ext check.
    let (_, _, _, edx) = unsafe { crate::x86_64::cpuid::cpuid(0x8000_0001, 0) };
    if edx & (1 << 20) == 0 {
        return;
    }
    // SAFETY: IA32_EFER is always present on long-mode x86_64; we're
    // in long mode by the time anyone calls `enable_nxe()`.
    // SAFETY: Valid memory or trusted environment
    let efer = unsafe { rdmsr(IA32_EFER) };
    if efer & IA32_EFER_NXE != 0 {
        return;
    }
    // SAFETY: setting NXE on a CPU that exposes NX is documented as
    // always legal at CPL=0.
    // SAFETY: Valid memory or trusted environment
    unsafe {
        wrmsr(IA32_EFER, efer | IA32_EFER_NXE);
    }
}

/// Read a 64-bit MSR.
///
/// # Safety
/// - `RDMSR` at CPL=0 is legal; with an unsupported `index` some
///   CPUs raise `#GP` and others return zeros. Stage 1/2 probes
///   the relevant MSRs via CPUID before calling this, so no `#GP`
///   is expected on a probed path.
#[inline]
pub unsafe fn rdmsr(index: u32) -> u64 {
    let low: u32;
    let high: u32;
    compiler_fence(Ordering::SeqCst);
    // SAFETY: caller verified the MSR exists via CPUID.
    unsafe {
        asm!(
            "rdmsr",
            in("ecx") index,
            out("eax") low,
            out("edx") high,
            options(nomem, nostack, preserves_flags),
        );
    }
    compiler_fence(Ordering::SeqCst);
    ((high as u64) << 32) | (low as u64)
}

/// Write a 64-bit MSR.
///
/// # Safety
/// - Same CPUID-presence precondition as `rdmsr`.
/// - Writing to security-sensitive MSRs (IA32_EFER, IA32_PKRS,
///   CR3, TCR_ELx) requires the compiler_fence pair so fat LTO
///   doesn't reorder loads/stores across the write (see arch/ §4).
#[inline]
pub unsafe fn wrmsr(index: u32, value: u64) {
    let low = value as u32;
    let high = (value >> 32) as u32;
    compiler_fence(Ordering::SeqCst);
    // SAFETY: caller verified the MSR exists and that writing `value`
    // is a defined operation for this MSR.
    // SAFETY: Valid memory or trusted environment
    unsafe {
        asm!(
            "wrmsr",
            in("ecx") index,
            in("eax") low,
            in("edx") high,
            options(nomem, nostack, preserves_flags),
        );
    }
    compiler_fence(Ordering::SeqCst);
}

/// Why a fallible MSR access surfaced an error.
#[derive(Copy, Clone, Debug, PartialEq, Eq)]
pub enum MsrFault {
    /// `#GP` (vector 13) — the most common BIOS-locks-MSR outcome
    /// (e.g. AMD CPPC MSRs locked by firmware on some Zen2 OEMs).
    GeneralProtection,
    /// Any other CPU exception during the access (`#UD`, `#PF` on
    /// the inline-asm fetch, etc.). The vector lets the caller
    /// distinguish without re-running.
    OtherTrap(u32),
}

/// Read a 64-bit MSR, catching `#GP` instead of panicking.
///
/// Arms the per-CPU recoverable probe at a label past `rdmsr`, so a
/// `#GP` on an unsupported / firmware-locked MSR redirects to that
/// label and returns `Err(MsrFault::GeneralProtection)`. Use for
/// MSRs whose presence is *plausible but not guaranteed* — anything
/// guaranteed by CPUID should keep using plain `rdmsr`.
///
/// Single-probe-at-a-time model (Stage 2 BSP-only). Concurrent calls
/// on the same CPU race each other's probe state.
pub fn rdmsr_or_gp(index: u32) -> Result<u64, MsrFault> {
    use crate::x86_64::probe;
    let recovery: u64;
    // SAFETY: LEA of a local label is always defined.
    unsafe {
        asm!(
            "lea {rec}, [99f + rip]",
            rec = out(reg) recovery,
            options(nostack, preserves_flags),
        );
    }
    probe::arm(recovery);
    let low: u32;
    let high: u32;
    compiler_fence(Ordering::SeqCst);
    // SAFETY: probe-armed rdmsr; on #GP the trap handler redirects
    // RIP to label 99 below, where low/high stay uninit but get
    // overwritten by the `Err` arm.
    // SAFETY: Valid memory or trusted environment
    unsafe {
        asm!(
            "rdmsr",
            "99:",
            in("ecx") index,
            lateout("eax") low,
            lateout("edx") high,
            options(nostack, preserves_flags),
        );
    }
    compiler_fence(Ordering::SeqCst);
    let caught = probe::disarm();
    match caught.vector {
        None => Ok(((high as u64) << 32) | (low as u64)),
        Some(13) => Err(MsrFault::GeneralProtection),
        Some(v) => Err(MsrFault::OtherTrap(v)),
    }
}

/// [`rdmsr_or_gp`] from interrupt context (a cross-CPU call's target, an
/// IPI handler): an outer probe the interrupt landed inside, armed or
/// already caught, is preserved across the access.
pub fn rdmsr_or_gp_nested(index: u32) -> Result<u64, MsrFault> {
    crate::x86_64::probe::nested_register_access(|| rdmsr_or_gp(index))
}

/// [`wrmsr_or_gp`] from interrupt context; see [`rdmsr_or_gp_nested`].
pub fn wrmsr_or_gp_nested(index: u32, value: u64) -> Result<(), MsrFault> {
    crate::x86_64::probe::nested_register_access(|| wrmsr_or_gp(index, value))
}

/// Why an MSR access on another CPU failed.
#[derive(Copy, Clone, Debug, PartialEq, Eq)]
pub enum MsrOnCpuError {
    /// The access faulted on the target.
    Fault(MsrFault),
    /// The call did not run there ([`narf_lib::smp_call::call_on_cpu`]).
    Call(narf_lib::smp_call::CallError),
}

/// One cross-CPU MSR request, passed to the target by address (Linux's
/// `struct msr_info`).
struct MsrInfo {
    index: u32,
    value: u64,
}

fn fault_code(f: MsrFault) -> u64 {
    match f {
        MsrFault::GeneralProtection => 1,
        MsrFault::OtherTrap(v) => 2 + u64::from(v),
    }
}

fn fault_of(code: u64) -> Result<(), MsrOnCpuError> {
    match code {
        0 => Ok(()),
        1 => Err(MsrOnCpuError::Fault(MsrFault::GeneralProtection)),
        c => Err(MsrOnCpuError::Fault(MsrFault::OtherTrap((c - 2) as u32))),
    }
}

fn rdmsr_on_target(arg: u64) -> u64 {
    // SAFETY: `arg` is the address of the caller's `MsrInfo`, which stays
    // alive and untouched until `call_on_cpu` returns; a withdrawn call
    // never runs.
    let info = unsafe { &mut *(arg as *mut MsrInfo) };
    match rdmsr_or_gp_nested(info.index) {
        Ok(v) => {
            info.value = v;
            0
        }
        Err(f) => fault_code(f),
    }
}

fn wrmsr_on_target(arg: u64) -> u64 {
    // SAFETY: as in `rdmsr_on_target`.
    let info = unsafe { &*(arg as *const MsrInfo) };
    match wrmsr_or_gp_nested(info.index, info.value) {
        Ok(()) => 0,
        Err(f) => fault_code(f),
    }
}

/// `rdmsrq_safe_on_cpu` (arch/x86/lib/msr-smp.c): read `index` on `cpu`,
/// catching a `#GP` there.
pub fn rdmsr_safe_on_cpu(cpu: u32, index: u32) -> Result<u64, MsrOnCpuError> {
    let mut info = MsrInfo { index, value: 0 };
    let code =
        narf_lib::smp_call::call_on_cpu(cpu, rdmsr_on_target, core::ptr::addr_of_mut!(info) as u64)
            .map_err(MsrOnCpuError::Call)?;
    fault_of(code)?;
    Ok(info.value)
}

/// `wrmsrq_safe_on_cpu`: write `value` to `index` on `cpu`.
pub fn wrmsr_safe_on_cpu(cpu: u32, index: u32, value: u64) -> Result<(), MsrOnCpuError> {
    let mut info = MsrInfo { index, value };
    let code =
        narf_lib::smp_call::call_on_cpu(cpu, wrmsr_on_target, core::ptr::addr_of_mut!(info) as u64)
            .map_err(MsrOnCpuError::Call)?;
    fault_of(code)
}

/// Write a 64-bit MSR, catching `#GP` instead of panicking.
///
/// Same probe-armed pattern as [`rdmsr_or_gp`]. Use for MSRs that
/// may be BIOS-locked (AMD CPPC enable / req on some Zen2 OEMs) or
/// expect a pre-enable handshake we may not have performed yet.
///
/// Single-probe-at-a-time model — see `rdmsr_or_gp`.
pub fn wrmsr_or_gp(index: u32, value: u64) -> Result<(), MsrFault> {
    use crate::x86_64::probe;
    let low = value as u32;
    let high = (value >> 32) as u32;
    let recovery: u64;
    // SAFETY: LEA of a local label is always defined.
    unsafe {
        asm!(
            "lea {rec}, [99f + rip]",
            rec = out(reg) recovery,
            options(nostack, preserves_flags),
        );
    }
    probe::arm(recovery);
    compiler_fence(Ordering::SeqCst);
    // SAFETY: probe-armed wrmsr; #GP recovers at label 99.
    unsafe {
        asm!(
            "wrmsr",
            "99:",
            in("ecx") index,
            in("eax") low,
            in("edx") high,
            options(nostack, preserves_flags),
        );
    }
    compiler_fence(Ordering::SeqCst);
    let caught = probe::disarm();
    match caught.vector {
        None => Ok(()),
        Some(13) => Err(MsrFault::GeneralProtection),
        Some(v) => Err(MsrFault::OtherTrap(v)),
    }
}
