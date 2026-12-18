// SPDX-License-Identifier: GPL-2.0-or-later
// SPDX-FileCopyrightText: NARF contributors
// Linux kernel credits: see LICENSES.md.

//! KVM paravirtual guest features: `PV_SEND_IPI` and `PV_TLB_FLUSH`.
//!
//! Under KVM every x2APIC ICR write is a vmexit, so a fixed-IPI broadcast to
//! N peers costs N exits. `KVM_HC_SEND_IPI` (CPUID 0x40000001 EAX bit 11,
//! `KVM_FEATURE_PV_SEND_IPI`) delivers the same set in ONE hypercall — the
//! apic layer consults [`pv_send_ipi`] before falling back to ICR writes.
//!
//! `PV_TLB_FLUSH` (bit 9, requires `KVM_FEATURE_STEAL_TIME` bit 5) removes
//! preempted vCPUs from TLB-shootdown fan-outs entirely: each vCPU registers
//! a 64-byte `struct kvm_steal_time` via `MSR_KVM_STEAL_TIME`; while the host
//! has a vCPU scheduled out it sets `KVM_VCPU_PREEMPTED` in that vCPU's
//! `preempted` byte. A shootdown sender that finds the bit set CAS-es
//! `KVM_VCPU_FLUSH_TLB` into the same byte instead of sending an IPI — KVM
//! then flushes that vCPU's entire guest TLB (all PCIDs) before it executes
//! its next instruction, which is strictly stronger than any ranged request
//! the IPI would have carried, and a vCPU that is not executing cannot touch
//! a stale translation in the meantime. This is exactly Linux's
//! `kvm_flush_tlb_multi` contract (arch/x86/kernel/kvm.c); the CAS mirrors
//! its `try_cmpxchg` — losing the race to the host's sched-in path means the
//! vCPU is (about to be) running again and must be IPI'd normally.
//!
//! The same registered area's `steal` counter (offset 0) backs steal-time
//! accounting: [`steal_time_ns`] snapshots it under the struct's version
//! protocol so the scheduler can charge host-stolen time to the `steal`
//! column of `/proc/stat` instead of to busy time (issue #660).
//!
//! Detection is BSP-only ([`detect`]); each CPU — BSP and APs — then calls
//! [`register_steal_time_current_cpu`] during its own bring-up. The
//! hypercall instruction is vendor-specific (`vmmcall` on AMD, `vmcall` on
//! Intel); using the wrong one raises #UD, so [`detect`] records the vendor.
//!
//! The same detection also gates the kvmclock guest side (issue #3549):
//! `KVM_FEATURE_CLOCKSOURCE`/`CLOCKSOURCE2` select the legacy or new
//! system-time/wall-clock MSRs (Linux `kvmclock_init` rule), each CPU
//! registers a `pvclock_vcpu_time_info` area via
//! [`register_kvmclock_current_cpu`], and [`kvmclock_system_time_ns`] /
//! [`kvmclock_wall_clock`] read them under the pvclock version protocol.
//! This is the consumer half of the protocol whose host production is
//! #3544; it is not yet registered as a `time/` clocksource — callers
//! get an honest `None` until the host has filled the page. All MSR
//! numbers, feature bits and struct layouts are Linux's
//! (`arch/x86/include/uapi/asm/kvm_para.h`,
//! `arch/x86/include/asm/pvclock-abi.h`,
//! Documentation/virt/kvm/x86/msr.rst), never invented.

use core::sync::atomic::{AtomicBool, AtomicU32, AtomicU64, AtomicU8, Ordering};

const MAX_CPUS: usize = narf_lib::percpu::MAX_CPUS;

/// CPUID leaves (KVM_CPUID_SIGNATURE / KVM_CPUID_FEATURES).
const KVM_CPUID_SIGNATURE: u32 = 0x4000_0000;
const KVM_CPUID_FEATURES: u32 = 0x4000_0001;
/// "KVMKVMKVM\0\0\0" split across ebx/ecx/edx.
const KVM_SIG_EBX: u32 = u32::from_le_bytes(*b"KVMK");
const KVM_SIG_ECX: u32 = u32::from_le_bytes(*b"VMKV");
const KVM_SIG_EDX: u32 = u32::from_le_bytes(*b"M\0\0\0");

const KVM_FEATURE_CLOCKSOURCE: u32 = 1 << 0;
const KVM_FEATURE_CLOCKSOURCE2: u32 = 1 << 3;
const KVM_FEATURE_STEAL_TIME: u32 = 1 << 5;
const KVM_FEATURE_PV_TLB_FLUSH: u32 = 1 << 9;
const KVM_FEATURE_PV_SEND_IPI: u32 = 1 << 11;

const MSR_KVM_STEAL_TIME: u32 = 0x4b56_4d03;
const KVM_MSR_ENABLED: u64 = 1;

/// kvmclock MSRs (Linux `asm/kvm_para.h`): the new set, gated by
/// `KVM_FEATURE_CLOCKSOURCE2`, and the deprecated legacy pair gated
/// by `KVM_FEATURE_CLOCKSOURCE`. System-time registration is
/// `phys | KVM_MSR_ENABLED`; wall-clock registration is the bare
/// physical address (its effect is global despite being an MSR).
const MSR_KVM_WALL_CLOCK_NEW: u32 = 0x4b56_4d00;
const MSR_KVM_SYSTEM_TIME_NEW: u32 = 0x4b56_4d01;
const MSR_KVM_WALL_CLOCK: u32 = 0x11;
const MSR_KVM_SYSTEM_TIME: u32 = 0x12;
/// Feature bit 24: the `flags` field of `pvclock_vcpu_time_info`
/// is meaningful (Linux `KVM_FEATURE_CLOCKSOURCE_STABLE_BIT`).
/// Without it, guest code must ignore `flags` entirely.
const KVM_FEATURE_CLOCKSOURCE_STABLE_BIT: u32 = 1 << 24;

const KVM_HC_SEND_IPI: u64 = 10;

/// `struct kvm_steal_time` field offsets (uapi/asm/kvm_para.h): steal u64,
/// version u32, flags u32, preempted u8 at offset 16.
const STEAL_TIME_STEAL_OFFSET: usize = 0;
const STEAL_TIME_VERSION_OFFSET: usize = 8;
const STEAL_TIME_PREEMPTED_OFFSET: usize = 16;
const KVM_VCPU_PREEMPTED: u8 = 1 << 0;
const KVM_VCPU_FLUSH_TLB: u8 = 1 << 1;

static SEND_IPI_ACTIVE: AtomicBool = AtomicBool::new(false);
/// Host advertised KVM_FEATURE_PV_SEND_IPI (whether or not we use it).
static SEND_IPI_SUPPORTED: AtomicBool = AtomicBool::new(false);
static TLB_FLUSH_FEATURE: AtomicBool = AtomicBool::new(false);
static STEAL_TIME_FEATURE: AtomicBool = AtomicBool::new(false);
static CLOCK_FEATURE: AtomicBool = AtomicBool::new(false);
static CLOCK_STABLE_FEATURE: AtomicBool = AtomicBool::new(false);
/// Selected kvmclock MSRs, 0 when no clock feature was advertised
/// (writing MSR 0 would #GP; every registration checks first).
static SYSTEM_TIME_MSR: AtomicU32 = AtomicU32::new(0);
static WALL_CLOCK_MSR: AtomicU32 = AtomicU32::new(0);
/// `vmmcall` (AMD) vs `vmcall` (Intel) — the wrong one is #UD.
static USE_VMMCALL: AtomicBool = AtomicBool::new(false);

/// Per-CPU steal-time area: direct-map VA of the registered frame, 0 when
/// this CPU has not (yet) registered. The frame outlives the boot (never
/// freed), so a reader holding a stale non-zero VA is always safe.
static STEAL_TIME_VA: [AtomicU64; MAX_CPUS] = [const { AtomicU64::new(0) }; MAX_CPUS];

/// Per-CPU pvclock area, same lifetime contract as
/// [`STEAL_TIME_VA`]: a never-freed frame, 0 until registered.
static PVCLOCK_VA: [AtomicU64; MAX_CPUS] = [const { AtomicU64::new(0) }; MAX_CPUS];
/// The single global wall-clock area (VA and physical address;
/// the physical address is re-written to the MSR on each read,
/// mirroring Linux `kvm_get_wallclock`, so the host refreshes it).
static WALL_CLOCK_VA: AtomicU64 = AtomicU64::new(0);
static WALL_CLOCK_PHYS: AtomicU64 = AtomicU64::new(0);

/// One KVM hypercall, Linux `kvm_hypercall4` ABI: nr in rax, args in
/// rbx/rcx/rdx/rsi, result in rax (negative = -errno).
///
/// # Safety
/// Only meaningful under a KVM host that advertised the relevant feature;
/// the caller must have checked the [`detect`]-published flags (that also
/// pins the correct vendor instruction, so no #UD).
unsafe fn hypercall4(nr: u64, a0: u64, a1: u64, a2: u64, a3: u64) -> i64 {
    // rbx is LLVM-reserved for inline asm, so stage the first argument
    // through a scratch register around the call.
    let ret: i64;
    if USE_VMMCALL.load(Ordering::Relaxed) {
        // SAFETY: caller contract — KVM host, AMD vendor. rbx is saved and
        // restored around the hypercall.
        unsafe {
            core::arch::asm!(
                "push rbx",
                "mov rbx, {a0}",
                "vmmcall",
                "pop rbx",
                a0 = in(reg) a0,
                inlateout("rax") nr => ret,
                in("rcx") a1, in("rdx") a2, in("rsi") a3,
            );
        }
    } else {
        // SAFETY: caller contract — KVM host, Intel vendor. rbx is saved
        // and restored around the hypercall.
        unsafe {
            core::arch::asm!(
                "push rbx",
                "mov rbx, {a0}",
                "vmcall",
                "pop rbx",
                a0 = in(reg) a0,
                inlateout("rax") nr => ret,
                in("rcx") a1, in("rdx") a2, in("rsi") a3,
            );
        }
    }
    ret
}

/// BSP-only feature detection. Returns `(send_ipi, tlb_flush_possible)` for
/// the boot banner; both stay false when not running under KVM (bare metal,
/// TCG, other hypervisors — the signature check covers them all).
pub fn detect() -> (bool, bool) {
    // SAFETY: CPUID is unprivileged and always available on x86_64.
    let sig = unsafe { core::arch::x86_64::__cpuid(KVM_CPUID_SIGNATURE) };
    if sig.ebx != KVM_SIG_EBX
        || sig.ecx != KVM_SIG_ECX
        || sig.edx != KVM_SIG_EDX
        || sig.eax < KVM_CPUID_FEATURES
    {
        return (false, false);
    }
    // SAFETY: as above; the signature leaf guaranteed this leaf exists.
    let features = unsafe { core::arch::x86_64::__cpuid(KVM_CPUID_FEATURES) }.eax;
    // SAFETY: leaf 0 is architectural.
    let vendor = unsafe { core::arch::x86_64::__cpuid(0) };
    // "AuthenticAMD" → ebx = "Auth". (Hygon "HygonGenuine" also takes
    // vmmcall; its ebx is "Hygo" — treat any non-Intel as AMD-style, since
    // under the KVM signature the only vmcall vendor is GenuineIntel.)
    let intel = vendor.ebx == u32::from_le_bytes(*b"Genu");
    USE_VMMCALL.store(!intel, Ordering::Relaxed);

    let send_ipi_supported = features & KVM_FEATURE_PV_SEND_IPI != 0;
    let steal = features & KVM_FEATURE_STEAL_TIME != 0;
    let tlb = features & KVM_FEATURE_PV_TLB_FLUSH != 0;
    // PV_SEND_IPI stays OFF even when advertised. KVM advertises the bit
    // unconditionally, including on hosts whose hardware virtualises guest
    // ICR writes (AMD AVIC / Intel APICv+IPI-virt) — there a native fixed
    // IPI to a RUNNING vCPU costs no vmexit at all, and the hypercall
    // replaces that free write with a mandatory exit. Measured on the AMD
    // AVIC bench host (16 vCPUs, stress-ng, 10 s, 2 workers): sock 2291 ->
    // 1069 bogo-ops/s and shm 111 -> 55 with the hypercall path on; fork
    // unchanged. The guest cannot see whether the host runs APIC
    // virtualisation, so the safe default is the native path; a non-APICv
    // deployment can opt in with [`enable_send_ipi`]. (Preempted targets
    // are already covered: PV_TLB_FLUSH elides them from shootdowns, and a
    // fixed IPI to a preempted vCPU is delivered on its next resume either
    // way.)
    SEND_IPI_SUPPORTED.store(send_ipi_supported, Ordering::Release);
    STEAL_TIME_FEATURE.store(steal, Ordering::Release);
    // kvmclock MSR selection, Linux `kvmclock_init`: the new MSR
    // set when CLOCKSOURCE2 is advertised, the legacy pair when
    // only CLOCKSOURCE is, no clock otherwise.
    if let Some((system_msr, wall_msr)) = select_clock_msrs(features) {
        SYSTEM_TIME_MSR.store(system_msr, Ordering::Release);
        WALL_CLOCK_MSR.store(wall_msr, Ordering::Release);
        CLOCK_FEATURE.store(true, Ordering::Release);
    }
    CLOCK_STABLE_FEATURE.store(
        features & KVM_FEATURE_CLOCKSOURCE_STABLE_BIT != 0,
        Ordering::Release,
    );
    TLB_FLUSH_FEATURE.store(tlb && steal, Ordering::Release);
    (send_ipi_supported, tlb && steal)
}

/// Opt in to `KVM_HC_SEND_IPI` broadcasts. Only sensible on hosts WITHOUT
/// hardware APIC virtualisation (see the [`detect`] rationale); no-op when
/// the host never advertised the feature.
pub fn enable_send_ipi() {
    if SEND_IPI_SUPPORTED.load(Ordering::Acquire) {
        SEND_IPI_ACTIVE.store(true, Ordering::Release);
    }
}

/// Register this CPU's steal-time area with the host. Called once per CPU
/// during bring-up (BSP after [`detect`], each AP from `_ap_start_rust`),
/// after the frame allocator is live. No-op without the feature.
pub fn register_steal_time_current_cpu() {
    if !STEAL_TIME_FEATURE.load(Ordering::Acquire) {
        return;
    }
    let cpu = narf_lib::percpu::current_cpu().min(MAX_CPUS - 1);
    if STEAL_TIME_VA[cpu].load(Ordering::Acquire) != 0 {
        return;
    }
    // A whole 4 KiB frame per CPU for a 64-byte struct is deliberate: the
    // host writes it via a pinned gfn, so it must never be handed back to
    // the buddy, and frame granularity keeps it out of any cache line the
    // kernel heap could share with unrelated data.
    let Ok(frame) = crate::frame::alloc_frame() else {
        return;
    };
    let phys = frame.start_address();
    let va = phys.kernel_mut_ptr::<u8>();
    // SAFETY: freshly allocated, exclusively owned frame in the direct map.
    unsafe { core::ptr::write_bytes(va, 0, 4096) };
    STEAL_TIME_VA[cpu].store(va as u64, Ordering::Release);
    // Publish to the host. `wrmsr_or_gp`: a host that lied about the
    // feature (or a nested setup filtering the MSR) faults recoverably and
    // we simply leave PV TLB off for this CPU.
    if narf_arch::x86_64::msr::wrmsr_or_gp(MSR_KVM_STEAL_TIME, phys.raw() | KVM_MSR_ENABLED)
        .is_err()
    {
        STEAL_TIME_VA[cpu].store(0, Ordering::Release);
    }
}

/// APIC IDs one `KVM_HC_SEND_IPI` can name: a 128-bit bitmap (two
/// `unsigned long` arguments) offset by its lowest ID (Linux
/// `KVM_IPI_CLUSTER_SIZE`, `arch/x86/kernel/kvm.c`).
pub const PV_IPI_CLUSTER: u32 = 128;

/// Deliver a fixed-vector IPI to every APIC ID `min + n` with bit `n` set in
/// `bitmap` with one hypercall (`kvm_hypercall4(KVM_HC_SEND_IPI, low, high,
/// min, icr)`, Linux `__send_ipi_mask`). The caller translates logical CPUs
/// to APIC IDs and splits a wider set into [`PV_IPI_CLUSTER`]-ID windows
/// (`narf_interrupts::x86_64::apic`). Returns false (caller must fall back
/// to ICR writes) when the feature is absent or the host rejects the call.
pub fn pv_send_ipi(bitmap: u128, min: u32, vector: u8) -> bool {
    if bitmap == 0 {
        return true;
    }
    if !SEND_IPI_ACTIVE.load(Ordering::Acquire) {
        return false;
    }
    // icr low word: vector, fixed delivery (APIC_DM_FIXED = 0).
    // SAFETY: feature checked; vendor instruction pinned by detect().
    let ret = unsafe {
        hypercall4(
            KVM_HC_SEND_IPI,
            bitmap as u64,
            (bitmap >> 64) as u64,
            u64::from(min),
            vector as u64,
        )
    };
    ret >= 0
}

/// Whether `KVM_HC_SEND_IPI` is in use (a cheap pre-check before building
/// the APIC-ID windows).
pub fn pv_send_ipi_active() -> bool {
    SEND_IPI_ACTIVE.load(Ordering::Acquire)
}

/// If `cpu` is currently preempted by the host, arrange for KVM to flush its
/// whole guest TLB before it runs again and return true — the caller may
/// then drop that CPU from an invalidation fan-out AND its ack wait. False
/// means the CPU must be IPI'd normally.
pub fn try_flush_preempted(cpu: usize) -> bool {
    if !TLB_FLUSH_FEATURE.load(Ordering::Acquire) || cpu >= MAX_CPUS {
        return false;
    }
    let va = STEAL_TIME_VA[cpu].load(Ordering::Acquire);
    if va == 0 {
        return false;
    }
    // SAFETY: `va` is the direct-map address of a never-freed, 64-byte-
    // aligned steal-time frame; `preempted` is a single byte the host
    // updates atomically. AtomicU8 gives the guest-side atomicity the CAS
    // contract needs.
    let preempted = unsafe { &*((va as usize + STEAL_TIME_PREEMPTED_OFFSET) as *const AtomicU8) };
    let mut state = preempted.load(Ordering::Acquire);
    loop {
        if state & KVM_VCPU_PREEMPTED == 0 {
            return false;
        }
        match preempted.compare_exchange_weak(
            state,
            state | KVM_VCPU_FLUSH_TLB,
            Ordering::AcqRel,
            Ordering::Acquire,
        ) {
            Ok(_) => return true,
            Err(actual) => state = actual,
        }
    }
}

/// Validate one steal-counter snapshot against the version word read
/// around it (the KVM steal-time ABI, Documentation/virt/kvm/msr.rst):
/// the host bumps `version` to an odd value before updating the struct
/// and to the next even value after, so a snapshot is usable only when
/// the bracketing versions are equal and even. Pure — host-testable
/// without a hypervisor.
pub fn validate_steal_snapshot(
    version_before: u32,
    steal_ns: u64,
    version_after: u32,
) -> Option<u64> {
    if version_before & 1 != 0 || version_before != version_after {
        return None;
    }
    Some(steal_ns)
}

/// Delta between two reads of the cumulative steal counter. The counter
/// is nanoseconds since the area was registered and monotonic in
/// practice (a u64 ns counter wraps after ~585 years); a read that goes
/// backwards means the host reset the counter (area re-registration,
/// migration quirk), so the interval is unmeasurable — report 0 and let
/// the caller resync its last-sample to the new value rather than
/// fabricating a near-2^64 delta.
pub fn steal_counter_delta(last_ns: u64, now_ns: u64) -> u64 {
    now_ns.saturating_sub(last_ns)
}

/// Cumulative stolen nanoseconds for `cpu` since its steal-time area was
/// registered, or `None` when steal time is unavailable for that CPU
/// (feature not advertised — bare metal / TCG / other hypervisor — or the
/// area not registered yet, or no stable snapshot within the retry
/// bound). The counter itself is cumulative, so callers derive deltas
/// with [`steal_counter_delta`] and never lose time between samples.
pub fn steal_time_ns(cpu: usize) -> Option<u64> {
    if !STEAL_TIME_FEATURE.load(Ordering::Acquire) || cpu >= MAX_CPUS {
        return None;
    }
    let va = STEAL_TIME_VA[cpu].load(Ordering::Acquire);
    if va == 0 {
        return None;
    }
    // SAFETY: `va` is the direct-map address of a never-freed frame
    // holding this CPU's 64-byte steal-time struct; the field is read
    // through an atomic of its ABI width, and the version protocol in
    // `validate_steal_snapshot` rejects any snapshot torn by a host
    // update in progress.
    let steal = unsafe { &*((va as usize + STEAL_TIME_STEAL_OFFSET) as *const AtomicU64) };
    // SAFETY: same frame and argument as the `steal` read above; the
    // version word is read through an atomic of its ABI width.
    let version = unsafe { &*((va as usize + STEAL_TIME_VERSION_OFFSET) as *const AtomicU32) };
    // Bounded retry: a host update is a handful of stores, so a stable
    // even version appears almost immediately; the bound only guards
    // against a host that updates pathologically (or a torn mapping),
    // where reporting "unavailable" beats spinning in a stats reader.
    for _ in 0..128 {
        let version_before = version.load(Ordering::Acquire);
        if version_before & 1 != 0 {
            core::hint::spin_loop();
            continue;
        }
        let raw = steal.load(Ordering::Relaxed);
        core::sync::atomic::fence(Ordering::SeqCst);
        let version_after = version.load(Ordering::Acquire);
        if let Some(ns) = validate_steal_snapshot(version_before, raw, version_after) {
            return Some(ns);
        }
    }
    None
}

// ── kvmclock / pvclock guest side ─────────────────────────────────

/// `struct pvclock_vcpu_time_info` (Linux
/// `arch/x86/include/asm/pvclock-abi.h`, 32 bytes, packed in C;
/// the field order makes the natural repr(C) layout identical).
/// The host fills it periodically after registration; `version`
/// is odd while an update is in flight.
#[derive(Copy, Clone, Debug, Default, PartialEq, Eq)]
#[repr(C)]
pub struct PvclockVcpuTimeInfo {
    pub version: u32,
    pub pad0: u32,
    pub tsc_timestamp: u64,
    pub system_time: u64,
    pub tsc_to_system_mul: u32,
    pub tsc_shift: i8,
    pub flags: u8,
    pub pad: [u8; 2],
}

/// `struct pvclock_wall_clock` (12 bytes): wall-clock epoch at
/// the moment `system_time` was 0; add the current system time
/// to get the time of day (see [`pvclock_wall_clock`]).
#[derive(Copy, Clone, Debug, Default, PartialEq, Eq)]
#[repr(C)]
pub struct PvclockWallClock {
    pub version: u32,
    pub sec: u32,
    pub nsec: u32,
}

const _: () = {
    assert!(core::mem::size_of::<PvclockVcpuTimeInfo>() == 32);
    assert!(core::mem::offset_of!(PvclockVcpuTimeInfo, tsc_timestamp) == 8);
    assert!(core::mem::offset_of!(PvclockVcpuTimeInfo, system_time) == 16);
    assert!(core::mem::offset_of!(PvclockVcpuTimeInfo, tsc_to_system_mul) == 24);
    assert!(core::mem::offset_of!(PvclockVcpuTimeInfo, tsc_shift) == 28);
    assert!(core::mem::offset_of!(PvclockVcpuTimeInfo, flags) == 29);
    assert!(core::mem::size_of::<PvclockWallClock>() == 12);
    assert!(core::mem::offset_of!(PvclockWallClock, sec) == 4);
    assert!(core::mem::offset_of!(PvclockWallClock, nsec) == 8);
};

/// `pvclock_vcpu_time_info.flags` bit 0 (`PVCLOCK_TSC_STABLE_BIT`):
/// time measured across vCPUs is monotonic. Only meaningful when
/// the host advertised `KVM_FEATURE_CLOCKSOURCE_STABLE_BIT`.
pub const PVCLOCK_TSC_STABLE_BIT: u8 = 1 << 0;
/// `flags` bit 1 (`PVCLOCK_GUEST_STOPPED`): the guest was paused
/// by the host; time may have jumped.
pub const PVCLOCK_GUEST_STOPPED: u8 = 1 << 1;

/// Select the kvmclock MSR pair from the CPUID feature bitmap,
/// Linux `kvmclock_init` rule. Returns `(system_time_msr,
/// wall_clock_msr)`, or `None` when neither clock feature is
/// advertised. Pure — fixture-tested.
pub fn select_clock_msrs(features: u32) -> Option<(u32, u32)> {
    if features & KVM_FEATURE_CLOCKSOURCE2 != 0 {
        Some((MSR_KVM_SYSTEM_TIME_NEW, MSR_KVM_WALL_CLOCK_NEW))
    } else if features & KVM_FEATURE_CLOCKSOURCE != 0 {
        Some((MSR_KVM_SYSTEM_TIME, MSR_KVM_WALL_CLOCK))
    } else {
        None
    }
}

/// Scale a TSC delta to nanoseconds, Linux `pvclock_scale_delta`:
/// shift the delta by `tsc_shift`, then multiply by
/// `tsc_to_system_mul` and take the high 32 bits. The shift is
/// clamped to the width of the delta — a host writing a shift
/// outside ±63 has produced a page no guest could use, and
/// saturating beats wrapping time backwards. Pure.
pub fn pvclock_scale_delta(delta: u64, mul: u32, shift: i8) -> u64 {
    let shifted = if shift < 0 {
        delta >> u32::from(shift.unsigned_abs()).min(63)
    } else {
        delta << u32::try_from(shift).unwrap_or(0).min(63)
    };
    ((u128::from(shifted) * u128::from(mul)) >> 32) as u64
}

/// System time (host monotonic nanoseconds, including sleep) at
/// TSC value `tsc`, from one pvclock snapshot bracketed by the
/// version reads `info.version` and `version_after`. `None`
/// when the snapshot was torn (odd or changed version) or the
/// host has not filled the page yet (`tsc_to_system_mul == 0`,
/// the freshly-registered all-zero state). Pure.
pub fn pvclock_system_time(
    info: &PvclockVcpuTimeInfo,
    version_after: u32,
    tsc: u64,
) -> Option<u64> {
    if info.version & 1 != 0 || info.version != version_after || info.tsc_to_system_mul == 0 {
        return None;
    }
    let delta = tsc.wrapping_sub(info.tsc_timestamp);
    let ns = pvclock_scale_delta(delta, info.tsc_to_system_mul, info.tsc_shift);
    Some(info.system_time.wrapping_add(ns))
}

/// Wall-clock time of day `(sec, nsec)` from a wall-clock
/// snapshot plus the current system time, Linux
/// `pvclock_read_wallclock` shape. `None` on a torn snapshot or
/// a host-written `nsec` outside `[0, 1e9)`. Pure.
pub fn pvclock_wall_clock(
    wall: &PvclockWallClock,
    version_after: u32,
    system_time_ns: u64,
) -> Option<(u64, u32)> {
    if wall.version & 1 != 0 || wall.version != version_after || wall.nsec >= 1_000_000_000 {
        return None;
    }
    let sec = u64::from(wall.sec) + system_time_ns / 1_000_000_000;
    let nsec = u64::from(wall.nsec) + system_time_ns % 1_000_000_000;
    Some((sec + nsec / 1_000_000_000, (nsec % 1_000_000_000) as u32))
}

/// Whether the host guarantees cross-vCPU monotonic pvclock
/// time: the stable feature bit was advertised *and* this page
/// carries `PVCLOCK_TSC_STABLE_BIT`. Without the feature bit the
/// flags field must be ignored (Linux `kvmclock` rule). Pure.
pub fn pvclock_tsc_stable(info: &PvclockVcpuTimeInfo, features: u32) -> bool {
    features & KVM_FEATURE_CLOCKSOURCE_STABLE_BIT != 0 && info.flags & PVCLOCK_TSC_STABLE_BIT != 0
}

/// Whether [`detect`] found a kvmclock feature and selected MSRs.
pub fn kvmclock_available() -> bool {
    CLOCK_FEATURE.load(Ordering::Acquire)
}

/// Register this CPU's pvclock area with the host. Called once
/// per CPU during bring-up, beside
/// [`register_steal_time_current_cpu`]. No-op without the feature.
pub fn register_kvmclock_current_cpu() {
    if !CLOCK_FEATURE.load(Ordering::Acquire) {
        return;
    }
    let cpu = narf_lib::percpu::current_cpu().min(MAX_CPUS - 1);
    if PVCLOCK_VA[cpu].load(Ordering::Acquire) != 0 {
        return;
    }
    // Whole frame per CPU, same rationale as steal time: the
    // host writes the area through a pinned gfn.
    let Ok(frame) = crate::frame::alloc_frame() else {
        return;
    };
    let phys = frame.start_address();
    let va = phys.kernel_mut_ptr::<u8>();
    // SAFETY: freshly allocated, exclusively owned frame in the direct map.
    unsafe { core::ptr::write_bytes(va, 0, 4096) };
    PVCLOCK_VA[cpu].store(va as u64, Ordering::Release);
    let msr = SYSTEM_TIME_MSR.load(Ordering::Acquire);
    if msr == 0 || narf_arch::x86_64::msr::wrmsr_or_gp(msr, phys.raw() | KVM_MSR_ENABLED).is_err() {
        PVCLOCK_VA[cpu].store(0, Ordering::Release);
    }
}

/// Register the global wall-clock area. BSP bring-up, beside the
/// BSP's [`register_kvmclock_current_cpu`]; idempotent. The MSR
/// write carries the bare physical address (no enable bit) and
/// its effect is global, per Documentation/virt/kvm/x86/msr.rst.
pub fn register_wall_clock() {
    if !CLOCK_FEATURE.load(Ordering::Acquire) || WALL_CLOCK_VA.load(Ordering::Acquire) != 0 {
        return;
    }
    let Ok(frame) = crate::frame::alloc_frame() else {
        return;
    };
    let phys = frame.start_address();
    let va = phys.kernel_mut_ptr::<u8>();
    // SAFETY: freshly allocated, exclusively owned frame in the direct map.
    unsafe { core::ptr::write_bytes(va, 0, 4096) };
    WALL_CLOCK_VA.store(va as u64, Ordering::Release);
    WALL_CLOCK_PHYS.store(phys.raw(), Ordering::Release);
    let msr = WALL_CLOCK_MSR.load(Ordering::Acquire);
    if msr == 0 || narf_arch::x86_64::msr::wrmsr_or_gp(msr, phys.raw()).is_err() {
        WALL_CLOCK_VA.store(0, Ordering::Release);
        WALL_CLOCK_PHYS.store(0, Ordering::Release);
    }
}

/// One bracketed pvclock snapshot for `cpu`, retrying while the
/// host update is in flight. Field offsets are the ABI offsets
/// asserted above; each field is read through an atomic of its
/// ABI width, as in [`steal_time_ns`].
fn snapshot_pvclock(cpu: usize) -> Option<(PvclockVcpuTimeInfo, u32)> {
    let va = PVCLOCK_VA[cpu].load(Ordering::Acquire);
    if va == 0 {
        return None;
    }
    let base = va as usize;
    // SAFETY: `va` is the direct-map address of a never-freed
    // frame holding the 32-byte pvclock struct; offsets are the
    // ABI offsets, each read at its ABI width.
    let version = unsafe { &*(base as *const AtomicU32) };
    // SAFETY: same frame; tsc_timestamp at offset 8.
    let tsc_timestamp = unsafe { &*((base + 8) as *const AtomicU64) };
    // SAFETY: same frame; system_time at offset 16.
    let system_time = unsafe { &*((base + 16) as *const AtomicU64) };
    // SAFETY: same frame; tsc_to_system_mul at offset 24.
    let mul = unsafe { &*((base + 24) as *const AtomicU32) };
    // SAFETY: same frame; tsc_shift/flags bytes at offsets 28/29.
    let shift = unsafe { &*((base + 28) as *const AtomicU8) };
    // SAFETY: same frame; flags byte at offset 29.
    let flags = unsafe { &*((base + 29) as *const AtomicU8) };
    for _ in 0..128 {
        let version_before = version.load(Ordering::Acquire);
        if version_before & 1 != 0 {
            core::hint::spin_loop();
            continue;
        }
        let info = PvclockVcpuTimeInfo {
            version: version_before,
            pad0: 0,
            tsc_timestamp: tsc_timestamp.load(Ordering::Relaxed),
            system_time: system_time.load(Ordering::Relaxed),
            tsc_to_system_mul: mul.load(Ordering::Relaxed),
            tsc_shift: shift.load(Ordering::Relaxed) as i8,
            flags: flags.load(Ordering::Relaxed),
            pad: [0; 2],
        };
        core::sync::atomic::fence(Ordering::SeqCst);
        let version_after = version.load(Ordering::Acquire);
        if version_before == version_after {
            return Some((info, version_after));
        }
    }
    None
}

fn read_tsc() -> u64 {
    let lo: u32;
    let hi: u32;
    // SAFETY: RDTSC is unprivileged at CPL0 and always available
    // on x86_64; it reads the same TSC the pvclock page's
    // tsc_timestamp is expressed in.
    unsafe {
        core::arch::asm!(
            "rdtsc",
            out("eax") lo,
            out("edx") hi,
            options(nomem, nostack),
        );
    }
    (u64::from(hi) << 32) | u64::from(lo)
}

/// Host monotonic time in nanoseconds (including sleep) from
/// this CPU's pvclock page, or `None` when kvmclock is absent,
/// unregistered, or not yet filled by the host.
pub fn kvmclock_system_time_ns() -> Option<u64> {
    if !CLOCK_FEATURE.load(Ordering::Acquire) {
        return None;
    }
    let cpu = narf_lib::percpu::current_cpu().min(MAX_CPUS - 1);
    let (info, version_after) = snapshot_pvclock(cpu)?;
    pvclock_system_time(&info, version_after, read_tsc())
}

/// Whether the host guarantees cross-vCPU monotonic pvclock
/// time on this CPU's page (see [`pvclock_tsc_stable`]).
pub fn kvmclock_tsc_stable() -> bool {
    if !CLOCK_STABLE_FEATURE.load(Ordering::Acquire) {
        return false;
    }
    let cpu = narf_lib::percpu::current_cpu().min(MAX_CPUS - 1);
    match snapshot_pvclock(cpu) {
        Some((info, _)) => info.flags & PVCLOCK_TSC_STABLE_BIT != 0,
        None => false,
    }
}

/// Wall-clock time of day `(sec, nsec)` since the Unix epoch,
/// or `None` when kvmclock or the wall-clock area is absent.
/// Re-writes the wall-clock MSR before reading, mirroring Linux
/// `kvm_get_wallclock`, so the host refreshes the area first.
pub fn kvmclock_wall_clock() -> Option<(u64, u32)> {
    if !CLOCK_FEATURE.load(Ordering::Acquire) {
        return None;
    }
    let va = WALL_CLOCK_VA.load(Ordering::Acquire);
    let phys = WALL_CLOCK_PHYS.load(Ordering::Acquire);
    let msr = WALL_CLOCK_MSR.load(Ordering::Acquire);
    if va == 0 || msr == 0 {
        return None;
    }
    // A failed refresh leaves the previous contents readable;
    // the version protocol still guards the snapshot.
    let _ = narf_arch::x86_64::msr::wrmsr_or_gp(msr, phys);
    let base = va as usize;
    // SAFETY: never-freed frame holding the 12-byte wall-clock
    // struct; fields read at ABI widths/offsets.
    let version = unsafe { &*(base as *const AtomicU32) };
    // SAFETY: same frame; sec at offset 4.
    let sec = unsafe { &*((base + 4) as *const AtomicU32) };
    // SAFETY: same frame; nsec at offset 8.
    let nsec = unsafe { &*((base + 8) as *const AtomicU32) };
    let system_time_ns = kvmclock_system_time_ns()?;
    for _ in 0..128 {
        let version_before = version.load(Ordering::Acquire);
        if version_before & 1 != 0 {
            core::hint::spin_loop();
            continue;
        }
        let wall = PvclockWallClock {
            version: version_before,
            sec: sec.load(Ordering::Relaxed),
            nsec: nsec.load(Ordering::Relaxed),
        };
        core::sync::atomic::fence(Ordering::SeqCst);
        let version_after = version.load(Ordering::Acquire);
        if let Some(now) = pvclock_wall_clock(&wall, version_after, system_time_ns) {
            return Some(now);
        }
    }
    None
}

#[cfg(test)]
mod tests {
    use super::{
        pvclock_scale_delta, pvclock_system_time, pvclock_tsc_stable, pvclock_wall_clock,
        select_clock_msrs, steal_counter_delta, validate_steal_snapshot, PvclockVcpuTimeInfo,
        PvclockWallClock, KVM_FEATURE_CLOCKSOURCE, KVM_FEATURE_CLOCKSOURCE2,
        KVM_FEATURE_CLOCKSOURCE_STABLE_BIT, MSR_KVM_SYSTEM_TIME, MSR_KVM_SYSTEM_TIME_NEW,
        MSR_KVM_WALL_CLOCK, MSR_KVM_WALL_CLOCK_NEW, PVCLOCK_TSC_STABLE_BIT,
    };

    #[test]
    fn snapshot_stable_even_version_is_valid() {
        assert_eq!(validate_steal_snapshot(4, 123_456, 4), Some(123_456));
        assert_eq!(validate_steal_snapshot(0, 0, 0), Some(0));
    }

    #[test]
    fn snapshot_odd_version_is_invalid() {
        // Host update in progress at first read: reject even if the
        // second read lands on the same odd value.
        assert_eq!(validate_steal_snapshot(5, 123, 5), None);
        assert_eq!(validate_steal_snapshot(5, 123, 6), None);
    }

    #[test]
    fn snapshot_version_change_is_invalid() {
        // Update completed (or another began) mid-read: torn sample.
        assert_eq!(validate_steal_snapshot(4, 123, 6), None);
        assert_eq!(validate_steal_snapshot(4, 123, 5), None);
    }

    #[test]
    fn delta_counts_forward_progress() {
        assert_eq!(steal_counter_delta(1_000, 1_750), 750);
        assert_eq!(steal_counter_delta(0, u64::MAX), u64::MAX);
    }

    #[test]
    fn delta_no_progress_is_zero() {
        assert_eq!(steal_counter_delta(42, 42), 0);
    }

    #[test]
    fn clock_msr_selection_linux_rule() {
        // CLOCKSOURCE2 wins over CLOCKSOURCE; legacy only with
        // CLOCKSOURCE alone; neither means no clock.
        assert_eq!(
            select_clock_msrs(KVM_FEATURE_CLOCKSOURCE2 | KVM_FEATURE_CLOCKSOURCE),
            Some((MSR_KVM_SYSTEM_TIME_NEW, MSR_KVM_WALL_CLOCK_NEW))
        );
        assert_eq!(
            select_clock_msrs(KVM_FEATURE_CLOCKSOURCE),
            Some((MSR_KVM_SYSTEM_TIME, MSR_KVM_WALL_CLOCK))
        );
        assert_eq!(select_clock_msrs(0), None);
        // The MSR numbers themselves, from Linux asm/kvm_para.h.
        assert_eq!(MSR_KVM_WALL_CLOCK_NEW, 0x4b56_4d00);
        assert_eq!(MSR_KVM_SYSTEM_TIME_NEW, 0x4b56_4d01);
        assert_eq!(MSR_KVM_WALL_CLOCK, 0x11);
        assert_eq!(MSR_KVM_SYSTEM_TIME, 0x12);
    }

    #[test]
    fn pvclock_scaling() {
        // mul = 2^32 would be 1 ns/tick; as u32 the closest
        // full-scale value halves the delta.
        assert_eq!(pvclock_scale_delta(1000, 0x8000_0000, 0), 500);
        // Positive shift pre-scales the delta (host TSC slower
        // than the mul resolution), negative shift post-scales.
        assert_eq!(pvclock_scale_delta(1000, 0x8000_0000, 1), 1000);
        assert_eq!(pvclock_scale_delta(1000, 0x8000_0000, -1), 250);
        assert_eq!(pvclock_scale_delta(0, 0xFFFF_FFFF, 0), 0);
    }

    fn filled_info() -> PvclockVcpuTimeInfo {
        PvclockVcpuTimeInfo {
            version: 4,
            pad0: 0,
            tsc_timestamp: 1_000_000,
            system_time: 5_000_000_000,
            tsc_to_system_mul: 0x8000_0000,
            tsc_shift: 0,
            flags: PVCLOCK_TSC_STABLE_BIT,
            pad: [0; 2],
        }
    }

    #[test]
    fn pvclock_system_time_snapshot_rules() {
        let info = filled_info();
        // 2000 ticks at 0.5 ns/tick = 1000 ns past system_time.
        assert_eq!(
            pvclock_system_time(&info, 4, 1_002_000),
            Some(5_000_001_000)
        );
        // Torn snapshots: version changed, or odd (in flight).
        assert_eq!(pvclock_system_time(&info, 6, 1_002_000), None);
        let mut odd = info;
        odd.version = 5;
        assert_eq!(pvclock_system_time(&odd, 5, 1_002_000), None);
        // Freshly registered page the host has not filled yet.
        assert_eq!(
            pvclock_system_time(&PvclockVcpuTimeInfo::default(), 0, 123),
            None
        );
    }

    #[test]
    fn pvclock_wall_clock_combination() {
        let wall = PvclockWallClock {
            version: 2,
            sec: 1_700_000_000,
            nsec: 900_000_000,
        };
        // +0.2 s of system time carries into the next second.
        assert_eq!(
            pvclock_wall_clock(&wall, 2, 200_000_000),
            Some((1_700_000_001, 100_000_000))
        );
        assert_eq!(pvclock_wall_clock(&wall, 4, 0), None);
        let mut bad = wall;
        bad.nsec = 1_000_000_000;
        assert_eq!(pvclock_wall_clock(&bad, 2, 0), None);
    }

    #[test]
    fn pvclock_stable_requires_feature_bit() {
        let info = filled_info();
        assert!(pvclock_tsc_stable(
            &info,
            KVM_FEATURE_CLOCKSOURCE_STABLE_BIT
        ));
        // Flags set but feature bit absent: ignore flags.
        assert!(!pvclock_tsc_stable(&info, 0));
        let mut unstable = info;
        unstable.flags = 0;
        assert!(!pvclock_tsc_stable(
            &unstable,
            KVM_FEATURE_CLOCKSOURCE_STABLE_BIT
        ));
    }

    #[test]
    fn delta_backwards_or_wrapped_is_zero_not_huge() {
        // Counter reset / re-registration: resync, don't fabricate.
        assert_eq!(steal_counter_delta(1_000_000, 17), 0);
        assert_eq!(steal_counter_delta(u64::MAX - 5, 10), 0);
    }
}

/// pvclock page update protocol (#4171; Linux
/// `kvmclock` pvclock_vcpu_time_info, arch/x86/kernel/kvmclock.c +
/// Documentation/virt/kvm/cpuid.rst): the host updates the page by
/// bumping version to odd, writing fields, then bumping to even;
/// the guest retries if version is odd or changed mid-read. Flags:
/// PVCLOCK_TSC_STABLE_BIT (bit 0), PVCLOCK_GUEST_STOPPED (bit 1).
/// Getting the version dance wrong gives the guest torn time.
pub const PVCLOCK_TSC_STABLE_BIT: u32 = 1 << 0;
pub const PVCLOCK_GUEST_STOPPED: u32 = 1 << 1;

#[derive(Clone, Copy, Debug, Default, PartialEq, Eq)]
pub struct PvclockPage {
    pub version: u32,
    pub tsc_timestamp: u64,
    pub system_time_ns: u64,
    pub tsc_to_system_mul: u32,
    pub tsc_shift: i8,
    pub flags: u32,
}

/// Host-side update plan: the three writes in order. The planner
/// returns the version values so the writer cannot accidentally
/// publish an even version before the fields land.
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub struct PvclockUpdatePlan {
    pub odd_version: u32,
    pub even_version: u32,
}

pub fn pvclock_update_plan(current_version: u32) -> PvclockUpdatePlan {
    let odd = current_version.wrapping_add(1) | 1;
    PvclockUpdatePlan {
        odd_version: odd,
        even_version: odd.wrapping_add(1),
    }
}

/// Guest-side read verdict given the versions observed before and
/// after reading the fields.
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub enum PvclockReadVerdict {
    Accept,
    RetryOddVersion,
    RetryVersionChanged,
}

pub const fn pvclock_read_verdict(before: u32, after: u32) -> PvclockReadVerdict {
    if before % 2 == 1 {
        PvclockReadVerdict::RetryOddVersion
    } else if before != after {
        PvclockReadVerdict::RetryVersionChanged
    } else {
        PvclockReadVerdict::Accept
    }
}

/// Guest time computation: system_time + ((tsc - tsc_timestamp)
/// shifted and scaled by tsc_to_system_mul), the kvmclock formula.
/// Shift is signed: positive shifts left before multiplying.
pub fn pvclock_guest_time_ns(page: &PvclockPage, guest_tsc: u64) -> u64 {
    let delta = guest_tsc.wrapping_sub(page.tsc_timestamp);
    let shifted = if page.tsc_shift >= 0 {
        delta << page.tsc_shift
    } else {
        delta >> (-page.tsc_shift)
    };
    let scaled = (u128::from(shifted) * u128::from(page.tsc_to_system_mul)) >> 32;
    page.system_time_ns.saturating_add(scaled as u64)
}

/// tsc_to_system_mul / shift selection for a TSC frequency: the
/// multiplier converts TSC ticks to ns as mul/2^32 after shifting.
/// Linux picks shift so the multiplier fits 32 bits with maximum
/// precision. Returns (mul, shift).
pub fn pvclock_mul_shift(tsc_khz: u64) -> Option<(u32, i8)> {
    if tsc_khz == 0 {
        return None;
    }
    // ns per tick = 1e6 / tsc_khz. mul = ns_per_tick * 2^(32-shift).
    let mut shift: i8 = 0;
    let mut mul = (1_000_000u128 << 32) / u128::from(tsc_khz);
    while mul > u128::from(u32::MAX) {
        mul >>= 1;
        shift += 1;
        if shift > 31 {
            return None;
        }
    }
    while mul < (1u128 << 31) && shift > -31 {
        mul <<= 1;
        shift -= 1;
    }
    Some((mul as u32, shift))
}

/// GUEST_STOPPED decision (#4171 item 3): set when the vCPU is
/// paused/suspended so the guest knows time may jump; cleared on
/// resume with a fresh page update.
pub const fn pvclock_flags(stable: bool, guest_stopped: bool) -> u32 {
    (if stable { PVCLOCK_TSC_STABLE_BIT } else { 0 })
        | (if guest_stopped {
            PVCLOCK_GUEST_STOPPED
        } else {
            0
        })
}

#[cfg(test)]
mod wave3_kvm_pvclock_tests {
    use super::*;

    #[test]
    fn version_dance() {
        let plan = pvclock_update_plan(4);
        assert_eq!(plan.odd_version, 5);
        assert_eq!(plan.even_version, 6);
        assert_eq!(pvclock_read_verdict(6, 6), PvclockReadVerdict::Accept);
        assert_eq!(
            pvclock_read_verdict(5, 6),
            PvclockReadVerdict::RetryOddVersion
        );
        assert_eq!(
            pvclock_read_verdict(6, 8),
            PvclockReadVerdict::RetryVersionChanged
        );
    }

    #[test]
    fn guest_time_math() {
        // 2 GHz TSC: 0.5 ns/tick.
        let (mul, shift) = pvclock_mul_shift(2_000_000).unwrap();
        let page = PvclockPage {
            version: 2,
            tsc_timestamp: 1_000_000,
            system_time_ns: 5_000_000,
            tsc_to_system_mul: mul,
            tsc_shift: shift,
            flags: 0,
        };
        // +2M ticks = +1ms.
        let t = pvclock_guest_time_ns(&page, 3_000_000);
        assert!((5_999_000..=6_001_000).contains(&t), "t={t}");
        assert_eq!(pvclock_mul_shift(0), None);
    }

    #[test]
    fn flags_composition() {
        assert_eq!(pvclock_flags(true, false), PVCLOCK_TSC_STABLE_BIT);
        assert_eq!(pvclock_flags(false, true), PVCLOCK_GUEST_STOPPED);
        assert_eq!(pvclock_flags(false, false), 0);
    }
}
