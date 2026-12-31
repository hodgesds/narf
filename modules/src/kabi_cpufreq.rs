// SPDX-License-Identifier: GPL-2.0-or-later
// SPDX-FileCopyrightText: NARF contributors
// Linux kernel credits: see LICENSES.md.

//! CPUFreq driver KABI family (tracker #2932, phase 1).
//!
//! The kernel-side implementation behind the `narf_register_cpufreq_driver`,
//! `narf_unregister_cpufreq_driver`, `narf_rdmsr_safe`, `narf_wrmsr_safe`,
//! `narf_cpuid` and `narf_cpu_current` exports (see `kabi.rs` — the exports
//! themselves are thin validation + delegation; the registry lives here).
//!
//! ## Shape
//!
//! The family follows the PCI/USB/DT precedent and the platform-driver
//! family (`kabi_platform.rs`): a per-owner registry in this crate, and
//! an explicit `unregister_module_cpufreq_drivers` backstop the loader
//! runs on unload (see `syscalls.rs`, both the delete path and the
//! init-failure unwind). One driver at a time, as in Linux
//! (`cpufreq_register_driver` returns `-EEXIST` "when another driver got
//! here first", `drivers/cpufreq/cpufreq.c`).
//!
//! The one deliberate deviation from the KABI design record
//! (cpufreq-kabi-design.md §4.1/§4.7) is the argument
//! shape: the design's `repr(C)` ops struct (`*const
//! NarfCpufreqDriverOps`) is NOT used. The in-tree rule is the USB
//! export's comment in `kabi.rs` — "Flat C arguments, one per
//! `usb_device_id` field, so no `repr(C)` struct has to be shared with
//! separately compiled modules" — and flat arguments are strictly
//! stronger here: the signature CRC covers every field of a flat
//! argument list, while a struct-pointer argument's CRC covers only
//! the struct's *name*, not its layout. A module redeclares the
//! signatures by hand, so a kernel-side struct definition would not
//! prevent layout drift anyway. The six driver callbacks cross as six
//! flat `usize` addresses; the phase-2 core refactor defines the
//! trampolines that call them (see below).
//!
//! ## Driver callback contract (phase 2 calls these; phase 1 only stores them)
//!
//! The core calls each callback on the CPU it names, through the module
//! call gate (Linux: the governor/core applies limits, then calls
//! `.target` / `.setpolicy`; `amd-pstate` in passive mode only executes).
//! Signatures, all `extern "C" fn(...) -> i32` returning `0` or a negative
//! errno (`-ENODEV` no hardware, `-EIO` MSR `#GP`, `-EINVAL` bad args):
//!
//!   * `init_cpu(cpu: u32)` — required. Read caps, enable the backend,
//!     program the initial autonomous request on `cpu`.
//!   * `program(cpu: u32, min_perf: u8, max_perf: u8, desired_perf: u8,
//!     epp: u8)` — required. Program one fully-resolved request window
//!     on `cpu`; the core has already applied policy + thermal ceiling.
//!   * `current(cpu: u32, ...)` — optional (`0` = not implemented).
//!     Report delivered performance on `cpu`.
//!   * `suspend(cpu: u32)` / `resume(cpu: u32)` — optional. Quiesce on
//!     suspend; re-enable + re-seed from hardware on resume.
//!   * `exit_cpu(cpu: u32)` — optional. Per-CPU teardown on unload;
//!     hardware keeps its last request (the HWP/CPPC enable bits are
//!     sticky and are never cleared by unload).
//!
//! The exact `current` out-shape (caps/perf reporting) is settled by
//! the phase-2 core refactor, which owns the trampolines; phase 1 stores
//! the addresses opaque, exactly like `probe: usize` elsewhere.
//!
//! ## Deferred to the core refactor (phase 2), not this file
//!
//!   * The kind-vs-hardware `-ENODEV` check (design §4.1). Phase 1
//!     validates the kind range only. The check belongs with the
//!     core's detection: calling the caching `cpufreq::backend()`
//!     probe from registration could poison the backend cache on a
//!     machine whose AML namespace is not built yet (the `_PSS`
//!     probe reads it), and the core's re-resolve on registration
//!     (Linux cpu-drivers.rst §1.2) is phase-2 work anyway. Until
//!     then the module self-checks in `narf_module_init` (Linux's
//!     `x86_match_cpu` pattern) and the core's `init_cpu` probe
//!     returns `-ENODEV` on mismatched hardware.
//!   * Tick-through-the-gate accounting (design §5.4) and the
//!     `-EBUSY` "tick in flight" refusal on unregister (design
//!     §4.2). No tick path calls into a driver yet, so no tick can
//!     be in flight; the rule lands with the gate entry path.
//!   * Core re-resolution on late registration (design §7.2).
//!
//! ## aarch64
//!
//! The KABI is x86-only by construction (MSR/CPUID). On aarch64 the
//! exports exist with the same signatures and CRCs — the table is
//! arch-uniform — but `narf_register_cpufreq_driver`,
//! `narf_rdmsr_safe`, `narf_wrmsr_safe` and `narf_cpuid` answer
//! `-ENODEV`: every backend kind is one of x86's, and there is no
//! MSR/CPUID to read. `narf_cpu_current` works on both arches. The
//! drivers of aarch64 are built in and set a frequency of a policy
//! (`narf_power::cpufreq_policy`), which these callbacks cannot say
//! (tracker #2932, Q7).

use narf_lib::sync::IrqSafeSpinLock;

/// Backend kind 0: Intel HWP (`IA32_HWP_CAPABILITIES` +
/// `IA32_HWP_REQUEST`). Linux `intel_pstate`.
pub const CPUFREQ_KIND_INTEL_HWP: u32 = 0;
/// Backend kind 1: AMD CPPC (`MSR_AMD_CPPC_CAP1` + `MSR_AMD_CPPC_REQ`).
/// Linux `amd-pstate`.
pub const CPUFREQ_KIND_AMD_CPPC: u32 = 1;
/// Backend kind 2: ACPI `_PSS` + `_PCT`. Linux `acpi-cpufreq`, the
/// generic fallback. The NARF backend is still a stub
/// (`power/src/cpufreq.rs`: `read_pss_package` returns `None`,
/// `write_desired_pss` is a deferred no-op) — do not modularise it
/// until the backend is real (tracker #2932, phase 4).
pub const CPUFREQ_KIND_ACPI_PSS: u32 = 2;

/// One registered cpufreq driver. At most one exists at a time.
///
/// The fields are the KABI registry payload: phase 1 only stores the
/// driver record and the phase-2 core reads the callbacks back, so
/// nothing in this crate reads them yet.
#[allow(dead_code)]
#[derive(Debug)]
struct CpufreqDriverEntry {
    owner: u64,
    name: narf_lib::tcb_arena::TcbString,
    kind: u32,
    /// Required: `extern "C" fn(cpu: u32) -> i32`.
    init_cpu: usize,
    /// Required: `extern "C" fn(cpu: u32, min: u8, max: u8,
    /// desired: u8, epp: u8) -> i32`.
    program: usize,
    /// Optional (`0` = absent): current-perf report callback.
    current: usize,
    /// Optional (`0` = absent): suspend callback.
    suspend: usize,
    /// Optional (`0` = absent): resume callback.
    resume: usize,
    /// Optional (`0` = absent): per-CPU teardown callback.
    exit_cpu: usize,
}

static CPUFREQ_DRIVER: IrqSafeSpinLock<Option<CpufreqDriverEntry>> = IrqSafeSpinLock::new(None);

/// Register `owner`'s cpufreq driver. `name` is copied into
/// kernel-owned storage; the six callback addresses must stay mapped
/// for as long as the driver is registered. Returns `0`, `-EINVAL`
/// for an unknown kind or a null required callback, `-EBUSY` when a
/// driver is already registered, `-ENODEV` on aarch64 (the kinds are
/// x86's).
//
// Nine flat arguments mirror the `narf_register_cpufreq_driver` KABI
// export in `kabi.rs`: flat C arguments, one per field, so the
// signature CRC covers every field (see the module docs above).
// Bundling them into a params struct would change the KABI surface.
#[allow(clippy::too_many_arguments)]
pub fn register_cpufreq_driver(
    owner: u64,
    name: &str,
    kind: u32,
    init_cpu: usize,
    program: usize,
    current: usize,
    suspend: usize,
    resume: usize,
    exit_cpu: usize,
) -> i32 {
    if kind > CPUFREQ_KIND_ACPI_PSS || init_cpu == 0 || program == 0 {
        return -22; // -EINVAL
    }
    if cfg!(target_arch = "aarch64") {
        return -19; // -ENODEV: the kinds are x86's.
    }
    let mut g = CPUFREQ_DRIVER.lock();
    if g.is_some() {
        return -16; // -EBUSY: one driver at a time (Linux -EEXIST).
    }
    *g = Some(CpufreqDriverEntry {
        owner,
        name: narf_lib::tcb_arena::TcbString::copy_from_str(name),
        kind,
        init_cpu,
        program,
        current,
        suspend,
        resume,
        exit_cpu,
    });
    0
}

/// Unregister `owner`'s cpufreq driver. Called from the module's
/// `narf_module_exit`, before its text is unmapped. Returns `0`, or
/// `-ENODEV` when this module has no driver registered.
pub fn unregister_cpufreq_driver(owner: u64) -> i32 {
    let mut g = CPUFREQ_DRIVER.lock();
    if g.as_ref().is_some_and(|entry| entry.owner == owner) {
        *g = None;
        0
    } else {
        -19 // -ENODEV
    }
}

/// Loader backstop: drop the driver owned by `owner` without calling
/// any callback — the module is Going by now, so the gate would
/// refuse, and the exit path already had its chance to unregister.
/// Called from `syscalls.rs` (both the delete path and the
/// init-failure unwind) before the module's text is unmapped. A
/// dangling ops address on the tick path would be a fatal fault, so
/// this is not optional.
pub fn unregister_module_cpufreq_drivers(owner: u64) {
    let mut g = CPUFREQ_DRIVER.lock();
    if g.as_ref().is_some_and(|entry| entry.owner == owner) {
        *g = None;
    }
}

/// Read an MSR with the `#GP`-safe probe (`rdmsr_or_gp`). Returns `0`
/// and writes `*out` on success, `-EIO` when the access faults
/// (BIOS-locked MSR), `-EINVAL` for a null `out`, `-ENODEV` on
/// aarch64 (no MSRs on this arch).
///
/// # Safety
/// `out` is non-null and names writable, aligned `u64` storage.
pub unsafe fn rdmsr_safe(msr: u32, out: *mut u64) -> i32 {
    if out.is_null() {
        return -22; // -EINVAL
    }
    rdmsr_safe_arch(msr, out)
}

#[cfg(target_arch = "x86_64")]
fn rdmsr_safe_arch(msr: u32, out: *mut u64) -> i32 {
    use narf_arch::x86_64::msr::rdmsr_or_gp;
    match rdmsr_or_gp(msr) {
        // SAFETY: `out` is non-null (checked by the caller) and names
        // writable, aligned storage for the call.
        Ok(value) => unsafe {
            out.write(value);
            0
        },
        Err(_) => -5, // -EIO: #GP or any other trap during the access.
    }
}

#[cfg(target_arch = "aarch64")]
fn rdmsr_safe_arch(_msr: u32, _out: *mut u64) -> i32 {
    -19 // -ENODEV
}

/// Write an MSR with the `#GP`-safe probe (`wrmsr_or_gp`). The fast
/// path keeps the safe variant on every write in v1 — NARF has no
/// equivalent of Linux's "probe once with `_safe`, then write raw"
/// split, and the `#GP` recovery cost is paid only on failure. At
/// 10 Hz per CPU the success-path overhead of the probe-armed write
/// is the thing to measure (phase 2), not to optimise by dropping
/// safety. Returns `0`, `-EIO` when the access faults, `-ENODEV` on
/// aarch64.
pub fn wrmsr_safe(msr: u32, value: u64) -> i32 {
    wrmsr_safe_arch(msr, value)
}

#[cfg(target_arch = "x86_64")]
fn wrmsr_safe_arch(msr: u32, value: u64) -> i32 {
    use narf_arch::x86_64::msr::wrmsr_or_gp;
    match wrmsr_or_gp(msr, value) {
        Ok(()) => 0,
        Err(_) => -5, // -EIO
    }
}

#[cfg(target_arch = "aarch64")]
fn wrmsr_safe_arch(_msr: u32, _value: u64) -> i32 {
    -19 // -ENODEV
}

/// CPUID leaf read. The export does the bound check itself
/// (`cpuid(0,0)` / `cpuid(0x8000_0000,0)`) and returns `-EINVAL`
/// for an out-of-range leaf — defence in depth, since a garbage
/// leaf is architecturally safe (returns reserved values) but a
/// buggy module should fail loudly. The subleaf is passed through
/// unchecked: no generic valid-subleaf range exists, and an
/// out-of-range subleaf returns zeros. Returns `0` and writes all
/// four `*out` on success, `-EINVAL` for a null `out` pointer or an
/// out-of-range leaf, `-ENODEV` on aarch64.
///
/// # Safety
/// All four `out` pointers are non-null and name writable, aligned
/// `u32` storage.
pub unsafe fn cpuid(
    leaf: u32,
    subleaf: u32,
    out_eax: *mut u32,
    out_ebx: *mut u32,
    out_ecx: *mut u32,
    out_edx: *mut u32,
) -> i32 {
    if out_eax.is_null() || out_ebx.is_null() || out_ecx.is_null() || out_edx.is_null() {
        return -22; // -EINVAL
    }
    cpuid_arch(leaf, subleaf, out_eax, out_ebx, out_ecx, out_edx)
}

#[cfg(target_arch = "x86_64")]
fn cpuid_arch(
    leaf: u32,
    subleaf: u32,
    out_eax: *mut u32,
    out_ebx: *mut u32,
    out_ecx: *mut u32,
    out_edx: *mut u32,
) -> i32 {
    use narf_arch::x86_64::cpuid::cpuid;
    // SAFETY: leaves 0 and 0x8000_0000 are always defined.
    let (max_basic, _, _, _) = unsafe { cpuid(0, 0) };
    // SAFETY: leaf 0x8000_0000 is always defined, and `cpuid`
    // executes with no memory access — it only returns the maximum
    // extended leaf in EAX.
    let (max_ext, _, _, _) = unsafe { cpuid(0x8000_0000, 0) };
    let in_range = if leaf < 0x8000_0000 {
        leaf <= max_basic
    } else {
        leaf <= max_ext
    };
    if !in_range {
        return -22; // -EINVAL
    }
    // SAFETY: bounded above; the four out pointers are non-null
    // (checked by the caller) and name writable, aligned storage.
    let (eax, ebx, ecx, edx) = unsafe { cpuid(leaf, subleaf) };
    // SAFETY: the four out pointers are non-null (checked at the top
    // of `cpuid`) and name writable, aligned `u32` storage, per the
    // caller's safety contract on `cpuid`.
    unsafe {
        out_eax.write(eax);
        out_ebx.write(ebx);
        out_ecx.write(ecx);
        out_edx.write(edx);
    }
    0
}

#[cfg(target_arch = "aarch64")]
fn cpuid_arch(
    _leaf: u32,
    _subleaf: u32,
    _out_eax: *mut u32,
    _out_ebx: *mut u32,
    _out_ecx: *mut u32,
    _out_edx: *mut u32,
) -> i32 {
    -19 // -ENODEV
}

/// The executing CPU id (`smp_processor_id()`). The driver uses it
/// defensively: every callback takes a `cpu: u32` argument from the
/// core, and the driver asserts `narf_cpu_current() == cpu` before
/// touching an MSR — the in-module check that a tick did not get
/// misdirected. Infallible, no error return, no cap (it reveals only
/// the CPU id, which any module can already infer). Works on both
/// arches.
pub fn cpu_current() -> u32 {
    narf_lib::percpu::current_cpu() as u32
}
