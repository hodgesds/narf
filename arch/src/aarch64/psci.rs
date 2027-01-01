// SPDX-License-Identifier: GPL-2.0-or-later
// SPDX-FileCopyrightText: NARF contributors
// Linux kernel credits: see LICENSES.md.

//! PSCI (Power State Coordination Interface) — clean-room.
//!
//! References:
//! - **"Arm Power State Coordination Interface (PSCI)"** v1.2
//!   (free PDF, developer.arm.com — DEN0022D).
//! - **"SMC Calling Convention"** v1.5 (DEN0028E).
//!
//! PSCI is the standard SMC-based interface for waking secondary
//! CPUs, suspending the system, and powering the platform off /
//! resetting it. The conduit is firmware-defined: QEMU `virt`
//! exposes PSCI via HVC; bare-metal silicon with a secure monitor
//! uses SMC. The boot path selects the conduit from the DT `/psci`
//! node's `method` property (see [`conduit_from_method`]) and
//! falls back to HVC when there is no DTB, no `/psci` node, or an
//! unknown method. Until then the default is HVC.
//!
//! This module is the single PSCI owner: it holds the function-id
//! table, the conduit selector, the trap dispatch, and the
//! PSCI_FEATURES / PSCI_VERSION negotiation. `frame` SMP and
//! `power` both issue PSCI calls through here — nothing else in
//! the tree issues an `smc #0` / `hvc #0` for PSCI.
//!
//! ## Function IDs (PSCI 1.0+ §5.2)
//!
//! | id           | name                      |
//! |--------------|---------------------------|
//! | 0x8400_0000  | PSCI_VERSION              |
//! | 0x8400_0001  | CPU_SUSPEND (32-bit)      |
//! | 0x8400_0002  | CPU_OFF                   |
//! | 0x8400_0003  | CPU_ON (32-bit)           |
//! | 0x8400_0004  | AFFINITY_INFO (32-bit)    |
//! | 0x8400_0005  | MIGRATE (32-bit)          |
//! | 0x8400_0006  | MIGRATE_INFO_TYPE         |
//! | 0x8400_0007  | MIGRATE_INFO_UP_CPU (64)  |
//! | 0x8400_0008  | SYSTEM_OFF                |
//! | 0x8400_0009  | SYSTEM_RESET              |
//! | 0x8400_000A  | PSCI_FEATURES             |
//! | 0x8400_000B  | CPU_FREEZE                |
//! | 0x8400_000C  | CPU_DEFAULT_SUSPEND (64)  |
//! | 0x8400_000D  | NODE_HW_STATE (64)        |
//! | 0x8400_000E  | SYSTEM_SUSPEND (64)       |
//! | 0x8400_000F  | PSCI_SET_SUSPEND_MODE     |
//! | 0x8400_0010  | PSCI_STAT_RESIDENCY (64)  |
//! | 0x8400_0011  | PSCI_STAT_COUNT (64)      |
//! | 0x8400_0012  | SYSTEM_RESET2 (64)        |
//! | 0x8400_0013  | MEM_PROTECT               |
//! | 0x8400_0014  | MEM_PROTECT_CHECK_RANGE   |
//! | 0xC400_0001  | CPU_SUSPEND (64-bit)      |
//! | 0xC400_0003  | CPU_ON (64-bit)           |
//! | 0xC400_0004  | AFFINITY_INFO (64-bit)    |
//!
//! Used: PSCI_VERSION, CPU_ON, CPU_OFF, AFFINITY_INFO, CPU_SUSPEND,
//! SYSTEM_OFF, SYSTEM_RESET and SYSTEM_RESET2, with PSCI_FEATURES
//! negotiation at init, where MIGRATE_INFO_TYPE and MIGRATE_INFO_UP_CPU
//! also say which CPU a trusted OS keeps to itself. The remaining IDs are
//! the table, for callers that need them; issuing one the firmware does not
//! implement returns `PSCI_NOT_SUPPORTED`.

#![cfg(target_arch = "aarch64")]
#![allow(dead_code)]

/// PSCI function ids.
pub const PSCI_VERSION: u32 = 0x8400_0000;
pub const PSCI_CPU_SUSPEND_32: u32 = 0x8400_0001;
pub const PSCI_CPU_OFF: u32 = 0x8400_0002;
pub const PSCI_CPU_ON_32: u32 = 0x8400_0003;
pub const PSCI_AFFINITY_INFO_32: u32 = 0x8400_0004;
pub const PSCI_MIGRATE_32: u32 = 0x8400_0005;
pub const PSCI_MIGRATE_INFO_TYPE: u32 = 0x8400_0006;
pub const PSCI_MIGRATE_INFO_UP_CPU_64: u32 = 0xC400_0007;
pub const PSCI_SYSTEM_OFF: u32 = 0x8400_0008;
pub const PSCI_SYSTEM_RESET: u32 = 0x8400_0009;
pub const PSCI_FEATURES: u32 = 0x8400_000A;
pub const PSCI_CPU_FREEZE: u32 = 0x8400_000B;
pub const PSCI_CPU_DEFAULT_SUSPEND_64: u32 = 0xC400_000C;
pub const PSCI_NODE_HW_STATE_64: u32 = 0xC400_000D;
pub const PSCI_SYSTEM_SUSPEND_64: u32 = 0xC400_000E;
pub const PSCI_SET_SUSPEND_MODE: u32 = 0x8400_000F;
pub const PSCI_STAT_RESIDENCY_64: u32 = 0xC400_0010;
pub const PSCI_STAT_COUNT_64: u32 = 0xC400_0011;
pub const PSCI_SYSTEM_RESET2_64: u32 = 0xC400_0012;
pub const PSCI_MEM_PROTECT: u32 = 0x8400_0013;
pub const PSCI_MEM_PROTECT_CHECK_RANGE_64: u32 = 0xC400_0014;
pub const PSCI_CPU_SUSPEND_64: u32 = 0xC400_0001;
pub const PSCI_CPU_ON_64: u32 = 0xC400_0003;
pub const PSCI_AFFINITY_INFO_64: u32 = 0xC400_0004;

/// PSCI return codes (§5.2.2 Table 5).
pub const PSCI_SUCCESS: i32 = 0;
pub const PSCI_NOT_SUPPORTED: i32 = -1;
pub const PSCI_INVALID_PARAMS: i32 = -2;
pub const PSCI_DENIED: i32 = -3;
pub const PSCI_ALREADY_ON: i32 = -4;
pub const PSCI_ON_PENDING: i32 = -5;
pub const PSCI_INTERNAL_FAIL: i32 = -6;
pub const PSCI_NOT_PRESENT: i32 = -7;
pub const PSCI_DISABLED: i32 = -8;
pub const PSCI_INVALID_ADDRESS: i32 = -9;

/// `PSCI_0_2_AFFINITY_LEVEL_*`: what [`affinity_info`] answers of a CPU.
pub const AFFINITY_LEVEL_ON: i32 = 0;
pub const AFFINITY_LEVEL_OFF: i32 = 1;
pub const AFFINITY_LEVEL_ON_PENDING: i32 = 2;

/// `PSCI_0_2_TOS_*`: what [`migrate_info_type`] answers. A trusted OS that
/// runs on one CPU only, with a firmware that can move it or not, and one that
/// runs on all or is not there.
pub const TOS_UP_MIGRATE: i32 = 0;
pub const TOS_UP_NO_MIGRATE: i32 = 1;
pub const TOS_MP: i32 = 2;
/// `MPIDR_HWID_BITMASK`: Aff3 and Aff2 to Aff0.
const MPIDR_HWID_MASK: u64 = 0xff_00ff_ffff;

/// Issue an SMC32 call per SMCCC §5. Returns the four 32-bit
/// result registers (X0..X3 truncated).
///
/// Only X0..X3 are read back: the PSCI functions NARF calls return
/// at most four words, and SMCCC v1.1+ (DEN0028 §2.7) mandates the
/// callee preserve X4..X17, so the compiler may keep live values
/// there across the call. It counts as an access to memory: a CPU that it
/// starts, or this one when it goes off, relies on every store before it.
///
/// # Safety
/// CPL = 0 (EL1). Issuing SMCs has well-defined semantics on
/// every supported board.
#[inline]
pub unsafe fn smc(fn_id: u32, arg1: u64, arg2: u64, arg3: u64) -> [u64; 4] {
    let mut x0 = fn_id as u64;
    let mut x1 = arg1;
    let mut x2 = arg2;
    let mut x3 = arg3;
    // SAFETY: caller-asserted EL1; SMC conduit per SMCCC.
    unsafe {
        core::arch::asm!(
            "smc #0",
            inout("x0") x0,
            inout("x1") x1,
            inout("x2") x2,
            inout("x3") x3,
            options(nostack),
        );
    }
    [x0, x1, x2, x3]
}

/// Issue an HVC call per SMCCC §5. Used by hypervisors that route
/// firmware calls via HVC instead of SMC. Same X4..X17
/// preservation contract as [`smc`] (SMCCC v1.1+).
///
/// # Safety
/// EL1; HVC traps to EL2 (must be a valid hypervisor entrypoint
/// or fault).
#[inline]
pub unsafe fn hvc(fn_id: u32, arg1: u64, arg2: u64, arg3: u64) -> [u64; 4] {
    let mut x0 = fn_id as u64;
    let mut x1 = arg1;
    let mut x2 = arg2;
    let mut x3 = arg3;
    // SAFETY: caller-asserted.
    unsafe {
        core::arch::asm!(
            "hvc #0",
            inout("x0") x0,
            inout("x1") x1,
            inout("x2") x2,
            inout("x3") x3,
            options(nostack),
        );
    }
    [x0, x1, x2, x3]
}

/// SMC conduit selector. QEMU virt + most ARM hypervisors route
/// PSCI through HVC; bare-metal silicon with a secure monitor uses
/// SMC. NARF defaults to HVC (matches QEMU virt + KVM-hosted
/// guests); the boot path selects the real conduit from the DT
/// `/psci` `method` property via [`set_conduit`].
#[derive(Copy, Clone, Debug, PartialEq, Eq)]
pub enum Conduit {
    Hvc,
    Smc,
}

use core::sync::atomic::{AtomicU32, AtomicU64, AtomicU8, Ordering};

static CONDUIT: AtomicU8 = AtomicU8::new(0); // 0 = HVC, 1 = SMC.

/// Override the PSCI call conduit. `Hvc` (the default) suits QEMU
/// virt, KVM, Xen, Hyper-V; `Smc` suits bare-metal with a secure
/// monitor.
pub fn set_conduit(c: Conduit) {
    CONDUIT.store(
        match c {
            Conduit::Hvc => 0,
            Conduit::Smc => 1,
        },
        Ordering::Release,
    );
}

/// The currently selected conduit (`Hvc` until the boot path
/// selects otherwise).
pub fn conduit() -> Conduit {
    match CONDUIT.load(Ordering::Acquire) {
        1 => Conduit::Smc,
        _ => Conduit::Hvc,
    }
}

/// Map a DT `/psci` `method` property value to a conduit, per the
/// `arm,psci` devicetree binding: `"hvc"` or `"smc"`. Anything else
/// (`None`) means the caller keeps the HVC default.
pub fn conduit_from_method(method: &str) -> Option<Conduit> {
    match method {
        "hvc" => Some(Conduit::Hvc),
        "smc" => Some(Conduit::Smc),
        _ => None,
    }
}

/// Fake SMC/HVC trap for kernel tests: `set_fake_trap` installs a
/// stand-in that records the selected conduit + function id and
/// returns canned values, so the selection and negotiation logic is
/// covered off-silicon. Compiled out of production kernels.
#[cfg(any(test, feature = "kernel-test"))]
pub type FakeTrapFn = fn(Conduit, u32, u64, u64, u64) -> [u64; 4];

#[cfg(any(test, feature = "kernel-test"))]
static FAKE_TRAP: narf_lib::sync::IrqSafeSpinLock<Option<FakeTrapFn>> =
    narf_lib::sync::IrqSafeSpinLock::new(None);

/// Install (or clear with `None`) the fake trap used by kernel
/// tests. Test-only: compiled out of production kernels. Callers
/// must restore `None` (and re-run [`init`]) before returning so
/// later tests observe real firmware.
#[cfg(any(test, feature = "kernel-test"))]
pub fn set_fake_trap(fake: Option<FakeTrapFn>) {
    *FAKE_TRAP.lock() = fake;
}

#[inline]
fn dispatch(fn_id: u32, a1: u64, a2: u64, a3: u64) -> [u64; 4] {
    // Test-only seam: a fake trap replaces the real SMC/HVC.
    #[cfg(any(test, feature = "kernel-test"))]
    let fake = *FAKE_TRAP.lock();
    #[cfg(any(test, feature = "kernel-test"))]
    if let Some(fake) = fake {
        return fake(conduit(), fn_id, a1, a2, a3);
    }
    match CONDUIT.load(Ordering::Acquire) {
        // SAFETY: EL1; SMC conduit confirmed by platform boot path
        // via `set_conduit(Conduit::Smc)`.
        // SAFETY: Valid memory or trusted environment
        1 => unsafe { smc(fn_id, a1, a2, a3) },
        // SAFETY: EL1; HVC conduit — traps to EL2 hypervisor or
        // firmware handling PSCI on behalf of the guest.
        // SAFETY: Valid memory or trusted environment
        _ => unsafe { hvc(fn_id, a1, a2, a3) },
    }
}

/// PSCI version: returns `(major, minor)` per §5.2.4.
///
/// Bit 31 of a PSCI version is zero, so a negative return is a status, not
/// a version: `NOT_SUPPORTED` from an EL2 stub or SMCCC firmware with no
/// PSCI behind the conduit. That reads as `(0, 0)`, "absent".
pub fn version() -> (u16, u16) {
    let r = dispatch(PSCI_VERSION, 0, 0, 0);
    let v = r[0] as u32;
    if v & (1 << 31) != 0 {
        return (0, 0);
    }
    ((v >> 16) as u16, (v & 0xFFFF) as u16)
}

/// Query whether a PSCI function is implemented (PSCI_FEATURES,
/// §5.2.1). Returns the raw status: `PSCI_SUCCESS` (0) means the
/// function is implemented, `PSCI_NOT_SUPPORTED` otherwise.
pub fn features(fn_id: u32) -> i32 {
    let r = dispatch(PSCI_FEATURES, fn_id as u64, 0, 0);
    r[0] as i32
}

/// Power off the system (gracefully shut down). Does not return on
/// success.
pub fn system_off() -> i32 {
    let r = dispatch(PSCI_SYSTEM_OFF, 0, 0, 0);
    r[0] as i32
}

/// Reset the system.
pub fn system_reset() -> i32 {
    let r = dispatch(PSCI_SYSTEM_RESET, 0, 0, 0);
    r[0] as i32
}

/// `SYSTEM_RESET2` (PSCI 1.1, §5.17): `reset_type` bit 31 clear is an
/// architectural reset (0 = `SYSTEM_WARM_RESET`), `cookie` is passed
/// through. Returns only on failure.
pub fn system_reset2(reset_type: u32, cookie: u64) -> i32 {
    let r = dispatch(PSCI_SYSTEM_RESET2_64, u64::from(reset_type), cookie, 0);
    r[0] as i32
}

/// `psci_init_system_reset2`: on PSCI 1.0+ firmware, `PSCI_FEATURES` does
/// not answer `NOT_SUPPORTED` for `SYSTEM_RESET2`.
pub fn system_reset2_supported() -> bool {
    version().0 >= 1 && features(PSCI_SYSTEM_RESET2_64) != PSCI_NOT_SUPPORTED
}

/// Power off the calling CPU, whose interrupts are masked (`cpu_psci_cpu_die`,
/// `psci_0_2_cpu_off`). The firmware writes back the caches that go with it.
/// Returns only on failure.
///
/// "There are no known implementations of PSCI actually using the power state
/// field, pass a sensible default for now."
pub fn cpu_off() -> i32 {
    let r = dispatch(PSCI_CPU_OFF, u64::from(POWER_STATE_0_2_TYPE), 0, 0);
    r[0] as i32
}

/// AFFINITY_INFO: whether the CPUs of the affinity instance `target_aff` at
/// `lowest_level` are on. For one CPU, its MPIDR and level 0
/// (`psci_affinity_info`).
pub fn affinity_info(target_aff: u64, lowest_level: u64) -> i32 {
    let r = dispatch(PSCI_AFFINITY_INFO_64, target_aff, lowest_level, 0);
    r[0] as i32
}

/// MIGRATE_INFO_TYPE: which kind of trusted OS there is.
pub fn migrate_info_type() -> i32 {
    let r = dispatch(PSCI_MIGRATE_INFO_TYPE, 0, 0, 0);
    r[0] as i32
}

/// MIGRATE_INFO_UP_CPU: the MPIDR of the CPU that a [`TOS_UP_MIGRATE`] or
/// [`TOS_UP_NO_MIGRATE`] one is on.
pub fn migrate_info_up_cpu() -> u64 {
    dispatch(PSCI_MIGRATE_INFO_UP_CPU_64, 0, 0, 0)[0]
}

/// Power on a CPU (PSCI 1.0 §5.1.4). `target_aff` is the MPIDR
/// affinity pack of the target CPU, `entry` a *physical* address —
/// the AP starts with the MMU off — and `context` an opaque value
/// delivered to the AP. Returns the raw PSCI status (`0` on
/// success); callers map it to their own error type.
pub fn cpu_on(target_aff: u64, entry: u64, context: u64) -> i32 {
    let r = dispatch(PSCI_CPU_ON_64, target_aff, entry, context);
    r[0] as i32
}

/// Suspend the calling CPU (PSCI 1.0 §5.4.2). `power_state` is the
/// firmware-defined encoding (see `power::psci::encode_power_state`
/// for the original format); `entry` is the physical resume address
/// used for power-down states and `context` an opaque value
/// delivered on resume. Returns the raw PSCI status; returns (with
/// `PSCI_SUCCESS`) on wake from a standby state.
pub fn cpu_suspend(power_state: u32, entry: u64, context: u64) -> i32 {
    let r = dispatch(PSCI_CPU_SUSPEND_64, power_state as u64, entry, context);
    r[0] as i32
}

/// Suspend the calling CPU in standby (power_state 0: StateID 0,
/// standby, affinity level 0). For standby states the entry/context
/// arguments are ignored (PSCI 1.2 §5.4.2) and the CPU resumes at
/// the instruction after the call, like WFI — so this is the idle
/// entry, not a power-down. Returns the raw PSCI status.
pub fn cpu_suspend_standby() -> i32 {
    cpu_suspend(0, 0, 0)
}

/// `true` iff PSCI is implemented (PSCI_VERSION returns a sane
/// non-zero value).
pub fn is_present() -> bool {
    let (major, minor) = version();
    !(major == 0 && minor == 0)
}

// ── Negotiation ────────────────────────────────────────────────
//
// `init()` probes PSCI_VERSION + PSCI_FEATURES once the conduit is
// selected and records the outcome, so SMP bring-up and the idle
// path can ask `cpu_suspend_supported()` instead of re-trapping.
// Safe to call again: it re-probes and rewrites the recorded
// values (kernel tests rely on this to restore real firmware
// values after running under a fake trap).

/// Feature bits in the mask recorded by [`init`].
pub const FEATURE_CPU_SUSPEND: u32 = 1 << 0;
pub const FEATURE_CPU_ON: u32 = 1 << 1;
pub const FEATURE_CPU_OFF: u32 = 1 << 2;
pub const FEATURE_SYSTEM_OFF: u32 = 1 << 3;
pub const FEATURE_SYSTEM_RESET: u32 = 1 << 4;
pub const FEATURE_SYSTEM_SUSPEND: u32 = 1 << 5;
pub const FEATURE_AFFINITY_INFO: u32 = 1 << 6;

static NEGOTIATED_VERSION: AtomicU32 = AtomicU32::new(0);
static NEGOTIATED_FEATURES: AtomicU32 = AtomicU32::new(0);
static NEGOTIATED_PRESENT: AtomicU8 = AtomicU8::new(0); // 0 = unprobed, 1 = present, 2 = absent.
/// `psci_cpu_suspend_feature`: CPU_SUSPEND's PSCI_FEATURES flags.
static CPU_SUSPEND_FEATURE: AtomicU32 = AtomicU32::new(0);
/// `resident_cpu`: the MPIDR of the CPU that a trusted OS is resident on.
static RESIDENT: AtomicU64 = AtomicU64::new(NOT_RESIDENT);
const NOT_RESIDENT: u64 = u64::MAX;

/// Outcome of [`init`]: the negotiated PSCI version, which of the
/// functions the firmware implements, and the conduit they were
/// negotiated over.
#[derive(Copy, Clone, Debug, PartialEq, Eq)]
pub struct InitReport {
    pub present: bool,
    pub version: (u16, u16),
    pub cpu_suspend: bool,
    pub cpu_on: bool,
    pub cpu_off: bool,
    pub system_off: bool,
    pub system_reset: bool,
    pub system_suspend: bool,
    pub affinity_info: bool,
    pub conduit: Conduit,
}

fn report() -> InitReport {
    let v = NEGOTIATED_VERSION.load(Ordering::Acquire);
    let feats = NEGOTIATED_FEATURES.load(Ordering::Acquire);
    InitReport {
        present: NEGOTIATED_PRESENT.load(Ordering::Acquire) == 1,
        version: ((v >> 16) as u16, (v & 0xFFFF) as u16),
        cpu_suspend: feats & FEATURE_CPU_SUSPEND != 0,
        cpu_on: feats & FEATURE_CPU_ON != 0,
        cpu_off: feats & FEATURE_CPU_OFF != 0,
        system_off: feats & FEATURE_SYSTEM_OFF != 0,
        system_reset: feats & FEATURE_SYSTEM_RESET != 0,
        system_suspend: feats & FEATURE_SYSTEM_SUSPEND != 0,
        affinity_info: feats & FEATURE_AFFINITY_INFO != 0,
        conduit: conduit(),
    }
}

/// Negotiate with the firmware over the selected conduit: read
/// PSCI_VERSION, then PSCI_FEATURES for each function NARF uses.
/// On PSCI 0.2 (which predates PSCI_FEATURES) the fixed 0.2
/// function set is assumed. Records the outcome for the
/// `*_supported()` accessors and returns it.
pub fn init() -> InitReport {
    let (major, minor) = version();
    if major == 0 && minor == 0 {
        NEGOTIATED_VERSION.store(0, Ordering::Release);
        NEGOTIATED_FEATURES.store(0, Ordering::Release);
        CPU_SUSPEND_FEATURE.store(0, Ordering::Release);
        RESIDENT.store(NOT_RESIDENT, Ordering::Release);
        NEGOTIATED_PRESENT.store(2, Ordering::Release);
        return report();
    }
    let mut feats = 0u32;
    let mut suspend_feature = 0u32;
    if major >= 1 {
        // psci_init_cpu_suspend: CPU_SUSPEND answers PSCI_FEATURES with
        // its feature flags (bit 1 = extended StateID, bit 0 = OS-initiated
        // mode), so any non-negative answer means implemented.
        let flags = features(PSCI_CPU_SUSPEND_64);
        if flags >= 0 {
            feats |= FEATURE_CPU_SUSPEND;
            suspend_feature = flags as u32;
        }
        if features(PSCI_CPU_ON_64) == PSCI_SUCCESS {
            feats |= FEATURE_CPU_ON;
        }
        if features(PSCI_CPU_OFF) == PSCI_SUCCESS {
            feats |= FEATURE_CPU_OFF;
        }
        if features(PSCI_SYSTEM_OFF) == PSCI_SUCCESS {
            feats |= FEATURE_SYSTEM_OFF;
        }
        if features(PSCI_SYSTEM_RESET) == PSCI_SUCCESS {
            feats |= FEATURE_SYSTEM_RESET;
        }
        if features(PSCI_SYSTEM_SUSPEND_64) == PSCI_SUCCESS {
            feats |= FEATURE_SYSTEM_SUSPEND;
        }
        if features(PSCI_AFFINITY_INFO_64) == PSCI_SUCCESS {
            feats |= FEATURE_AFFINITY_INFO;
        }
    } else {
        // PSCI 0.2: no PSCI_FEATURES. Its function set is fixed by
        // the spec: CPU_SUSPEND / CPU_ON / CPU_OFF / AFFINITY_INFO /
        // SYSTEM_OFF / SYSTEM_RESET (`psci_0_2_set_functions`).
        feats |= FEATURE_CPU_SUSPEND
            | FEATURE_CPU_ON
            | FEATURE_CPU_OFF
            | FEATURE_SYSTEM_OFF
            | FEATURE_SYSTEM_RESET
            | FEATURE_AFFINITY_INFO;
    }
    NEGOTIATED_VERSION.store(((major as u32) << 16) | (minor as u32), Ordering::Release);
    NEGOTIATED_FEATURES.store(feats, Ordering::Release);
    CPU_SUSPEND_FEATURE.store(suspend_feature, Ordering::Release);
    RESIDENT.store(resident_cpu().unwrap_or(NOT_RESIDENT), Ordering::Release);
    NEGOTIATED_PRESENT.store(1, Ordering::Release);
    report()
}

/// `psci_init_migrate`: "Detect the presence of a resident Trusted OS which may
/// cause CPU_OFF to return DENIED (which would be fatal)."
fn resident_cpu() -> Option<u64> {
    if !matches!(migrate_info_type(), TOS_UP_MIGRATE | TOS_UP_NO_MIGRATE) {
        return None;
    }
    let mpidr = migrate_info_up_cpu();
    (mpidr & !MPIDR_HWID_MASK == 0).then_some(mpidr)
}

/// `psci_tos_resident_on`, for the CPU with MPIDR `mpidr`: the trusted OS runs
/// there and nowhere else, so the firmware refuses its CPU_OFF. "We never migrate
/// a Trusted OS even if it claims to be capable of migration."
pub fn tos_resident_on(mpidr: u64) -> bool {
    RESIDENT.load(Ordering::Acquire) == mpidr & MPIDR_HWID_MASK
}

/// Whether the last [`init`] call found a firmware with the functions of PSCI
/// 0.2, which a CPU needs to go off and come back (`psci_0_2_set_functions`).
pub fn cpu_off_supported() -> bool {
    NEGOTIATED_PRESENT.load(Ordering::Acquire) == 1 && negotiated_version() >= (0, 2)
}

/// Record PSCI as absent without trapping to firmware: the devicetree has
/// no `/psci` node (Linux `psci_dt_init` likewise never probes then), so
/// there may be nothing at the conduit to answer. Returns the same report
/// shape as [`init`].
pub fn set_absent() -> InitReport {
    NEGOTIATED_VERSION.store(0, Ordering::Release);
    NEGOTIATED_FEATURES.store(0, Ordering::Release);
    CPU_SUSPEND_FEATURE.store(0, Ordering::Release);
    RESIDENT.store(NOT_RESIDENT, Ordering::Release);
    NEGOTIATED_PRESENT.store(2, Ordering::Release);
    report()
}

/// The version recorded by the last [`init`] call (`(0, 0)` when
/// unprobed or absent).
pub fn negotiated_version() -> (u16, u16) {
    let v = NEGOTIATED_VERSION.load(Ordering::Acquire);
    ((v >> 16) as u16, (v & 0xFFFF) as u16)
}

/// The feature mask recorded by the last [`init`] call.
pub fn negotiated_features() -> u32 {
    NEGOTIATED_FEATURES.load(Ordering::Acquire)
}

/// Whether the last [`init`] call found CPU_SUSPEND implemented.
pub fn cpu_suspend_supported() -> bool {
    NEGOTIATED_FEATURES.load(Ordering::Acquire) & FEATURE_CPU_SUSPEND != 0
}

/// Whether the last [`init`] call found CPU_ON implemented.
pub fn cpu_on_supported() -> bool {
    NEGOTIATED_FEATURES.load(Ordering::Acquire) & FEATURE_CPU_ON != 0
}

// ── CPU_SUSPEND power-state format (PSCI 1.0+ §5.4.2.2) ────────

/// `PSCI_0_2_POWER_STATE_*`: StateID [15:0], StateType bit 16, affinity
/// level [25:24].
const POWER_STATE_0_2_MASK: u32 = 0xffff | (1 << 16) | (0x3 << 24);
const POWER_STATE_0_2_TYPE: u32 = 1 << 16;
/// `PSCI_1_0_EXT_POWER_STATE_*`: StateID [27:0], StateType bit 30.
const POWER_STATE_EXT_MASK: u32 = 0x0fff_ffff | (1 << 30);
const POWER_STATE_EXT_TYPE: u32 = 1 << 30;
/// `PSCI_1_0_FEATURES_CPU_SUSPEND_PF_MASK`.
const CPU_SUSPEND_PF_EXT: u32 = 1 << 1;

/// `psci_has_ext_power_state`: the firmware takes the extended StateID
/// format.
pub fn has_ext_power_state() -> bool {
    CPU_SUSPEND_FEATURE.load(Ordering::Acquire) & CPU_SUSPEND_PF_EXT != 0
}

/// `psci_power_state_is_valid`: no bit outside the negotiated format.
pub fn power_state_is_valid(state: u32) -> bool {
    let mask = if has_ext_power_state() {
        POWER_STATE_EXT_MASK
    } else {
        POWER_STATE_0_2_MASK
    };
    state & !mask == 0
}

/// `psci_power_state_loses_context`: a power-down state (StateType set),
/// which resumes at the entry point rather than after the call.
pub fn power_state_loses_context(state: u32) -> bool {
    let mask = if has_ext_power_state() {
        POWER_STATE_EXT_TYPE
    } else {
        POWER_STATE_0_2_TYPE
    };
    state & mask != 0
}

// ── SMCCC discovery (DEN0028 §7) ───────────────────────────────

/// `ARM_SMCCC_VERSION_FUNC_ID`.
pub const SMCCC_VERSION: u32 = 0x8000_0000;
/// `ARM_SMCCC_ARCH_FEATURES_FUNC_ID`.
pub const SMCCC_ARCH_FEATURES: u32 = 0x8000_0001;
/// `ARM_SMCCC_ARCH_WORKAROUND_1` (Spectre-v2 branch predictor invalidate).
pub const SMCCC_ARCH_WORKAROUND_1: u32 = 0x8000_8000;
/// `ARM_SMCCC_ARCH_WORKAROUND_2` (Spectre-v4 SSBD).
pub const SMCCC_ARCH_WORKAROUND_2: u32 = 0x8000_7fff;
/// `ARM_SMCCC_ARCH_WORKAROUND_3` (Spectre-BHB).
pub const SMCCC_ARCH_WORKAROUND_3: u32 = 0x8000_3fff;
/// `SMCCC_RET_NOT_SUPPORTED`.
pub const SMCCC_RET_NOT_SUPPORTED: i32 = -1;
/// `SMCCC_RET_NOT_REQUIRED`.
pub const SMCCC_RET_NOT_REQUIRED: i32 = -2;
/// `SMCCC_ARCH_WORKAROUND_RET_UNAFFECTED`.
pub const SMCCC_ARCH_WORKAROUND_RET_UNAFFECTED: i32 = 1;
/// `ARM_SMCCC_VERSION_1_0` / `ARM_SMCCC_VERSION_1_1`.
pub const SMCCC_VERSION_1_0: u32 = 0x1_0000;
pub const SMCCC_VERSION_1_1: u32 = 0x1_0001;

/// `psci_init_smccc`: SMCCC_VERSION, asked only once PSCI 1.0+ firmware's
/// PSCI_FEATURES says the call exists (an unknown HVC/SMC is not safe to
/// issue); 1.0 otherwise.
pub fn smccc_version() -> u32 {
    if negotiated_version().0 < 1 || features(SMCCC_VERSION) == PSCI_NOT_SUPPORTED {
        return SMCCC_VERSION_1_0;
    }
    let ret = dispatch(SMCCC_VERSION, 0, 0, 0)[0] as u32;
    if ret as i32 >= SMCCC_VERSION_1_1 as i32 {
        ret
    } else {
        SMCCC_VERSION_1_0
    }
}

/// `arm_smccc_1_1_invoke(ARM_SMCCC_ARCH_FEATURES_FUNC_ID, fid)`'s `a0`:
/// `SMCCC_RET_NOT_SUPPORTED` below SMCCC 1.1, where no conduit is usable.
pub fn smccc_arch_features(fid: u32) -> i32 {
    if smccc_version() < SMCCC_VERSION_1_1 {
        return SMCCC_RET_NOT_SUPPORTED;
    }
    dispatch(SMCCC_ARCH_FEATURES, u64::from(fid), 0, 0)[0] as i32
}

// ── SMCCC TRNG (Arm DEN0098) ───────────────────────────────────
//
// Clean-room from Arm DEN0098 "TRNG Firmware Interface" 1.0: the
// four function ids, the return codes, and RND64's packing of up to
// 192 bits into X1..X3 with X3 holding the least significant 64.
// Every call needs an SMCCC 1.1+ conduit: an HVC/SMC the firmware
// does not know is not safe to issue (QEMU TCG raises UNDEFINED for
// it), so [`trng_version`] asks only after SMCCC_VERSION says 1.1+,
// as Linux's `smccc_probe_trng` does.

/// `ARM_SMCCC_TRNG_VERSION`.
pub const TRNG_VERSION: u32 = 0x8400_0050;
/// `ARM_SMCCC_TRNG_FEATURES`.
pub const TRNG_FEATURES: u32 = 0x8400_0051;
/// `ARM_SMCCC_TRNG_GET_UUID`.
pub const TRNG_GET_UUID: u32 = 0x8400_0052;
/// `ARM_SMCCC_TRNG_RND32`.
pub const TRNG_RND32: u32 = 0x8400_0053;
/// `ARM_SMCCC_TRNG_RND64`.
pub const TRNG_RND64: u32 = 0xC400_0053;
/// `ARM_SMCCC_TRNG_MIN_VERSION`: 1.0.
pub const TRNG_MIN_VERSION: u32 = 0x1_0000;
/// `SMCCC_RET_TRNG_NO_ENTROPY`: no entropy available now; retry.
pub const TRNG_NO_ENTROPY: i32 = -3;
/// Most bits one TRNG_RND64 returns.
pub const TRNG_RND64_MAX_BITS: u32 = 192;

/// The TRNG interface version (`(major << 16) | minor`), or `None`
/// when there is no SMCCC 1.1+ conduit, the firmware does not
/// implement TRNG_VERSION, or it reports a version below 1.0
/// (Linux `smccc_probe_trng`). Needs [`init`] to have negotiated
/// PSCI first.
pub fn trng_version() -> Option<u32> {
    if smccc_version() < SMCCC_VERSION_1_1 {
        return None;
    }
    let v = dispatch(TRNG_VERSION, 0, 0, 0)[0] as i32;
    if v < 0 || (v as u32) < TRNG_MIN_VERSION {
        return None;
    }
    Some(v as u32)
}

/// TRNG_FEATURES for `fid`: non-negative when the function is
/// implemented, `SMCCC_RET_NOT_SUPPORTED` otherwise. Only after
/// [`trng_version`] returned `Some`.
pub fn trng_features(fid: u32) -> i32 {
    dispatch(TRNG_FEATURES, u64::from(fid), 0, 0)[0] as i32
}

/// TRNG_RND64 for `bits` (1..=[`TRNG_RND64_MAX_BITS`]): the status
/// (0, [`TRNG_NO_ENTROPY`], or another SMCCC error) and X1, X2, X3.
/// The `bits` requested are the low bits of X3:X2:X1 read as one
/// 192-bit number with X3 least significant. Only after
/// [`trng_version`] returned `Some`.
pub fn trng_rnd64(bits: u32) -> (i32, [u64; 3]) {
    let r = dispatch(TRNG_RND64, u64::from(bits), 0, 0);
    (r[0] as i32, [r[1], r[2], r[3]])
}
