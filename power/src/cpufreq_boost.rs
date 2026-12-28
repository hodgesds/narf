// SPDX-License-Identifier: GPL-2.0-or-later
// SPDX-FileCopyrightText: NARF contributors
// Linux kernel credits: see LICENSES.md.

//! Core performance boost (x86_64): Linux `drivers/cpufreq/cpufreq.c`'s
//! `cpufreq/boost` and per-policy `boost`, with the drivers' `set_boost`
//! callbacks, and intel_pstate's `no_turbo`.
//!
//! Which files exist follows the NARF cpufreq [`Backend`], as the Linux
//! driver with that `scaling_driver` name defines them:
//!
//! - [`Backend::AmdCppc`] (`amd-pstate-epp`) always has `set_boost`, so
//!   `/sys/devices/system/cpu/cpufreq/boost` and each `policyN/boost`
//!   exist. The driver's boost starts as `X86_FEATURE_CPB`. A policy
//!   supports boost when its CPU reads `MSR_K7_HWCR` with `CPB_DIS` clear
//!   (`amd_pstate_init_boost_support`, [`crate::amd_pstate`]); its
//!   `set_boost` caps `cpuinfo_max_freq` at the nominal frequency, or
//!   lifts the cap, and refreshes the policy's limits
//!   (`amd_pstate_set_boost`), which bounds `scaling_max_freq` and the
//!   CPPC request's max perf. It writes no MSR but the request.
//! - [`Backend::AcpiPss`] (`acpi-cpufreq`) has `set_boost` when the CPU has
//!   `X86_FEATURE_CPB` or `X86_FEATURE_IDA` (`acpi_cpufreq_boost_init`).
//!   Its boost starts as CPU 0's MSR state (`boost_state(0)`), and every
//!   policy supports it. Its `set_boost` sets or clears `MSR_K7_HWCR`
//!   `CPB_DIS` (AMD, Hygon) or `MSR_IA32_MISC_ENABLE` `TURBO_DISABLE`
//!   (Intel) on the policy's CPU (`boost_set_msr`), through
//!   [`narf_lib::smp_call::call_on_cpu`].
//! - [`Backend::IntelHwp`] (`intel_pstate`) has no `set_boost` and no
//!   `boost` files. It has `/sys/devices/system/cpu/intel_pstate/no_turbo`,
//!   `hwp_dynamic_boost` (`hwp_boost.rs`) and `status`. `no_turbo` starts
//!   as the BIOS turbo-disable bit (`turbo_is_disabled`) and caps every CPU's
//!   `cpuinfo_max_freq` at the guaranteed frequency while set
//!   (`intel_pstate_update_max_freq`).
//!   Not offered: `max_perf_pct`, `min_perf_pct`, `num_pstates`,
//!   `turbo_pct` and `energy_efficiency`. NARF's HWP backend has no global
//!   percentage limits for them to read or set.
//!
//! Per-policy state is set up when the policy comes up (`cpufreq_online`'s
//! `policy_set_boost` to the driver's boost): [`policy_online`] for
//! amd-pstate, whose driver brings every policy up from one CPU, and
//! [`cpu_online`] on the CPU itself where a governor worker seeds it.

use alloc::format;
use alloc::string::String;
use alloc::sync::Arc;
use core::sync::atomic::{AtomicBool, Ordering};

use narf_arch::x86_64::cpuid::cpuid;
use narf_arch::x86_64::msr::{rdmsr_or_gp, rdmsr_or_gp_nested, wrmsr_or_gp_nested};
use narf_filesystem::sysfs::Kobject;
use narf_filesystem::sysfs::{get_or_create_child, kobject_add_attr, kobject_add_writable_attr};
use narf_filesystem::FsError;
use narf_lib::sync::IrqSafeSpinLock;

use crate::cpufreq::{backend, Backend};

const MAX_CPUS: usize = narf_lib::percpu::MAX_CPUS;

/// `MSR_K7_HWCR`.
pub const MSR_K7_HWCR: u32 = 0xc001_0015;
/// `MSR_K7_HWCR_CPB_DIS` (bit 25).
pub const MSR_K7_HWCR_CPB_DIS: u64 = 1 << 25;
/// `MSR_IA32_MISC_ENABLE`.
pub const MSR_IA32_MISC_ENABLE: u32 = 0x1a0;
/// `MSR_IA32_MISC_ENABLE_TURBO_DISABLE` (bit 38).
pub const MSR_IA32_MISC_ENABLE_TURBO_DISABLE: u64 = 1 << 38;

/// `cpufreq_driver->boost_enabled`.
static DRIVER_BOOST: AtomicBool = AtomicBool::new(false);
static DRIVER_INIT: AtomicBool = AtomicBool::new(false);
/// `policy->boost_supported`, per CPU (NARF policies are per CPU).
static SUPPORTED: [AtomicBool; MAX_CPUS] = [const { AtomicBool::new(false) }; MAX_CPUS];
/// `policy->boost_enabled`.
static POLICY_BOOST: [AtomicBool; MAX_CPUS] = [const { AtomicBool::new(false) }; MAX_CPUS];
/// Whether the CPU's policy is set up ([`cpu_online`] ran).
static ONLINE: [AtomicBool; MAX_CPUS] = [const { AtomicBool::new(false) }; MAX_CPUS];
/// `cpufreq_boost_mutex` / `intel_pstate_driver_lock`.
static LOCK: IrqSafeSpinLock<()> = IrqSafeSpinLock::new(());

/// intel_pstate `global.no_turbo`.
static NO_TURBO: AtomicBool = AtomicBool::new(false);

/// Why boost could not be changed.
#[derive(Copy, Clone, Debug, PartialEq, Eq)]
pub enum BoostError {
    /// `-EOPNOTSUPP`: no policy (or not this one) supports boost.
    NotSupported,
    /// The MSR access on the policy's CPU faulted or could not be run
    /// there.
    Io,
    /// The CPU has no cpufreq policy yet.
    NotReady,
}

fn vendor() -> [u32; 3] {
    // SAFETY: CPUID leaf 0 is defined on every x86_64 CPU.
    let (_, ebx, ecx, edx) = unsafe { cpuid(0, 0) };
    [ebx, edx, ecx]
}

/// `X86_VENDOR_AMD` / `X86_VENDOR_HYGON`.
fn vendor_amd_like() -> bool {
    matches!(
        vendor(),
        [0x6874_7541, 0x6974_6e65, 0x444d_4163] // AuthenticAMD
        | [0x6f67_7948, 0x6e65_476e, 0x656e_6975]
    ) // HygonGenuine
}

/// `X86_VENDOR_INTEL` / `X86_VENDOR_CENTAUR` / `X86_VENDOR_ZHAOXIN`.
fn vendor_intel_like() -> bool {
    matches!(
        vendor(),
        [0x756e_6547, 0x4965_6e69, 0x6c65_746e] // GenuineIntel
        | [0x746e_6543, 0x4872_7561, 0x736c_7561] // CentaurHauls
        | [0x6853_2020, 0x6867_6e61, 0x2020_6961]
    ) // "  Shanghai  "
}

/// `X86_FEATURE_CPB`: CPUID 0x8000_0007 EDX[9], which `init_amd_zen1`
/// also forces on bare-metal Zen 1 (erratum 1076).
pub(crate) fn cpu_has_cpb() -> bool {
    // SAFETY: extended leaf 0 is defined on x86_64; 0x8000_0007 is read
    // only when the maximum extended leaf covers it.
    let edx = unsafe {
        if cpuid(0x8000_0000, 0).0 < 0x8000_0007 {
            0
        } else {
            cpuid(0x8000_0007, 0).3
        }
    };
    if edx & (1 << 9) != 0 {
        return true;
    }
    // SAFETY: leaf 1 is defined on every x86_64 CPU.
    let (sig, _, ecx, _) = unsafe { cpuid(1, 0) };
    let hypervisor = ecx & (1 << 31) != 0;
    let base = (sig >> 8) & 0xf;
    let family = base + if base == 0xf { (sig >> 20) & 0xff } else { 0 };
    let model = ((sig >> 4) & 0xf) | (((sig >> 16) & 0xf) << 4);
    vendor_amd_like() && !hypervisor && family == 0x17 && matches!(model, 0x00..=0x2f | 0x50..=0x5f)
}

/// `X86_FEATURE_IDA`: CPUID 6 EAX[1].
fn cpu_has_ida() -> bool {
    // SAFETY: leaf 0 is defined; leaf 6 is read only when it exists.
    unsafe { cpuid(0, 0).0 >= 6 && cpuid(6, 0).0 & (1 << 1) != 0 }
}

/// Whether the active driver has a `set_boost` callback, so the `boost`
/// files exist (`cpufreq_boost_supported`).
pub fn driver_has_boost() -> bool {
    match backend() {
        Backend::AmdCppc => true,
        Backend::AcpiPss => cpu_has_cpb() || cpu_has_ida(),
        Backend::IntelHwp | Backend::None => false,
    }
}

// ── MSR helpers, run on the target CPU ─────────────────────────────

/// acpi-cpufreq `boost_state` on this CPU: 1 boosting, 0 not, `u64::MAX`
/// when the MSR read faulted or the vendor has neither bit.
fn boost_state_local(_: u64) -> u64 {
    let (msr, bit) = if vendor_intel_like() {
        (MSR_IA32_MISC_ENABLE, MSR_IA32_MISC_ENABLE_TURBO_DISABLE)
    } else if vendor_amd_like() {
        (MSR_K7_HWCR, MSR_K7_HWCR_CPB_DIS)
    } else {
        return 0;
    };
    match rdmsr_or_gp_nested(msr) {
        Ok(v) => u64::from(v & bit == 0),
        Err(_) => u64::MAX,
    }
}

/// acpi-cpufreq `boost_set_msr(enable)` on this CPU: clear (enable) or set
/// the disable bit. 0 on success, 1 on a faulted access, 2 for a vendor
/// with neither MSR (`-EINVAL`).
fn boost_set_msr_local(enable: u64) -> u64 {
    let (msr, bit) = if vendor_intel_like() {
        (MSR_IA32_MISC_ENABLE, MSR_IA32_MISC_ENABLE_TURBO_DISABLE)
    } else if vendor_amd_like() {
        (MSR_K7_HWCR, MSR_K7_HWCR_CPB_DIS)
    } else {
        return 2;
    };
    let Ok(val) = rdmsr_or_gp_nested(msr) else {
        return 1;
    };
    let new = if enable != 0 { val & !bit } else { val | bit };
    if new == val {
        return 0;
    }
    match wrmsr_or_gp_nested(msr, new) {
        Ok(()) => 0,
        Err(_) => 1,
    }
}

/// Run `f(arg)` on `cpu` (`*msr_on_cpu`).
fn on_cpu(cpu: usize, f: narf_lib::smp_call::CallFn, arg: u64) -> Result<u64, BoostError> {
    narf_lib::smp_call::call_on_cpu(cpu as u32, f, arg).map_err(|_| BoostError::Io)
}

// ── driver and policy state ────────────────────────────────────────

/// The driver's initial boost state, once: `cpu_feature_enabled(CPB)`
/// for amd-pstate, `boost_state(0)` for acpi-cpufreq, and for
/// intel_pstate `global.no_turbo = turbo_is_disabled()`.
fn driver_init() {
    if DRIVER_INIT.load(Ordering::Acquire) {
        return;
    }
    match backend() {
        Backend::AmdCppc => DRIVER_BOOST.store(cpu_has_cpb(), Ordering::Release),
        Backend::AcpiPss if driver_has_boost() => {
            // rdmsrq_on_cpu(0, ...): an unreadable MSR leaves boost off.
            let state = on_cpu(0, boost_state_local, 0).unwrap_or(u64::MAX);
            DRIVER_BOOST.store(state == 1, Ordering::Release);
        }
        Backend::IntelHwp => NO_TURBO.store(turbo_is_disabled(), Ordering::Release),
        _ => {}
    }
    DRIVER_INIT.store(true, Ordering::Release);
}

/// `cpufreq_boost_enabled`.
pub fn boost_enabled() -> bool {
    driver_init();
    DRIVER_BOOST.load(Ordering::Acquire)
}

/// `policy->boost_supported` for `cpu`.
pub fn boost_supported(cpu: usize) -> bool {
    cpu < MAX_CPUS && SUPPORTED[cpu].load(Ordering::Acquire)
}

/// `policy->boost_enabled` for `cpu`.
pub fn policy_boost(cpu: usize) -> bool {
    cpu < MAX_CPUS && POLICY_BOOST[cpu].load(Ordering::Acquire)
}

/// The driver's `set_boost(policy, on)`.
fn driver_set_boost(cpu: usize, on: bool) -> Result<(), BoostError> {
    match backend() {
        Backend::AmdCppc => {
            // amd_pstate_set_boost: -EOPNOTSUPP without support, else the
            // cpuinfo.max_freq update and refresh_frequency_limits.
            if !boost_supported(cpu) {
                return Err(BoostError::NotSupported);
            }
            crate::cpufreq::set_turbo_cap(cpu as u32, !on).map_err(|e| match e {
                crate::cpufreq::CpuFreqError::Unsupported => BoostError::NotSupported,
                crate::cpufreq::CpuFreqError::RequestGp => BoostError::Io,
                _ => BoostError::NotReady,
            })
        }
        // acpi-cpufreq set_boost: boost_set_msr on each CPU of the policy.
        Backend::AcpiPss => match on_cpu(cpu, boost_set_msr_local, u64::from(on))? {
            0 => Ok(()),
            2 => Err(BoostError::NotSupported),
            _ => Err(BoostError::Io),
        },
        Backend::IntelHwp | Backend::None => Err(BoostError::NotSupported),
    }
}

/// `policy_set_boost`: no change when the policy is already there; a
/// failed `set_boost` leaves `boost_enabled` as it was.
fn policy_set_boost(cpu: usize, enable: bool) -> Result<(), BoostError> {
    if policy_boost(cpu) == enable {
        return Ok(());
    }
    POLICY_BOOST[cpu].store(enable, Ordering::Release);
    if let Err(e) = driver_set_boost(cpu, enable) {
        POLICY_BOOST[cpu].store(!enable, Ordering::Release);
        return Err(e);
    }
    Ok(())
}

/// `cpu`'s amd-pstate policy came up; callable from any CPU.
/// `policy->boost_supported` is the driver's
/// (`amd_pstate_init_boost_support` read `MSR_K7_HWCR` on the policy's
/// CPU), then `cpufreq_online`'s
/// `policy_set_boost(policy, cpufreq_boost_enabled())`.
pub fn policy_online(cpu: usize) {
    if cpu >= MAX_CPUS || backend() != Backend::AmdCppc {
        return;
    }
    driver_init();
    let _guard = LOCK.lock();
    SUPPORTED[cpu].store(
        crate::amd_pstate::boost_supported(cpu as u32),
        Ordering::Release,
    );
    ONLINE[cpu].store(true, Ordering::Release);
    if boost_supported(cpu) {
        // "If the set_boost fails, the online operation is not affected."
        let _ = policy_set_boost(cpu, DRIVER_BOOST.load(Ordering::Acquire));
    }
}

/// The running CPU's policy came up (its cpufreq worker seeded it):
/// acpi-cpufreq's `policy->boost_supported = true`, then
/// `cpufreq_online`'s `policy_set_boost(policy, cpufreq_boost_enabled())`;
/// for intel_pstate, `intel_pstate_cpu_online`'s `no_turbo` limit.
/// amd-pstate policies come up through [`policy_online`].
pub fn cpu_online(cpu: usize) {
    if cpu >= MAX_CPUS || cpu != narf_lib::percpu::current_cpu() {
        return;
    }
    driver_init();
    let _guard = LOCK.lock();
    match backend() {
        Backend::AcpiPss if driver_has_boost() => SUPPORTED[cpu].store(true, Ordering::Release),
        Backend::IntelHwp => {
            let _ = crate::cpufreq::set_turbo_cap(cpu as u32, NO_TURBO.load(Ordering::Acquire));
        }
        _ => {}
    }
    ONLINE[cpu].store(true, Ordering::Release);
    if boost_supported(cpu) {
        // "If the set_boost fails, the online operation is not affected."
        let _ = policy_set_boost(cpu, DRIVER_BOOST.load(Ordering::Acquire));
    }
}

/// `cpu`'s policy is inactive (`cpufreq_offline`): boost and `no_turbo` pass it
/// over until [`policy_online`] or [`cpu_online`].
pub(crate) fn policy_offline(cpu: usize) {
    let _guard = LOCK.lock();
    if let Some(online) = ONLINE.get(cpu) {
        online.store(false, Ordering::Release);
    }
}

/// `cpufreq_boost_trigger_state`: the driver's boost follows `state` and
/// every policy that supports boost is set to it, stopping at the first
/// failure, which restores the driver's flag. With no supporting policy
/// the answer is `-EOPNOTSUPP` and nothing changes.
pub fn trigger_state(state: bool) -> Result<(), BoostError> {
    driver_init();
    let _guard = LOCK.lock();
    let old = DRIVER_BOOST.swap(state, Ordering::AcqRel);
    let mut ret = Err(BoostError::NotSupported);
    for (cpu, online) in ONLINE.iter().enumerate() {
        if !online.load(Ordering::Acquire) || !boost_supported(cpu) {
            continue;
        }
        ret = policy_set_boost(cpu, state);
        if ret.is_err() {
            break;
        }
    }
    if ret.is_err() {
        DRIVER_BOOST.store(old, Ordering::Release);
    }
    ret
}

/// `store_local_boost` past `kstrtobool`: `-EINVAL` while the driver's
/// boost is off or the policy does not support it.
pub fn set_local_boost(cpu: usize, enable: bool) -> Result<(), FsError> {
    driver_init();
    let _guard = LOCK.lock();
    if !DRIVER_BOOST.load(Ordering::Acquire) || !boost_supported(cpu) {
        return Err(FsError::InvalidData);
    }
    policy_set_boost(cpu, enable).map_err(fs_error)
}

fn fs_error(e: BoostError) -> FsError {
    match e {
        BoostError::NotSupported => FsError::Unsupported,
        BoostError::Io => FsError::Io(narf_block::BlockError::IOError),
        BoostError::NotReady => FsError::InvalidData,
    }
}

/// `kstrtobool` (lib/kstrtox.c).
pub(crate) fn kstrtobool(buf: &[u8]) -> Result<bool, FsError> {
    match (buf.first(), buf.get(1)) {
        (Some(b'e' | b'E' | b'y' | b'Y' | b't' | b'T' | b'1'), _) => Ok(true),
        (Some(b'd' | b'D' | b'n' | b'N' | b'f' | b'F' | b'0'), _) => Ok(false),
        (Some(b'o' | b'O'), Some(b'n' | b'N')) => Ok(true),
        (Some(b'o' | b'O'), Some(b'f' | b'F')) => Ok(false),
        _ => Err(FsError::InvalidData),
    }
}

// ── intel_pstate ───────────────────────────────────────────────────

/// intel_pstate `turbo_is_disabled`: `MSR_IA32_MISC_ENABLE`'s
/// `TURBO_DISABLE` on this CPU.
fn turbo_is_disabled() -> bool {
    rdmsr_or_gp(MSR_IA32_MISC_ENABLE).is_ok_and(|v| v & MSR_IA32_MISC_ENABLE_TURBO_DISABLE != 0)
}

/// `sscanf(buf, "%u", &input) == 1`: white space, then decimal digits
/// (no sign), truncated to 32 bits as the conversion stores them.
fn scan_uint(data: &[u8]) -> Option<u32> {
    let start = data
        .iter()
        .position(|b| !matches!(b, b' ' | b'\t' | b'\n' | b'\x0b' | b'\x0c' | b'\r'))?;
    let rest = &data[start..];
    let n = rest.iter().take_while(|b| b.is_ascii_digit()).count();
    if n == 0 {
        return None;
    }
    let v = rest[..n].iter().fold(0u64, |v, &d| {
        v.wrapping_mul(10).wrapping_add(u64::from(d - b'0'))
    });
    Some(v as u32)
}

/// `store_no_turbo`: `-EINVAL` without a number; `!!clamp_t(int, input,
/// 0, 1)`; with turbo disabled by the BIOS a 0 is `-EPERM` while
/// `no_turbo` is set and becomes 1 otherwise; then every CPU's limit
/// follows.
pub fn store_no_turbo(data: &[u8]) -> Result<(), FsError> {
    let input = scan_uint(data).ok_or(FsError::InvalidData)?;
    driver_init();
    let guard = LOCK.lock();
    let mut no_turbo = (input as i32).clamp(0, 1) != 0;
    if turbo_is_disabled() && !no_turbo {
        if NO_TURBO.load(Ordering::Acquire) {
            return Err(FsError::OperationNotPermitted);
        }
        no_turbo = true;
    }
    if NO_TURBO.swap(no_turbo, Ordering::AcqRel) == no_turbo {
        return Ok(());
    }
    crate::freq_invariance::set_turbo_disabled(no_turbo);
    // intel_pstate_update_limits_for_all.
    for (cpu, online) in ONLINE.iter().enumerate() {
        if online.load(Ordering::Acquire) {
            let _ = crate::cpufreq::set_turbo_cap(cpu as u32, no_turbo);
        }
    }
    drop(guard);
    // Its second half: what the CPUs reach has changed.
    crate::hybrid_capacity::refresh();
    Ok(())
}

/// intel_pstate `global.no_turbo`.
pub fn no_turbo() -> bool {
    driver_init();
    NO_TURBO.load(Ordering::Acquire)
}

// ── sysfs ──────────────────────────────────────────────────────────

/// The driver-level files: `cpufreq/boost` (`define_one_global_rw(boost)`,
/// created with the driver when it has `set_boost`), or intel_pstate's
/// `intel_pstate/{status,no_turbo,hwp_dynamic_boost}`.
pub fn register_global(cpu_dir: &Arc<Kobject>) {
    driver_init();
    if driver_has_boost() {
        let dir = get_or_create_child(cpu_dir, "cpufreq");
        kobject_add_writable_attr(
            &dir,
            "boost",
            || format!("{}\n", u8::from(boost_enabled())),
            |data| {
                // store_boost: a failed trigger is -EINVAL.
                let enable = kstrtobool(data)?;
                trigger_state(enable).map_err(|_| FsError::InvalidData)
            },
        );
    }
    if backend() == Backend::IntelHwp {
        let dir = get_or_create_child(cpu_dir, "intel_pstate");
        // LINUX-GAP: read-only. NARF's HWP backend is intel_pstate's active
        // mode and has no passive mode to switch to.
        kobject_add_attr(&dir, "status", || String::from("active\n"));
        kobject_add_writable_attr(
            &dir,
            "no_turbo",
            || format!("{}\n", u8::from(no_turbo())),
            store_no_turbo,
        );
        // `intel_pstate_sysfs_expose_hwp_dynamic_boost`.
        kobject_add_writable_attr(
            &dir,
            "hwp_dynamic_boost",
            || format!("{}\n", u8::from(crate::hwp_boost::enabled())),
            crate::hwp_boost::store,
        );
    }
}

/// The policy's `boost` (`local_boost`, mode 0644), when the driver has
/// `set_boost`.
pub fn register_policy(policy: &Kobject, cpu: u32) {
    if !driver_has_boost() {
        return;
    }
    let cpu = cpu as usize;
    kobject_add_writable_attr(
        policy,
        "boost",
        move || format!("{}\n", u8::from(policy_boost(cpu))),
        move |data| set_local_boost(cpu, kstrtobool(data)?),
    );
}

/// Forget the boost state, for tests.
#[doc(hidden)]
pub fn __reset_for_test() {
    let _guard = LOCK.lock();
    DRIVER_INIT.store(false, Ordering::Release);
    DRIVER_BOOST.store(false, Ordering::Release);
    NO_TURBO.store(false, Ordering::Release);
    for cpu in 0..MAX_CPUS {
        SUPPORTED[cpu].store(false, Ordering::Release);
        POLICY_BOOST[cpu].store(false, Ordering::Release);
        ONLINE[cpu].store(false, Ordering::Release);
    }
}

/// Set a CPU's policy state as `cpu_online` would, for tests.
#[doc(hidden)]
pub fn __set_policy_for_test(cpu: usize, supported: bool, enabled: bool) {
    if cpu < MAX_CPUS {
        SUPPORTED[cpu].store(supported, Ordering::Release);
        POLICY_BOOST[cpu].store(enabled, Ordering::Release);
        ONLINE[cpu].store(true, Ordering::Release);
    }
}

/// Set the driver's boost flag, for tests.
#[doc(hidden)]
pub fn __set_driver_boost_for_test(on: bool) {
    DRIVER_INIT.store(true, Ordering::Release);
    DRIVER_BOOST.store(on, Ordering::Release);
}

#[cfg(feature = "kernel-test")]
#[path = "cpufreq_boost_tests.rs"]
mod tests;
