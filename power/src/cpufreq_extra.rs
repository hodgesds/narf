// SPDX-License-Identifier: GPL-2.0-or-later
// SPDX-FileCopyrightText: NARF contributors
// Linux kernel credits: see LICENSES.md.

//! amd-pstate and ACPI CPPC sysfs beside the cpufreq policies (x86_64):
//!
//! - `/sys/devices/system/cpu/amd_pstate/{status,prefcore}` and, per
//!   policy, `amd_pstate_{max_freq,lowest_nonlinear_freq,highest_perf}`
//!   plus, with preferred cores, `amd_pstate_{prefcore_ranking,hw_prefcore}`
//!   (Linux `drivers/cpufreq/amd-pstate.c`);
//! - `/sys/devices/system/cpu/cpuN/acpi_cppc/{highest_perf,lowest_perf,
//!   nominal_perf,reference_perf,lowest_nonlinear_perf,guaranteed_perf,
//!   lowest_freq,nominal_freq}` from the processor's `_CPC` (Linux
//!   `drivers/acpi/cppc_acpi.c`).
//!
//! The amd-pstate files show the policy's own values
//! ([`crate::amd_pstate`]: `cpudata->{max_freq,perf,prefcore_ranking}`).
//! This module keeps what the driver needs before a policy exists: every
//! CPU's `MSR_AMD_CPPC_CAP1` and core type ([`note_cap1_of`]), from which
//! preferred cores are detected and the boost-ratio numerator follows
//! ([`effective_highest_perf`]), and each processor's `_CPC`
//! ([`cpc_perf_caps`]). Sysfs readers never read an MSR or wait for
//! another CPU, so the files register once every online CPU's CAP1 is
//! known ([`try_register`]).
//!
//! `boost` and `cpufreq/boost` are [`crate::cpufreq_boost`]'s.
//!
//! Not offered:
//! - `stats/` (`cpufreq_stats`): Linux has none for amd-pstate or
//!   intel_pstate (no frequency table); the `_PSS` backend never switches
//!   P-states yet (`_PCT` programming is pending), so it has no
//!   transitions to count.

use alloc::format;
use alloc::string::String;
use alloc::sync::Arc;
use alloc::vec::Vec;
use core::sync::atomic::{AtomicBool, AtomicU64, AtomicU8, Ordering};

use narf_filesystem::sysfs::{
    get_or_create_child, get_root, kobject_add_attr, kobject_add_fallible_attr, Kobject,
};
use narf_filesystem::FsError;

pub use crate::acpi_cpc::{decode_cpc, Cpc, CpcEntry, CpcReg, CppcError, PerfCaps};
use crate::acpi_cpc::{
    perf_caps_with, processor_objects, GUARANTEED_PERF, HIGHEST_PERF, LOWEST_PERF,
    LOW_NON_LINEAR_PERF, NOMINAL_PERF, REFERENCE_PERF,
};
use crate::cppc::{Cap1, MSR_AMD_CPPC_CAP1};
use crate::cpufreq::{backend, Backend};

const MAX_CPUS: usize = narf_lib::percpu::MAX_CPUS;

/// `MSR_AMD_CPPC_CAP1` per CPU, as its owner read it.
static CAP1: [AtomicU64; MAX_CPUS] = [const { AtomicU64::new(0) }; MAX_CPUS];
static CAP1_SEEN: [AtomicBool; MAX_CPUS] = [const { AtomicBool::new(false) }; MAX_CPUS];
static REGISTERED: AtomicBool = AtomicBool::new(false);

/// Per CPU, `topo.amd_type` (CPUID 0x8000_0026 EBX[31:28]) read on that
/// CPU with its CAP1; [`AMD_TYPE_UNKNOWN`] without the leaf.
static AMD_TYPE: [AtomicU8; MAX_CPUS] = [const { AtomicU8::new(AMD_TYPE_UNKNOWN) }; MAX_CPUS];
/// `X86_FEATURE_AMD_HTR_CORES` (CPUID 0x8000_0026 EAX[30]), from any CPU
/// that reported: the bit is the same on every core.
static HTR_CORES: AtomicBool = AtomicBool::new(false);
const AMD_TYPE_UNKNOWN: u8 = 0xff;
/// `AMD_CPU_TYPE_PERFORMANCE` (arch/x86/include/asm/topology.h).
const AMD_CPU_TYPE_PERFORMANCE: u8 = 0;

/// [`read_core_type`] on the CPU it is called on, packed for
/// `smp_call::call_on_cpu`: bit 8 the feature, bits 7..0 the type.
fn core_type_call(_: u64) -> u64 {
    let (htr, amd_type) = read_core_type();
    (u64::from(htr) << 8) | u64::from(amd_type)
}

/// Record `cpu`'s CAP1 as read on that CPU, with the core type CPUID
/// reports there (amd-pstate's driver bring-up).
pub(crate) fn note_cap1_of(cpu: usize, raw: u64) {
    if cpu >= MAX_CPUS {
        return;
    }
    let packed = narf_lib::smp_call::call_on_cpu(cpu as u32, core_type_call, 0)
        .unwrap_or(u64::from(AMD_TYPE_UNKNOWN));
    if packed & (1 << 8) != 0 {
        HTR_CORES.store(true, Ordering::Relaxed);
    }
    AMD_TYPE[cpu].store(packed as u8, Ordering::Relaxed);
    CAP1[cpu].store(raw, Ordering::Relaxed);
    CAP1_SEEN[cpu].store(true, Ordering::Release);
}

/// Record a new highest-perf field for `cpu`'s CAP1, keeping the other
/// fields: [`crate::amd_pstate::update_limits`] re-read the ranking from
/// the MSR, and the recorded CAP1 is the detection and numerator input —
/// it must not go stale after a ranking change. A CPU whose CAP1 was
/// never recorded gains none here.
pub(crate) fn note_highest_perf(cpu: usize, highest: u8) {
    if cpu >= MAX_CPUS || !CAP1_SEEN[cpu].load(Ordering::Acquire) {
        return;
    }
    let prev = CAP1[cpu].load(Ordering::Relaxed);
    let next = (prev & !(0xff << 24)) | (u64::from(highest) << 24);
    CAP1[cpu].store(next, Ordering::Relaxed);
}

/// `cpu`'s CAP1, once it was read.
pub fn cap1(cpu: usize) -> Option<Cap1> {
    (cpu < MAX_CPUS && CAP1_SEEN[cpu].load(Ordering::Acquire))
        .then(|| Cap1(CAP1[cpu].load(Ordering::Relaxed)))
}

fn online_cpus() -> impl Iterator<Item = usize> {
    let count = (narf_lib::smp::cpu_count() as usize).min(MAX_CPUS);
    (0..count).filter(|&cpu| narf_lib::smp::is_online(cpu as u32))
}

/// `arch/x86/kernel/acpi/cppc.c::amd_detect_prefcore`: preferred cores
/// exist when two online CPUs report different highest performance.
/// `None` while an online CPU's CAP1 is unknown.
pub fn prefcore_detected() -> Option<bool> {
    let mut first = None;
    for cpu in online_cpus() {
        let highest = cap1(cpu)?.highest_perf();
        match first {
            None => first = Some(highest),
            Some(h) if h != highest => return Some(true),
            Some(_) => {}
        }
    }
    Some(false)
}

/// Online CPUs whose CAP1 is known.
fn known_online_cpus() -> impl Iterator<Item = (usize, Cap1)> {
    online_cpus().filter_map(|cpu| cap1(cpu).map(|c| (cpu, c)))
}

/// [`prefcore_detected`] over the online CPUs whose CAP1 is known:
/// `None` only when none is known. A CPU whose CAP1 read failed does
/// not veto detection for the rest.
pub(crate) fn prefcore_detected_known() -> Option<bool> {
    let mut first = None;
    for (_, c) in known_online_cpus() {
        let highest = c.highest_perf();
        match first {
            None => first = Some(highest),
            Some(h) if h != highest => return Some(true),
            Some(_) => {}
        }
    }
    first.map(|_| false)
}

/// `arch/x86/kernel/acpi/cppc.c::CPPC_HIGHEST_PERF_PERFORMANCE`.
const CPPC_HIGHEST_PERF_PERFORMANCE: u32 = 196;
/// `arch/x86/kernel/acpi/cppc.c::CPPC_HIGHEST_PERF_PREFCORE`.
const CPPC_HIGHEST_PERF_PREFCORE: u32 = 166;

/// CPUID 0x8000_0026 subleaf 0 on the running CPU:
/// (`X86_FEATURE_AMD_HTR_CORES`, `topo.amd_type`), as Linux's
/// `scattered.c` and `topology_amd.c::parse_topology_amd` read them.
fn read_core_type() -> (bool, u8) {
    // SAFETY: CPUID is defined at CPL 0; the extended maximum leaf is
    // checked before 0x8000_0026 is queried.
    unsafe {
        if core::arch::x86_64::__cpuid(0x8000_0000).eax < 0x8000_0026 {
            return (false, AMD_TYPE_UNKNOWN);
        }
        let leaf = core::arch::x86_64::__cpuid_count(0x8000_0026, 0);
        (leaf.eax & (1 << 30) != 0, (leaf.ebx >> 28) as u8)
    }
}

/// `boot_cpu_data.{x86,x86_model}`: the displayed family and model.
pub(crate) fn family_model() -> (u32, u32) {
    // SAFETY: CPUID leaf 1 exists on every x86_64 CPU.
    let sig = unsafe { core::arch::x86_64::__cpuid(1) }.eax;
    let base = (sig >> 8) & 0xf;
    let family = if base == 0xf {
        base + ((sig >> 20) & 0xff)
    } else {
        base
    };
    let mut model = (sig >> 4) & 0xf;
    if base >= 0x6 {
        model |= ((sig >> 16) & 0xf) << 4;
    }
    (family, model)
}

/// What [`effective_highest_perf_for`] needs about the machine and `cpu`.
#[derive(Clone, Copy, Debug)]
pub(crate) struct HighestPerfInputs {
    pub prefcore: bool,
    /// The first online CPU's CAP1 highest perf (`boost_numerator`).
    pub boost_numerator: u32,
    /// `cpu`'s own CAP1 highest perf (`amd_get_highest_perf`).
    pub own: u32,
    pub family: u32,
    pub model: u32,
    pub htr_cores: bool,
    pub performance_core: bool,
}

/// `arch/x86/kernel/acpi/cppc.c::amd_get_effective_highest_perf`.
pub(crate) fn effective_highest_perf_for(i: HighestPerfInputs) -> u32 {
    // Without preferred cores, the shared highest perf register value.
    if !i.prefcore {
        return i.boost_numerator;
    }
    // X86_FEATURE_ZEN4 parts with model 0x70..=0x7f (bugzilla 218759).
    if i.family == 0x19 && (0x70..=0x7f).contains(&i.model) {
        return CPPC_HIGHEST_PERF_PERFORMANCE;
    }
    if i.htr_cores {
        // amd.c `bsp_init_amd`: X86_FEATURE_ZEN5 models of family 0x1a.
        let zen5 = i.family == 0x1a
            && matches!(i.model, 0x00..=0x2f | 0x40..=0x4f | 0x60..=0x7f | 0xd0..=0xd7);
        if zen5 && i.performance_core {
            return CPPC_HIGHEST_PERF_PERFORMANCE;
        }
        // Zen 5 efficiency cores, and Zen 6+.
        return i.own;
    }
    CPPC_HIGHEST_PERF_PREFCORE
}

/// [`effective_highest_perf_for`] from the recorded CAP1s and core types:
/// the boost-ratio numerator, amd-pstate's `perf.highest_perf`. `NoDevice`
/// while an online CPU's CAP1 is unknown.
pub(crate) fn effective_highest_perf(cpu: usize) -> Result<u32, FsError> {
    let prefcore = prefcore_detected().ok_or(FsError::NoDevice)?;
    let first = online_cpus().next().ok_or(FsError::NoDevice)?;
    let (family, model) = family_model();
    Ok(effective_highest_perf_for(HighestPerfInputs {
        prefcore,
        boost_numerator: u32::from(cap1_of(first)?.highest_perf()),
        own: u32::from(cap1_of(cpu)?.highest_perf()),
        family,
        model,
        htr_cores: HTR_CORES.load(Ordering::Relaxed),
        performance_core: AMD_TYPE[cpu].load(Ordering::Relaxed) == AMD_CPU_TYPE_PERFORMANCE,
    }))
}

/// [`effective_highest_perf`] from the online CPUs whose CAP1 is known:
/// the numerator comes from the first good CAP1, and a CPU whose CAP1
/// read failed gets `NoDevice` for itself only — it must not fail the
/// driver for the rest (Linux brings up each CPU's policy independently).
pub(crate) fn effective_highest_perf_known(cpu: usize) -> Result<u32, FsError> {
    let prefcore = prefcore_detected_known().ok_or(FsError::NoDevice)?;
    let first = known_online_cpus().next().ok_or(FsError::NoDevice)?.1;
    let own = cap1_of(cpu)?;
    let (family, model) = family_model();
    Ok(effective_highest_perf_for(HighestPerfInputs {
        prefcore,
        boost_numerator: u32::from(first.highest_perf()),
        own: u32::from(own.highest_perf()),
        family,
        model,
        htr_cores: HTR_CORES.load(Ordering::Relaxed),
        performance_core: AMD_TYPE[cpu].load(Ordering::Relaxed) == AMD_CPU_TYPE_PERFORMANCE,
    }))
}

/// `amd_get_boost_ratio_numerator(0)` and CPU 0's nominal perf, from CAP1 or, on
/// a CPU without that register, from what `_CPC` points to.
pub(crate) fn boost_and_nominal_perf() -> Option<(u64, u64)> {
    if let Some(own) = cap1(0) {
        let highest = effective_highest_perf_known(0).ok()?;
        return Some((u64::from(highest), u64::from(own.nominal_perf())));
    }
    boost_and_nominal_perf_of(&cpc_perf_caps(), family_model())
}

fn boost_and_nominal_perf_of(
    caps: &[(usize, PerfCaps)],
    (family, model): (u32, u32),
) -> Option<(u64, u64)> {
    let (_, own) = caps.iter().find(|(cpu, _)| *cpu == 0)?;
    let highest = own.highest_perf;
    let highest = effective_highest_perf_for(HighestPerfInputs {
        prefcore: caps.iter().any(|(_, caps)| caps.highest_perf != highest),
        boost_numerator: highest as u32,
        own: highest as u32,
        family,
        model,
        htr_cores: HTR_CORES.load(Ordering::Relaxed),
        performance_core: AMD_TYPE[0].load(Ordering::Relaxed) == AMD_CPU_TYPE_PERFORMANCE,
    });
    Some((u64::from(highest), own.nominal_perf))
}

// ── amd_pstate ─────────────────────────────────────────────────────

/// `amd_pstate_show_status`.
///
/// LINUX-GAP: read-only. NARF's CPPC backend always runs the firmware's
/// autonomous selection under EPP (Linux's `active` mode, desired perf 0,
/// whose `scaling_driver` is `amd-pstate-epp`) and has no passive/guided
/// mode to switch to.
fn status_show() -> String {
    String::from("active\n")
}

/// `prefcore_show` (`str_enabled_disabled`): the hardware's preferred-core
/// ranking (`amd_detect_prefcore`), which the scheduler's ITMT asym packing
/// steers work by (see `narf_scheduler::sched_set_itmt_core_prio`).
fn prefcore_show() -> Result<String, FsError> {
    let detected = prefcore_detected().ok_or(FsError::NoDevice)?;
    Ok(String::from(if detected {
        "enabled\n"
    } else {
        "disabled\n"
    }))
}

fn cap1_of(cpu: usize) -> Result<Cap1, FsError> {
    cap1(cpu).ok_or(FsError::NoDevice)
}

/// `amd-pstate.h::perf_to_freq`: `DIV_ROUND_UP(nominal_freq * perf,
/// nominal_perf)`, in kHz; 0 without a nominal perf.
pub(crate) fn perf_to_freq(perf: u8, nominal_perf: u8, nominal_khz: u64) -> u64 {
    if nominal_perf == 0 {
        return 0;
    }
    (u128::from(nominal_khz) * u128::from(perf)).div_ceil(u128::from(nominal_perf)) as u64
}

/// `arch/x86/kernel/acpi/cppc.c::amd_get_max_frequency`, in MHz: the Zen 6
/// heterogeneous client table by core type, else 0.
fn amd_get_max_frequency(cpu: usize) -> u32 {
    let (family, model) = family_model();
    // amd.c `bsp_init_amd`: X86_FEATURE_ZEN6 models of family 0x1a.
    let zen6 =
        family == 0x1a && matches!(model, 0x50..=0x5f | 0x80..=0xaf | 0xc0..=0xcf | 0xd8..=0xef);
    if !zen6 || !HTR_CORES.load(Ordering::Relaxed) || cpu >= MAX_CPUS {
        return 0;
    }
    // max_freq_zen6_client, by `get_topology_cpu_type`.
    match AMD_TYPE[cpu].load(Ordering::Relaxed) {
        0 => 5025,
        1 => 3524,
        2 => 2399,
        _ => 0,
    }
}

/// [`amd_get_max_frequency`] in kHz, where the table knows the part.
pub(crate) fn amd_table_max_freq_khz(cpu: usize) -> Option<u32> {
    match amd_get_max_frequency(cpu) {
        0 => None,
        mhz => Some(mhz * 1000),
    }
}

/// amd-pstate's `cpudata->max_freq` (`amd_pstate_init_freq`), in kHz:
/// [`amd_get_max_frequency`] when it knows the part, else
/// `perf_to_freq(nominal_freq, perf.highest_perf)` where `msr_init_perf`
/// set `highest_perf` to `amd_get_effective_highest_perf`. `None` while an
/// online CPU's CAP1 is unknown.
pub(crate) fn amd_max_freq_khz(cpu: usize, nominal_perf: u8, nominal_khz: u64) -> Option<u64> {
    let table = amd_get_max_frequency(cpu);
    if table != 0 {
        return Some(u64::from(table) * 1000);
    }
    let numerator = u8::try_from(effective_highest_perf(cpu).ok()?).ok()?;
    Some(perf_to_freq(numerator, nominal_perf, nominal_khz))
}

/// `perf` in kHz on `cpu`'s nominal-anchored scale, as amd-pstate's
/// `perf_to_freq` rounds it.
fn perf_khz(cpu: usize, perf: u8) -> Result<String, FsError> {
    let cap = cap1_of(cpu)?;
    let reference = crate::cpu_frequency::reference_khz().ok_or(FsError::NoDevice)?;
    Ok(format!(
        "{}\n",
        perf_to_freq(perf, cap.nominal_perf(), reference)
    ))
}

/// Per-policy amd-pstate attributes (`amd_pstate_attr_visibility`).
pub fn register_policy(policy: &Arc<Kobject>, cpu: usize, prefcore: bool) {
    // show_amd_pstate_max_freq: cpudata->max_freq, also cpuinfo.max_freq
    // with boost on.
    kobject_add_fallible_attr(policy, "amd_pstate_max_freq", move || {
        if let Some(limits) = crate::amd_pstate::limits(cpu as u32) {
            return Ok(format!("{}\n", limits.max_freq));
        }
        let cap = cap1_of(cpu)?;
        let reference = crate::cpu_frequency::reference_khz().ok_or(FsError::NoDevice)?;
        let khz = amd_max_freq_khz(cpu, cap.nominal_perf(), reference).ok_or(FsError::NoDevice)?;
        Ok(format!("{khz}\n"))
    });
    kobject_add_fallible_attr(policy, "amd_pstate_lowest_nonlinear_freq", move || {
        if let Some(limits) = crate::amd_pstate::limits(cpu as u32) {
            return Ok(format!("{}\n", limits.lowest_nonlinear));
        }
        perf_khz(cpu, cap1_of(cpu)?.lowest_nonlinear_perf())
    });
    // `show_amd_pstate_highest_perf` prints `perf.highest_perf`, the
    // numerator `msr_init_perf` took: the request's upper bound on every
    // core, and not the CPU's ranking below.
    kobject_add_fallible_attr(policy, "amd_pstate_highest_perf", move || {
        if let Some(perf) = crate::amd_pstate::perf(cpu as u32) {
            return Ok(format!("{}\n", perf.highest_perf));
        }
        Ok(format!("{}\n", effective_highest_perf(cpu)?))
    });
    if prefcore {
        // `cpudata->prefcore_ranking`: CAP1's highest-perf field.
        kobject_add_fallible_attr(policy, "amd_pstate_prefcore_ranking", move || {
            if let Some(ranking) = crate::amd_pstate::prefcore_ranking(cpu) {
                return Ok(format!("{ranking}\n"));
            }
            Ok(format!("{}\n", cap1_of(cpu)?.highest_perf()))
        });
        kobject_add_attr(policy, "amd_pstate_hw_prefcore", || {
            String::from("enabled\n")
        });
    }
}

/// `/sys/devices/system/cpu/amd_pstate/` (`amd_pstate_global_attr_group`).
pub fn register_global(cpu_dir: &Arc<Kobject>) {
    let dir = get_or_create_child(cpu_dir, "amd_pstate");
    kobject_add_attr(&dir, "status", status_show);
    kobject_add_fallible_attr(&dir, "prefcore", prefcore_show);
}

// ── acpi_cppc ──────────────────────────────────────────────────────

/// `enum cppc_regs`: the positions of the counters.
const CTR_WRAP_TIME: usize = 10;
const REFERENCE_CTR: usize = 11;
const DELIVERED_CTR: usize = 12;

/// The ACPI address space id of functional fixed hardware: MSRs.
const SPACE_FFH: u8 = 0x7f;

/// `cpc_read` of an FFH register on `MSR_AMD_CPPC_CAP1` (`cpc_read_ffh`: the
/// masked, shifted MSR field) from the cached CAP1.
fn read_cap1(reg: CpcReg, cap1: Option<Cap1>) -> Result<u64, CppcError> {
    if reg.space_id != SPACE_FFH || reg.address != u64::from(MSR_AMD_CPPC_CAP1) {
        return Err(CppcError::Unreadable);
    }
    let raw = cap1.ok_or(CppcError::Unreadable)?.0;
    let width = u32::from(reg.bit_width);
    let offset = u32::from(reg.bit_offset);
    if width == 0 || offset + width > 64 {
        return Err(CppcError::Invalid);
    }
    let mask = if width == 64 {
        u64::MAX
    } else {
        (1u64 << width) - 1
    };
    Ok((raw >> offset) & mask)
}

/// `drivers/acpi/cppc_acpi.c::cppc_get_perf_caps`.
pub fn perf_caps(cpc: &Cpc, cap1: Option<Cap1>) -> Result<PerfCaps, CppcError> {
    perf_caps_with(cpc, &|reg| read_cap1(reg, cap1))
}

/// `struct cppc_perf_fb_ctrs`.
#[derive(Clone, Copy, Debug, Default, PartialEq, Eq)]
pub struct PerfFbCtrs {
    pub reference: u64,
    pub delivered: u64,
    pub wraparound_time: u64,
}

/// `cpc_ffh_reg_valid` (arch/x86/kernel/acpi/cppc.c).
fn ffh_reg_valid(reg: &CpcReg) -> bool {
    reg.address <= u64::from(u32::MAX)
        && reg.bit_width != 0
        && reg.bit_width <= 64
        && reg.bit_offset <= 64 - reg.bit_width
}

/// Whether [`perf_ctrs`] can read a counter entry: an integer or an FFH
/// register (`cpc_read_ffh`); an optional one may also be absent.
fn counter_readable(entry: Option<CpcEntry>, optional: bool) -> bool {
    match entry {
        Some(CpcEntry::Integer(_)) => true,
        Some(CpcEntry::Register(reg)) if reg.space_id == SPACE_FFH => true,
        Some(e) => optional && !e.supported(),
        None => optional,
    }
}

/// `cpc_read` of a feedback counter on `cpu`: an integer as is, or the
/// FFH register's field, read on that CPU (`cpc_read_ffh`:
/// `rdmsrq_safe_on_cpu`, `-EINVAL` for a malformed register).
fn read_counter(cpu: usize, entry: Option<CpcEntry>) -> Result<u64, FsError> {
    match entry {
        Some(CpcEntry::Integer(v)) => Ok(v),
        Some(CpcEntry::Register(reg)) if reg.space_id == SPACE_FFH => {
            if !ffh_reg_valid(&reg) {
                return Err(FsError::InvalidData);
            }
            use narf_arch::x86_64::msr::{rdmsr_safe_on_cpu, MsrOnCpuError};
            use narf_lib::smp_call::CallError;
            let raw = rdmsr_safe_on_cpu(cpu as u32, reg.address as u32).map_err(|e| match e {
                MsrOnCpuError::Call(CallError::Offline) => FsError::NoDevice,
                _ => FsError::Io(narf_block::BlockError::IOError),
            })?;
            let width = u32::from(reg.bit_width);
            let mask = if width == 64 {
                u64::MAX
            } else {
                (1u64 << width) - 1
            };
            Ok((raw >> reg.bit_offset) & mask)
        }
        _ => Err(FsError::Unsupported),
    }
}

/// `drivers/acpi/cppc_acpi.c::cppc_get_perf_ctrs`: the delivered and
/// reference counters, then the wraparound time (all ones when the
/// optional register is unsupported: the counters never wrap); `-EFAULT`
/// when either counter reads 0.
pub fn perf_ctrs(cpu: usize, cpc: &Cpc) -> Result<PerfFbCtrs, FsError> {
    let delivered = read_counter(cpu, cpc.regs[DELIVERED_CTR])?;
    let reference = read_counter(cpu, cpc.regs[REFERENCE_CTR])?;
    let wraparound_time = match cpc.regs[CTR_WRAP_TIME].filter(|e| e.supported()) {
        Some(entry) => read_counter(cpu, Some(entry))?,
        None => u64::MAX,
    };
    if delivered == 0 || reference == 0 {
        return Err(FsError::BadAddress);
    }
    Ok(PerfFbCtrs {
        reference,
        delivered,
        wraparound_time,
    })
}

/// One `struct cppc_perf_caps` member.
type PerfCapsField = fn(&PerfCaps) -> u64;

/// `cpuN/acpi_cppc/` (`cppc_attrs`, `show_cppc_data`: `"%llu\n"`). The
/// capability values are static, so they are resolved now; an invalid
/// table reads `-EFAULT` as Linux's. Nothing is registered when a register
/// cannot be read here. `feedback_ctrs` (`"ref:%llu del:%llu\n"`) and
/// `wraparound_time` sample `cpu`'s counters at each read
/// ([`perf_ctrs`]); they are left out when a counter is in a space NARF
/// does not read (PCC, memory, I/O: LINUX-GAP).
pub fn register_acpi_cppc(
    cpu_kobj: &Arc<Kobject>,
    cpu: usize,
    cpc: &Cpc,
    cap1: Option<Cap1>,
) -> bool {
    let caps = match perf_caps(cpc, cap1) {
        Err(CppcError::Unreadable) => return false,
        Err(CppcError::Invalid) => Err(FsError::BadAddress),
        Ok(caps) => Ok(caps),
    };
    let dir = get_or_create_child(cpu_kobj, "acpi_cppc");
    let fields: [(&'static str, PerfCapsField); 8] = [
        ("reference_perf", |c| c.reference_perf),
        ("highest_perf", |c| c.highest_perf),
        ("lowest_perf", |c| c.lowest_perf),
        ("lowest_nonlinear_perf", |c| c.lowest_nonlinear_perf),
        ("guaranteed_perf", |c| c.guaranteed_perf),
        ("nominal_perf", |c| c.nominal_perf),
        ("nominal_freq", |c| c.nominal_freq),
        ("lowest_freq", |c| c.lowest_freq),
    ];
    for (name, field) in fields {
        kobject_add_fallible_attr(&dir, name, move || caps.map(|c| format!("{}\n", field(&c))));
    }
    if counter_readable(cpc.regs[DELIVERED_CTR], false)
        && counter_readable(cpc.regs[REFERENCE_CTR], false)
        && counter_readable(cpc.regs[CTR_WRAP_TIME], true)
    {
        let cpc = *cpc;
        kobject_add_fallible_attr(&dir, "feedback_ctrs", move || {
            let c = perf_ctrs(cpu, &cpc)?;
            Ok(format!("ref:{} del:{}\n", c.reference, c.delivered))
        });
        kobject_add_fallible_attr(&dir, "wraparound_time", move || {
            Ok(format!("{}\n", perf_ctrs(cpu, &cpc)?.wraparound_time))
        });
    }
    true
}

/// Each processor object's ACPI path and logical CPU, through the MADT to the
/// APIC id.
pub(crate) fn processor_paths() -> Vec<(String, usize)> {
    processor_objects()
        .into_iter()
        .filter_map(|(path, uid)| {
            let apic = narf_acpi::apic_id_for_processor_uid(uid)?;
            Some((path, narf_acpi::cpu_of_apic_id(apic)?))
        })
        .collect()
}

/// `cppc_get_perf_caps` for every processor object with a readable
/// `_CPC`: (logical CPU, caps). amd-pstate takes the nominal and lowest
/// frequency (MHz) from it (`amd_pstate_init_freq`).
pub(crate) fn cpc_perf_caps() -> Vec<(usize, PerfCaps)> {
    processor_paths()
        .into_iter()
        .filter_map(|(path, cpu)| {
            let value =
                narf_aml::eval::strict::evaluate_object(&format!("{path}._CPC"), &[]).ok()?;
            let caps = perf_caps(&decode_cpc(&value)?, cap1(cpu)).ok()?;
            Some((cpu, caps))
        })
        .collect()
}

/// `cppc_get_perf_caps` for every processor object with a `_CPC`, whose
/// registers are read as MSRs of the CPU itself (`cpc_read_ffh`), as
/// intel_pstate needs them.
pub(crate) fn cpc_perf_caps_by_msr() -> Vec<(usize, PerfCaps)> {
    processor_paths()
        .into_iter()
        .filter_map(|(path, cpu)| {
            let value =
                narf_aml::eval::strict::evaluate_object(&format!("{path}._CPC"), &[]).ok()?;
            let mut cpc = decode_cpc(&value)?;
            for at in [
                HIGHEST_PERF,
                NOMINAL_PERF,
                LOW_NON_LINEAR_PERF,
                LOWEST_PERF,
                REFERENCE_PERF,
            ] {
                let register = |entry: &CpcEntry| matches!(entry, CpcEntry::Register(_));
                let entry = cpc.regs[at].filter(|entry| register(entry) && entry.supported());
                if entry.is_some() {
                    let value = read_counter(cpu, entry).ok()?;
                    cpc.regs[at] = Some(CpcEntry::Integer(value));
                }
            }
            // Not asked for, and not always an MSR.
            cpc.regs[GUARANTEED_PERF] = None;
            Some((cpu, perf_caps(&cpc, None).ok()?))
        })
        .collect()
}

/// Register everything once the CPPC backend runs and every online CPU's
/// CAP1 is known (called after the driver's bring-up and from the cpufreq
/// sysfs registration).
pub fn try_register() {
    if backend() != Backend::AmdCppc || online_cpus().any(|cpu| cap1(cpu).is_none()) {
        return;
    }
    let Some(prefcore) = prefcore_detected() else {
        return;
    };
    if REGISTERED.swap(true, Ordering::AcqRel) {
        return;
    }
    let devices = get_or_create_child(&get_root(), "devices");
    let system = get_or_create_child(&devices, "system");
    let cpu_dir = get_or_create_child(&system, "cpu");
    register_global(&cpu_dir);
    for cpu in online_cpus() {
        let policy = crate::sysfs_bridge::cpufreq_policy(&cpu_dir, cpu as u32);
        register_policy(&policy, cpu, prefcore);
    }
    for (path, cpu) in processor_paths() {
        let cpc = narf_aml::eval::strict::evaluate_object(&format!("{path}._CPC"), &[])
            .ok()
            .and_then(|value| decode_cpc(&value));
        if let Some(cpc) = cpc {
            let cpu_kobj = get_or_create_child(&cpu_dir, &format!("cpu{cpu}"));
            register_acpi_cppc(&cpu_kobj, cpu, &cpc, cap1(cpu));
        }
    }
}

/// Set (or, with `None`, forget) the CAP1 recorded for `cpu`.
#[doc(hidden)]
pub fn __set_cap1_for_test(cpu: usize, raw: Option<u64>) {
    if cpu < MAX_CPUS {
        CAP1[cpu].store(raw.unwrap_or(0), Ordering::Relaxed);
        CAP1_SEEN[cpu].store(raw.is_some(), Ordering::Release);
    }
}

#[cfg(feature = "kernel-test")]
#[path = "cpufreq_extra_tests.rs"]
mod tests;
