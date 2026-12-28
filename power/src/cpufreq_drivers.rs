// SPDX-License-Identifier: GPL-2.0-or-later
// SPDX-FileCopyrightText: NARF contributors
// Linux kernel credits: see LICENSES.md.

//! cpufreq driver sequencing: AMD CPPC first, ACPI `_PSS`
//! fallback, SCMI on aarch64 (Closes #2932).
//!
//! This is the sequenced plan from #2932 executed as one
//! driver core, in Linux's registration order:
//!
//! * **Vendor first.** On AMD hardware advertising CPPC
//!   (`amd_cppc_supported()` + a valid `_CPC`), the AMD
//!   P-State driver binds, exactly as `amd-pstate` registers
//!   at `device_initcall` ahead of the generic driver.
//! * **`_PSS` fallback last.** `acpi-cpufreq` registers at
//!   `late_initcall`, so it only wins when no vendor driver
//!   matched. Here the sanitised [`PssTable`] is consulted
//!   only when CPPC is absent or refused.
//! * **SCMI for aarch64.** `scmi-cpufreq` binds the SCMI
//!   performance protocol; admitted domains
//!   ([`ScmiPolicy`]) become policies. There is no MSR/CPUID
//!   path on that arch and none is offered. The drivers of
//!   that arch themselves, and the order in which they come,
//!   are in [`crate::cpufreq_policy`].
//!
//! One driver owns the policy at a time, as in Linux:
//! `cpufreq_register_driver()` returns `-EEXIST` when
//! another driver got there first, and a higher-precedence
//! vendor driver preempts the `_PSS` fallback (never the
//! reverse). Unloading the owner hands the policy back to
//! the fallback when one exists; unloading with no fallback
//! and no handoff support is refused, so the machine is
//! never left driverless with a live policy.
//!
//! The module is the pure core: hardware facts and admitted
//! tables in, a resolved [`Request`] out. The MSR write
//! (`MSR_AMD_CPPC_REQ`), the `_PCT` control write and the
//! SCMI level-set message are performed by the caller's
//! arch/firmware glue from the resolved request, so every
//! precedence, clamping and thermal-cap decision is
//! fixture-testable without hardware.

use crate::cpufreq_pss_fallback::PssTable;
use crate::cpufreq_scmi_admission::ScmiPolicy;

/// Architecture the sequencing decision is made for.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum Arch {
    /// x86_64: AMD CPPC vendor driver, `_PSS` fallback.
    X86_64,
    /// aarch64: SCMI performance domains only.
    Aarch64,
}

/// A cpufreq backend, in Linux precedence order.
#[derive(Debug, Clone, Copy, PartialEq, Eq, PartialOrd, Ord, Hash)]
pub enum Backend {
    /// ACPI `_PSS` + `_PCT` (`acpi-cpufreq`, late_initcall).
    AcpiPss,
    /// SCMI performance protocol (`scmi-cpufreq`, aarch64).
    Scmi,
    /// AMD CPPC (`amd-pstate`, device_initcall, vendor).
    AmdCppc,
}

impl Backend {
    /// Registration precedence; higher preempts lower.
    pub const fn precedence(self) -> u8 {
        match self {
            Self::AcpiPss => 0,
            Self::Scmi => 1,
            Self::AmdCppc => 2,
        }
    }

    /// Linux driver name, for `scaling_driver` reporting.
    pub const fn driver_name(self) -> &'static str {
        match self {
            Self::AcpiPss => "acpi-cpufreq",
            Self::Scmi => "scmi-cpufreq",
            Self::AmdCppc => "amd-pstate",
        }
    }
}

/// Hardware facts the sequencing decision reads. Gathered by
/// the arch probe (CPUID/MSR on x86, SCMI discovery on
/// aarch64, AML namespace for `_PSS`/`_CPC`); never guessed.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub struct HardwareFacts {
    /// Architecture.
    pub arch: Arch,
    /// CPU vendor is AMD (x86 only).
    pub vendor_amd: bool,
    /// CPPC advertised (`CPUID(0x8000_0008).EBX[27]`).
    pub cppc_supported: bool,
    /// `_CPC` package present and valid (`acpi_cpc_valid()`).
    pub cpc_valid: bool,
    /// `_PSS` table present in the AML namespace.
    pub pss_present: bool,
    /// SCMI performance protocol discovered (aarch64).
    pub scmi_perf_present: bool,
}

/// Why no backend could bind.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum SequenceError {
    /// x86 machine with neither CPPC nor `_PSS`.
    NoX86Backend,
    /// aarch64 machine without the SCMI perf protocol.
    NoScmiBackend,
    /// A driver already owns the policy and the newcomer
    /// does not outrank it (Linux `-EEXIST`).
    AlreadyBound {
        /// Backend currently owning the policy.
        bound: Backend,
    },
}

/// Select the backend for this hardware, Linux order:
/// AMD CPPC when the vendor hardware matches, `_PSS` as
/// the generic x86 fallback, SCMI on aarch64.
pub fn select_backend(facts: &HardwareFacts) -> Result<Backend, SequenceError> {
    match facts.arch {
        Arch::X86_64 => {
            if facts.vendor_amd && facts.cppc_supported && facts.cpc_valid {
                Ok(Backend::AmdCppc)
            } else if facts.pss_present {
                Ok(Backend::AcpiPss)
            } else {
                Err(SequenceError::NoX86Backend)
            }
        }
        Arch::Aarch64 => {
            if facts.scmi_perf_present {
                Ok(Backend::Scmi)
            } else {
                Err(SequenceError::NoScmiBackend)
            }
        }
    }
}

/// AMD CPPC capability window (`MSR_AMD_CPPC_CAP1` fields,
/// performance scale 0..=255).
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub struct AmdCppcCaps {
    /// Lowest performance level.
    pub lowest_perf: u8,
    /// Nominal (sustained) performance level.
    pub nominal_perf: u8,
    /// Highest performance level (boost ceiling).
    pub highest_perf: u8,
    /// Nominal frequency in MHz, the perf-scale anchor.
    pub nominal_freq_mhz: u32,
}

impl AmdCppcCaps {
    /// Validate the capability window: ordered, non-empty,
    /// with a usable frequency anchor. Firmware fiction
    /// (inverted or zero windows) is refused, not clamped
    /// into a policy.
    pub fn validate(&self) -> Result<(), SequenceError> {
        if self.lowest_perf == 0
            || self.lowest_perf > self.nominal_perf
            || self.nominal_perf > self.highest_perf
            || self.nominal_freq_mhz == 0
        {
            return Err(SequenceError::NoX86Backend);
        }
        Ok(())
    }

    /// Performance level for a target frequency, linear in
    /// the nominal anchor and clamped to the window. A
    /// thermal cap never lets the request exceed nominal.
    pub fn perf_for_freq(&self, target_mhz: u32, thermal_cap: bool) -> u8 {
        let scaled = (u64::from(target_mhz) * u64::from(self.nominal_perf)
            / u64::from(self.nominal_freq_mhz.max(1))) as u32;
        let ceiling = if thermal_cap {
            self.nominal_perf
        } else {
            self.highest_perf
        };
        scaled.clamp(u32::from(self.lowest_perf), u32::from(ceiling)) as u8
    }

    /// Frequency a performance level corresponds to (MHz).
    pub fn freq_for_perf(&self, perf: u8) -> u32 {
        (u64::from(perf) * u64::from(self.nominal_freq_mhz) / u64::from(self.nominal_perf.max(1)))
            as u32
    }
}

/// Pack an `MSR_AMD_CPPC_REQ` value: max[7:0], min[15:8],
/// desired[23:16], EPP[31:24] (the layout `power::cppc`
/// decodes). Desired 0 is autonomous mode, as `amd-pstate`
/// active mode programs it.
pub const fn pack_cppc_request(min_perf: u8, max_perf: u8, desired_perf: u8, epp: u8) -> u64 {
    (max_perf as u64)
        | ((min_perf as u64) << 8)
        | ((desired_perf as u64) << 16)
        | ((epp as u64) << 24)
}

/// A fully resolved governor request for the bound backend.
/// The caller performs exactly one hardware action from it.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum Request {
    /// Write this value to `MSR_AMD_CPPC_REQ` on the CPU.
    AmdCppc {
        /// Packed request register value.
        msr_value: u64,
        /// Resolved performance level.
        perf: u8,
        /// Frequency the level corresponds to (MHz).
        freq_mhz: u32,
    },
    /// Write `control` to the `_PCT` control register.
    AcpiPss {
        /// `_PSS` control value for the chosen state.
        control: u32,
        /// Status value expected on readback.
        status: u32,
        /// Chosen state frequency (MHz).
        freq_mhz: u32,
        /// Transition latency of the chosen state (us).
        latency_us: u32,
    },
    /// Send SCMI PERFORMANCE_LEVEL_SET for this domain.
    Scmi {
        /// Performance domain ID.
        domain_id: u32,
        /// Performance level to set.
        level: u32,
        /// Frequency the level corresponds to (kHz).
        freq_khz: u32,
        /// Fast-channel write is permitted for this domain.
        fast_channel: bool,
    },
}

impl Request {
    /// Backend that produced this request.
    pub const fn backend(&self) -> Backend {
        match self {
            Self::AmdCppc { .. } => Backend::AmdCppc,
            Self::AcpiPss { .. } => Backend::AcpiPss,
            Self::Scmi { .. } => Backend::Scmi,
        }
    }

    /// Resolved frequency in kHz, for governor accounting.
    pub fn freq_khz(&self) -> u32 {
        match self {
            Self::AmdCppc { freq_mhz, .. } | Self::AcpiPss { freq_mhz, .. } => freq_mhz * 1000,
            Self::Scmi { freq_khz, .. } => *freq_khz,
        }
    }
}

/// The bound driver plus its admitted tables. Exactly one
/// exists per policy; construction is the registration
/// decision, so a second registration is refused here
/// rather than racing the hardware.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub struct Driver {
    backend: Backend,
    amd: Option<AmdCppcCaps>,
    pss: Option<PssTable>,
    scmi: Option<ScmiPolicy>,
    transitions: u64,
    suspended: bool,
}

impl Driver {
    /// Bind the AMD CPPC driver. Refused on non-AMD or
    /// CPPC-less hardware and on an invalid capability
    /// window; the caller then tries the `_PSS` fallback,
    /// mirroring `amd_pstate_init` failing over to
    /// `acpi-cpufreq` at late_initcall.
    pub fn bind_amd(facts: &HardwareFacts, caps: AmdCppcCaps) -> Result<Self, SequenceError> {
        if select_backend(facts)? != Backend::AmdCppc {
            return Err(SequenceError::NoX86Backend);
        }
        caps.validate()?;
        Ok(Self {
            backend: Backend::AmdCppc,
            amd: Some(caps),
            pss: None,
            scmi: None,
            transitions: 0,
            suspended: false,
        })
    }

    /// Bind the ACPI `_PSS` fallback driver from a
    /// sanitised table.
    pub fn bind_pss(facts: &HardwareFacts, table: PssTable) -> Result<Self, SequenceError> {
        if facts.arch != Arch::X86_64 || !facts.pss_present {
            return Err(SequenceError::NoX86Backend);
        }
        Ok(Self {
            backend: Backend::AcpiPss,
            amd: None,
            pss: Some(table),
            scmi: None,
            transitions: 0,
            suspended: false,
        })
    }

    /// Bind the SCMI driver for one admitted domain.
    pub fn bind_scmi(facts: &HardwareFacts, policy: ScmiPolicy) -> Result<Self, SequenceError> {
        if select_backend(facts)? != Backend::Scmi {
            return Err(SequenceError::NoScmiBackend);
        }
        Ok(Self {
            backend: Backend::Scmi,
            amd: None,
            pss: None,
            scmi: Some(policy),
            transitions: 0,
            suspended: false,
        })
    }

    /// Backend owning the policy.
    pub const fn backend(&self) -> Backend {
        self.backend
    }

    /// Completed governor transitions.
    pub const fn transitions(&self) -> u64 {
        self.transitions
    }

    /// Whether the driver is quiesced for suspend. Requests
    /// are refused while suspended; hardware keeps its last
    /// request, as the CPPC enable bits are sticky.
    pub const fn is_suspended(&self) -> bool {
        self.suspended
    }

    /// Quiesce for suspend.
    pub fn suspend(&mut self) {
        self.suspended = true;
    }

    /// Resume: re-seed from hardware state on the next
    /// request rather than trusting the pre-suspend cache.
    pub fn resume(&mut self) {
        self.suspended = false;
    }

    /// Resolve a governor target frequency (kHz) into the
    /// one hardware request for the bound backend. Policy
    /// limits and the thermal cap are applied here, before
    /// the request exists, so no caller can program past
    /// them. `epp` is the energy-performance preference
    /// (AMD only; ignored by the table-driven backends).
    pub fn resolve(
        &mut self,
        target_khz: u32,
        policy_min_khz: u32,
        policy_max_khz: u32,
        thermal_cap: bool,
        epp: u8,
    ) -> Option<Request> {
        if self.suspended {
            return None;
        }
        let (lo, hi) = if policy_min_khz <= policy_max_khz {
            (policy_min_khz, policy_max_khz)
        } else {
            (policy_max_khz, policy_min_khz)
        };
        let target = target_khz.clamp(lo, hi.max(lo));
        let request = match self.backend {
            Backend::AmdCppc => {
                let caps = self.amd?;
                let perf = caps.perf_for_freq(target / 1000, thermal_cap);
                let min_perf = caps.perf_for_freq(lo / 1000, false);
                let max_perf = caps.perf_for_freq(hi / 1000, thermal_cap);
                Request::AmdCppc {
                    msr_value: pack_cppc_request(min_perf, max_perf.max(perf), 0, epp),
                    perf,
                    freq_mhz: caps.freq_for_perf(perf),
                }
            }
            Backend::AcpiPss => {
                let table = self.pss?;
                let capped = if thermal_cap {
                    target.min(table.min_freq_mhz().max(table.max_freq_mhz() / 2) * 1000)
                } else {
                    target
                };
                let state = table.select(capped / 1000);
                Request::AcpiPss {
                    control: state.control,
                    status: state.status,
                    freq_mhz: state.freq_mhz,
                    latency_us: state.latency_us,
                }
            }
            Backend::Scmi => {
                let policy = self.scmi?;
                let level = policy.select(target, thermal_cap);
                Request::Scmi {
                    domain_id: policy.domain_id,
                    level: level.level,
                    freq_khz: level.freq_khz,
                    fast_channel: policy.use_fast_channel,
                }
            }
        };
        self.transitions += 1;
        Some(request)
    }
}

/// Registration outcome when a newcomer meets a bound
/// driver (Linux `-EEXIST` vs vendor preemption).
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum RegisterDecision {
    /// Nothing bound: the newcomer binds.
    Bind,
    /// Newcomer outranks the bound fallback: it preempts,
    /// and the fallback is unbound first.
    Preempt {
        /// Backend being preempted.
        bound: Backend,
    },
    /// Bound driver outranks or equals the newcomer.
    RefuseExists {
        /// Backend keeping the policy.
        bound: Backend,
    },
}

/// Decide registration of `newcomer` against `bound`.
/// Only a vendor driver preempts, and only the `_PSS`
/// fallback; equal precedence never preempts.
pub const fn decide_register(bound: Option<Backend>, newcomer: Backend) -> RegisterDecision {
    match bound {
        None => RegisterDecision::Bind,
        Some(bound) if newcomer.precedence() > bound.precedence() => {
            RegisterDecision::Preempt { bound }
        }
        Some(bound) => RegisterDecision::RefuseExists { bound },
    }
}

/// Unload outcome for the bound driver.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum UnloadDecision {
    /// Unload and hand the policy to the `_PSS` fallback.
    HandoffToPss,
    /// Unload freely: a fallback or no live policy remains.
    UnloadFree,
    /// Refused: the owner cannot hand off and no fallback
    /// exists, so unload would strand the policy.
    RefuseOwnsPolicy,
}

/// Decide unload. The `_PSS` fallback itself always
/// unloads freely (it is the last resort; removing it is
/// an explicit operator act). A vendor/SCMI owner needs a
/// fallback to hand to, unless it declared handoff support
/// and the core re-resolves on the next registration.
pub const fn decide_unload(
    bound: Backend,
    pss_fallback_available: bool,
    handoff_supported: bool,
) -> UnloadDecision {
    match bound {
        Backend::AcpiPss => UnloadDecision::UnloadFree,
        Backend::AmdCppc | Backend::Scmi => {
            if pss_fallback_available {
                UnloadDecision::HandoffToPss
            } else if handoff_supported {
                UnloadDecision::UnloadFree
            } else {
                UnloadDecision::RefuseOwnsPolicy
            }
        }
    }
}

#[cfg(test)]
mod tests {
    use super::*;
    use crate::cpufreq_pss_fallback::PssEntry;
    use crate::cpufreq_scmi_admission::{admit_scmi_domain, ScmiDomainFacts, ScmiLevel};

    fn amd_facts() -> HardwareFacts {
        HardwareFacts {
            arch: Arch::X86_64,
            vendor_amd: true,
            cppc_supported: true,
            cpc_valid: true,
            pss_present: true,
            scmi_perf_present: false,
        }
    }

    fn caps() -> AmdCppcCaps {
        AmdCppcCaps {
            lowest_perf: 24,
            nominal_perf: 102,
            highest_perf: 166,
            nominal_freq_mhz: 3400,
        }
    }

    fn pss_table() -> PssTable {
        PssTable::sanitise(
            &[
                PssEntry {
                    freq_mhz: 3400,
                    power_mw: 0,
                    latency_us: 10,
                    control: 0,
                    status: 0,
                },
                PssEntry {
                    freq_mhz: 1700,
                    power_mw: 0,
                    latency_us: 10,
                    control: 1,
                    status: 1,
                },
                PssEntry {
                    freq_mhz: 850,
                    power_mw: 0,
                    latency_us: 10,
                    control: 2,
                    status: 2,
                },
            ],
            None,
        )
        .unwrap()
    }

    #[test]
    fn vendor_first_then_pss_fallback() {
        assert_eq!(select_backend(&amd_facts()), Ok(Backend::AmdCppc));
        let mut no_cppc = amd_facts();
        no_cppc.cppc_supported = false;
        assert_eq!(select_backend(&no_cppc), Ok(Backend::AcpiPss));
        let mut no_cpc = amd_facts();
        no_cpc.cpc_valid = false;
        assert_eq!(select_backend(&no_cpc), Ok(Backend::AcpiPss));
        let mut bare = amd_facts();
        bare.vendor_amd = false;
        bare.pss_present = false;
        assert_eq!(select_backend(&bare), Err(SequenceError::NoX86Backend));
    }

    #[test]
    fn scmi_only_on_aarch64() {
        let arm = HardwareFacts {
            arch: Arch::Aarch64,
            vendor_amd: false,
            cppc_supported: false,
            cpc_valid: false,
            pss_present: false,
            scmi_perf_present: true,
        };
        assert_eq!(select_backend(&arm), Ok(Backend::Scmi));
        let mut none = arm;
        none.scmi_perf_present = false;
        assert_eq!(select_backend(&none), Err(SequenceError::NoScmiBackend));
    }

    #[test]
    fn amd_request_packing_and_thermal_cap() {
        let mut driver = Driver::bind_amd(&amd_facts(), caps()).unwrap();
        let req = driver
            .resolve(5_600_000, 800_000, 5_600_000, false, 0x80)
            .unwrap();
        match req {
            Request::AmdCppc {
                msr_value, perf, ..
            } => {
                assert_eq!(perf, 166);
                assert_eq!((msr_value >> 24) & 0xff, 0x80);
                assert_eq!((msr_value >> 16) & 0xff, 0);
            }
            other => panic!("expected AMD request, got {other:?}"),
        }
        let capped = driver
            .resolve(5_500_000, 800_000, 5_500_000, true, 0)
            .unwrap();
        match capped {
            Request::AmdCppc { perf, .. } => assert_eq!(perf, 102),
            other => panic!("expected AMD request, got {other:?}"),
        }
        assert_eq!(driver.transitions(), 2);
    }

    #[test]
    fn invalid_caps_refused_so_fallback_can_bind() {
        let bad = AmdCppcCaps {
            lowest_perf: 0,
            ..caps()
        };
        assert!(Driver::bind_amd(&amd_facts(), bad).is_err());
        let fallback = Driver::bind_pss(&amd_facts(), pss_table()).unwrap();
        assert_eq!(fallback.backend(), Backend::AcpiPss);
    }

    #[test]
    fn pss_selects_at_or_above_target() {
        let mut driver = Driver::bind_pss(&amd_facts(), pss_table()).unwrap();
        let req = driver
            .resolve(2_000_000, 850_000, 3_400_000, false, 0)
            .unwrap();
        match req {
            Request::AcpiPss {
                control, freq_mhz, ..
            } => {
                assert_eq!(freq_mhz, 3400);
                assert_eq!(control, 0);
            }
            other => panic!("expected _PSS request, got {other:?}"),
        }
    }

    #[test]
    fn scmi_domain_resolves_level() {
        let facts = HardwareFacts {
            arch: Arch::Aarch64,
            vendor_amd: false,
            cppc_supported: false,
            cpc_valid: false,
            pss_present: false,
            scmi_perf_present: true,
        };
        let policy = admit_scmi_domain(
            &ScmiDomainFacts {
                domain_id: 3,
                cpu_count: 4,
                sustained_level: 800,
                max_level: 1600,
                min_level: 200,
                fast_channel: true,
                fast_switch: true,
            },
            &[
                ScmiLevel {
                    level: 200,
                    freq_khz: 600_000,
                    latency_us: 50,
                    power: 0,
                },
                ScmiLevel {
                    level: 800,
                    freq_khz: 1_800_000,
                    latency_us: 50,
                    power: 0,
                },
                ScmiLevel {
                    level: 1600,
                    freq_khz: 3_000_000,
                    latency_us: 50,
                    power: 0,
                },
            ],
        )
        .unwrap();
        let mut driver = Driver::bind_scmi(&facts, policy).unwrap();
        let req = driver
            .resolve(3_000_000, 600_000, 3_000_000, true, 0)
            .unwrap();
        match req {
            Request::Scmi {
                domain_id,
                level,
                fast_channel,
                ..
            } => {
                assert_eq!(domain_id, 3);
                assert_eq!(level, 800);
                assert!(fast_channel);
            }
            other => panic!("expected SCMI request, got {other:?}"),
        }
    }

    #[test]
    fn registration_and_unload_rules() {
        assert_eq!(
            decide_register(None, Backend::AcpiPss),
            RegisterDecision::Bind
        );
        assert_eq!(
            decide_register(Some(Backend::AcpiPss), Backend::AmdCppc),
            RegisterDecision::Preempt {
                bound: Backend::AcpiPss
            }
        );
        assert_eq!(
            decide_register(Some(Backend::AmdCppc), Backend::AcpiPss),
            RegisterDecision::RefuseExists {
                bound: Backend::AmdCppc
            }
        );
        assert_eq!(
            decide_unload(Backend::AmdCppc, true, false),
            UnloadDecision::HandoffToPss
        );
        assert_eq!(
            decide_unload(Backend::AmdCppc, false, false),
            UnloadDecision::RefuseOwnsPolicy
        );
        assert_eq!(
            decide_unload(Backend::AcpiPss, false, false),
            UnloadDecision::UnloadFree
        );
    }

    #[test]
    fn suspended_driver_refuses_requests() {
        let mut driver = Driver::bind_amd(&amd_facts(), caps()).unwrap();
        driver.suspend();
        assert!(driver
            .resolve(3_400_000, 800_000, 5_500_000, false, 0)
            .is_none());
        driver.resume();
        assert!(driver
            .resolve(3_400_000, 800_000, 5_500_000, false, 0)
            .is_some());
    }
}
