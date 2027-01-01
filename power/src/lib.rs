// SPDX-License-Identifier: GPL-2.0-or-later
// SPDX-FileCopyrightText: NARF contributors
// Linux kernel credits: see LICENSES.md.

//! narf-power — CPU idle states + DVFS governors + per-driver runtime PM.
//!
//! Spec: `power/specification/spec.md`. Stage 2 lands C-state registration
//! and a simple deepest-fits idle governor. Stage 3 (this crate's first
//! real shape) adds the DVFS governor framework, three built-in
//! governors, and the per-driver runtime-PM trait + registry.
//!
//! # Cap-gating
//!
//! Every mutating entry point is gated on a `Cap<_, Grant>` whose epoch
//! is checked via `Cap::check_live()`. Revoke the authority cap and the
//! next attempt to install a governor / register a C-state / register a
//! runtime-PM device returns `PowerError::AuthorityRevoked`. This mirrors
//! the `narf-net` registration pattern (see `net/src/lib.rs::register`).
//!
#![no_std]
#![feature(allocator_api)]
#![feature(arbitrary_self_types)]
#![forbid(unsafe_op_in_unsafe_fn)]
#![deny(missing_debug_implementations)]

extern crate alloc;

use narf_lib::tcb_arena::TcbArc;

pub mod ac;
pub mod acpi_cpc;
pub mod acpi_device_pm;
pub mod acpi_lpss;
pub mod acpi_pm_domain;
mod acpi_supply_glue;
pub mod acpi_thermal;
pub mod acpi_work;
pub mod acpm_cpufreq;
pub mod alarmtimer;
#[cfg(target_arch = "x86_64")]
pub mod amd_pstate;
pub mod autosleep;
pub mod battery;
pub mod battery_quirks;
pub mod button;
mod callback;
pub mod cppc_acpi;
pub mod cppc_cpufreq;
#[cfg(target_arch = "x86_64")]
pub mod cpu_frequency;
#[cfg(target_arch = "x86_64")]
pub mod cpu_idle;
#[cfg(target_arch = "x86_64")]
mod cpu_idle_tests;
mod cpu_latency_dev;
mod cpufreq_common;
pub mod cpufreq_drivers;
pub mod cpufreq_module_packaging;
pub mod cpufreq_policy;
pub mod cpufreq_pss_fallback;
pub mod cpufreq_scmi_admission;
mod creator;
pub mod devfreq;
pub mod device_pm;
pub mod driver_pm;
pub mod energy_model;
pub mod freezer;
#[cfg(target_arch = "x86_64")]
pub mod freq_invariance;
pub mod freq_scale;
pub mod hibernate;
pub mod iosf_mbi;
pub mod laptop_state;
pub mod lps0;
pub mod lpss_iosf;
pub mod max77759;
pub mod mem_sleep;
pub mod monitor;
pub mod nonboot_cpu;
pub mod orderly;
pub mod pcc;
pub mod pci_acpi;
mod pci_bridge_d3;
pub mod pci_bus_pm;
pub mod pci_firmware;
mod pci_fixup;
pub mod pci_intx;
pub mod pci_pm;
pub mod pci_sysfs_acpi;
pub mod pci_wake;
pub mod pcie_aspm_param;
mod pcie_pme;
pub mod pm_debug;
pub mod pm_sync;
pub mod pm_trace;
pub mod pmc_atom;
pub mod power_supply_ext;
pub mod psci;
#[cfg(target_arch = "aarch64")]
pub mod psci_idle;
pub mod reboot;
pub mod reboot_sysfs;
pub mod resume;
pub mod runtime_pm;
pub mod runtime_pm_pci;
pub mod runtime_pm_sysfs;
pub mod s2idle;
pub mod sdhci_acpi;
#[cfg(target_arch = "x86_64")]
pub mod serial_pm;
pub mod service;
mod sleep_clock;
pub mod sleep_request;
pub mod suspend;
pub mod suspend_service;
pub mod suspend_stats;
pub mod syscall;
pub mod syscore;
pub mod sysfs_bridge;
pub mod sysfs_power;
pub mod system;
pub mod system_pm;
pub mod thermal;
pub mod vmd_pm;
pub mod wakeup_count;
pub mod watchdog;

#[cfg(target_arch = "x86_64")]
pub mod cppc;

pub mod cpu_online;
#[cfg(target_arch = "x86_64")]
pub mod cpufreq;
#[cfg(target_arch = "x86_64")]
pub mod cpufreq_boost;
#[cfg(target_arch = "x86_64")]
pub mod cpufreq_extra;
pub mod cpuidle_sysfs;
#[cfg(target_arch = "x86_64")]
pub mod hwp;
#[cfg(target_arch = "x86_64")]
mod hwp_boost;
#[cfg(target_arch = "x86_64")]
mod hwp_notify;
#[cfg(target_arch = "x86_64")]
mod hybrid_capacity;
#[cfg(target_arch = "x86_64")]
pub mod idle;
#[cfg(target_arch = "x86_64")]
pub mod powercap;
#[cfg(target_arch = "x86_64")]
pub mod pstate;
#[cfg(target_arch = "x86_64")]
pub mod rapl;
#[cfg(target_arch = "x86_64")]
pub mod therm_throt;

#[cfg(feature = "ctap-e2e")]
mod ctap_e2e;
mod passphrase_tests;
mod resume_env_tests;
mod runtime_pm_tests;
mod suspend_service_hooks_tests;
mod suspend_service_policy_tests;
mod suspend_service_tests;
mod tests;
#[cfg(any(feature = "kernel-test", feature = "ctap-e2e"))]
mod token_resume_tests;
#[cfg(any(feature = "kernel-test", feature = "ctap-e2e"))]
mod tpm_anchor_tests;
#[cfg(feature = "kernel-test")]
mod tpm_lifecycle_tests;

pub use suspend::{SuspendError, SuspendPhase};
pub use thermal::{
    CoolingDevice, CoolingPolicy, StepPolicy, Thermal, ThermalError, ThermalEvent, ThermalState,
    ThermalZone,
};

// ── Power Source (Laptop Telemetry) ──────────────────────────────────

#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum PowerSourceType {
    Battery,
    AcAdaptor,
}

/// Qualitative battery capacity, independent of charging direction.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum BatteryCapacityLevel {
    Unknown,
    Normal,
    /// Measured capacity is at or below an enabled low threshold.
    Low,
    Critical,
    Full,
}

pub trait PowerSource: Send + Sync {
    fn source_type(&self) -> PowerSourceType;
    fn capacity_percent(&self) -> u8;
    /// None when unsupported or unreadable. Unknown is a successful
    /// reading from a pack whose gauge is not yet initialized.
    fn capacity_level(&self) -> Option<BatteryCapacityLevel> {
        None
    }
    fn is_charging(&self) -> bool;
    fn name(&self) -> &'static str;
}

static SOURCES: SharedRegistryLock<TcbVec<TcbArc<dyn PowerSource>>> =
    SharedRegistryLock::new(TcbVec::new());

pub fn register_source(source: TcbArc<dyn PowerSource>) {
    narf_memory::debug_assert_shared(&*source);
    SOURCES.lock().push(source);
}

pub fn list_sources() -> Vec<TcbArc<dyn PowerSource>> {
    SOURCES.lock().iter().cloned().collect()
}

// ── CPU status line for diagnostic surfaces ────────────────────────
//
// One-shot summary of the active P-state mechanism so the FB
// status panel + any future `/proc/cpuinfo`-style surface can
// render a single line ("CPU: CPPC 24..255 (nom 102, EPP
// balanced)") without re-reading MSRs. Set once by the
// cpu-pstate Stage::Subsys initcall; readers see whatever the
// initcall last wrote.

static CPU_STATUS_LINE: IrqSafeSpinLock<Option<TcbString>> = IrqSafeSpinLock::new(None);

pub fn set_cpu_status_line(line: alloc::string::String) {
    *CPU_STATUS_LINE.lock() = Some(TcbString::copy_from_str(&line));
}

pub fn cpu_status_line() -> Option<alloc::string::String> {
    CPU_STATUS_LINE
        .lock()
        .as_ref()
        .map(|line| alloc::string::String::from(line.as_str()))
}

/// Force-link hook.
/// Resume hook the wake trampoline calls after CR3/GDT/IDT are
/// restored: what Linux does in `syscore_resume`. Registered with the
/// arch crate at boot so arch doesn't need a power dependency.
///
/// Order matters: LAPIC LVTs restored first (so the timer / IPIs
/// can dispatch when interrupts come back), then interrupt remapping and
/// the IOAPICs, then the clock, which stopped before the sleep and which
/// drivers wait on. The devices resume after it, in the suspending thread
/// (`suspend::suspend_devices_and_enter`), once the firmware has left the
/// sleep state and the other CPUs run, as after a suspend that failed.
#[allow(dead_code)] // TODO(narf): unused — reserved for a not-yet-wired path
extern "C" fn s3_resume_hook_entry() {
    // SAFETY: wake continuation runs at CPL=0 on the boot CPU with
    // interrupts gated; restore_lapic_state is a no-op if no
    // snapshot was armed (so this is safe to call on machines
    // that bypassed S3 via the test back-door).
    #[cfg(target_arch = "x86_64")]
    // SAFETY: Valid memory or trusted environment
    unsafe {
        narf_arch::x86_64::s3_resume::restore_lapic_state();
    }
    // A hibernation image restored through the same wake path runs its
    // devices' restore callbacks itself, after it returns from the capture.
    // Its CPU still holds the boot kernel's syscall MSRs and task register.
    if hibernate::restoring_image() {
        #[cfg(target_arch = "x86_64")]
        // SAFETY: the wake continuation, interrupts off, in the image.
        unsafe {
            hibernate::arch::fix_cpu_after_restore();
        }
        return;
    }
    // Interrupt remapping units lost their registers; every device and
    // IOAPIC message names an entry of their tables, so they come back
    // before anything is resumed (Linux: the IOMMU syscore resume,
    // `reenable_irq_remapping`).
    #[cfg(target_arch = "x86_64")]
    if narf_interrupts::x86_64::remap::resume().is_err() {
        narf_console::write_str("  s3: interrupt remapping did not come back\n");
    }
    // `ioapic_resume`, a syscore resume too.
    #[cfg(target_arch = "x86_64")]
    suspend::restore_ioapic();
    // `timekeeping_resume`, a syscore resume too.
    sleep_clock::timekeeping_resume_after_reset();
    // `clocksource_resume` (the HPET's) and `tick_resume`: the broadcast's
    // next event is in the resumed clock.
    #[cfg(target_arch = "x86_64")]
    narf_interrupts::x86_64::timer_pump::resume();
    // Check for TSC backwards-jump and latch the diagnostic flag.
    #[cfg(target_arch = "x86_64")]
    {
        let _ = suspend::check_tsc_post_resume();
    }
}

pub fn register_initcalls() {
    use narf_init::{InitResult, Stage};
    // `devfreq_init` + the built-in governors (`subsys_initcall`s):
    // `/sys/class/devfreq` and `devfreq/devfreq_summary`.
    narf_init::register(Stage::Subsys, "devfreq", || {
        devfreq::init();
        InitResult::Ok
    });
    // `em_debug_init` and `em_netlink_init`.
    narf_init::register(Stage::Subsys, "energy-model", || {
        energy_model::init();
        InitResult::Ok
    });
    // `cppc_cpufreq_init`, and the policies of whichever cpufreq driver came first.
    // The others are in drivers/platform: `scmi-cpufreq` binds at Stage::Device, and
    // `cpufreq-dt` before this. After sysfs, which gives the CPUs the capacities of
    // the devicetree.
    #[cfg(target_arch = "aarch64")]
    narf_init::register(Stage::Late, "cpufreq", || {
        if let Some(madt) = narf_acpi::madt_gic::discovered() {
            cppc_acpi::discover(&madt);
            cppc_cpufreq::init_capacities();
            cppc_cpufreq::register();
        }
        match cpufreq_policy::start() {
            true => InitResult::Ok,
            false => InitResult::NotPresent,
        }
    });
    #[cfg(target_arch = "x86_64")]
    narf_init::register(Stage::Subsys, "pci-serial-pm", || {
        serial_pm::start();
        InitResult::Ok
    });
    #[cfg(target_arch = "x86_64")]
    narf_init::register(Stage::Subsys, "serial-lpss", || {
        serial_pm::probe_lpss();
        InitResult::Ok
    });
    // `pci_pm_init` and `pci_acpi_setup` of the functions no driver did it
    // for. The platform's initcalls run before these and let the firmware's
    // power methods run.
    narf_init::register(Stage::Late, "pci-bus-pm", || {
        pci_bus_pm::start();
        InitResult::Ok
    });
    // `pm_debugfs_init`: /sys/kernel/debug/suspend_stats.
    narf_init::register(Stage::Late, "suspend-stats-debugfs", || {
        suspend_stats::debugfs::register();
        InitResult::Ok
    });
    // `late_resume_init`, once the drivers have registered their devices.
    narf_init::register(Stage::Late, "pm-trace", || {
        pm_trace::report();
        InitResult::Ok
    });
    narf_init::register(Stage::PostCore, "cpu-idle", || {
        narf_power_core::init();
        let authority = bootstrap_idle_governor_authority();
        let _ = install_idle_governor(&authority, MenuGovernor);
        #[cfg(target_arch = "x86_64")]
        {
            let power = bootstrap_power_authority();
            let count = cpu_idle::discover(&power).unwrap_or(0);
            let _ = writeln!(
                narf_console::Writer,
                "  cpu-idle: menu governor, {} firmware CPU tables",
                count
            );
        }
        #[cfg(target_arch = "aarch64")]
        {
            let count = psci_idle::discover(&bootstrap_power_authority()).unwrap_or(0);
            let _ = writeln!(
                narf_console::Writer,
                "  cpu-idle: menu governor, psci_idle states on {} CPUs",
                count
            );
        }
        InitResult::Ok
    });
    // `S2IDLE_VALIDATED` / `S3_VALIDATED` on the command line arm the sleep
    // states; without them `/sys/power/state` offers neither.
    narf_init::register(Stage::PostCore, "sleep-state-gates", || {
        let cmdline = narf_boot::cmdline();
        let s2idle = s2idle::boot_apply_s2idle_validated_flag(cmdline);
        let s3 = suspend::boot_apply_s3_validated_flag(cmdline);
        if s2idle || s3 {
            let _ = writeln!(
                narf_console::Writer,
                "  sleep-state-gates: s2idle armed: {s2idle}, S3 armed: {s3}"
            );
        }
        InitResult::Ok
    });
    // Thermal registry bring-up (#907). `thermal::init()` creates the
    // generic zone registry and installs the default StepPolicy
    // governor. It must run BEFORE the Stage::Subsys producers that
    // register into it (drivers/platform's `acpi-thermal` bridge call
    // and `acpi-fan` cooling-device registration): PostCore gives that
    // ordering by stage. A Subsys slot would race the producers —
    // frame's composition registers platform's initcalls before
    // power's, so within-stage registration order runs the producers
    // first and every registration fails NotInitialised (the registry
    // was previously created only from tests, so the whole
    // sense→decide→actuate loop could never run in production).
    // Syscore ops (#4086): the phase that the S3 core runs after platform
    // prepare. Registration only.
    narf_init::register(Stage::PostCore, "syscore-ops", || {
        syscore::register_builtin_ops();
        InitResult::Ok
    });
    narf_init::register(Stage::PostCore, "thermal-registry", || {
        thermal::init();
        let _ = writeln!(
            narf_console::Writer,
            "  thermal-registry: zone registry initialised (StepPolicy governor installed)"
        );
        InitResult::Ok
    });
    // Hook the arch crate's S3 wake trampoline so on resume the
    // device-PM fan-out runs from the asm continuation. Must run
    // before any suspend() can be issued; Stage::Subsys gives us
    // that ordering relative to driver bring-up.
    // `lps0_device_attach`: the LPS0 device's `_DSM` masks, before any
    // suspend-to-idle and before platform drivers register their handlers.
    #[cfg(target_arch = "x86_64")]
    narf_init::register(Stage::Subsys, "lps0", || {
        lps0::setup();
        InitResult::Ok
    });
    // `pmc_atom_init`, before a driver asks for one of its clocks.
    #[cfg(target_arch = "x86_64")]
    narf_init::register(Stage::Subsys, "pmc-atom", || {
        pmc_atom::init();
        InitResult::Ok
    });
    // `clk_disable_unused`, once the drivers have taken their clocks. A driver
    // that comes later turns its clock on again.
    #[cfg(target_arch = "x86_64")]
    narf_init::register(Stage::Late, "clk-disable-unused", || {
        let mut words = narf_boot::cmdline().split_ascii_whitespace();
        if !words.any(|word| word == "clk_ignore_unused") {
            narf_clk::disable_unused_named();
        }
        InitResult::Ok
    });
    // `software_resume`: once the block and TPM drivers are up, before
    // userspace, restore a hibernation image if `narf.resume=` names one.
    // It returns only when the boot goes on without one. It must also run
    // before any filesystem is mounted read-write (Linux resumes before
    // `prepare_namespace`): a boot kernel that replays a journal or
    // updates a superblock, then restores an image holding its own view of
    // that filesystem, corrupts it. power's initcalls are registered ahead
    // of `root-mount-auto` (frame/src/bare_main.rs), and registration order
    // is execution order within a stage.
    narf_init::register(Stage::Late, "hibernate-resume", || {
        let _ = hibernate::software_resume();
        InitResult::Ok
    });
    // `cargo narf smoke hibernate-e2e`'s guest half; inert without
    // `narf.hibernate_e2e=`. After the resume, so a restored image never
    // reaches it.
    narf_init::register(Stage::Late, "hibernate-e2e", hibernate::e2e::initcall);
    #[cfg(feature = "ctap-e2e")]
    narf_init::register(Stage::Late, "ctap-e2e", ctap_e2e::initcall);
    #[cfg(target_arch = "x86_64")]
    narf_init::register(Stage::Subsys, "s3-resume-hook", || {
        narf_arch::x86_64::s3_resume::set_resume_hook(s3_resume_hook_entry);
        InitResult::Ok
    });
    // CPU-frequency scaling bring-up. Detect AMD CPPC (Zen2+), HWP
    // (Skylake+) / SpeedStep (older Intel) / AMD HwPstate (Family
    // 10h+); the HWP and HwPstate paths program a sane initial
    // P-state target. Without that the CPU sticks at whatever
    // frequency the firmware chose at boot — typically the lowest
    // P-state on laptops booted by EFI without an OS PM driver, so a
    // freshly-booted narf laptop runs cool but slow.
    #[cfg(target_arch = "x86_64")]
    narf_init::register(Stage::Subsys, "cpu-pstate", || {
        // CPPC is preferred when supported (Zen2+) and only detected
        // here: `cppc::probe_or_gp` reads the capabilities through
        // `rdmsr_or_gp`, so a firmware-hidden MSR surfaces as `Cap1Gp`
        // instead of a crash, and writes nothing. Enabling CPPC and the
        // request are the amd-pstate driver's, on every CPU, at
        // `cpufreq-init`; until then the CPU runs as the firmware left
        // it. Legacy `pstate::detect` covers older Intel HWP / SpeedStep
        // and AMD HwPstate.
        use alloc::string::String;
        let outcome = cppc::probe_or_gp();
        let line = match outcome {
            cppc::ProbeOutcome::Present(cap1) => alloc::format!(
                "CPU: CPPC (perf {}..{}, nom {})",
                cap1.lowest_perf(),
                cap1.highest_perf(),
                cap1.nominal_perf(),
            ),
            cppc::ProbeOutcome::Cap1Gp => String::from("CPU: CPPC CAP1 #GP'd — firmware default"),
            cppc::ProbeOutcome::NotSupported => match pstate::init_or_gp() {
                pstate::InitOutcome::HwpProgrammed => {
                    String::from("CPU: HWP programmed (autonomous performance selection)")
                }
                pstate::InitOutcome::HwpEnableGp => {
                    String::from("CPU: HWP enable #GP'd (BIOS lock) — firmware default")
                }
                pstate::InitOutcome::HwpRequestGp => {
                    String::from("CPU: HWP enabled but REQUEST #GP'd — firmware default")
                }
                pstate::InitOutcome::AmdLegacyCleared => {
                    String::from("CPU: AMD HwPstate cleared limit")
                }
                pstate::InitOutcome::AmdLegacyGp => {
                    String::from("CPU: AMD HwPstate limit clear #GP'd — firmware default")
                }
                pstate::InitOutcome::SpeedStepDetectionOnly => {
                    String::from("CPU: SpeedStep (firmware default)")
                }
                pstate::InitOutcome::NotPresent => String::from("CPU: pstate n/a"),
            },
        };
        let _ = writeln!(narf_console::Writer, "  cpu-pstate: {}", line);
        set_cpu_status_line(line);

        // Per-vendor Stage-0 summary lines. Both calls are
        // vendor-gated internally, so only one of them produces a
        // log line; the other is a no-op. The AMD path is read-only
        // (it walks `MSR_AMD_PSTATE_DEF_0..7` and formats a freq
        // string); the MSR programming is `pstate::init_or_gp`'s
        // above or the amd-pstate driver's at `cpufreq-init`.
        // The Intel path is read+write: caps read, `IA32_PM_ENABLE`
        // set, `IA32_HWP_REQUEST` programmed with (min=lowest,
        // max=highest, desired=0, balanced EPP where supported). `IA32_PM_ENABLE`
        // is sticky, so this is idempotent on the second initcall
        // run that happens under the kernel-test harness.
        let _ = hwp::intel_hwp_summary();
        let amd = pstate::amd_pstate_summary();
        if amd.defined != 0 || !amd.formatted_freqs.is_empty() {
            let _ = writeln!(
                narf_console::Writer,
                "  amd-pstate: {} slots, {}",
                amd.defined,
                amd.formatted_freqs,
            );
        }

        if matches!(outcome, cppc::ProbeOutcome::NotSupported)
            && matches!(pstate::detect(), pstate::Mechanism::None)
        {
            InitResult::NotPresent
        } else {
            InitResult::Ok
        }
    });
    narf_init::register(Stage::Late, "power-monitor", || {
        // Re-enabled (Refs #750): the watcher task polls the fused
        // snapshot from task context (see `monitor`); the initcall
        // itself only spawns, so no AML method is ever evaluated on
        // the boot path — the slow / hangy EC evaluation that earned
        // the old BISECT-DISABLED stub cannot wedge boot.
        monitor::start_watcher();
        InitResult::Ok
    });
    // Battery / AC resume re-read (Refs #2737): register the
    // `PM_POST_SUSPEND` hook that invalidates the monitor's cached
    // snapshot and re-reads `_BIX` / `_BST` + `_PSR` on every S3 /
    // s2idle resume. Registration only — no AML is evaluated here.
    narf_init::register(Stage::Late, "power-battery-ac-resume", || {
        resume::install_resume_hook();
        // The random pool's, on the same occasion.
        resume::install_random_hook();
        InitResult::Ok
    });
    // ACPI battery / thermal-zone / AC adapter discovery. These walk
    // the AML namespace for typed §10 / §11 devices and log what they
    // find — they do NOT poll the live methods on the boot path,
    // because real-silicon EC reads via the AML interpreter can be
    // slow / hangy (the `power-monitor` watcher polls from task
    // context, via `monitor`, for exactly this reason). The
    // platform-driver layer (`drivers/platform/{ac,
    // battery,thermal}.rs`) sets up the polling tasks.
    narf_init::register(Stage::Late, "acpi-battery-enum", || {
        let n = battery::enumerate().len();
        let _ = writeln!(narf_console::Writer, "  acpi-battery-enum: {} device(s)", n);
        if n == 0 {
            InitResult::NotPresent
        } else {
            InitResult::Ok
        }
    });
    // `/sys/firmware/acpi/tables` + `pm_profile` (Linux `acpi_sysfs_init`):
    // hand the firmware's table pointers to the sysfs projection.
    narf_init::register(Stage::Late, "acpi-sysfs-tables", || {
        let Some(rsdp) = narf_acpi::cached_rsdp() else {
            return InitResult::NotPresent;
        };
        // SAFETY: the RSDP the ACPI crate validated and cached at boot;
        // `parse_rsdp` and `walk_xsdt` bound every read against the
        // mapped window.
        let Ok(xsdt) = (unsafe { narf_acpi::parse_rsdp(rsdp) }) else {
            return InitResult::NotPresent;
        };
        let mut entries = alloc::vec::Vec::new();
        // SAFETY: as above.
        let _ = unsafe { narf_acpi::walk_xsdt(xsdt, |phys, _| entries.push(phys)) };
        // Tables AML `Load` installs: those so far are listed with the
        // firmware's, later ones land in `tables/dynamic/`.
        let early =
            narf_aml::table_load::subscribe(narf_filesystem::sysfs::firmware_acpi::table_installed);
        narf_filesystem::sysfs::firmware_acpi::publish_acpi_tables(
            &entries,
            narf_acpi::dsdt_phys(),
            early,
        );
        InitResult::Ok
    });
    narf_init::register(Stage::Late, "acpi-thermal-enum", || {
        let n = acpi_thermal::enumerate().len();
        let _ = writeln!(narf_console::Writer, "  acpi-thermal-enum: {} zone(s)", n);
        if n == 0 {
            InitResult::NotPresent
        } else {
            InitResult::Ok
        }
    });
    // ACPI power button as an input device ("Power Button", EV_KEY
    // KEY_POWER) for logind, plus the task-context worker that serves an
    // orderly power-off when nothing listens (or a thermal trip asks for one).
    narf_init::register(Stage::Late, "power-button-orderly-poweroff", || {
        button::register_input_device();
        orderly::start_worker();
        InitResult::Ok
    });
    // Power service worker: pumps the event → policy → action queue
    // (lid close / sleep button → suspend request) from task context.
    // The executor itself is installed by the platform composition
    // (drivers/platform power-service glue); requests queued before
    // an executor exists stay pending rather than being dropped.
    narf_init::register(Stage::Late, "power-service", || {
        service::start_worker();
        InitResult::Ok
    });
    narf_init::register(Stage::Late, "acpi-ac-enum", || {
        // Plug/unplug Notify reaches `ac::notify` subscribers (amd_pmf's
        // power-source switch) the way Linux's AC driver relays it.
        let n = ac::install_notify_handlers();
        let _ = writeln!(narf_console::Writer, "  acpi-ac-enum: {} adapter(s)", n);
        if n == 0 {
            InitResult::NotPresent
        } else {
            InitResult::Ok
        }
    });
    narf_init::register(Stage::Late, "acpi-battery-notify", || {
        // EC `_Qxx` methods raise `Notify(<battery>, 0x80/0x81)`; route
        // them to `battery::notify` so the sysfs bridge emits Change
        // uevents (and AC is re-read), as Linux's battery driver does.
        let n = battery::install_notify_handlers();
        let _ = writeln!(
            narf_console::Writer,
            "  acpi-battery-notify: {} battery(ies)",
            n
        );
        if n == 0 {
            InitResult::NotPresent
        } else {
            InitResult::Ok
        }
    });
    // Wire ACPI battery, AC adapter, and thermal-zone objects to
    // /sys/class/power_supply/ and /sys/class/thermal/.
    // Runs after the acpi-*-enum initcalls so the device lists are
    // fully populated before we register sysfs nodes.
    // Linux ref: power_supply_class.c:power_supply_add_attrs (6.9 line 483)
    //            thermal_sysfs.c:thermal_zone_device_register (6.9 line 344)
    narf_init::register(Stage::Late, "power-sysfs-bridge", || {
        sysfs_bridge::populate_power_supply_and_thermal();
        cpu_latency_dev::install();
        InitResult::Ok
    });
    // Every PCI function's power/ runtime-PM group (dpm_sysfs_add).
    narf_init::register(Stage::Late, "power-runtime-sysfs", || {
        runtime_pm_sysfs::install();
        InitResult::Ok
    });
    // /sys/kernel/reboot/ and the reboot= parameter.
    narf_init::register(Stage::Late, "reboot-sysfs", || {
        reboot_sysfs::install();
        InitResult::Ok
    });
    // /sys/module/pcie_aspm/parameters/policy.
    narf_init::register(Stage::Late, "pcie-aspm-param", || {
        pcie_aspm_param::install();
        InitResult::Ok
    });
    // /sys/class/powercap/intel-rapl (intel_rapl_msr.c).
    #[cfg(target_arch = "x86_64")]
    narf_init::register(Stage::Late, "powercap-intel-rapl", || {
        powercap::install();
        InitResult::Ok
    });
    #[cfg(target_arch = "x86_64")]
    narf_init::register(Stage::Late, "cpu-frequency-telemetry", || {
        cpu_frequency::start();
        InitResult::Ok
    });
    // Intel's thermal interrupt, before `cpufreq-init`, whose HWP notification
    // comes through it. So a CPU that comes online has it first as well.
    #[cfg(target_arch = "x86_64")]
    narf_init::register(
        Stage::Late,
        "thermal-throttle",
        || match therm_throt::init() {
            true => InitResult::Ok,
            false => InitResult::NotPresent,
        },
    );
    // CPUFreq bring-up. Runs after `cpu-pstate` (Stage::Subsys). On
    // amd-pstate this registers the driver: every online CPU's policy is
    // brought up and its request written on that CPU. On HWP it lights
    // up the periodic governor that applies policy and thermal limits on
    // the CPU that owns each request. `enable()` is GP-safe, so a
    // BIOS-locked MSR returns `Err(CapabilitiesGp)` / `Err(RequestGp)`
    // instead of wedging boot.
    //
    // Processor passive cooling needs no registration here: the ACPI
    // thermal bridge drives `cpufreq::processor_passive_cooling` from
    // the zones whose `_PSL` lists processors.
    #[cfg(target_arch = "x86_64")]
    narf_init::register(Stage::Late, "cpufreq-init", || match cpufreq::enable() {
        Ok(()) => {
            cpufreq::start_workers();
            // Linux cpufreq sysfs control surface
            // (`/sys/devices/system/cpu/cpuN/cpufreq/`): governor,
            // limits, and EPP knobs with Linux's attribute names
            // and semantics. Registration needs a live backend,
            // which `enable()` just established.
            sysfs_bridge::register_cpufreq_sysfs();
            InitResult::Ok
        }
        Err(cpufreq::CpuFreqError::NoBackend) => InitResult::NotPresent,
        Err(_) => InitResult::Ok,
    });
    // /sys/devices/system/cpu/cpu<N>/online.
    narf_init::register(
        Stage::Late,
        "cpu-hotplug-sysfs",
        || match cpu_online::register() {
            true => InitResult::Ok,
            false => InitResult::NotPresent,
        },
    );
    // After `cpufreq-init`, which reads the CPPC capabilities of AMD's CPUs.
    #[cfg(target_arch = "x86_64")]
    narf_init::register(
        Stage::Late,
        "freq-invariance",
        || match freq_invariance::install() {
            true => InitResult::Ok,
            false => InitResult::NotPresent,
        },
    );
}

use alloc::boxed::Box;
use alloc::vec::Vec;
use core::fmt::Write;
use core::future::Future;
use core::pin::Pin;
use core::sync::atomic::{AtomicBool, Ordering};

use narf_capabilities::{Cap, CapKind, CapType, Grant};
use narf_lib::sync::{IrqSafeSpinLock, SharedRegistryLock};
use narf_lib::tcb_arena::{TcbString, TcbVec};

pub use narf_power_core::{
    cstate_count, cstates, current_idle_governor_name, detach_idle_governor_struct_ops, idle_loop,
    install_idle_governor, install_idle_governor_struct_ops, register_cstate, select_idle_state,
    CState, CStateIdx, IdleContext, IdleDecision, IdleEntry, IdleGov, IdleGovernor, IdleHints,
    IdlePlan, IdleState, LinearScan, MenuGovernor, Power, PowerError,
};

// ── Cap marker types ────────────────────────────────────────────────

/// Authority to install a DVFS governor.
#[derive(Copy, Clone, Debug)]
pub struct Governor;
impl CapType for Governor {
    const KIND: CapKind = CapKind::Governor;
}

/// Authority to register a per-driver runtime-PM handler.
#[derive(Copy, Clone, Debug)]
pub struct DevicePm;
impl CapType for DevicePm {
    const KIND: CapKind = CapKind::DevicePm;
}

// ── FreqHint ────────────────────────────────────────────────────────

/// Frequency hint in MHz, returned by a `GovernorPolicy::select_freq`.
/// Doubles as a `CapType` so a future caller can pass a
/// `Cap<FreqHint, _>` to a clamp/min-freq path (Stage-4 territory).
#[derive(Copy, Clone, Debug, PartialEq, Eq)]
pub struct FreqHint(pub u32);

impl CapType for FreqHint {
    const KIND: CapKind = CapKind::FreqHint;
}

impl FreqHint {
    /// Stage-3 placeholder: the platform's "max" frequency. Real value
    /// arrives from ACPI `_PSS` / CPPC / DT in Stage 4.
    pub const MAX: FreqHint = FreqHint(3000);
    /// Stage-3 placeholder: the platform's "min" frequency.
    pub const MIN: FreqHint = FreqHint(800);

    #[inline]
    pub const fn mhz(self) -> u32 {
        self.0
    }
}

// ── Governor framework ──────────────────────────────────────────────

/// A DVFS policy object: maps a load percentage into a frequency hint.
/// `name` returns a stable identifier so userspace tooling (Stage-4)
/// can distinguish governors without poking implementation details.
pub trait GovernorPolicy: Send + Sync + 'static {
    fn name(&self) -> &'static str;
    /// Pick a frequency for the next sample interval. `load_permille`
    /// is per-mille (0..=1000); 500 = 50% load.
    fn select_freq(&self, load_permille: u16) -> FreqHint;
}

/// Always picks `FreqHint::MAX`. Energy-blind.
#[derive(Copy, Clone, Debug, Default)]
pub struct Performance;
impl GovernorPolicy for Performance {
    fn name(&self) -> &'static str {
        "performance"
    }
    fn select_freq(&self, _load_permille: u16) -> FreqHint {
        FreqHint::MAX
    }
}

/// Always picks `FreqHint::MIN`. Battery-life maximiser.
#[derive(Copy, Clone, Debug, Default)]
pub struct Powersave;
impl GovernorPolicy for Powersave {
    fn name(&self) -> &'static str {
        "powersave"
    }
    fn select_freq(&self, _load_permille: u16) -> FreqHint {
        FreqHint::MIN
    }
}

/// Bare-minimum on-demand: max above 50% load, min otherwise. Real
/// hysteresis (up-threshold / down-threshold split, sampling-interval
/// EWMA) is Stage-4 work; the spec deliberately keeps Stage-3 honest
/// about how naive this is.
#[derive(Copy, Clone, Debug, Default)]
pub struct OnDemand;
impl GovernorPolicy for OnDemand {
    fn name(&self) -> &'static str {
        "ondemand"
    }
    fn select_freq(&self, load_permille: u16) -> FreqHint {
        if load_permille > 500 {
            FreqHint::MAX
        } else {
            FreqHint::MIN
        }
    }
}

/// Stage-4 EnergyAware governor. Three-band mapping keyed off a
/// `scheduler/`-supplied load hint: idle (0..=100) clocks down to
/// minimum, moderate (100..=700) picks the midpoint, heavy
/// (700..=1000) maxes out. It does not minimise energy-per-work: that
/// is the scheduler's part, which places tasks by the tables of
/// [`energy_model`] while the governor is schedutil.
#[derive(Copy, Clone, Debug, Default)]
pub struct EnergyAware;
impl GovernorPolicy for EnergyAware {
    fn name(&self) -> &'static str {
        "energy-aware"
    }
    fn select_freq(&self, load_permille: u16) -> FreqHint {
        // Three-band pick in [MIN, MAX]. Midpoint for moderate load
        // so p99 latency doesn't suffer; MAX reserved for genuine
        // throughput workloads.
        let min = FreqHint::MIN.0;
        let max = FreqHint::MAX.0;
        if load_permille >= 700 {
            FreqHint::MAX
        } else if load_permille >= 100 {
            let mid = min + (max - min) / 2;
            FreqHint(mid)
        } else {
            FreqHint::MIN
        }
    }
}

// `Box<dyn GovernorPolicy>` slot. `IrqSafeSpinLock<Option<...>>` so
// `init()` can install `Performance` and `install_governor` can swap it
// without an extra allocation per query.
static GOVERNOR: SharedRegistryLock<Option<Box<dyn GovernorPolicy>>> =
    SharedRegistryLock::new(None);

/// Install a governor. Cap-gated on `Cap<Governor, Grant>`. Replaces
/// the previous active governor; the displaced `Box` is dropped.
pub fn install_governor<G: GovernorPolicy>(
    cap: &Cap<Governor, Grant>,
    g: G,
) -> Result<(), PowerError> {
    cap.check_live()?;
    let mut slot = GOVERNOR.lock();
    *slot = Some(Box::new(g));
    Ok(())
}

/// Snapshot the active governor's name. Cheaper than `current_governor`
/// for the common "what's installed?" query — does not touch the trait
/// object beyond the `name()` call. Returns `None` if `init()` hasn't
/// run yet.
pub fn current_governor_name() -> Option<&'static str> {
    let slot = GOVERNOR.lock();
    slot.as_ref().map(|g| g.name())
}

/// Ask the active governor for a frequency hint. Returns
/// `Err(GovernorMissing)` if `init()` hasn't run. Convenience over
/// poking at `current_governor_name` and rebuilding the policy.
pub fn select_freq(load_permille: u16) -> Result<FreqHint, PowerError> {
    let slot = GOVERNOR.lock();
    slot.as_ref()
        .map(|g| g.select_freq(load_permille))
        .ok_or(PowerError::GovernorMissing)
}

// ── D-states (PCIe Power Management Capability §7.5.2) ─────────────

/// PCIe device power state. Drivers map these onto suspend/resume in
/// `DeviceRuntimePm::transition`. Most callers only ever target D0 +
/// D3Hot; D1/D2 are rare in practice (few real devices implement them
/// and the OS savings are usually negligible vs the cost of a
/// transition).
#[derive(Copy, Clone, Debug, PartialEq, Eq)]
pub enum DState {
    /// Active: device is fully operational.
    D0 = 0,
    /// Intermediate low-power state. Optional; many devices alias
    /// to D2 or D3Hot.
    D1 = 1,
    /// Intermediate low-power state. Optional.
    D2 = 2,
    /// Lowest active state; driver context preserved so resume to D0
    /// is fast (no re-init). Most drivers' "go idle" target.
    D3Hot = 3,
    /// Powered off; context lost. Resume implies full re-init (a
    /// fresh `Driver::start` after `Driver::reset`). Used for
    /// long-idle / battery-aware suspend.
    D3Cold = 4,
}

impl DState {
    /// Whether this state preserves driver-side context across
    /// the transition. D3Cold loses context; everything else
    /// preserves it.
    pub const fn preserves_context(self) -> bool {
        matches!(self, DState::D0 | DState::D1 | DState::D2 | DState::D3Hot)
    }
    /// Whether the device can issue / process I/O in this state.
    /// Only D0 is fully active; everything else is suspended.
    pub const fn is_active(self) -> bool {
        matches!(self, DState::D0)
    }
}

// ── Per-driver runtime PM ───────────────────────────────────────────

/// Per-device runtime-PM hooks. Returning `Pin<Box<dyn Future>>` rather
/// than `impl Future` keeps the trait object-safe so the registry can
/// hold `Box<dyn DeviceRuntimePm>` directly.
pub trait DeviceRuntimePm: Send + 'static {
    /// Quiesce the device. The future resolves once the device has
    /// stopped processing new work; outstanding I/O may still be in
    /// flight depending on the driver's contract.
    fn suspend<'a>(&'a mut self) -> Pin<Box<dyn Future<Output = ()> + Send + 'a>>;
    /// Resume the device. The future resolves once the device is ready
    /// to accept new work.
    fn resume<'a>(&'a mut self) -> Pin<Box<dyn Future<Output = ()> + Send + 'a>>;
    /// Transition the device to a specific PCIe D-state. The default
    /// implementation maps `D0` to `resume()` and any other target
    /// to `suspend()`, which is correct for drivers that don't
    /// distinguish D1/D2/D3Hot/D3Cold (today's common case). Drivers
    /// that want fine-grained per-state behaviour (different register
    /// dance per target) override this.
    fn transition<'a>(
        &'a mut self,
        target: DState,
    ) -> Pin<Box<dyn Future<Output = ()> + Send + 'a>> {
        if target.is_active() {
            self.resume()
        } else {
            self.suspend()
        }
    }
}

struct PmEntry {
    /// Live flag — drop semantics on the `Cap<DevicePm, Grant>` are the
    /// caller's; we hold a snapshot so revocations also disable
    /// power-cycling for orphaned-but-not-removed devices.
    handle: Cap<DevicePm, Grant>,
    dev: Box<dyn DeviceRuntimePm>,
    suspended: AtomicBool,
}

impl core::fmt::Debug for PmEntry {
    fn fmt(&self, f: &mut core::fmt::Formatter<'_>) -> core::fmt::Result {
        f.debug_struct("PmEntry")
            .field("suspended", &self.suspended.load(Ordering::Relaxed))
            .finish_non_exhaustive()
    }
}

static DEVICES: IrqSafeSpinLock<TcbVec<PmEntry>> = IrqSafeSpinLock::new(TcbVec::new());

/// Register a device with the runtime-PM registry. Cap-gated on
/// `Cap<DevicePm, Grant>`. The cap is stashed alongside the device so
/// later suspend/resume calls re-check liveness; revoking the cap
/// disables further PM ops on the entry.
pub fn register_device_pm<D: DeviceRuntimePm>(
    cap: &Cap<DevicePm, Grant>,
    dev: D,
) -> Result<DeviceHandle, PowerError> {
    cap.check_live()?;
    let mut t = DEVICES.lock();
    let idx = t.len();
    t.push(PmEntry {
        handle: *cap,
        dev: narf_lib::sync::shared_box(dev),
        suspended: AtomicBool::new(false),
    });
    Ok(DeviceHandle(idx))
}

/// Opaque handle into the runtime-PM registry. Returned by
/// `register_device_pm` so callers can later drive suspend/resume
/// without re-walking the table.
#[derive(Copy, Clone, Debug, PartialEq, Eq)]
pub struct DeviceHandle(usize);

/// Number of registered runtime-PM devices.
pub fn device_pm_count() -> usize {
    DEVICES.lock().len()
}

/// Drive a single device through `suspend`. Re-checks the cap liveness
/// before invoking the driver hook. The future is polled inline by the
/// caller — `power/` does not own a scheduler; the test harness or a
/// PM controller task drives the future.
pub async fn suspend_device(h: DeviceHandle) -> Result<(), PowerError> {
    // Take the device out of the registry slot for the duration of the
    // await. Putting it back on completion preserves the invariant
    // that `DEVICES` is not held across an await — long-running driver
    // suspends would otherwise stall every other PM op.
    let mut taken = {
        let mut t = DEVICES.lock();
        let entry = t.get_mut(h.0).ok_or(PowerError::NoMatchingState)?;
        entry.handle.check_live()?;
        // Replace the entry's `dev` with a stub so the slot stays valid;
        // the stub is overwritten when we put the real one back. Using
        // a swap rather than a `Vec::remove` keeps `DeviceHandle`s
        // stable across suspend/resume cycles.
        let stub: Box<dyn DeviceRuntimePm> = Box::new(NoopDev);
        let dev = core::mem::replace(&mut entry.dev, stub);
        let suspended = entry.suspended.load(Ordering::Acquire);
        (dev, suspended)
    };
    taken.0.suspend().await;
    {
        let mut t = DEVICES.lock();
        let entry = t.get_mut(h.0).expect("handle vanished mid-suspend");
        entry.dev = taken.0;
        entry.suspended.store(true, Ordering::Release);
        let _ = taken.1; // prior state — unused by the Stage-3 lifecycle
    }
    Ok(())
}

/// Drive a single device through `resume`. Mirror of `suspend_device`.
pub async fn resume_device(h: DeviceHandle) -> Result<(), PowerError> {
    let mut taken = {
        let mut t = DEVICES.lock();
        let entry = t.get_mut(h.0).ok_or(PowerError::NoMatchingState)?;
        entry.handle.check_live()?;
        let stub: Box<dyn DeviceRuntimePm> = Box::new(NoopDev);
        core::mem::replace(&mut entry.dev, stub)
    };
    taken.resume().await;
    {
        let mut t = DEVICES.lock();
        let entry = t.get_mut(h.0).expect("handle vanished mid-resume");
        entry.dev = taken;
        entry.suspended.store(false, Ordering::Release);
    }
    Ok(())
}

/// Internal stub used to keep the slot valid while the real `Box` is
/// off doing async work. Never publicly registered.
#[derive(Debug)]
struct NoopDev;
impl DeviceRuntimePm for NoopDev {
    fn suspend<'a>(&'a mut self) -> Pin<Box<dyn Future<Output = ()> + Send + 'a>> {
        Box::pin(async {})
    }
    fn resume<'a>(&'a mut self) -> Pin<Box<dyn Future<Output = ()> + Send + 'a>> {
        Box::pin(async {})
    }
}

// ── Bootstrap ───────────────────────────────────────────────────────

/// Mint a `Cap<Power, Grant>`. TCB-only entry path — the kernel calls
/// this once at boot and hands the result to whichever subsystem is
/// allowed to drive power policy.
pub fn bootstrap_power_authority() -> Cap<Power, Grant> {
    Cap::<Power, Grant>::bootstrap_with(&crate::creator::creator())
        .expect("creator-gated mint (#1538)")
}

/// Mint a `Cap<Governor, Grant>`. TCB-only entry path.
pub fn bootstrap_governor_authority() -> Cap<Governor, Grant> {
    Cap::<Governor, Grant>::bootstrap_with(&crate::creator::creator())
        .expect("creator-gated mint (#1538)")
}

/// Mint a `Cap<DevicePm, Grant>`. TCB-only entry path.
pub fn bootstrap_device_pm_authority() -> Cap<DevicePm, Grant> {
    Cap::<DevicePm, Grant>::bootstrap_with(&crate::creator::creator())
        .expect("creator-gated mint (#1538)")
}

/// Mint a `Cap<IdleGov, Grant>`. TCB-only entry path.
pub fn bootstrap_idle_governor_authority() -> Cap<IdleGov, Grant> {
    Cap::<IdleGov, Grant>::bootstrap_with(&crate::creator::creator())
        .expect("creator-gated mint (#1538)")
}

/// Mint a `Cap<Thermal, Grant>`. TCB-only entry path.
pub fn bootstrap_thermal_authority() -> Cap<Thermal, Grant> {
    Cap::<Thermal, Grant>::bootstrap_with(&crate::creator::creator())
        .expect("creator-gated mint (#1538)")
}

/// Initialise the power subsystem. Idempotent — safe to call from a
/// kernel test harness that may have already run once. Registers C0 +
/// C1 against a freshly-minted Power authority and installs the
/// `Performance` governor as the default.
pub fn init() {
    narf_power_core::init();
    // Default governor: Performance. Mint a governor authority just
    // for this install; the cap is dropped at the end of `init()`.
    let g = bootstrap_governor_authority();
    let _ = install_governor(&g, Performance);
}
