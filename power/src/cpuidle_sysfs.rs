// SPDX-License-Identifier: GPL-2.0-or-later
// SPDX-FileCopyrightText: NARF contributors
// Linux kernel credits: see LICENSES.md.

//! cpuidle sysfs: Linux `drivers/cpuidle/sysfs.c`.
//!
//! - `/sys/devices/system/cpu/cpuidle/`: `available_governors`,
//!   `current_driver`, `current_governor` (rw), `current_governor_ro`.
//! - `/sys/devices/system/cpu/cpuN/cpuidle/stateK/`: `name`, `desc`,
//!   `latency`, `residency`, `power`, `usage`, `time`, `rejected`,
//!   `above`, `below`, `disable` (rw), `default_status`, for each state
//!   of the CPU's idle table in selection order (POLL first), backed by
//!   [`narf_power_core::executor::idle_state_usage`]. A state that
//!   suspend-to-idle may use also has `s2idle/usage` and `s2idle/time`.
//!
//! The per-CPU table is the one [`narf_power_core::executor`] builds on
//! that CPU from its own CPUID and the firmware `_CST` (Linux's
//! `acpi_idle` driver: POLL, then `C1`.. by position). On aarch64 it is
//! Linux's `psci_idle` ([`crate::psci_idle`]): WFI as state 0, then the
//! CPU's Devicetree idle states, with NARF's internal POLL not shown; it
//! exists only when the DT describes idle states NARF can enter. Without
//! a driver `current_driver` reads `none` and there is no per-CPU
//! directory, as on Linux.
//!
//! On x86_64 the directory also carries the LPIT residency counters
//! (`drivers/acpi/acpi_lpit.c`, [`narf_acpi::lpit`]):
//! `low_power_idle_system_residency_us` for a memory-mapped counter and
//! `low_power_idle_cpu_residency_us` for an FFH MSR one, each only when the
//! firmware's LPIT describes it.
//!
//! The governors are NARF's own (`linear-scan`, `menu`, and a BPF
//! struct_ops governor while one is attached); `current_governor`
//! switches between the built-in ones. Access control for the writable
//! files is their root-owned 0644 mode (Linux checks `CAP_SYS_ADMIN` on
//! `disable`); the authority they act with is the one this registration
//! was given at boot.

use alloc::format;
use alloc::string::String;

use narf_capabilities::{Cap, Grant};
use narf_filesystem::sysfs::{
    get_or_create_child, kobject_add_attr, kobject_add_fallible_attr, kobject_add_writable_attr,
    Kobject,
};
use narf_filesystem::FsError;
use narf_lib::tcb_arena::TcbArc;
use narf_power_core::executor::{self, IdleStateUsage};
use narf_power_core::{IdleEntry, IdleGov, Power};

/// `CPUIDLE_NAME_LEN`.
const CPUIDLE_NAME_LEN: usize = 16;

/// `lpit_read_residency_counter_us`'s value as `"%llu\n"`, or its error.
fn lpit_show(read: Result<u64, narf_acpi::lpit::LpitError>) -> Result<String, FsError> {
    match read {
        Ok(us) => Ok(format!("{us}\n")),
        Err(narf_acpi::lpit::LpitError::BadWidth) => Err(FsError::InvalidData),
        Err(narf_acpi::lpit::LpitError::NoData) => Err(FsError::NoData),
    }
}

/// `lpit_update_residency`'s `sysfs_add_file_to_group(..., "cpuidle")`.
pub fn register_lpit(cpuidle: &Kobject, files: narf_acpi::lpit::LpitFiles) {
    if files.system {
        kobject_add_fallible_attr(cpuidle, "low_power_idle_system_residency_us", || {
            lpit_show(narf_acpi::lpit::system_residency_us())
        });
    }
    if files.cpu {
        kobject_add_fallible_attr(cpuidle, "low_power_idle_cpu_residency_us", || {
            lpit_show(narf_acpi::lpit::cpu_residency_us())
        });
    }
}

/// The built-in governors, in registration order (`init` installs
/// `linear-scan`, the `cpu-idle` initcall `menu`).
const BUILTIN_GOVERNORS: [&str; 2] = ["linear-scan", "menu"];

/// The idle driver this kernel's per-CPU tables amount to.
pub fn current_driver() -> Option<&'static str> {
    #[cfg(target_arch = "aarch64")]
    return crate::psci_idle::active().then_some("psci_idle");
    #[cfg(not(target_arch = "aarch64"))]
    cfg!(target_arch = "x86_64").then_some("acpi_idle")
}

/// `show_available_governors`: each name and a space, then a newline.
fn available_governors_show() -> String {
    let mut out = String::new();
    for name in BUILTIN_GOVERNORS {
        out.push_str(name);
        out.push(' ');
    }
    // A struct_ops governor is registered while it is attached.
    if let Some(name) =
        narf_power_core::current_idle_governor_name().filter(|n| !BUILTIN_GOVERNORS.contains(n))
    {
        out.push_str(&name[..name.len().min(CPUIDLE_NAME_LEN)]);
        out.push(' ');
    }
    out.push('\n');
    out
}

/// `show_current_driver`.
fn current_driver_show() -> String {
    format!("{}\n", current_driver().unwrap_or("none"))
}

/// `show_current_governor`.
fn current_governor_show() -> String {
    format!(
        "{}\n",
        narf_power_core::current_idle_governor_name().unwrap_or("none")
    )
}

/// `store_current_governor`: `sscanf(buf, "%16s")`, then the governor of
/// that name (`-EINVAL` if none); choosing the current one is a no-op.
fn current_governor_store(authority: &Cap<IdleGov, Grant>, data: &[u8]) -> Result<(), FsError> {
    let text = core::str::from_utf8(data).map_err(|_| FsError::InvalidData)?;
    let token = text
        .split_ascii_whitespace()
        .next()
        .ok_or(FsError::InvalidData)?;
    let mut end = token.len().min(CPUIDLE_NAME_LEN);
    while !token.is_char_boundary(end) {
        end -= 1;
    }
    let name = &token[..end];
    if narf_power_core::current_idle_governor_name() == Some(name) {
        return Ok(());
    }
    let installed = match name {
        "linear-scan" => {
            narf_power_core::install_idle_governor(authority, narf_power_core::LinearScan)
        }
        "menu" => narf_power_core::install_idle_governor(authority, narf_power_core::MenuGovernor),
        _ => return Err(FsError::InvalidData),
    };
    installed.map_err(|_| FsError::OperationNotPermitted)
}

/// Register `/sys/devices/system/cpu/cpuidle/` under `cpu_dir`.
pub fn register_global(cpu_dir: &TcbArc<Kobject>, authority: Cap<IdleGov, Grant>) {
    let dir = get_or_create_child(cpu_dir, "cpuidle");
    kobject_add_attr(&dir, "available_governors", available_governors_show);
    kobject_add_attr(&dir, "current_driver", current_driver_show);
    kobject_add_writable_attr(
        &dir,
        "current_governor",
        current_governor_show,
        move |data| current_governor_store(&authority, data),
    );
    kobject_add_attr(&dir, "current_governor_ro", current_governor_show);
}

/// The `desc` of a table entry, as the Linux driver that would enter it
/// the same way writes it.
fn state_desc(state: &narf_power_core::IdleState) -> String {
    match state.entry {
        // drivers/cpuidle/poll_state.c::cpuidle_poll_state_init.
        IdleEntry::Poll => String::from("CPUIDLE CORE POLL IDLE"),
        // cpuidle-psci.c::psci_idle_init_cpu's state 0.
        #[cfg(target_arch = "aarch64")]
        IdleEntry::Halt => String::from("ARM WFI"),
        // dt_idle_states.c::init_state_node: `idle-state-name` or the node.
        IdleEntry::PsciSuspend { .. } => psci_idle_text(state.id).1,
        // acpi_processor_evaluate_cst / acpi_processor_get_power_info_default.
        #[cfg(not(target_arch = "aarch64"))]
        IdleEntry::Halt => String::from("ACPI HLT"),
        // The built-in C1 is `mwait_idle` (EAX=0, no firmware hint); it is
        // named as intel_idle names an MWAIT state.
        IdleEntry::MwaitIdle => String::from("MWAIT 0x00"),
        // arch/x86/kernel/acpi/cstate.c::acpi_processor_ffh_cstate_probe_cpu.
        IdleEntry::Mwait { hint } => format!("ACPI FFH MWAIT 0x{hint:x}"),
        // acpi_processor_evaluate_cst: "ACPI IOPORT 0x%x".
        IdleEntry::SystemIo { port, .. } => format!("ACPI IOPORT 0x{port:x}"),
        // A registered kernel callback carries no description.
        IdleEntry::Callback(_) => String::new(),
    }
}

/// `(name, desc)` of a PSCI DT idle state by executor id; empty off
/// aarch64, where no such state exists.
fn psci_idle_text(id: u8) -> (String, String) {
    #[cfg(target_arch = "aarch64")]
    return crate::psci_idle::state_text(id).unwrap_or_default();
    #[cfg(not(target_arch = "aarch64"))]
    {
        let _ = id;
        Default::default()
    }
}

/// The `name` of the table entry shown as `stateK`.
fn state_name(k: usize, state: &narf_power_core::IdleState) -> String {
    match state.entry {
        // poll_state.c names POLL; acpi_processor_setup_cstates names the
        // rest "C%d" by position.
        IdleEntry::Poll => String::from("POLL"),
        #[cfg(target_arch = "aarch64")]
        IdleEntry::Halt => String::from("WFI"),
        IdleEntry::PsciSuspend { .. } => psci_idle_text(state.id).0,
        _ => format!("C{k}"),
    }
}

/// `define_show_state_str_function`: an empty string reads `<null>`.
fn str_or_null(s: &str) -> String {
    if s.is_empty() {
        String::from("<null>\n")
    } else {
        format!("{s}\n")
    }
}

/// The `stateK` row of `cpu`'s table; `-ENODEV` once the table no longer
/// has a K-th state (the directory outlives a shrinking `_CST`).
fn row(cpu: usize, position: usize) -> Result<IdleStateUsage, FsError> {
    executor::idle_state_usage(cpu)
        .and_then(|rows| rows.get(position).copied())
        .ok_or(FsError::NoDevice)
}

fn add_row_attr(
    dir: &TcbArc<Kobject>,
    name: &'static str,
    cpu: usize,
    position: usize,
    show: fn(usize, &IdleStateUsage) -> String,
) {
    kobject_add_fallible_attr(dir, name, move || {
        row(cpu, position).map(|r| show(position, &r))
    });
}

/// Register `cpuN/cpuidle/stateK/` under `cpu_dir` for every state `cpu`'s
/// table holds now. Returns the number of states, 0 when the CPU has not
/// built its table (nothing is registered then).
pub fn register_cpu(cpu_dir: &TcbArc<Kobject>, cpu: usize, authority: Cap<Power, Grant>) -> usize {
    let Some(rows) = executor::idle_state_usage(cpu) else {
        return 0;
    };
    let cpu_kobj = get_or_create_child(cpu_dir, &format!("cpu{cpu}"));
    let cpuidle = get_or_create_child(&cpu_kobj, "cpuidle");
    // stateK is table position K + FIRST_DRIVER_STATE: arm64 shows no POLL.
    let first = executor::FIRST_DRIVER_STATE;
    for (position, usage) in rows.iter().enumerate().skip(first) {
        let dir = get_or_create_child(&cpuidle, &format!("state{}", position - first));
        add_row_attr(&dir, "name", cpu, position, |position, r| {
            str_or_null(&state_name(
                position - executor::FIRST_DRIVER_STATE,
                &r.state,
            ))
        });
        add_row_attr(&dir, "desc", cpu, position, |_, r| {
            str_or_null(&state_desc(&r.state))
        });
        add_row_attr(&dir, "latency", cpu, position, |_, r| {
            format!("{}\n", r.state.exit_latency_us)
        });
        add_row_attr(&dir, "residency", cpu, position, |_, r| {
            format!("{}\n", r.state.target_residency_us)
        });
        // `power_usage` is an int printed "%u": POLL's -1, ACPI's and DT
        // states' unset 0, cpuidle-psci's WFI UINT_MAX.
        add_row_attr(&dir, "power", cpu, position, |_, r| match r.state.entry {
            IdleEntry::Poll => format!("{}\n", u32::MAX),
            #[cfg(target_arch = "aarch64")]
            IdleEntry::Halt => format!("{}\n", u32::MAX),
            _ => String::from("0\n"),
        });
        add_row_attr(&dir, "usage", cpu, position, |_, r| {
            format!("{}\n", r.usage)
        });
        add_row_attr(&dir, "rejected", cpu, position, |_, r| {
            format!("{}\n", r.rejected)
        });
        add_row_attr(&dir, "time", cpu, position, |_, r| {
            format!("{}\n", r.time_ns / 1_000)
        });
        add_row_attr(&dir, "above", cpu, position, |_, r| {
            format!("{}\n", r.above)
        });
        add_row_attr(&dir, "below", cpu, position, |_, r| {
            format!("{}\n", r.below)
        });
        // cpuidle_state_s2idle_group.
        if usage.state.enters_s2idle() {
            let s2idle = get_or_create_child(&dir, "s2idle");
            add_row_attr(&s2idle, "time", cpu, position, |_, r| {
                format!("{}\n", r.s2idle_time_us)
            });
            add_row_attr(&s2idle, "usage", cpu, position, |_, r| {
                format!("{}\n", r.s2idle_usage)
            });
        }
        // No NARF state is off by default (`CPUIDLE_FLAG_OFF`).
        add_row_attr(&dir, "default_status", cpu, position, |_, _| {
            String::from("enabled\n")
        });
        kobject_add_writable_attr(
            &dir,
            "disable",
            move || match row(cpu, position) {
                Ok(r) => format!("{}\n", u8::from(r.disabled)),
                Err(_) => String::new(),
            },
            move |data| {
                // store_state_disable: kstrtouint(buf, 0).
                let text = core::str::from_utf8(data).map_err(|_| FsError::InvalidData)?;
                let value =
                    narf_filesystem::fsopts::kstrtouint(text, 0).ok_or(FsError::InvalidData)?;
                executor::set_idle_state_disabled(&authority, cpu, position, value != 0).map_err(
                    |e| match e {
                        narf_power_core::PowerError::AuthorityRevoked => {
                            FsError::OperationNotPermitted
                        }
                        _ => FsError::NoDevice,
                    },
                )
            },
        );
    }
    rows.len().saturating_sub(first)
}

/// Register the cpuidle sysfs: the global directory now, and each online
/// CPU's states from a task pinned to it, which builds that CPU's table
/// first (the table is CPU-local: its CPUID decides which states exist).
pub fn register() {
    use narf_filesystem::sysfs::get_root;
    let devices = get_or_create_child(&get_root(), "devices");
    let system = get_or_create_child(&devices, "system");
    let cpu_dir = get_or_create_child(&system, "cpu");
    register_global(
        &cpu_dir,
        narf_power_core::bootstrap_idle_governor_authority(),
    );
    // acpi_init_lpit (x86_64 only: `CONFIG_ACPI_LPIT depends on X86_64`).
    register_lpit(
        &get_or_create_child(&cpu_dir, "cpuidle"),
        narf_acpi::lpit::init(),
    );
    if current_driver().is_none() {
        return;
    }
    let authority = narf_power_core::bootstrap_power_authority();
    for cpu in 0..narf_lib::percpu::MAX_CPUS {
        if !narf_lib::smp::is_online(cpu as u32) {
            continue;
        }
        let dir = cpu_dir.clone();
        let mut spec = narf_scheduler::TaskSpec::unthrottled();
        spec.affinity =
            narf_scheduler::Affinity::pinned(narf_scheduler::affinity::CpuId(cpu as u32));
        narf_scheduler::spawn_with_spec(
            async move {
                // The table is built from the running CPU's CPUID.
                if narf_lib::percpu::current_cpu() == cpu {
                    executor::refresh_local_idle_states();
                    register_cpu(&dir, cpu, authority);
                }
            },
            spec,
        );
    }
}

#[cfg(feature = "kernel-test")]
#[path = "cpuidle_sysfs_tests.rs"]
mod tests;
