// SPDX-License-Identifier: GPL-2.0-or-later
// SPDX-FileCopyrightText: NARF contributors
// Linux PSCI cpuidle driver: drivers/cpuidle/cpuidle-psci.c
// (psci_cpuidle_probe, psci_idle_init_cpu, psci_dt_cpu_init_idle,
// psci_dt_parse_state_node), drivers/cpuidle/dt_idle_states.c
// (dt_init_idle_driver, init_state_node) and drivers/of/cpu.c
// (of_get_cpu_state_node). Linux kernel credits: see LICENSES.md.

//! The aarch64 cpuidle driver: Devicetree `arm,idle-state` nodes entered
//! through PSCI `CPU_SUSPEND`, after WFI as state 0 (Linux `psci_idle`).
//!
//! [`discover`] parses each CPU's idle states the way `cpuidle-psci`
//! does, with its all-or-nothing rule: one present CPU whose node, enable
//! method, states or suspend parameters do not parse leaves every CPU on
//! WFI alone. The states are published to
//! [`narf_power_core::executor`] keyed by the CPU's MPIDR affinity; each
//! CPU's idle table picks up its own on the next refresh.
//!
//! NARF enters retention states only. Power-down states (StateType set,
//! `psci_power_state_loses_context`) resume at an entry point with the
//! MMU off and need Linux's `cpu_suspend`/`cpu_resume` context save and
//! restore, which NARF does not have; states marked `local-timer-stop`
//! need a broadcast clockevent, which NARF does not have either. Both
//! kinds are parsed and validated, then left out of the table. The
//! hierarchical OSI layout (`power-domains` cluster states entered through
//! genpd) is not used: NARF runs PSCI in platform-coordinated mode and
//! takes only the CPU-level states.

use alloc::string::String;
use alloc::vec::Vec;
use core::sync::atomic::{AtomicBool, Ordering};

use narf_bus::of_cpu::{self, PropIter};
use narf_capabilities::{Cap, Grant};
use narf_lib::sync::IrqSafeSpinLock;
use narf_lib::tcb_arena::{TcbString, TcbVec};
use narf_power_core::{IdleEntry, IdleState, Power};

/// `CPUIDLE_STATE_MAX`: WFI plus at most nine DT states per CPU.
const CPUIDLE_STATE_MAX: usize = 10;
/// `CPUIDLE_NAME_LEN` / `CPUIDLE_DESC_LEN`, NUL included.
const CPUIDLE_NAME_LEN: usize = 16;
const CPUIDLE_DESC_LEN: usize = 32;
/// The first executor id handed to a DT state (0 = POLL, 1 = WFI).
const FIRST_ID: usize = 2;

/// One parsed `arm,idle-state` node.
#[derive(Clone, Debug, PartialEq, Eq)]
pub struct DtIdleState {
    /// The node name without its unit address (`state_node->name`).
    pub name: String,
    /// `idle-state-name`, else the node name.
    pub desc: String,
    pub exit_latency_us: u32,
    pub target_residency_us: u32,
    /// `arm,psci-suspend-param`.
    pub power_state: u32,
    /// `local-timer-stop` (`CPUIDLE_FLAG_TIMER_STOP`).
    pub timer_stop: bool,
}

impl DtIdleState {
    /// Whether NARF can enter it: a retention state that keeps the local
    /// timer running.
    pub fn enterable(&self, loses_context: &dyn Fn(u32) -> bool) -> bool {
        !self.timer_stop && !loses_context(self.power_state)
    }
}

/// Why `psci_idle_init_cpu` failed for a CPU.
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub enum InitError {
    /// No `/cpus` node for the CPU's MPIDR (`-ENODEV`).
    NoCpuNode,
    /// `enable-method` is not `"psci"` (`-ENODEV`).
    NotPsci,
    /// No DT idle state: WFI alone needs no driver (`-ENODEV`).
    NoStates,
    /// A state node that is not `arm,idle-state` (`-ENODEV`).
    NotIdleState,
    /// A state without latencies or residency (`-EINVAL`).
    BadState,
    /// CPU_SUSPEND is not implemented (`-EOPNOTSUPP`).
    NoCpuSuspend,
    /// A missing or invalid `arm,psci-suspend-param`.
    BadParam,
}

/// Text for every DT state id, shared by the CPUs that use the same node.
static TEXT: IrqSafeSpinLock<TcbVec<(TcbString, TcbString, u32)>> =
    IrqSafeSpinLock::new(TcbVec::new());
/// Whether the driver registered (`current_driver` reads `psci_idle`).
static ACTIVE: AtomicBool = AtomicBool::new(false);

/// `of_get_cpu_state_node(cpu_node, index)`'s phandle: the first
/// `power-domains` target's `domain-idle-states[index]`, else
/// `cpu-idle-states[index]`.
fn state_phandle(blob: &[u8], cpu: PropIter<'_>, index: usize) -> Option<u32> {
    let domain = of_cpu::phandles(cpu, "power-domains").first().copied();
    if let Some(states) = domain.and_then(|pd| {
        of_cpu::with_phandle(blob, pd, |_, props| {
            of_cpu::phandles(props, "domain-idle-states")
        })
    }) {
        if let Some(&ph) = states.get(index) {
            return Some(ph);
        }
    }
    of_cpu::phandles(cpu, "cpu-idle-states").get(index).copied()
}

/// `init_state_node` + `psci_dt_parse_state_node` on one node: `Ok(None)`
/// for an unavailable node (`dt_init_idle_driver` skips it).
fn parse_state(
    name: &str,
    props: PropIter<'_>,
    valid: &dyn Fn(u32) -> bool,
) -> Result<Option<DtIdleState>, InitError> {
    let compatible = of_cpu::prop(props, "compatible").unwrap_or(&[]);
    if !of_cpu::compatible_matches(compatible, "arm,idle-state") {
        return Err(InitError::NotIdleState);
    }
    if !of_cpu::available(props) {
        return Ok(None);
    }
    let exit_latency_us = match of_cpu::prop_u32(props, "wakeup-latency-us") {
        Some(v) => v,
        None => {
            let entry = of_cpu::prop_u32(props, "entry-latency-us").ok_or(InitError::BadState)?;
            let exit = of_cpu::prop_u32(props, "exit-latency-us").ok_or(InitError::BadState)?;
            entry.wrapping_add(exit)
        }
    };
    let target_residency_us =
        of_cpu::prop_u32(props, "min-residency-us").ok_or(InitError::BadState)?;
    let node_name = of_cpu::base_name(name);
    let desc = of_cpu::prop_str(props, "idle-state-name").unwrap_or(node_name);
    let power_state =
        of_cpu::prop_u32(props, "arm,psci-suspend-param").ok_or(InitError::BadParam)?;
    if !valid(power_state) {
        return Err(InitError::BadParam);
    }
    Ok(Some(DtIdleState {
        name: truncate(node_name, CPUIDLE_NAME_LEN - 1),
        desc: truncate(desc, CPUIDLE_DESC_LEN - 1),
        exit_latency_us,
        target_residency_us,
        power_state,
        timer_stop: of_cpu::has_prop(props, "local-timer-stop"),
    }))
}

/// `strscpy` into a fixed buffer: at most `max` bytes, on a char boundary.
fn truncate(s: &str, max: usize) -> String {
    let mut end = s.len().min(max);
    while !s.is_char_boundary(end) {
        end -= 1;
    }
    String::from(&s[..end])
}

/// `psci_idle_init_cpu` for the CPU whose packed MPIDR affinity is `aff`:
/// its DT states in order (WFI not included). `valid` is
/// `psci_power_state_is_valid`.
pub fn cpu_states(
    blob: &[u8],
    aff: u32,
    valid: &dyn Fn(u32) -> bool,
) -> Result<Vec<DtIdleState>, InitError> {
    of_cpu::with_cpu(blob, aff, |cpu| {
        if of_cpu::prop_str(cpu.props, "enable-method") != Some("psci") {
            return Err(InitError::NotPsci);
        }
        let mut states = Vec::new();
        for index in 0.. {
            let Some(ph) = state_phandle(blob, cpu.props, index) else {
                break;
            };
            // A dangling phandle ends the list, as of_parse_phandle's NULL.
            let Some(parsed) =
                of_cpu::with_phandle(blob, ph, |name, props| parse_state(name, props, valid))
            else {
                break;
            };
            let Some(state) = parsed? else {
                continue;
            };
            if states.len() + 1 == CPUIDLE_STATE_MAX {
                break;
            }
            states.push(state);
        }
        if states.is_empty() {
            return Err(InitError::NoStates);
        }
        Ok(states)
    })
    .unwrap_or(Err(InitError::NoCpuNode))
}

/// The executor id for a state's text, allocating one for new text.
fn text_id(text: &mut TcbVec<(TcbString, TcbString, u32)>, state: &DtIdleState) -> Option<u8> {
    let index = match text.iter().position(|t| {
        t.0.as_str() == state.name.as_str()
            && t.1.as_str() == state.desc.as_str()
            && t.2 == state.power_state
    }) {
        Some(i) => i,
        None => {
            text.push((
                TcbString::copy_from_str(&state.name),
                TcbString::copy_from_str(&state.desc),
                state.power_state,
            ));
            text.len() - 1
        }
    };
    u8::try_from(FIRST_ID + index).ok()
}

/// `psci_cpuidle_probe` over `cpus` (each CPU's packed MPIDR affinity):
/// every CPU's states, or the first failure.
pub fn probe(
    blob: &[u8],
    cpus: &[u32],
    valid: &dyn Fn(u32) -> bool,
) -> Result<Vec<Vec<DtIdleState>>, InitError> {
    cpus.iter()
        .map(|&aff| cpu_states(blob, aff, valid))
        .collect()
}

/// Publish each CPU's enterable states to the executor. Returns how many
/// CPUs got at least one; the driver counts as registered when any did.
pub fn publish(
    cap: &Cap<Power, Grant>,
    cpus: &[u32],
    states: &[Vec<DtIdleState>],
    loses_context: &dyn Fn(u32) -> bool,
) -> usize {
    let mut text = TEXT.lock();
    let mut published = 0;
    for (&aff, cpu_states) in cpus.iter().zip(states) {
        let table: Vec<IdleState> = cpu_states
            .iter()
            .filter(|s| s.enterable(loses_context))
            .filter_map(|s| {
                Some(IdleState {
                    id: text_id(&mut text, s)?,
                    exit_latency_us: s.exit_latency_us,
                    target_residency_us: s.target_residency_us,
                    entry: IdleEntry::PsciSuspend {
                        power_state: s.power_state,
                    },
                })
            })
            .collect();
        if table.is_empty() {
            continue;
        }
        if narf_power_core::executor::register_firmware_states(cap, aff, &table).is_ok() {
            published += 1;
        }
    }
    ACTIVE.store(published > 0, Ordering::Release);
    published
}

/// Parse the boot DT and register the `psci_idle` driver's states. Returns
/// the number of CPUs with an enterable state.
pub fn discover(cap: &Cap<Power, Grant>) -> Result<usize, InitError> {
    use narf_arch::aarch64::psci;
    ACTIVE.store(false, Ordering::Release);
    let Some(blob) = of_cpu::boot_blob() else {
        return Err(InitError::NoCpuNode);
    };
    // psci_cpu_init_idle: no CPU_SUSPEND, no idle states.
    if !psci::cpu_suspend_supported() {
        return Err(InitError::NoCpuSuspend);
    }
    let cpus: Vec<u32> = (0..narf_lib::smp::cpu_count())
        .map(|cpu| narf_arch::aarch64::cpu::mpidr_aff_of(cpu).ok_or(InitError::NoCpuNode))
        .collect::<Result<_, _>>()?;
    let states = probe(blob, &cpus, &psci::power_state_is_valid)?;
    Ok(publish(
        cap,
        &cpus,
        &states,
        &psci::power_state_loses_context,
    ))
}

/// Whether `psci_idle` registered.
pub fn active() -> bool {
    ACTIVE.load(Ordering::Acquire)
}

/// The `name` and `desc` of the DT state behind executor id `id`.
pub fn state_text(id: u8) -> Option<(String, String)> {
    let index = usize::from(id).checked_sub(FIRST_ID)?;
    TEXT.lock()
        .get(index)
        .map(|(n, d, _)| (String::from(n.as_str()), String::from(d.as_str())))
}

/// Forget the registration (fixtures).
pub fn __reset_for_test() {
    ACTIVE.store(false, Ordering::Release);
    TEXT.lock().clear();
}

#[cfg(feature = "kernel-test")]
#[path = "psci_idle_tests.rs"]
mod tests;
