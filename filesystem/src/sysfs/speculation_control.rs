// SPDX-License-Identifier: GPL-2.0-or-later
// SPDX-FileCopyrightText: NARF contributors
// NARF writable attributes: filesystem/src/sysfs.rs. Linux sysfs attributes:
// fs/sysfs/file.c. See LICENSES.md for Linux kernel credits.

//! NARF administrator interface for the baseline CPU policy. Linux's
//! vulnerabilities directory remains a read-only description of the hardware.
//!
//! Writing `protected` re-applies the baseline. Writing `disabled` lowers
//! it, and is the operator asserting that the machine is single-tenant:
//! every workload that can run on these CPUs belongs to one trust domain
//! (for example a local gaming setup) that permits the weaker policy, the
//! operator accepts the loss of the cross-workload isolation the protected
//! baseline provides, and the operator will write `protected` again before
//! running mutually untrusted workloads. The assertion is recorded in the
//! live per-CPU state: the file reads `disabled` until a later `protected`
//! write succeeds. `CAP_SYS_ADMIN` is required for either write. The file
//! alone cannot establish the assertion — it records what the operator
//! asserts.
//!
//! Toggling is unlimited: there is no latch, counter, or one-way step in
//! the store path or the transport — re-applying the policy a CPU already
//! runs is a no-op success, and every write is a fresh transition with
//! rollback on failure (see `targets_for` in the interrupt transport).
//!
//! # Topology masks: the control follows the mitigation
//!
//! The system-wide file is the all-domains operation. The same control
//! exists per domain, as a topology mask naming the CPUs the write moves:
//! `cpu<N>/speculation_control` (one logical CPU), `core<N>/` (the SMT
//! siblings of one physical core), `llc<N>/` (the CPUs sharing one
//! last-level cache), and `node<N>/` (the CPUs of one NUMA node), each
//! with a `cpus` membership list. A write to a domain file moves only
//! that domain; the rest of the machine keeps its policy, and the
//! system-wide file reads `mixed` while domains disagree.
//!
//! Which level controls a mitigation is the mitigation's own topology,
//! not a fixed choice:
//!
//! | mitigation | control | level |
//! |---|---|---|
//! | Spectre v2 (IBRS, STIBP) | `SPEC_CTRL` bits 0–1 | per logical CPU |
//! | SSB, `SPEC_CTRL` / `VIRT_SPEC_CTRL` form | `SPEC_CTRL.SSBD` | per logical CPU |
//! | SSB, `LS_CFG` form (AMD family 17h / Hygon) | `LS_CFG` bit | per core |
//! | IBPB / L1D_FLUSH | `PRED_CMD` / `FLUSH_CMD` | per core, barriers only |
//!
//! The `SPEC_CTRL` bits are per-logical-CPU MSRs: each thread's
//! protection is its own bits, so the per-CPU file is the exact control
//! there (`arch/src/x86_64/spec_ctrl.rs`: "`SPEC_CTRL.SSBD` is a
//! per-logical-CPU control (Intel `SPEC_CTRL_SSBD`, AMD `AMD_SSBD`), and
//! so is the paravirtual `VIRT_SPEC_CTRL`"; "it is a per-logical-CPU
//! bit, so the per-task switch needs no SMT-sibling coordination"). The
//! `LS_CFG` bit is the exception: on Zen 1 / Hygon it belongs to the
//! core — "a write by one thread changes it for both"
//! (`arch/src/x86_64/amd_ssbd.rs`) — and Linux counts the core's threads
//! (`amd_set_core_ssb_state`). IBPB and L1D_FLUSH are per-core barriers,
//! not baseline policy, so this file does not control them. No runtime
//! mitigation in NARF operates at LLC or NUMA level today, so those
//! files are coarser masks over per-CPU controls, present so a future
//! mitigation whose coverage is an LLC or a node is controlled at that
//! level; do not read a level into them that no mitigation has. (Linux
//! has no per-domain control at all: its mitigation selection is a
//! boot-time system-wide choice, and the only runtime granularity is
//! per-task `prctl`.)
//!
//! A write's effective mask is the named domain expanded to the union of
//! the topology domains of the mitigations in the baseline
//! (`expand_mask`): on a system whose SSBD form is the core-shared
//! `LS_CFG` bit, any mask rounds up to whole cores, so a `cpu<N>` write
//! moves both SMT siblings together and the per-CPU state array never
//! disagrees with the shared hardware bit; on `SPEC_CTRL` systems no
//! expansion happens and a `cpu<N>` write moves exactly that CPU. The
//! per-CPU state array is the single source of truth — there is no
//! per-domain state.
//!
//! The `node<N>` files live here under `cpu/`, not under
//! `/sys/devices/system/node/node<N>/`: the node directories are
//! populated by a no-argument registration callback that never sees the
//! CPU set, and reusing its unbounded iteration would attribute phantom
//! CPUs to node 0 on single-node machines (the `sysfs_cpu_node`
//! single-node fallback returns node 0 for any slot). The grouping here
//! is computed from the same source bounded by the admitted CPU set.
//!
//! Groups are a populate-time snapshot, in first-CPU order; a CPU whose
//! identity is unknown collapses the machine to a single group, so a
//! partial grouping can never split a real domain. A CPU that appears
//! later (hotplug) is covered by the system-wide file only, until the
//! next populate. A domain write refuses with `EBUSY` when a member is
//! offline, so it never silently moves only part of a domain.

use super::{
    cpu_list, get_or_create_child, kobject_add_attr, kobject_add_writable_attr, FsError, Kobject,
};
use alloc::{format, string::String, vec::Vec};
use narf_arch::speculation::{self, Policy, State};
use narf_interrupts::speculation as system;
use narf_lib::cpumask::CpuMask;
use narf_lib::smp;
use narf_lib::tcb_arena::TcbArc;
use narf_scheduler::{llc_id, CpuId};

fn status(online: CpuMask, state_of: impl Fn(usize) -> State) -> &'static str {
    let mut common = None;
    for cpu in online.iter() {
        let state = state_of(cpu);
        if common.is_some_and(|prior| prior != state) {
            return "mixed\n";
        }
        common = Some(state);
    }
    match common {
        Some(State::Protected) => "protected\n",
        Some(State::Disabled) => "disabled\n",
        Some(State::Unsupported) => "unsupported\n",
        Some(State::Failed) => "failed\n",
        Some(State::Unconfigured) | None => "unconfigured\n",
    }
}

/// Parse a policy write: one trailing newline is stripped, anything else is
/// rejected. The decision table is pure so the store's dispatch is testable
/// without touching hardware.
fn parse_policy(input: &[u8]) -> Result<Policy, FsError> {
    match input.strip_suffix(b"\n").unwrap_or(input) {
        b"protected" => Ok(Policy::Protected),
        b"disabled" => Ok(Policy::Disabled),
        _ => Err(FsError::InvalidData),
    }
}

fn map_error(e: system::Error) -> FsError {
    match e {
        system::Error::Busy => FsError::Busy,
        system::Error::Unsupported => FsError::Unsupported,
        system::Error::Failed => FsError::Io(narf_block::BlockError::IOError),
    }
}

/// Whether every online CPU already runs the protected baseline.
fn all_protected(online: CpuMask) -> bool {
    for cpu in online.iter() {
        if speculation::state(cpu) != State::Protected {
            return false;
        }
    }
    true
}

/// One topology domain: the online CPUs sharing one key, numbered in
/// first-CPU order.
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub(crate) struct DomainGroup {
    pub index: usize,
    pub mask: CpuMask,
}

/// Group the online CPUs by a topology key, in first-CPU order, as
/// (key, mask) pairs. A CPU whose key is unknown collapses the whole
/// machine to a single group over every online CPU: a partial grouping
/// could split a real domain and let a per-domain write move a CPU the
/// file does not name. Offline CPUs are not grouped at all.
fn group_by_key(online: CpuMask, key: impl Fn(usize) -> Option<u64>) -> Vec<(u64, CpuMask)> {
    let mut keys: Vec<u64> = Vec::new();
    let mut masks: Vec<CpuMask> = Vec::new();
    for cpu in online.iter() {
        let Some(k) = key(cpu) else {
            return alloc::vec![(0, online)];
        };
        match keys.iter().position(|&known| known == k) {
            Some(i) => masks[i].set(cpu),
            None => {
                keys.push(k);
                masks.push(CpuMask::single(cpu));
            }
        }
    }
    keys.into_iter().zip(masks).collect()
}

fn to_groups(pairs: Vec<(u64, CpuMask)>) -> Vec<DomainGroup> {
    pairs
        .into_iter()
        .enumerate()
        .map(|(index, (_, mask))| DomainGroup { index, mask })
        .collect()
}

/// Group the online CPUs by last-level-cache identity, in first-CPU order.
///
/// `llc_id_of` is the scheduler's published per-CPU LLC identity
/// (`narf_scheduler::llc_id`). A CPU whose identity is unknown — no cache
/// topology leaf, or not yet published at populate time — collapses the
/// whole machine to a single group: a partial grouping could split a real
/// LLC and let a per-LLC write move a CPU the file does not name. Offline
/// CPUs are not grouped at all.
fn llc_groups(online: CpuMask, llc_id_of: impl Fn(usize) -> Option<u64>) -> Vec<DomainGroup> {
    to_groups(group_by_key(online, llc_id_of))
}

/// Group the online CPUs by physical core — same package and core number
/// in the `CpuLocation`s — in first-CPU order. A CPU past the end of the
/// locations collapses the machine to a single group, as an unknown key
/// does. Flat locations give singleton cores, which is honest: without a
/// topology leaf there is no evidence any two CPUs share a core.
fn core_groups(online: CpuMask, locations: &[super::CpuLocation]) -> Vec<DomainGroup> {
    to_groups(group_by_key(online, |cpu| {
        locations
            .get(cpu)
            .map(|loc| ((loc.package as u64) << 32) | loc.core as u64)
    }))
}

/// Group the online CPUs by NUMA node, in first-CPU order, from the same
/// `sysfs_cpu_node` source the cpu<N>/nodeM symlinks use. A CPU with no
/// node collapses the machine to a single group, as an unknown key does.
fn node_groups(online: CpuMask, node_of: impl Fn(u32) -> Option<u32>) -> Vec<DomainGroup> {
    to_groups(group_by_key(online, |cpu| {
        node_of(cpu as u32).map(u64::from)
    }))
}

/// Expand a write mask to the union of the topology domains of the
/// mitigations in the baseline. On a system whose SSBD form is the
/// per-core `LS_CFG` bit (`core_level`), any mask rounds up to whole
/// cores: a write by one thread changes the bit for both SMT siblings, so
/// a per-CPU write that did not expand would leave the sibling's recorded
/// state disagreeing with its hardware bit. On `SPEC_CTRL` /
/// `VIRT_SPEC_CTRL` systems every baseline mitigation is a
/// per-logical-CPU bit and no expansion is needed. Pure so the rule is
/// testable without the hardware.
fn expand_mask(mask: CpuMask, core_groups: &[DomainGroup], core_level: bool) -> CpuMask {
    if !core_level {
        return mask;
    }
    let mut expanded = mask;
    for group in core_groups {
        if group.mask.intersects(&mask) {
            expanded |= group.mask;
        }
    }
    expanded
}

/// Whether the baseline contains a core-level mitigation: true exactly
/// when the system's SSBD form is the per-core `LS_CFG` bit (AMD family
/// 17h / Hygon, where the bit belongs to the core). `SPEC_CTRL` and
/// `VIRT_SPEC_CTRL` SSBD, and IBRS/STIBP, are per-logical-CPU bits.
#[cfg(target_arch = "x86_64")]
fn ssbd_is_core_level() -> bool {
    use narf_arch::x86_64::amd_ssbd::{form, SsbdForm};
    matches!(
        form(),
        SsbdForm::LsCfg {
            core_shared: true,
            ..
        }
    )
}

/// No `LS_CFG` form exists off x86_64, so no baseline mitigation there is
/// core-level.
#[cfg(not(target_arch = "x86_64"))]
fn ssbd_is_core_level() -> bool {
    false
}

fn store(input: &[u8], online: fn() -> CpuMask) -> Result<(), FsError> {
    // CAP_SYS_ADMIN in the initial user namespace, checked on every write.
    if !crate::caller_capable(21) {
        return Err(FsError::OperationNotPermitted);
    }
    match parse_policy(input)? {
        Policy::Protected => {
            // Reassert the baseline when every online CPU already runs it,
            // exactly as before. When any CPU runs Disabled, restore the
            // baseline instead: reapply_protected() refuses a set that is
            // not fully protected, so without this a disabled machine could
            // never come back via this file.
            if all_protected(online()) {
                system::reapply_protected().map_err(map_error)
            } else {
                // SAFETY: restoring the stronger policy. The transport
                // requires only that the caller own the machine policy for
                // the transition, which the CAP_SYS_ADMIN check above
                // establishes; the transition is synchronous and rolls back
                // the CPUs already touched on failure.
                unsafe { system::apply_all(Policy::Protected) }.map_err(map_error)
            }
        }
        Policy::Disabled => {
            // SAFETY: CAP_SYS_ADMIN was checked above, and writing
            // `disabled` is defined (module docs, filesystem spec §3) as
            // the operator asserting single-tenant operation: every
            // workload on these CPUs belongs to one trust domain that
            // permits the weaker policy until a later `protected` write
            // restores it. The transition is synchronous and rolls back
            // the CPUs already touched on failure.
            unsafe { system::apply_all(Policy::Disabled) }.map_err(map_error)
        }
    }
}

/// The per-LLC form of [`store`]: the same policy write, scoped to one
/// LLC's CPU mask. The mask is the group's populate-time membership; the
/// transport refuses with [`system::Error::Busy`] when a member is offline,
/// so a write never silently moves only part of a domain. The single-tenant
/// assertion is scoped to the LLC: `disabled` asserts every workload that
/// can run on these CPUs belongs to one trust domain, until a later
/// `protected` write restores this LLC.
fn store_masked(input: &[u8], mask: CpuMask) -> Result<(), FsError> {
    // CAP_SYS_ADMIN in the initial user namespace, checked on every write.
    if !crate::caller_capable(21) {
        return Err(FsError::OperationNotPermitted);
    }
    match parse_policy(input)? {
        Policy::Protected => {
            if all_protected(mask) {
                system::reapply_protected_mask(&mask).map_err(map_error)
            } else {
                // SAFETY: restoring the stronger policy for this LLC only.
                // The transport requires only that the caller own the
                // machine policy for the transition, which the CAP_SYS_ADMIN
                // check above establishes; the transition is synchronous and
                // rolls back the CPUs already touched on failure.
                unsafe { system::apply_to_mask(Policy::Protected, &mask) }.map_err(map_error)
            }
        }
        Policy::Disabled => {
            // SAFETY: CAP_SYS_ADMIN was checked above, and writing
            // `disabled` to an LLC file is defined (module docs,
            // filesystem spec §3) as the operator asserting single-tenant
            // operation for that LLC's CPUs, until a later `protected`
            // write restores it. The transition is synchronous and rolls
            // back the CPUs already touched on failure.
            unsafe { system::apply_to_mask(Policy::Disabled, &mask) }.map_err(map_error)
        }
    }
}

/// The physical cores of the online CPUs, for [`populate_cpu`].
pub(super) fn core_domains(
    locations: &[super::CpuLocation],
    online: fn() -> CpuMask,
) -> Vec<DomainGroup> {
    core_groups(online(), locations)
}

pub(super) fn populate(
    cpu_dir: &TcbArc<Kobject>,
    locations: &[super::CpuLocation],
    online: fn() -> CpuMask,
) {
    kobject_add_writable_attr(
        cpu_dir,
        "speculation_control",
        move || String::from(status(online(), speculation::state)),
        move |input| store(input, online),
    );
    // The mitigation domains are a populate-time snapshot; the expansion
    // rule is fixed by the system's SSBD form, so every domain file's
    // effective mask is computed once here.
    let core_level = ssbd_is_core_level();
    let online_mask = online();
    let cores = core_groups(online_mask, locations);
    let llcs = llc_groups(online_mask, |cpu| llc_id(CpuId(cpu as u32)));
    let nodes = node_groups(online_mask, super::sysfs_cpu_node);
    populate_domain(cpu_dir, "core", &cores, &cores, core_level);
    populate_domain(cpu_dir, "llc", &llcs, &cores, core_level);
    populate_domain(cpu_dir, "node", &nodes, &cores, core_level);
}

/// One `<prefix><N>/` domain directory with its policy file and `cpus`
/// membership list. The write's effective mask is the group mask expanded
/// to the mitigation domains (`expand_mask`), so a write never moves half
/// a core; for core groups the expansion is idempotent. A `disabled`
/// write asserts single-tenant operation for the domain's CPUs, with the
/// same meaning as the system-wide write scoped to those CPUs. Groups are
/// a populate-time snapshot; a CPU that appears later (hotplug) is covered
/// by the system-wide file only, until the next populate. Where the
/// grouping collapses to a single group covering every online CPU, its
/// file behaves exactly like the system-wide one.
fn populate_domain(
    cpu_dir: &TcbArc<Kobject>,
    prefix: &str,
    groups: &[DomainGroup],
    cores: &[DomainGroup],
    core_level: bool,
) {
    for group in groups {
        let dir = get_or_create_child(cpu_dir, &format!("{prefix}{}", group.index));
        let mask = group.mask;
        let effective = expand_mask(mask, cores, core_level);
        kobject_add_attr(&dir, "cpus", move || {
            cpu_list(&mask, smp::cpu_count().max(1) as usize)
        });
        kobject_add_writable_attr(
            &dir,
            "speculation_control",
            move || String::from(status(mask, speculation::state)),
            move |input| store_masked(input, effective),
        );
    }
}

/// Per-logical-CPU file, added by the per-CPU loop in
/// `populate_cpu_devices_with` (the loop owns the `cpu<N>` directories).
/// The read shows that CPU's own state. The write's effective mask is the
/// CPU expanded to its mitigation domain: the whole core on a system whose
/// SSBD form is the core-shared `LS_CFG` bit, exactly that CPU otherwise
/// (see `expand_mask`). `cores` is [`core_domains`], computed once for
/// every CPU's file rather than per CPU.
pub(super) fn populate_cpu(cpu_kobj: &TcbArc<Kobject>, cpu: u32, cores: &[DomainGroup]) {
    let bit = CpuMask::single(cpu as usize);
    let effective = expand_mask(bit, cores, ssbd_is_core_level());
    kobject_add_writable_attr(
        cpu_kobj,
        "speculation_control",
        move || String::from(status(bit, speculation::state)),
        move |input| store_masked(input, effective),
    );
}

fn report_mixed() -> narf_kernel_test::TestResult {
    use narf_kernel_test::TestResult;
    if status(CpuMask::from_u64(0b1010), |cpu| {
        if cpu == 3 {
            State::Disabled
        } else {
            State::Protected
        }
    }) != "mixed\n"
        || status(CpuMask::from_u64(0b0010), |_| State::Disabled) != "disabled\n"
        || status(CpuMask::from_u64(0), |_| State::Protected) != "unconfigured\n"
    {
        return TestResult::Fail("CPU policy report did not follow the online mask");
    }
    TestResult::Pass
}
narf_kernel_test::kernel_test_in!("filesystem/sysfs/speculation_control", report_mixed);

fn speculation_control_parse() -> narf_kernel_test::TestResult {
    use narf_kernel_test::TestResult;
    if parse_policy(b"protected") != Ok(Policy::Protected)
        || parse_policy(b"protected\n") != Ok(Policy::Protected)
        || parse_policy(b"disabled") != Ok(Policy::Disabled)
        || parse_policy(b"disabled\n") != Ok(Policy::Disabled)
    {
        return TestResult::Fail("valid policy writes did not parse");
    }
    for bad in [
        b"" as &[u8],
        b"\n",
        b"DISABLED",
        b"Disabled",
        b"disabled ",
        b"disabled \n",
        b"off",
        b"auto",
        b"protected\n\n",
    ] {
        if parse_policy(bad) != Err(FsError::InvalidData) {
            return TestResult::Fail("invalid policy write was not rejected");
        }
    }
    TestResult::Pass
}
narf_kernel_test::kernel_test_in!(
    "filesystem/sysfs/speculation_control",
    speculation_control_parse
);

/// Build a populated CPU device tree for the store tests, or say why the
/// environment cannot run them (no CAP_SYS_ADMIN, no supported controls, no
/// applied baseline, or a previously failed baseline).
fn test_cpu_dir() -> Result<TcbArc<Kobject>, narf_kernel_test::TestResult> {
    use super::flat_cpu_locations;
    test_cpu_dir_with(&flat_cpu_locations(smp::cpu_count().max(1)))
}

/// [`test_cpu_dir`] with caller-chosen locations, so a test can populate
/// an SMT fixture (two threads per core) instead of the flat one.
fn test_cpu_dir_with(
    locations: &[super::CpuLocation],
) -> Result<TcbArc<Kobject>, narf_kernel_test::TestResult> {
    use super::{populate_cpu_devices_with, Kobject};
    use narf_kernel_test::TestResult;
    if !crate::caller_capable(21) {
        return Err(TestResult::Skip(
            "speculation_control store needs CAP_SYS_ADMIN",
        ));
    }
    let root = Kobject::new_root("sys");
    let cpu_dir = populate_cpu_devices_with(&root, locations, smp::online_bitmap);
    match cpu_dir.attr_show("speculation_control").as_deref() {
        Some("unsupported\n") => Err(TestResult::Skip("CPU has no speculation controls")),
        Some("unconfigured\n") => Err(TestResult::Skip("CPUs have no applied baseline")),
        Some("failed\n") => Err(TestResult::Skip("baseline transition previously failed")),
        Some(_) => Ok(cpu_dir),
        None => Err(TestResult::Fail("speculation_control attribute missing")),
    }
}

/// Write `disabled` through the sysfs file and read it back, then restore
/// `protected`. Skips when the environment cannot perform the transition
/// (no supported controls, no applied baseline, topology not fully online,
/// or the test caller lacks CAP_SYS_ADMIN); the transport's own rollback
/// test covers failure behaviour. The baseline is restored on every path
/// after a successful disable.
fn speculation_control_disable_roundtrip() -> narf_kernel_test::TestResult {
    use narf_kernel_test::TestResult;
    let cpu_dir = match test_cpu_dir() {
        Ok(dir) => dir,
        Err(outcome) => return outcome,
    };
    let show = || cpu_dir.attr_show("speculation_control");
    // Invalid input is rejected before any transport call.
    if cpu_dir.attr_store("speculation_control", b"bogus\n") != Some(Err(FsError::InvalidData)) {
        return TestResult::Fail("invalid policy write was not rejected");
    }
    match cpu_dir.attr_store("speculation_control", b"disabled\n") {
        Some(Ok(())) => {}
        Some(Err(FsError::Unsupported)) => {
            return TestResult::Skip("CPU does not support the policy transition");
        }
        Some(Err(FsError::Busy)) => {
            return TestResult::Skip("topology not fully online or transition in flight");
        }
        Some(Err(_)) => return TestResult::Fail("disable write failed"),
        None => return TestResult::Fail("speculation_control attribute missing"),
    }
    let disabled = show();
    // Restore the baseline even if the read-back check fails.
    let restore = cpu_dir.attr_store("speculation_control", b"protected\n");
    if disabled.as_deref() != Some("disabled\n") {
        return TestResult::Fail("disabled write did not read back as disabled");
    }
    if restore != Some(Ok(())) {
        return TestResult::Fail("protected restore failed after disable");
    }
    if show().as_deref() != Some("protected\n") {
        return TestResult::Fail("protected restore did not read back as protected");
    }
    TestResult::Pass
}
narf_kernel_test::kernel_test_in!(
    "filesystem/sysfs/speculation_control",
    speculation_control_disable_roundtrip
);

/// Toggle `disabled`/`protected` five full times through the sysfs file,
/// reading each state back. There is no latch, counter, or one-way step in
/// the store path or the transport, so repeated toggling must keep working.
/// Skips when the environment cannot perform the transition, as the
/// roundtrip test does; the baseline is restored on every path after a
/// successful disable.
fn speculation_control_repeated_toggle() -> narf_kernel_test::TestResult {
    use narf_kernel_test::TestResult;
    let cpu_dir = match test_cpu_dir() {
        Ok(dir) => dir,
        Err(outcome) => return outcome,
    };
    let show = || cpu_dir.attr_show("speculation_control");
    for cycle in 0..5 {
        // The first disable decides whether the environment can transition
        // at all; later cycles must succeed.
        match cpu_dir.attr_store("speculation_control", b"disabled\n") {
            Some(Ok(())) => {}
            Some(Err(FsError::Unsupported)) if cycle == 0 => {
                return TestResult::Skip("CPU does not support the policy transition");
            }
            Some(Err(FsError::Busy)) if cycle == 0 => {
                return TestResult::Skip("topology not fully online or transition in flight");
            }
            Some(Err(_)) => {
                let _ = cpu_dir.attr_store("speculation_control", b"protected\n");
                return TestResult::Fail("disable write failed during repeated toggle");
            }
            None => return TestResult::Fail("speculation_control attribute missing"),
        }
        if show().as_deref() != Some("disabled\n") {
            let _ = cpu_dir.attr_store("speculation_control", b"protected\n");
            return TestResult::Fail("disabled write did not read back as disabled");
        }
        if cpu_dir.attr_store("speculation_control", b"protected\n") != Some(Ok(())) {
            return TestResult::Fail("protected restore failed during repeated toggle");
        }
        if show().as_deref() != Some("protected\n") {
            return TestResult::Fail("protected restore did not read back as protected");
        }
    }
    TestResult::Pass
}
narf_kernel_test::kernel_test_in!(
    "filesystem/sysfs/speculation_control",
    speculation_control_repeated_toggle
);

/// LLC grouping: CPUs sharing an identity share a group, in first-CPU
/// order; offline CPUs are not grouped; an unknown identity collapses the
/// machine to one group.
fn speculation_control_llc_groups() -> narf_kernel_test::TestResult {
    use narf_kernel_test::TestResult;
    let groups = llc_groups(CpuMask::from_u64(0b1111), |cpu| {
        Some([10u64, 10, 20, 20][cpu])
    });
    if groups.as_slice()
        != [
            DomainGroup {
                index: 0,
                mask: CpuMask::from_u64(0b0011),
            },
            DomainGroup {
                index: 1,
                mask: CpuMask::from_u64(0b1100),
            },
        ]
    {
        return TestResult::Fail("CPUs sharing an LLC were not grouped together");
    }
    let groups = llc_groups(CpuMask::from_u64(0b0101), |cpu| {
        Some([10u64, 10, 20, 20][cpu])
    });
    if groups.as_slice()
        != [
            DomainGroup {
                index: 0,
                mask: CpuMask::from_u64(0b0001),
            },
            DomainGroup {
                index: 1,
                mask: CpuMask::from_u64(0b0100),
            },
        ]
    {
        return TestResult::Fail("offline CPUs were grouped");
    }
    let groups = llc_groups(CpuMask::from_u64(0b1111), |cpu| {
        if cpu == 2 {
            None
        } else {
            Some(10u64)
        }
    });
    if groups.as_slice()
        != [DomainGroup {
            index: 0,
            mask: CpuMask::from_u64(0b1111),
        }]
    {
        return TestResult::Fail("unknown LLC identity did not collapse to one group");
    }
    if !llc_groups(CpuMask::from_u64(0), |_| Some(10u64)).is_empty() {
        return TestResult::Fail("empty online mask produced groups");
    }
    TestResult::Pass
}
narf_kernel_test::kernel_test_in!(
    "filesystem/sysfs/speculation_control",
    speculation_control_llc_groups
);

/// Core grouping: CPUs sharing a package and core number share a group,
/// in first-CPU order; offline CPUs are not grouped; a CPU past the end
/// of the locations collapses the machine to one group.
fn speculation_control_core_groups() -> narf_kernel_test::TestResult {
    use super::CpuLocation;
    use narf_kernel_test::TestResult;
    let locations = [
        CpuLocation {
            package: 0,
            core: 0,
            die: None,
        },
        CpuLocation {
            package: 0,
            core: 0,
            die: None,
        },
        CpuLocation {
            package: 0,
            core: 1,
            die: None,
        },
        CpuLocation {
            package: 1,
            core: 0,
            die: None,
        },
    ];
    let groups = core_groups(CpuMask::from_u64(0b1111), &locations);
    if groups.as_slice()
        != [
            DomainGroup {
                index: 0,
                mask: CpuMask::from_u64(0b0011),
            },
            DomainGroup {
                index: 1,
                mask: CpuMask::from_u64(0b0100),
            },
            DomainGroup {
                index: 2,
                mask: CpuMask::from_u64(0b1000),
            },
        ]
    {
        return TestResult::Fail("CPUs sharing a core were not grouped together");
    }
    let groups = core_groups(CpuMask::from_u64(0b0101), &locations);
    if groups.as_slice()
        != [
            DomainGroup {
                index: 0,
                mask: CpuMask::from_u64(0b0001),
            },
            DomainGroup {
                index: 1,
                mask: CpuMask::from_u64(0b0100),
            },
        ]
    {
        return TestResult::Fail("offline CPUs were grouped");
    }
    let groups = core_groups(CpuMask::from_u64(0b11111), &locations);
    if groups.as_slice()
        != [DomainGroup {
            index: 0,
            mask: CpuMask::from_u64(0b11111),
        }]
    {
        return TestResult::Fail("a CPU past the locations did not collapse to one group");
    }
    if !core_groups(CpuMask::from_u64(0), &locations).is_empty() {
        return TestResult::Fail("empty online mask produced groups");
    }
    TestResult::Pass
}
narf_kernel_test::kernel_test_in!(
    "filesystem/sysfs/speculation_control",
    speculation_control_core_groups
);

/// NUMA grouping: CPUs sharing a node share a group, in first-CPU order;
/// offline CPUs are not grouped; an unknown node collapses the machine to
/// one group.
fn speculation_control_node_groups() -> narf_kernel_test::TestResult {
    use narf_kernel_test::TestResult;
    let groups = node_groups(CpuMask::from_u64(0b1111), |cpu| {
        Some([0u32, 0, 1, 1][cpu as usize])
    });
    if groups.as_slice()
        != [
            DomainGroup {
                index: 0,
                mask: CpuMask::from_u64(0b0011),
            },
            DomainGroup {
                index: 1,
                mask: CpuMask::from_u64(0b1100),
            },
        ]
    {
        return TestResult::Fail("CPUs sharing a node were not grouped together");
    }
    let groups = node_groups(CpuMask::from_u64(0b0101), |cpu| {
        Some([0u32, 0, 1, 1][cpu as usize])
    });
    if groups.as_slice()
        != [
            DomainGroup {
                index: 0,
                mask: CpuMask::from_u64(0b0001),
            },
            DomainGroup {
                index: 1,
                mask: CpuMask::from_u64(0b0100),
            },
        ]
    {
        return TestResult::Fail("offline CPUs were grouped");
    }
    let groups = node_groups(CpuMask::from_u64(0b1111), |cpu| {
        if cpu == 2 {
            None
        } else {
            Some(0)
        }
    });
    if groups.as_slice()
        != [DomainGroup {
            index: 0,
            mask: CpuMask::from_u64(0b1111),
        }]
    {
        return TestResult::Fail("unknown node did not collapse to one group");
    }
    if !node_groups(CpuMask::from_u64(0), |_| Some(0u32)).is_empty() {
        return TestResult::Fail("empty online mask produced groups");
    }
    TestResult::Pass
}
narf_kernel_test::kernel_test_in!(
    "filesystem/sysfs/speculation_control",
    speculation_control_node_groups
);

/// Mask expansion: on a per-CPU system the mask is unchanged; on a
/// core-shared `LS_CFG` system any mask rounds up to whole cores; the
/// empty mask stays empty.
fn speculation_control_expand_mask() -> narf_kernel_test::TestResult {
    use narf_kernel_test::TestResult;
    let cores = [
        DomainGroup {
            index: 0,
            mask: CpuMask::from_u64(0b0011),
        },
        DomainGroup {
            index: 1,
            mask: CpuMask::from_u64(0b1100),
        },
    ];
    if expand_mask(CpuMask::from_u64(0b0001), &cores, false) != CpuMask::from_u64(0b0001)
        || expand_mask(CpuMask::from_u64(0b0101), &cores, false) != CpuMask::from_u64(0b0101)
    {
        return TestResult::Fail("mask expanded on a per-CPU system");
    }
    if expand_mask(CpuMask::from_u64(0b0001), &cores, true) != CpuMask::from_u64(0b0011)
        || expand_mask(CpuMask::from_u64(0b0100), &cores, true) != CpuMask::from_u64(0b1100)
        || expand_mask(CpuMask::from_u64(0b0101), &cores, true) != CpuMask::from_u64(0b1111)
        || expand_mask(CpuMask::from_u64(0b0011), &cores, true) != CpuMask::from_u64(0b0011)
    {
        return TestResult::Fail("mask did not round up to whole cores");
    }
    if expand_mask(CpuMask::from_u64(0), &cores, true) != CpuMask::from_u64(0) {
        return TestResult::Fail("empty mask expanded");
    }
    TestResult::Pass
}
narf_kernel_test::kernel_test_in!(
    "filesystem/sysfs/speculation_control",
    speculation_control_expand_mask
);

/// The per-LLC file exists and drives the same transition as the
/// system-wide file. Where LLC identities are unknown (no cache-topology
/// leaf, e.g. QEMU TCG) the grouping collapses to a single `llc0` covering
/// every online CPU, so its write moves the whole machine and the
/// system-wide file reads `disabled`; where LLCs are known, only `llc0`
/// moves and the system-wide file reads `mixed`. Either outcome is
/// consistent with `llc0` disabled.
fn speculation_control_llc0_mirrors_system() -> narf_kernel_test::TestResult {
    use narf_kernel_test::TestResult;
    let cpu_dir = match test_cpu_dir() {
        Ok(dir) => dir,
        Err(outcome) => return outcome,
    };
    let Some(llc0) = cpu_dir.get_child("llc0") else {
        return TestResult::Fail("llc0 directory missing");
    };
    let show_llc0 = || llc0.attr_show("speculation_control");
    if show_llc0().as_deref() != Some("protected\n")
        && (llc0.attr_store("speculation_control", b"protected\n") != Some(Ok(()))
            || show_llc0().as_deref() != Some("protected\n"))
    {
        return TestResult::Fail("llc0 did not start protected");
    }
    let Some(cpus) = llc0.attr_show("cpus") else {
        return TestResult::Fail("llc0 cpus file missing");
    };
    if cpus.trim().is_empty() {
        return TestResult::Fail("llc0 cpus file is empty");
    }
    match llc0.attr_store("speculation_control", b"disabled\n") {
        Some(Ok(())) => {}
        Some(Err(FsError::Unsupported)) => {
            return TestResult::Skip("CPU does not support the policy transition");
        }
        Some(Err(FsError::Busy)) => {
            return TestResult::Skip("topology not fully online or transition in flight");
        }
        Some(Err(_)) => return TestResult::Fail("llc0 disable write failed"),
        None => return TestResult::Fail("llc0 speculation_control attribute missing"),
    }
    if show_llc0().as_deref() != Some("disabled\n") {
        let _ = llc0.attr_store("speculation_control", b"protected\n");
        return TestResult::Fail("llc0 disable did not read back as disabled");
    }
    match cpu_dir.attr_show("speculation_control").as_deref() {
        Some("disabled\n") | Some("mixed\n") => {}
        _ => {
            let _ = llc0.attr_store("speculation_control", b"protected\n");
            return TestResult::Fail("system-wide file disagreed with llc0 disable");
        }
    }
    if llc0.attr_store("speculation_control", b"protected\n") != Some(Ok(())) {
        return TestResult::Fail("llc0 protected restore failed");
    }
    if show_llc0().as_deref() != Some("protected\n")
        || cpu_dir.attr_show("speculation_control").as_deref() != Some("protected\n")
    {
        return TestResult::Fail("llc0 restore did not read back as protected");
    }
    TestResult::Pass
}
narf_kernel_test::kernel_test_in!(
    "filesystem/sysfs/speculation_control",
    speculation_control_llc0_mirrors_system
);

/// SMT locations for the domain store tests: APIC ids pair into cores
/// (0, 1) -> core 0, (2, 3) -> core 1, ... with smt shift 1 and package
/// shift 5. Needs at least four online CPUs to have two cores to compare.
#[cfg(target_arch = "x86_64")]
fn smt_test_locations() -> Option<Vec<super::CpuLocation>> {
    let n = smp::cpu_count().max(1);
    if n < 4 || !CpuMask::from_u64(0b1111).is_subset_of(&smp::online_bitmap()) {
        return None;
    }
    Some(
        (0..n)
            .map(|apic| super::CpuLocation::from_apic(apic, 1, 1, 5, None))
            .collect(),
    )
}

/// A core-level mitigation toggled at core granularity: writing `disabled`
/// to `core0` moves both SMT siblings together and leaves the other core
/// protected; the system-wide file reads `mixed` and the node file agrees.
/// Skips when the environment cannot perform the transition, as the
/// roundtrip test does; the baseline is restored on every path after a
/// successful disable.
#[cfg(target_arch = "x86_64")]
fn speculation_control_core_toggle_moves_siblings() -> narf_kernel_test::TestResult {
    use narf_kernel_test::TestResult;
    let Some(locations) = smt_test_locations() else {
        return TestResult::Skip("core toggle test needs at least 4 online CPUs");
    };
    let cpu_dir = match test_cpu_dir_with(&locations) {
        Ok(dir) => dir,
        Err(outcome) => return outcome,
    };
    let Some(core0) = cpu_dir.get_child("core0") else {
        return TestResult::Fail("core0 directory missing");
    };
    let Some(core1) = cpu_dir.get_child("core1") else {
        return TestResult::Fail("core1 directory missing");
    };
    let show_core0 = || core0.attr_show("speculation_control");
    let show_core1 = || core1.attr_show("speculation_control");
    // Both cores start protected; restore first if a previous test left a
    // disable behind (the per-CPU state is global across tests).
    if show_core0().as_deref() != Some("protected\n")
        && (core0.attr_store("speculation_control", b"protected\n") != Some(Ok(()))
            || show_core0().as_deref() != Some("protected\n"))
    {
        return TestResult::Fail("core0 did not start protected");
    }
    if show_core1().as_deref() != Some("protected\n")
        && (core1.attr_store("speculation_control", b"protected\n") != Some(Ok(()))
            || show_core1().as_deref() != Some("protected\n"))
    {
        return TestResult::Fail("core1 did not start protected");
    }
    match core0.attr_store("speculation_control", b"disabled\n") {
        Some(Ok(())) => {}
        Some(Err(FsError::Unsupported)) => {
            return TestResult::Skip("CPU does not support the policy transition");
        }
        Some(Err(FsError::Busy)) => {
            return TestResult::Skip("topology not fully online or transition in flight");
        }
        Some(Err(_)) => return TestResult::Fail("core0 disable write failed"),
        None => return TestResult::Fail("core0 speculation_control attribute missing"),
    }
    // Restore the baseline even if a read-back check fails.
    let restore = || {
        let _ = core0.attr_store("speculation_control", b"protected\n");
    };
    if speculation::state(0) != State::Disabled || speculation::state(1) != State::Disabled {
        restore();
        return TestResult::Fail("core0 disable did not move both SMT siblings");
    }
    if speculation::state(2) != State::Protected || speculation::state(3) != State::Protected {
        restore();
        return TestResult::Fail("core0 disable moved the other core");
    }
    if show_core1().as_deref() != Some("protected\n") {
        restore();
        return TestResult::Fail("core1 file disagreed with core0 disable");
    }
    if cpu_dir.attr_show("speculation_control").as_deref() != Some("mixed\n") {
        restore();
        return TestResult::Fail("system-wide file did not read mixed after core0 disable");
    }
    // On this fixture every CPU is in node0 (no SRAT in the test
    // environment), so the node file reads mixed too.
    match cpu_dir.get_child("node0") {
        Some(node0) => {
            if node0.attr_show("speculation_control").as_deref() != Some("mixed\n") {
                restore();
                return TestResult::Fail("node0 file disagreed with core0 disable");
            }
        }
        None => {
            restore();
            return TestResult::Fail("node0 directory missing");
        }
    }
    if core0.attr_store("speculation_control", b"protected\n") != Some(Ok(())) {
        return TestResult::Fail("core0 protected restore failed");
    }
    if show_core0().as_deref() != Some("protected\n")
        || show_core1().as_deref() != Some("protected\n")
        || cpu_dir.attr_show("speculation_control").as_deref() != Some("protected\n")
    {
        return TestResult::Fail("core0 restore did not read back as protected");
    }
    TestResult::Pass
}
#[cfg(target_arch = "x86_64")]
narf_kernel_test::kernel_test_in!(
    "filesystem/sysfs/speculation_control",
    speculation_control_core_toggle_moves_siblings
);

/// The per-CPU file follows the mitigation's topology: on a system whose
/// SSBD form is the core-shared `LS_CFG` bit, writing `disabled` to `cpu0`
/// moves its SMT sibling too; on `SPEC_CTRL` systems it moves exactly that
/// CPU. Either way the rest of the machine keeps its policy. Skips when
/// the environment cannot perform the transition; the baseline is restored
/// on every path after a successful disable.
#[cfg(target_arch = "x86_64")]
fn speculation_control_cpu_file_follows_mitigation_topology() -> narf_kernel_test::TestResult {
    use narf_kernel_test::TestResult;
    let Some(locations) = smt_test_locations() else {
        return TestResult::Skip("per-CPU file test needs at least 4 online CPUs");
    };
    let cpu_dir = match test_cpu_dir_with(&locations) {
        Ok(dir) => dir,
        Err(outcome) => return outcome,
    };
    let Some(cpu0) = cpu_dir.get_child("cpu0") else {
        return TestResult::Fail("cpu0 directory missing");
    };
    let show_cpu0 = || cpu0.attr_show("speculation_control");
    if show_cpu0().as_deref() != Some("protected\n")
        && (cpu0.attr_store("speculation_control", b"protected\n") != Some(Ok(()))
            || show_cpu0().as_deref() != Some("protected\n"))
    {
        return TestResult::Fail("cpu0 did not start protected");
    }
    match cpu0.attr_store("speculation_control", b"disabled\n") {
        Some(Ok(())) => {}
        Some(Err(FsError::Unsupported)) => {
            return TestResult::Skip("CPU does not support the policy transition");
        }
        Some(Err(FsError::Busy)) => {
            return TestResult::Skip("topology not fully online or transition in flight");
        }
        Some(Err(_)) => return TestResult::Fail("cpu0 disable write failed"),
        None => return TestResult::Fail("cpu0 speculation_control attribute missing"),
    }
    // Restore via the system-wide file even if a check fails.
    let restore = || {
        let _ = cpu_dir.attr_store("speculation_control", b"protected\n");
    };
    if speculation::state(0) != State::Disabled {
        restore();
        return TestResult::Fail("cpu0 disable did not move cpu0");
    }
    // The sibling moves exactly when the baseline contains a core-level
    // mitigation (core-shared `LS_CFG` SSBD); on `SPEC_CTRL` systems it
    // stays protected.
    let sibling_expected = if ssbd_is_core_level() {
        State::Disabled
    } else {
        State::Protected
    };
    if speculation::state(1) != sibling_expected {
        restore();
        return TestResult::Fail(
            "cpu0 disable moved its sibling against the mitigation's topology",
        );
    }
    if speculation::state(2) != State::Protected || speculation::state(3) != State::Protected {
        restore();
        return TestResult::Fail("cpu0 disable moved the other core");
    }
    restore();
    if cpu_dir.attr_show("speculation_control").as_deref() != Some("protected\n") {
        return TestResult::Fail("system-wide restore did not read back as protected");
    }
    TestResult::Pass
}
#[cfg(target_arch = "x86_64")]
narf_kernel_test::kernel_test_in!(
    "filesystem/sysfs/speculation_control",
    speculation_control_cpu_file_follows_mitigation_topology
);
