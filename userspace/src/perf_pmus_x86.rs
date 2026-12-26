// SPDX-License-Identifier: GPL-2.0-only
// SPDX-FileCopyrightText: NARF contributors
// Linux sources for portions of this file:
// - arch/x86/events/amd/ibs.c (GPL-2.0-only)
// - arch/x86/events/amd/uncore.c (GPL-2.0-only)
// - arch/x86/events/intel/cstate.c (GPL-2.0)
// - arch/x86/events/msr.c (GPL-2.0)
// - arch/x86/events/rapl.c (GPL-2.0-only)
// - kernel/events/core.c (GPL-2.0)
//   Derived work from Linux v7.3
// Modified for NARF, 2026-12-24. The PMUs' names, attributes and event_init
// functions are adapted from the drivers, the checks for every PMU alike from
// the perf core.

//! The PMUs of an x86 machine besides those of its CPUs' cores: which there
//! are, what user space sees of them, and what `perf_event_open` makes of their
//! events. The registers are [`narf_arch::x86_64::pmu_extra`]'s.

use alloc::format;
use alloc::string::String;
use alloc::vec;

use narf_arch::x86_64::pmu_extra::{self, FreeEvents, MsrEvent};
use narf_arch::x86_64::pmu_ibs::{self, IbsModel, IbsRequest, IbsUnit};
use narf_arch::x86_64::pmu_uncore::{self, Uncore, UncorePmu};
use narf_lib::perf_pmu::{self, Pmu, PmuAttr, PmuCaps, PmuContext, PmuDescription};
use narf_linux_perf_uapi::{
    PERF_ATTR_FLAG_EXCLUDE_GUEST, PERF_ATTR_FLAG_EXCLUDE_HV, PERF_COUNT_HW_CPU_CYCLES,
};

use super::super::*;
use scope::Scope;
pub(crate) use update::stop as stop_updates;

#[path = "perf_pmu_scope.rs"]
mod scope;
#[path = "perf_pmu_update.rs"]
mod update;

/// The `event_init` of a registered PMU.
#[derive(Clone, Copy, Debug)]
enum Driver {
    Ibs(IbsUnit, IbsModel),
    Msr,
    /// `power`, `power_core`, `cstate_*`: registers that count by themselves and
    /// that the CPUs of a scope share.
    Shared(FreeEvents, Scope),
    Uncore(UncoreDriver),
}

/// One PMU of `amd/uncore.c` (`struct amd_uncore_pmu`).
#[derive(Clone, Copy, Debug)]
struct UncoreDriver {
    uncore: Uncore,
    pmu: UncorePmu,
    /// Which CPUs reach the same counters.
    scope: Scope,
    /// The PMU is only the one that this CPU reaches.
    only: Option<usize>,
}

static DRIVERS: IrqSafeSpinLock<Vec<(Arc<Pmu>, Driver)>> = IrqSafeSpinLock::new(Vec::new());

/// `event->pmu` and `event->hw` of an event of a registered PMU.
#[derive(Clone, Copy, Debug)]
pub(crate) struct ExtraEvent {
    /// `pmu->type`.
    pub(crate) type_id: u32,
    pub(crate) context: PmuContext,
    /// `event->cpu`, which the PMU may have changed.
    pub(crate) cpu: i32,
    /// `hwc->sample_period`, 0 for an event that only counts.
    pub(crate) period: u64,
    pub(crate) hw: pmu_extra::ExtraEvent,
}

/// What `event_init` finds.
struct Resolved {
    hw: pmu_extra::ExtraEvent,
    cpu: i32,
    period: u64,
}

/// `perf_pmu_register`, and the driver that answers for the PMU.
fn register(driver: Driver, description: PmuDescription) {
    let pmu = perf_pmu::register(description);
    narf_filesystem::publish_perf_pmu(&pmu);
    let mut drivers = DRIVERS.lock();
    if drivers
        .iter()
        .all(|(known, _)| known.type_id() != pmu.type_id())
    {
        drivers.push((pmu, driver));
    }
}

/// The drivers' `device_initcall`s, in the order of
/// `arch/x86/events/Makefile`.
pub(super) fn register_pmus() {
    register_rapl();
    register_ibs();
    register_uncore();
    register_msr();
    register_cstate();
}

/// The `cpumask` attribute of a PMU that the CPUs of a `scope` share.
fn cpumask_of(scope: Scope) -> Option<perf_pmu::CpuMaskFn> {
    Some(Box::new(move || scope.cpumask()))
}

/// `rapl_pmu_init`.
fn register_rapl() {
    /// "we compute in 0.23 nJ increments regardless of MSR"
    const SCALE: &str = "2.3283064365386962890625e-10";
    let Some(rapl) = narf_arch::x86_64::pmu_rapl::init() else {
        return;
    };
    update::at_least_every(rapl.update_interval_ms * 1_000_000);
    let caps = PmuCaps {
        no_interrupt: false,
        no_exclude: true,
    };
    let mut attrs = vec![PmuAttr::format("event", "config:0-7")];
    for (number, files) in [
        (
            1,
            [
                PmuAttr::event("energy-cores", "event=0x01"),
                PmuAttr::event("energy-cores.unit", "Joules"),
                PmuAttr::event("energy-cores.scale", SCALE),
            ],
        ),
        (
            2,
            [
                PmuAttr::event("energy-pkg", "event=0x02"),
                PmuAttr::event("energy-pkg.unit", "Joules"),
                PmuAttr::event("energy-pkg.scale", SCALE),
            ],
        ),
        (
            3,
            [
                PmuAttr::event("energy-ram", "event=0x03"),
                PmuAttr::event("energy-ram.unit", "Joules"),
                PmuAttr::event("energy-ram.scale", SCALE),
            ],
        ),
        (
            4,
            [
                PmuAttr::event("energy-gpu", "event=0x04"),
                PmuAttr::event("energy-gpu.unit", "Joules"),
                PmuAttr::event("energy-gpu.scale", SCALE),
            ],
        ),
        (
            5,
            [
                PmuAttr::event("energy-psys", "event=0x05"),
                PmuAttr::event("energy-psys.unit", "Joules"),
                PmuAttr::event("energy-psys.scale", SCALE),
            ],
        ),
    ] {
        if rapl.package.get(number).is_some() {
            attrs.extend(files);
        }
    }
    let package_scope = if rapl.whole_package {
        Scope::Package
    } else {
        Scope::Die
    };
    register(
        Driver::Shared(rapl.package, package_scope),
        PmuDescription {
            name: String::from("power"),
            context: PmuContext::Uncore,
            caps,
            attrs,
            groups: &["format", "events"],
            cpumask: cpumask_of(package_scope),
        },
    );
    let Some(core) = rapl.core else {
        return;
    };
    let mut attrs = vec![PmuAttr::format("event", "config:0-7")];
    if !core.is_empty() {
        attrs.extend([
            PmuAttr::event("energy-core", "event=0x01"),
            PmuAttr::event("energy-core.unit", "Joules"),
            PmuAttr::event("energy-core.scale", SCALE),
        ]);
    }
    register(
        Driver::Shared(core, Scope::Core),
        PmuDescription {
            name: String::from("power_core"),
            context: PmuContext::Uncore,
            caps,
            attrs,
            groups: &["format", "events"],
            cpumask: cpumask_of(Scope::Core),
        },
    );
}

/// `perf_event_ibs_init`.
fn register_ibs() {
    let Some(model) = pmu_ibs::init() else {
        return;
    };
    let zen4 = model.caps & pmu_ibs::IBS_CAPS_ZEN4 != 0;
    let mut fetch = vec![
        PmuAttr::format("rand_en", "config:57"),
        PmuAttr::format("swfilt", "config2:0"),
    ];
    let mut op = vec![PmuAttr::format("swfilt", "config2:0")];
    if zen4 {
        fetch.extend([
            PmuAttr::format("l3missonly", "config:59"),
            PmuAttr::cap("zen4_ibs_extensions", "1"),
        ]);
        op.extend([
            PmuAttr::format("l3missonly", "config:16"),
            PmuAttr::cap("zen4_ibs_extensions", "1"),
        ]);
    }
    if model.caps & pmu_ibs::IBS_CAPS_FETCHLAT != 0 {
        fetch.extend([
            PmuAttr::cap("fetchlat", "1"),
            PmuAttr::format("fetchlat", "config1:0-10"),
        ]);
    }
    if model.caps & pmu_ibs::IBS_CAPS_OPCNT != 0 {
        op.push(PmuAttr::format("cnt_ctl", "config:19"));
    }
    if model.caps & pmu_ibs::IBS_CAPS_OPLDLAT != 0 {
        op.extend([
            PmuAttr::cap("ldlat", "1"),
            PmuAttr::format("ldlat", "config1:0-11"),
        ]);
    }
    if model.caps & pmu_ibs::IBS_CAPS_OPDTLBPGSIZE != 0 {
        op.push(PmuAttr::cap("dtlb_pgsize", "1"));
    }
    if model.caps & pmu_ibs::IBS_CAPS_STRMST_RMTSOCKET != 0 {
        op.extend([
            PmuAttr::cap("strmst", "1"),
            PmuAttr::format("strmst", "config1:12"),
            PmuAttr::cap("rmtsocket", "1"),
        ]);
    }
    for (name, unit, attrs) in [
        ("ibs_fetch", IbsUnit::Fetch, fetch),
        ("ibs_op", IbsUnit::Op, op),
    ] {
        register(
            Driver::Ibs(unit, model),
            PmuDescription {
                name: String::from(name),
                context: PmuContext::Hardware,
                caps: PmuCaps::default(),
                attrs,
                groups: &["format", "caps"],
                cpumask: None,
            },
        );
    }
}

/// `forward_event_to_ibs`, and `x86_pmu_hw_config` where there is nothing to
/// forward to: what becomes of `precise_ip` of a core PMU's event. Cycles and
/// micro-ops, by whichever of their names, are events of `ibs_op`; anything else
/// is `ENOENT`, and on a CPU without IBS `EOPNOTSUPP`, as NARF has no PEBS.
pub(crate) fn forward_precise(attr: &mut PerfEventAttr) -> Result<(), i64> {
    let precise = (attr.flags & PERF_ATTR_FLAG_PRECISE_IP_MASK) >> 15;
    let topology = narf_arch::x86_64::pmu_hybrid::topology();
    if precise == 0 || topology.route(attr.type_, 0).is_none() {
        return Ok(());
    }
    if narf_arch::x86_64::pmu::detect().is_none() {
        // That there is no core PMU is what the open answers.
        return Ok(());
    }
    let op = (DRIVERS.lock().iter())
        .find(|(_, driver)| matches!(driver, Driver::Ibs(IbsUnit::Op, _)))
        .map(|(pmu, _)| pmu.type_id());
    let Some(op) = op.filter(|_| precise <= 2) else {
        return Err(EOPNOTSUPP);
    };
    attr.config = precise_config(attr.type_, attr.config).ok_or(ENOENT)?;
    attr.type_ = op;
    Ok(())
}

/// `core_pmu_ibs_config`: the config of `ibs_op` for a core PMU's event.
fn precise_config(type_: u32, config: u64) -> Option<u64> {
    match (type_, config) {
        (PERF_TYPE_HARDWARE, PERF_COUNT_HW_CPU_CYCLES) | (PERF_TYPE_RAW, 0x0076) => Some(0),
        (PERF_TYPE_RAW, 0x00c1) => Some(pmu_ibs::IBS_OP_CNT_CTL),
        _ => None,
    }
}

/// `amd_uncore_init` and the units' `init`.
fn register_uncore() {
    let Some(uncore) = pmu_uncore::init() else {
        return;
    };
    let zen = uncore.family >= 0x17;
    let register_unit = |name: String, driver: UncoreDriver, attrs: Vec<PmuAttr>| {
        let UncoreDriver { scope, only, .. } = driver;
        register(
            Driver::Uncore(driver),
            PmuDescription {
                name,
                context: PmuContext::Uncore,
                caps: PmuCaps {
                    no_interrupt: true,
                    no_exclude: true,
                },
                attrs,
                groups: &["format"],
                cpumask: Some(Box::new(move || match only {
                    None => scope.cpumask(),
                    Some(first) => (scope.cpumask().iter())
                        .filter(|&cpu| scope.shared(first, cpu))
                        .fold(CpuMask::EMPTY, CpuMask::with),
                })),
            },
        );
    };
    let whole = |pmu, scope| UncoreDriver {
        uncore,
        pmu,
        scope,
        only: None,
    };
    if let Some(pmu) = uncore.fabric() {
        let (event, umask) = if uncore.version2 {
            ("config:0-7,32-37", "config:8-15,24-27")
        } else if zen {
            ("config:0-7,32-35,59-60", "config:8-15")
        } else {
            ("config:0-7,32-35", "config:8-15")
        };
        register_unit(
            String::from(if zen { "amd_df" } else { "amd_nb" }),
            whole(pmu, Scope::AmdNode),
            vec![
                PmuAttr::format("event", event),
                PmuAttr::format("umask", umask),
            ],
        );
    }
    if let Some(pmu) = uncore.last_cache() {
        register_unit(
            String::from(if zen { "amd_l3" } else { "amd_l2" }),
            whole(pmu, Scope::LastCache),
            last_cache_formats(uncore.family),
        );
    }
    let nodes = Scope::AmdNode.instances();
    let controllers =
        nodes.flat_map(|node| uncore.memory_controllers().map(move |pmu| (node, pmu)));
    for (index, (node, pmu)) in controllers.enumerate() {
        register_unit(
            format!("amd_umc_{index}"),
            UncoreDriver {
                only: Some(node),
                ..whole(pmu, Scope::AmdNode)
            },
            vec![
                PmuAttr::format("event", "config:0-7"),
                PmuAttr::format("rdwrmask", "config:8-9"),
            ],
        );
    }
}

/// `amd_uncore_l3_format_group` and what `amd_uncore_l3_ctx_init` and the
/// family's group make of it.
fn last_cache_formats(family: u8) -> Vec<PmuAttr> {
    let mut formats = vec![PmuAttr::format("umask", "config:8-15")];
    match family {
        0..=0x16 => formats.push(PmuAttr::format("event", "config:0-7,32-35")),
        0x17 | 0x18 => formats.extend([
            PmuAttr::format("event", "config:0-7"),
            PmuAttr::format("threadmask", "config:56-63"),
            PmuAttr::format("slicemask", "config:48-51"),
        ]),
        _ => formats.extend([
            PmuAttr::format("event", "config:0-7"),
            PmuAttr::format("threadmask", "config:56-57"),
            PmuAttr::format("coreid", "config:42-44"),
            PmuAttr::format("enallslices", "config:46"),
            PmuAttr::format("enallcores", "config:47"),
            PmuAttr::format("sliceid", "config:48-50"),
        ]),
    }
    formats
}

/// `msr_init`.
fn register_msr() {
    let mut attrs = vec![
        PmuAttr::format("event", "config:0-63"),
        PmuAttr::event("tsc", "event=0x00"),
    ];
    for (event, attr) in [
        (MsrEvent::Aperf, PmuAttr::event("aperf", "event=0x01")),
        (MsrEvent::Mperf, PmuAttr::event("mperf", "event=0x02")),
        (MsrEvent::Pperf, PmuAttr::event("pperf", "event=0x03")),
        (MsrEvent::Smi, PmuAttr::event("smi", "event=0x04")),
        (MsrEvent::Ptsc, PmuAttr::event("ptsc", "event=0x05")),
        (MsrEvent::Irperf, PmuAttr::event("irperf", "event=0x06")),
    ] {
        if event.present() {
            attrs.push(attr);
        }
    }
    if MsrEvent::ThermalMargin.present() {
        attrs.extend([
            PmuAttr::event("cpu_thermal_margin", "event=0x07"),
            PmuAttr::event("cpu_thermal_margin.snapshot", "1"),
            PmuAttr::event("cpu_thermal_margin.unit", "C"),
        ]);
    }
    register(
        Driver::Msr,
        PmuDescription {
            name: String::from("msr"),
            context: PmuContext::Software,
            caps: PmuCaps {
                no_interrupt: true,
                no_exclude: true,
            },
            attrs,
            groups: &["events", "format"],
            cpumask: None,
        },
    );
}

/// `cstate_init`.
fn register_cstate() {
    let Some(cstates) = narf_arch::x86_64::pmu_cstate::init() else {
        return;
    };
    let core = [
        PmuAttr::event("c1-residency", "event=0x00"),
        PmuAttr::event("c3-residency", "event=0x01"),
        PmuAttr::event("c6-residency", "event=0x02"),
        PmuAttr::event("c7-residency", "event=0x03"),
    ];
    let package = [
        PmuAttr::event("c2-residency", "event=0x00"),
        PmuAttr::event("c3-residency", "event=0x01"),
        PmuAttr::event("c6-residency", "event=0x02"),
        PmuAttr::event("c7-residency", "event=0x03"),
        PmuAttr::event("c8-residency", "event=0x04"),
        PmuAttr::event("c9-residency", "event=0x05"),
        PmuAttr::event("c10-residency", "event=0x06"),
    ];
    let module = [PmuAttr::event("c6-residency", "event=0x00")];
    // "CLX-AP is multi-die and the cstate is die-scope"
    let (package_name, package_scope) = if scope::several_dies() {
        ("cstate_die", Scope::Die)
    } else {
        ("cstate_pkg", Scope::Package)
    };
    for (name, scope, events, files) in [
        ("cstate_core", Scope::Core, cstates.core, &core[..]),
        (package_name, package_scope, cstates.package, &package[..]),
        ("cstate_module", Scope::Cluster, cstates.module, &module[..]),
    ] {
        if events.is_empty() {
            continue;
        }
        let mut attrs = vec![PmuAttr::format("event", "config:0-63")];
        attrs.extend(
            (0u64..)
                .zip(files)
                .filter(|&(event, _)| events.get(event).is_some())
                .map(|(_, file)| file.clone()),
        );
        register(
            Driver::Shared(events, scope),
            PmuDescription {
                name: String::from(name),
                context: PmuContext::Uncore,
                caps: PmuCaps {
                    no_interrupt: true,
                    no_exclude: true,
                },
                attrs,
                groups: &["events", "format"],
                cpumask: cpumask_of(scope),
            },
        );
    }
}

/// `perf_event_clear_cpumask`, `amd_uncore_ctx_move`: another CPU that has the
/// counters of the PMU `type_id` which `cpu` has, for when that one goes down.
/// `None` for a PMU of each CPU for itself. Linux moves the events of the CPU
/// that counts for the others; here an event may be on another one of them, and
/// moves as well.
pub(crate) fn another_cpu_of(type_id: u32, cpu: usize) -> Option<usize> {
    let driver = (DRIVERS.lock().iter())
        .find(|(pmu, _)| pmu.type_id() == type_id)
        .map(|&(_, driver)| driver)?;
    let scope = match driver {
        Driver::Shared(_, scope) => scope,
        Driver::Uncore(driver) => driver.scope,
        Driver::Ibs(..) | Driver::Msr => return None,
    };
    (0..narf_lib::smp::cpu_id_bound()).find(|&other| {
        other != cpu
            && narf_lib::smp::is_online(other as u32)
            && !hotplug::is_down(other)
            && scope.shared(cpu, other)
    })
}

/// `event_has_any_exclude_flag`.
const ANY_EXCLUDE: u64 = PERF_ATTR_FLAG_EXCLUDE_USER
    | PERF_ATTR_FLAG_EXCLUDE_KERNEL
    | PERF_ATTR_FLAG_EXCLUDE_HV
    | PERF_ATTR_FLAG_EXCLUDE_IDLE
    | PERF_ATTR_FLAG_EXCLUDE_HOST
    | PERF_ATTR_FLAG_EXCLUDE_GUEST;

/// `perf_try_init_event` and what `perf_event_alloc` and the open check once
/// the PMU is known, for an event of a registered PMU: `None` if the type is
/// not one of theirs. `cpu` is the event's, `cpu_context` whether it is for all
/// that the CPU does and not for a task or a cgroup, and `leader` that of the
/// group it joins.
pub(in crate::perf_event) fn init_event(
    attr: &PerfEventAttr,
    cpu: i32,
    cpu_context: bool,
    leader: Option<&PerfEventFile>,
) -> Option<Result<ExtraEvent, i64>> {
    let (pmu, driver) = (DRIVERS.lock().iter())
        .find(|(pmu, _)| pmu.type_id() == attr.type_)
        .cloned()?;
    let resolved = event_init(driver, pmu.type_id(), attr, cpu, leader);
    Some(resolved.and_then(|resolved| {
        check_pmu(pmu.context(), pmu.caps(), attr, cpu_context)?;
        Ok(ExtraEvent {
            type_id: pmu.type_id(),
            context: pmu.context(),
            cpu: resolved.cpu,
            period: resolved.period,
            hw: resolved.hw,
        })
    }))
}

/// `pmu->event_init` of the PMU `type_id`.
fn event_init(
    driver: Driver,
    type_id: u32,
    attr: &PerfEventAttr,
    cpu: i32,
    leader: Option<&PerfEventFile>,
) -> Result<Resolved, i64> {
    let (hw, period) = match driver {
        Driver::Ibs(unit, model) => {
            // validate_group: "Grouping of IBS events is not possible since IBS
            // can have only one event active at any point in time."
            let alone = leader.is_none_or(|leader| !group_has_pmu(leader, type_id));
            let unprivileged = attr_rules::allow(attr_rules::Guarded::Kernel).is_err();
            let (event, period) = ibs_event_init(unit, model, attr, alone, unprivileged)?;
            (pmu_extra::ExtraEvent::Ibs(event), period)
        }
        Driver::Msr => (
            pmu_extra::ExtraEvent::Free(msr_event_init(attr)?.counter()),
            0,
        ),
        Driver::Shared(events, _) => (
            pmu_extra::ExtraEvent::Free(shared_event_init(&events, attr, cpu)?),
            0,
        ),
        Driver::Uncore(driver) => {
            let (event, cpu) = uncore_event_init(&driver, attr, cpu, || {
                leader.is_none_or(|leader| {
                    group_counters(leader, type_id) < usize::from(driver.pmu.count)
                })
            })?;
            return Ok(Resolved {
                hw: pmu_extra::ExtraEvent::Uncore(event),
                cpu,
                period: 0,
            });
        }
    };
    Ok(Resolved { hw, cpu, period })
}

/// Whether the group of `leader` has an event of the PMU `type_id`.
fn group_has_pmu(leader: &PerfEventFile, type_id: u32) -> bool {
    let of_pmu = |event: &PerfEventFile| event.registered_pmu() == Some(type_id);
    of_pmu(leader)
        || (leader.member_files().iter())
            .filter_map(as_perf_event)
            .any(of_pmu)
}

/// `perf_ibs_init`: the event and its period. `alone`: its group has no other of
/// its unit.
fn ibs_event_init(
    unit: IbsUnit,
    model: IbsModel,
    attr: &PerfEventAttr,
    alone: bool,
    unprivileged: bool,
) -> Result<(pmu_ibs::IbsEvent, u64), i64> {
    let flag = |flag: u64| attr.flags & flag != 0;
    let sampled = |field: u64| attr.sample_type & field != 0;
    if !model.takes_config(unit, attr.config) {
        return Err(EINVAL);
    }
    if sampled(PERF_SAMPLE_BRANCH_STACK) {
        return Err(EOPNOTSUPP);
    }
    if flag(PERF_ATTR_FLAG_EXCLUDE_HOST)
        || flag(PERF_ATTR_FLAG_EXCLUDE_GUEST)
        || flag(PERF_ATTR_FLAG_EXCLUDE_IDLE)
        || !alone
    {
        return Err(EINVAL);
    }
    let request = IbsRequest {
        config: attr.config,
        config1: attr.bp_addr_or_config1,
        config2: attr.bp_len_or_config2,
        period: attr.sample_period_or_freq,
        freq: flag(PERF_ATTR_FLAG_FREQ),
        exclude_user: flag(PERF_ATTR_FLAG_EXCLUDE_USER),
        exclude_kernel: flag(PERF_ATTR_FLAG_EXCLUDE_KERNEL),
        exclude_hv: flag(PERF_ATTR_FLAG_EXCLUDE_HV),
        raw: sampled(PERF_SAMPLE_RAW),
        addr: sampled(PERF_SAMPLE_ADDR),
        memory: sampled(
            PERF_SAMPLE_DATA_SRC
                | PERF_SAMPLE_WEIGHT
                | PERF_SAMPLE_WEIGHT_STRUCT
                | PERF_SAMPLE_ADDR
                | PERF_SAMPLE_PHYS_ADDR,
        ),
        unprivileged,
    };
    model.resolve(unit, &request).map_err(|_| EINVAL)
}

/// `msr_event_init`.
fn msr_event_init(attr: &PerfEventAttr) -> Result<MsrEvent, i64> {
    // "no sampling"
    if attr.sample_period_or_freq != 0 {
        return Err(EINVAL);
    }
    MsrEvent::from_config(attr.config)
        .filter(|event| event.present())
        .ok_or(EINVAL)
}

/// `rapl_pmu_event_init`, `cstate_pmu_event_init`: an event that this machine has, of a CPU and without
/// sampling.
fn shared_event_init(
    events: &FreeEvents,
    attr: &PerfEventAttr,
    cpu: i32,
) -> Result<pmu_extra::FreeCounter, i64> {
    if attr.sample_period_or_freq != 0 || cpu < 0 {
        return Err(EINVAL);
    }
    events.get(attr.config).ok_or(EINVAL)
}

/// `amd_uncore_event_init`: the event, and the CPU that counts it, which is the
/// same for all that reach the counters. `fits`: the counters are enough for the
/// group with it.
fn uncore_event_init(
    driver: &UncoreDriver,
    attr: &PerfEventAttr,
    cpu: i32,
    fits: impl FnOnce() -> bool,
) -> Result<(pmu_uncore::UncoreEvent, i32), i64> {
    let cpu = usize::try_from(cpu).map_err(|_| EINVAL)?;
    let scope = driver.scope;
    if driver.only.is_some_and(|only| !scope.shared(only, cpu)) {
        return Err(ENODEV);
    }
    if !fits() {
        return Err(EINVAL);
    }
    let event = (driver.uncore).event(driver.pmu, attr.config, scope.instance(cpu));
    Ok((event, scope.counting_cpu(cpu) as i32))
}

/// `amd_uncore_group_valid`: how many counters the group of `leader` takes of
/// the PMU `type_id`. A sibling that is off takes none.
fn group_counters(leader: &PerfEventFile, type_id: u32) -> usize {
    let members = leader.member_files();
    usize::from(leader.registered_pmu() == Some(type_id))
        + (members.iter())
            .filter_map(as_perf_event)
            .filter(|event| {
                event.registered_pmu() == Some(type_id) && event.enabled.load(Ordering::Acquire)
            })
            .count()
}

/// The checks that every PMU's events go through after `event_init`.
fn check_pmu(
    context: PmuContext,
    caps: PmuCaps,
    attr: &PerfEventAttr,
    cpu_context: bool,
) -> Result<(), i64> {
    attr_rules::check_branches(attr)?;
    attr_rules::check_extended_regs(attr)?;
    if caps.no_exclude && attr.flags & ANY_EXCLUDE != 0 {
        return Err(EINVAL);
    }
    // "Disallow uncore-task events. Similarly, disallow uncore-cgroup events".
    if context == PmuContext::Uncore && !cpu_context {
        return Err(EINVAL);
    }
    if caps.no_interrupt && attr.sample_period_or_freq != 0 {
        return Err(EOPNOTSUPP);
    }
    Ok(())
}

impl PerfEventFile {
    /// `event->pmu_ctx->pmu`'s type for an event that has to win a counter, a
    /// core PMU's being `PERF_TYPE_RAW` whatever kind of core. `None` for an
    /// event of a PMU in the software context.
    fn hardware_type(&self) -> Option<u32> {
        match self.extra_event {
            Some(extra) if extra.context == PmuContext::Software => None,
            Some(extra) => Some(extra.type_id),
            None => self.core_event.map(|_| PERF_TYPE_RAW),
        }
    }

    /// [`Self::event_sched_in`] for an event of a registered PMU.
    pub(in crate::perf_event) fn extra_sched_in(
        &self,
        cpu: usize,
        extra: &ExtraEvent,
        now: u64,
    ) -> bool {
        if !self.enabled.load(Ordering::Acquire)
            || !sched::event_filter_match(self.target_cpu(), &CpuMask::FULL, cpu)
        {
            return true;
        }
        let mut state = self.sched.lock();
        // As in `event_sched_in`: it was turned off, the CPU goes down, or the
        // task that `CPU_CTX_TASK` still names has left.
        if !self.enabled.load(Ordering::Acquire)
            || hotplug::is_down(cpu)
            || (self.target_task() != u64::MAX && !state.ctx_in(cpu))
        {
            return true;
        }
        if state.slots[cpu].is_some()
            || !state.covers(cpu)
            || cpu != narf_lib::percpu::current_cpu()
        {
            return true;
        }
        // SAFETY: the scheduler and the mux timer run this at CPL0 on the
        // current CPU, which owns the counter; the lock masks interrupts.
        let Ok(counter) = (unsafe { narf_arch::x86_64::pmu::alloc_extra(&extra.hw) }) else {
            return false;
        };
        if self.sample_period.load(Ordering::Acquire) != 0 && !self.start_sampling(cpu, &counter) {
            // SAFETY: the same allocation, which nothing else knows of.
            unsafe { narf_arch::x86_64::pmu::release(counter) };
            return false;
        }
        // SAFETY: a counter of this CPU that was allocated just now.
        let prev = unsafe { narf_arch::x86_64::pmu::read(&counter) };
        state.install(
            cpu,
            Slot {
                counter,
                prev,
                metric: None,
            },
            now,
        );
        self.userpage_after_switch(&state, now);
        if extra.hw.wraps() {
            update::start(cpu);
        }
        true
    }

    /// Have the sampling `counter` of `cpu`, the current CPU, interrupt. Its
    /// interrupt entry is set each time, as it is lost with the CPU's state in a
    /// suspend or while the CPU is off (`perf_ibs_resume`,
    /// `x86_pmu_amd_ibs_starting_cpu`).
    fn start_sampling(&self, cpu: usize, counter: &ArchCounter) -> bool {
        // SAFETY: CPL0 with interrupts masked, on an AMD CPU whose firmware
        // gave the units this entry; APIC bring-up came before any task ran.
        let interrupts = pmu_ibs::lvt_offset().is_some_and(|offset| unsafe {
            narf_interrupts::x86_64::apic::program_current_eilvt_nmi(offset)
        });
        if !interrupts || cross_cpu::ensure_pmi_route().is_err() || !PMI_NMI.load(Ordering::Acquire)
        {
            return false;
        }
        let slot = x86_sample_slot(counter);
        publish_active_sample(cpu, slot, self);
        // SAFETY: a counter of this CPU that was allocated just now, whose
        // interrupt is routed.
        let armed = unsafe {
            narf_arch::x86_64::pmu::arm_sampling_with_reload(counter, self.period_state())
        };
        if armed.is_err() {
            clear_active_sample(cpu, slot, self);
        }
        armed.is_ok()
    }

    /// `hw.prev_count` of `slot`: where the part of the count begins that is
    /// not in [`Self::count_accumulated`] yet.
    pub(in crate::perf_event) fn slot_prev(&self, slot: &Slot<ArchCounter>) -> u64 {
        if slot.counter.shows_count() {
            self.count_accumulated.load(Ordering::Acquire)
        } else {
            slot.prev
        }
    }
}

/// "Don't allow group of multiple hw events from different pmus": a new event
/// of a registered PMU (`extra`) or, with `core`, of a core one, and the leader
/// of the group it joins.
pub(in crate::perf_event) fn check_group(
    extra: Option<&ExtraEvent>,
    core: bool,
    leader: &PerfEventFile,
) -> Result<(), i64> {
    let own = match extra {
        Some(extra) if extra.context == PmuContext::Software => return Ok(()),
        Some(extra) => extra.type_id,
        None if core => PERF_TYPE_RAW,
        None => return Ok(()),
    };
    let other = |event: &PerfEventFile| event.hardware_type().is_some_and(|type_| type_ != own);
    let members = leader.member_files();
    if other(leader) || (members.iter()).filter_map(as_perf_event).any(other) {
        return Err(EINVAL);
    }
    Ok(())
}

/// `pmu->check_period` of an event of a registered PMU without a frequency.
pub(crate) fn check_period(event: &ExtraEvent, period: u64) -> bool {
    match event.hw {
        pmu_extra::ExtraEvent::Ibs(event) => pmu_ibs::check_period(event.unit, period),
        pmu_extra::ExtraEvent::Free(_) | pmu_extra::ExtraEvent::Uncore(_) => true,
    }
}

#[cfg(feature = "kernel-test")]
mod tests {
    use super::*;
    use narf_kernel_test::{kernel_test_in, TestResult};

    fn attr(config: u64) -> PerfEventAttr {
        PerfEventAttr {
            config,
            ..PerfEventAttr::default()
        }
    }

    /// msr_event_init: a known event that this CPU has, and no sampling.
    fn smoke_perf_msr_event_init() -> TestResult {
        if msr_event_init(&attr(0)) != Ok(MsrEvent::Tsc) {
            return TestResult::Fail("msr/tsc/ was refused");
        }
        if msr_event_init(&attr(8)) != Err(EINVAL) || msr_event_init(&attr(1 << 32)) != Err(EINVAL)
        {
            return TestResult::Fail("an msr event that there is not was taken");
        }
        for event in MsrEvent::ALL {
            let taken = msr_event_init(&attr(event as u64)).is_ok();
            if taken != event.present() {
                return TestResult::Fail("an msr event is offered and refused, or the reverse");
            }
        }
        let sampling = PerfEventAttr {
            sample_period_or_freq: 1000,
            ..attr(0)
        };
        if msr_event_init(&sampling) != Err(EINVAL) {
            return TestResult::Fail("a sampling msr event was not EINVAL");
        }
        TestResult::Pass
    }
    kernel_test_in!("userspace/perf_pmus", smoke_perf_msr_event_init);

    /// rapl_pmu_event_init, on a machine that has the package's energy alone.
    fn smoke_perf_shared_event_init() -> TestResult {
        let mut events = FreeEvents::NONE;
        if shared_event_init(&events, &attr(2), 0) != Err(EINVAL) {
            return TestResult::Fail("an energy event that there is not was taken");
        }
        let counter = MsrEvent::Tsc.counter();
        events.set(2, counter);
        let sampling = PerfEventAttr {
            sample_period_or_freq: 1000,
            ..attr(2)
        };
        if shared_event_init(&events, &attr(2), 0) != Ok(counter)
            || shared_event_init(&events, &attr(2), -1) != Err(EINVAL)
            || shared_event_init(&events, &attr(1), 0) != Err(EINVAL)
            || shared_event_init(&events, &attr(0x102), 0) != Err(EINVAL)
            || shared_event_init(&events, &sampling, 0) != Err(EINVAL)
        {
            return TestResult::Fail("which energy events are taken");
        }
        TestResult::Pass
    }
    kernel_test_in!("userspace/perf_pmus", smoke_perf_shared_event_init);

    /// Where the events of a CPU go when it goes down: to another one that shares
    /// the counters of their PMU, and nowhere if each CPU has its own.
    fn smoke_perf_pmu_migration_target() -> TestResult {
        super::super::register_perf_pmus();
        let drivers: Vec<(u32, Driver)> = (DRIVERS.lock().iter())
            .map(|(pmu, driver)| (pmu.type_id(), *driver))
            .collect();
        let cpu = narf_lib::percpu::current_cpu();
        for (type_id, driver) in drivers {
            let scope = match driver {
                Driver::Shared(_, scope) => Some(scope),
                Driver::Uncore(driver) => Some(driver.scope),
                Driver::Ibs(..) | Driver::Msr => None,
            };
            let right = match (scope, another_cpu_of(type_id, cpu)) {
                (None, to) => to.is_none(),
                (Some(scope), Some(to)) => to != cpu && scope.shared(cpu, to),
                (Some(scope), None) => (narf_lib::smp::online_bitmap().iter())
                    .all(|other| other == cpu || !scope.shared(cpu, other)),
            };
            if !right {
                return TestResult::Fail("the CPU that a PMU's events go to");
            }
        }
        if another_cpu_of(PERF_TYPE_RAW, cpu).is_some() {
            return TestResult::Fail("events of the core PMU went to another CPU");
        }
        TestResult::Pass
    }
    kernel_test_in!("userspace/perf_pmus", smoke_perf_pmu_migration_target);

    /// amd_uncore_event_init: the CPU that counts for the one asked for.
    fn smoke_perf_uncore_event_init() -> TestResult {
        // Zen 2: a fabric with four counters.
        let Some(uncore) = Uncore::from_cpuid(0x17, (1 << 22) | (1 << 24), 0, 0, 0) else {
            return TestResult::Fail("Zen 2 has no uncore counters");
        };
        let Some(pmu) = uncore.fabric() else {
            return TestResult::Fail("Zen 2 has no fabric counters");
        };
        let driver = UncoreDriver {
            uncore,
            pmu,
            scope: Scope::Package,
            only: None,
        };
        for cpu in narf_lib::smp::online_bitmap().iter() {
            let counting = uncore_event_init(&driver, &attr(0x1ff), cpu as i32, || true)
                .map(|(_, counting)| counting);
            if counting != Ok(Scope::Package.counting_cpu(cpu) as i32) {
                return TestResult::Fail("the CPU that counts an uncore event");
            }
        }
        if uncore_event_init(&driver, &attr(0), -1, || true).is_ok()
            || uncore_event_init(&driver, &attr(0), 0, || false).is_ok()
        {
            return TestResult::Fail("an uncore event of no CPU, or one too many in a group");
        }
        let names = |family| {
            let mut names: Vec<_> = (last_cache_formats(family).iter())
                .map(|attr| attr.name)
                .collect();
            names.sort_unstable();
            names
        };
        if names(0x16) != ["event", "umask"]
            || names(0x17) != ["event", "slicemask", "threadmask", "umask"]
            || names(0x1a)
                != [
                    "coreid",
                    "enallcores",
                    "enallslices",
                    "event",
                    "sliceid",
                    "threadmask",
                    "umask",
                ]
        {
            return TestResult::Fail("the formats of the last cache's events");
        }
        TestResult::Pass
    }
    kernel_test_in!("userspace/perf_pmus", smoke_perf_uncore_event_init);

    /// perf_ibs_init: what of an attribute the units refuse, and with what.
    fn smoke_perf_ibs_event_init() -> TestResult {
        const MODEL: IbsModel = IbsModel {
            caps: pmu_ibs::IBS_CAPS_AVAIL | pmu_ibs::IBS_CAPS_OPCNT,
            family: 0x19,
            model: 0x75,
        };
        let init = |attr: &PerfEventAttr, alone| {
            ibs_event_init(IbsUnit::Op, MODEL, attr, alone, false).map(|(_, period)| period)
        };
        let plain = PerfEventAttr {
            sample_period_or_freq: 100_000,
            ..attr(0)
        };
        if init(&plain, true) != Ok(100_000) || init(&plain, false) != Err(EINVAL) {
            return TestResult::Fail("an ibs_op event, alone or with another");
        }
        for flag in [
            PERF_ATTR_FLAG_EXCLUDE_HOST,
            PERF_ATTR_FLAG_EXCLUDE_GUEST,
            PERF_ATTR_FLAG_EXCLUDE_IDLE,
            PERF_ATTR_FLAG_EXCLUDE_KERNEL,
        ] {
            let excluding = PerfEventAttr {
                flags: flag,
                ..plain
            };
            if init(&excluding, true) != Err(EINVAL) {
                return TestResult::Fail("exclude_* of an ibs_op event");
            }
        }
        let branches = PerfEventAttr {
            sample_type: PERF_SAMPLE_BRANCH_STACK,
            ..plain
        };
        let unknown = PerfEventAttr {
            config: 1 << 40,
            ..branches
        };
        if init(&branches, true) != Err(EOPNOTSUPP) || init(&unknown, true) != Err(EINVAL) {
            return TestResult::Fail("a branch stack, or config bits, of an ibs_op event");
        }
        TestResult::Pass
    }
    kernel_test_in!("userspace/perf_pmus", smoke_perf_ibs_event_init);

    /// core_pmu_ibs_config.
    fn smoke_perf_precise_events() -> TestResult {
        let ok = precise_config(PERF_TYPE_HARDWARE, PERF_COUNT_HW_CPU_CYCLES) == Some(0)
            && precise_config(PERF_TYPE_RAW, 0x76) == Some(0)
            && precise_config(PERF_TYPE_RAW, 0xc1) == Some(pmu_ibs::IBS_OP_CNT_CTL)
            && precise_config(PERF_TYPE_HARDWARE, 1).is_none()
            && precise_config(PERF_TYPE_HARDWARE, 4 << 32).is_none()
            && precise_config(PERF_TYPE_RAW, 0xc0).is_none()
            && precise_config(PERF_TYPE_HW_CACHE, 0).is_none();
        if !ok {
            return TestResult::Fail("which precise events are IBS events");
        }
        TestResult::Pass
    }
    kernel_test_in!("userspace/perf_pmus", smoke_perf_precise_events);

    /// The checks of the perf core: an uncore event is for a CPU, no exclude_*
    /// without the PMU's support, no sampling without an interrupt.
    fn smoke_perf_pmu_context_rules() -> TestResult {
        let free = PmuCaps::default();
        let strict = PmuCaps {
            no_interrupt: true,
            no_exclude: true,
        };
        let plain = attr(0);
        let sampling = PerfEventAttr {
            sample_period_or_freq: 1,
            ..plain
        };
        for flag in [
            PERF_ATTR_FLAG_EXCLUDE_USER,
            PERF_ATTR_FLAG_EXCLUDE_KERNEL,
            PERF_ATTR_FLAG_EXCLUDE_HV,
            PERF_ATTR_FLAG_EXCLUDE_IDLE,
            PERF_ATTR_FLAG_EXCLUDE_HOST,
            PERF_ATTR_FLAG_EXCLUDE_GUEST,
        ] {
            let excluding = PerfEventAttr {
                flags: flag,
                ..plain
            };
            if check_pmu(PmuContext::Software, strict, &excluding, true) != Err(EINVAL)
                || check_pmu(PmuContext::Software, free, &excluding, true) != Ok(())
            {
                return TestResult::Fail("PERF_PMU_CAP_NO_EXCLUDE");
            }
        }
        if check_pmu(PmuContext::Uncore, strict, &plain, true) != Ok(())
            || check_pmu(PmuContext::Uncore, strict, &plain, false) != Err(EINVAL)
            || check_pmu(PmuContext::Hardware, strict, &plain, false) != Ok(())
        {
            return TestResult::Fail("an uncore event of a task, or one refused to a CPU");
        }
        if check_pmu(PmuContext::Hardware, strict, &sampling, true) != Err(EOPNOTSUPP)
            || check_pmu(PmuContext::Hardware, free, &sampling, true) != Ok(())
        {
            return TestResult::Fail("PERF_PMU_CAP_NO_INTERRUPT");
        }
        TestResult::Pass
    }
    kernel_test_in!("userspace/perf_pmus", smoke_perf_pmu_context_rules);
}
