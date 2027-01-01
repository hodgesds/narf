// SPDX-License-Identifier: GPL-2.0-or-later
// SPDX-FileCopyrightText: NARF contributors
// Linux kernel credits: see LICENSES.md.

//! The energy model against `kernel/power/energy_model.c`, its debugfs files and
//! netlink messages, and the sources of its tables. Linux's own functions, built
//! on a host, gave the numbers of the CPPC tests.

use alloc::format;
use alloc::string::String;
use alloc::sync::Arc;
use alloc::vec::Vec;
use core::future::Future;
use core::sync::atomic::{AtomicBool, Ordering};
use core::task::{Context, Poll, Waker};
use narf_lib::tcb_arena::TcbArc;

use narf_aml::Value;
use narf_bus::of_cpu::FdtBuilder;
use narf_filesystem::debugfs::{DebugDir, DebugFs};
use narf_filesystem::{DirOps, FileOps, FsInstance};
use narf_kernel_test::{kernel_test_in, TestResult};
use narf_net::netlink_generic::{
    build_replies_with_context, install_event_sink, ReplyOptions, RequestContext,
};
use narf_scheduler::cpu_capacity::set_cpu_capacity;

use super::cppc::{squeeze_classes, CppcCpu};
use super::netlink::*;
use super::*;
use crate::acpi_cpc::PerfCaps;
use crate::cppc_acpi::{decode_psd, shared_cpus, Psd, Shared};
use crate::cpufreq_scmi_admission::{
    admit_scmi_domain, ScmiDomainFacts, ScmiLevel, ScmiPowerScale,
};

/// CPUs that no machine has. Theirs are the models of the tests.
const CPUS: usize = 8;
const FIRST: usize = narf_lib::percpu::MAX_CPUS - CPUS;

/// The CPU of a test, from 0.
const fn cpu(at: usize) -> u32 {
    (FIRST + at) as u32
}

fn cpus(which: &[usize]) -> CpuMask {
    which.iter().map(|at| FIRST + at).collect()
}

/// No models but those of a test, until this goes.
struct Empty {
    before: TcbVec<Domain>,
}

impl Empty {
    fn new() -> Self {
        init();
        Self {
            before: core::mem::take(&mut *DOMAINS.lock()),
        }
    }

    fn capacity(&self, which: &[usize], capacity: u64) {
        for &at in which {
            set_cpu_capacity(cpu(at), capacity, 1024);
        }
    }
}

impl Drop for Empty {
    fn drop(&mut self) {
        let mut domains = DOMAINS.lock();
        *domains = core::mem::take(&mut self.before);
        publish(&domains);
        drop(domains);
        for at in 0..CPUS {
            set_cpu_capacity(cpu(at), 1024, 1024);
            if let Some(dir) = DebugDir::root().child("energy_model") {
                dir.remove(&format!("cpu{}", cpu(at)));
            }
        }
    }
}

/// A source that has a table of frequencies in kHz and powers in microwatts.
fn from_table(table: &[(u64, u64)]) -> impl Fn(u64) -> Option<ActivePower> + '_ {
    move |khz| {
        let mut states = table.iter();
        let &(frequency, power) = states.find(|(frequency, _)| *frequency >= khz)?;
        Some(ActivePower { power, frequency })
    }
}

fn microwatts<'a>(
    nr_states: usize,
    active_power: &'a dyn Fn(u64) -> Option<ActivePower>,
) -> Source<'a> {
    Source {
        nr_states,
        active_power,
        get_cost: None,
        microwatts: true,
        set_inefficient: None,
    }
}

/// The LITTLE CPUs of `Documentation/scheduler/sched-energy.rst`.
const LITTLE: [(u64, u64); 3] = [
    (500_000, 50_000),
    (1_000_000, 150_000),
    (1_500_000, 300_000),
];

fn register_little(empty: &Empty) -> Result<(), EmError> {
    empty.capacity(&[0, 1], 512);
    let power = from_table(&LITTLE);
    register_perf_domain(cpu(0), &cpus(&[0, 1]), &microwatts(3, &power))
}

/// `(performance, cost, inefficient)` of every state.
fn table(at: usize) -> Vec<(u64, u64, bool)> {
    let domain = perf_domain(cpu(at));
    let states = domain.iter().flat_map(|domain| domain.states.iter());
    states
        .map(|state| (state.performance, state.cost, state.inefficient))
        .collect()
}

/// `em_init_performance` and `em_compute_costs`, and what
/// `em_dev_register_perf_domain` refuses.
fn smoke_energy_model_registers_as_linux() -> TestResult {
    let empty = Empty::new();
    if register_little(&empty) != Ok(()) {
        return TestResult::Fail("a good domain is refused");
    }
    let little = [(170, 2941, false), (341, 4398, false), (512, 5859, false)];
    if table(0) != little || table(1) != little || registered(cpu(2)) {
        return TestResult::Fail("performance or costs are not Linux's");
    }
    let power = from_table(&LITTLE);
    let try_one = |at: usize, with: &[usize], source: &Source<'_>| {
        register_perf_domain(cpu(at), &cpus(with), source)
    };
    let good = microwatts(3, &power);
    if try_one(0, &[0], &good) != Err(EmError::Exists)
        || try_one(2, &[1, 2], &good) != Err(EmError::ExistsFor(cpu(1)))
    {
        return TestResult::Fail("a CPU has two models");
    }
    empty.capacity(&[3], 300);
    if try_one(2, &[2, 3], &good) != Err(EmError::CapacitiesDiffer) {
        return TestResult::Fail("CPUs of unequal capacity share a table");
    }
    let plain = Source {
        microwatts: false,
        ..good
    };
    let slower = |khz: u64| (khz == 0).then_some(1000).or(Some(900));
    let slower = |khz: u64| {
        slower(khz).map(|frequency| ActivePower {
            power: 1,
            frequency,
        })
    };
    let cases = [
        (plain, EmError::NotMicrowatts),
        (microwatts(0, &power), EmError::Invalid),
        (microwatts(4, &power), EmError::NoState),
        (microwatts(2, &slower), EmError::Frequency(900)),
    ];
    for (source, error) in &cases {
        if try_one(2, &[2], source) != Err(*error) {
            return TestResult::Fail("a bad source is taken, or refused for something else");
        }
    }
    for bad in [0, EM_MAX_POWER + 1] {
        let table = [(1000, bad)];
        let power = from_table(&table);
        if try_one(2, &[2], &microwatts(1, &power)) != Err(EmError::Power(bad)) {
            return TestResult::Fail("a power that is out of range is taken");
        }
        let cost = |_: u64| Some(bad);
        let artificial = Source {
            get_cost: Some(&cost),
            ..plain
        };
        if try_one(2, &[2], &artificial) != Err(EmError::Cost(bad)) {
            return TestResult::Fail("a cost that is out of range is taken");
        }
    }
    if registered(cpu(2)) {
        return TestResult::Fail("a domain that was refused is there");
    }
    TestResult::Pass
}
kernel_test_in!("power/energy_model", smoke_energy_model_registers_as_linux);

/// `EM_PERF_STATE_INEFFICIENT` and `em_cpufreq_update_efficiencies`.
fn smoke_energy_model_skips_inefficient_states() -> TestResult {
    static TOLD: AtomicBool = AtomicBool::new(false);
    fn set_inefficient(_cpu: u32, khz: u64) -> bool {
        TOLD.store(khz == 200_000, Ordering::Release);
        true
    }
    let table = [
        (200_000, 300),
        (400_000, 310),
        (600_000, 900),
        (1_000_000, 2600),
    ];
    let performance = [204, 409, 614, 1024];
    let mut states: Vec<PerfState> = table
        .iter()
        .zip(performance)
        .map(|(&(frequency, power), performance)| PerfState {
            performance,
            frequency,
            power,
            ..PerfState::default()
        })
        .collect();
    if compute_perf_domain_costs(&mut states).is_err() {
        return TestResult::Fail("the costs cannot be worked out");
    }
    let costs = states.iter().map(|state| (state.cost, state.inefficient));
    if !costs.eq([(14, true), (7, false), (14, false), (25, false)]) {
        return TestResult::Fail("a state that costs more than a faster one is not marked");
    }
    // The driver of an online CPU is told.
    let mut domain = Domain {
        cpu: 0,
        id: 0,
        flags: EM_PERF_DOMAIN_MICROWATTS,
        set_inefficient: None,
        model: PerfDomain {
            cpus: narf_lib::smp::online_bitmap(),
            states: states.into(),
            max_state: 3,
            ..PerfDomain::default()
        },
    };
    domain.update_efficiencies();
    if domain.model.skip_inefficient || domain.flags != EM_PERF_DOMAIN_MICROWATTS {
        return TestResult::Fail("states are skipped that cpufreq uses");
    }
    domain.set_inefficient = Some(set_inefficient);
    domain.update_efficiencies();
    if !TOLD.load(Ordering::Acquire) || !domain.model.skip_inefficient || domain.flags != 3 {
        return TestResult::Fail("states are not skipped that cpufreq skips");
    }
    TestResult::Pass
}
kernel_test_in!(
    "power/energy_model",
    smoke_energy_model_skips_inefficient_states
);

/// `em_adjust_cpu_capacity`, `em_check_capacity_update`,
/// `em_dev_update_perf_domain`, `em_dev_update_chip_binning` and
/// `em_update_performance_limits`.
fn smoke_energy_model_changes_at_run_time() -> TestResult {
    let empty = Empty::new();
    let artificial = |khz: u64| {
        Some(ActivePower {
            power: EM_MAX_POWER,
            frequency: khz.max(2),
        })
    };
    let cost = |khz: u64| Some(khz + 1);
    let source = Source {
        nr_states: 4,
        active_power: &artificial,
        get_cost: Some(&cost),
        microwatts: false,
        set_inefficient: None,
    };
    empty.capacity(&[2], 1000);
    if register_little(&empty).is_err()
        || register_perf_domain_no_update(cpu(2), &cpus(&[2]), &source).is_err()
    {
        return TestResult::Fail("a good domain is refused");
    }
    let costs = [3, 4, 5, 6];
    let of = |performance: [u64; 4]| {
        let states = performance.into_iter().zip(costs);
        states
            .map(|(performance, cost)| (performance, cost, false))
            .collect::<Vec<_>>()
    };
    if table(2) != of([400, 600, 800, 1000]) {
        return TestResult::Fail("an artificial model does not have the costs that it was given");
    }
    empty.capacity(&[0, 1], 256);
    empty.capacity(&[2], 500);
    check_capacity_update();
    // 10 * power / performance.
    let half = [(85, 5882, false), (170, 8823, false), (256, 11718, false)];
    if table(0) != half {
        return TestResult::Fail("the model does not follow the capacity of its CPUs");
    }
    if table(2) != of([400, 600, 800, 1000]) {
        return TestResult::Fail("a check changes an artificial model");
    }
    adjust_cpu_capacity(cpu(2));
    if table(2) != of([200, 300, 400, 500]) {
        return TestResult::Fail("an artificial model changes its costs with the capacity");
    }
    // Less voltage: half of the power.
    let binned = |khz: u64| {
        from_table(&LITTLE)(khz).map(|state| ActivePower {
            power: state.power / 2,
            ..state
        })
    };
    if update_chip_binning(cpu(1), &binned).is_err()
        || table(0) != [(85, 2941, false), (170, 4411, false), (256, 5859, false)]
        || update_chip_binning(cpu(3), &binned) != Err(EmError::Invalid)
    {
        return TestResult::Fail("the model does not follow the voltages");
    }
    if update_performance_limits(cpu(0), 1_000_000, 1_500_000).is_err()
        || update_performance_limits(cpu(0), 1_500_000, 1_000_000) != Err(EmError::Invalid)
        || update_performance_limits(cpu(0), 1_000_000, 1_400_000) != Err(EmError::Invalid)
        || perf_domain(cpu(0)).map(|domain| (domain.min_state, domain.max_state)) != Some((1, 2))
    {
        return TestResult::Fail("limits are not taken from the table");
    }
    let mut states = perf_domain(cpu(0)).unwrap_or_default().states;
    states.truncate(2);
    if update_perf_domain(cpu(0), states.clone()) != Err(EmError::Invalid) {
        return TestResult::Fail("a table that is too short is taken");
    }
    states.push(PerfState {
        performance: 256,
        frequency: 1_500_000,
        power: 2_560,
        ..PerfState::default()
    });
    if compute_perf_domain_costs(&mut states).is_err()
        || update_perf_domain(cpu(0), states).is_err()
        || table(1) != [(85, 2941, true), (170, 4411, true), (256, 100, false)]
    {
        return TestResult::Fail("a new table does not take effect");
    }
    TestResult::Pass
}
kernel_test_in!("power/energy_model", smoke_energy_model_changes_at_run_time);

fn read(dir: &TcbArc<dyn DirOps>, name: &str) -> Option<String> {
    let file: TcbArc<dyn FileOps> = dir.lookup(name)?;
    let mut buf = [0u8; 64];
    let mut reading = file.read(0, &mut buf);
    let polled = reading
        .as_mut()
        .poll(&mut Context::from_waker(Waker::noop()));
    drop(reading);
    let Poll::Ready(Ok(len)) = polled else {
        return None;
    };
    Some(String::from_utf8_lossy(buf.get(..len)?).into_owned())
}

/// `/sys/kernel/debug/energy_model`.
fn smoke_energy_model_debugfs_files() -> TestResult {
    let empty = Empty::new();
    if register_little(&empty).is_err() {
        return TestResult::Fail("a good domain is refused");
    }
    let model = DebugFs::new().root().lookup_dir("energy_model");
    let name = format!("cpu{}", cpu(0));
    let Some(dir) = model.and_then(|model| model.lookup_dir(&name)) else {
        return TestResult::Fail("the domain has no directory");
    };
    let list = format!("{}-{}\n", cpu(0), cpu(1));
    if read(&dir, "cpus") != Some(list)
        || read(&dir, "flags").as_deref() != Some("0x1\n")
        || read(&dir, "id").as_deref() != Some("0\n")
        || dir.lookup("cpus").map(|file| file.stat().mode.perms) != Some(0o444)
    {
        return TestResult::Fail("the files of the domain are not Linux's");
    }
    let Some(state) = dir.lookup_dir("ps:1000000") else {
        return TestResult::Fail("a state has no directory");
    };
    let files = ["frequency", "power", "cost", "performance", "inefficient"];
    let shows = |values: [&str; 5]| {
        files
            .iter()
            .zip(values)
            .all(|(file, value)| read(&state, file).as_deref() == Some(value))
    };
    if !shows(["1000000\n", "150000\n", "4398\n", "341\n", "0\n"]) {
        return TestResult::Fail("the files of a state are not Linux's");
    }
    empty.capacity(&[0, 1], 256);
    check_capacity_update();
    if !shows(["1000000\n", "150000\n", "8823\n", "170\n", "0\n"]) {
        return TestResult::Fail("the files do not show the model as it is now");
    }
    TestResult::Pass
}
kernel_test_in!("power/energy_model", smoke_energy_model_debugfs_files);

/// An attribute.
fn nla(kind: u16, payload: &[u8]) -> Vec<u8> {
    let mut out = Vec::new();
    out.extend_from_slice(&(4 + payload.len() as u16).to_ne_bytes());
    out.extend_from_slice(&kind.to_ne_bytes());
    out.extend_from_slice(payload);
    out.resize(out.len().next_multiple_of(4), 0);
    out
}

fn nla_u64s(attributes: &[(u16, u64)]) -> Vec<u8> {
    let one = |&(kind, value): &(u16, u64)| nla(kind, &value.to_ne_bytes());
    attributes.iter().flat_map(one).collect()
}

/// The attributes of the answers to a request, or the error.
fn ask(command: u8, flags: u16, attrs: &[u8]) -> Result<Vec<Vec<u8>>, i32> {
    let mut request = Vec::new();
    request.extend_from_slice(&(20 + attrs.len() as u32).to_ne_bytes());
    request.extend_from_slice(&DEV_ENERGYMODEL_GENL_ID.to_ne_bytes());
    // `NLM_F_REQUEST`.
    request.extend_from_slice(&(1 | flags).to_ne_bytes());
    request.extend_from_slice(&[0; 8]);
    request.extend_from_slice(&[command, DEV_ENERGYMODEL_FAMILY_VERSION, 0, 0]);
    request.extend_from_slice(attrs);
    let options = ReplyOptions::default();
    let replies = build_replies_with_context(&request, options, RequestContext::default());
    let mut found = Vec::new();
    for reply in replies.map_err(|()| 0)? {
        if reply.get(4..6) == Some(&DEV_ENERGYMODEL_GENL_ID.to_ne_bytes()) {
            found.push(reply[20..].to_vec());
        } else if let Some(&errno) = reply[16..].first_chunk::<4>() {
            match i32::from_ne_bytes(errno) {
                0 => {}
                errno => return Err(-errno),
            }
        }
    }
    Ok(found)
}

/// The family `dev-energymodel` (`kernel/power/em_netlink.c`).
fn smoke_energy_model_netlink_messages() -> TestResult {
    /// `NLM_F_DUMP`.
    const DUMP: u16 = 0x300;
    static HEARD: IrqSafeSpinLock<TcbVec<u8>> = IrqSafeSpinLock::new(TcbVec::new());
    fn hear(_net_ns_id: u64, group: u32, message: &[u8]) {
        if group == DEV_ENERGYMODEL_NLGRP_EVENT {
            HEARD.lock().push(message[16]);
        }
    }
    let empty = Empty::new();
    HEARD.lock().clear();
    let before = install_event_sink(hear);
    let made = register_little(&empty);
    empty.capacity(&[2], 1024);
    let power = from_table(&LITTLE);
    let other = register_perf_domain(cpu(2), &cpus(&[2]), &microwatts(3, &power));
    empty.capacity(&[0, 1], 256);
    adjust_cpu_capacity(cpu(1));
    if let Some(before) = before {
        install_event_sink(before);
    }
    if made.is_err() || other.is_err() {
        return TestResult::Fail("a good domain is refused");
    }
    let heard = [
        DEV_ENERGYMODEL_CMD_PERF_DOMAIN_CREATED,
        DEV_ENERGYMODEL_CMD_PERF_DOMAIN_CREATED,
        DEV_ENERGYMODEL_CMD_PERF_DOMAIN_UPDATED,
    ];
    if *HEARD.lock() != heard {
        return TestResult::Fail("the group event does not hear of every change");
    }
    let domain = |id: u32, which: &[usize]| {
        let mut attrs = nla(
            DEV_ENERGYMODEL_A_PERF_DOMAIN_PERF_DOMAIN_ID,
            &id.to_ne_bytes(),
        );
        attrs.extend(nla_u64s(&[(DEV_ENERGYMODEL_A_PERF_DOMAIN_FLAGS, 1)]));
        for &at in which {
            let cpu = u64::from(cpu(at));
            attrs.extend(nla_u64s(&[(DEV_ENERGYMODEL_A_PERF_DOMAIN_CPUS, cpu)]));
        }
        attrs
    };
    let all = ask(DEV_ENERGYMODEL_CMD_GET_PERF_DOMAINS, DUMP, &[]);
    if all != Ok(alloc::vec![domain(0, &[0, 1]), domain(1, &[2])]) {
        return TestResult::Fail("a dump does not list every domain once");
    }
    let by_id = |id: u32| {
        nla(
            DEV_ENERGYMODEL_A_PERF_DOMAIN_PERF_DOMAIN_ID,
            &id.to_ne_bytes(),
        )
    };
    if ask(DEV_ENERGYMODEL_CMD_GET_PERF_DOMAINS, 0, &by_id(1)) != Ok(alloc::vec![domain(1, &[2])])
        || ask(DEV_ENERGYMODEL_CMD_GET_PERF_DOMAINS, 0, &by_id(2)) != Err(22)
        || ask(DEV_ENERGYMODEL_CMD_GET_PERF_DOMAINS, 0, &[]) != Err(22)
    {
        return TestResult::Fail("a domain is not found by its number");
    }
    let id = nla(
        DEV_ENERGYMODEL_A_PERF_TABLE_PERF_DOMAIN_ID,
        &0u32.to_ne_bytes(),
    );
    let mut expected = id.clone();
    for (performance, frequency, power, cost) in [
        (85, 500_000, 50_000, 5882),
        (170, 1_000_000, 150_000, 8823),
        (256, 1_500_000, 300_000, 11718),
    ] {
        let state = nla_u64s(&[
            (DEV_ENERGYMODEL_A_PERF_STATE_PERFORMANCE, performance),
            (DEV_ENERGYMODEL_A_PERF_STATE_FREQUENCY, frequency),
            (DEV_ENERGYMODEL_A_PERF_STATE_POWER, power),
            (DEV_ENERGYMODEL_A_PERF_STATE_COST, cost),
            (DEV_ENERGYMODEL_A_PERF_STATE_FLAGS, 0),
        ]);
        // Nested.
        let kind = DEV_ENERGYMODEL_A_PERF_TABLE_PERF_STATE | (1 << 15);
        expected.extend(nla(kind, &state));
    }
    if ask(DEV_ENERGYMODEL_CMD_GET_PERF_TABLE, 0, &id) != Ok(alloc::vec![expected]) {
        return TestResult::Fail("the table of a domain is not laid out as in Linux");
    }
    TestResult::Pass
}
kernel_test_in!("power/energy_model", smoke_energy_model_netlink_messages);

/// Two LITTLE CPUs with a `dynamic-power-coefficient` and voltages, a big one
/// whose points say their power, and one without either. The first two share a
/// table.
fn devicetree() -> Vec<u8> {
    let mut b = FdtBuilder::new();
    b.begin("cpus")
        .cells("#address-cells", &[1])
        .cells("#size-cells", &[0]);
    for (at, table, coefficient) in [
        (0, 0x20, Some(100)),
        (1, 0x20, Some(100)),
        (2, 0x21, None),
        (3, 0x22, None),
    ] {
        b.begin(&format!("cpu@{at}"))
            .string("device_type", "cpu")
            .cells("reg", &[at])
            .cells("operating-points-v2", &[table]);
        if let Some(coefficient) = coefficient {
            b.cells("dynamic-power-coefficient", &[coefficient]);
        }
        b.end();
    }
    b.end();
    let mut opps = |name: &str, phandle: u32, points: &[(u32, u32, Option<u32>)]| {
        b.begin(name)
            .string("compatible", "operating-points-v2")
            .cells("phandle", &[phandle])
            .prop("opp-shared", &[]);
        for &(hz, microvolt, microwatt) in points {
            b.begin(&format!("opp-{hz}"))
                .cells("opp-hz", &[0, hz])
                .cells("opp-microvolt", &[microvolt]);
            if let Some(microwatt) = microwatt {
                b.cells("opp-microwatt", &[microwatt]);
            }
            b.end();
        }
        b.end();
    };
    opps(
        "opp-table-0",
        0x20,
        &[
            (600_000_000, 800_000, None),
            (1_200_000_000, 1_000_000, None),
        ],
    );
    opps(
        "opp-table-1",
        0x21,
        &[
            (1_000_000_000, 900_000, Some(400_000)),
            (2_000_000_000, 1_100_000, Some(1_500_000)),
        ],
    );
    opps("opp-table-2", 0x22, &[(1_000_000_000, 900_000, None)]);
    b.finish()
}

/// `dev_pm_opp_of_register_em`, `dev_pm_opp_calc_power` and `_get_dt_power`, for
/// the CPUs of a devicetree.
fn smoke_energy_model_from_operating_points() -> TestResult {
    let empty = Empty::new();
    empty.capacity(&[0, 1], 400);
    let blob = devicetree();
    let groups = opp::devicetree_groups(&blob, &|affinity| {
        (affinity < CPUS as u32).then(|| cpu(affinity as usize))
    });
    for group in &groups {
        // Whether there is a model is up to the devicetree.
        let _ = opp::register(
            group.cpu,
            &group.cpus,
            &group.table,
            group.coefficient,
            None,
        );
    }
    let of = |at: usize| {
        let domain = perf_domain(cpu(at)).unwrap_or_default();
        let states = domain.states.iter();
        let states: Vec<_> = states
            .map(|state| (state.frequency, state.power, state.performance))
            .collect();
        (domain.cpus, states)
    };
    // 100 * 800^2 * 600 / 10^6, and 100 * 1000^2 * 1200 / 10^6.
    let little = alloc::vec![(600_000, 38_400, 200), (1_200_000, 120_000, 400)];
    if of(0) != (cpus(&[0, 1]), little) {
        return TestResult::Fail("the power is not C * V^2 * f, or the CPUs share no table");
    }
    let big = alloc::vec![(1_000_000, 400_000, 512), (2_000_000, 1_500_000, 1024)];
    if of(2) != (cpus(&[2]), big) {
        return TestResult::Fail("the power that the devicetree has is not used");
    }
    if registered(cpu(3)) {
        return TestResult::Fail("a CPU of which no power is known has a model");
    }
    TestResult::Pass
}
kernel_test_in!(
    "power/energy_model",
    smoke_energy_model_from_operating_points
);

/// `scmi_cpufreq_register_em`.
fn smoke_energy_model_from_scmi() -> TestResult {
    let empty = Empty::new();
    empty.capacity(&[0], 1024);
    let facts = ScmiDomainFacts {
        domain_id: 0,
        cpu_count: 1,
        sustained_level: 1,
        max_level: 2,
        min_level: 1,
        fast_channel: false,
        fast_switch: false,
    };
    let level = |level: u32, freq_khz: u32, power: u32| ScmiLevel {
        level,
        freq_khz,
        latency_us: 0,
        power,
    };
    let levels = [level(1, 500_000, 100), level(2, 1_000_000, 400)];
    let Ok(policy) = admit_scmi_domain(&facts, &levels) else {
        return TestResult::Fail("a good domain is not admitted");
    };
    let one = cpus(&[0]);
    if policy.register_energy_model(cpu(0), &one, ScmiPowerScale::BogoWatts)
        != Err(EmError::NotMicrowatts)
    {
        return TestResult::Fail("a power without a unit makes a model");
    }
    if policy
        .register_energy_model(cpu(0), &one, ScmiPowerScale::MilliWatts)
        .is_err()
        || table(0) != [(512, 1953, false), (1024, 3906, false)]
    {
        return TestResult::Fail("milliwatts are not turned into microwatts");
    }
    TestResult::Pass
}
kernel_test_in!("power/energy_model", smoke_energy_model_from_scmi);

fn caps(perf: [u64; 3], freq: [u64; 2]) -> PerfCaps {
    PerfCaps {
        highest_perf: perf[0],
        nominal_perf: perf[1],
        lowest_perf: perf[2],
        lowest_freq: freq[0],
        nominal_freq: freq[1],
        ..PerfCaps::default()
    }
}

/// `cppc_get_cpu_power`, `cppc_get_cpu_cost` and `get_perf_level_count`.
fn smoke_energy_model_from_cppc() -> TestResult {
    let empty = Empty::new();
    let cases = [
        // CPUs with frequencies, of the first and of the second class.
        (
            CppcCpu {
                caps: caps([500, 400, 100], [600, 2000]),
                dmi_max_khz: 0,
                capacity: 512,
                class: 0,
            },
            21,
            [(600_000, 5), (665_334, 6), (2_466_667, 26)],
        ),
        (
            CppcCpu {
                caps: caps([1000, 800, 200], [600, 3000]),
                dmi_max_khz: 0,
                capacity: 1024,
                class: 1,
            },
            42,
            [(600_000, 214), (636_000, 215), (3_800_000, 256)],
        ),
        // Its only frequency is the nominal one.
        (
            CppcCpu {
                caps: caps([255, 128, 30], [800, 800]),
                dmi_max_khz: 0,
                capacity: 430,
                class: 0,
            },
            20,
            [(187_500, 2), (206_250, 3), (1_593_750, 23)],
        ),
    ];
    for (at, (cppc, count, expected)) in cases.iter().enumerate() {
        empty.capacity(&[at], cppc.capacity);
        if cppc::register(cpu(at), &cpus(&[at]), cppc).is_err() {
            return TestResult::Fail("a CPU with a good _CPC has no model");
        }
        let states = perf_domain(cpu(at)).unwrap_or_default().states;
        let some = [states.first(), states.get(1), states.last()];
        let some = some.map(|state| state.map(|state| (state.frequency, state.cost)));
        if states.len() != *count || some != expected.map(Some) {
            return TestResult::Fail("the states are not those of cppc_cpufreq");
        }
    }
    // One state, by the maximum speed in the DMI table.
    let single = CppcCpu {
        caps: caps([300, 300, 300], [0, 0]),
        dmi_max_khz: 2_000_000,
        capacity: 300,
        class: 0,
    };
    let state = single.power(0).map(|state| (state.frequency, state.power));
    if state != Some((2_000_000, 15)) || single.cost(2_000_000) != Some(15) {
        return TestResult::Fail("a _CPC without frequencies is misread");
    }
    // A scale that is too coarse for steps of 20.
    let coarse = CppcCpu {
        caps: caps([10, 8, 2], [0, 0]),
        dmi_max_khz: 3_000_000,
        capacity: 1024,
        class: 0,
    };
    if cppc::register(cpu(4), &cpus(&[4]), &coarse).is_ok() {
        return TestResult::Fail("a scale without steps makes a model");
    }
    TestResult::Pass
}
kernel_test_in!("power/energy_model", smoke_energy_model_from_cppc);

/// `populate_efficiency_class`, `acpi_get_psd` and `acpi_get_psd_map`.
fn smoke_energy_model_groups_acpi_cpus() -> TestResult {
    if squeeze_classes(&[7, 7, 7]).is_some()
        || squeeze_classes(&[40, 3, 255, 3]).as_deref() != Some(&[1, 0, 2, 0][..])
    {
        return TestResult::Fail("efficiency classes are not counted from 0");
    }
    let package = |numbers: &[u64]| {
        let numbers = numbers.iter().map(|&number| Value::Integer(number));
        let numbers = Value::Package(narf_aml::shared_vec_of(numbers.collect::<Vec<_>>()));
        Value::Package(narf_aml::shared_vec_of(alloc::vec![numbers]))
    };
    let psd = |domain: u64, coordination: u64, processors: u64| {
        decode_psd(&package(&[5, 0, domain, coordination, processors]))
    };
    if psd(0, 0xfb, 2).is_some()
        || decode_psd(&package(&[5, 1, 0, 0xfc, 2])).is_some()
        || decode_psd(&package(&[5, 0, 0, 0xfc])).is_some()
    {
        return TestResult::Fail("a _PSD that makes no sense is taken");
    }
    let good = [
        psd(1, 0xfc, 2),
        psd(1, 0xfc, 2),
        // They do not agree on how many they are.
        psd(2, 0xfe, 2),
        psd(2, 0xfe, 3),
        Some(Psd::default()),
    ];
    let good: Option<Vec<Psd>> = good.into_iter().collect();
    let Some(good) = good else {
        return TestResult::Fail("a good _PSD is refused");
    };
    let sharing = |cpu: usize| {
        let shared = shared_cpus(cpu, &good);
        shared.map(|(cpus, shared)| (cpus.low_u64(), shared))
    };
    let expected = [
        Some((0b11, Shared::All)),
        Some((0b11, Shared::All)),
        None,
        None,
        Some((0b10000, Shared::None)),
    ];
    if [0, 1, 2, 3, 4].map(sharing) != expected {
        return TestResult::Fail("the CPUs are not in the domains of the _PSD");
    }
    TestResult::Pass
}
kernel_test_in!("power/energy_model", smoke_energy_model_groups_acpi_cpus);
