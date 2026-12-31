// SPDX-License-Identifier: GPL-2.0-or-later
// SPDX-FileCopyrightText: NARF contributors
// Linux kernel credits: see LICENSES.md.

//! Smokes for scmi-cpufreq, against the scripted firmware of `scmi_tests.rs`: the
//! domains of the CPUs, their frequencies by message and through fast channels, the
//! limits that the firmware sets, and firmware that is called.

use alloc::format;
use alloc::sync::Arc;
use alloc::vec::Vec;
use core::sync::atomic::{AtomicU32, AtomicU64, Ordering};

use narf_bus::of_cpu::FdtBuilder;
use narf_firmware::scmi::{protocol, smt_frame, MessageHeader, MessageType, ScmiClient, ScmiError};
use narf_firmware::scmi::{Status, SMT_CHANNEL_FREE};
use narf_firmware::scmi_perf::perf_event;
use narf_kernel_test::{kernel_test_in, TestResult};
use narf_lib::sync::IrqSafeSpinLock;
use narf_power::cpufreq_policy::bench::Bench;
use narf_power::cpufreq_policy::CpuFreqError;
use narf_power::energy_model;
use narf_scheduler::FreqHint;

use super::cpufreq::ScmiCpufreq;
use super::notify::Receiver;
use super::perf::Performance;
use super::perf_ops::FastWindow;
use super::smc::{Arguments, Call, Firmware};
use super::tests::{
    peer_factory, PeerChannel, PeerDoorbell, PeerLevel, PeerPerformance, ScpPeer, FAST_CHANNELS,
    FAST_DOORBELLS,
};
use super::*;

const PERFORMANCE: u32 = 0x30;
const OTHER: u32 = 0x31;
const TABLE: u32 = 0x32;

/// A tree whose performance node is also a clock and a power domain provider.
/// `cpus` writes the properties of the CPUs, which have the affinities from 0.
fn performance_tree(cpus: &[&dyn Fn(&mut FdtBuilder)]) -> Vec<u8> {
    let mut b = FdtBuilder::new();
    b.cells("#address-cells", &[2]).cells("#size-cells", &[1]);
    b.begin("mailbox@40000000");
    b.cells("#mbox-cells", &[1]).cells("phandle", &[1]);
    b.end();
    b.begin("scmi-shmem@60000000");
    b.cells("reg", &[0, 0x6000_0000, 0x200])
        .cells("phandle", &[2]);
    b.end();
    b.begin("other");
    b.cells("#clock-cells", &[1])
        .cells("#power-domain-cells", &[2]);
    b.cells("phandle", &[OTHER]);
    b.end();
    b.begin("opp-table");
    b.prop("opp-shared", &[]).cells("phandle", &[TABLE]);
    b.end();
    b.begin("firmware").begin("scmi");
    b.string("compatible", "arm,scmi");
    b.cells("mboxes", &[1, 0]).cells("shmem", &[2]);
    b.cells("#address-cells", &[1]).cells("#size-cells", &[0]);
    b.begin("protocol@13");
    b.cells("reg", &[u32::from(protocol::PERFORMANCE)]);
    b.cells("#clock-cells", &[1])
        .cells("#power-domain-cells", &[1]);
    b.cells("phandle", &[PERFORMANCE]);
    b.end().end().end();
    b.begin("cpus");
    b.cells("#address-cells", &[1]).cells("#size-cells", &[0]);
    for (at, properties) in cpus.iter().enumerate() {
        b.begin(&format!("cpu@{at}"));
        b.string("device_type", "cpu").cells("reg", &[at as u32]);
        properties(&mut b);
        b.end();
    }
    b.end();
    b.finish()
}

/// A CPU in the domain `domain`.
fn in_domain(domain: u32) -> impl Fn(&mut FdtBuilder) {
    move |b| {
        b.cells("clocks", &[PERFORMANCE, domain]);
    }
}

// ── The machine ────────────────────────────────────────────────────

/// Memory of the firmware, and its registers: the values by address.
#[derive(Debug)]
struct Memory(IrqSafeSpinLock<Vec<(u64, u64)>>);

impl Memory {
    fn get(&self, address: u64) -> u64 {
        let words = self.0.lock();
        let found = words.iter().find(|(at, _)| *at == address);
        found.map_or(0, |(_, value)| *value)
    }

    fn set(&self, address: u64, value: u64) {
        let mut words = self.0.lock();
        match words.iter_mut().find(|(at, _)| *at == address) {
            Some(word) => word.1 = value,
            None => words.push((address, value)),
        }
    }
}

#[derive(Debug)]
struct Window {
    memory: Arc<Memory>,
    address: u64,
}

impl FastWindow for Window {
    fn read(&self, offset: usize, _width: usize) -> u64 {
        self.memory.get(self.address + offset as u64)
    }

    fn write(&self, offset: usize, _width: usize, value: u64) {
        self.memory.set(self.address + offset as u64, value);
    }
}

/// The mailbox of the channel on which the firmware speaks.
struct Bell {
    received: IrqSafeSpinLock<Option<Received>>,
    /// How often the kernel rang back.
    answers: AtomicU32,
}

impl core::fmt::Debug for Bell {
    fn fmt(&self, f: &mut core::fmt::Formatter<'_>) -> core::fmt::Result {
        f.debug_struct("Bell").finish_non_exhaustive()
    }
}

impl MailboxDoorbell for Bell {
    fn ring(&self, _specifier: &[u32]) -> Result<(), ScmiError> {
        self.answers.fetch_add(1, Ordering::Relaxed);
        Ok(())
    }

    fn listen(&self, _specifier: &[u32], received: Received) -> Result<(), ScmiError> {
        *self.received.lock() = Some(received);
        Ok(())
    }
}

/// CPUs whose performance the scripted firmware controls.
struct Machine {
    bench: Bench,
    peer: Arc<ScpPeer>,
    memory: Arc<Memory>,
    bell: Arc<Bell>,
    /// Where the firmware speaks.
    speaks: Arc<ScpPeer>,
}

/// What the kernel found, the node of the protocol, the firmware, and its memory.
type Found = (Performance, perf::PerfNode, Arc<ScpPeer>, Arc<Memory>);

/// The performance protocol of firmware that says `performance`, for the CPUs of
/// `blob`.
fn discover(blob: &[u8], performance: PeerPerformance) -> Result<Found, &'static str> {
    let node = parse_dt(blob, "/firmware/scmi").map_err(|_| "the tree is not parsed")?;
    let peer = ScpPeer::new(alloc::vec![protocol::PERFORMANCE]);
    peer.inner.lock().performance = performance;
    let report = bind(&node, peer_factory(&peer)).map_err(|_| "the node is not bound")?;
    let (Some(mut found), Some(node)) = (report.performance, node.performance) else {
        return Err("no performance domains are found");
    };
    let memory = Arc::new(Memory(IrqSafeSpinLock::new(Vec::new())));
    found.open_fast_channels(&|address, _| {
        Some(Arc::new(Window {
            memory: memory.clone(),
            address,
        }))
    });
    Ok((found, node, peer, memory))
}

impl Machine {
    fn new(blob: &[u8], performance: PeerPerformance) -> Result<Self, &'static str> {
        let (performance, node, peer, memory) = discover(blob, performance)?;
        let driver = ScmiCpufreq::new(performance, &node, &|affinity| {
            (affinity < 8).then(|| Bench::cpu(affinity as usize))
        });
        let driver = driver.ok_or("the CPUs are not found")?;
        let bell = Arc::new(Bell {
            received: IrqSafeSpinLock::new(None),
            answers: AtomicU32::new(0),
        });
        let speaks = ScpPeer::new(Vec::new());
        let receiver = Receiver {
            channel: Arc::new(PeerChannel(speaks.clone())),
            mailbox: (bell.clone(), Vec::new()),
            answer: (bell.clone(), Vec::new()),
        };
        let listens = driver.listen(receiver);
        listens.map_err(|_| "nobody listens to the firmware")?;
        Ok(Self {
            bench: Bench::new(Arc::new(driver)),
            peer,
            memory,
            bell,
            speaks,
        })
    }

    /// What the domain does.
    fn now(&self, domain: usize) -> PeerLevel {
        self.peer.inner.lock().performance.now[domain]
    }

    /// The firmware sends a notification, and wants to know when it is read.
    fn tell(&self, message: u8, words: &[u32]) {
        let header = MessageHeader {
            message_id: message,
            message_type: MessageType::Notification,
            protocol_id: protocol::PERFORMANCE,
            token: 0,
        };
        let mut frame = Vec::from(header.pack().to_le_bytes());
        frame.extend(words.iter().flat_map(|word| word.to_le_bytes()));
        let _ = smt_frame(&frame, true, &mut self.speaks.inner.lock().channel);
        let received = self.bell.received.lock().clone();
        if let Some(received) = received {
            received();
        }
    }

    /// The channel is free for the next message.
    fn is_read(&self) -> bool {
        self.speaks.inner.lock().channel[4..8] == SMT_CHANNEL_FREE.to_le_bytes()
    }

    /// The energy model of the CPU at `at`: its CPUs, one bit each, and the frequency
    /// and the power of its states.
    fn model(&self, at: usize) -> Option<(u64, Vec<(u64, u64)>)> {
        let model = energy_model::perf_domain(Bench::cpu(at))?;
        let first = Bench::cpu(0) as usize;
        let cpus = model.cpus.iter().map(|cpu| 1u64 << (cpu - first));
        let states = model.states.iter();
        let states = states.map(|state| (state.frequency, state.power));
        Some((cpus.sum(), states.collect()))
    }

    /// Have the `userspace` governor of the CPU at `at` keep `khz`.
    fn set_speed(&self, at: usize, khz: u32) -> bool {
        let speed = format!("{khz}\n");
        self.bench
            .write(at, "scaling_governor", "userspace")
            .is_ok()
            && self.bench.write(at, "scaling_setspeed", &speed).is_ok()
    }
}

impl Drop for Machine {
    fn drop(&mut self) {
        // The mailbox and who listens to it hold each other.
        let received = self.bell.received.lock().take();
        drop(received);
    }
}

/// Domains 0 and 1 of firmware of version 3. The first has a level above the
/// sustained one, and for the second the firmware does not say what a level is.
fn two_domains(attributes: u32) -> PeerPerformance {
    PeerPerformance {
        version: 0x3_0000,
        power_scale: 1 << 16,
        domains: alloc::vec![
            // A step of the level is a MHz.
            (
                [attributes, 100, 1_000_000, 1000],
                alloc::vec![
                    [500, 100, 5, 0, 0],
                    [250, 40, 5, 0, 0],
                    // The firmware repeats itself.
                    [500, 999, 5, 0, 0],
                    [1200, 700, 7, 0, 0],
                    [1000, 400, 5, 0, 0],
                ],
            ),
            // kHz.
            (
                [attributes, 0, 0, 0],
                alloc::vec![[600_000, 7, 0, 0, 0], [1_200_000, 21, 0, 0, 0]],
            ),
        ],
        now: alloc::vec![
            PeerLevel {
                level: 500,
                limits: (250, 1200),
                ..PeerLevel::default()
            },
            PeerLevel {
                level: 600_000,
                limits: (600_000, 1_200_000),
                ..PeerLevel::default()
            },
        ],
        ..PeerPerformance::default()
    }
}

/// `SUPPORTS_SET_LIMITS`, `SUPPORTS_SET_PERF_LVL` and `SUPPORTS_PERF_LIMIT_NOTIFY`.
const SETS_AND_TELLS: u32 = 7 << 29;
const FAST: u32 = 1 << 27;

// ── Smokes ─────────────────────────────────────────────────────────

/// `scmi_cpu_domain_id`, `scmi_get_sharing_cpus`, `scmi_cpufreq_init`,
/// `scmi_cpufreq_register_em` and `scmi_cpufreq_set_target`.
fn smoke_scmi_cpufreq_domains_of_cpus() -> TestResult {
    let by_clock = in_domain(0);
    let by_power_domain = |b: &mut FdtBuilder| {
        b.cells("clocks", &[OTHER, 0]);
        b.cells("power-domains", &[OTHER, 7, 7, PERFORMANCE, 1]);
        b.prop("power-domain-names", b"psci\0perf\0");
    };
    // Its clock is not the firmware's.
    let elsewhere = |b: &mut FdtBuilder| {
        b.cells("clocks", &[OTHER, 1]);
    };
    let blob = performance_tree(&[&by_clock, &by_power_domain, &elsewhere, &by_clock]);
    let machine = match Machine::new(&blob, two_domains(SETS_AND_TELLS)) {
        Ok(machine) => machine,
        Err(why) => return TestResult::Fail(why),
    };
    let bench = &machine.bench;
    if [0, 1, 3].into_iter().any(|at| bench.online(at).is_err()) {
        return TestResult::Fail("the CPUs get no policy");
    }
    if bench.online(2) != Err(CpuFreqError::NoSuchCpu) {
        return TestResult::Fail("a CPU of another clock gets a policy");
    }
    let both = format!("{} {}\n", Bench::cpu(0), Bench::cpu(3));
    let shown = [
        (0, "scaling_driver", "scmi\n"),
        (0, "related_cpus", both.as_str()),
        (
            0,
            "scaling_available_frequencies",
            "250000 500000 1000000 \n",
        ),
        (0, "scaling_boost_frequencies", "1200000 \n"),
        (0, "cpuinfo_transition_latency", "7000\n"),
        (0, "cpuinfo_max_freq", "1000000\n"),
        (0, "cpuinfo_cur_freq", "500000\n"),
        (1, "scaling_available_frequencies", "600000 1200000 \n"),
        // `CPUFREQ_DEFAULT_TRANSITION_LATENCY_NS`.
        (1, "cpuinfo_transition_latency", "1000000\n"),
        (1, "cpuinfo_cur_freq", "600000\n"),
    ];
    for (at, file, expected) in shown {
        if !bench.shows(at, file, expected) {
            return TestResult::Fail("a file does not show what Linux's does");
        }
    }
    // The rate limit of the domain, or one and a half times the latency.
    let rate_limit = |at| {
        let governor = bench.dir(Some(at))?.get_child("schedutil")?;
        governor.attr_show_result("rate_limit_us").ok()
    };
    if rate_limit(0).as_deref() != Some("100\n") || rate_limit(1).as_deref() != Some("1500\n") {
        return TestResult::Fail("the governors do not wait as long as Linux's");
    }
    // Milliwatts become microwatts.
    let models = [
        (
            0b1001,
            alloc::vec![
                (250_000, 40_000),
                (500_000, 100_000),
                (1_000_000, 400_000),
                (1_200_000, 700_000),
            ],
        ),
        (0b10, alloc::vec![(600_000, 7_000), (1_200_000, 21_000)]),
    ];
    let [first, second] = models.map(Some);
    if machine.model(0) != first || machine.model(3) != first || machine.model(1) != second {
        return TestResult::Fail("the energy models are not Linux's");
    }
    // One message for each change.
    if !machine.set_speed(0, 700_000)
        || machine.now(0).level != 1000
        || !machine.set_speed(1, 1_200_000)
        || machine.now(1).level != 1_200_000
        || !bench.shows(0, "scaling_cur_freq", "1000000\n")
    {
        return TestResult::Fail("the firmware does not get the level of a frequency");
    }
    let boost = bench.dir(None);
    let boost = boost.and_then(|dir| dir.attr_store("boost", b"1"));
    if boost != Some(Ok(()))
        || !machine.set_speed(0, 1_200_000)
        || machine.now(0).level != 1200
        || !bench.shows(0, "cpuinfo_cur_freq", "1200000\n")
    {
        return TestResult::Fail("boost does not go above the sustained level");
    }
    TestResult::Pass
}
kernel_test_in!("drivers/platform/scmi", smoke_scmi_cpufreq_domains_of_cpus);

/// `scmi_cpufreq_init` where the firmware has a domain for each CPU and the
/// devicetree says that they share their levels, with the levels of version 4.
fn smoke_scmi_cpufreq_shared_levels() -> TestResult {
    let shared = |domain: u32| {
        move |b: &mut FdtBuilder| {
            b.cells("clocks", &[PERFORMANCE, domain]);
            b.cells("operating-points-v2", &[TABLE]);
        }
    };
    let (first, second) = (shared(0), shared(1));
    // The firmware has no such domain.
    let unknown = in_domain(2);
    let blob = performance_tree(&[&first, &second, &unknown]);
    // The level is not a frequency here, whatever the sustained one says.
    let domain = (
        [(1 << 30) | (1 << 25), 0, 2_000_000, 20],
        alloc::vec![
            [10, 3000, 5, 900_000, 0],
            [20, 8000, 5, 2_000_000, 1],
            // The index is taken.
            [30, 9000, 5, 3_000_000, 1],
        ],
    );
    let performance = PeerPerformance {
        version: 0x4_0000,
        power_scale: 1 << 17,
        domains: alloc::vec![domain.clone(), domain],
        now: alloc::vec![PeerLevel::default(); 2],
        ..PeerPerformance::default()
    };
    let machine = match Machine::new(&blob, performance) {
        Ok(machine) => machine,
        Err(why) => return TestResult::Fail(why),
    };
    let bench = &machine.bench;
    if bench.online(0).is_err() || bench.online(1).is_err() || bench.dir(Some(1)).is_none() {
        return TestResult::Fail("not every domain gets a policy");
    }
    if bench.online(2) != Err(CpuFreqError::NoBackend) {
        return TestResult::Fail("a domain that is not there gets a policy");
    }
    let model = Some((0b11, alloc::vec![(900_000, 3000), (2_000_000, 8000)]));
    if machine.model(0) != model || machine.model(1) != model {
        return TestResult::Fail("CPUs that share their levels do not share a model");
    }
    // The level goes by its index, and only to the domain of the CPU.
    if !machine.set_speed(1, 2_000_000)
        || (machine.now(0).level, machine.now(1).level) != (0, 1)
        || !bench.shows(1, "cpuinfo_cur_freq", "2000000\n")
        || !bench.shows(0, "cpuinfo_cur_freq", "900000\n")
    {
        return TestResult::Fail("a level is not asked for by its index");
    }
    TestResult::Pass
}
kernel_test_in!("drivers/platform/scmi", smoke_scmi_cpufreq_shared_levels);

/// `scmi_common_fastchannel_init`, `scmi_common_fastchannel_db_ring` and
/// `scmi_cpufreq_fast_switch`.
fn smoke_scmi_cpufreq_fast_channels() -> TestResult {
    let (first, second) = (in_domain(0), in_domain(1));
    let blob = performance_tree(&[&first, &second]);
    let performance = PeerPerformance {
        fast: true,
        // Those of the second domain cannot be used.
        broken: 0b10,
        // Bogo watts give no energy model.
        power_scale: 0,
        ..two_domains(SETS_AND_TELLS | FAST)
    };
    let machine = match Machine::new(&blob, performance) {
        Ok(machine) => machine,
        Err(why) => return TestResult::Fail(why),
    };
    let (bench, memory) = (&machine.bench, &machine.memory);
    let (level, doorbell) = (u64::from(FAST_CHANNELS), u64::from(FAST_DOORBELLS));
    memory.set(level, 500);
    memory.set(doorbell, 0xff);
    if bench.online(0).is_err() || bench.online(1).is_err() {
        return TestResult::Fail("the CPUs get no policy");
    }
    if machine.model(0).is_some() {
        return TestResult::Fail("power without a unit gives an energy model");
    }
    let rings = || machine.peer.inner.lock().rings;
    let before = rings();
    // (when in us, frequency wanted, level then). The channel wants 20 us between two.
    let steps = [
        (1000, 900_000, 1000),
        (1019, 300_000, 1000),
        (1020, 300_000, 500),
        (2000, 100_000, 250),
    ];
    for (us, khz, expected) in steps {
        bench.hint(0, FreqHint::TargetKhz(khz));
        if !bench.update(0, us * 1000, false) || memory.get(level) != expected {
            return TestResult::Fail("schedutil does not set the level through the channel");
        }
    }
    // It sets its own bit, and keeps those that are not its.
    if memory.get(doorbell) != 0xf1 {
        return TestResult::Fail("the doorbell of the channel does not ring as in Linux");
    }
    if !bench.shows(0, "cpuinfo_cur_freq", "250000\n") || rings() != before {
        return TestResult::Fail("a fast channel sends messages");
    }
    // Without the channel the policy's task sends the message.
    bench.hint(1, FreqHint::TargetKhz(1_200_000));
    if !bench.update(1, 3_000_000_000, false)
        || machine.now(1).level != 1_200_000
        || memory.get(level + 0x100) != 0
    {
        return TestResult::Fail("a domain without a fast channel gets no message");
    }
    TestResult::Pass
}
kernel_test_in!("drivers/platform/scmi", smoke_scmi_cpufreq_fast_channels);

/// `scmi_limit_notify_cb`, `scmi_rx_callback` and `mailbox_clear_channel`, and what
/// `scmi_cpufreq_exit` and a new `scmi_cpufreq_init` do.
fn smoke_scmi_cpufreq_limits_of_firmware() -> TestResult {
    let blob = performance_tree(&[&in_domain(0)]);
    let machine = match Machine::new(&blob, two_domains(SETS_AND_TELLS)) {
        Ok(machine) => machine,
        Err(why) => return TestResult::Fail(why),
    };
    let bench = &machine.bench;
    if bench.online(0).is_err() || !machine.now(0).tells || machine.now(1).tells {
        return TestResult::Fail("the firmware is not asked to tell of the limits");
    }
    if !machine.set_speed(0, 1_000_000) || machine.now(0).level != 1000 {
        return TestResult::Fail("the policy does not start");
    }
    let limits = perf_event::LIMITS_CHANGED;
    // (message, words, the level then). The words are the agent, the domain, and the
    // highest and the lowest level.
    let steps: [(u8, &[u32], u32); 6] = [
        (limits, &[0, 0, 500, 250], 500),
        // Not one of the levels: the next lower one.
        (limits, &[0, 0, 400, 250], 250),
        (limits, &[0, 0, 1000, 250], 1000),
        // Another domain, another event, and too short a one.
        (limits, &[0, 1, 500, 250], 1000),
        (perf_event::LEVEL_CHANGED, &[0, 0, 500, 0], 1000),
        (limits, &[0, 0, 500], 1000),
    ];
    for (at, (message, words, level)) in steps.into_iter().enumerate() {
        let before = machine.now(0).level;
        machine.tell(message, words);
        // The interrupt only notes it.
        if machine.now(0).level != before {
            return TestResult::Fail("a message goes out in the interrupt");
        }
        bench.work(0);
        if machine.now(0).level != level {
            return TestResult::Fail("the policy does not follow the firmware's limits");
        }
        let answers = machine.bell.answers.load(Ordering::Relaxed);
        if !machine.is_read() || answers as usize != at + 1 {
            return TestResult::Fail("the firmware does not get its channel back");
        }
    }
    machine.tell(limits, &[0, 0, 500, 250]);
    bench.work(0);
    if !bench.shows(0, "scaling_max_freq", "500000\n") {
        return TestResult::Fail("the limit does not show");
    }
    bench.offline(0);
    if machine.now(0).tells {
        return TestResult::Fail("a policy without CPUs wants to hear of limits");
    }
    if bench.online(0).is_err()
        || !machine.now(0).tells
        || !bench.shows(0, "scaling_max_freq", "1000000\n")
    {
        return TestResult::Fail("a policy does not come back as in Linux");
    }
    TestResult::Pass
}
kernel_test_in!(
    "drivers/platform/scmi",
    smoke_scmi_cpufreq_limits_of_firmware
);

/// `scmi_perf_limits_set` and `scmi_perf_limits_get`, by message and by channel.
fn smoke_scmi_performance_limits() -> TestResult {
    let blob = performance_tree(&[&in_domain(0), &in_domain(1)]);
    let status = |status| Err(ScmiError::Status(status));
    let (mut found, _, peer, _) = match discover(&blob, two_domains(SETS_AND_TELLS)) {
        Ok(found) => found,
        Err(why) => return TestResult::Fail(why),
    };
    if found.limits(0) != Ok((250, 1200))
        || found.set_limits(0, (500, 1000)) != Ok(())
        || peer.inner.lock().performance.now[0].limits != (500, 1000)
        // Both 0 has no meaning since version 3.
        || found.set_limits(0, (0, 0)) != status(Status::InvalidParameters)
        || found.set_limits(2, (500, 1000)) != status(Status::InvalidParameters)
    {
        return TestResult::Fail("the limits do not go by message as in Linux");
    }
    // Levels that go by an index.
    found.domains[0].level_indexing = true;
    for (at, level) in found.domains[0].levels.iter_mut().enumerate() {
        level.level_index = at as u32 + 7;
    }
    if found.set_limits(0, (250, 1200)) != Ok(())
        || peer.inner.lock().performance.now[0].limits != (7, 10)
        || found.limits(0) != Ok((250, 1200))
        || found.set_limits(0, (300, 1200)) != status(Status::OutOfRange)
    {
        return TestResult::Fail("limits do not go by the index of a level");
    }
    let refuses = two_domains(FAST);
    let refused = discover(&blob, refuses).map(|(found, ..)| found.set_limits(0, (250, 500)));
    if refused != Ok(status(Status::NotSupported)) {
        return TestResult::Fail("limits are set though the firmware refuses");
    }
    let fast = PeerPerformance {
        fast: true,
        ..two_domains(SETS_AND_TELLS | FAST)
    };
    let (found, _, peer, memory) = match discover(&blob, fast) {
        Ok(found) => found,
        Err(why) => return TestResult::Fail(why),
    };
    let window = u64::from(FAST_CHANNELS) + 0x100 + 0x10;
    let doorbell = u64::from(FAST_DOORBELLS) + 4;
    if found.set_limits(1, (600_000, 600_001)) != Ok(())
        || (memory.get(window), memory.get(window + 4)) != (600_001, 600_000)
        || memory.get(doorbell) != 0b10
        || found.limits(1) != Ok((600_000, 600_001))
        || peer.inner.lock().performance.now[1].limits != (600_000, 1_200_000)
    {
        return TestResult::Fail("the limits do not go through the fast channel");
    }
    TestResult::Pass
}
kernel_test_in!("drivers/platform/scmi", smoke_scmi_performance_limits);

// ── The transports in the tree ─────────────────────────────────────

/// A node `/firmware/scmi` with these properties, two windows of shared memory with
/// the phandles 2 and 3, and a mailbox with two cells and the phandle 1.
fn transport_tree(properties: &dyn Fn(&mut FdtBuilder)) -> Vec<u8> {
    let mut b = FdtBuilder::new();
    b.cells("#address-cells", &[2]).cells("#size-cells", &[1]);
    b.begin("mailbox@40000000");
    b.cells("#mbox-cells", &[2]).cells("phandle", &[1]);
    b.end();
    for (name, base, phandle) in [
        ("scmi-shmem@60000000", 0x6000_0000, 2),
        ("scmi-shmem@60000200", 0x6000_0200, 3),
    ] {
        b.begin(name);
        b.cells("reg", &[0, base, 0x200])
            .cells("phandle", &[phandle]);
        b.end();
    }
    b.begin("firmware").begin("scmi");
    b.cells("#address-cells", &[1]).cells("#size-cells", &[0]);
    properties(&mut b);
    b.end().end();
    b.finish()
}

/// `mailbox_chan_validate`: which mailbox and which memory is for which direction, and
/// `scmi_chan_setup`: a protocol has one channel.
fn smoke_scmi_mailboxes_of_each_direction() -> TestResult {
    let parse = |mboxes: &[u32], shmem: &[u32]| {
        let blob = transport_tree(&|b| {
            b.string("compatible", "arm,scmi");
            b.cells("mboxes", mboxes).cells("shmem", shmem);
        });
        parse_dt(&blob, "/firmware/scmi").map(|node| node.channel)
    };
    let channel = |doorbell: u32| MboxSpecifier {
        controller_phandle: 1,
        specifier: alloc::vec![0, doorbell],
    };
    // The mailbox for what the firmware says, and the one for the answer to that.
    let received = |channel: Result<ChannelDesc, DtError>| {
        channel.map(|channel| {
            let receive = channel.receive?;
            Some((receive.mbox, receive.answer, receive.shmem.phys))
        })
    };
    let (one, two) = ([1, 0, 10], [1, 0, 10, 1, 0, 11]);
    let three = [1, 0, 10, 1, 0, 11, 1, 0, 12];
    let four = [1, 0, 10, 1, 0, 11, 1, 0, 12, 1, 0, 13];
    let second = 0x6000_0200;
    let cases = [
        (&one[..], &[2][..], Ok(None)),
        // The other one is for the answers of the firmware.
        (&two[..], &[2][..], Ok(None)),
        (&two[..], &[2, 3][..], Ok(Some((channel(11), None, second)))),
        (
            &three[..],
            &[2, 3][..],
            Ok(Some((channel(12), None, second))),
        ),
        (
            &four[..],
            &[2, 3][..],
            Ok(Some((channel(12), Some(channel(13)), second))),
        ),
        (&one[..], &[2, 3][..], Err(DtError::BadMboxes)),
        (&three[..], &[2][..], Err(DtError::BadMboxes)),
        (&two[..], &[2, 2][..], Err(DtError::BadShmem)),
        (&two[..5], &[2][..], Err(DtError::BadMboxes)),
    ];
    for (mboxes, shmem, expected) in cases {
        if received(parse(mboxes, shmem)) != expected {
            return TestResult::Fail("a mailbox is not used for what Linux uses it for");
        }
    }
    let twice = transport_tree(&|b| {
        b.string("compatible", "arm,scmi");
        b.cells("mboxes", &one).cells("shmem", &[2]);
        for name in ["protocol@13", "protocol@113"] {
            b.begin(name);
            b.cells("reg", &[u32::from(protocol::PERFORMANCE)]);
            b.end();
        }
    });
    if parse_dt(&twice, "/firmware/scmi") != Err(DtError::ProtocolTwice) {
        return TestResult::Fail("a protocol has two channels");
    }
    let first = parse(&four, &[2, 3]);
    let first = first.map(|first| (first.doorbell, first.shmem.phys));
    if first != Ok((Doorbell::Mailbox(channel(10)), 0x6000_0000)) {
        return TestResult::Fail("the messages do not go to the first mailbox");
    }
    TestResult::Pass
}
kernel_test_in!(
    "drivers/platform/scmi",
    smoke_scmi_mailboxes_of_each_direction
);

/// Firmware that is called, and with what.
static CALLED: IrqSafeSpinLock<Option<Arc<ScpPeer>>> = IrqSafeSpinLock::new(None);
static LAST_CALL: [AtomicU64; 3] = [const { AtomicU64::new(0) }; 3];

fn call_firmware(function: u32, arguments: [u64; 2]) -> u64 {
    let [first, second] = arguments;
    for (at, value) in [u64::from(function), first, second].into_iter().enumerate() {
        LAST_CALL[at].store(value, Ordering::Relaxed);
    }
    let called = CALLED.lock().clone();
    match called {
        Some(peer) => PeerDoorbell(peer).ring(&[]).map_or(u64::MAX, |()| 0),
        None => u64::MAX,
    }
}

/// `smc_chan_setup` and `smc_send_message`.
fn smoke_scmi_firmware_that_is_called() -> TestResult {
    let parse = |compatible: &str, function: Option<u32>| {
        let blob = transport_tree(&|b| {
            b.string("compatible", compatible).cells("shmem", &[3]);
            if let Some(function) = function {
                b.cells("arm,smc-id", &[function]);
            }
        });
        parse_dt(&blob, "/firmware/scmi").map(|node| node.channel)
    };
    if parse(smc::COMPATIBLE, None) != Err(DtError::BadSmcId) {
        return TestResult::Fail("firmware without a function is called");
    }
    let shmem = Shmem {
        phys: 0x6000_0200,
        size: 0x200,
    };
    let peer = ScpPeer::new(alloc::vec![protocol::PERFORMANCE]);
    let capability = 0x1122_3344_5566_7788u64;
    {
        let mut inner = peer.inner.lock();
        let end = inner.channel.len();
        inner.channel[end - 8..].copy_from_slice(&capability.to_le_bytes());
    }
    let channel = Arc::new(PeerChannel(peer.clone()));
    let kinds = [
        (smc::COMPATIBLE, Arguments::None, [0, 0]),
        (smc::COMPATIBLE_PARAM, Arguments::Memory, [0x6_0000, 0x200]),
        (smc::COMPATIBLE_QCOM, Arguments::Capability, [capability, 0]),
    ];
    for (compatible, arguments, expected) in kinds {
        let call = Call {
            function: 0x8200_0010,
            arguments,
        };
        let described = ChannelDesc {
            doorbell: Doorbell::Smc(call),
            shmem,
            receive: None,
        };
        if parse(compatible, Some(call.function)) != Ok(described) {
            return TestResult::Fail("the call is not read from the tree");
        }
        let firmware = Firmware::with(call, &shmem, &*channel, call_firmware);
        let transport = SmtMailboxTransport::new(channel.clone(), Arc::new(firmware), Vec::new());
        let mut client = ScmiClient::new(transport);
        // Nobody has the function: the next message must not wait for this one.
        let refused = client.discover_base();
        *CALLED.lock() = Some(peer.clone());
        let answered = client.discover_base();
        *CALLED.lock() = None;
        if refused != Err(ScmiError::Status(Status::NotSupported)) || answered.is_err() {
            return TestResult::Fail("called firmware does not answer");
        }
        let last = [0, 1, 2].map(|at: usize| LAST_CALL[at].load(Ordering::Relaxed));
        if last != [0x8200_0010, expected[0], expected[1]] {
            return TestResult::Fail("the firmware is not told which channel is meant");
        }
    }
    TestResult::Pass
}
kernel_test_in!("drivers/platform/scmi", smoke_scmi_firmware_that_is_called);
