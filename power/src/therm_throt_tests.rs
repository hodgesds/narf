// SPDX-License-Identifier: GPL-2.0-or-later
// SPDX-FileCopyrightText: NARF contributors
// Linux kernel credits: see LICENSES.md.

//! The thermal interrupt with made up registers and times. The expected numbers
//! come from the functions of Linux's therm_throt.c, run with the same input.

use core::sync::atomic::AtomicU64;

use narf_kernel_test::{kernel_test_in, TestResult};
use narf_lib::percpu::MAX_CPUS;

use super::*;

/// A CPU of today: everything but HFI and directed interrupts.
const FULL: Features = Features {
    supported: true,
    tm2: true,
    power_limit: true,
    package: true,
    hwp: true,
    hfi: false,
    directed: false,
};

/// One that has its package's interrupts directed.
const DIRECTS: Features = Features {
    directed: true,
    ..FULL
};

/// The registers that the interrupt uses, which take a value as it is.
#[derive(Default)]
struct Fake {
    therm_interrupt: AtomicU64,
    therm_status: AtomicU64,
    misc_enable: AtomicU64,
    package_interrupt: AtomicU64,
    package_status: AtomicU64,
}

impl Fake {
    fn register(&self, msr: u32) -> &AtomicU64 {
        match msr {
            0x19b => &self.therm_interrupt,
            0x19c => &self.therm_status,
            0x1a0 => &self.misc_enable,
            0x1b2 => &self.package_interrupt,
            _ => &self.package_status,
        }
    }
}

impl Msrs for Fake {
    fn read(&self, msr: u32) -> Option<u64> {
        Some(self.register(msr).load(Ordering::Relaxed))
    }

    fn write(&self, msr: u32, value: u64) {
        self.register(msr).store(value, Ordering::Relaxed);
    }
}

/// A status register: `below` degrees under the limit.
fn status(below: u8, bits: u64) -> u64 {
    (u64::from(below) << 16) | bits
}

/// A CPU that is online, with `features`.
fn online(features: Features) -> Cpu {
    let cpu = Cpu::new(0);
    {
        let mut state = cpu.state.lock();
        state.features = features;
        state.online = true;
    }
    cpu
}

/// `intel_thermal_supported`, and the bits of CPUID.
fn smoke_therm_throt_reads_the_features() -> TestResult {
    const EDX: u32 = (1 << 9) | (1 << 22) | (1 << 29);
    const POWER: u32 = (1 << 4) | (1 << 6) | (1 << 7);
    if Features::decode(true, 1 << 8, EDX, POWER) != FULL {
        return TestResult::Fail("a CPU with everything is not recognised");
    }
    let hfi = Features::decode(true, 0, EDX, 1 << 19);
    if !hfi.hfi || hfi.tm2 || hfi.power_limit || hfi.package || hfi.hwp || hfi.directed {
        return TestResult::Fail("the bits of CPUID are mixed up");
    }
    let directed = Features::decode(true, 1 << 8, EDX, POWER | (1 << 24));
    if directed != DIRECTS {
        return TestResult::Fail("a CPU that directs the interrupts is not recognised");
    }
    // An emulated CPU has the ACPI bit, but not that of the thermal monitor.
    for (intel, edx) in [
        (false, EDX),
        (true, EDX & !(1 << 29)),
        (true, EDX & !(1 << 22)),
        (true, EDX & !(1 << 9)),
    ] {
        if Features::decode(intel, 1 << 8, edx, POWER).supported {
            return TestResult::Fail("a CPU without thermal monitoring is taken for one with it");
        }
    }
    TestResult::Pass
}
kernel_test_in!("power/therm_throt", smoke_therm_throt_reads_the_features);

/// `thermal_intr_init_core_clear_mask`, `thermal_intr_init_pkg_clear_mask` and
/// `thermal_clear_package_intr_status`.
fn smoke_therm_throt_clears_only_what_it_may() -> TestResult {
    let none = Features::default();
    let tm2 = Features { tm2: true, ..none };
    let package = Features {
        package: true,
        ..none
    };
    let hfi = Features { hfi: true, ..FULL };
    for (features, core, whole) in [
        (none, 0x2a, 0),
        (tm2, 0x2aa, 0),
        (package, 0x2a, 0xaaa),
        (FULL, 0xaaaa, 0xaaa),
        (hfi, 0xaaaa, 0x400_0aaa),
        (DIRECTS, 0xaaaa, 0x200_0aaa),
    ] {
        let bits = Level::ALL.map(|level| features.log_bits(level));
        if bits != [core, whole] {
            return TestResult::Fail("a CPU has other log bits than in Linux");
        }
    }
    let msrs = Fake::default();
    clear_log(&msrs, &FULL, Level::Core, STATUS_PROCHOT_LOG);
    clear_log(&msrs, &FULL, Level::Package, STATUS_PROCHOT_LOG);
    let written = [0x19c, 0x1b1].map(|msr| msrs.read(msr));
    if written != [Some(0xaaa8), Some(0xaa8)] {
        return TestResult::Fail("clearing the PROCHOT log changes another log");
    }
    TestResult::Pass
}
kernel_test_in!(
    "power/therm_throt",
    smoke_therm_throt_clears_only_what_it_may
);

/// `intel_init_thermal`: which events interrupt. What firmware enabled besides
/// stays.
fn smoke_therm_throt_enables_its_events() -> TestResult {
    const FIRMWARE: u64 = (1 << 32) | (1 << 24) | (1 << 4);
    let enable = |features: &Features, power_limits: bool, misc: u64| {
        let msrs = Fake::default();
        msrs.write(0x19b, FIRMWARE);
        msrs.write(0x1b2, FIRMWARE);
        msrs.write(0x1a0, misc);
        let tm2 = enable_events(&msrs, features, power_limits);
        let written = [0x19b, 0x1b2, 0x1a0].map(|msr| msrs.read(msr).unwrap_or(0));
        (tm2, written)
    };
    let with = FIRMWARE | 0b11;
    let without = with & !(1 << 24);
    let none = Features::default();
    for (features, power_limits, misc, expected) in [
        (&FULL, false, 1 << 13, (true, [without, without, 0x2008])),
        (&FULL, true, 0, (false, [with, with, 0x8])),
        (&none, true, 1 << 13, (false, [with, FIRMWARE, 0x2008])),
    ] {
        if enable(features, power_limits, misc) != expected {
            return TestResult::Fail("other events interrupt than in Linux");
        }
    }
    if wants_power_limits("quiet int_pln_enabled") || !wants_power_limits("quiet int_pln_enable") {
        return TestResult::Fail("int_pln_enable is not understood");
    }
    TestResult::Pass
}
kernel_test_in!("power/therm_throt", smoke_therm_throt_enables_its_events);

/// Two CPUs of a package. The hardware acknowledges a CPU that turns the interrupts
/// to itself when it is asked for the third time, if at all.
struct Package {
    interrupt: AtomicU64,
    /// `IA32_PACKAGE_THERM_STATUS`, which both have.
    status: Arc<AtomicU64>,
    acknowledges: bool,
    asked: AtomicU64,
}

impl Package {
    fn cpus(acknowledges: [bool; 2]) -> [Self; 2] {
        let status = Arc::new(AtomicU64::new(STATUS_DIRECTED | STATUS_PROCHOT_LOG));
        acknowledges.map(|acknowledges| Self {
            interrupt: AtomicU64::new(INT_PROCHOT),
            status: status.clone(),
            acknowledges,
            asked: AtomicU64::new(0),
        })
    }

    fn interrupts(cpus: &[Self; 2]) -> [u64; 2] {
        [0, 1].map(|at: usize| cpus[at].interrupt.load(Ordering::Relaxed))
    }
}

impl Msrs for Package {
    fn read(&self, msr: u32) -> Option<u64> {
        if msr == 0x19b {
            return Some(self.interrupt.load(Ordering::Relaxed));
        }
        let directed = self.interrupt.load(Ordering::Relaxed) & INT_DIRECTED != 0;
        if directed && self.acknowledges && self.asked.fetch_add(1, Ordering::Relaxed) == 2 {
            self.status.fetch_or(STATUS_DIRECTED, Ordering::Relaxed);
        }
        Some(self.status.load(Ordering::Relaxed))
    }

    fn write(&self, msr: u32, value: u64) {
        match msr {
            0x19b => self.interrupt.store(value, Ordering::Relaxed),
            // A 0 clears a log bit.
            _ => {
                self.status.fetch_and(value, Ordering::Relaxed);
            }
        }
    }
}

/// `enable_directed_thermal_pkg_intr` and `disable_directed_thermal_pkg_intr`.
fn smoke_therm_throt_directs_package_interrupts() -> TestResult {
    const ON: u64 = INT_PROCHOT | INT_DIRECTED;
    let wait: fn() = || {};
    let cpus = Package::cpus([true, true]);
    if !take_package(&cpus[0], &DIRECTS, wait) || Package::interrupts(&cpus) != [ON, INT_PROCHOT] {
        return TestResult::Fail("the interrupts of a package do not go to one CPU");
    }
    // An old acknowledgement does not count, and the new one is cleared alone.
    let status = cpus[0].status.load(Ordering::Relaxed);
    if cpus[0].asked.load(Ordering::Relaxed) != 3 || status != STATUS_PROCHOT_LOG {
        return TestResult::Fail("the acknowledgement of the hardware is not waited for");
    }
    if !hand_over(&cpus[0], Some(&cpus[1]), &DIRECTS, wait)
        || Package::interrupts(&cpus) != [INT_PROCHOT, ON]
    {
        return TestResult::Fail("another CPU does not take the interrupts over");
    }
    // The last CPU of the package.
    if hand_over(&cpus[1], None, &DIRECTS, wait)
        || Package::interrupts(&cpus) != [INT_PROCHOT, INT_PROCHOT]
    {
        return TestResult::Fail("a CPU that goes keeps the interrupts");
    }
    let silent = Package::cpus([false, false]);
    if take_package(&silent[0], &DIRECTS, wait)
        || Package::interrupts(&silent) != [INT_PROCHOT, INT_PROCHOT]
    {
        return TestResult::Fail("hardware that does not answer is taken at its word");
    }
    let half = Package::cpus([true, false]);
    if !take_package(&half[0], &DIRECTS, wait)
        || hand_over(&half[0], Some(&half[1]), &DIRECTS, wait)
        || Package::interrupts(&half) != [INT_PROCHOT, INT_PROCHOT]
    {
        return TestResult::Fail("after a failure not every CPU gets the interrupts");
    }
    TestResult::Pass
}
kernel_test_in!(
    "power/therm_throt",
    smoke_therm_throt_directs_package_interrupts
);

/// `therm_throt_process` and `throttle_active_work`, one after the other.
fn smoke_therm_throt_measures_and_tells_as_linux() -> TestResult {
    const BEGINS: u64 = STATUS_PROCHOT | STATUS_PROCHOT_LOG;
    const LOGGED: u64 = STATUS_PROCHOT_LOG;
    let mut throttle = Throttle::default();
    // At what time, what the CPU says, whether the work starts, and then the
    // number of events, the longest one and all together in milliseconds.
    let event = |throttle: &mut Throttle, now, below, bits| {
        let look = throttle.event(status(below, bits), now);
        let numbers = [throttle.count, throttle.max_time_ms, throttle.total_time_ms];
        (look, numbers)
    };
    let quiet = Next::Again { tell: false };
    let warns = Next::Again { tell: true };
    let looks = |throttle: &mut Throttle, steps: &[(u64, u8, Next)]| {
        steps
            .iter()
            .all(|&(now, below, next)| throttle.look(status(below, 0), now) == next)
    };

    // 11 degrees below the limit when the handler runs: only counted.
    if event(&mut throttle, 1_000, 11, BEGINS) != (false, [1, 0, 0])
        || event(&mut throttle, 1_500, 20, LOGGED) != (false, [1, 0, 0])
    {
        return TestResult::Fail("a short spike is taken for a throttled CPU");
    }
    if event(&mut throttle, 10_000, 4, BEGINS) != (true, [2, 0, 0]) {
        return TestResult::Fail("a hot CPU is not looked at");
    }
    // The first average is of three looks. It has to fall, for the message, which
    // comes once in five minutes.
    if !looks(
        &mut throttle,
        &[
            (11_000, 4, quiet),
            (12_000, 3, quiet),
            (13_000, 3, quiet),
            (14_000, 1, warns),
            (15_000, 4, quiet),
            (16_000, 2, quiet),
        ],
    ) {
        return TestResult::Fail("the message on a rising temperature is not Linux's");
    }
    if event(&mut throttle, 16_500, 6, LOGGED) != (false, [2, 6_500, 6_500]) {
        return TestResult::Fail("the time that a CPU was throttled is wrong");
    }
    if !looks(&mut throttle, &[(17_000, 6, Next::Stop { tell: true })]) {
        return TestResult::Fail("the message on a normal temperature is not Linux's");
    }

    // A second interrupt that says hot ends the first time, as in Linux.
    if event(&mut throttle, 400_000, 2, BEGINS) != (true, [3, 6_500, 6_500])
        || event(&mut throttle, 400_700, 2, BEGINS) != (false, [4, 6_500, 7_200])
        || event(&mut throttle, 401_000, 9, LOGGED) != (false, [4, 6_500, 7_200])
        || event(&mut throttle, 401_500, 5, BEGINS) != (true, [5, 6_500, 7_200])
    {
        return TestResult::Fail("two interrupts in a row are not counted as in Linux");
    }
    if !looks(
        &mut throttle,
        &[
            (402_500, 5, quiet),
            (403_500, 5, quiet),
            (404_500, 5, quiet),
            (405_500, 4, warns),
            (704_499, 1, quiet),
            // Five minutes after the last one.
            (705_500, 1, warns),
            (706_500, 30, Next::Stop { tell: true }),
            (707_500, 30, Next::Stop { tell: false }),
        ],
    ) {
        return TestResult::Fail("the messages are not five minutes apart");
    }
    TestResult::Pass
}
kernel_test_in!(
    "power/therm_throt",
    smoke_therm_throt_measures_and_tells_as_linux
);

/// `intel_thermal_interrupt`: the core and the package each by their register,
/// and the power limits only if asked for.
fn smoke_therm_throt_interrupt_counts_both_levels() -> TestResult {
    let hooks = ThresholdHooks::default();
    let hot = status(3, STATUS_PROCHOT | STATUS_PROCHOT_LOG);
    let limited = status(40, STATUS_POWER_LIMIT);
    let counts = |cpu: &Cpu| {
        let state = cpu.state.lock();
        (state.throttle.map(|level| level.count), state.power_limits)
    };
    let msrs = Fake::default();
    let cpu = online(FULL);

    msrs.write(0x19c, hot);
    msrs.write(0x1b1, limited);
    let core = cpu.interrupt(&msrs, 1_000, true, &hooks);
    msrs.write(0x19c, limited);
    msrs.write(0x1b1, hot);
    let package = cpu.interrupt(&msrs, 2_000, true, &hooks);
    if core != [true, false] || package != [false, true] {
        return TestResult::Fail("the wrong temperature is looked at");
    }
    if counts(&cpu) != ([1, 1], [1, 1]) {
        return TestResult::Fail("the events are not counted for their level");
    }
    let _ = cpu.interrupt(&msrs, 3_000, false, &hooks);
    if counts(&cpu) != ([1, 2], [1, 1]) {
        return TestResult::Fail("power limits are counted that nobody asked for");
    }
    // The look clears the log of its own level, for the next interrupt.
    if cpu.look(&msrs, Level::Package, 4_000) != Some((Next::Again { tell: false }, 2))
        || msrs.read(0x1b1) != Some(0xaa8)
        || msrs.read(0x19c) != Some(limited)
    {
        return TestResult::Fail("the work does not read and clear its own register");
    }

    let alone = online(Features {
        package: false,
        ..FULL
    });
    msrs.write(0x1b1, hot);
    if alone.interrupt(&msrs, 1_000, true, &hooks) != [false, false]
        || counts(&alone) != ([0, 0], [1, 0])
    {
        return TestResult::Fail("a CPU without a package register reads it");
    }
    TestResult::Pass
}
kernel_test_in!(
    "power/therm_throt",
    smoke_therm_throt_interrupt_counts_both_levels
);

static CORE_TOLD: AtomicU64 = AtomicU64::new(0);
static PACKAGE_TOLD: AtomicU64 = AtomicU64::new(0);

/// `notify_thresholds` and `notify_package_thresholds`.
fn smoke_therm_throt_tells_of_thresholds() -> TestResult {
    let [low, high] = LOG_THRESHOLDS;
    let hooks = ThresholdHooks {
        core: Some(|_| {
            CORE_TOLD.fetch_add(1, Ordering::Relaxed);
        }),
        package: Some(|_| {
            PACKAGE_TOLD.fetch_add(1, Ordering::Relaxed);
        }),
        package_rate_control: None,
    };
    let own_rate = ThresholdHooks {
        package_rate_control: Some(|| true),
        ..hooks
    };
    let msrs = Fake::default();
    let cpu = online(FULL);
    let told = |now: u64, bits: u64, hooks: &ThresholdHooks| {
        msrs.write(0x19c, status(50, bits));
        msrs.write(0x1b1, status(50, bits));
        CORE_TOLD.store(0, Ordering::Relaxed);
        PACKAGE_TOLD.store(0, Ordering::Relaxed);
        let _ = cpu.interrupt(&msrs, now, false, hooks);
        [&CORE_TOLD, &PACKAGE_TOLD].map(|told| told.load(Ordering::Relaxed))
    };
    for (now, bits, hooks, expected) in [
        (1_000, 0, &hooks, [0, 0]),
        (1_000, low, &hooks, [1, 1]),
        // Each threshold for itself, once in five minutes.
        (2_000, low | high, &hooks, [1, 1]),
        (300_999, low | high, &hooks, [0, 0]),
        (301_000, low | high, &hooks, [1, 1]),
        // Whoever limits the rate hears it once for both, each time.
        (301_001, low | high, &own_rate, [0, 1]),
        (301_002, high, &own_rate, [0, 1]),
        (900_000, low | high, &ThresholdHooks::default(), [0, 0]),
        (900_000, low | high, &hooks, [2, 2]),
    ] {
        if told(now, bits, hooks) != expected {
            return TestResult::Fail("a threshold is not told as in Linux");
        }
    }
    TestResult::Pass
}
kernel_test_in!("power/therm_throt", smoke_therm_throt_tells_of_thresholds);

/// A CPU of a machine that has none of this, for its files and its works.
static FILES_CPU: OnceLock<Cpu> = OnceLock::new();
static OFFLINE_CPU: OnceLock<Cpu> = OnceLock::new();

/// `thermal_throttle_add_dev`: the files, and what they say.
fn smoke_sysfs_thermal_throttle() -> TestResult {
    let cpu = FILES_CPU.get_or_init(|| Cpu::new(0));
    let files = |features: Features, power_limits: bool| {
        {
            let mut state = cpu.state.lock();
            *state = State::default();
            state.features = features;
            for (level, throttle) in state.throttle.iter_mut().enumerate() {
                throttle.count = 1 + level as u64;
                throttle.max_time_ms = 30 + level as u64;
                throttle.total_time_ms = 50 + level as u64;
            }
            state.power_limits = [7, 8];
        }
        let device = Kobject::new_root("cpu0");
        add_files(&device, cpu, power_limits);
        device.get_child("thermal_throttle").expect("just made")
    };
    let has = |group: &Kobject, expected: &[(&str, &str)]| {
        group.attr_names().len() == expected.len()
            && expected
                .iter()
                .all(|&(name, text)| group.attr_show(name).as_deref() == Some(text))
    };
    let core = [
        ("core_throttle_count", "1\n"),
        ("core_throttle_max_time_ms", "30\n"),
        ("core_throttle_total_time_ms", "50\n"),
    ];
    let package = [
        ("package_throttle_count", "2\n"),
        ("package_throttle_max_time_ms", "31\n"),
        ("package_throttle_total_time_ms", "51\n"),
    ];
    let limits = [
        ("core_power_limit_count", "7\n"),
        ("package_power_limit_count", "8\n"),
    ];
    let old = Features {
        package: false,
        ..FULL
    };
    if !has(&files(old, false), &core) {
        return TestResult::Fail("a CPU without a package register has the wrong files");
    }
    let both = [core, package].concat();
    if !has(&files(FULL, false), &both) {
        return TestResult::Fail("the files of the core or the package are wrong");
    }
    if !has(&files(FULL, true), &[&both[..], &limits].concat()) {
        return TestResult::Fail("the power limits have no files with int_pln_enable");
    }

    // The highest number, which no CPU here has: a file that is still open.
    if narf_lib::smp::is_online(MAX_CPUS as u32 - 1) {
        return TestResult::Skip("every CPU number is in use");
    }
    let offline = OFFLINE_CPU.get_or_init(|| Cpu::new(MAX_CPUS as u32 - 1));
    if !show(offline, |state| state.throttle[0].count).is_empty() {
        return TestResult::Fail("a CPU that is offline says how often it was throttled");
    }
    TestResult::Pass
}
kernel_test_in!("power/therm_throt", smoke_sysfs_thermal_throttle);

/// `thermal_throttle_offline`: the works end with their CPU, and no late interrupt
/// starts them again.
fn smoke_therm_throt_stops_with_its_cpu() -> TestResult {
    let cpu = FILES_CPU.get_or_init(|| Cpu::new(0));
    let pending = || [0, 1].map(|level: usize| cpu.watches[level].work.is_pending());
    cpu.state.lock().online = true;
    cpu.state.lock().throttle[1].rate_control_active = true;
    cpu.look_soon(Level::Core);
    cpu.look_soon(Level::Package);
    let started = pending();
    cpu.stop();
    let stopped = pending();
    cpu.look_soon(Level::Core);
    let late = pending();
    let quiet = !cpu.state.lock().throttle[1].rate_control_active;
    if started != [true, true] {
        return TestResult::Fail("the work of a hot CPU is not queued");
    }
    if stopped != [false, false] || late != [false, false] {
        return TestResult::Fail("a CPU that is offline is still looked at");
    }
    if !quiet {
        return TestResult::Fail("the CPU would say that it is normal when it is back");
    }
    TestResult::Pass
}
kernel_test_in!("power/therm_throt", smoke_therm_throt_stops_with_its_cpu);

/// The messages, word for word.
fn smoke_therm_throt_messages_match_linux() -> TestResult {
    let text = |level: Level, throttled: bool| {
        let message = Message {
            cpu: 3,
            level,
            throttled,
            count: 12,
        };
        format!("{message}")
    };
    if text(Level::Core, true)
        != "CPU3: Core temperature is above threshold, cpu clock is throttled (total events = 12)"
        || text(Level::Package, false)
            != "CPU3: Package temperature/speed normal (total events = 12)"
    {
        return TestResult::Fail("the log does not say what Linux says");
    }
    TestResult::Pass
}
kernel_test_in!("power/therm_throt", smoke_therm_throt_messages_match_linux);

/// A machine without thermal monitoring has no handler, no directory and no hotplug
/// work, and an interrupt or a CPU that comes and goes changes nothing.
fn smoke_therm_throt_absent() -> TestResult {
    if Features::probe().supported {
        return TestResult::Skip("this CPU has thermal monitoring");
    }
    let found = init();
    let owner = cpu_online(0);
    cpu_offline(0);
    let handled = narf_lib::sync::without_interrupts(|| interrupt(0));
    direct_none();
    if found || owner != Owner::Nobody || handled != IrqStatus::Handled || CPUS.get().is_some() {
        return TestResult::Fail("a CPU without thermal monitoring is set up for it");
    }
    if !dispatch::installed_handler_names(VECTOR_THERMAL).is_empty() {
        return TestResult::Fail("an interrupt has a handler that never comes");
    }
    let device = ["devices", "system", "cpu", "cpu0"]
        .into_iter()
        .try_fold(get_root(), |directory, name| directory.get_child(name));
    if device.is_some_and(|device| device.get_child(GROUP).is_some()) {
        return TestResult::Fail("the CPU has a thermal_throttle directory");
    }
    TestResult::Pass
}
kernel_test_in!("power/therm_throt", smoke_therm_throt_absent);
