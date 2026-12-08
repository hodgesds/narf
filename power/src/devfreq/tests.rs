// SPDX-License-Identifier: GPL-2.0-or-later
// SPDX-FileCopyrightText: NARF contributors
// Linux kernel credits: see LICENSES.md.

//! devfreq smokes on a fake device (test-only: no production device
//! registers). The fake's `target` picks its OPP with
//! `devfreq_recommended_opp`, as Linux drivers do, and reports the load
//! the test sets.

extern crate alloc;

use alloc::format;
use alloc::string::String;
use alloc::sync::Arc;
use alloc::vec::Vec;
use core::sync::atomic::{AtomicBool, AtomicU32, AtomicU64, Ordering};

use narf_bus::opp::OppTable;
use narf_filesystem::sysfs::{get_or_create_child, get_root, Kobject};
use narf_filesystem::FsError;
use narf_kernel_test::{kernel_test_in, TestResult};
use narf_lib::sync::IrqSafeSpinLock;

use super::qos::{FreqQos, FreqQosType, FREQ_QOS_MAX_DEFAULT_VALUE};
use super::sysfs::{kstrtoint10, kstrtoul0, rel_link, scan_ulong, scan_word};
use super::*;

const MHZ: u64 = 1_000_000;

struct Fake {
    table: Arc<OppTable>,
    freq: AtomicU64,
    targets: AtomicU32,
    last_flags: AtomicU32,
    /// The next `get_dev_status`; `None`: the device has none.
    status: IrqSafeSpinLock<Option<DevStatus>>,
    fail: AtomicBool,
    exited: AtomicBool,
}

impl DevfreqDevice for Fake {
    fn target(&self, freq: &mut u64, flags: u32) -> Result<(), FsError> {
        if self.fail.load(Ordering::Acquire) {
            return Err(FsError::Busy);
        }
        devfreq_recommended_opp(&self.table, freq, flags).map_err(|_| FsError::InvalidData)?;
        self.freq.store(*freq, Ordering::Release);
        self.targets.fetch_add(1, Ordering::AcqRel);
        self.last_flags.store(flags, Ordering::Release);
        Ok(())
    }

    fn get_dev_status(&self) -> Option<Result<DevStatus, FsError>> {
        let s = (*self.status.lock())?;
        Some(Ok(DevStatus {
            current_frequency: if s.current_frequency == u64::MAX {
                self.freq.load(Ordering::Acquire)
            } else {
                s.current_frequency
            },
            ..s
        }))
    }

    fn exit(&self) {
        self.exited.store(true, Ordering::Release);
    }
}

impl Fake {
    fn freq(&self) -> u64 {
        self.freq.load(Ordering::Acquire)
    }

    /// `busy` of `total`, at the device's current frequency.
    fn load(&self, busy: u64, total: u64) {
        *self.status.lock() = Some(DevStatus {
            total_time: total,
            busy_time: busy,
            current_frequency: u64::MAX,
        });
    }
}

/// A registered fake device, removed on drop.
struct Dev {
    df: Arc<Devfreq>,
    fake: Arc<Fake>,
}

impl Drop for Dev {
    fn drop(&mut self) {
        let _ = devfreq_remove_device(&self.df);
    }
}

impl Dev {
    fn show(&self, attr: &str) -> Result<String, FsError> {
        let k = self.df.kobject().ok_or(FsError::NoDevice)?;
        k.attr_show_result(attr)
    }

    fn store(&self, attr: &str, data: &str) -> Result<(), FsError> {
        let k = self.df.kobject().ok_or(FsError::NoDevice)?;
        k.attr_store(attr, data.as_bytes())
            .unwrap_or(Err(FsError::ReadOnly))
    }

    fn sub(&self, dir: &str) -> Option<Arc<Kobject>> {
        self.df.kobject()?.get_child(dir)
    }
}

fn fake(table: &Arc<OppTable>, initial: u64) -> Arc<Fake> {
    Arc::new(Fake {
        table: table.clone(),
        freq: AtomicU64::new(initial),
        targets: AtomicU32::new(0),
        last_flags: AtomicU32::new(0),
        status: IrqSafeSpinLock::new(None),
        fail: AtomicBool::new(false),
        exited: AtomicBool::new(false),
    })
}

fn table(mhz: &[u64]) -> Arc<OppTable> {
    let v: Vec<u64> = mhz.iter().map(|m| m * MHZ).collect();
    match OppTable::from_freqs(&v) {
        Ok(t) => t,
        Err(_) => OppTable::new(),
    }
}

fn add_with(
    name: &str,
    t: &Arc<OppTable>,
    governor: &str,
    profile: DevfreqProfile,
    data: GovernorData,
    parent: Option<Arc<Kobject>>,
) -> Result<Dev, FsError> {
    let f = fake(t, profile.initial_freq);
    let df = devfreq_add_device(
        f.clone(),
        DevfreqConfig {
            name: String::from(name),
            parent,
            opp_table: t.clone(),
            profile,
            governor: String::from(governor),
            data,
        },
    )?;
    Ok(Dev { df, fake: f })
}

fn add(name: &str, mhz: &[u64], governor: &str, initial_mhz: u64) -> Result<Dev, FsError> {
    let profile = DevfreqProfile {
        initial_freq: initial_mhz * MHZ,
        ..DevfreqProfile::default()
    };
    add_with(
        name,
        &table(mhz),
        governor,
        profile,
        GovernorData::None,
        None,
    )
}

fn line(v: u64) -> String {
    format!("{v}\n")
}

/// The device's range: the OPP ends, the `min_freq` / `max_freq` QoS
/// requests (Hz → kHz, down for the floor, up for the ceiling, 0 lifting
/// the ceiling), a floor above the ceiling clamped to it, a ceiling clamp
/// asking `target` for the least upper bound, other QoS requests, and
/// OPPs going unavailable through the OPP notifier.
fn smoke_devfreq_opp_and_qos_clamp() -> TestResult {
    let Ok(d) = add("devfreq-t-clamp", &[100, 200, 300, 400], "performance", 100) else {
        return TestResult::Fail("the fake device did not register");
    };
    if d.fake.freq() != 400 * MHZ || d.show("cur_freq") != Ok(line(400 * MHZ)) {
        return TestResult::Fail("performance must start at the highest OPP");
    }
    if d.show("available_frequencies")
        != Ok(String::from("100000000 200000000 300000000 400000000\n"))
        || d.show("min_freq") != Ok(line(100 * MHZ))
        || d.show("max_freq") != Ok(line(400 * MHZ))
        || d.show("target_freq") != Ok(line(400 * MHZ))
    {
        return TestResult::Fail("available_frequencies / min / max / target_freq");
    }
    if d.store("max_freq", "250000000\n").is_err()
        || d.show("max_freq") != Ok(line(250 * MHZ))
        || d.fake.freq() != 200 * MHZ
        || d.fake.last_flags.load(Ordering::Acquire) != DEVFREQ_FLAG_LEAST_UPPER_BOUND
    {
        return TestResult::Fail("a 250 MHz ceiling must land on 200 MHz with LUB");
    }
    // DIV_ROUND_UP: 666666666 Hz is 666667 kHz, above every OPP.
    if d.store("max_freq", "666666666").is_err() || d.show("max_freq") != Ok(line(400 * MHZ)) {
        return TestResult::Fail("max_freq must round up to kHz");
    }
    if d.store("max_freq", "150000000").is_err()
        || d.store("min_freq", " 300000999").is_err()
        || d.show("min_freq") != Ok(line(150 * MHZ))
        || d.fake.freq() != 100 * MHZ
    {
        return TestResult::Fail("a floor above the ceiling must clamp to the ceiling");
    }
    if d.store("max_freq", "0").is_err()
        || d.show("min_freq") != Ok(line(300 * MHZ))
        || d.show("max_freq") != Ok(line(400 * MHZ))
        || d.fake.freq() != 400 * MHZ
    {
        return TestResult::Fail("max_freq 0 must lift the ceiling; min rounds down");
    }
    for bad in ["", "abc", "-5", "\n"] {
        if d.store("min_freq", bad) != Err(FsError::InvalidData)
            || d.store("max_freq", bad) != Err(FsError::InvalidData)
        {
            return TestResult::Fail("min/max_freq must take %lu only");
        }
    }
    if d.store("min_freq", "0").is_err() || d.show("min_freq") != Ok(line(100 * MHZ)) {
        return TestResult::Fail("min_freq 0");
    }
    // Another constraint on the same device (as devfreq_cooling adds).
    let Ok(req) = d.df.qos().add_request(FreqQosType::Max, 200_000) else {
        return TestResult::Fail("a driver QoS request");
    };
    if d.fake.freq() != 200 * MHZ || d.show("max_freq") != Ok(line(200 * MHZ)) {
        return TestResult::Fail("a driver ceiling must apply");
    }
    drop(req);
    if d.fake.freq() != 400 * MHZ {
        return TestResult::Fail("dropping the request must lift it");
    }
    // OPP availability, through devfreq_register_opp_notifier.
    if d.df.register_opp_notifier().is_err() || d.df.opp_table().disable(400 * MHZ).is_err() {
        return TestResult::Fail("OPP notifier / disable");
    }
    if d.fake.freq() != 300 * MHZ || d.show("max_freq") != Ok(line(300 * MHZ)) {
        return TestResult::Fail("a disabled OPP must leave the range");
    }
    if d.df.opp_table().enable(400 * MHZ).is_err() || d.fake.freq() != 400 * MHZ {
        return TestResult::Fail("an enabled OPP must come back");
    }
    // A failing target keeps the old frequency and reports the error.
    d.fake.fail.store(true, Ordering::Release);
    if d.df.update_devfreq() != Err(FsError::Busy) || d.df.previous_freq() != 400 * MHZ {
        return TestResult::Fail("a target error must propagate and keep previous_freq");
    }
    d.fake.fail.store(false, Ordering::Release);
    TestResult::Pass
}
kernel_test_in!("power/devfreq", smoke_devfreq_opp_and_qos_clamp);

/// `governor` switching: the mutable governors are listed, an unknown or
/// empty name is `-EINVAL`, `polling_interval` and `timer` exist only with
/// `simple_ondemand`, `userspace/` only with `userspace`, and the monitor
/// follows `polling_interval`.
fn smoke_devfreq_governor_switching() -> TestResult {
    let Ok(d) = add("devfreq-t-gov", &[100, 200, 300], "simple_ondemand", 200) else {
        return TestResult::Fail("the fake device did not register");
    };
    let k = d.df.kobject();
    let has = |a: &str| k.as_ref().is_some_and(|k| k.has_attr(a));
    if d.show("available_governors")
        != Ok(String::from(
            "userspace powersave performance simple_ondemand\n",
        ))
    {
        return TestResult::Fail("available_governors differs from Linux's list");
    }
    if d.show("governor") != Ok(String::from("simple_ondemand\n"))
        || d.show("polling_interval") != Ok(String::from("0\n"))
        || d.show("timer") != Ok(String::from("deferrable\n"))
    {
        return TestResult::Fail("simple_ondemand must show polling_interval and timer");
    }
    // No load sample: simple_ondemand fails, the device stays put.
    if d.df.update_devfreq() != Err(FsError::InvalidData) || d.fake.freq() != 200 * MHZ {
        return TestResult::Fail("simple_ondemand without get_dev_status must be -EINVAL");
    }
    if d.store("timer", "delayed\n").is_err()
        || d.show("timer") != Ok(String::from("delayed\n"))
        || d.store("timer", "bogus") != Err(FsError::InvalidData)
    {
        return TestResult::Fail("timer store");
    }
    // Interval changes drive the monitor work (long periods: it never runs).
    if d.store("polling_interval", "20000").is_err()
        || !d.df.monitor_active()
        || d.show("polling_interval") != Ok(String::from("20000\n"))
        || d.store("polling_interval", "10000").is_err()
        || !d.df.monitor_active()
        || d.store("polling_interval", "0").is_err()
        || d.df.monitor_active()
        || d.store("polling_interval", "x") != Err(FsError::InvalidData)
    {
        return TestResult::Fail("polling_interval must start, restart and stop the monitor");
    }
    if d.store("polling_interval", "30000").is_err() || !d.df.monitor_active() {
        return TestResult::Fail("polling_interval restart");
    }
    if d.store("governor", "performance\n").is_err()
        || d.show("governor") != Ok(String::from("performance\n"))
        || d.fake.freq() != 300 * MHZ
        || has("polling_interval")
        || has("timer")
        || d.df.monitor_active()
    {
        return TestResult::Fail("switching to performance must stop polling and hide its attrs");
    }
    if d.store("governor", "powersave").is_err() || d.fake.freq() != 100 * MHZ {
        return TestResult::Fail("powersave must run at the lowest OPP");
    }
    for bad in ["", "   ", "nonexistent", "passive"] {
        if d.store("governor", bad) != Err(FsError::InvalidData) {
            return TestResult::Fail("an unknown, empty or immutable governor must be -EINVAL");
        }
    }
    if d.show("governor") != Ok(String::from("powersave\n")) {
        return TestResult::Fail("a refused switch must keep the governor");
    }
    if d.store("governor", "userspace").is_err()
        || d.sub("userspace").and_then(|u| u.attr_show("set_freq"))
            != Some(String::from("undefined\n"))
    {
        return TestResult::Fail("userspace must add userspace/set_freq");
    }
    if d.store("governor", "simple_ondemand").is_err()
        || d.sub("userspace").is_some()
        || !has("polling_interval")
        || !has("timer")
        || !d.df.monitor_active()
    {
        return TestResult::Fail(
            "leaving userspace must drop its group; simple_ondemand polls again",
        );
    }
    // A registered governor appears first; removing it leaves its device
    // without one.
    struct TestGov;
    impl Governor for TestGov {
        fn name(&self) -> &'static str {
            "devfreq_t_gov"
        }
        fn get_target_freq(
            &self,
            _: &Devfreq,
            _: &mut DevfreqState,
            f: &mut u64,
        ) -> Result<(), FsError> {
            *f = 200 * MHZ;
            Ok(())
        }
        fn event_handler(&self, df: &Arc<Devfreq>, e: GovEvent) -> Result<(), FsError> {
            match e {
                GovEvent::Start => df.update_devfreq(),
                _ => Ok(()),
            }
        }
    }
    if devfreq_add_governor(Arc::new(TestGov)).is_err()
        || devfreq_add_governor(Arc::new(TestGov)) != Err(FsError::InvalidData)
    {
        return TestResult::Fail("devfreq_add_governor");
    }
    let listed = d.show("available_governors");
    let switched = d.store("governor", "devfreq_t_gov");
    let freq = d.fake.freq();
    let removed = devfreq_remove_governor("devfreq_t_gov");
    if listed
        != Ok(String::from(
            "devfreq_t_gov userspace powersave performance simple_ondemand\n",
        ))
        || switched.is_err()
        || freq != 200 * MHZ
        || removed.is_err()
        || d.show("governor") != Err(FsError::InvalidData)
        || d.show("available_governors") != Err(FsError::InvalidData)
        || d.store("governor", "performance") != Err(FsError::InvalidData)
        || d.df.update_devfreq() != Err(FsError::InvalidData)
        || devfreq_remove_governor("devfreq_t_gov") != Err(FsError::NoDevice)
    {
        return TestResult::Fail("a removed governor must leave the device without one");
    }
    TestResult::Pass
}
kernel_test_in!("power/devfreq", smoke_devfreq_governor_switching);

/// `devfreq_simple_ondemand_func` on synthetic loads: no time is MAX,
/// above `upthreshold` is MAX, inside the down differential keeps the
/// frequency, below it scales to `up - down / 2`; an unknown frequency is
/// MAX, large samples are shifted, and the thresholds come from the data.
fn smoke_devfreq_simple_ondemand_decisions() -> TestResult {
    let Ok(d) = add(
        "devfreq-t-ondemand",
        &[100, 200, 300, 400],
        "simple_ondemand",
        200,
    ) else {
        return TestResult::Fail("the fake device did not register");
    };
    let step = |busy: u64, total: u64| {
        d.fake.load(busy, total);
        d.df.update_devfreq().map(|_| d.fake.freq())
    };
    if step(0, 0) != Ok(400 * MHZ) {
        return TestResult::Fail("total_time 0 must be MAX");
    }
    if step(95, 100) != Ok(400 * MHZ) {
        return TestResult::Fail("95% must be MAX");
    }
    // 87% at 400 MHz: inside (85, 90] keeps 400 MHz.
    if step(87, 100) != Ok(400 * MHZ) {
        return TestResult::Fail("the hysteresis band must keep the frequency");
    }
    // 40% of 400 MHz = 160 MHz, *100/88 = 181818181 Hz: OPP ceil 200 MHz.
    if step(40, 100) != Ok(200 * MHZ) || d.df.last_status().busy_time != 40 {
        return TestResult::Fail("40% at 400 MHz must scale to 200 MHz");
    }
    // 10% of 200 MHz -> 22.7 MHz, clamped up to the 100 MHz floor.
    if step(10, 100) != Ok(100 * MHZ) {
        return TestResult::Fail("a light load must clamp to the floor");
    }
    // Large samples: shifted by 7, same ratio (50% of 100 MHz).
    if step(1 << 30, 1 << 31) != Ok(100 * MHZ) || d.df.last_status().total_time != 1 << 24 {
        return TestResult::Fail("samples >= 2^24 must be shifted by 7");
    }
    if step(60, 100) != Ok(100 * MHZ) {
        return TestResult::Fail("60% of 100 MHz is 68 MHz, the floor");
    }
    *d.fake.status.lock() = Some(DevStatus {
        total_time: 100,
        busy_time: 50,
        current_frequency: 0,
    });
    if d.df.update_devfreq().is_err() || d.fake.freq() != 400 * MHZ {
        return TestResult::Fail("an unknown current frequency must be MAX");
    }
    // Thresholds from the driver data: up 50, down 10.
    let profile = DevfreqProfile {
        initial_freq: 400 * MHZ,
        ..DevfreqProfile::default()
    };
    let data = GovernorData::SimpleOndemand(OndemandData {
        upthreshold: 50,
        downdifferential: 10,
    });
    let t = table(&[100, 200, 300, 400]);
    let Ok(e) = add_with(
        "devfreq-t-ondemand2",
        &t,
        "simple_ondemand",
        profile.clone(),
        data,
        None,
    ) else {
        return TestResult::Fail("the second fake device did not register");
    };
    e.fake.load(45, 100);
    if e.df.update_devfreq().is_err()
        || e.fake.freq() != 400 * MHZ
        || e.fake.targets.load(Ordering::Acquire) != 1
    {
        return TestResult::Fail("45% with up 50 / down 10 must keep 400 MHz");
    }
    // 30% of 400 MHz = 120 MHz, *100/45 = 266666666: ceil 300 MHz.
    e.fake.load(30, 100);
    if e.df.update_devfreq().is_err() || e.fake.freq() != 300 * MHZ {
        return TestResult::Fail("30% with up 50 / down 10 must scale to 300 MHz");
    }
    let bad = GovernorData::SimpleOndemand(OndemandData {
        upthreshold: 101,
        downdifferential: 0,
    });
    let Ok(f) = add_with(
        "devfreq-t-ondemand3",
        &t,
        "simple_ondemand",
        profile,
        bad,
        None,
    ) else {
        return TestResult::Fail("the third fake device did not register");
    };
    f.fake.load(50, 100);
    if f.df.update_devfreq() != Err(FsError::InvalidData) {
        return TestResult::Fail("upthreshold > 100 must be -EINVAL");
    }
    TestResult::Pass
}
kernel_test_in!("power/devfreq", smoke_devfreq_simple_ondemand_decisions);

/// `userspace/set_freq`: `undefined` until written, `kstrtoul(buf, 0)`
/// parsing (hex, `+`, `-EINVAL`, `-ERANGE`), the written value kept while
/// the device runs at the OPP clamped into its range.
fn smoke_devfreq_userspace_set_freq() -> TestResult {
    let Ok(d) = add("devfreq-t-user", &[100, 200, 300, 400], "userspace", 200) else {
        return TestResult::Fail("the fake device did not register");
    };
    let Some(u) = d.sub("userspace") else {
        return TestResult::Fail("userspace/ is missing");
    };
    let set = |s: &str| {
        u.attr_store("set_freq", s.as_bytes())
            .unwrap_or(Err(FsError::ReadOnly))
    };
    if d.fake.targets.load(Ordering::Acquire) != 0
        || d.show("cur_freq") != Ok(line(200 * MHZ))
        || u.attr_show("set_freq") != Some(String::from("undefined\n"))
    {
        return TestResult::Fail("userspace START must not change the frequency");
    }
    if set("300000000\n").is_err()
        || u.attr_show("set_freq") != Some(line(300 * MHZ))
        || d.show("cur_freq") != Ok(line(300 * MHZ))
    {
        return TestResult::Fail("set_freq 300 MHz");
    }
    if set("0xEE6B280").is_err()
        || d.fake.freq() != 300 * MHZ
        || u.attr_show("set_freq") != Some(line(250 * MHZ))
    {
        return TestResult::Fail("set_freq takes base-0 numbers; 250 MHz rounds up to 300");
    }
    if set("+100000000").is_err() || d.fake.freq() != 100 * MHZ {
        return TestResult::Fail("set_freq +100000000");
    }
    if set("abc") != Err(FsError::InvalidData)
        || set("-5") != Err(FsError::InvalidData)
        || set("100000000 ") != Err(FsError::InvalidData)
        || set("99999999999999999999999") != Err(FsError::OutOfRange)
    {
        return TestResult::Fail("set_freq parse errors differ from kstrtoul");
    }
    if set("1").is_err() || d.fake.freq() != 100 * MHZ || u.attr_show("set_freq") != Some(line(1)) {
        return TestResult::Fail("a request below the range must clamp to the floor");
    }
    if d.store("max_freq", "200000000").is_err()
        || set("400000000").is_err()
        || d.fake.freq() != 200 * MHZ
        || d.fake.last_flags.load(Ordering::Acquire) != DEVFREQ_FLAG_LEAST_UPPER_BOUND
    {
        return TestResult::Fail("set_freq above the ceiling must clamp with LUB");
    }
    if d.store("max_freq", "0").is_err() || d.fake.freq() != 400 * MHZ {
        return TestResult::Fail("lifting the ceiling must re-apply set_freq");
    }
    TestResult::Pass
}
kernel_test_in!("power/devfreq", smoke_devfreq_userspace_set_freq);

/// `trans_stat`: Linux's table (`%10lu` frequencies, `*` on the current
/// row, `%10u` counts, ms per level), a reset by writing 0 only, and
/// `-EFBIG` for a table past a page.
fn smoke_devfreq_trans_stat_format_and_reset() -> TestResult {
    let Ok(d) = add("devfreq-t-stat", &[100, 200, 300], "userspace", 100) else {
        return TestResult::Fail("the fake device did not register");
    };
    let Some(u) = d.sub("userspace") else {
        return TestResult::Fail("userspace/ is missing");
    };
    for f in ["300000000", "200000000", "200000000"] {
        if u.attr_store("set_freq", f.as_bytes()) != Some(Ok(())) {
            return TestResult::Fail("set_freq");
        }
    }
    let Ok(text) = d.show("trans_stat") else {
        return TestResult::Fail("trans_stat read failed");
    };
    let rows: Vec<&str> = text.split('\n').collect();
    let want = [
        "     From  :   To",
        "           : 100000000 200000000 300000000   time(ms)",
        "  100000000:         0         0         1",
        "* 200000000:         0         0         0",
        "  300000000:         0         1         0",
        "Total transition : 2",
        "",
    ];
    if rows.len() != want.len() {
        return TestResult::Fail("trans_stat has the wrong number of lines");
    }
    for (i, (got, w)) in rows.iter().zip(want).enumerate() {
        let ok = if (2..5).contains(&i) {
            // The time column: %10llu.
            got.len() == w.len() + 10
                && got.starts_with(w)
                && got[w.len()..]
                    .trim_start()
                    .bytes()
                    .all(|b| b.is_ascii_digit())
                && !got[w.len()..].trim_start().is_empty()
        } else {
            *got == w
        };
        if !ok {
            return TestResult::Fail("trans_stat differs from Linux's format");
        }
    }
    for bad in ["1", "abc", "", "0x0", "0 "] {
        if d.store("trans_stat", bad) != Err(FsError::InvalidData) {
            return TestResult::Fail("trans_stat must only accept 0");
        }
    }
    if d.store("trans_stat", "0\n").is_err() {
        return TestResult::Fail("writing 0 must reset trans_stat");
    }
    let Ok(text) = d.show("trans_stat") else {
        return TestResult::Fail("trans_stat read failed");
    };
    if !text.ends_with("Total transition : 0\n")
        || !text.contains("* 200000000:         0         0         0")
    {
        return TestResult::Fail("the reset must clear every count");
    }
    // 40 levels: 40 rows of 423 bytes do not fit a page.
    let mhz: Vec<u64> = (1..=40).collect();
    let Ok(big) = add("devfreq-t-stat-big", &mhz, "performance", 1) else {
        return TestResult::Fail("the 40-level fake did not register");
    };
    if big.show("trans_stat") != Err(FsError::FileTooLarge) {
        return TestResult::Fail("a trans_stat past PAGE_SIZE must be -EFBIG");
    }
    TestResult::Pass
}
kernel_test_in!("power/devfreq", smoke_devfreq_trans_stat_format_and_reset);

struct OneCpu(Arc<OppTable>);
impl CpufreqSource for OneCpu {
    fn policies(&self) -> Option<Vec<CpufreqPolicy>> {
        Some(alloc::vec![CpufreqPolicy {
            first_cpu: 0,
            cur_khz: 1_000_000,
            min_khz: 500_000,
            max_khz: 2_000_000,
            opp_table: Some(self.0.clone()),
        }])
    }
}

/// `passive`: a child follows its parent by frequency-table index (before
/// a slow-down, after a speed-up), or through `required-opps`; it lists
/// only itself and cannot be switched; the summary names its parent; a
/// CPU follower without cpufreq is `-EPROBE_DEFER`, and with a policy it
/// interpolates and tracks POSTCHANGE.
fn smoke_devfreq_passive_follows_parent() -> TestResult {
    let Ok(p) = add("devfreq-t-parent", &[100, 200, 300, 400], "userspace", 100) else {
        return TestResult::Fail("the parent did not register");
    };
    let pdata = |parent: &Arc<Devfreq>| {
        GovernorData::Passive(PassiveData {
            parent: PassiveParent::Devfreq(parent.clone()),
            get_target_freq: None,
        })
    };
    let profile = |mhz: u64| DevfreqProfile {
        initial_freq: mhz * MHZ,
        ..DevfreqProfile::default()
    };
    let ct = table(&[10, 20, 30]);
    let Ok(c) = add_with(
        "devfreq-t-child",
        &ct,
        "passive",
        profile(10),
        pdata(&p.df),
        None,
    ) else {
        return TestResult::Fail("the index-mapped child did not register");
    };
    // A second child linked through required-opps.
    let rt = table(&[50, 70, 90]);
    for (pf, cf) in [(100, 50), (200, 50), (300, 70), (400, 90)] {
        if p.df
            .opp_table()
            .set_required(pf * MHZ, &rt, cf * MHZ)
            .is_err()
        {
            return TestResult::Fail("set_required");
        }
    }
    let Ok(r) = add_with(
        "devfreq-t-child-req",
        &rt,
        "passive",
        profile(50),
        pdata(&p.df),
        None,
    ) else {
        return TestResult::Fail("the required-opps child did not register");
    };
    if c.show("available_governors") != Ok(String::from("passive\n"))
        || c.store("governor", "performance") != Err(FsError::InvalidData)
        || p.store("governor", "passive") != Err(FsError::InvalidData)
    {
        return TestResult::Fail("passive must be immutable and list only itself");
    }
    let Some(u) = p.sub("userspace") else {
        return TestResult::Fail("parent userspace/ is missing");
    };
    let set = |mhz: u64| u.attr_store("set_freq", format!("{}", mhz * MHZ).as_bytes());
    if set(300) != Some(Ok(())) || c.fake.freq() != 30 * MHZ || r.fake.freq() != 70 * MHZ {
        return TestResult::Fail("a parent speed-up must move the children after it");
    }
    if set(400) != Some(Ok(())) || c.fake.freq() != 30 * MHZ || r.fake.freq() != 90 * MHZ {
        return TestResult::Fail("an index past the child's table takes its last level");
    }
    if set(200) != Some(Ok(())) || c.fake.freq() != 20 * MHZ || r.fake.freq() != 50 * MHZ {
        return TestResult::Fail("a parent slow-down must move the children before it");
    }
    let mut s = String::new();
    super::sysfs::summary(&mut s);
    let row = format!(
        "{:<30} {:<30} {:<15} {:<10} {:>10} {:>12} {:>12} {:>12}\n",
        "devfreq-t-child",
        "devfreq-t-parent",
        "passive",
        "null",
        0,
        20 * MHZ,
        10 * MHZ,
        30 * MHZ
    );
    if !s.starts_with("dev                            parent_dev                     governor        timer      polling_ms  cur_freq_Hz  min_freq_Hz  max_freq_Hz\n")
        || !s.contains(&row)
    {
        return TestResult::Fail("devfreq_summary differs from Linux's");
    }
    drop(r);
    drop(c);
    if !p.df.transition.lock().is_empty() {
        return TestResult::Fail("a removed child must leave its parent's notifier list");
    }
    // The CPU as the parent.
    let cpu = || {
        GovernorData::Passive(PassiveData {
            parent: PassiveParent::Cpufreq,
            get_target_freq: None,
        })
    };
    let ct = table(&[10, 20, 30]);
    if add_with("devfreq-t-cpu", &ct, "passive", profile(10), cpu(), None).err()
        != Some(FsError::WouldBlock)
    {
        return TestResult::Fail("a CPU follower without cpufreq must be -EPROBE_DEFER");
    }
    set_cpufreq_source(Some(Arc::new(OneCpu(table(&[500, 1000, 2000])))));
    let added = add_with("devfreq-t-cpu", &ct, "passive", profile(10), cpu(), None);
    let Ok(cf) = added else {
        set_cpufreq_source(None);
        return TestResult::Fail("the CPU follower did not register");
    };
    // 1 GHz in [0.5, 2] GHz is 33%: 10 + 20 * 33% = 16.6 MHz, ceil 20.
    let start = cf.fake.freq();
    cpufreq_postchange(0, 2_000_000);
    let top = cf.fake.freq();
    cpufreq_postchange(0, 500_000);
    let bottom = cf.fake.freq();
    set_cpufreq_source(None);
    if start != 20 * MHZ || top != 30 * MHZ || bottom != 10 * MHZ {
        return TestResult::Fail("the CPU follower must interpolate its range");
    }
    TestResult::Pass
}
kernel_test_in!("power/devfreq", smoke_devfreq_passive_follows_parent);

/// Registration: the class device's place and links (under a parent's
/// `devfreq/` glue directory, or `devices/virtual/devfreq`), its `name`,
/// `uevent`, and the refusals (an empty OPP table, a duplicate name, an
/// unknown governor) that leave nothing behind; removal undoes it all and
/// calls `exit`.
fn smoke_devfreq_registration_and_sysfs_layout() -> TestResult {
    let class = narf_filesystem::sysfs::class_register("devfreq");
    let platform = get_or_create_child(&get_or_create_child(&get_root(), "devices"), "platform");
    let parent = get_or_create_child(&platform, "devfreq-t-gpu");
    let t = table(&[100, 200]);
    let profile = DevfreqProfile {
        initial_freq: 100 * MHZ,
        ..DevfreqProfile::default()
    };
    let Ok(d) = add_with(
        "devfreq-t-gpu",
        &t,
        "powersave",
        profile.clone(),
        GovernorData::None,
        Some(parent.clone()),
    ) else {
        platform.remove_child("devfreq-t-gpu");
        return TestResult::Fail("the fake device did not register");
    };
    let ok = d.df.kobject().is_some_and(|k| {
        k.path() == "/sys/devices/platform/devfreq-t-gpu/devfreq/devfreq-t-gpu"
            && k.get_symlink("subsystem").as_deref() == Some("../../../../../class/devfreq")
            && k.get_symlink("device").as_deref() == Some("../../../devfreq-t-gpu")
            && k.attr_show("name") == Some(String::from("devfreq-t-gpu\n"))
            && k.has_attr("uevent")
    }) && class.get_symlink("devfreq-t-gpu").as_deref()
        == Some("../../devices/platform/devfreq-t-gpu/devfreq/devfreq-t-gpu")
        && find_device("devfreq-t-gpu").is_some();
    if !ok {
        return TestResult::Fail("the class device's place or links differ from Linux's");
    }
    if add_with(
        "devfreq-t-gpu",
        &t,
        "powersave",
        profile.clone(),
        GovernorData::None,
        None,
    )
    .err()
        != Some(FsError::InvalidData)
    {
        return TestResult::Fail("a second device of the same name must be -EINVAL");
    }
    let fake = d.fake.clone();
    drop(d);
    if class.get_symlink("devfreq-t-gpu").is_some()
        || parent.get_child("devfreq").is_some()
        || find_device("devfreq-t-gpu").is_some()
        || !fake.exited.load(Ordering::Acquire)
    {
        platform.remove_child("devfreq-t-gpu");
        return TestResult::Fail("removal must drop the links, the glue dir and call exit");
    }
    platform.remove_child("devfreq-t-gpu");
    let Ok(v) = add_with(
        "devfreq-t-virt",
        &t,
        "powersave",
        profile.clone(),
        GovernorData::None,
        None,
    ) else {
        return TestResult::Fail("the parentless device did not register");
    };
    if v.df.kobject().map(|k| k.path()).as_deref()
        != Some("/sys/devices/virtual/devfreq/devfreq-t-virt")
        || class.get_symlink("devfreq-t-virt").as_deref()
            != Some("../../devices/virtual/devfreq/devfreq-t-virt")
    {
        return TestResult::Fail("a parentless device belongs under devices/virtual/devfreq");
    }
    drop(v);
    let refused = [
        add_with(
            "devfreq-t-none",
            &OppTable::new(),
            "powersave",
            profile.clone(),
            GovernorData::None,
            None,
        )
        .err(),
        add_with(
            "devfreq-t-none",
            &t,
            "nonexistent",
            profile.clone(),
            GovernorData::None,
            None,
        )
        .err(),
        add_with("", &t, "powersave", profile, GovernorData::None, None).err(),
    ];
    if refused.iter().any(|e| *e != Some(FsError::InvalidData))
        || class.get_symlink("devfreq-t-none").is_some()
        || find_device("devfreq-t-none").is_some()
    {
        return TestResult::Fail("a refused device must leave nothing behind");
    }
    TestResult::Pass
}
kernel_test_in!("power/devfreq", smoke_devfreq_registration_and_sysfs_layout);

/// devfreq cooling: states map to the OPPs highest first through a
/// `max_freq` QoS request; past `max_state` is `-EINVAL`; the thermal
/// registry's 0..=255 level maps onto the states.
fn smoke_devfreq_cooling_states() -> TestResult {
    let Ok(d) = add("devfreq-t-cool", &[100, 200, 300, 400], "performance", 100) else {
        return TestResult::Fail("the fake device did not register");
    };
    let Ok(c) = cooling::build(&d.df) else {
        return TestResult::Fail("the cooling device did not build");
    };
    if c.max_state() != 3 || crate::thermal::CoolingDevice::name(&*c) != "devfreq-devfreq-t-cool" {
        return TestResult::Fail("max_state / type");
    }
    if c.set_cur_state(1).is_err() || d.fake.freq() != 300 * MHZ || c.cur_state() != 1 {
        return TestResult::Fail("state 1 must cap at the second-highest OPP");
    }
    if c.set_cur_state(3).is_err() || d.fake.freq() != 100 * MHZ {
        return TestResult::Fail("max_state must cap at the lowest OPP");
    }
    if c.set_cur_state(4) != Err(FsError::InvalidData) {
        return TestResult::Fail("a state past max_state must be -EINVAL");
    }
    crate::thermal::CoolingDevice::set_level(&*c, 128);
    let mid = d.fake.freq();
    crate::thermal::CoolingDevice::set_level(&*c, 0);
    if mid != 200 * MHZ || d.fake.freq() != 400 * MHZ || c.level_to_state(255) != 3 {
        return TestResult::Fail("thermal levels must map onto the states");
    }
    c.set_cur_state(2).ok();
    drop(c);
    if d.fake.freq() != 400 * MHZ {
        return TestResult::Fail("dropping the cooling device must lift its cap");
    }
    TestResult::Pass
}
kernel_test_in!("power/devfreq", smoke_devfreq_cooling_states);

struct ExecutorFixture;
impl ExecutorFixture {
    fn new() -> Self {
        narf_scheduler::__reset_queues_for_test();
        Self
    }
}
impl Drop for ExecutorFixture {
    fn drop(&mut self) {
        narf_scheduler::__reset_queues_for_test();
    }
}

fn wait(done: impl Fn() -> bool) -> bool {
    let end = narf_time::monotonic_ns() + 1_000_000_000;
    while narf_time::monotonic_ns() < end && !done() {
        let _ = narf_scheduler::poll_one_round();
        core::hint::spin_loop();
    }
    done()
}

/// The monitor: a polled `simple_ondemand` device follows its load from
/// the delayed work; system suspend (nested) stops polling and resume
/// restarts it; removal cancels the work, which then frees itself.
fn smoke_devfreq_monitor_polls_and_suspends() -> TestResult {
    let _executor = ExecutorFixture::new();
    let profile = DevfreqProfile {
        initial_freq: 100 * MHZ,
        polling_ms: 2,
        timer: DevfreqTimer::Delayed,
        ..DevfreqProfile::default()
    };
    let t = table(&[100, 200, 300, 400]);
    let Ok(d) = add_with(
        "devfreq-t-monitor",
        &t,
        "simple_ondemand",
        profile,
        GovernorData::None,
        None,
    ) else {
        return TestResult::Fail("the fake device did not register");
    };
    d.fake.load(100, 100);
    if !d.df.monitor_active() || !wait(|| d.fake.freq() == 400 * MHZ) {
        return TestResult::Fail("the monitor did not raise a busy device");
    }
    d.fake.load(0, 100);
    if !wait(|| d.fake.freq() == 100 * MHZ) {
        return TestResult::Fail("the monitor did not lower an idle device");
    }
    if d.df.suspend_device().is_err() || d.df.suspend_device().is_err() || d.df.monitor_active() {
        return TestResult::Fail("suspend must stop polling");
    }
    if d.df.resume_device().is_err() || d.df.monitor_active() {
        return TestResult::Fail("suspend nests: one resume of two must not poll");
    }
    if d.df.resume_device().is_err() || !d.df.monitor_active() {
        return TestResult::Fail("the last resume must poll again");
    }
    d.fake.load(100, 100);
    if !wait(|| d.fake.freq() == 400 * MHZ) {
        return TestResult::Fail("the resumed monitor did not run");
    }
    let df = d.df.clone();
    drop(d);
    if df.monitor_active() {
        return TestResult::Fail("removal must stop the monitor");
    }
    // `this` is the one weak reference left once a stale run freed itself.
    if !wait(|| Arc::weak_count(&df) == 1) {
        return TestResult::Fail("a cancelled monitor work must free itself");
    }
    TestResult::Pass
}
kernel_test_in!("power/devfreq", smoke_devfreq_monitor_polls_and_suspends);

/// Frequency QoS: the floor aggregates by max (default 0), the ceiling by
/// min (default `S32_MAX`), -1 is the default, other negatives are
/// `-EINVAL`, notifiers run only on a change, drop removes.
fn smoke_devfreq_freq_qos() -> TestResult {
    let q = FreqQos::new();
    let hits = Arc::new(AtomicU32::new(0));
    let h = hits.clone();
    let id = q.add_notifier(
        FreqQosType::Max,
        Arc::new(move |_| {
            h.fetch_add(1, Ordering::AcqRel);
        }),
    );
    if q.read_value(FreqQosType::Min) != 0
        || q.read_value(FreqQosType::Max) != FREQ_QOS_MAX_DEFAULT_VALUE
    {
        return TestResult::Fail("defaults");
    }
    let (Ok(a), Ok(b), Ok(m)) = (
        q.add_request(FreqQosType::Max, 500),
        q.add_request(FreqQosType::Max, 300),
        q.add_request(FreqQosType::Min, 100),
    ) else {
        return TestResult::Fail("add_request");
    };
    if q.read_value(FreqQosType::Max) != 300
        || q.read_value(FreqQosType::Min) != 100
        || hits.load(Ordering::Acquire) != 2
    {
        return TestResult::Fail("aggregation / notifier count");
    }
    if a.update(400) != Ok(false) || hits.load(Ordering::Acquire) != 2 {
        return TestResult::Fail("a change that leaves the ceiling must not notify");
    }
    if q.add_request(FreqQosType::Min, -2).is_ok() || b.update(-7) != Err(FsError::InvalidData) {
        return TestResult::Fail("negative values other than -1 must be -EINVAL");
    }
    if b.update(-1) != Ok(true)
        || b.value() != FREQ_QOS_MAX_DEFAULT_VALUE
        || q.read_value(FreqQosType::Max) != 400
    {
        return TestResult::Fail("-1 must stand for the default");
    }
    drop(a);
    drop(m);
    if q.read_value(FreqQosType::Max) != FREQ_QOS_MAX_DEFAULT_VALUE
        || q.read_value(FreqQosType::Min) != 0
    {
        return TestResult::Fail("dropped requests must leave the aggregate");
    }
    if !q.remove_notifier(id) || q.remove_notifier(id) {
        return TestResult::Fail("remove_notifier");
    }
    drop(b);
    TestResult::Pass
}
kernel_test_in!("power/devfreq", smoke_devfreq_freq_qos);

/// The store parsers against Linux's `vsscanf` `%lu` / `%16s`,
/// `kstrtoul(…, 0)` and `kstrtoint(…, 10)`, and sysfs's relative links.
fn smoke_devfreq_parsers_and_links() -> TestResult {
    let ulong = [
        ("42", Some(42)),
        ("  42\n", Some(42)),
        ("42abc", Some(42)),
        ("+42", None),
        ("-1", None),
        ("", None),
        (" ", None),
        ("18446744073709551617", Some(1)),
    ];
    if ulong.iter().any(|(s, v)| scan_ulong(s.as_bytes()) != *v) {
        return TestResult::Fail("scan_ulong differs from %lu");
    }
    let words: [(&str, Option<&[u8]>); 5] = [
        ("performance\n", Some(&b"performance"[..])),
        ("  a b", Some(&b"a"[..])),
        ("\n", Some(&b""[..])),
        ("", None),
        ("abcdefghijklmnopqrstu", Some(&b"abcdefghijklmnop"[..])),
    ];
    if words.iter().any(|(s, v)| scan_word(s.as_bytes(), 16) != *v) {
        return TestResult::Fail("scan_word differs from %16s");
    }
    let ul = [
        ("0x10", Ok(16)),
        ("010", Ok(8)),
        ("10\n", Ok(10)),
        ("+7", Ok(7)),
        ("0", Ok(0)),
        ("10\n\n", Err(FsError::InvalidData)),
        ("0x", Err(FsError::InvalidData)),
        ("18446744073709551616", Err(FsError::OutOfRange)),
    ];
    if ul.iter().any(|(s, v)| kstrtoul0(s.as_bytes()) != *v) {
        return TestResult::Fail("kstrtoul0 differs from kstrtoul(…, 0)");
    }
    let int = [
        ("0", Ok(0)),
        ("-0", Ok(0)),
        ("+0\n", Ok(0)),
        ("-2147483648", Ok(i32::MIN)),
        ("2147483648", Err(FsError::OutOfRange)),
        ("+-1", Err(FsError::InvalidData)),
        ("0x0", Err(FsError::InvalidData)),
    ];
    if int.iter().any(|(s, v)| kstrtoint10(s.as_bytes()) != *v) {
        return TestResult::Fail("kstrtoint10 differs from kstrtoint(…, 10)");
    }
    if rel_link("/sys/a/b/c", "/sys/a") != "../../../a"
        || rel_link("/sys/class/x", "/sys/devices/y/z") != "../../devices/y/z"
        || rel_link("/sys/devices/y/z", "/sys/class/x") != "../../../class/x"
    {
        return TestResult::Fail("rel_link differs from kernfs_get_target_path");
    }
    TestResult::Pass
}
kernel_test_in!("power/devfreq", smoke_devfreq_parsers_and_links);
