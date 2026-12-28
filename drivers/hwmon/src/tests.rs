// SPDX-License-Identifier: GPL-2.0-or-later
// SPDX-FileCopyrightText: NARF contributors
// Linux kernel credits: see LICENSES.md.

//! Smoke tests for `narf-drivers-hwmon`.
//!
//! These are structural (no live hardware required) and pure host-side.
//! All tests use `narf_kernel_test::kernel_test_in!` so the runner
//! groups them under `"drivers/hwmon/*"`.

#![cfg(target_arch = "x86_64")]

use narf_kernel_test::{kernel_test_in, TestResult};

// ── k10temp ───────────────────────────────────────────────────────────

/// PCI IDs for Zen2 (Renoir 0x144b) and Zen4 (Phoenix 0x14f3) are
/// present in the chip table.
fn smoke_k10temp_device_ids() -> TestResult {
    use crate::k10temp;
    let zen2 = k10temp::chip_info(k10temp::AMD_RENOIR_NB);
    if zen2.is_none() {
        return TestResult::Fail("Zen2 Renoir NB ID 0x144b missing from chip table");
    }
    let zen4 = k10temp::chip_info(k10temp::AMD_PHOENIX_NB);
    if zen4.is_none() {
        return TestResult::Fail("Zen4 Phoenix NB ID 0x14f3 missing from chip table");
    }
    TestResult::Pass
}
kernel_test_in!("drivers/hwmon/k10temp", smoke_k10temp_device_ids);

/// Strix Point (Zen5) ID 0x16fb also present.
fn smoke_k10temp_zen5_id() -> TestResult {
    use crate::k10temp;
    let zen5 = k10temp::chip_info(k10temp::AMD_STRIX_NB);
    if zen5.is_none() {
        return TestResult::Fail("Zen5 Strix NB ID 0x16fb missing from chip table");
    }
    TestResult::Pass
}
kernel_test_in!("drivers/hwmon/k10temp", smoke_k10temp_zen5_id);

/// raw_to_mc decode: verify the formula `(raw >> 21) * 125`.
///
/// Cross-check: if raw bits 31:21 = 840 (decimal), then
///   840 * 125 mC = 105_000 mC = 105 °C.
///
/// Raw value that gives 840 in bits 31:21:
///   840 << 21 = 0x69_C00000. Verify:
///   0x69C00000 >> 21 = 0x69C00000 / 2097152 = 840.
fn smoke_k10temp_raw_to_mc() -> TestResult {
    use crate::k10temp::raw_to_mc;
    // 840 * 125 = 105000 mC = 105 °C
    let raw: u32 = 840 << 21;
    let mc = raw_to_mc(raw, 0);
    if mc != 105_000 {
        return TestResult::Fail("k10temp raw→mC conversion wrong (expected 105000)");
    }
    // Zero raw → 0 mC
    if raw_to_mc(0, 0) != 0 {
        return TestResult::Fail("k10temp raw=0 should give 0 mC");
    }
    // Offset subtraction: offset 1000 mC (1 °C) → 104 °C
    if raw_to_mc(840 << 21, 1000) != 104_000 {
        return TestResult::Fail("k10temp tctl_offset subtraction wrong");
    }
    TestResult::Pass
}
kernel_test_in!("drivers/hwmon/k10temp", smoke_k10temp_raw_to_mc);

/// PCI driver registration: register_pci_driver inserts entries for
/// both Renoir and Phoenix.
fn smoke_k10temp_pci_registration() -> TestResult {
    use crate::k10temp;
    use narf_bus::driver_match::__reset_for_test;
    use narf_bus::{registered_pci_drivers, MatchKind};
    __reset_for_test();
    k10temp::register_pci_driver();
    let regs = registered_pci_drivers();
    let want = &[
        (k10temp::AMD_VENDOR, k10temp::AMD_RENOIR_NB),
        (k10temp::AMD_VENDOR, k10temp::AMD_PHOENIX_NB),
        (k10temp::AMD_VENDOR, k10temp::AMD_RAPHAEL_NB),
    ];
    for &(v, d) in want {
        let found = regs.iter().any(|m| {
            m.name == "k10temp"
                && matches!(m.kind, MatchKind::VendorDevice { vendor, device } if vendor == v && device == d)
        });
        if !found {
            return TestResult::Fail("k10temp PCI match entry missing");
        }
    }
    TestResult::Pass
}
kernel_test_in!("drivers/hwmon/k10temp", smoke_k10temp_pci_registration);

// ── coretemp ──────────────────────────────────────────────────────────

fn smoke_coretemp_cpu_match() -> TestResult {
    use crate::coretemp::supports_coretemp;
    use narf_arch::x86_64::microcode::Vendor;

    for (vendor, max_basic, thermal_eax, expected) in [
        (Vendor::Intel, 6, 1, true),
        (Vendor::Intel, 0x20, 0x81, true),
        (Vendor::Intel, 5, 1, false),
        (Vendor::Intel, 6, 0, false),
        (Vendor::Intel, 6, 1 << 6, false),
        (Vendor::Amd, 0x20, 1, false),
        (Vendor::Unknown, 0x20, 1, false),
    ] {
        if supports_coretemp(vendor, max_basic, thermal_eax) != expected {
            return TestResult::Fail("coretemp CPU match accepted an unsupported thermal MSR CPU");
        }
    }
    TestResult::Pass
}
kernel_test_in!("drivers/hwmon/coretemp", smoke_coretemp_cpu_match);

/// MSR_IA32_THERM_STATUS decode: valid bit 31, readout bits 22:16.
fn smoke_coretemp_therm_status_decode() -> TestResult {
    use crate::coretemp::decode_therm_status;
    // Valid bit set, readout = 0x1F (31 °C below Tjmax).
    let msr: u64 = (1 << 31) | (0x1F << 16);
    match decode_therm_status(msr) {
        Some(31) => {}
        other => {
            let _ = other;
            return TestResult::Fail("coretemp therm_status readout wrong");
        }
    }
    // Valid bit clear → None.
    if decode_therm_status(0x001F_0000).is_some() {
        return TestResult::Fail("coretemp should return None when valid bit clear");
    }
    TestResult::Pass
}
kernel_test_in!("drivers/hwmon/coretemp", smoke_coretemp_therm_status_decode);

/// MSR_TEMPERATURE_TARGET decode: Tjmax = bits 23:16.
fn smoke_coretemp_tjmax_decode() -> TestResult {
    use crate::coretemp::decode_tjmax;
    // Tjmax = 100 °C at bits 23:16 of MSR 0x1A2.
    let msr: u64 = (100u64) << 16;
    let tjmax = decode_tjmax(msr);
    if tjmax != 100 {
        return TestResult::Fail("coretemp Tjmax decode wrong");
    }
    // Typical Phoenix value: 105 °C.
    let msr: u64 = 105u64 << 16;
    if decode_tjmax(msr) != 105 {
        return TestResult::Fail("coretemp Tjmax=105 decode wrong");
    }
    TestResult::Pass
}
kernel_test_in!("drivers/hwmon/coretemp", smoke_coretemp_tjmax_decode);

/// therm_to_mc: Tjmax=100, readout=20 → 80_000 mC (80 °C).
fn smoke_coretemp_therm_to_mc() -> TestResult {
    use crate::coretemp::therm_to_mc;
    let mc = therm_to_mc(100, 20);
    if mc != 80_000 {
        return TestResult::Fail("coretemp therm_to_mc wrong (expected 80000)");
    }
    // At Tjmax itself (readout=0): exactly Tjmax.
    if therm_to_mc(105, 0) != 105_000 {
        return TestResult::Fail("coretemp at Tjmax wrong");
    }
    TestResult::Pass
}
kernel_test_in!("drivers/hwmon/coretemp", smoke_coretemp_therm_to_mc);

// ── nct6775 ───────────────────────────────────────────────────────────

/// NCT6775F chip ID is 0xB470. Linux nct6775_core.c `match_chip_id`.
fn smoke_nct6775_chip_id() -> TestResult {
    use crate::nct6775::{NctChip, NCT6775F_ID};
    if NCT6775F_ID != 0xB470 {
        return TestResult::Fail("NCT6775F_ID constant wrong (expected 0xB470)");
    }
    let chip = NctChip::from_id(NCT6775F_ID);
    if chip != NctChip::Nct6775F {
        return TestResult::Fail("NCT6775F ID does not decode to Nct6775F variant");
    }
    // NCT6798D = 0xD42B
    let chip = NctChip::from_id(0xD42B);
    if chip != NctChip::Nct6798D {
        return TestResult::Fail("NCT6798D decode wrong");
    }
    TestResult::Pass
}
kernel_test_in!("drivers/hwmon/nct6775", smoke_nct6775_chip_id);

/// Unknown chip IDs decode to Unknown variant (not panic).
fn smoke_nct6775_unknown_id() -> TestResult {
    use crate::nct6775::NctChip;
    let chip = NctChip::from_id(0xDEAD);
    if !matches!(chip, NctChip::Unknown(_)) {
        return TestResult::Fail("unknown chip ID should decode to Unknown");
    }
    TestResult::Pass
}
kernel_test_in!("drivers/hwmon/nct6775", smoke_nct6775_unknown_id);

/// Fan tach register layout: fan_count_to_rpm(0) = None (no fan).
/// fan_count_to_rpm(1350) = 1000 RPM.
fn smoke_nct6775_fan_tach_layout() -> TestResult {
    use crate::nct6775::fan_count_to_rpm;
    // Count=0 means stopped / not present.
    if fan_count_to_rpm(0).is_some() {
        return TestResult::Fail("fan count=0 should return None");
    }
    // Count=0xFFFF means overflow / not connected.
    if fan_count_to_rpm(0xFFFF).is_some() {
        return TestResult::Fail("fan count=0xFFFF should return None");
    }
    // 1350000 / 1350 = 1000 RPM.
    match fan_count_to_rpm(1350) {
        Some(1000) => {}
        other => {
            let _ = other;
            return TestResult::Fail("fan_count_to_rpm(1350) should return 1000");
        }
    }
    TestResult::Pass
}
kernel_test_in!("drivers/hwmon/nct6775", smoke_nct6775_fan_tach_layout);

/// PWM channel resolution: the trait's fan labels and the chip's
/// native pwm labels name the same channels; sensor labels don't
/// resolve.
fn smoke_nct6775_pwm_channel_labels() -> TestResult {
    use crate::nct6775::pwm_channel;
    if pwm_channel("fan1") != Some(0) || pwm_channel("pwm1") != Some(0) {
        return TestResult::Fail("fan1/pwm1 should both resolve to PWM channel 0");
    }
    if pwm_channel("fan5") != Some(4) || pwm_channel("pwm5") != Some(4) {
        return TestResult::Fail("fan5/pwm5 should both resolve to PWM channel 4");
    }
    if pwm_channel("temp1").is_some() || pwm_channel("in0").is_some() {
        return TestResult::Fail("sensor labels must not resolve to a PWM channel");
    }
    TestResult::Pass
}
kernel_test_in!("drivers/hwmon/nct6775", smoke_nct6775_pwm_channel_labels);

/// num_fans / num_temps counts for a few variants.
fn smoke_nct6775_chip_caps() -> TestResult {
    use crate::nct6775::NctChip;
    if NctChip::Nct6775F.num_fans() != 3 {
        return TestResult::Fail("NCT6775F should have 3 fans");
    }
    if NctChip::Nct6779D.num_fans() != 5 {
        return TestResult::Fail("NCT6779D should have 5 fans");
    }
    if NctChip::Nct6775F.num_temps() != 3 {
        return TestResult::Fail("NCT6775F should have 3 temp inputs");
    }
    if NctChip::Nct6779D.num_temps() != 6 {
        return TestResult::Fail("NCT6779D should have 6 temp inputs");
    }
    TestResult::Pass
}
kernel_test_in!("drivers/hwmon/nct6775", smoke_nct6775_chip_caps);

// ── registry ──────────────────────────────────────────────────────────

/// Registry starts empty; after registering one device it has count=1.
fn smoke_hwmon_registry() -> TestResult {
    // Note: registry is shared across tests; this test only checks that
    // sensors() works without panicking and count() returns a number.
    let count_before = crate::registry::count();
    crate::registry::register(crate::registry::RegisteredSensor {
        name: "test-sensor",
        description: "test",
        bus_loc: "test",
    });
    let count_after = crate::registry::count();
    if count_after <= count_before {
        return TestResult::Fail("registry count did not increase after register");
    }
    let sensors = crate::registry::sensors();
    if sensors.is_empty() {
        return TestResult::Fail("sensors() returned empty after registration");
    }
    TestResult::Pass
}
kernel_test_in!("drivers/hwmon/registry", smoke_hwmon_registry);

// ── sysfs bridge ──────────────────────────────────────────────────────

/// After registering a k10temp device and populating the hwmon class,
/// `/sys/class/hwmon/hwmon0` appears with a `name` attribute.
fn smoke_bridge_k10temp_hwmon0_enumerated() -> TestResult {
    use crate::k10temp::{chip_info, K10temp, AMD_RENOIR_NB};
    use alloc::sync::Arc;
    narf_filesystem::sysfs::__reset_for_test();
    crate::registry::__reset_devices_for_test();
    let chip = match chip_info(AMD_RENOIR_NB) {
        Some(c) => c,
        None => return TestResult::Fail("Renoir chip info missing"),
    };
    let dev = K10temp::new(0, 0, 0, chip);
    crate::registry::register_device(Arc::new(dev));
    crate::sysfs_bridge::populate_hwmon_class();
    // /sys/class/hwmon/hwmon0 must exist.
    let root = narf_filesystem::sysfs::sysfs_root()
        .get_child("class")
        .and_then(|c| c.get_child("hwmon"))
        .and_then(|h| h.get_child("hwmon0"));
    if root.is_none() {
        return TestResult::Fail("hwmon0 kobject not found under /sys/class/hwmon/");
    }
    TestResult::Pass
}
kernel_test_in!(
    "drivers/hwmon/bridge",
    smoke_bridge_k10temp_hwmon0_enumerated
);

/// `hwmon0/name` returns the chip name (`"k10temp\n"`).
fn smoke_bridge_name_attr_reads_k10temp() -> TestResult {
    use crate::k10temp::{chip_info, K10temp, AMD_RENOIR_NB};
    use alloc::sync::Arc;
    narf_filesystem::sysfs::__reset_for_test();
    crate::registry::__reset_devices_for_test();
    let chip = match chip_info(AMD_RENOIR_NB) {
        Some(c) => c,
        None => return TestResult::Fail("Renoir chip info missing"),
    };
    crate::registry::register_device(Arc::new(K10temp::new(0, 0, 0, chip)));
    crate::sysfs_bridge::populate_hwmon_class();
    let kobj = match narf_filesystem::sysfs::sysfs_root()
        .get_child("class")
        .and_then(|c| c.get_child("hwmon"))
        .and_then(|h| h.get_child("hwmon0"))
    {
        Some(k) => k,
        None => return TestResult::Fail("hwmon0 not found"),
    };
    match kobj.attr_show("name") {
        Some(s) if s == "k10temp\n" => TestResult::Pass,
        Some(s) => {
            let _ = s;
            TestResult::Fail("hwmon0/name did not return 'k10temp\\n'")
        }
        None => TestResult::Fail("hwmon0/name attr missing"),
    }
}
kernel_test_in!("drivers/hwmon/bridge", smoke_bridge_name_attr_reads_k10temp);

/// `temp1_input` on a hardware-less k10temp (no ECAM window attached,
/// so every SMN read fails) renders EMPTY — never a fabricated "0\n".
/// Before the #909 fix this fixture asserted the opposite: it accepted
/// the sentinel 0 the bridge invented for failed reads.
fn smoke_bridge_temp1_input_failed_read_renders_empty() -> TestResult {
    use crate::k10temp::{chip_info, K10temp, AMD_PHOENIX_NB};
    use alloc::sync::Arc;
    narf_filesystem::sysfs::__reset_for_test();
    crate::registry::__reset_devices_for_test();
    let chip = match chip_info(AMD_PHOENIX_NB) {
        Some(c) => c,
        None => return TestResult::Fail("Phoenix chip info missing"),
    };
    crate::registry::register_device(Arc::new(K10temp::new(0, 0, 0, chip)));
    crate::sysfs_bridge::populate_hwmon_class();
    let kobj = match narf_filesystem::sysfs::sysfs_root()
        .get_child("class")
        .and_then(|c| c.get_child("hwmon"))
        .and_then(|h| h.get_child("hwmon0"))
    {
        Some(k) => k,
        None => return TestResult::Fail("hwmon0 not found"),
    };
    match kobj.attr_show("temp1_input") {
        Some(s) if s.is_empty() => TestResult::Pass,
        Some(_) => TestResult::Fail("temp1_input fabricated a value for a failed read"),
        None => TestResult::Fail("temp1_input attr missing from hwmon0"),
    }
}
kernel_test_in!(
    "drivers/hwmon/bridge",
    smoke_bridge_temp1_input_failed_read_renders_empty
);

// ── Bridge read honesty (#909) ──────────────────────────────────────

/// Fake device whose every sensor read fails (returns `None`),
/// like a chip whose hardware window is not attached.
#[derive(Debug)]
struct FakeFailDevice;

impl crate::HwmonDevice for FakeFailDevice {
    fn name(&self) -> &str {
        "fakefail"
    }

    fn read_temp(&self, _label: &str) -> Option<i32> {
        None
    }

    fn read_fan(&self, _label: &str) -> Option<u32> {
        None
    }

    fn read_voltage(&self, _label: &str) -> Option<i32> {
        None
    }

    fn set_fan(&self, _label: &str, _level: u8) -> bool {
        false
    }

    fn list_labels(&self) -> alloc::vec::Vec<&str> {
        alloc::vec!["Tdie", "fan1", "in0"]
    }
}

/// Fake device whose every sensor read succeeds with a genuine zero.
#[derive(Debug)]
struct FakeZeroDevice;

impl crate::HwmonDevice for FakeZeroDevice {
    fn name(&self) -> &str {
        "fakezero"
    }

    fn read_temp(&self, _label: &str) -> Option<i32> {
        Some(0)
    }

    fn read_fan(&self, _label: &str) -> Option<u32> {
        Some(0)
    }

    fn read_voltage(&self, _label: &str) -> Option<i32> {
        Some(0)
    }

    fn set_fan(&self, _label: &str, _level: u8) -> bool {
        false
    }

    fn list_labels(&self) -> alloc::vec::Vec<&str> {
        alloc::vec!["Tdie", "fan1", "in0"]
    }
}

/// #909: across all three sensor classes, a failed read renders empty
/// while a genuine zero renders "0\n" — the two must never be
/// indistinguishable again.
fn smoke_bridge_failed_reads_empty_genuine_zero_renders() -> TestResult {
    use alloc::sync::Arc;
    narf_filesystem::sysfs::__reset_for_test();
    crate::registry::__reset_devices_for_test();
    crate::registry::register_device(Arc::new(FakeFailDevice));
    crate::registry::register_device(Arc::new(FakeZeroDevice));
    crate::sysfs_bridge::populate_hwmon_class();
    let class_hwmon = match narf_filesystem::sysfs::sysfs_root()
        .get_child("class")
        .and_then(|c| c.get_child("hwmon"))
    {
        Some(k) => k,
        None => return TestResult::Fail("/sys/class/hwmon not found"),
    };
    let fail_kobj = match class_hwmon.get_child("hwmon0") {
        Some(k) => k,
        None => return TestResult::Fail("hwmon0 (failing device) not found"),
    };
    let zero_kobj = match class_hwmon.get_child("hwmon1") {
        Some(k) => k,
        None => return TestResult::Fail("hwmon1 (zero device) not found"),
    };
    // `hwmon_attr_base`: `in` channels start at 0, temp / fan at 1.
    for attr in ["temp1_input", "fan1_input", "in0_input"] {
        match fail_kobj.attr_show(attr) {
            Some(s) if s.is_empty() => {}
            Some(_) => return TestResult::Fail("failed read rendered a value instead of empty"),
            None => return TestResult::Fail("input attr missing on failing device"),
        }
        match zero_kobj.attr_show(attr) {
            Some(s) if s == "0\n" => {}
            Some(_) => return TestResult::Fail("genuine zero did not render as '0\\n'"),
            None => return TestResult::Fail("input attr missing on zero device"),
        }
    }
    TestResult::Pass
}
kernel_test_in!(
    "drivers/hwmon/bridge",
    smoke_bridge_failed_reads_empty_genuine_zero_renders
);

/// Fake temp+humidity part (the sht3x/bme280 shape, #4113): one
/// temperature channel and one humidity channel, 45.5 %RH.
#[derive(Debug)]
struct FakeHumidityDevice;

impl crate::HwmonDevice for FakeHumidityDevice {
    fn name(&self) -> &str {
        "fakehumidity"
    }
    fn read_temp(&self, label: &str) -> Option<i32> {
        (label == "temp1").then_some(21_500)
    }
    fn read_fan(&self, _label: &str) -> Option<u32> {
        None
    }
    fn read_voltage(&self, _label: &str) -> Option<i32> {
        None
    }
    fn read_humidity(&self, label: &str) -> Option<i32> {
        (label == "humidity1").then_some(45_500)
    }
    fn set_fan(&self, _label: &str, _level: u8) -> bool {
        false
    }
    fn list_labels(&self) -> alloc::vec::Vec<&str> {
        alloc::vec!["temp1", "humidity1"]
    }
}

/// #4113 slice 1: the humidity channel publishes
/// `humidity1_input` in milli-percent beside `temp1_input`, with its
/// label; a device without the channel publishes no humidity attrs.
fn smoke_bridge_humidity_channel() -> TestResult {
    use alloc::sync::Arc;
    narf_filesystem::sysfs::__reset_for_test();
    crate::registry::__reset_devices_for_test();
    crate::registry::register_device(Arc::new(FakeHumidityDevice));
    crate::registry::register_device(Arc::new(FakeZeroDevice));
    crate::sysfs_bridge::populate_hwmon_class();
    let class_hwmon = match narf_filesystem::sysfs::sysfs_root()
        .get_child("class")
        .and_then(|c| c.get_child("hwmon"))
    {
        Some(k) => k,
        None => return TestResult::Fail("/sys/class/hwmon not found"),
    };
    let k = match class_hwmon.get_child("hwmon0") {
        Some(k) => k,
        None => return TestResult::Fail("hwmon0 (humidity device) not found"),
    };
    if k.attr_show("temp1_input").as_deref() != Some("21500\n")
        || k.attr_show("humidity1_input").as_deref() != Some("45500\n")
        || k.attr_show("humidity1_label").as_deref() != Some("humidity1\n")
    {
        return TestResult::Fail("humidity1 channel wrong");
    }
    let zero = match class_hwmon.get_child("hwmon1") {
        Some(k) => k,
        None => return TestResult::Fail("hwmon1 (zero device) not found"),
    };
    if zero.attr_show("humidity1_input").is_some() {
        return TestResult::Fail("device without humidity published humidity1_input");
    }
    TestResult::Pass
}
kernel_test_in!("drivers/hwmon/bridge", smoke_bridge_humidity_channel);

/// Fake device with real hardware limits and one controllable fan
/// channel. `set_fan` records the duty it was driven with;
/// `read_pwm` reports it back — the shape a real PWM chip (nct6775,
/// it87) presents to the bridge.
#[derive(Debug)]
struct FakeControlDevice {
    duty: core::sync::atomic::AtomicU8,
    set_fan_called: core::sync::atomic::AtomicBool,
}

impl FakeControlDevice {
    fn new() -> Self {
        Self {
            duty: core::sync::atomic::AtomicU8::new(0),
            set_fan_called: core::sync::atomic::AtomicBool::new(false),
        }
    }
}

impl crate::HwmonDevice for FakeControlDevice {
    fn name(&self) -> &str {
        "fakecontrol"
    }

    fn read_temp(&self, label: &str) -> Option<i32> {
        if label == "Tdie" {
            Some(42_000)
        } else {
            None
        }
    }

    fn read_fan(&self, label: &str) -> Option<u32> {
        if label == "fan1" {
            Some(1200)
        } else {
            None
        }
    }

    fn read_voltage(&self, _label: &str) -> Option<i32> {
        None
    }

    fn set_fan(&self, label: &str, level: u8) -> bool {
        use core::sync::atomic::Ordering;
        if label != "fan1" {
            return false;
        }
        self.duty.store(level, Ordering::SeqCst);
        self.set_fan_called.store(true, Ordering::SeqCst);
        true
    }

    fn temp_attr_mode(&self, label: &str, attr: crate::TempAttr) -> Option<crate::AttrMode> {
        (label == "Tdie" && matches!(attr, crate::TempAttr::Max | crate::TempAttr::Crit))
            .then_some(crate::AttrMode::ReadOnly)
    }

    fn read_temp_attr(&self, label: &str, attr: crate::TempAttr) -> Option<i64> {
        match (label, attr) {
            ("Tdie", crate::TempAttr::Max) => Some(85_000),
            ("Tdie", crate::TempAttr::Crit) => Some(95_000),
            _ => None,
        }
    }

    fn read_pwm(&self, label: &str) -> Option<u8> {
        if label == "fan1" {
            Some(self.duty.load(core::sync::atomic::Ordering::SeqCst))
        } else {
            None
        }
    }

    fn supports_fan_control(&self, label: &str) -> bool {
        label == "fan1"
    }

    fn list_labels(&self) -> alloc::vec::Vec<&str> {
        alloc::vec!["Tdie", "fan1"]
    }
}

/// Fetch `hwmon0` from a freshly populated class with exactly one
/// device registered. Returns `None` (fixture failure) when absent.
fn hwmon0_kobj() -> Option<narf_lib::tcb_arena::TcbArc<narf_filesystem::sysfs::Kobject>> {
    narf_filesystem::sysfs::sysfs_root()
        .get_child("class")
        .and_then(|c| c.get_child("hwmon"))
        .and_then(|h| h.get_child("hwmon0"))
}

/// #909: `temp1_max` / `temp1_crit` render the DEVICE's limits
/// (85 °C / 95 °C here) — before the fix the bridge rendered its own
/// hardcoded 100000 / 105000 constants for every chip.
fn smoke_bridge_thresholds_come_from_device() -> TestResult {
    use alloc::sync::Arc;
    narf_filesystem::sysfs::__reset_for_test();
    crate::registry::__reset_devices_for_test();
    crate::registry::register_device(Arc::new(FakeControlDevice::new()));
    crate::sysfs_bridge::populate_hwmon_class();
    let kobj = match hwmon0_kobj() {
        Some(k) => k,
        None => return TestResult::Fail("hwmon0 not found"),
    };
    match kobj.attr_show("temp1_max") {
        Some(s) if s == "85000\n" => {}
        Some(_) => return TestResult::Fail("temp1_max did not render the device limit 85000"),
        None => return TestResult::Fail("temp1_max missing though the device reports a limit"),
    }
    match kobj.attr_show("temp1_crit") {
        Some(s) if s == "95000\n" => {}
        Some(_) => return TestResult::Fail("temp1_crit did not render the device limit 95000"),
        None => return TestResult::Fail("temp1_crit missing though the device reports a limit"),
    }
    TestResult::Pass
}
kernel_test_in!(
    "drivers/hwmon/bridge",
    smoke_bridge_thresholds_come_from_device
);

/// #909: a device that reports no limits gets NO threshold
/// attributes (never the old fabricated constants), and a fan
/// channel without control support gets NO `pwm1` attribute — a
/// published control is never a dead end.
fn smoke_bridge_no_limits_no_threshold_attrs_no_pwm() -> TestResult {
    use alloc::sync::Arc;
    narf_filesystem::sysfs::__reset_for_test();
    crate::registry::__reset_devices_for_test();
    crate::registry::register_device(Arc::new(FakeFailDevice));
    crate::sysfs_bridge::populate_hwmon_class();
    let kobj = match hwmon0_kobj() {
        Some(k) => k,
        None => return TestResult::Fail("hwmon0 not found"),
    };
    if kobj.attr_show("temp1_max").is_some() {
        return TestResult::Fail("temp1_max published for a device with no hardware limit");
    }
    if kobj.attr_show("temp1_crit").is_some() {
        return TestResult::Fail("temp1_crit published for a device with no hardware limit");
    }
    if kobj.attr_show("pwm1").is_some() || kobj.attr_is_writable("pwm1") {
        return TestResult::Fail("pwm1 published for a fan channel with no control support");
    }
    TestResult::Pass
}
kernel_test_in!(
    "drivers/hwmon/bridge",
    smoke_bridge_no_limits_no_threshold_attrs_no_pwm
);

/// #909: coretemp's `temp1_crit` is the device's Tjmax (95 °C for
/// this fixture device — a value the old hardcoded bridge could
/// never produce in the crit slot), and coretemp gets no `temp1_max`
/// because the hardware exposes no separate high limit.
fn smoke_bridge_coretemp_crit_is_device_tjmax() -> TestResult {
    use crate::coretemp::Coretemp;
    use alloc::sync::Arc;
    narf_filesystem::sysfs::__reset_for_test();
    crate::registry::__reset_devices_for_test();
    crate::registry::register_device(Arc::new(Coretemp::new(95, 0)));
    crate::sysfs_bridge::populate_hwmon_class();
    let kobj = match hwmon0_kobj() {
        Some(k) => k,
        None => return TestResult::Fail("hwmon0 not found"),
    };
    match kobj.attr_show("temp1_crit") {
        Some(s) if s == "95000\n" => {}
        Some(_) => return TestResult::Fail("temp1_crit did not render the device Tjmax 95000"),
        None => return TestResult::Fail("temp1_crit missing for coretemp"),
    }
    if kobj.attr_show("temp1_max").is_some() {
        return TestResult::Fail("temp1_max published though coretemp has no max limit");
    }
    TestResult::Pass
}
kernel_test_in!(
    "drivers/hwmon/bridge",
    smoke_bridge_coretemp_crit_is_device_tjmax
);

/// #909: the `pwm1` store is the userspace production caller of
/// `set_fan` — a valid write lands in the driver with the exact
/// duty, the show reads the duty back, and malformed / out-of-range
/// writes are rejected without touching the driver.
fn smoke_bridge_pwm_store_drives_set_fan() -> TestResult {
    use alloc::sync::Arc;
    use core::sync::atomic::Ordering;
    narf_filesystem::sysfs::__reset_for_test();
    crate::registry::__reset_devices_for_test();
    let dev = Arc::new(FakeControlDevice::new());
    crate::registry::register_device(dev.clone());
    crate::sysfs_bridge::populate_hwmon_class();
    let kobj = match hwmon0_kobj() {
        Some(k) => k,
        None => return TestResult::Fail("hwmon0 not found"),
    };
    if !kobj.attr_is_writable("pwm1") {
        return TestResult::Fail("pwm1 not writable for a controllable fan channel");
    }
    match kobj.attr_show("pwm1") {
        Some(s) if s == "0\n" => {}
        Some(_) => return TestResult::Fail("pwm1 did not show the initial duty 0"),
        None => return TestResult::Fail("pwm1 attr missing"),
    }
    match kobj.attr_store("pwm1", b"200\n") {
        Some(Ok(())) => {}
        Some(Err(_)) => return TestResult::Fail("pwm1 store of 200 was rejected"),
        None => return TestResult::Fail("pwm1 has no store callback"),
    }
    if !dev.set_fan_called.load(Ordering::SeqCst) || dev.duty.load(Ordering::SeqCst) != 200 {
        return TestResult::Fail("pwm1 store did not drive set_fan with duty 200");
    }
    match kobj.attr_show("pwm1") {
        Some(s) if s == "200\n" => {}
        Some(_) => return TestResult::Fail("pwm1 did not read back duty 200"),
        None => return TestResult::Fail("pwm1 attr missing after store"),
    }
    for bad in [
        &b"256"[..],
        &b"1000"[..],
        &b"fast"[..],
        &b""[..],
        &b"-1"[..],
    ] {
        match kobj.attr_store("pwm1", bad) {
            Some(Err(_)) => {}
            Some(Ok(())) => return TestResult::Fail("pwm1 store accepted invalid input"),
            None => return TestResult::Fail("pwm1 has no store callback"),
        }
    }
    if dev.duty.load(Ordering::SeqCst) != 200 {
        return TestResult::Fail("a rejected pwm1 store changed the driven duty");
    }
    TestResult::Pass
}
kernel_test_in!(
    "drivers/hwmon/bridge",
    smoke_bridge_pwm_store_drives_set_fan
);

// ── Thermal composition (#909) ──────────────────────────────────────

/// The cooling adapter forwards the governor's level to `set_fan`
/// unchanged — the adapter is the in-kernel production caller that
/// connects the thermal loop to the hwmon drivers.
fn smoke_cooling_adapter_drives_set_fan() -> TestResult {
    use alloc::sync::Arc;
    use core::sync::atomic::Ordering;
    use narf_power::thermal::CoolingDevice as _;
    let dev = Arc::new(FakeControlDevice::new());
    let cooling = crate::cooling::HwmonCoolingDevice::new(dev.clone(), "fan1");
    cooling.set_level(77);
    if !dev.set_fan_called.load(Ordering::SeqCst) || dev.duty.load(Ordering::SeqCst) != 77 {
        return TestResult::Fail("cooling adapter did not drive set_fan with level 77");
    }
    TestResult::Pass
}
kernel_test_in!(
    "drivers/hwmon/cooling",
    smoke_cooling_adapter_drives_set_fan
);

/// End to end: a controllable device in the hwmon registry is picked
/// up by `register_hwmon_cooling_devices`, and the thermal
/// governor's `set_cooling_level` reaches its `set_fan`.
fn smoke_cooling_registration_reaches_governor() -> TestResult {
    use alloc::sync::Arc;
    use core::sync::atomic::Ordering;
    narf_power::thermal::init();
    crate::registry::__reset_devices_for_test();
    let dev = Arc::new(FakeControlDevice::new());
    crate::registry::register_device(dev.clone());
    crate::cooling::register_hwmon_cooling_devices();
    match narf_power::thermal::set_cooling_level(55) {
        Ok(()) => {}
        Err(_) => return TestResult::Fail("set_cooling_level failed after registration"),
    }
    if dev.duty.load(Ordering::SeqCst) != 55 {
        return TestResult::Fail("governor level 55 did not reach the device's set_fan");
    }
    TestResult::Pass
}
kernel_test_in!(
    "drivers/hwmon/cooling",
    smoke_cooling_registration_reaches_governor
);

// ── Power-service temperature provider (#914) ───────────────────────

/// Minimal `HwmonDevice` whose temperature reads come from fixed
/// per-label values — the fake the provider fixtures resolve
/// against in the shared registry.
#[derive(Debug)]
struct FakeTempDevice {
    name: &'static str,
    tdie: Option<i32>,
    tpackage: Option<i32>,
}

impl crate::HwmonDevice for FakeTempDevice {
    fn name(&self) -> &str {
        self.name
    }

    fn read_temp(&self, label: &str) -> Option<i32> {
        match label {
            "Tdie" => self.tdie,
            "Tpackage" => self.tpackage,
            _ => None,
        }
    }

    fn read_fan(&self, _label: &str) -> Option<u32> {
        None
    }

    fn read_voltage(&self, _label: &str) -> Option<i32> {
        None
    }

    fn set_fan(&self, _label: &str, _level: u8) -> bool {
        false
    }

    fn list_labels(&self) -> alloc::vec::Vec<&str> {
        let mut labels = alloc::vec::Vec::new();
        if self.tdie.is_some() {
            labels.push("Tdie");
        }
        if self.tpackage.is_some() {
            labels.push("Tpackage");
        }
        labels
    }
}

/// Restore the power service's CPU temperature provider to a
/// None-returning one, so a fixture's registration cannot leak a
/// live provider into other tests sharing the boot.
fn restore_none_cpu_provider() {
    use alloc::sync::Arc;
    let cap = narf_power::bootstrap_power_authority();
    let providers = narf_power::service::StateProviders {
        ac_adapter: None,
        lid: None,
        battery: None,
        cpu_temp_mc: Some(Arc::new(|| None)),
        gpu_temp_mc: None,
    };
    let _ = narf_power::service::register_state_providers(&cap, providers);
}

/// With both CPU temperature drivers present, the provider reads
/// k10temp's `Tdie` — and the fused snapshot the power service
/// produces carries it in `cpu_tdie_mc`.
fn smoke_power_provider_prefers_k10temp_tdie() -> TestResult {
    use alloc::sync::Arc;
    crate::registry::__reset_devices_for_test();
    crate::registry::register_device(Arc::new(FakeTempDevice {
        name: "coretemp",
        tdie: None,
        tpackage: Some(55_000),
    }));
    crate::registry::register_device(Arc::new(FakeTempDevice {
        name: "k10temp",
        tdie: Some(67_500),
        tpackage: None,
    }));
    if crate::power_providers::cpu_temp_mc() != Some(67_500) {
        crate::registry::__reset_devices_for_test();
        return TestResult::Fail("provider must prefer k10temp Tdie");
    }
    crate::power_providers::register_temp_providers();
    let got = narf_power::service::snapshot().cpu_tdie_mc;
    restore_none_cpu_provider();
    crate::registry::__reset_devices_for_test();
    if got != Some(67_500) {
        return TestResult::Fail("snapshot cpu_tdie_mc must carry the Tdie reading");
    }
    TestResult::Pass
}
kernel_test_in!(
    "drivers/hwmon/power-providers",
    smoke_power_provider_prefers_k10temp_tdie
);

/// Intel fallback: with no k10temp device, coretemp's package
/// sensor feeds the provider.
fn smoke_power_provider_coretemp_fallback() -> TestResult {
    use alloc::sync::Arc;
    crate::registry::__reset_devices_for_test();
    crate::registry::register_device(Arc::new(FakeTempDevice {
        name: "coretemp",
        tdie: None,
        tpackage: Some(55_000),
    }));
    let got = crate::power_providers::cpu_temp_mc();
    crate::registry::__reset_devices_for_test();
    if got != Some(55_000) {
        return TestResult::Fail("provider must fall back to coretemp Tpackage");
    }
    TestResult::Pass
}
kernel_test_in!(
    "drivers/hwmon/power-providers",
    smoke_power_provider_coretemp_fallback
);

/// No CPU temperature driver probed: the provider yields `None`
/// and the snapshot field stays unknown — never a fabricated zero.
fn smoke_power_provider_absent_is_none() -> TestResult {
    crate::registry::__reset_devices_for_test();
    if crate::power_providers::cpu_temp_mc().is_some() {
        return TestResult::Fail("provider must be None with an empty registry");
    }
    crate::power_providers::register_temp_providers();
    let got = narf_power::service::snapshot().cpu_tdie_mc;
    restore_none_cpu_provider();
    if got.is_some() {
        return TestResult::Fail("snapshot cpu_tdie_mc must stay None without a source");
    }
    TestResult::Pass
}
kernel_test_in!(
    "drivers/hwmon/power-providers",
    smoke_power_provider_absent_is_none
);

/// `temp1_label` returns the label string with a newline.
fn smoke_bridge_temp1_label_returns_tctl() -> TestResult {
    use crate::k10temp::{chip_info, K10temp, AMD_RENOIR_NB};
    use alloc::sync::Arc;
    narf_filesystem::sysfs::__reset_for_test();
    crate::registry::__reset_devices_for_test();
    let chip = match chip_info(AMD_RENOIR_NB) {
        Some(c) => c,
        None => return TestResult::Fail("Renoir chip info missing"),
    };
    crate::registry::register_device(Arc::new(K10temp::new(0, 0, 0, chip)));
    crate::sysfs_bridge::populate_hwmon_class();
    let kobj = match narf_filesystem::sysfs::sysfs_root()
        .get_child("class")
        .and_then(|c| c.get_child("hwmon"))
        .and_then(|h| h.get_child("hwmon0"))
    {
        Some(k) => k,
        None => return TestResult::Fail("hwmon0 not found"),
    };
    match kobj.attr_show("temp1_label") {
        // k10temp's first label is "Tctl"
        Some(s) if s.trim_end_matches('\n') == "Tctl" => TestResult::Pass,
        Some(s) => {
            let _ = s;
            TestResult::Fail("temp1_label did not return 'Tctl'")
        }
        None => TestResult::Fail("temp1_label attr missing"),
    }
}
kernel_test_in!(
    "drivers/hwmon/bridge",
    smoke_bridge_temp1_label_returns_tctl
);

/// Two devices produce hwmon0 and hwmon1.
fn smoke_bridge_multiple_devices_enumerated() -> TestResult {
    use crate::coretemp::Coretemp;
    use crate::k10temp::{chip_info, K10temp, AMD_RENOIR_NB};
    use alloc::sync::Arc;
    narf_filesystem::sysfs::__reset_for_test();
    crate::registry::__reset_devices_for_test();
    let chip = match chip_info(AMD_RENOIR_NB) {
        Some(c) => c,
        None => return TestResult::Fail("Renoir chip info missing"),
    };
    crate::registry::register_device(Arc::new(K10temp::new(0, 0, 0, chip)));
    crate::registry::register_device(Arc::new(Coretemp::new(100, 0)));
    crate::sysfs_bridge::populate_hwmon_class();
    let class_hwmon = match narf_filesystem::sysfs::sysfs_root()
        .get_child("class")
        .and_then(|c| c.get_child("hwmon"))
    {
        Some(k) => k,
        None => return TestResult::Fail("/sys/class/hwmon not found"),
    };
    let names = class_hwmon.child_names();
    if !names.iter().any(|n| n == "hwmon0") {
        return TestResult::Fail("hwmon0 missing");
    }
    if !names.iter().any(|n| n == "hwmon1") {
        return TestResult::Fail("hwmon1 missing");
    }
    TestResult::Pass
}
kernel_test_in!(
    "drivers/hwmon/bridge",
    smoke_bridge_multiple_devices_enumerated
);

/// NCT6779D has 5 fans; bridge should expose fan1_input through fan5_input.
fn smoke_bridge_nct6779d_five_fan_inputs() -> TestResult {
    use crate::nct6775::{Nct6775, NctChip, NCT6779D_ID};
    use alloc::sync::Arc;
    narf_filesystem::sysfs::__reset_for_test();
    crate::registry::__reset_devices_for_test();
    let dev = Nct6775::new(NctChip::Nct6779D, NCT6779D_ID, 0x2E, 0x2F);
    crate::registry::register_device(Arc::new(dev));
    crate::sysfs_bridge::populate_hwmon_class();
    let kobj = match narf_filesystem::sysfs::sysfs_root()
        .get_child("class")
        .and_then(|c| c.get_child("hwmon"))
        .and_then(|h| h.get_child("hwmon0"))
    {
        Some(k) => k,
        None => return TestResult::Fail("hwmon0 not found"),
    };
    for i in 1u32..=5 {
        let attr = alloc::format!("fan{}_input", i);
        if kobj.attr_show(&attr).is_none() {
            return TestResult::Fail("NCT6779D fan attr missing");
        }
    }
    TestResult::Pass
}
kernel_test_in!(
    "drivers/hwmon/bridge",
    smoke_bridge_nct6779d_five_fan_inputs
);

/// Fake device with a writable `update_interval` (the ina226 /
/// sht3x shape): the store records the programmed interval and
/// the show reports it back.
#[derive(Debug)]
struct FakeIntervalDevice {
    interval_ms: core::sync::atomic::AtomicU32,
}

impl crate::HwmonDevice for FakeIntervalDevice {
    fn name(&self) -> &str {
        "fakeinterval"
    }

    fn read_temp(&self, _label: &str) -> Option<i32> {
        Some(25_000)
    }

    fn read_fan(&self, _label: &str) -> Option<u32> {
        None
    }

    fn read_voltage(&self, _label: &str) -> Option<i32> {
        None
    }

    fn set_fan(&self, _label: &str, _level: u8) -> bool {
        false
    }

    fn update_interval_mode(&self) -> Option<crate::AttrMode> {
        Some(crate::AttrMode::ReadWrite)
    }

    fn read_update_interval_ms(&self) -> Option<u32> {
        Some(self.interval_ms.load(core::sync::atomic::Ordering::SeqCst))
    }

    fn write_update_interval_ms(&self, value: i64) -> Result<(), crate::HwmonError> {
        let ms = u32::try_from(value).map_err(|_| crate::HwmonError::InvalidValue)?;
        self.interval_ms
            .store(ms, core::sync::atomic::Ordering::SeqCst);
        Ok(())
    }

    fn list_labels(&self) -> alloc::vec::Vec<&str> {
        alloc::vec!["temp1"]
    }
}

/// `update_interval` exists only where the chip has the feature:
/// coretemp (no variable update rate in Linux) publishes none —
/// never the old stub "1000\n" — while a device that provides
/// one gets a live, writable attribute whose store reaches the
/// driver and whose show reports what was programmed.
fn smoke_bridge_update_interval_attr() -> TestResult {
    use crate::coretemp::Coretemp;
    use alloc::sync::Arc;
    narf_filesystem::sysfs::__reset_for_test();
    crate::registry::__reset_devices_for_test();
    crate::registry::register_device(Arc::new(Coretemp::new(105, 0)));
    crate::registry::register_device(Arc::new(FakeIntervalDevice {
        interval_ms: core::sync::atomic::AtomicU32::new(250),
    }));
    crate::sysfs_bridge::populate_hwmon_class();
    let class_hwmon = match narf_filesystem::sysfs::sysfs_root()
        .get_child("class")
        .and_then(|c| c.get_child("hwmon"))
    {
        Some(k) => k,
        None => return TestResult::Fail("/sys/class/hwmon not found"),
    };
    let coretemp = match class_hwmon.get_child("hwmon0") {
        Some(k) => k,
        None => return TestResult::Fail("hwmon0 not found"),
    };
    if coretemp.attr_show("update_interval").is_some() {
        return TestResult::Fail("coretemp must not publish update_interval");
    }
    let fake = match class_hwmon.get_child("hwmon1") {
        Some(k) => k,
        None => return TestResult::Fail("hwmon1 not found"),
    };
    if fake.attr_show("update_interval").as_deref() != Some("250\n") {
        return TestResult::Fail("update_interval did not render the device interval");
    }
    if fake.attr_store("update_interval", b"500\n") != Some(Ok(()))
        || fake.attr_show("update_interval").as_deref() != Some("500\n")
    {
        return TestResult::Fail("update_interval store did not reach the device");
    }
    // kstrtol junk and a driver-refused negative both fail the
    // store and leave the programmed interval alone.
    if fake.attr_store("update_interval", b"junk\n")
        != Some(Err(narf_filesystem::FsError::InvalidData))
        || fake.attr_store("update_interval", b"-1\n")
            != Some(Err(narf_filesystem::FsError::InvalidData))
        || fake.attr_show("update_interval").as_deref() != Some("500\n")
    {
        return TestResult::Fail("update_interval accepted an invalid store");
    }
    TestResult::Pass
}
kernel_test_in!("drivers/hwmon/bridge", smoke_bridge_update_interval_attr);

/// nct6775 voltage decode: 8 mV/LSB for the undivided inputs, and the
/// per-input scaled form `DIV_ROUND_CLOSEST(raw * scale, 100)`.
fn smoke_nct6775_voltage_decode() -> TestResult {
    use crate::nct6775::{in_from_reg, in_from_reg_scaled};
    if in_from_reg(0) != 0 || in_from_reg(100) != 800 || in_from_reg(255) != 2040 {
        return TestResult::Fail("nct6775 in_from_reg (8 mV/LSB) wrong");
    }
    if in_from_reg_scaled(100, 800) != 800 || in_from_reg_scaled(255, 1600) != 4080 {
        return TestResult::Fail("nct6775 in_from_reg_scaled wrong");
    }
    TestResult::Pass
}
kernel_test_in!("drivers/hwmon/nct6775", smoke_nct6775_voltage_decode);

/// nct6775 temperature decode: lm75-style 16-bit (1/128 °C) and the
/// byte-register helper. 0x3200 → 50.0 °C, 0x3280 → 50.5 °C, and a
/// negative two's-complement value 0xCE00 → -50.0 °C.
fn smoke_nct6775_temp_decode() -> TestResult {
    use crate::nct6775::{reg_is_word_sized, temp_from_reg, temp_from_reg_word};
    if temp_from_reg_word(0x3200) != 50_000
        || temp_from_reg_word(0x3280) != 50_500
        || temp_from_reg_word(0xCE00) != -50_000
    {
        return TestResult::Fail("nct6775 temp_from_reg_word wrong");
    }
    if temp_from_reg(50) != 50_000 || temp_from_reg(0) != 0 || temp_from_reg(206) != -50_000 {
        return TestResult::Fail("nct6775 temp_from_reg (byte) wrong");
    }
    if !reg_is_word_sized(0x150) || !reg_is_word_sized(0x630) || reg_is_word_sized(0x27) {
        return TestResult::Fail("nct6775 reg_is_word_sized classification wrong");
    }
    TestResult::Pass
}
kernel_test_in!("drivers/hwmon/nct6775", smoke_nct6775_temp_decode);

// ── it87 ──────────────────────────────────────────────────────────────

/// it87 fan tach decode: 16-bit `1350000/(count*2)` and 8-bit with a
/// divisor. count 0 / 0xffff → None (stopped / disconnected).
fn smoke_it87_fan_decode() -> TestResult {
    use crate::it87::{fan16_to_rpm, fan8_to_rpm};
    if fan16_to_rpm(0).is_some() || fan16_to_rpm(0xffff).is_some() {
        return TestResult::Fail("it87 fan16 count 0/0xffff should be None");
    }
    if fan16_to_rpm(675) != Some(1000) || fan16_to_rpm(1350) != Some(500) {
        return TestResult::Fail("it87 fan16_to_rpm wrong");
    }
    if fan8_to_rpm(0, 2).is_some() || fan8_to_rpm(255, 2).is_some() {
        return TestResult::Fail("it87 fan8 count 0/255 should be None");
    }
    if fan8_to_rpm(54, 2) != Some(12_500) {
        return TestResult::Fail("it87 fan8_to_rpm wrong");
    }
    TestResult::Pass
}
kernel_test_in!("drivers/hwmon/it87", smoke_it87_fan_decode);

/// it87 voltage (16 mV/LSB) and signed-byte temperature decode.
fn smoke_it87_voltage_temp_decode() -> TestResult {
    use crate::it87::{temp_from_reg, vin_from_reg};
    if vin_from_reg(0) != 0 || vin_from_reg(75) != 1200 || vin_from_reg(255) != 4080 {
        return TestResult::Fail("it87 vin_from_reg wrong");
    }
    if temp_from_reg(0) != 0 || temp_from_reg(40) != 40_000 || temp_from_reg(0xFF) != -1000 {
        return TestResult::Fail("it87 temp_from_reg (signed byte) wrong");
    }
    TestResult::Pass
}
kernel_test_in!("drivers/hwmon/it87", smoke_it87_voltage_temp_decode);

// ── applesmc ──────────────────────────────────────────────────────────

/// applesmc SMC value decode: sp78 (signed 8.8) → millidegrees, and
/// fpe2 (14.2 unsigned) → RPM.
fn smoke_applesmc_value_decode() -> TestResult {
    use crate::applesmc::{fpe2_to_rpm, sp78_to_mc};
    if sp78_to_mc(0x1E, 0x00) != 30_000
        || sp78_to_mc(0x32, 0x80) != 50_500
        || sp78_to_mc(0xFF, 0x00) != -1000
    {
        return TestResult::Fail("applesmc sp78_to_mc wrong");
    }
    if fpe2_to_rpm(0x0B, 0xB8) != 750
        || fpe2_to_rpm(0x4E, 0x20) != 5000
        || fpe2_to_rpm(0x00, 0x00) != 0
    {
        return TestResult::Fail("applesmc fpe2_to_rpm wrong");
    }
    TestResult::Pass
}
kernel_test_in!("drivers/hwmon/applesmc", smoke_applesmc_value_decode);

// ── jc42 ──────────────────────────────────────────────────────────────

/// jc42 temperature decode: 13-bit two's-complement, 0.0625 °C/LSB,
/// with the top three alarm-flag bits masked off. 0x0190 → 25 °C;
/// 0x1FFF → one LSB below zero; 0x1C00 → -64 °C.
fn smoke_jc42_temp_decode() -> TestResult {
    use crate::jc42::temp_from_reg;
    if temp_from_reg(0x0190) != 25_000 {
        return TestResult::Fail("jc42 temp_from_reg(0x0190) should be 25000");
    }
    if temp_from_reg(0x1FFF) != -62 {
        return TestResult::Fail("jc42 temp_from_reg(0x1FFF) should be -62");
    }
    if temp_from_reg(0x1C00) != -64_000 {
        return TestResult::Fail("jc42 temp_from_reg(0x1C00) should be -64000");
    }
    // Alarm flag bits [15:13] must not affect the decoded value.
    if temp_from_reg(0xE190) != temp_from_reg(0x0190) {
        return TestResult::Fail("jc42 alarm flag bits leaked into temperature");
    }
    TestResult::Pass
}
kernel_test_in!("drivers/hwmon/jc42", smoke_jc42_temp_decode);

// ── dell_smm ──────────────────────────────────────────────────────────

// ── Late registration / unregister (hwmon_device_register_with_info) ──

/// Linux `hwmon_device_register_with_info` works whenever a driver calls
/// it and `hwmon_device_unregister` removes the class device and frees
/// its `hwmon_ida` id (`ida_alloc` hands out the lowest free id). A device
/// registered after the bridge ran gets `hwmon<id>` at once; an
/// unregistered one loses its node, its registry entry and the snapshot
/// registered with it, and its number is reused.
fn smoke_bridge_late_registration_and_unregister() -> TestResult {
    use crate::registry::{self, HwmonId, RegisteredSensor};
    use alloc::sync::Arc;
    narf_filesystem::sysfs::__reset_for_test();
    registry::__reset_devices_for_test();
    let dev = |name: &'static str| {
        Arc::new(FakeTempDevice {
            name,
            tdie: Some(41_000),
            tpackage: None,
        })
    };
    let node = |n: &str| {
        narf_filesystem::sysfs::sysfs_root()
            .get_child("class")
            .and_then(|c| c.get_child("hwmon"))
            .and_then(|h| h.get_child(n))
    };
    let early = registry::register_device(dev("early"));
    if early != HwmonId(0) || node("hwmon0").is_some() {
        return TestResult::Fail("registration before the bridge published a node");
    }
    crate::sysfs_bridge::populate_hwmon_class();
    let late = registry::hwmon_device_register_with_info(
        RegisteredSensor {
            name: "late",
            description: "late",
            bus_loc: "",
        },
        dev("late"),
    );
    match node("hwmon1") {
        Some(k)
            if late == HwmonId(1)
                && k.attr_show("name").as_deref() == Some("late\n")
                && k.attr_show("temp1_input").as_deref() == Some("41000\n") => {}
        _ => return TestResult::Fail("late registration got no hwmon1 node"),
    }
    let snapshots = registry::count();
    if !registry::unregister_device(late)
        || node("hwmon1").is_some()
        || registry::device_count() != 1
        || registry::count() != snapshots - 1
        || registry::unregister_device(late)
    {
        return TestResult::Fail("unregister left the device, its node or its snapshot");
    }
    if !registry::unregister_device(early) || node("hwmon0").is_some() {
        return TestResult::Fail("unregister of a bridge-published device left hwmon0");
    }
    // ida_alloc: the freed id 0 comes back first.
    let again = registry::register_device(dev("again"));
    let reused = node("hwmon0").and_then(|k| k.attr_show("name"));
    registry::__reset_devices_for_test();
    if again != HwmonId(0) || reused.as_deref() != Some("again\n") {
        return TestResult::Fail("freed hwmon id not reused");
    }
    TestResult::Pass
}
kernel_test_in!(
    "drivers/hwmon/bridge",
    smoke_bridge_late_registration_and_unregister
);

/// Linux `hwmon_device_register_with_info` → `device_add`: every class
/// device announces itself with a KOBJ_ADD uevent once its attributes
/// exist (`SUBSYSTEM=hwmon`, `DEVPATH` of `hwmon<N>`), and
/// `hwmon_device_unregister` → `device_del` with KOBJ_REMOVE — for a
/// device the Stage::Late bridge publishes and for one registered after
/// it alike. The thermal hand-off follows the same lifetime: a fan
/// registered after `register_hwmon_cooling_devices` ran is driven by
/// the governor at once, and an unregistered one no longer is
/// (`thermal_cooling_device_unregister`).
fn smoke_bridge_uevents_and_late_cooling_hand_off() -> TestResult {
    use crate::registry::{self, HwmonId};
    use alloc::sync::Arc;
    use core::sync::atomic::Ordering;
    use narf_filesystem::uevent::{UeventAction, UeventReader};
    narf_filesystem::sysfs::__reset_for_test();
    registry::__reset_devices_for_test();
    narf_power::thermal::init();
    let mut events = UeventReader::new();
    let early = Arc::new(FakeControlDevice::new());
    let early_id = registry::register_device(early.clone());
    if early_id != HwmonId(0) || !events.drain(8).is_empty() {
        registry::__reset_devices_for_test();
        return TestResult::Fail("a device before the bridge announced itself");
    }
    crate::sysfs_bridge::populate_hwmon_class();
    let added = events.drain(8);
    if added.len() != 1
        || added[0].action != UeventAction::Add
        || added[0].devpath != "/class/hwmon/hwmon0"
        || added[0].subsystem != "hwmon"
    {
        registry::__reset_devices_for_test();
        return TestResult::Fail("bridge publication did not emit KOBJ_ADD for hwmon0");
    }
    crate::cooling::register_hwmon_cooling_devices();
    let late = Arc::new(FakeControlDevice::new());
    let late_id = registry::register_device(late.clone());
    let added = events.drain(8);
    let level = narf_power::thermal::set_cooling_level(66);
    let result = (|| {
        if late_id != HwmonId(1)
            || added.len() != 1
            || added[0].action != UeventAction::Add
            || added[0].devpath != "/class/hwmon/hwmon1"
            || added[0].subsystem != "hwmon"
        {
            return Err("late registration did not emit KOBJ_ADD for hwmon1");
        }
        if level.is_err()
            || early.duty.load(Ordering::SeqCst) != 66
            || late.duty.load(Ordering::SeqCst) != 66
        {
            return Err("a fan registered after Stage::Late was not handed to the governor");
        }
        if !registry::unregister_device(late_id) {
            return Err("unregister failed");
        }
        let removed = events.drain(8);
        if removed.len() != 1
            || removed[0].action != UeventAction::Remove
            || removed[0].devpath != "/class/hwmon/hwmon1"
        {
            return Err("unregister did not emit KOBJ_REMOVE for hwmon1");
        }
        if narf_power::thermal::set_cooling_level(77).is_err()
            || early.duty.load(Ordering::SeqCst) != 77
            || late.duty.load(Ordering::SeqCst) != 66
        {
            return Err("the governor still drives an unregistered device's fan");
        }
        Ok(())
    })();
    registry::__reset_devices_for_test();
    narf_power::thermal::init();
    match result {
        Ok(()) => TestResult::Pass,
        Err(e) => TestResult::Fail(e),
    }
}
kernel_test_in!(
    "drivers/hwmon/bridge",
    smoke_bridge_uevents_and_late_cooling_hand_off
);

/// Linux `hwmon_notify_event`: the attribute name comes from the type's
/// template and `hwmon_attr_base` (`temp1_alarm`, `in0_input`, `pwm2`, a
/// chip attribute without a number), an unknown device or an attribute past
/// the template table is -EINVAL, and a published device gets a KOBJ_CHANGE
/// uevent with `NAME=<attribute>` (a device the bridge has not published
/// yet has no node to notify).
fn smoke_bridge_notify_event_change_uevent() -> TestResult {
    use crate::notify::{hwmon_attr_name, hwmon_notify_event, HwmonSensorType as T};
    use crate::registry::{self, HwmonId};
    use alloc::sync::Arc;
    use narf_filesystem::uevent::{UeventAction, UeventReader};
    let names = [
        (hwmon_attr_name(T::Temp, 13, 0), Some("temp1_alarm")),
        (hwmon_attr_name(T::Temp, 1, 2), Some("temp3_input")),
        (hwmon_attr_name(T::In, 1, 0), Some("in0_input")),
        (hwmon_attr_name(T::Pwm, 0, 1), Some("pwm2")),
        (hwmon_attr_name(T::Chip, 6, 5), Some("alarms")),
        (
            hwmon_attr_name(T::Intrusion, 0, 0),
            Some("intrusion0_alarm"),
        ),
        (hwmon_attr_name(T::Fan, 13, 0), None),
    ];
    if names.iter().any(|(got, want)| got.as_deref() != *want) {
        return TestResult::Fail("hwmon attribute names are not Linux's templates");
    }
    narf_filesystem::sysfs::__reset_for_test();
    registry::__reset_devices_for_test();
    let mut events = UeventReader::new();
    let id = registry::register_device(Arc::new(FakeTempDevice {
        name: "fakenotify",
        tdie: Some(40_000),
        tpackage: None,
    }));
    let early = hwmon_notify_event(id, T::Temp, 13, 0);
    let early_events = events.drain(8);
    crate::sysfs_bridge::populate_hwmon_class();
    let _ = events.drain(8);
    let ok = hwmon_notify_event(id, T::Temp, 13, 0);
    let changed = events.drain(8);
    let unknown = hwmon_notify_event(HwmonId(9), T::Temp, 13, 0);
    let past = hwmon_notify_event(id, T::Temp, 28, 0);
    let none = events.drain(8);
    registry::__reset_devices_for_test();
    if early != Ok(()) || !early_events.is_empty() {
        return TestResult::Fail("an unpublished device emitted a change uevent");
    }
    if ok != Ok(())
        || changed.len() != 1
        || changed[0].action != UeventAction::Change
        || changed[0].devpath != "/class/hwmon/hwmon0"
        || changed[0].subsystem != "hwmon"
        || changed[0]
            .extras
            .first()
            .map(|(k, v)| (k.as_str(), v.as_str()))
            != Some(("NAME", "temp1_alarm"))
    {
        return TestResult::Fail("hwmon_notify_event did not emit KOBJ_CHANGE NAME=temp1_alarm");
    }
    if unknown != Err(22) || past != Err(22) || !none.is_empty() {
        return TestResult::Fail("hwmon_notify_event accepted a bad device or attribute");
    }
    TestResult::Pass
}
kernel_test_in!(
    "drivers/hwmon/bridge",
    smoke_bridge_notify_event_change_uevent
);

/// A flattened Devicetree of `nodes` under the root (tests).
#[derive(Debug)]
struct DtNode<'a> {
    name: &'a str,
    props: &'a [(&'a str, &'a [u8])],
    children: &'a [DtNode<'a>],
}

fn dt_blob(root: &[DtNode<'_>]) -> alloc::vec::Vec<u8> {
    use narf_firmware_fdt as fdt;
    fn emit(s: &mut alloc::vec::Vec<u8>, strings: &mut alloc::vec::Vec<u8>, n: &DtNode<'_>) {
        let pad = |s: &mut alloc::vec::Vec<u8>| {
            while s.len() % 4 != 0 {
                s.push(0);
            }
        };
        s.extend_from_slice(&fdt::FDT_BEGIN_NODE.to_be_bytes());
        s.extend_from_slice(n.name.as_bytes());
        s.push(0);
        pad(s);
        for (name, value) in n.props {
            let off = strings.len() as u32;
            strings.extend_from_slice(name.as_bytes());
            strings.push(0);
            s.extend_from_slice(&fdt::FDT_PROP.to_be_bytes());
            s.extend_from_slice(&(value.len() as u32).to_be_bytes());
            s.extend_from_slice(&off.to_be_bytes());
            s.extend_from_slice(value);
            pad(s);
        }
        for c in n.children {
            emit(s, strings, c);
        }
        s.extend_from_slice(&fdt::FDT_END_NODE.to_be_bytes());
    }
    let mut s = alloc::vec::Vec::new();
    let mut strings = alloc::vec::Vec::new();
    emit(
        &mut s,
        &mut strings,
        &DtNode {
            name: "",
            props: &[],
            children: root,
        },
    );
    s.extend_from_slice(&fdt::FDT_END.to_be_bytes());
    let off_struct = 40u32 + 16;
    let off_strings = off_struct + s.len() as u32;
    let total = off_strings + strings.len() as u32;
    let mut out = alloc::vec::Vec::new();
    for v in [
        fdt::FDT_MAGIC,
        total,
        off_struct,
        off_strings,
        40,
        17,
        16,
        0,
        strings.len() as u32,
        s.len() as u32,
    ] {
        out.extend_from_slice(&v.to_be_bytes());
    }
    out.extend_from_slice(&[0; 16]);
    out.extend_from_slice(&s);
    out.extend_from_slice(&strings);
    out
}

/// A temperature sensor with a Devicetree node (`phandle` 0x10) and
/// `HWMON_C_REGISTER_TZ`.
#[derive(Debug)]
struct FakeOfSensor {
    temp: core::sync::atomic::AtomicI32,
}

impl crate::HwmonDevice for FakeOfSensor {
    fn name(&self) -> &str {
        "fakeof"
    }
    fn read_temp(&self, label: &str) -> Option<i32> {
        match label {
            "Tdie" => Some(30_000),
            "Tpackage" => Some(self.temp.load(core::sync::atomic::Ordering::SeqCst)),
            _ => None,
        }
    }
    fn read_fan(&self, _label: &str) -> Option<u32> {
        None
    }
    fn read_voltage(&self, _label: &str) -> Option<i32> {
        None
    }
    fn set_fan(&self, _label: &str, _level: u8) -> bool {
        false
    }
    fn list_labels(&self) -> alloc::vec::Vec<&str> {
        alloc::vec!["Tdie", "Tpackage"]
    }
    fn of_node_phandle(&self) -> Option<u32> {
        Some(0x10)
    }
    fn register_tz(&self) -> bool {
        true
    }
}

/// `thermal_of.c` + `hwmon_thermal_register_sensors` on a Devicetree with
/// a two-cell sensor (`#thermal-sensor-cells = <1>`), a disabled zone that
/// names its channel 0 (skipped: `for_each_available_child_of_node`) and
/// `cpu-thermal` naming channel 1 with a passive and a critical trip and no
/// polling: channel 1 (`temp2`) gets a zone with Linux's trips and delays,
/// read at registration (`thermal_zone_device_enable`) and again on
/// `hwmon_notify_event(temp, input, 1)`; channel 0 is not attached
/// (`-ENODEV`); an available zone without `thermal-sensors` fails every
/// search with -EINVAL; no `/thermal-zones` is -ENODEV.
fn smoke_hwmon_of_thermal_zones() -> TestResult {
    use crate::notify::{hwmon_notify_event, HwmonSensorType};
    use crate::registry::{self, HwmonId};
    use crate::thermal_of::{thermal_of_zone_find, OfTrip, TripType};
    use alloc::sync::Arc;
    use core::sync::atomic::Ordering;
    let be =
        |v: &[u32]| -> alloc::vec::Vec<u8> { v.iter().flat_map(|x| x.to_be_bytes()).collect() };
    let (ph, cells, s0, s1) = (be(&[0x10]), be(&[1]), be(&[0x10, 0]), be(&[0x10, 1]));
    let (t75, h2, t95, h0, zero) = (
        be(&[75_000]),
        be(&[2_000]),
        be(&[95_000]),
        be(&[0]),
        be(&[0]),
    );
    let trips = [
        DtNode {
            name: "cpu-alert",
            props: &[
                ("temperature", &t75),
                ("hysteresis", &h2),
                ("type", b"passive\0"),
            ],
            children: &[],
        },
        DtNode {
            name: "cpu-crit",
            props: &[
                ("temperature", &t95),
                ("hysteresis", &h0),
                ("type", b"Critical\0"),
            ],
            children: &[],
        },
    ];
    let zones = [
        DtNode {
            name: "gpu-thermal",
            props: &[("status", b"disabled\0"), ("thermal-sensors", &s0)],
            children: &[],
        },
        DtNode {
            name: "cpu-thermal",
            props: &[
                ("polling-delay", &zero),
                ("polling-delay-passive", &zero),
                ("thermal-sensors", &s1),
            ],
            children: &[DtNode {
                name: "trips",
                props: &[],
                children: &trips,
            }],
        },
    ];
    let sensor = DtNode {
        name: "sensor@48",
        props: &[("phandle", &ph), ("#thermal-sensor-cells", &cells)],
        children: &[],
    };
    let blob = dt_blob(&[
        sensor,
        DtNode {
            name: "thermal-zones",
            props: &[],
            children: &zones,
        },
    ]);
    let found = thermal_of_zone_find(&blob, 0x10, 1);
    let want = [
        OfTrip {
            temperature: 75_000,
            hysteresis: 2_000,
            kind: TripType::Passive,
        },
        OfTrip {
            temperature: 95_000,
            hysteresis: 0,
            kind: TripType::Critical,
        },
    ];
    match &found {
        Ok(z)
            if z.name == "cpu-thermal"
                && z.path == "/thermal-zones/cpu-thermal"
                && z.trips == want
                && z.polling_delay == 0
                && z.passive_delay == 0
                && z.thresholds() == (75_000, 95_000) => {}
        _ => return TestResult::Fail("of_thermal_zone_find / trips did not follow thermal_of.c"),
    }
    if thermal_of_zone_find(&blob, 0x10, 0) != Err(19)
        || thermal_of_zone_find(&blob, 0x11, 1) != Err(19)
    {
        return TestResult::Fail("a disabled zone or another sensor matched");
    }
    let bare = dt_blob(&[
        DtNode {
            name: "sensor@48",
            props: &[("phandle", &ph), ("#thermal-sensor-cells", &cells)],
            children: &[],
        },
        DtNode {
            name: "thermal-zones",
            props: &[],
            children: &[DtNode {
                name: "bad-thermal",
                props: &[],
                children: &[],
            }],
        },
    ]);
    let none = dt_blob(&[DtNode {
        name: "sensor@48",
        props: &[("phandle", &ph)],
        children: &[],
    }]);
    if thermal_of_zone_find(&bare, 0x10, 1) != Err(22)
        || thermal_of_zone_find(&none, 0x10, 1) != Err(19)
    {
        return TestResult::Fail("thermal-sensors / thermal-zones errors not Linux's");
    }
    // Registration: channel 1 attaches, channel 0 does not.
    narf_filesystem::sysfs::__reset_for_test();
    registry::__reset_devices_for_test();
    narf_power::thermal::init();
    let dev = Arc::new(FakeOfSensor {
        temp: core::sync::atomic::AtomicI32::new(50_000),
    });
    let id = registry::register_device(dev.clone());
    let as_dyn: Arc<dyn crate::HwmonDevice + Send + Sync> = dev.clone();
    let seq = narf_console::klog::next_seq();
    let added = crate::thermal_of::hwmon_thermal_register_sensors_in(&blob, id, &as_dyn, 0x10);
    let text = narf_console::klog::text_since(seq);
    let text = core::str::from_utf8(&text).unwrap_or("");
    let result = (|| {
        if added != 1 {
            return Err("not exactly one channel got a zone");
        }
        if !text
            .lines()
            .any(|l| l == "hwmon hwmon0: temp1_input not attached to any thermal zone")
        {
            return Err("an unattached channel was not reported as Linux does");
        }
        let zone = crate::thermal_of::sensor_zone(id, 1).ok_or("no zone for temp2")?;
        if crate::thermal_of::sensor_zone(id, 0).is_some() {
            return Err("temp1 got a zone");
        }
        if narf_power::thermal::read_temp(zone) != Ok(50_000) {
            return Err("thermal_zone_device_enable did not read the sensor");
        }
        dev.temp.store(80_000, Ordering::SeqCst);
        if hwmon_notify_event(id, HwmonSensorType::Temp, 1, 1).is_err()
            || narf_power::thermal::read_temp(zone) != Ok(80_000)
        {
            return Err("hwmon_thermal_notify did not update the zone");
        }
        if !registry::unregister_device(id) || crate::thermal_of::sensor_zone(id, 1).is_some() {
            return Err("the zone outlived its hwmon device");
        }
        let _ = HwmonId(0);
        Ok(())
    })();
    registry::__reset_devices_for_test();
    narf_power::thermal::init();
    match result {
        Ok(()) => TestResult::Pass,
        Err(e) => TestResult::Fail(e),
    }
}
kernel_test_in!("drivers/hwmon/thermal_of", smoke_hwmon_of_thermal_zones);

#[cfg(any(test, feature = "kernel-test"))]
mod dell_smm_tests {
    use crate::dell_smm::{DellSmm, SMM_MOCK};
    use crate::HwmonDevice;
    use narf_kernel_test::{kernel_test_in, TestResult};

    /// Last `SMM_SET_FAN` argument the mock received
    /// (`fan_idx | level << 8`); `u32::MAX` until the first call.
    static LAST_SET_FAN_ARG: core::sync::atomic::AtomicU32 =
        core::sync::atomic::AtomicU32::new(u32::MAX);

    fn mock_smm_call(cmd: u32, arg: u32) -> crate::dell_smm::SmmResult {
        use crate::dell_smm::*;
        match cmd {
            SMM_GET_TEMP => {
                if arg == 0 {
                    SmmResult { eax: 45, edx: 0 }
                } else if arg == 1 {
                    SmmResult { eax: 55, edx: 0 }
                } else {
                    SmmResult {
                        eax: SMM_ERR_NOSUPPORT,
                        edx: 0,
                    }
                }
            }
            SMM_GET_FAN_STATUS => {
                if arg == 0 {
                    SmmResult { eax: 2, edx: 0 }
                } else if arg == 1 {
                    SmmResult { eax: 1, edx: 0 }
                } else {
                    SmmResult {
                        eax: SMM_ERR_NOSUPPORT,
                        edx: 0,
                    }
                }
            }
            SMM_GET_FAN_NOMINAL_RPM => {
                if arg == 0 {
                    SmmResult { eax: 100, edx: 0 }
                } else if arg == 1 {
                    SmmResult { eax: 80, edx: 0 }
                } else {
                    SmmResult {
                        eax: SMM_ERR_NOSUPPORT,
                        edx: 0,
                    }
                }
            }
            SMM_SET_FAN => {
                LAST_SET_FAN_ARG.store(arg, core::sync::atomic::Ordering::SeqCst);
                let fan_idx = arg & 0xFF;
                let level = (arg >> 8) & 0xFF;
                if fan_idx < 2 && level <= 3 {
                    SmmResult { eax: 0, edx: 0 }
                } else {
                    SmmResult {
                        eax: SMM_ERR_NOSUPPORT,
                        edx: 0,
                    }
                }
            }
            _ => SmmResult {
                eax: SMM_ERR_NOSUPPORT,
                edx: 0,
            },
        }
    }

    /// Verify Dell SMM temp, fan read/write operations when mocked.
    fn smoke_dell_smm_operations() -> TestResult {
        *SMM_MOCK.lock() = Some(mock_smm_call);

        let dev = DellSmm::new();

        // Verify temp readings
        if dev.read_temp("cpu") != Some(45_000) {
            *SMM_MOCK.lock() = None;
            return TestResult::Fail("Expected cpu temp 45_000 mC");
        }
        if dev.read_temp("gpu") != Some(55_000) {
            *SMM_MOCK.lock() = None;
            return TestResult::Fail("Expected gpu temp 55_000 mC");
        }
        if dev.read_temp("hdd").is_some() {
            *SMM_MOCK.lock() = None;
            return TestResult::Fail("Expected hdd temp to be None (nosupport)");
        }

        // Verify fan readings (RPM = nominal * 30)
        if dev.read_fan("fan1") != Some(3000) {
            *SMM_MOCK.lock() = None;
            return TestResult::Fail("Expected fan1 RPM to be 3000");
        }
        if dev.read_fan("fan2") != Some(2400) {
            *SMM_MOCK.lock() = None;
            return TestResult::Fail("Expected fan2 RPM to be 2400");
        }

        // Verify fan writes: `set_fan` takes the trait's 0–255 duty
        // and the driver scales it to an SMM tier at the boundary —
        // duty 255 reaches the firmware as tier 3 (max) for fan 0,
        // duty 85 as tier 1 (low) for fan 1.
        use core::sync::atomic::Ordering;
        LAST_SET_FAN_ARG.store(u32::MAX, Ordering::SeqCst);
        if !dev.set_fan("fan1", 255) {
            *SMM_MOCK.lock() = None;
            return TestResult::Fail("Expected set_fan(fan1, 255) to succeed");
        }
        if LAST_SET_FAN_ARG.load(Ordering::SeqCst) != (3 << 8) {
            *SMM_MOCK.lock() = None;
            return TestResult::Fail("Duty 255 should reach SMM as tier 3 for fan 0");
        }
        if !dev.set_fan("fan2", 85) {
            *SMM_MOCK.lock() = None;
            return TestResult::Fail("Expected set_fan(fan2, 85) to succeed");
        }
        if LAST_SET_FAN_ARG.load(Ordering::SeqCst) != (1 | (1 << 8)) {
            *SMM_MOCK.lock() = None;
            return TestResult::Fail("Duty 85 should reach SMM as tier 1 for fan 1");
        }
        // The raw firmware boundary still rejects out-of-range tiers.
        if crate::dell_smm::set_fan_level(0, 5) {
            *SMM_MOCK.lock() = None;
            return TestResult::Fail("Expected SMM to reject tier 5");
        }
        // Unknown fan labels are refused at the trait surface.
        if dev.set_fan("fan9", 100) {
            *SMM_MOCK.lock() = None;
            return TestResult::Fail("Expected set_fan on an unknown label to fail");
        }

        // read_pwm reports the firmware's current tier as its duty:
        // the mock's fan status is tier 2 for fan1 (duty 170) and
        // tier 1 for fan2 (duty 85).
        if dev.read_pwm("fan1") != Some(170) {
            *SMM_MOCK.lock() = None;
            return TestResult::Fail("Expected fan1 read_pwm to be 170 (tier 2)");
        }
        if dev.read_pwm("fan2") != Some(85) {
            *SMM_MOCK.lock() = None;
            return TestResult::Fail("Expected fan2 read_pwm to be 85 (tier 1)");
        }
        if !dev.supports_fan_control("fan1") || dev.supports_fan_control("fan3") {
            *SMM_MOCK.lock() = None;
            return TestResult::Fail("supports_fan_control disagrees with the fan labels");
        }

        *SMM_MOCK.lock() = None;
        TestResult::Pass
    }
    kernel_test_in!("drivers/hwmon/dell_smm", smoke_dell_smm_operations);

    /// Duty↔tier scaling: the four tier duties map to their own
    /// tiers, the scale is monotonic across the duty range, and the
    /// round trip tier → duty → tier is exact.
    fn smoke_dell_smm_duty_tier_scaling() -> TestResult {
        use crate::dell_smm::{duty_to_tier, tier_to_duty};
        if duty_to_tier(0) != 0
            || duty_to_tier(85) != 1
            || duty_to_tier(170) != 2
            || duty_to_tier(255) != 3
        {
            return TestResult::Fail("tier duties should map to their own tiers");
        }
        if duty_to_tier(128) != 2 || duty_to_tier(42) != 0 || duty_to_tier(43) != 1 {
            return TestResult::Fail("duty_to_tier rounding wrong at band edges");
        }
        if tier_to_duty(0) != 0
            || tier_to_duty(1) != 85
            || tier_to_duty(2) != 170
            || tier_to_duty(3) != 255
        {
            return TestResult::Fail("tier_to_duty values wrong");
        }
        for tier in 0..=3u32 {
            if duty_to_tier(tier_to_duty(tier)) != tier as u8 {
                return TestResult::Fail("duty↔tier round trip not exact");
            }
        }
        TestResult::Pass
    }
    kernel_test_in!("drivers/hwmon/dell_smm", smoke_dell_smm_duty_tier_scaling);

    fn set_mock_system_manufacturer(mfr: &[u8]) {
        let fixed_len: u8 = 25;
        let mut buf: alloc::vec::Vec<u8> = alloc::vec::Vec::new();
        buf.push(1); // Type 1: System Info
        buf.push(fixed_len);
        buf.extend_from_slice(&0u16.to_le_bytes()); // Handle
        buf.push(1); // Manufacturer str
        buf.push(2); // Product str
        buf.push(3); // Version str
        buf.push(4); // Serial str
        buf.extend_from_slice(&[0u8; 16]); // UUID
        buf.push(0x06); // Wake-up type

        buf.extend_from_slice(mfr);
        buf.push(0);
        buf.extend_from_slice(b"MockProduct\0");
        buf.extend_from_slice(b"v1.0\0");
        buf.extend_from_slice(b"SN-123\0");
        buf.push(0); // End of strings

        // Type 127 (End-of-table)
        buf.push(127);
        buf.push(4);
        buf.extend_from_slice(&0u16.to_le_bytes());
        buf.push(0);
        buf.push(0);

        narf_firmware_smbios::parse_stream(&buf);
    }

    /// Verify that non-Dell systems skip registering the dell_smm driver.
    fn smoke_dell_smm_registration_skips_non_dell() -> TestResult {
        crate::registry::__reset_devices_for_test();
        set_mock_system_manufacturer(b"QEMU\0");

        crate::dell_smm::register_smm_driver();

        if crate::registry::device_count() != 0 {
            return TestResult::Fail("Expected dell_smm driver to be skipped on non-Dell systems");
        }
        TestResult::Pass
    }
    kernel_test_in!(
        "drivers/hwmon/dell_smm",
        smoke_dell_smm_registration_skips_non_dell
    );

    /// Verify that Dell systems successfully register the dell_smm driver.
    fn smoke_dell_smm_registration_accepts_dell() -> TestResult {
        crate::registry::__reset_devices_for_test();
        set_mock_system_manufacturer(b"Dell Inc.\0");

        crate::dell_smm::register_smm_driver();

        if crate::registry::device_count() != 1 {
            return TestResult::Fail("Expected dell_smm driver to be registered on Dell systems");
        }
        TestResult::Pass
    }
    kernel_test_in!(
        "drivers/hwmon/dell_smm",
        smoke_dell_smm_registration_accepts_dell
    );
}
