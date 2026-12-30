// SPDX-License-Identifier: GPL-2.0-or-later
// SPDX-FileCopyrightText: NARF contributors
// Linux kernel credits: see LICENSES.md.

//! power_supply extensions: the power_supply_sysfs.c formats byte for
//! byte, and an extension registered on a published battery.

use core::sync::atomic::{AtomicI32, Ordering};

use narf_filesystem::sysfs::{class_device_register, class_register};
use narf_kernel_test::{kernel_test_in, TestResult};

use super::*;

fn smoke_power_supply_ext_formats() -> TestResult {
    let types = bit(CHARGE_TYPE_STANDARD) | bit(CHARGE_TYPE_LONGLIFE);
    if charge_types_show(types, CHARGE_TYPE_LONGLIFE).as_deref() != Ok("Standard [Long_Life]\n")
        || charge_types_show(types, CHARGE_TYPE_FAST) != Err(FsError::InvalidData)
    {
        return TestResult::Fail("charge_types show");
    }
    let behaviours = bit(CHARGE_BEHAVIOUR_AUTO)
        | bit(CHARGE_BEHAVIOUR_INHIBIT_CHARGE)
        | bit(CHARGE_BEHAVIOUR_FORCE_DISCHARGE);
    if charge_behaviour_show(behaviours, CHARGE_BEHAVIOUR_AUTO).as_deref()
        != Ok("[auto] inhibit-charge force-discharge\n")
    {
        return TestResult::Fail("charge_behaviour show");
    }
    if charge_types_parse(types, "Long_Life\n") != Ok(CHARGE_TYPE_LONGLIFE)
        || charge_types_parse(types, "Long Life") != Ok(CHARGE_TYPE_LONGLIFE)
        || charge_types_parse(types, "Fast") != Err(FsError::InvalidData)
        || charge_types_parse(types, "Bogus") != Err(FsError::InvalidData)
    {
        return TestResult::Fail("charge_types parse");
    }
    if charge_behaviour_parse(behaviours, "force-discharge\n")
        != Ok(CHARGE_BEHAVIOUR_FORCE_DISCHARGE)
        || charge_behaviour_parse(behaviours, "inhibit-charge-awake") != Err(FsError::InvalidData)
    {
        return TestResult::Fail("charge_behaviour parse");
    }
    if kstrtouint("80\n") != Ok(80)
        || kstrtouint("+80") != Ok(80)
        || kstrtouint("-1") != Err(FsError::InvalidData)
        || kstrtouint("4294967296") != Err(FsError::OutOfRange)
        || kstrtoul("18446744073709551616") != Err(FsError::OutOfRange)
        || kstrtoint("-1") != Ok(-1)
        || kstrtoint("-+1") != Err(FsError::InvalidData)
        || kstrtoint("8x") != Err(FsError::InvalidData)
        || kstrtoint("") != Err(FsError::InvalidData)
        || kstrtol("-9223372036854775808") != Ok(i64::MIN)
    {
        return TestResult::Fail("kstrto parse");
    }
    TestResult::Pass
}
kernel_test_in!("power/power_supply_ext", smoke_power_supply_ext_formats);

static END: AtomicI32 = AtomicI32::new(80);
static BEHAVIOUR: AtomicI32 = AtomicI32::new(CHARGE_BEHAVIOUR_AUTO);

struct FakeExt;

impl PowerSupplyExt for FakeExt {
    fn name(&self) -> &'static str {
        "fake-charge"
    }
    fn properties(&self) -> &[Prop] {
        &[Prop::ChargeControlEndThreshold, Prop::ChargeBehaviour]
    }
    fn charge_behaviours(&self) -> u32 {
        bit(CHARGE_BEHAVIOUR_AUTO) | bit(CHARGE_BEHAVIOUR_INHIBIT_CHARGE)
    }
    fn get_property(&self, _supply: &str, prop: Prop) -> Result<i32, FsError> {
        match prop {
            Prop::ChargeControlEndThreshold => Ok(END.load(Ordering::Acquire)),
            Prop::ChargeBehaviour => Ok(BEHAVIOUR.load(Ordering::Acquire)),
            _ => Err(FsError::InvalidData),
        }
    }
    fn set_property(&self, _supply: &str, prop: Prop, value: i32) -> Result<(), FsError> {
        match prop {
            Prop::ChargeControlEndThreshold if (1..=100).contains(&value) => {
                END.store(value, Ordering::Release)
            }
            Prop::ChargeBehaviour if self.charge_behaviours() & bit(value) != 0 => {
                BEHAVIOUR.store(value, Ordering::Release)
            }
            _ => return Err(FsError::InvalidData),
        }
        Ok(())
    }
    fn property_is_writeable(&self, _supply: &str, prop: Prop) -> bool {
        prop == Prop::ChargeBehaviour || prop == Prop::ChargeControlEndThreshold
    }
}

fn smoke_power_supply_ext_register_on_battery() -> TestResult {
    const NAME: &str = "BAT9-ext-test";
    let kobj = class_device_register(class_register("power_supply"), NAME);
    battery_published(NAME, "\\_SB.BAT9", &kobj);
    END.store(80, Ordering::Release);
    BEHAVIOUR.store(CHARGE_BEHAVIOUR_AUTO, Ordering::Release);
    let result = (|| {
        if kobj.get_child("extensions").is_none() {
            return TestResult::Fail("no extensions group");
        }
        if register_extension(NAME, TcbArc::new(FakeExt)).is_err() {
            return TestResult::Fail("register_extension");
        }
        if register_extension(NAME, TcbArc::new(FakeExt)) != Err(FsError::AlreadyExists) {
            return TestResult::Fail("duplicate extension not EEXIST");
        }
        if register_extension("BAT-nonexistent", TcbArc::new(FakeExt)) != Err(FsError::NoDevice) {
            return TestResult::Fail("unknown supply not ENODEV");
        }
        if kobj
            .attr_show_result("charge_control_end_threshold")
            .as_deref()
            != Ok("80\n")
            || kobj.attr_show_result("charge_behaviour").as_deref() != Ok("[auto] inhibit-charge\n")
        {
            return TestResult::Fail("extension attrs");
        }
        // Text or integer stores; the extension validates.
        if kobj.attr_store("charge_behaviour", b"inhibit-charge\n") != Some(Ok(()))
            || kobj.attr_store("charge_behaviour", b"0\n") != Some(Ok(()))
            || kobj.attr_store("charge_behaviour", b"force-discharge\n")
                != Some(Err(FsError::InvalidData))
            || kobj.attr_store("charge_control_end_threshold", b"60\n") != Some(Ok(()))
            || kobj.attr_store("charge_control_end_threshold", b"101")
                != Some(Err(FsError::InvalidData))
        {
            return TestResult::Fail("extension stores");
        }
        let event = uevent_lines(NAME);
        if event
            != "POWER_SUPPLY_CHARGE_CONTROL_END_THRESHOLD=60\nPOWER_SUPPLY_CHARGE_BEHAVIOUR=auto\n"
        {
            return TestResult::Fail("uevent lines");
        }
        unregister_extension(NAME, "fake-charge");
        if kobj.has_attr("charge_behaviour") || !uevent_lines(NAME).is_empty() {
            return TestResult::Fail("unregister left attributes");
        }
        TestResult::Pass
    })();
    battery_unpublished(NAME);
    class_register("power_supply").remove_child(NAME);
    if batteries().iter().any(|b| b.name == NAME) {
        return TestResult::Fail("battery_unpublished left the supply");
    }
    result
}
kernel_test_in!(
    "power/power_supply_ext",
    smoke_power_supply_ext_register_on_battery
);
