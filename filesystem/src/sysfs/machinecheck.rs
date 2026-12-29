// SPDX-License-Identifier: GPL-2.0-or-later
// SPDX-FileCopyrightText: NARF contributors
// Linux kernel credits: see LICENSES.md.

//! `/sys/devices/system/machinecheck/machinecheck<N>/`
//! (`arch/x86/kernel/cpu/mce/core.c` `mce_device_create`), over
//! `narf_arch::x86_64::mce_core`: `check_interval`, `monarch_timeout`,
//! `dont_log_ce`, `print_all`, `ignore_ce`, `cmci_disabled` and one
//! `bank<N>` per bank, all 0644. `trigger` is left out as in a kernel
//! without `CONFIG_X86_MCELOG_LEGACY` (NARF has no `/dev/mcelog`).

use alloc::format;
use alloc::string::String;
use alloc::sync::Arc;

use narf_arch::x86_64::mce_core::{self as mce, BankError};

use super::{get_or_create_child, get_root, kobject_add_fallible_attr, kstrtobool, Kobject};
use crate::fsopts::{kstrtoint, kstrtou64};
use crate::FsError;
use narf_lib::tcb_arena::TcbArc;

/// `bank<N>` for every possible bank: the kobject API takes `&'static str`
/// names.
const BANK_NAMES: [&str; mce::MAX_NR_BANKS] = [
    "bank0", "bank1", "bank2", "bank3", "bank4", "bank5", "bank6", "bank7", "bank8", "bank9",
    "bank10", "bank11", "bank12", "bank13", "bank14", "bank15", "bank16", "bank17", "bank18",
    "bank19", "bank20", "bank21", "bank22", "bank23", "bank24", "bank25", "bank26", "bank27",
    "bank28", "bank29", "bank30", "bank31", "bank32", "bank33", "bank34", "bank35", "bank36",
    "bank37", "bank38", "bank39", "bank40", "bank41", "bank42", "bank43", "bank44", "bank45",
    "bank46", "bank47", "bank48", "bank49", "bank50", "bank51", "bank52", "bank53", "bank54",
    "bank55", "bank56", "bank57", "bank58", "bank59", "bank60", "bank61", "bank62", "bank63",
];

fn utf8(buf: &[u8]) -> Result<&str, FsError> {
    core::str::from_utf8(buf).map_err(|_| FsError::InvalidData)
}

/// `device_show_int` of an `unsigned long`: its low 32 bits as `"%d\n"`.
fn show_check_interval() -> String {
    format!("{}\n", mce::check_interval() as u32 as i32)
}

/// `store_int_with_restart` → `device_store_ulong` (`kstrtoul(buf, 0)`).
fn store_check_interval(buf: &[u8]) -> Result<(), FsError> {
    let v = kstrtou64(utf8(buf)?, 0).ok_or(FsError::InvalidData)?;
    mce::set_check_interval(v);
    Ok(())
}

/// `device_store_int`: `kstrtol(buf, 0)` within `int` range.
fn store_monarch_timeout(buf: &[u8]) -> Result<(), FsError> {
    let v = kstrtoint(utf8(buf)?, 0).ok_or(FsError::InvalidData)?;
    mce::set_monarch_timeout(v);
    Ok(())
}

/// `device_show_bool`: `"%d\n"`.
fn show_bool(v: bool) -> String {
    format!("{}\n", u8::from(v))
}

/// `set_ignore_ce` / `set_cmci_disabled`: `kstrtou64(buf, 0)`, non-zero is
/// true.
fn parse_u64_flag(buf: &[u8]) -> Result<bool, FsError> {
    Ok(kstrtou64(utf8(buf)?, 0).ok_or(FsError::InvalidData)? != 0)
}

fn bank_err(e: BankError) -> FsError {
    match e {
        BankError::Invalid => FsError::InvalidData,
        BankError::NoDevice => FsError::NoDevice,
    }
}

fn add_rw<F, G>(dev: &Kobject, name: &'static str, show: F, store: G)
where
    F: Fn() -> String + Send + Sync + 'static,
    G: Fn(&[u8]) -> Result<(), FsError> + Send + Sync + 'static,
{
    super::kobject_add_writable_attr(dev, name, show, store);
}

fn populate_device(dev: &TcbArc<Kobject>, cpu: usize) {
    add_rw(
        dev,
        "check_interval",
        show_check_interval,
        store_check_interval,
    );
    add_rw(
        dev,
        "monarch_timeout",
        || format!("{}\n", mce::monarch_timeout()),
        store_monarch_timeout,
    );
    add_rw(
        dev,
        "dont_log_ce",
        || show_bool(mce::dont_log_ce()),
        |b| kstrtobool(b).map(mce::set_dont_log_ce),
    );
    add_rw(
        dev,
        "print_all",
        || show_bool(mce::print_all()),
        |b| kstrtobool(b).map(mce::set_print_all),
    );
    add_rw(
        dev,
        "ignore_ce",
        || show_bool(mce::ignore_ce()),
        |b| parse_u64_flag(b).map(mce::set_ignore_ce),
    );
    add_rw(
        dev,
        "cmci_disabled",
        || show_bool(mce::cmci_disabled()),
        |b| parse_u64_flag(b).map(mce::set_cmci_disabled),
    );
    for (bank, &name) in BANK_NAMES.iter().enumerate().take(mce::num_banks(cpu)) {
        // `show_bank`: `"%llx\n"`; `set_bank`: `kstrtou64(buf, 0)` first.
        kobject_add_fallible_attr(dev, name, move || {
            mce::bank_ctl(cpu, bank)
                .map(|v| format!("{v:x}\n"))
                .map_err(bank_err)
        });
        dev.store_attrs.lock().insert(
            name,
            crate::published::store(move |buf: &[u8]| {
                let v = kstrtou64(utf8(buf)?, 0).ok_or(FsError::InvalidData)?;
                mce::set_bank_ctl(cpu, bank, v).map_err(bank_err)
            }),
        );
    }
}

/// The `machinecheck` system subsystem: one device per online CPU, with
/// its `/sys/bus/machinecheck/devices/` link.
pub(super) fn populate() {
    if !narf_arch::x86_64::mce::is_supported() {
        return;
    }
    mce::init();
    let root = get_root();
    let system = get_or_create_child(&get_or_create_child(&root, "devices"), "system");
    let subsys = get_or_create_child(&system, "machinecheck");
    let bus = get_or_create_child(&get_or_create_child(&root, "bus"), "machinecheck");
    let bus_devices = get_or_create_child(&bus, "devices");
    get_or_create_child(&bus, "drivers");
    for cpu in 0..narf_lib::percpu::MAX_CPUS {
        if !narf_lib::smp::is_online(cpu as u32) {
            continue;
        }
        let name = format!("machinecheck{cpu}");
        let dev = get_or_create_child(&subsys, &name);
        populate_device(&dev, cpu);
        dev.add_symlink("subsystem", "../../../../bus/machinecheck");
        bus_devices.add_symlink(
            name.clone(),
            format!("../../../devices/system/machinecheck/{name}"),
        );
    }
}

fn machinecheck_dev(cpu: usize) -> Option<TcbArc<Kobject>> {
    get_root()
        .get_child("devices")?
        .get_child("system")?
        .get_child("machinecheck")?
        .get_child(&format!("machinecheck{cpu}"))
}

fn sysfs_checks(cpu: usize) -> Result<(), &'static str> {
    let Some(dev) = machinecheck_dev(cpu) else {
        return Err("machinecheck<N> missing");
    };
    if dev.attr_show("bank0").as_deref() != Some("ffffffffffffffff\n")
        || dev.attr_show("bank1").as_deref() != Some("ffffffffffffffff\n")
        || dev.has_attr("bank3")
    {
        return Err("bank<N> files differ from the fake banks");
    }
    if dev.attr_store("bank2", b"0xff00\n") != Some(Ok(()))
        || dev.attr_show("bank2").as_deref() != Some("ff00\n")
        || mce::fake().ctl[2].load(core::sync::atomic::Ordering::Relaxed) != 0xff00
    {
        return Err("bank2 store not programmed / shown as %llx");
    }
    if dev.attr_store("bank2", b"zz") != Some(Err(FsError::InvalidData)) {
        return Err("bank2 store accepted garbage");
    }
    // A bank whose control reads back 0 is uninitialised: -ENODEV.
    if dev.attr_store("bank1", b"0") != Some(Ok(()))
        || dev.attr_show_result("bank1") != Err(FsError::NoDevice)
    {
        return Err("bank1 cleared is not ENODEV");
    }
    if dev.attr_show("check_interval").as_deref() != Some("300\n")
        || dev.attr_store("check_interval", b"0x3c\n") != Some(Ok(()))
        || dev.attr_show("check_interval").as_deref() != Some("60\n")
        || mce::next_interval_ms(cpu as u32) != 60_000
    {
        return Err("check_interval store did not restart the interval");
    }
    let mt = mce::monarch_timeout();
    if dev.attr_show("monarch_timeout") != Some(format!("{mt}\n"))
        || dev.attr_store("monarch_timeout", b"-5") != Some(Ok(()))
        || dev.attr_show("monarch_timeout").as_deref() != Some("-5\n")
        || dev.attr_store("monarch_timeout", b"4294967296") != Some(Err(FsError::InvalidData))
    {
        return Err("monarch_timeout differs from device_{show,store}_int");
    }
    mce::set_monarch_timeout(mt);
    if dev.attr_store("ignore_ce", b"2") != Some(Ok(()))
        || dev.attr_show("ignore_ce").as_deref() != Some("1\n")
        || mce::next_interval_ms(cpu as u32) != 0
        || dev.attr_store("ignore_ce", b"0") != Some(Ok(()))
        || dev.attr_store("dont_log_ce", b"y") != Some(Ok(()))
        || dev.attr_show("dont_log_ce").as_deref() != Some("1\n")
        || dev.attr_store("dont_log_ce", b"x") != Some(Err(FsError::InvalidData))
        || dev.attr_store("dont_log_ce", b"n") != Some(Ok(()))
    {
        return Err("bool knobs differ from Linux");
    }
    if dev.has_attr("trigger") {
        return Err("trigger exists without /dev/mcelog");
    }
    Ok(())
}

fn smoke_sysfs_machinecheck_fake_banks() -> narf_kernel_test::TestResult {
    use narf_kernel_test::TestResult;
    if !narf_arch::x86_64::mce::is_supported() {
        return TestResult::Skip("MCA not advertised");
    }
    let cpu = narf_lib::percpu::current_cpu();
    let saved_iv = mce::check_interval();
    mce::init();
    mce::fake_enable(3, cpu as u32);
    // The device's bank files follow the bank count: repopulate over the fake.
    if let Some(dev) = machinecheck_dev(cpu) {
        for name in BANK_NAMES {
            super::kobject_remove_attr(&dev, name);
        }
    }
    populate();
    mce::set_check_interval(300);
    let r = sysfs_checks(cpu);
    mce::set_ignore_ce(false);
    mce::set_dont_log_ce(false);
    mce::fake_disable();
    mce::set_check_interval(saved_iv);
    if let Some(dev) = machinecheck_dev(cpu) {
        for name in BANK_NAMES {
            super::kobject_remove_attr(&dev, name);
        }
    }
    populate();
    match r {
        Ok(()) => TestResult::Pass,
        Err(e) => TestResult::Fail(e),
    }
}
narf_kernel_test::kernel_test_in!(
    "filesystem/sysfs/machinecheck",
    smoke_sysfs_machinecheck_fake_banks
);
