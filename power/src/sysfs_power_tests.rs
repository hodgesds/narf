// SPDX-License-Identifier: GPL-2.0-or-later
// SPDX-FileCopyrightText: NARF contributors
// Linux kernel credits: see LICENSES.md.

//! `/sys/power` formats against Linux `kernel/power/{main,hibernate}.c`.

use alloc::string::String;

use narf_filesystem::sysfs::Kobject;
use narf_filesystem::FsError;
use narf_kernel_test::{kernel_test_in, TestResult};

use super::{bracketed, new_decode_dev, parse_resume_device, populate};
use crate::mem_sleep::MemSleep;
use crate::suspend_stats::{self, SuspendStep};
use narf_lib::tcb_arena::TcbArc;

fn fresh_power() -> TcbArc<Kobject> {
    let power = Kobject::new_root("power");
    populate(&power);
    power
}

fn smoke_sysfs_power_bracketed_format() -> TestResult {
    let two = bracketed([("s2idle", false), ("deep", true)].into_iter());
    let one = bracketed([("s2idle", true)].into_iter());
    let none = bracketed(core::iter::empty());
    if two != "s2idle [deep]\n" || one != "[s2idle]\n" || !none.is_empty() {
        return TestResult::Fail("bracketed list differs from mem_sleep_show / disk_show");
    }
    TestResult::Pass
}
kernel_test_in!("power/sysfs_power", smoke_sysfs_power_bracketed_format);

fn smoke_sysfs_power_mem_sleep_selects_mem() -> TestResult {
    use crate::sleep_request::SleepState;
    crate::mem_sleep::__reset_for_test();
    crate::suspend::__test_reset();
    crate::s2idle::__test_reset();
    crate::pm_debug::__reset_for_test();
    let power = fresh_power();
    let r = (|| {
        // Neither variant is armed: neither is offered, nor taken.
        if power.attr_show("mem_sleep").as_deref() != Some("")
            || power.attr_store("mem_sleep", b"s2idle\n") != Some(Err(FsError::InvalidData))
            || power.attr_store("mem_sleep", b"deep\n") != Some(Err(FsError::InvalidData))
        {
            return Err("mem_sleep offers a variant that cannot be entered");
        }
        if power.attr_show("autosleep").as_deref() != Some("off\n")
            || power.attr_store("autosleep", b"mem\n") != Some(Err(FsError::InvalidData))
            || power.attr_store("autosleep", b"freeze\n") != Some(Err(FsError::InvalidData))
            || crate::autosleep::state() != crate::autosleep::Autosleep::Off
        {
            return Err("autosleep offers a state that cannot be entered");
        }
        crate::s2idle::__test_arm_s2idle();
        let offered: alloc::vec::Vec<MemSleep> = MemSleep::ALL
            .into_iter()
            .filter(|s| s.supported())
            .collect();
        let current = crate::mem_sleep::current();
        let mut expected = String::new();
        for s in &offered {
            if *s == current {
                expected.push_str(&alloc::format!("[{}] ", s.label()));
            } else {
                expected.push_str(&alloc::format!("{} ", s.label()));
            }
        }
        if expected.pop().is_some() {
            expected.push('\n');
        }
        if power.attr_show("mem_sleep") != Some(expected) {
            return Err("mem_sleep show does not list the offered variants");
        }
        if power.attr_store("mem_sleep", b"shallow") != Some(Err(FsError::InvalidData))
            || power.attr_store("mem_sleep", b"bogus\n") != Some(Err(FsError::InvalidData))
            || power.attr_store("mem_sleep", b"deep ") != Some(Err(FsError::InvalidData))
        {
            return Err("an unknown mem_sleep label must be EINVAL");
        }
        for s in MemSleep::ALL {
            let mut write = alloc::vec::Vec::from(s.label().as_bytes());
            write.push(b'\n');
            let stored = power.attr_store("mem_sleep", &write);
            if !s.supported() {
                if stored != Some(Err(FsError::InvalidData)) {
                    return Err("an unoffered variant must be EINVAL");
                }
                continue;
            }
            if stored != Some(Ok(())) || crate::mem_sleep::current() != s {
                return Err("an offered variant did not become mem_sleep_current");
            }
            if !power
                .attr_show("mem_sleep")
                .is_some_and(|text| text.contains(&alloc::format!("[{}]", s.label())))
            {
                return Err("the chosen variant is not bracketed");
            }
            if crate::mem_sleep::resolve(SleepState::Mem) != s.target()
                || crate::mem_sleep::resolve(SleepState::Freeze) != SleepState::Freeze
            {
                return Err("mem must resolve to the chosen variant");
            }
        }
        Ok(())
    })();
    crate::mem_sleep::__reset_for_test();
    crate::s2idle::__test_reset();
    match r {
        Ok(()) => TestResult::Pass,
        Err(e) => TestResult::Fail(e),
    }
}
kernel_test_in!("power/sysfs_power", smoke_sysfs_power_mem_sleep_selects_mem);

fn smoke_sysfs_power_disk_modes() -> TestResult {
    use crate::system::HibernationMode;
    crate::system::__reset_hibernation_mode_for_test();
    let power = fresh_power();
    let r = (|| {
        if !crate::hibernate::available() {
            if power.attr_show("disk").as_deref() != Some("[disabled]\n") {
                return Err("disk must read [disabled] without hibernation");
            }
            if power.attr_store("disk", b"shutdown") != Some(Err(FsError::OperationNotPermitted)) {
                return Err("a disk write without hibernation must be EPERM");
            }
            return Ok(());
        }
        let platform = crate::system::hibernation_platform_available();
        let default = crate::system::default_hibernation_mode();
        let label = |m: HibernationMode| {
            if m == default {
                alloc::format!("[{}]", m.label())
            } else {
                String::from(m.label())
            }
        };
        let mut expected = String::new();
        if platform {
            expected.push_str(&label(HibernationMode::Platform));
            expected.push(' ');
        }
        expected.push_str(&label(HibernationMode::Shutdown));
        expected.push(' ');
        expected.push_str(&label(HibernationMode::Reboot));
        expected.push(' ');
        expected.push_str(&label(HibernationMode::Suspend));
        expected.push(' ');
        expected.push_str(&label(HibernationMode::TestResume));
        expected.push('\n');
        if power.attr_show("disk") != Some(expected) {
            return Err("disk show differs from disk_show");
        }
        if power.attr_store("disk", b"reboot\n") != Some(Ok(()))
            || crate::system::current_hibernation_mode() != HibernationMode::Reboot
            || !power
                .attr_show("disk")
                .is_some_and(|t| t.contains("[reboot]"))
        {
            return Err("disk=reboot must select HIBERNATION_REBOOT");
        }
        for (write, mode, shown) in [
            (&b"suspend\n"[..], HibernationMode::Suspend, "[suspend]"),
            (
                &b"test_resume"[..],
                HibernationMode::TestResume,
                "[test_resume]",
            ),
        ] {
            if power.attr_store("disk", write) != Some(Ok(()))
                || crate::system::current_hibernation_mode() != mode
                || !power.attr_show("disk").is_some_and(|t| t.contains(shown))
            {
                return Err("disk=suspend / test_resume must select that mode");
            }
        }
        for bad in [&b"bogus"[..], &b"shutdown "[..], &b"test"[..]] {
            if power.attr_store("disk", bad) != Some(Err(FsError::InvalidData)) {
                return Err("an unoffered hibernation mode must be EINVAL");
            }
        }
        let platform_write = power.attr_store("disk", b"platform");
        if platform != (platform_write == Some(Ok(()))) {
            return Err("disk=platform must follow hibernation_ops");
        }
        Ok(())
    })();
    crate::system::__reset_hibernation_mode_for_test();
    match r {
        Ok(()) => TestResult::Pass,
        Err(e) => TestResult::Fail(e),
    }
}
kernel_test_in!("power/sysfs_power", smoke_sysfs_power_disk_modes);

fn smoke_sysfs_power_resume_device_and_offset() -> TestResult {
    super::__reset_for_test();
    let power = fresh_power();
    let r = (|| {
        // The parse rules hold regardless of hibernation support.
        if parse_resume_device("8:2") != Ok((8, 2))
            || parse_resume_device("259:1:4096") != Ok((259, 1))
            || parse_resume_device("803") != Ok((8, 3))
            || parse_resume_device("0x12345678") != Ok((0x456, 0x12378))
            || parse_resume_device("") != Ok((0, 0))
            || parse_resume_device("4096:0") != Err(FsError::InvalidData)
            || parse_resume_device("8:2x") != Err(FsError::InvalidData)
            || parse_resume_device("/dev/nope") != Err(FsError::InvalidData)
        {
            return Err("resume parsing differs from resume_store");
        }
        if new_decode_dev(0x12345678) != (0x456, 0x12378) || new_decode_dev(0x803) != (8, 3) {
            return Err("new_decode_dev differs from Linux");
        }
        let shown = power.attr_show("resume").ok_or("resume missing")?;
        let (major, minor) = super::resume_device();
        if shown != alloc::format!("{major}:{minor}\n") {
            return Err("resume must show MAJ:MIN");
        }
        if crate::hibernate::available() {
            if power.attr_store("resume", b"8:2\n") != Some(Ok(()))
                || power.attr_show("resume").as_deref() != Some("8:2\n")
            {
                return Err("a MAJ:MIN write must become the resume device");
            }
            if power.attr_store("resume", b"8:2x") != Some(Err(FsError::InvalidData)) {
                return Err("a malformed resume device must be EINVAL");
            }
        } else if power.attr_store("resume", b"garbage") != Some(Ok(())) {
            return Err("without hibernation a resume write is accepted and ignored");
        }
        if power.attr_store("resume_offset", b"0x1000\n") != Some(Ok(()))
            || power.attr_show("resume_offset").as_deref() != Some("4096\n")
            || power.attr_store("resume_offset", b"12x") != Some(Err(FsError::InvalidData))
            || power.attr_show("resume_offset").as_deref() != Some("4096\n")
        {
            return Err("resume_offset differs from resume_offset_store/show");
        }
        Ok(())
    })();
    super::__reset_for_test();
    match r {
        Ok(()) => TestResult::Pass,
        Err(e) => TestResult::Fail(e),
    }
}
kernel_test_in!(
    "power/sysfs_power",
    smoke_sysfs_power_resume_device_and_offset
);

/// `image_size` / `reserved_size` (`kernel/power/hibernate.c`): `%lu\n`,
/// written with `sscanf(buf, "%lu")`.
fn smoke_sysfs_power_image_and_reserved_size() -> TestResult {
    use crate::hibernate::snapshot;
    let power = fresh_power();
    let (image, reserved) = (snapshot::image_size(), snapshot::reserved_size());
    let r = (|| {
        if power.attr_show("image_size") != Some(alloc::format!("{image}\n"))
            || power.attr_show("reserved_size") != Some(alloc::format!("{reserved}\n"))
        {
            return Err("image_size / reserved_size must show %lu\\n");
        }
        if power.attr_store("image_size", b"  123456abc") != Some(Ok(()))
            || snapshot::image_size() != 123_456
            || power.attr_show("image_size").as_deref() != Some("123456\n")
        {
            return Err("image_size must take sscanf's leading digits");
        }
        if power.attr_store("reserved_size", b"2097152\n") != Some(Ok(()))
            || snapshot::reserved_size() != 2_097_152
        {
            return Err("reserved_size write must store the size");
        }
        for bad in [&b"-1"[..], &b"x1"[..], &b""[..], &b"+5"[..]] {
            if power.attr_store("image_size", bad) != Some(Err(FsError::InvalidData))
                || power.attr_store("reserved_size", bad) != Some(Err(FsError::InvalidData))
            {
                return Err("a write without leading digits must be EINVAL");
            }
        }
        // `simple_strntoull` wraps.
        if power.attr_store("image_size", b"18446744073709551617") != Some(Ok(()))
            || snapshot::image_size() != 1
        {
            return Err("an overlong number must wrap as simple_strntoull does");
        }
        Ok(())
    })();
    snapshot::set_image_size(image);
    snapshot::set_reserved_size(reserved);
    match r {
        Ok(()) => TestResult::Pass,
        Err(e) => TestResult::Fail(e),
    }
}
kernel_test_in!(
    "power/sysfs_power",
    smoke_sysfs_power_image_and_reserved_size
);

/// `pm_async` / `sync_on_suspend` (`kernel/power/main.c`): `%d\n`, and
/// `kstrtoul(buf, 10)` with anything above 1 refused.
fn smoke_sysfs_power_pm_async_and_sync_on_suspend() -> TestResult {
    let power = fresh_power();
    let (pm_async, sync) = (
        crate::pm_sync::pm_async_enabled(),
        crate::pm_sync::sync_on_suspend_enabled(),
    );
    let r = (|| {
        if power.attr_show("pm_async") != Some(alloc::format!("{pm_async}\n"))
            || power.attr_show("sync_on_suspend") != Some(alloc::format!("{}\n", u8::from(sync)))
        {
            return Err("pm_async / sync_on_suspend must show %d\\n");
        }
        for file in ["pm_async", "sync_on_suspend"] {
            if power.attr_store(file, b"0\n") != Some(Ok(()))
                || power.attr_show(file).as_deref() != Some("0\n")
                || power.attr_store(file, b"+1") != Some(Ok(()))
                || power.attr_show(file).as_deref() != Some("1\n")
            {
                return Err("a 0 / 1 write must be stored");
            }
            for bad in [&b"2"[..], &b"-1"[..], &b"0x1"[..], &b"1 "[..], &b""[..]] {
                if power.attr_store(file, bad) != Some(Err(FsError::InvalidData)) {
                    return Err("anything but kstrtoul's 0 or 1 must be EINVAL");
                }
            }
        }
        if !crate::pm_sync::sync_on_suspend_enabled() || crate::pm_sync::pm_async_enabled() != 1 {
            return Err("the writes must reach the switches");
        }
        Ok(())
    })();
    crate::pm_sync::set_pm_async(pm_async);
    crate::pm_sync::set_sync_on_suspend(sync);
    match r {
        Ok(()) => TestResult::Pass,
        Err(e) => TestResult::Fail(e),
    }
}
kernel_test_in!(
    "power/sysfs_power",
    smoke_sysfs_power_pm_async_and_sync_on_suspend
);

fn smoke_sysfs_power_wakeup_count_round_trip() -> TestResult {
    let power = fresh_power();
    let was_armed = narf_bus::wakeup::events_check_enabled();
    let r = (|| {
        let shown = power
            .attr_show("wakeup_count")
            .ok_or("wakeup_count missing")?;
        let count: u32 = shown
            .strip_suffix('\n')
            .and_then(|n| n.parse().ok())
            .ok_or("wakeup_count must be %u\\n")?;
        let (_, idle) = narf_bus::wakeup_count::pm_get_wakeup_count();
        if power.attr_store("wakeup_count", b"x") != Some(Err(FsError::InvalidData)) {
            return Err("a non-number must be EINVAL");
        }
        let stale = alloc::format!("{}\n", count.wrapping_add(1) & 0xffff);
        if power.attr_store("wakeup_count", stale.as_bytes()) != Some(Err(FsError::InvalidData)) {
            return Err("a stale count must be EINVAL");
        }
        if idle && power.attr_store("wakeup_count", shown.as_bytes()) != Some(Ok(())) {
            return Err("the count just read must be accepted");
        }
        Ok(())
    })();
    narf_bus::wakeup::set_events_check_enabled(was_armed);
    match r {
        Ok(()) => TestResult::Pass,
        Err(e) => TestResult::Fail(e),
    }
}
kernel_test_in!(
    "power/sysfs_power",
    smoke_sysfs_power_wakeup_count_round_trip
);

/// `wakeup_count_show` → `pm_get_wakeup_count(&val, true)`: the file's read
/// waits while an event is in progress (here: `WouldBlock`, which the read
/// syscall turns into a park) and shows the count once none is.
fn smoke_sysfs_power_wakeup_count_read_waits_for_events() -> TestResult {
    use narf_capabilities::{Cap, Write};
    use narf_filesystem::DirOps;
    let addr = narf_bus::addr::PcieAddr::new(0x7f46, 0, 1, 0);
    let dev = narf_bus::BusDevice {
        addr: narf_bus::addr::BusAddr::Pcie(addr),
        id: narf_bus::DeviceId {
            vendor: 0x1d6a,
            device: 0x04c0,
            class: 0x020000,
            subsystem_vendor: 0,
            subsystem_id: 0,
        },
        kind: narf_bus::BusKind::Pcie {
            addr,
            cfg_phys: narf_memory::PhysAddr::new(0),
        },
    };
    let cap = Cap::<narf_bus::BusDeviceCap, Write>::bootstrap_with(&crate::creator::creator())
        .expect("creator-gated mint (#1538)");
    let saved_sysfs = narf_bus::wakeup::__test_swap_sysfs_hook(None);
    let saved_class = narf_bus::wakeup::__test_swap_class_hook(None);
    let power = fresh_power();
    let r = (|| {
        let file = narf_filesystem::sysfs::SysKobjDir {
            kobj: power.clone(),
        }
        .lookup("wakeup_count")
        .ok_or("wakeup_count missing")?;
        if !narf_bus::wakeup_count::pm_get_wakeup_count().1 {
            // Another source is mid-event; nothing here can be pinned.
            return Ok(());
        }
        if narf_bus::wakeup::device_init_wakeup(&cap, &dev, true).is_err() {
            return Err("could not attach a wakeup source");
        }
        narf_bus::wakeup::pm_wakeup_event(&dev, 10_000);
        let mut buf = [0u8; 16];
        if narf_scheduler::block_on_spin(file.read(0, &mut buf)) != Err(FsError::WouldBlock) {
            return Err("a read with an event in progress must wait");
        }
        let _ = narf_bus::wakeup::device_init_wakeup(&cap, &dev, false);
        let n = narf_scheduler::block_on_spin(file.read(0, &mut buf))
            .map_err(|_| "the read must succeed once no event is in progress")?;
        let expected = alloc::format!("{}\n", narf_bus::wakeup_count::pm_get_wakeup_count().0);
        if &buf[..n] != expected.as_bytes() {
            return Err("the read must show the registered count");
        }
        Ok(())
    })();
    let _ = narf_bus::wakeup::device_init_wakeup(&cap, &dev, false);
    narf_bus::wakeup::__test_swap_class_hook(saved_class);
    narf_bus::wakeup::__test_swap_sysfs_hook(saved_sysfs);
    match r {
        Ok(()) => TestResult::Pass,
        Err(e) => TestResult::Fail(e),
    }
}
kernel_test_in!(
    "power/sysfs_power",
    smoke_sysfs_power_wakeup_count_read_waits_for_events
);

fn smoke_sysfs_power_freeze_timeout_and_wakeup_irq() -> TestResult {
    let power = fresh_power();
    let saved = crate::freezer::freeze_timeout_msecs();
    let r = (|| {
        if power.attr_show("pm_freeze_timeout") != Some(alloc::format!("{saved}\n")) {
            return Err("pm_freeze_timeout must show freeze_timeout_msecs");
        }
        if power.attr_store("pm_freeze_timeout", b"5000\n") != Some(Ok(()))
            || crate::freezer::freeze_timeout_msecs() != 5000
            || power.attr_store("pm_freeze_timeout", b"-1") != Some(Err(FsError::InvalidData))
            || power.attr_store("pm_freeze_timeout", b"0x10") != Some(Err(FsError::InvalidData))
        {
            return Err("pm_freeze_timeout store differs from kstrtoul(buf, 10)");
        }
        match (
            narf_interrupts::wake::last_wakeup(),
            power.attr_show_result("pm_wakeup_irq"),
        ) {
            (Some(irq), Ok(text)) if irq != 0 && text == alloc::format!("{irq}\n") => Ok(()),
            (None, Err(FsError::NoData)) | (Some(0), Err(FsError::NoData)) => Ok(()),
            _ => Err("pm_wakeup_irq must be the wake IRQ or ENODATA"),
        }
    })();
    crate::freezer::set_freeze_timeout_msecs(saved);
    match r {
        Ok(()) => TestResult::Pass,
        Err(e) => TestResult::Fail(e),
    }
}
kernel_test_in!(
    "power/sysfs_power",
    smoke_sysfs_power_freeze_timeout_and_wakeup_irq
);

fn smoke_sysfs_power_suspend_stats_formats() -> TestResult {
    let saved = suspend_stats::snapshot();
    suspend_stats::__reset_for_test();
    let power = fresh_power();
    let r = (|| {
        let stats = power
            .get_child("suspend_stats")
            .ok_or("suspend_stats missing")?;
        let show = |name: &str| stats.attr_show(name);
        if show("success").as_deref() != Some("0\n")
            || show("fail").as_deref() != Some("0\n")
            || show("failed_suspend_noirq").as_deref() != Some("0\n")
            || show("last_failed_dev").as_deref() != Some("\n")
            || show("last_failed_errno").as_deref() != Some("0\n")
            || show("last_failed_step").as_deref() != Some("\n")
        {
            return Err("fresh suspend_stats differ from Linux's zeroed struct");
        }
        suspend_stats::record_suspend(Ok(()));
        suspend_stats::dpm_save_failed_dev("0000:00:1f.0-with-a-name-longer-than-39-bytes");
        suspend_stats::dpm_save_failed_step(SuspendStep::SuspendLate);
        suspend_stats::record_suspend(Err(crate::suspend::SuspendError::Aborted));
        suspend_stats::dpm_save_failed_dev("nvme0");
        suspend_stats::dpm_save_failed_step(SuspendStep::Prepare);
        suspend_stats::dpm_save_errno(-5);
        if show("success").as_deref() != Some("1\n")
            || show("fail").as_deref() != Some("2\n")
            || show("failed_suspend_late").as_deref() != Some("1\n")
            || show("failed_prepare").as_deref() != Some("1\n")
            || show("last_failed_dev").as_deref() != Some("nvme0\n")
            || show("last_failed_errno").as_deref() != Some("-5\n")
            || show("last_failed_step").as_deref() != Some("prepare\n")
        {
            return Err("recorded failures differ from the suspend_stats shows");
        }
        // The ring keeps REC_FAILED_NUM entries; the truncated name is 39 bytes.
        if suspend_stats::snapshot().last_failed_errno() != -5 {
            return Err("last_failed_errno must be the newest errno");
        }
        suspend_stats::dpm_save_failed_dev("x");
        suspend_stats::dpm_save_failed_dev("0000:00:1f.0-with-a-name-longer-than-39-bytes");
        if show("last_failed_dev").as_deref() != Some("0000:00:1f.0-with-a-name-longer-than-39\n") {
            return Err("failed_devs keep strscpy's 39 bytes");
        }
        let hw = super::hw_sleep_visible();
        if stats.has_attr("last_hw_sleep") != hw || stats.has_attr("max_hw_sleep") != hw {
            return Err("hw sleep attrs must follow ACPI_FADT_LOW_POWER_S0");
        }
        suspend_stats::pm_report_max_hw_sleep(u64::MAX);
        suspend_stats::pm_report_hw_sleep_time(1500);
        suspend_stats::pm_report_hw_sleep_time(2500);
        if hw
            && (show("last_hw_sleep").as_deref() != Some("2500\n")
                || show("total_hw_sleep").as_deref() != Some("4000\n")
                || show("max_hw_sleep").as_deref() != Some("18446744073709551615\n"))
        {
            return Err("hw sleep times differ from pm_report_hw_sleep_time");
        }
        Ok(())
    })();
    suspend_stats::__restore_for_test(saved);
    match r {
        Ok(()) => TestResult::Pass,
        Err(e) => TestResult::Fail(e),
    }
}
kernel_test_in!("power/sysfs_power", smoke_sysfs_power_suspend_stats_formats);

/// `pm_test` / `pm_print_times` / `pm_debug_messages`
/// (`kernel/power/main.c`, `CONFIG_PM_DEBUG`): bracketed levels,
/// EINVAL for unoffered labels (incl. Linux's `processors`,
/// which NARF has no phase for yet), 0/1 switches.
fn smoke_sysfs_power_pm_debug_knobs() -> TestResult {
    crate::pm_debug::__reset_for_test();
    let power = fresh_power();
    let r = (|| {
        if power.attr_show("pm_test").as_deref() != Some("[none] freezer devices platform core\n") {
            return Err("pm_test must list offered levels with [none] current");
        }
        if power.attr_store("pm_test", b"devices\n") != Some(Ok(()))
            || power.attr_show("pm_test").as_deref()
                != Some("none freezer [devices] platform core\n")
            || crate::pm_debug::test_level() != crate::pm_debug::PmTestLevel::Devices
        {
            return Err("pm_test=devices must select the devices level");
        }
        // The phase plan (#4086): levels are cumulative in Linux
        // order, `processors` sits between platform and core in
        // the plan but is not offered until the CPU-disable
        // phase exists.
        {
            use crate::pm_debug::{PmPhases, PmTestLevel};
            if PmTestLevel::parse(b"processors").is_some()
                || PmTestLevel::Processors.offered()
                || !PmTestLevel::Core.offered()
            {
                return Err("processors must be planned but unoffered");
            }
            let platform = PmTestLevel::Platform.phases_before_abort();
            let processors = PmTestLevel::Processors.phases_before_abort();
            let core = PmTestLevel::Core.phases_before_abort();
            if platform.contains(PmPhases::PROCESSORS)
                || !processors.contains(PmPhases::PLATFORM)
                || !processors.contains(PmPhases::PROCESSORS)
                || processors.contains(PmPhases::SYSCORE)
                || !core.contains(PmPhases::PROCESSORS)
                || !core.contains(PmPhases::SYSCORE)
                || PmTestLevel::None.phases_before_abort() != PmPhases::NONE
            {
                return Err("pm_test phase plan is not cumulative in Linux order");
            }
        }
        for bad in [&b"processors"[..], b"bogus", b"devices ", b""] {
            if power.attr_store("pm_test", bad) != Some(Err(FsError::InvalidData)) {
                return Err("an unoffered pm_test level must be EINVAL");
            }
        }
        for file in ["pm_print_times", "pm_debug_messages"] {
            if power.attr_show(file).as_deref() != Some("0\n")
                || power.attr_store(file, b"1\n") != Some(Ok(()))
                || power.attr_show(file).as_deref() != Some("1\n")
                || power.attr_store(file, b"2") != Some(Err(FsError::InvalidData))
            {
                return Err("pm debug switches must be 0/1");
            }
        }
        if !crate::pm_debug::print_times() || !crate::pm_debug::debug_messages() {
            return Err("the writes must reach the switches");
        }
        if power.attr_show("pm_trace").as_deref() != Some("0\n")
            || power.attr_store("pm_trace", b"5\n") != Some(Ok(()))
            || power.attr_show("pm_trace").as_deref() != Some("1\n")
            || !crate::pm_trace::enabled()
            || power.attr_store("pm_trace", b"on") != Some(Err(FsError::InvalidData))
        {
            return Err("pm_trace must take a number");
        }
        if power
            .attr_store("pm_trace_dev_match", b"1")
            .is_some_and(|r| r.is_ok())
        {
            return Err("pm_trace_dev_match must be read-only");
        }
        Ok(())
    })();
    crate::pm_debug::__reset_for_test();
    crate::pm_trace::__reset_for_test();
    match r {
        Ok(()) => TestResult::Pass,
        Err(e) => TestResult::Fail(e),
    }
}
kernel_test_in!("power/sysfs_power", smoke_sysfs_power_pm_debug_knobs);

/// `pm_test=devices`: suspend suspends devices, waits, resumes them
/// and reports success instead of `NotImplemented`; `pm_print_times`
/// times the callbacks. `pm_test=platform` likewise, past the
/// framebuffer blank.
fn smoke_pm_test_devices_and_platform_abort() -> TestResult {
    use core::sync::atomic::{AtomicU32, Ordering};
    use narf_capabilities::{Cap, Invoke};
    static SUSPENDS: AtomicU32 = AtomicU32::new(0);
    static RESUMES: AtomicU32 = AtomicU32::new(0);
    fn on_suspend() -> Result<(), crate::device_pm::DeviceSuspendError> {
        SUSPENDS.fetch_add(1, Ordering::SeqCst);
        Ok(())
    }
    fn on_resume() -> Result<(), crate::device_pm::DeviceSuspendError> {
        RESUMES.fetch_add(1, Ordering::SeqCst);
        Ok(())
    }
    let _registry = crate::device_pm::__test_isolate_registry();
    crate::suspend::__test_reset();
    crate::pm_debug::__reset_for_test();
    crate::pm_debug::__test_set_delay_ms(0);
    crate::device_pm::register_device_pm("pm-test-dev", on_suspend, on_resume);
    let cap: Cap<crate::Power, Invoke> =
        Cap::bootstrap_with(&crate::creator::creator()).expect("creator-gated mint (#1538)");
    // The core past its entry, which refuses S3 on a machine without it.
    let suspend = || {
        crate::suspend::claim_suspend_transition()
            .and_then(|()| crate::suspend::suspend_devices_and_enter_claimed(&cap))
    };
    let r = (|| {
        crate::pm_debug::set_test_level(crate::pm_debug::PmTestLevel::Devices);
        crate::pm_debug::set_print_times(true);
        if suspend() != Ok(()) {
            return Err("pm_test=devices suspend must report success");
        }
        if SUSPENDS.load(Ordering::SeqCst) != 1 || RESUMES.load(Ordering::SeqCst) != 1 {
            return Err("pm_test=devices must suspend then resume devices");
        }
        if crate::suspend::current_phase() != crate::suspend::SuspendPhase::Idle {
            return Err("phase must return to Idle after pm_test");
        }
        if crate::pm_debug::__test_times_printed() == 0 {
            return Err("pm_print_times must time device callbacks");
        }
        crate::pm_debug::set_test_level(crate::pm_debug::PmTestLevel::Platform);
        if suspend() != Ok(())
            || SUSPENDS.load(Ordering::SeqCst) != 2
            || RESUMES.load(Ordering::SeqCst) != 2
        {
            return Err("pm_test=platform must suspend, prepare, resume, succeed");
        }
        // Back to none: the unarmed state is refused again.
        crate::pm_debug::set_test_level(crate::pm_debug::PmTestLevel::None);
        if crate::suspend::suspend(&cap) != Err(crate::suspend::SuspendError::NotImplemented)
            || SUSPENDS.load(Ordering::SeqCst) != 2
        {
            return Err("pm_test=none must restore normal suspend");
        }
        Ok(())
    })();
    crate::pm_debug::__reset_for_test();
    crate::suspend::__test_reset();
    match r {
        Ok(()) => TestResult::Pass,
        Err(e) => TestResult::Fail(e),
    }
}
kernel_test_in!(
    "power/sysfs_power",
    smoke_pm_test_devices_and_platform_abort
);

fn smoke_autosleep_wakelock_registry() -> TestResult {
    use crate::autosleep::{self, Autosleep};
    // Pure decision: state + no locks + settled wakeup count.
    if autosleep::should_suspend(Autosleep::Off, 0, true)
        || autosleep::should_suspend(Autosleep::Mem, 1, true)
        || autosleep::should_suspend(Autosleep::Mem, 0, false)
        || !autosleep::should_suspend(Autosleep::Mem, 0, true)
        || Autosleep::parse("standby").is_some()
    {
        return TestResult::Fail("autosleep decision");
    }
    // Registry: acquire/list/refresh/unlock, unknown unlock and
    // bad names refused. Unique name: the registry is global.
    let name = "smoke-autosleep-lock";
    let _ = autosleep::wake_unlock(name);
    if autosleep::wake_lock(name, None).is_err()
        || !autosleep::active_locks().iter().any(|n| n == name)
        || autosleep::wake_lock(name, Some(60_000)).is_err()
        || autosleep::active_locks()
            .iter()
            .filter(|n| *n == name)
            .count()
            != 1
        || autosleep::wake_lock("bad name", None).is_ok()
        || autosleep::wake_unlock("smoke-no-such-lock").is_ok()
        || autosleep::wake_unlock(name).is_err()
        || autosleep::active_locks().iter().any(|n| n == name)
    {
        return TestResult::Fail("wake lock registry");
    }
    // Default state is off and setting off is always accepted
    // (never set a real state here: it would attempt a suspend).
    if autosleep::set_state(Autosleep::Off).is_err() || autosleep::state() != Autosleep::Off {
        return TestResult::Fail("autosleep default off");
    }
    TestResult::Pass
}
kernel_test_in!("power/sysfs_power", smoke_autosleep_wakelock_registry);
