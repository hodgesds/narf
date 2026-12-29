// SPDX-License-Identifier: GPL-2.0-or-later
// SPDX-FileCopyrightText: NARF contributors
// Linux kernel credits: see LICENSES.md.

//! zram disks: configuring, using and removing them through their sysfs
//! attributes and their node.
use super::*;
use crate::sysfs::{get_root, Kobject};
use alloc::string::String;
use alloc::vec::Vec;
use narf_block::disk_policy::{self, DiskPolicy};
use narf_kernel_test::{kernel_test_in, TestResult};
use narf_lib::tcb_arena::TcbArc;

fn check(ok: bool, message: &'static str) -> Result<(), &'static str> {
    if ok {
        Ok(())
    } else {
        Err(message)
    }
}

fn verdict(outcome: Result<(), &'static str>) -> TestResult {
    match outcome {
        Ok(()) => TestResult::Pass,
        Err(message) => TestResult::Fail(message),
    }
}

/// Run `body` with a new device's number and its sysfs directory.
fn with_disk(body: impl FnOnce(u32, &Kobject) -> Result<(), &'static str>) -> TestResult {
    let Ok(number) = add() else {
        return TestResult::Fail("no device could be added");
    };
    let outcome = match directory(&format!("zram{number}")) {
        Some(directory) => body(number, &directory),
        None => Err("the disk has no sysfs directory"),
    };
    let _ = remove(number);
    verdict(outcome)
}

fn directory(name: &str) -> Option<TcbArc<Kobject>> {
    ["devices", "virtual", "block", name]
        .iter()
        .try_fold(get_root(), |at, part| at.get_child(part))
}

fn show(disk: &Kobject, name: &str) -> String {
    disk.attr_show(name).unwrap_or_default()
}

fn store(disk: &Kobject, name: &str, text: &str) -> Result<(), FsError> {
    disk.attr_store(name, text.as_bytes())
        .unwrap_or(Err(FsError::Unsupported))
}

/// `disksize` creates the store and `reset` drops it, with the errors of the
/// driver in between.
fn smoke_zram_configure_and_reset() -> TestResult {
    with_disk(|number, disk| {
        let name = format!("zram{number}");
        check(
            show(disk, "initstate") == "0\n" && show(disk, "disksize") == "0\n",
            "a new device is configured already",
        )?;
        check(show(disk, "size") == "0\n", "a new device has a size")?;
        check(
            show(disk, "dev") == format!("{ZRAM_MAJOR}:{number}\n"),
            "wrong device number",
        )?;
        let listed = |size: &str| {
            let line = format!("{ZRAM_MAJOR:>5}  {number:>4}  {size:>10}  {name}\n");
            crate::procfs::gen_partitions().contains(&line)
        };
        check(
            !crate::procfs::gen_partitions().contains(&format!(" {name}\n")),
            "/proc/partitions lists a disk without a size",
        )?;
        // Reads completed, by the line of the disk in /proc/diskstats.
        let reads = || {
            let text = String::from_utf8(crate::procfs::aggregate::gen_diskstats()).ok()?;
            let start = format!("{ZRAM_MAJOR:4} {number:7} {name} ");
            let line = text.lines().find_map(|line| line.strip_prefix(&start))?;
            line.split_whitespace().next()?.parse::<u64>().ok()
        };
        check(
            reads().is_some(),
            "/proc/diskstats has another device number",
        )?;
        for (attr, text) in [
            ("disksize", "0"),
            ("disksize", "much"),
            ("reset", "0"),
            ("reset", "yes"),
            ("mem_used_max", "99999999999999999999"),
            ("mem_limit", "none"),
            ("mem_used_max", "1"),
            ("comp_algorithm", "842"),
            ("idle", "some"),
            // Not before there is a disk.
            ("idle", "all"),
            ("compact", "1"),
        ] {
            check(
                store(disk, attr, text) == Err(FsError::InvalidData),
                "a bad value was accepted",
            )?;
        }
        check(
            store(disk, "reset", "65536") == Err(FsError::OutOfRange)
                && store(disk, "reset", "99999999999999999999") == Err(FsError::OutOfRange),
            "a number that is too large must be ERANGE",
        )?;
        check(
            disk.get_child("queue")
                .is_some_and(|queue| show(&queue, "stable_writes") == "1\n"),
            "zram needs stable writes",
        )?;
        check(
            store(disk, "comp_algorithm", "lz4\n") == Ok(())
                && show(disk, "comp_algorithm") == "[lz4] \n",
            "lz4 cannot be chosen",
        )?;
        check(
            store(disk, "comp_algorithm", &"x".repeat(128)) == Err(FsError::ArgumentListTooLong),
            "an endless name must be E2BIG",
        )?;
        check(
            store(disk, "disksize", "1000001\n") == Ok(()),
            "disksize failed",
        )?;
        check(
            show(disk, "disksize") == "1003520\n" && show(disk, "size") == "1960\n",
            "the size is not rounded up to a page",
        )?;
        check(
            listed("980"),
            "/proc/partitions does not list the disk under its number",
        )?;
        #[cfg(feature = "cgroup-io")]
        check(
            crate::cgroupfs::io::unit_dev(&name)
                == Some((u64::from(ZRAM_MAJOR) << 20) | u64::from(number)),
            "the io controller has another device number",
        )?;
        check(
            show(disk, "initstate") == "1\n"
                && store(disk, "idle", "all") == Ok(())
                && store(disk, "compact", "1") == Ok(()),
            "the device is not configured",
        )?;
        check(
            store(disk, "disksize", "8M") == Err(FsError::Busy)
                && store(disk, "comp_algorithm", "lz4") == Err(FsError::Busy),
            "a configured device must be EBUSY",
        )?;

        // An open node, then a user of the block device, keeps it.
        let node = lookup_zram_file(&name).ok_or("no node")?;
        let open = node
            .open_instance_checked(true)
            .ok()
            .flatten()
            .ok_or("the node cannot be opened")?;
        check(
            crate::wait_sync(open.read(0, &mut [0u8; 16])) == Ok(16) && reads() > Some(0),
            "a read is not counted",
        )?;
        check(
            store(disk, "reset", "1") == Err(FsError::Busy) && remove(number) == Err(FsError::Busy),
            "an open device must be EBUSY",
        )?;
        drop(open);
        let user = narf_block::find_block_device(&name);
        check(
            store(disk, "reset", "1") == Err(FsError::Busy),
            "a device in use must be EBUSY",
        )?;
        drop(user);
        check(
            show(disk, "disksize") == "1003520\n",
            "a refused reset changed the device",
        )?;
        check(store(disk, "reset", "1\n") == Ok(()), "reset failed")?;
        check(reads() == Some(0), "a reset keeps the I/O counts")?;
        check(
            show(disk, "disksize") == "0\n" && store(disk, "disksize", "64K") == Ok(()),
            "a reset device cannot be configured again",
        )?;

        check(remove(number) == Ok(()), "the device cannot be removed")?;
        check(
            directory(&name).is_none()
                && lookup_zram_file(&name).is_none()
                && narf_block::find_block_device(&name).is_none(),
            "a removed device is still there",
        )?;
        check(
            remove(number) == Err(FsError::NoDevice),
            "removing it again must be ENODEV",
        )
    })
}
kernel_test_in!("filesystem/devfs_zram", smoke_zram_configure_and_reset);

/// What is written comes back, a discard frees it, the limit is kept, and the
/// statistics say so. The write policy for disks does not apply.
fn smoke_zram_disk_io() -> TestResult {
    let result = with_disk(|number, disk| {
        store(disk, "disksize", "16K").map_err(|_| "disksize failed")?;
        disk_policy::__set_policy_for_test(Some(DiskPolicy::RootRo));
        let node = lookup_zram_file(&format!("zram{number}")).ok_or("no node")?;
        let write = |offset: u64, data: &[u8]| crate::wait_sync(node.write(offset, data));
        // Not aligned, over a page boundary.
        check(write(4000, &[0xa5; 200]) == Ok(200), "a write failed")?;
        let mut back = [0u8; 300];
        check(
            crate::wait_sync(node.read(3950, &mut back)) == Ok(300),
            "a read failed",
        )?;
        check(
            back[..50] == [0; 50] && back[50..250] == [0xa5; 200] && back[250..] == [0; 50],
            "other bytes came back",
        )?;
        let field = |index: usize| {
            show(disk, "mm_stat")
                .split_whitespace()
                .nth(index)
                .and_then(|text| text.parse::<u64>().ok())
        };
        check(
            field(0) == Some(8192) && field(2).is_some_and(|used| (4096..=65536).contains(&used)),
            "mm_stat does not count two small pages",
        )?;
        check(
            store(disk, "compact", "1") == Ok(()) && field(6) == Some(0),
            "pages were freed though nothing could be moved",
        )?;
        // An incompressible page does not fit any more.
        store(disk, "mem_limit", "4K").map_err(|_| "mem_limit failed")?;
        let mut state = 1u32;
        let noise: Vec<u8> = (0..PAGE)
            .map(|_| {
                state = state.wrapping_mul(0x0019_660d).wrapping_add(0x3c6e_f35f);
                (state >> 24) as u8
            })
            .collect();
        check(write(8192, &noise).is_err(), "mem_limit was not enforced")?;
        check(
            show(disk, "io_stat") == format!("{:8} {:8} 0 {:8}\n", 0, 1, 0),
            "io_stat does not count the failed write",
        )?;
        let dev = node.swap_device().ok_or("no device")?;
        check(
            dev.supports_trim() && dev.trim(0, 4).is_ok(),
            "discard failed",
        )?;
        check(
            field(0) == Some(0) && field(2) == Some(0),
            "discarded pages are still counted",
        )?;
        check(
            dev.trim(3, 2).is_err() && write(16384, &[1]).is_err(),
            "a request past the end was accepted",
        )
    });
    disk_policy::__set_policy_for_test(None);
    result
}
kernel_test_in!("filesystem/devfs_zram", smoke_zram_disk_io);

/// `/sys/class/zram-control`: reading `hot_add` adds one disk, however the
/// text is read, and looking at the file adds none.
fn smoke_zram_control() -> TestResult {
    crate::sysfs::populate_block_class();
    let count = || DEVICES.lock().len();
    let before = count();
    let outcome = (|| {
        let class = ["class", "zram-control"]
            .iter()
            .try_fold(get_root(), |at, part| at.get_child(part))
            .ok_or("no zram-control class")?;
        let file = crate::DirOps::lookup(
            &crate::sysfs::SysKobjDir {
                kobj: class.clone(),
            },
            "hot_add",
        )
        .ok_or("no hot_add")?;
        let file = file.open_instance().unwrap_or(file);
        check(
            file.stat().mode.perms == 0o400 && class.attr_mode("hot_remove") == Some(0o200),
            "wrong modes",
        )?;
        check(count() == before, "a stat added a device")?;
        // A byte at a time, to the end.
        let mut text = String::new();
        loop {
            let mut byte = [0u8];
            match crate::wait_sync(file.read(text.len() as u64, &mut byte)) {
                Ok(0) => break,
                Ok(_) => text.push(char::from(byte[0])),
                Err(_) => return Err("hot_add cannot be read"),
            }
        }
        let added = count();
        let removed = class.attr_store("hot_remove", text.as_bytes());
        check(added == before + 1, "one read must add one device")?;
        check(
            removed == Some(Ok(())) && count() == before,
            "hot_remove did not remove it",
        )?;
        check(
            class.attr_store("hot_remove", b"-1") == Some(Err(FsError::InvalidData))
                && class.attr_store("hot_remove", b"2147483648") == Some(Err(FsError::OutOfRange))
                && class.attr_store("hot_remove", b"100000") == Some(Err(FsError::NoDevice)),
            "hot_remove of no device must fail",
        )
    })();
    verdict(outcome)
}
kernel_test_in!("filesystem/devfs_zram", smoke_zram_control);
