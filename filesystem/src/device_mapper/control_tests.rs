// SPDX-License-Identifier: GPL-2.0-or-later
// SPDX-FileCopyrightText: NARF contributors
// Linux kernel credits: see LICENSES.md.

//! The device-mapper ioctls as LVM uses them: tables of several targets,
//! live reload and resize, suspension, events, deferred removal.

use super::*;
use crate::uevent::{UeventAction, UeventEnv, UeventReader};
use narf_block::dm::devt_text;
use narf_block::{disk_policy as policy, registry};
use narf_lib::tcb_arena::TcbArc;

/// Two disks of 1024 sectors, each sector filled with its own number, in an
/// otherwise empty registry.
struct Disks {
    a: TcbArc<Ram>,
    saved: Option<Vec<narf_block::RegisteredBlockDevice>>,
}

impl Disks {
    fn new() -> Self {
        fn disk() -> TcbArc<Ram> {
            let mut bytes = vec![0u8; 1024 * 512];
            for (i, sector) in bytes.chunks_mut(512).enumerate() {
                sector.fill(i as u8);
            }
            TcbArc::new(Ram(IrqSafeSpinLock::new(bytes)))
        }
        crate::sysfs::__reset_for_test();
        let saved = Some(registry::__snapshot_for_test());
        registry::__reset_for_test();
        policy::__set_policy_for_test(Some(policy::DiskPolicy::All));
        let a = disk();
        narf_block::register_block_device("dmt-a", a.clone());
        narf_block::register_block_device("dmt-b", disk());
        Self { a, saved }
    }
}

impl Drop for Disks {
    fn drop(&mut self) {
        // The tops of a stack first.
        for _ in 0..4 {
            let maps = DEVICES.lock().clone();
            for map in maps {
                if map.metadata.lock().name.starts_with("dmt-") {
                    teardown(&map);
                }
            }
        }
        policy::__set_policy_for_test(None);
        if let Some(saved) = self.saved.take() {
            registry::__restore_for_test(saved);
        }
        crate::sysfs::__reset_for_test();
    }
}

fn verdict(result: Result<(), &'static str>) -> TestResult {
    match result {
        Ok(()) => TestResult::Pass,
        Err(e) => TestResult::Fail(e),
    }
}

fn run(cmd: u8, b: &mut [u8]) -> Result<(), FsError> {
    __dispatch_for_test(cmd, b)
}

/// A request naming `name` with `flags` and, for the uevent, `cookie`.
fn asking(name: &str, flags: u32, cookie: u32) -> Vec<u8> {
    let mut b = request(name);
    put32(&mut b, 28, EXISTS | flags);
    put32(&mut b, 32, cookie);
    b
}

/// A DM_TABLE_LOAD of `targets`: begin, length, type and parameters.
fn load(name: &str, targets: &[(u64, u64, &str, &str)]) -> Vec<u8> {
    let mut b = asking(name, 0, 0);
    put32(&mut b, 20, targets.len() as u32);
    let mut at = HEADER;
    for (begin, len, kind, params) in targets {
        let size = (40 + params.len() + 1).next_multiple_of(8);
        put64(&mut b, at, *begin);
        put64(&mut b, at + 8, *len);
        put32(&mut b, at + 20, size as u32);
        b[at + 24..at + 24 + kind.len()].copy_from_slice(kind.as_bytes());
        b[at + 40..at + 40 + params.len()].copy_from_slice(params.as_bytes());
        at += size;
    }
    b
}

/// Create `name`, load `targets` and resume it. Returns `dm-<minor>`.
fn activate(name: &str, targets: &[(u64, u64, &str, &str)]) -> Result<&'static str, &'static str> {
    run(DEV_CREATE, &mut request(name)).map_err(|_| "create")?;
    run(TABLE_LOAD, &mut load(name, targets)).map_err(|_| "load")?;
    run(DEV_SUSPEND, &mut request(name)).map_err(|_| "resume")?;
    registry_name(name).ok_or("the mapping has no device")
}

fn devt(name: &str) -> Result<u64, &'static str> {
    crate::devfs_block::lookup_block_file(name)
        .map(|node| node.rdev())
        .ok_or("no such device node")
}

fn first_byte(dev: &TcbArc<dyn BlockDeviceSync>, sector: u64) -> Option<u8> {
    let mut out = [0u8; 512];
    dev.read(sector, 1, &mut out).ok().map(|()| out[0])
}

/// What a DM_TABLE_STATUS reply lists: begin, length, type and text.
fn listed(b: &[u8]) -> Vec<(u64, u64, String, String)> {
    let start = u32_at(b, 16) as usize;
    let mut at = 0;
    (0..u32_at(b, 20))
        .map(|_| {
            let spec = &b[start + at..];
            at = u32_at(spec, 20) as usize;
            (
                u64_at(spec, 0),
                u64_at(spec, 8),
                cstr(&spec[24..40]).unwrap_or("?").to_string(),
                cstr(&spec[40..]).unwrap_or("?").to_string(),
            )
        })
        .collect()
}

fn several_targets() -> Result<(), &'static str> {
    let disks = Disks::new();
    let mut b = request("dmt-lv");
    text_field(&mut b, 176, 129, "LVM-dmt");
    run(DEV_CREATE, &mut b).map_err(|_| "create")?;
    if u32_at(&b, 28) != EXISTS || u32_at(&b, 20) != 0 {
        return Err("a new device is neither suspended nor active");
    }
    let dm = registry_name("dmt-lv").ok_or("name")?;
    let view = narf_block::find_block_device(dm).ok_or("device")?;
    if first_byte(&view, 0).is_some() || view.capacity() != 0 {
        return Err("I/O without a table");
    }
    if !matches!(run(DEV_CREATE, &mut request("dmt-lv")), Err(FsError::Busy)) {
        return Err("a second device of the name");
    }

    let (a, second) = (devt("dmt-a")?, devt("dmt-b")?);
    let by_number = format!("{} 0", devt_text(second));
    let table = [
        (0, 64, "linear", "/dev/dmt-a 8"),
        (64, 32, "zero", ""),
        (96, 32, "linear", by_number.as_str()),
        (128, 16, "error", ""),
    ];
    let mut b = load("dmt-lv", &table);
    run(TABLE_LOAD, &mut b).map_err(|_| "load")?;
    if u32_at(&b, 28) != EXISTS | INACTIVE || first_byte(&view, 0).is_some() {
        return Err("a loaded table is not in use yet");
    }
    let mut b = request("dmt-lv");
    run(DEV_SUSPEND, &mut b).map_err(|_| "resume")?;
    if u32_at(&b, 28) != EXISTS | ACTIVE | UEVENT_GENERATED || u32_at(&b, 20) != 4 {
        return Err("status of the resumed device");
    }

    // Two sectors of the first target and two of the second.
    view.write(62, 4, &[0xaa; 4 * 512])
        .map_err(|_| "write across targets")?;
    let at = |sector: usize| disks.a.0.lock()[sector * 512];
    if (at(69), at(70), at(71), at(72)) != (69, 0xaa, 0xaa, 72) {
        return Err("linear wrote to the wrong sectors");
    }
    let mut out = [1u8; 4 * 512];
    view.read(62, 4, &mut out)
        .map_err(|_| "read across targets")?;
    if out[..1024] != [0xaa; 1024] || out[1024..] != [0; 1024] {
        return Err("read across targets");
    }
    if first_byte(&view, 97) != Some(1) || first_byte(&view, 128).is_some() {
        return Err("second linear or error target");
    }
    if view.capacity() != 144 || view.read(143, 2, &mut out).is_ok() {
        return Err("size of the device");
    }

    let expected: Vec<_> = [
        format!("{} 8", devt_text(a)),
        String::new(),
        format!("{} 0", devt_text(second)),
        String::new(),
    ]
    .into_iter()
    .zip(table)
    .map(|(text, (begin, len, kind, _))| (begin, len, kind.to_string(), text))
    .collect();
    let mut b = asking("dmt-lv", STATUS_TABLE, 0);
    run(TABLE_STATUS, &mut b).map_err(|_| "status")?;
    if listed(&b) != expected || u32_at(&b, 28) & BUFFER_FULL != 0 {
        return Err("table status");
    }
    // Room for one target only: that one, all four counted, and the flag.
    let mut b = asking("dmt-lv", STATUS_TABLE, 0);
    b.truncate(HEADER + 60);
    run(TABLE_STATUS, &mut b).map_err(|_| "short status")?;
    if u32_at(&b, 28) & BUFFER_FULL == 0
        || u32_at(&b, 20) != 4
        || cstr(&b[HEADER + 40..]) != Ok(expected[0].3.as_str())
    {
        return Err("status that does not fit");
    }

    // The device opened last comes first.
    let mut b = request("dmt-lv");
    run(TABLE_DEPS, &mut b).map_err(|_| "deps")?;
    if (
        u32_at(&b, HEADER),
        u64_at(&b, HEADER + 8),
        u64_at(&b, HEADER + 16),
    ) != (2, second, a)
        || u32_at(&b, 12) as usize != HEADER + 24
    {
        return Err("deps");
    }
    Ok(())
}
fn dm_several_targets() -> TestResult {
    verdict(several_targets())
}
kernel_test_in!("filesystem/device_mapper", dm_several_targets);

fn listings() -> Result<(), &'static str> {
    let _disks = Disks::new();
    let zero = [(0, 8, "zero", "")];
    activate("dmt-two", &zero)?;
    let one = activate("dmt-one", &zero)?;
    let mut b = request("dmt-one");
    put32(&mut b, 28, UUID_FLAG);
    b[HEADER..HEADER + 7].copy_from_slice(b"LVM-one");
    run(DEV_RENAME, &mut b).map_err(|_| "set uuid")?;

    let mut b = asking("dmt-", UUID_FLAG, 0);
    run(LIST_DEVICES, &mut b).map_err(|_| "list")?;
    let list = &b[HEADER..];
    // dev, next, name (8 bytes with its NUL, padded to 24), event number,
    // flags, uuid.
    let next = u32_at(list, 8) as usize;
    if u64_at(list, 0) != devt(one)?
        || cstr(&list[12..]) != Ok("dmt-one")
        || (u32_at(list, 24), u32_at(list, 28)) != (1, 1)
        || cstr(&list[32..]) != Ok("LVM-one")
        || next != 40
        || cstr(&list[next + 12..]) != Ok("dmt-two")
        || u32_at(list, next + 8) != 0
        || (u32_at(list, next + 24), u32_at(list, next + 28)) != (0, 2)
        || u32_at(&b, 12) as usize != HEADER + next + 32
    {
        return Err("device list");
    }
    let mut b = asking("dmt-x", 0, 0);
    run(LIST_DEVICES, &mut b).map_err(|_| "empty list")?;
    if u32_at(&b, 12) as usize != HEADER {
        return Err("prefix filter");
    }

    let mut b = request("");
    run(LIST_VERSIONS, &mut b).map_err(|_| "versions")?;
    let mut names = Vec::new();
    let mut at = HEADER;
    loop {
        names.push(cstr(&b[at + 16..]).unwrap_or("?").to_string());
        match u32_at(&b, at) as usize {
            0 => break,
            next => at += next,
        }
    }
    for wanted in ["crypt", "linear", "striped", "zero", "error"] {
        if !names.iter().any(|n| n == wanted) {
            return Err("a target type is not listed");
        }
    }
    let mut b = request("striped");
    run(TARGET_VERSION, &mut b).map_err(|_| "target version")?;
    if u32_at(&b, HEADER) != 0
        || u32_at(&b, HEADER + 4) != 1
        || cstr(&b[HEADER + 16..]) != Ok("striped")
    {
        return Err("version of one target");
    }
    if !matches!(
        run(TARGET_VERSION, &mut request("no-such")),
        Err(FsError::InvalidData)
    ) {
        return Err("version of an unknown target");
    }
    Ok(())
}
fn dm_listings() -> TestResult {
    verdict(listings())
}
kernel_test_in!("filesystem/device_mapper", dm_listings);

/// The uevents of `dm` since the last look: action, cookie, resized.
fn announced(reader: &mut UeventReader, dm: &str) -> Vec<(UeventAction, Option<String>, bool)> {
    let extra = |e: &UeventEnv, key: &str| {
        e.extras
            .iter()
            .find(|(k, _)| k == key)
            .map(|(_, v)| v.to_string())
    };
    reader
        .drain(256)
        .iter()
        .filter(|e| e.devpath.ends_with(&format!("/{dm}")))
        .map(|e| {
            (
                e.action,
                extra(e, "DM_COOKIE"),
                extra(e, "RESIZE").as_deref() == Some("1"),
            )
        })
        .collect()
}

fn live_reload() -> Result<(), &'static str> {
    let _disks = Disks::new();
    let mut reader = UeventReader::new();
    run(DEV_CREATE, &mut request("dmt-lv")).map_err(|_| "create")?;
    let dm = registry_name("dmt-lv").ok_or("name")?;
    if !announced(&mut reader, dm).is_empty() {
        return Err("a device without a table was announced");
    }
    let small = [(0, 64, "linear", "/dev/dmt-a 0")];
    run(TABLE_LOAD, &mut load("dmt-lv", &small)).map_err(|_| "load")?;
    run(DEV_SUSPEND, &mut asking("dmt-lv", 0, 4242)).map_err(|_| "resume")?;
    if announced(&mut reader, dm)
        != [
            (UeventAction::Add, None, false),
            (UeventAction::Change, Some("4242".to_string()), false),
        ]
    {
        return Err("events of the first activation");
    }

    let geometry_of = |text: &str| {
        let mut b = request("dmt-lv");
        b[HEADER..HEADER + text.len()].copy_from_slice(text.as_bytes());
        run(SET_GEOMETRY, &mut b).map(|()| u32_at(&b, 12))
    };
    if geometry_of("4 2 8 1") != Ok(0)
        || geometry_of("4 2 8 65").is_ok()
        || geometry_of("4 2 8").is_ok()
        || geometry_of("4 256 8 0").is_ok()
        || geometry_of("4 2 8 0 ").is_ok()
    {
        return Err("geometry accepted or refused wrongly");
    }
    let node = crate::devfs_block::lookup_block_file(dm).ok_or("node")?;
    let context = Context(IrqSafeSpinLock::new(vec![0u8; 16]));
    narf_scheduler::block_on_spin(node.ioctl_user(0x301, 0, &context)).map_err(|_| "getgeo")?;
    if context.0.lock()[..] != [2, 8, 4, 0, 0, 0, 0, 0, 1, 0, 0, 0, 0, 0, 0, 0] {
        return Err("HDIO_GETGEO");
    }

    // A larger table loads beside the one in use, and takes over on resume
    // while the device is open.
    let large = [
        (0, 64, "linear", "/dev/dmt-a 0"),
        (64, 64, "linear", "/dev/dmt-b 0"),
    ];
    let mut b = load("dmt-lv", &large);
    run(TABLE_LOAD, &mut b).map_err(|_| "load over a live table")?;
    let view = narf_block::find_block_device(dm).ok_or("device")?;
    if u32_at(&b, 28) != EXISTS | ACTIVE | INACTIVE || u32_at(&b, 20) != 1 || view.capacity() != 64
    {
        return Err("the loaded table is already in use");
    }
    let mut b = asking("dmt-lv", QUERY_INACTIVE, 0);
    run(DEV_STATUS, &mut b).map_err(|_| "status of the inactive table")?;
    if u32_at(&b, 20) != 2 {
        return Err("targets of the inactive table");
    }
    run(DEV_SUSPEND, &mut asking("dmt-lv", 0, 7)).map_err(|_| "switch tables")?;
    if view.capacity() != 128 || first_byte(&view, 65) != Some(1) || node.stat().size != 128 * 512 {
        return Err("the new table is not in use");
    }
    if announced(&mut reader, dm) != [(UeventAction::Change, Some("7".to_string()), true)] {
        return Err("event of a resize");
    }
    if geometry(dm) != Some(Geometry::default()) {
        return Err("a resize resets the geometry");
    }
    let sysfs = crate::sysfs::sysfs_root();
    let slaves = sysfs
        .get_child("devices")
        .and_then(|d| d.get_child("virtual"))
        .and_then(|d| d.get_child("block"))
        .and_then(|d| d.get_child(dm))
        .and_then(|d| d.get_child("slaves"))
        .ok_or("slaves/")?;
    if slaves.get_symlink("dmt-a").is_none() || slaves.get_symlink("dmt-b").is_none() {
        return Err("slaves of the new table");
    }

    // Clearing drops the loaded table only.
    run(TABLE_LOAD, &mut load("dmt-lv", &small)).map_err(|_| "load to clear")?;
    let mut b = request("dmt-lv");
    run(TABLE_CLEAR, &mut b).map_err(|_| "clear")?;
    run(DEV_SUSPEND, &mut request("dmt-lv")).map_err(|_| "resume with nothing loaded")?;
    if u32_at(&b, 28) != EXISTS | ACTIVE || view.capacity() != 128 {
        return Err("table clear");
    }

    // A table the devices cannot hold fails the switch, which leaves the
    // device suspended on its old table.
    let beyond = [(0, 64, "linear", "/dev/dmt-a 1000")];
    run(TABLE_LOAD, &mut load("dmt-lv", &beyond)).map_err(|_| "load beyond the end")?;
    let failed = run(DEV_SUSPEND, &mut request("dmt-lv"));
    let mut b = request("dmt-lv");
    run(DEV_STATUS, &mut b).map_err(|_| "status")?;
    if failed.is_ok() || u32_at(&b, 28) != EXISTS | ACTIVE | SUSPENDED {
        return Err("a table beyond the end of its device");
    }
    run(DEV_SUSPEND, &mut request("dmt-lv")).map_err(|_| "resume on the old table")?;
    if first_byte(&view, 65) != Some(1) {
        return Err("the old table is not in use again");
    }
    Ok(())
}
fn dm_live_reload() -> TestResult {
    verdict(live_reload())
}
kernel_test_in!("filesystem/device_mapper", dm_live_reload);

/// A table loaded after a resume began, but before it had the control lock, is
/// switched to like any other: with the device suspended for it.
fn load_during_resume() -> Result<(), &'static str> {
    let _disks = Disks::new();
    let mut reader = UeventReader::new();
    let dm = activate("dmt-lv", &[(0, 64, "linear", "/dev/dmt-a 0")])?;
    let map = mapping(dm).ok_or("mapping")?;
    let _ = announced(&mut reader, dm);

    let control = narf_scheduler::block_on_spin(CONTROL.lock());
    let mut b = asking("dmt-lv", 0, 9);
    let mut resuming = core::pin::pin!(dev_suspend(&mut b));
    let mut cx = core::task::Context::from_waker(core::task::Waker::noop());
    if core::future::Future::poll(resuming.as_mut(), &mut cx).is_ready() {
        return Err("the resume did not wait for the lock");
    }
    let request = load("dmt-lv", &[(0, 128, "linear", "/dev/dmt-b 0")]);
    let table = build_table(&map, &request, request.len()).map_err(|_| "table")?;
    map.metadata.lock().inactive = Some(Arc::new(table));
    drop(control);
    narf_scheduler::block_on_spin(resuming).map_err(|_| "resume")?;
    if map.live.sectors() != 128 || map.live.is_suspended() {
        return Err("the loaded table is not in use");
    }
    // Only the end of a suspension announces CHANGE.
    if announced(&mut reader, dm) != [(UeventAction::Change, Some("9".to_string()), true)] {
        return Err("the table was switched without a suspension");
    }
    Ok(())
}
fn dm_load_during_resume() -> TestResult {
    verdict(load_during_resume())
}
kernel_test_in!("filesystem/device_mapper", dm_load_during_resume);

fn rename_and_remove() -> Result<(), &'static str> {
    let _disks = Disks::new();
    let dm = activate("dmt-old", &[(0, 8, "zero", "")])?;
    activate("dmt-taken", &[(0, 8, "zero", "")])?;
    let mut reader = UeventReader::new();
    let _ = reader.drain(256);
    let rename = |to: &str, cookie| {
        let mut b = asking("dmt-old", 0, cookie);
        b[HEADER..HEADER + to.len()].copy_from_slice(to.as_bytes());
        run(DEV_RENAME, &mut b).map(|()| u32_at(&b, 32))
    };
    if !matches!(rename("dmt-taken", 1), Err(FsError::Busy))
        || !matches!(rename("dmt/new", 1), Err(FsError::InvalidData))
        || rename("dmt-new", 9) != Ok(1)
    {
        return Err("rename");
    }
    if registry_name("dmt-new") != Some(dm)
        || announced(&mut reader, dm) != [(UeventAction::Change, Some("9".to_string()), false)]
    {
        return Err("the rename is not visible");
    }

    let mut b = asking("dmt-new", 0, 11);
    run(DEV_REMOVE, &mut b).map_err(|_| "remove")?;
    if u32_at(&b, 28) & UEVENT_GENERATED == 0
        || announced(&mut reader, dm) != [(UeventAction::Remove, Some("11".to_string()), false)]
        || !matches!(
            run(DEV_STATUS, &mut request("dmt-new")),
            Err(FsError::NoDeviceAddress)
        )
    {
        return Err("removal");
    }

    // Held: refused, or put off until the last holder is gone.
    let dm = registry_name("dmt-taken").ok_or("second device")?;
    let holder = narf_block::find_block_device(dm).ok_or("device")?;
    if !matches!(
        run(DEV_REMOVE, &mut request("dmt-taken")),
        Err(FsError::Busy)
    ) {
        return Err("a held device was removed");
    }
    let defer = || run(DEV_REMOVE, &mut asking("dmt-taken", DEFERRED, 0));
    defer().map_err(|_| "deferred removal")?;
    let mut b = request("dmt-taken");
    run(DEV_STATUS, &mut b).map_err(|_| "status")?;
    if u32_at(&b, 28) & DEFERRED == 0 || !control::reap_deferred() {
        return Err("the removal is not pending");
    }
    let mut b = request("dmt-taken");
    let message = b"@cancel_deferred_remove";
    b[HEADER + 8..HEADER + 8 + message.len()].copy_from_slice(message);
    run(TARGET_MSG, &mut b).map_err(|_| "cancel")?;
    if u32_at(&b, 28) & DEFERRED != 0 || control::reap_deferred() {
        return Err("the removal was not cancelled");
    }
    defer().map_err(|_| "deferred removal again")?;
    drop(holder);
    if control::reap_deferred() || registry_name("dmt-taken").is_some() {
        return Err("the last close did not remove the device");
    }
    if announced(&mut reader, dm) != [(UeventAction::Remove, None, false)] {
        return Err("event of a deferred removal");
    }
    Ok(())
}
fn dm_rename_and_remove() -> TestResult {
    verdict(rename_and_remove())
}
kernel_test_in!("filesystem/device_mapper", dm_rename_and_remove);

fn stacking() -> Result<(), &'static str> {
    let _disks = Disks::new();
    activate("dmt-bottom", &[(0, 64, "linear", "/dev/dmt-a 16")])?;
    let top = activate("dmt-top", &[(0, 32, "linear", "/dev/mapper/dmt-bottom 4")])?;
    let view = narf_block::find_block_device(top).ok_or("device")?;
    if first_byte(&view, 1) != Some(21) {
        return Err("a mapping over a mapping");
    }
    drop(view);
    for path in ["/dev/mapper/dmt-bottom 0", "/dev/mapper/dmt-top 0"] {
        if !matches!(
            run(
                TABLE_LOAD,
                &mut load("dmt-bottom", &[(0, 32, "linear", path)])
            ),
            Err(FsError::InvalidData)
        ) {
            return Err("a mapping over itself");
        }
    }
    // Messages go to the target at the sector; linear takes none.
    let mut b = request("dmt-top");
    b[HEADER + 8..HEADER + 13].copy_from_slice(b"hello");
    if !matches!(run(TARGET_MSG, &mut b), Err(FsError::InvalidData)) {
        return Err("linear took a message");
    }
    // One name or uuid or number selects a device.
    let mut b = request("dmt-top");
    text_field(&mut b, 176, 129, "LVM-x");
    if !matches!(run(DEV_STATUS, &mut b), Err(FsError::InvalidData)) {
        return Err("name and uuid together");
    }
    let mut b = request("");
    put64(&mut b, 40, devt(top)?);
    run(DEV_STATUS, &mut b).map_err(|_| "status by number")?;
    if cstr(&b[48..176]) != Ok("dmt-top") {
        return Err("lookup by number");
    }
    // Removing the top frees the bottom.
    let mut b = request("");
    run(REMOVE_ALL, &mut b).map_err(|_| "remove all")?;
    if u32_at(&b, 12) != 0
        || registry_name("dmt-top").is_some()
        || registry_name("dmt-bottom").is_some()
    {
        return Err("remove all left a device");
    }
    Ok(())
}
/// The levels above a mapping count against the limit as those below it do.
fn stack_depth() -> Result<(), &'static str> {
    let _disks = Disks::new();
    let on = |name: &str, below: &str| {
        let path = format!("{below} 0");
        activate(name, &[(0, 8, "linear", &path)])
    };
    on("dmt-0", "/dev/dmt-a")?;
    for i in 1..MAX_STACK {
        on(&format!("dmt-{i}"), &format!("/dev/mapper/dmt-{}", i - 1))?;
    }
    on("dmt-x", "/dev/dmt-b")?;
    on("dmt-y", "/dev/mapper/dmt-x")?;
    let onto = |path: &str| run(TABLE_LOAD, &mut load("dmt-0", &[(0, 8, "linear", path)]));
    let result = if onto("/dev/mapper/dmt-y 0").is_ok() {
        Err("a stack grew too deep from below")
    } else if onto("/dev/mapper/dmt-x 0").is_err() {
        Err("a stack within the limit")
    } else {
        Ok(())
    };
    // From the top, for the disks' own cleanup is for short stacks.
    for i in (0..MAX_STACK).rev() {
        run(DEV_REMOVE, &mut request(&format!("dmt-{i}"))).map_err(|_| "remove")?;
    }
    result
}
fn dm_stack_depth() -> TestResult {
    verdict(stack_depth())
}
kernel_test_in!("filesystem/device_mapper", dm_stack_depth);

fn dm_stacking() -> TestResult {
    verdict(stacking())
}
kernel_test_in!("filesystem/device_mapper", dm_stacking);

/// Suspended, a device holds requests back; resumed, it serves them.
fn suspended_io() -> Result<(), &'static str> {
    const WAITING: u32 = 0;
    const SERVED: u32 = 1;
    const WRONG: u32 = 2;
    static READER: AtomicU32 = AtomicU32::new(WAITING);
    static RESUMED: AtomicU32 = AtomicU32::new(WAITING);
    READER.store(WAITING, Ordering::Release);
    RESUMED.store(WAITING, Ordering::Release);

    let _disks = Disks::new();
    let dm = activate("dmt-lv", &[(0, 64, "linear", "/dev/dmt-a 0")])?;
    let mut b = asking("dmt-lv", SUSPENDED, 0);
    run(DEV_SUSPEND, &mut b).map_err(|_| "suspend")?;
    if u32_at(&b, 28) != EXISTS | ACTIVE | SUSPENDED {
        return Err("status of the suspended device");
    }
    let view = narf_block::find_block_device(dm).ok_or("device")?;
    narf_scheduler::__reset_queues_for_test();
    narf_scheduler::spawn_stackful(async move {
        let right = first_byte(&view, 5) == Some(5);
        READER.store(if right { SERVED } else { WRONG }, Ordering::Release);
    });
    narf_scheduler::spawn(async {
        for _ in 0..32 {
            narf_scheduler::yield_now().await;
        }
        let early = READER.load(Ordering::Acquire) != WAITING;
        let resumed = dev_suspend(&mut request("dmt-lv")).await.is_ok();
        let state = if resumed && !early { SERVED } else { WRONG };
        RESUMED.store(state, Ordering::Release);
    });
    narf_scheduler::run_until_empty();
    match (
        RESUMED.load(Ordering::Acquire),
        READER.load(Ordering::Acquire),
    ) {
        (SERVED, SERVED) => Ok(()),
        (WRONG, _) => Err("I/O ran on a suspended device, or resume failed"),
        (_, WAITING) => Err("the held read never finished"),
        _ => Err("the held read failed"),
    }
}
fn dm_suspended_io() -> TestResult {
    verdict(suspended_io())
}
kernel_test_in!("filesystem/device_mapper", dm_suspended_io);

/// Suspending a device waits for the requests in it. While one of them is
/// held up by a suspended device further down, that device can still be
/// resumed, and an async submitter to it leaves its CPU to others.
fn suspended_stack() -> Result<(), &'static str> {
    const SYNC_READ: u32 = 1;
    const ASYNC_FLUSH: u32 = 2;
    const TOP_SUSPENDED: u32 = 4;
    const EARLY: u32 = 8;
    const FAILED: u32 = 16;
    static DONE: AtomicU32 = AtomicU32::new(0);
    DONE.store(0, Ordering::Release);

    let _disks = Disks::new();
    let bottom = activate("dmt-bottom", &[(0, 64, "linear", "/dev/dmt-a 0")])?;
    let top = activate("dmt-top", &[(0, 64, "linear", "/dev/mapper/dmt-bottom 0")])?;
    run(DEV_SUSPEND, &mut asking("dmt-bottom", SUSPENDED, 0)).map_err(|_| "suspend")?;
    let view = narf_block::find_block_device(top).ok_or("device")?;
    if view.held_back().is_none() {
        return Err("a mapping over a suspended one takes requests");
    }
    // `sync(2)` does not wait for whoever suspended a device.
    crate::sync_all::flush_block_devices();

    fn note(ok: bool, bit: u32) {
        DONE.fetch_or(if ok { bit } else { FAILED }, Ordering::AcqRel);
    }
    narf_scheduler::__reset_queues_for_test();
    let block = narf_block::SyncBlock::new(view.clone());
    narf_scheduler::spawn_stackful(async move {
        note(first_byte(&view, 5) == Some(5), SYNC_READ);
    });
    narf_scheduler::spawn(async move {
        use narf_block::BlockDevice as _;
        note(block.flush_result().await.is_ok(), ASYNC_FLUSH);
    });
    narf_scheduler::spawn(async {
        // Once the read is in the device.
        for _ in 0..8 {
            narf_scheduler::yield_now().await;
        }
        let mut b = asking("dmt-top", SUSPENDED, 0);
        note(dev_suspend(&mut b).await.is_ok(), TOP_SUSPENDED);
    });
    narf_scheduler::spawn(async move {
        for _ in 0..32 {
            narf_scheduler::yield_now().await;
        }
        if DONE.load(Ordering::Acquire) != 0 {
            note(true, EARLY);
        }
        note(dev_suspend(&mut request("dmt-bottom")).await.is_ok(), 0);
        while DONE.load(Ordering::Acquire) & (TOP_SUSPENDED | FAILED) == 0 {
            narf_scheduler::yield_now().await;
        }
        // The flush may have come after the suspension of the top.
        note(dev_suspend(&mut request("dmt-top")).await.is_ok(), 0);
    });
    narf_scheduler::run_until_empty();
    if narf_block::find_block_device(bottom).is_none() {
        return Err("device");
    }
    match DONE.load(Ordering::Acquire) {
        done if done & EARLY != 0 => Err("a suspended device took a request"),
        done if done & FAILED != 0 => Err("a held request or a suspension failed"),
        done if done == SYNC_READ | ASYNC_FLUSH | TOP_SUSPENDED => Ok(()),
        _ => Err("a held request or a suspension never finished"),
    }
}
fn dm_suspended_stack() -> TestResult {
    verdict(suspended_stack())
}
kernel_test_in!("filesystem/device_mapper", dm_suspended_stack);

/// A disk with 4096-byte blocks.
struct Coarse(Ram);
impl BlockDeviceSync for Coarse {
    fn lba_size(&self) -> u32 {
        4096
    }
    fn capacity(&self) -> u64 {
        self.0.capacity() / 8
    }
    fn read(&self, lba: u64, count: u16, out: &mut [u8]) -> Result<(), BlockIoError> {
        self.0.read(lba * 8, count * 8, out)
    }
    fn write(&self, lba: u64, count: u16, data: &[u8]) -> Result<(), BlockIoError> {
        self.0.write(lba * 8, count * 8, data)
    }
}

/// An open device keeps its block size; a table without devices keeps the
/// limits of the one it replaces.
fn block_size_change() -> Result<(), &'static str> {
    let _disks = Disks::new();
    let coarse = Coarse(Ram(IrqSafeSpinLock::new(vec![0u8; 1024 * 512])));
    narf_block::register_block_device("dmt-c", TcbArc::new(coarse));
    let fine = [(0, 64, "linear", "/dev/dmt-a 0")];
    let dm = activate("dmt-lv", &fine)?;
    let view = narf_block::find_block_device(dm).ok_or("device")?;
    let larger = [(0, 64, "linear", "/dev/dmt-c 0")];
    let swap = |targets: &[(u64, u64, &str, &str)]| {
        run(TABLE_LOAD, &mut load("dmt-lv", targets))?;
        run(DEV_SUSPEND, &mut request("dmt-lv"))
    };
    if swap(&larger).is_ok() || view.lba_size() != 512 {
        return Err("the block size changed under a holder");
    }
    // The refused table is gone and the old one resumes.
    run(DEV_SUSPEND, &mut request("dmt-lv")).map_err(|_| "resume")?;
    if first_byte(&view, 5) != Some(5) {
        return Err("the old table is not in use");
    }
    drop(view);
    swap(&larger).map_err(|_| "a new block size with nothing open")?;
    let view = narf_block::find_block_device(dm).ok_or("device")?;
    if view.lba_size() != 4096 || view.capacity() != 8 {
        return Err("block size of the new table");
    }
    // `dmsetup wipe_table`.
    swap(&[(0, 64, "error", "")]).map_err(|_| "wipe an open device")?;
    if view.lba_size() != 4096 || view.read(0, 1, &mut [0u8; 4096]).is_ok() {
        return Err("a wiped device");
    }
    Ok(())
}
fn dm_block_size_change() -> TestResult {
    verdict(block_size_change())
}
kernel_test_in!("filesystem/device_mapper", dm_block_size_change);

/// DM_DEV_WAIT, and the poll that DM_DEV_ARM_POLL re-arms.
fn events() -> Result<(), &'static str> {
    let _disks = Disks::new();
    let _restore = CapabilityRestore(crate::__test_swap_caller_capable_hook(Some(|cap| {
        cap == 21
    })));
    let file = Control.open_instance().ok_or("control does not open")?;
    let ioctl = |cmd: u8, b: Vec<u8>| {
        let ctx = Context(IrqSafeSpinLock::new(b));
        narf_scheduler::block_on_spin(file.ioctl_user(0xc138_fd00 | u32::from(cmd), 0, &ctx))
            .map(|_| core::mem::take(&mut *ctx.0.lock()))
    };
    if file.poll_readiness() != 0 {
        return Err("an event before any");
    }
    activate("dmt-lv", &[(0, 8, "zero", "")])?;
    if file.poll_readiness() != crate::POLL_IN {
        return Err("creation raised no event");
    }
    ioctl(ARM_POLL, request("")).map_err(|_| "arm")?;
    if file.poll_readiness() != 0 {
        return Err("arming did not take the event");
    }
    // A rename is an event of the table.
    let mut b = request("dmt-lv");
    b[HEADER..HEADER + 7].copy_from_slice(b"dmt-new");
    let b = ioctl(DEV_RENAME, b).map_err(|_| "rename")?;
    if u32_at(&b, 32) != 1 || file.poll_readiness() != crate::POLL_IN {
        return Err("the rename raised no event");
    }
    // The caller last saw event 0: the wait is over at once and answers
    // like a status request.
    let b = ioctl(DEV_WAIT, asking("dmt-new", 0, 0)).map_err(|_| "wait")?;
    if u32_at(&b, 32) != 1 || listed(&b) != [(0, 8, "zero".to_string(), String::new())] {
        return Err("reply of the wait");
    }
    if !matches!(ioctl(18, request("dmt-new")), Err(FsError::NotATty)) {
        return Err("an unknown command");
    }
    Ok(())
}
fn dm_events() -> TestResult {
    verdict(events())
}
kernel_test_in!("filesystem/device_mapper", dm_events);
