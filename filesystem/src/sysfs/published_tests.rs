// SPDX-License-Identifier: GPL-2.0-or-later
// SPDX-FileCopyrightText: NARF contributors
// Linux kernel credits: see LICENSES.md.

//! What a driver publishes from its own protection domain: the kobject,
//! the callback's box and the text that a reader gets are shared memory,
//! and the callback runs and is dropped in the driver's domain.

use alloc::boxed::Box;
use alloc::string::String;
use alloc::sync::Arc;
use alloc::vec::Vec;
use core::sync::atomic::{AtomicU32, AtomicU8, Ordering};

use narf_kernel_test::{kernel_test_in, TestResult};
use narf_lib::id::DomainId;
use narf_memory::is_shared;
use narf_scheduler::device_lock::{give_way, DeviceGate};
use narf_scheduler::domain_scope::BuiltinDomainScope;

use super::bin_ops::{self, BinOps};
use super::*;
use crate::debugfs::{DebugDir, DebugFile};

const PUBLISHER: DomainId = DomainId::DRIVER_2;
/// No domain has this number.
const NEVER: u8 = 0xff;

fn here() -> u8 {
    narf_arch::current_domain_byte()
}

/// Notes the domain that it is dropped in.
struct DropNote(Arc<AtomicU8>);

impl Drop for DropNote {
    fn drop(&mut self) {
        self.0.store(here(), Ordering::Relaxed);
    }
}

fn note() -> Arc<AtomicU8> {
    Arc::new(AtomicU8::new(NEVER))
}

fn seen(note: &AtomicU8) -> bool {
    note.swap(NEVER, Ordering::Relaxed) == PUBLISHER.raw()
}

fn seen_nothing(note: &AtomicU8) -> bool {
    note.load(Ordering::Relaxed) == NEVER
}

fn smoke_attribute_runs_where_it_was_published() -> TestResult {
    let before = here();
    let (ran, stored, dropped) = (note(), note(), note());
    let root = Kobject::new_root("published-smoke");
    let kobj = {
        let _driver = BuiltinDomainScope::enter(PUBLISHER);
        let kobj = Kobject::new_child(root.clone(), "dev");
        let text = String::from("the driver's own memory\n");
        let kept = DropNote(dropped.clone());
        let (ran, stored) = (ran.clone(), stored.clone());
        kobject_add_writable_attr(
            &kobj,
            "value",
            move || {
                let _ = &kept;
                ran.store(here(), Ordering::Relaxed);
                text.clone()
            },
            move |data: &[u8]| {
                stored.store(here(), Ordering::Relaxed);
                if data == b"1" {
                    Ok(())
                } else {
                    Err(FsError::InvalidData)
                }
            },
        );
        kobj
    };
    if !is_shared(&*kobj) {
        return TestResult::Fail("a kobject is its publisher's memory");
    }
    let show = kobj.attrs.lock().get("value").cloned();
    let store = kobj.store_attrs.lock().get("value").cloned();
    if !show.is_some_and(|show| is_shared(&*show)) || !store.is_some_and(|store| is_shared(&*store))
    {
        return TestResult::Fail("a callback's box is its publisher's memory");
    }
    let Some(text) = kobj.attr_show("value") else {
        return TestResult::Fail("the attribute has no text");
    };
    if text != "the driver's own memory\n" || !is_shared(text.as_str()) {
        return TestResult::Fail("the reader's text is the publisher's memory, or another text");
    }
    if !seen(&ran) {
        return TestResult::Fail("show ran outside its publisher's domain");
    }
    if kobj.attr_store("value", b"1") != Some(Ok(()))
        || !seen(&stored)
        || kobj.attr_store("value", b"2") != Some(Err(FsError::InvalidData))
    {
        return TestResult::Fail("store ran outside its publisher's domain, or answered wrongly");
    }
    if dropped.load(Ordering::Relaxed) != NEVER {
        return TestResult::Fail("the callback was dropped while its attribute exists");
    }
    // The two hold each other until the child is removed.
    root.remove_child("dev");
    if kobj.attr_show_result("value") != Err(FsError::NoDevice) || !seen_nothing(&ran) {
        return TestResult::Fail("a file of a removed directory was read");
    }
    kobject_remove_attr(&kobj, "value");
    if !seen(&dropped) {
        return TestResult::Fail("what a callback captured was dropped outside its domain");
    }
    if here() != before {
        return TestResult::Fail("the reader's domain was not restored");
    }
    TestResult::Pass
}
kernel_test_in!(
    "filesystem/sysfs/published",
    smoke_attribute_runs_where_it_was_published
);

fn smoke_binary_attribute_runs_where_it_was_published() -> TestResult {
    let (ran, wrote) = (note(), note());
    let kobj = {
        let _driver = BuiltinDomainScope::enter(PUBLISHER);
        let kobj = Kobject::new_root("published-bin-smoke");
        let (plain, positioned, wrote) = (ran.clone(), ran.clone(), wrote.clone());
        let blob: Vec<u8> = b"blob".to_vec();
        let copy = blob.clone();
        kobject_add_bin_attr(
            &kobj,
            "plain",
            Arc::new(move |at: usize, buf: &mut [u8]| {
                plain.store(here(), Ordering::Relaxed);
                crate::debugfs::copy_at(&blob, at as u64, buf)
            }),
        );
        kobject_add_bin_attr(&kobj, "positioned", Arc::new(|_: usize, _: &mut [u8]| 0));
        bin_ops::set(
            &kobj,
            "positioned",
            BinOps {
                read: Some(Arc::new(move |at: u64, buf: &mut [u8]| {
                    positioned.store(here(), Ordering::Relaxed);
                    Ok(crate::debugfs::copy_at(&copy, at, buf))
                })),
                write: Some(Arc::new(move |_: u64, data: &[u8]| {
                    wrote.store(here(), Ordering::Relaxed);
                    Ok(data.len())
                })),
                mmap: None,
            },
        );
        kobj
    };
    let mut buf = [0u8; 8];
    if kobj.bin_attr_read("plain", 1, &mut buf) != Some(3) || &buf[..3] != b"lob" || !seen(&ran) {
        return TestResult::Fail("a binary read ran outside its publisher's domain");
    }
    if bin_ops::read(&kobj, "positioned", 0, &mut buf) != Some(Ok(4)) || !seen(&ran) {
        return TestResult::Fail("a positioned read ran outside its publisher's domain");
    }
    let written = bin_ops::write(&kobj, "positioned", 0, b"xy");
    bin_ops::clear_all(&kobj);
    if written != Some(Ok(2)) || !seen(&wrote) {
        return TestResult::Fail("a positioned write ran outside its publisher's domain");
    }
    TestResult::Pass
}
kernel_test_in!(
    "filesystem/sysfs/published",
    smoke_binary_attribute_runs_where_it_was_published
);

fn smoke_debugfs_file_runs_where_it_was_published() -> TestResult {
    const DIR: &str = "published-smoke";
    let (ran, waited, dropped) = (note(), note(), note());
    let Some(dir) = DebugDir::root().dir(DIR) else {
        return TestResult::Fail("no debugfs directory");
    };
    let made = {
        let _driver = BuiltinDomainScope::enter(PUBLISHER);
        let kept = DropNote(dropped.clone());
        let (ran, waited) = (ran.clone(), waited.clone());
        let now = DebugFile::show(0o400, move |out: &mut String| {
            let _ = &kept;
            ran.store(here(), Ordering::Relaxed);
            out.push_str("now\n");
            Ok(())
        });
        let later = DebugFile::show_async(0o400, move || {
            let waited = waited.clone();
            Box::pin(async move {
                waited.store(here(), Ordering::Relaxed);
                Ok(String::from("later\n"))
            })
        });
        dir.create_file("now", now).is_ok() && dir.create_file("later", later).is_ok()
    };
    let read = |name: &str| -> Option<Vec<u8>> {
        let file = dir.dir_ops().lookup(name)?;
        let mut buf = [0u8; 16];
        let n = crate::wait_sync(file.read(0, &mut buf)).ok()?;
        Some(buf[..n].to_vec())
    };
    let (now, later) = (read("now"), read("later"));
    DebugDir::root().remove(DIR);
    drop(dir);
    if !made || now.as_deref() != Some(&b"now\n"[..]) || later.as_deref() != Some(&b"later\n"[..]) {
        return TestResult::Fail("a debugfs file has another text");
    }
    if !seen(&ran) || !seen(&waited) {
        return TestResult::Fail("a debugfs callback ran outside its publisher's domain");
    }
    if !seen(&dropped) {
        return TestResult::Fail("a debugfs callback was dropped outside its domain");
    }
    TestResult::Pass
}
kernel_test_in!(
    "filesystem/sysfs/published",
    smoke_debugfs_file_runs_where_it_was_published
);

/// A callback that a reader is in while its file is removed.
struct SlowRead {
    /// 1 once the reader is in, 2 once somebody is about to remove the file, 3
    /// once the reader has left.
    step: AtomicU32,
    dropped: AtomicU32,
}

/// Counts its drop.
struct Captured(&'static SlowRead);

impl Drop for Captured {
    fn drop(&mut self) {
        self.0.dropped.fetch_add(1, Ordering::Release);
    }
}

impl SlowRead {
    const fn new() -> Self {
        Self {
            step: AtomicU32::new(0),
            dropped: AtomicU32::new(0),
        }
    }

    fn reset(&self) {
        self.step.store(0, Ordering::Release);
        self.dropped.store(0, Ordering::Release);
    }

    fn step(&self) -> u32 {
        self.step.load(Ordering::Acquire)
    }

    /// The callback's text, which takes until a while after the removal began.
    fn text(&self) -> String {
        self.step.store(1, Ordering::Release);
        let deadline = narf_time::Deadline::after_ms(2_000);
        while self.step() == 1 && !deadline.expired() {
            give_way();
        }
        for _ in 0..3 {
            give_way();
        }
        self.step.store(3, Ordering::Release);
        String::from("slow\n")
    }

    /// Run `read` in one task, and `remove` in another once `read` is in the
    /// callback. The step that the reader is at when `remove` is done.
    /// Interrupts are on meanwhile, as they are for kernel tasks: the harness
    /// masks them, and with them masked nobody waits for another task.
    fn removed_by(
        &'static self,
        read: impl FnOnce() + Send + 'static,
        remove: impl FnOnce() + Send + 'static,
    ) -> u32 {
        static SEEN: AtomicU32 = AtomicU32::new(0);
        SEEN.store(0, Ordering::Release);
        narf_scheduler::__reset_queues_for_test();
        narf_scheduler::spawn_stackful(async move { read() });
        narf_scheduler::spawn(async move {
            while self.step() == 0 {
                narf_scheduler::yield_now().await;
            }
            self.step.store(2, Ordering::Release);
            remove();
            SEEN.store(self.step(), Ordering::Release);
        });
        let were_on = narf_arch::interrupts_enabled();
        // SAFETY: the test has no lock here and nothing half done.
        unsafe { narf_arch::enable_interrupts() };
        narf_scheduler::run_until_empty();
        if !were_on {
            // SAFETY: back to what the harness had.
            unsafe { narf_arch::disable_interrupts() };
        }
        SEEN.load(Ordering::Acquire)
    }
}

/// `kernfs_drain`: the removal of a file, of a directory above it, or of a debugfs
/// file is over when no reader is in its callback any more. The reader went on
/// with a device that was gone.
fn smoke_removal_waits_for_the_reader() -> TestResult {
    static READ: SlowRead = SlowRead::new();
    let root = Kobject::new_root("drain-smoke");
    for whole_directory in [false, true] {
        READ.reset();
        let dev = Kobject::new_child(root.clone(), "dev");
        let child = Kobject::new_child(dev.clone(), "child");
        let captured = Captured(&READ);
        kobject_add_attr(&child, "slow", move || {
            let _ = &captured;
            READ.text()
        });
        let (reader, file, parent) = (child.clone(), child.clone(), root.clone());
        let step = READ.removed_by(
            move || drop(reader.attr_show("slow")),
            move || {
                if whole_directory {
                    parent.remove_child("dev");
                } else {
                    kobject_remove_attr(&file, "slow");
                }
            },
        );
        root.remove_child("dev");
        if step != 3 {
            return TestResult::Fail("a file was removed with a reader in its callback");
        }
        let after = if whole_directory {
            FsError::NoDevice
        } else {
            FsError::NotFound
        };
        if child.attr_show_result("slow") != Err(after) {
            return TestResult::Fail("a removed file was read");
        }
        // They hold each other as well.
        dev.remove_child("child");
        drop((dev, child));
        if READ.dropped.load(Ordering::Acquire) != 1 {
            return TestResult::Fail("a removed callback was not dropped");
        }
    }
    const DIR: &str = "drain-smoke";
    READ.reset();
    let Some(dir) = DebugDir::root().dir(DIR) else {
        return TestResult::Fail("no debugfs directory");
    };
    let slow = DebugFile::show(0o400, |out: &mut String| {
        out.push_str(&READ.text());
        Ok(())
    });
    let file = dir.create_file("slow", slow).ok();
    let Some(file) = file.and_then(|()| dir.dir_ops().lookup("slow")) else {
        return TestResult::Fail("no debugfs file");
    };
    let reader = file.clone();
    let step = READ.removed_by(
        move || {
            let mut buf = [0u8; 8];
            let _ = crate::wait_sync(reader.read(0, &mut buf));
        },
        || DebugDir::root().remove(DIR),
    );
    if step != 3 {
        return TestResult::Fail("a debugfs file was removed with a reader in its callback");
    }
    if crate::wait_sync(file.read(0, &mut [0u8; 8])).is_ok() {
        return TestResult::Fail("a removed debugfs file was read");
    }
    TestResult::Pass
}
kernel_test_in!(
    "filesystem/sysfs/published",
    smoke_removal_waits_for_the_reader
);

/// A store that removes its own device, as that of `remove` of a PCI function
/// does, does not wait for itself (`sysfs_remove_file_self`).
fn smoke_store_removes_its_own_directory() -> TestResult {
    let root = Kobject::new_root("suicide-smoke");
    let dev = Kobject::new_child(root.clone(), "dev");
    let parent = root.clone();
    kobject_add_writable_attr(&dev, "remove", String::new, move |_| {
        parent.remove_child("dev");
        Ok(())
    });
    if dev.attr_store("remove", b"1") != Some(Ok(())) {
        return TestResult::Fail("the store failed");
    }
    if root.get_child("dev").is_some() {
        return TestResult::Fail("the device is still there");
    }
    if dev.attr_store("remove", b"1") != Some(Err(FsError::NoDevice)) {
        return TestResult::Fail("the store of a removed device ran");
    }
    TestResult::Pass
}
kernel_test_in!(
    "filesystem/sysfs/published",
    smoke_store_removes_its_own_directory
);

/// Under a lock that the callback may want nobody waits: what the callback
/// captured lives until the reader has left. Who let the lock go waits then.
fn smoke_removal_under_a_lock_does_not_wait() -> TestResult {
    static READ: SlowRead = SlowRead::new();
    static LOCK: DeviceGate = DeviceGate::new(());
    /// 1 once the file is removed, with the lock held.
    static REMOVED: AtomicU32 = AtomicU32::new(0);
    static DROPPED: AtomicU32 = AtomicU32::new(0);
    /// How far the reader came in the callback: 1 it gives way, 2 it saw that the file is
    /// removed, 3 it had the lock, 4 it waited too long.
    static CAME_TO: AtomicU32 = AtomicU32::new(0);
    /// How often it gave way, and the CPU that it was on then.
    static GAVE_WAY: AtomicU32 = AtomicU32::new(0);
    static READER_ON: AtomicU32 = AtomicU32::new(u32::MAX);
    static REMOVER_ON: AtomicU32 = AtomicU32::new(u32::MAX);
    fn cpu() -> u32 {
        narf_lib::percpu::current_cpu() as u32
    }
    READ.reset();
    REMOVED.store(0, Ordering::Release);
    CAME_TO.store(0, Ordering::Release);
    GAVE_WAY.store(0, Ordering::Release);
    DROPPED.store(u32::MAX, Ordering::Release);
    let root = Kobject::new_root("drain-lock-smoke");
    let dev = Kobject::new_child(root.clone(), "dev");
    let captured = Captured(&READ);
    kobject_add_attr(&dev, "slow", move || {
        let _ = &captured;
        CAME_TO.store(1, Ordering::Release);
        READ.step.store(1, Ordering::Release);
        let deadline = narf_time::Deadline::after_ms(2_000);
        while REMOVED.load(Ordering::Acquire) == 0 {
            if deadline.expired() {
                CAME_TO.store(4, Ordering::Release);
                return String::new();
            }
            READER_ON.store(cpu(), Ordering::Release);
            GAVE_WAY.fetch_add(1, Ordering::Release);
            give_way();
        }
        CAME_TO.store(2, Ordering::Release);
        drop(LOCK.lock());
        CAME_TO.store(3, Ordering::Release);
        DROPPED.store(READ.dropped.load(Ordering::Acquire), Ordering::Release);
        READ.step.store(3, Ordering::Release);
        String::new()
    });
    let step = READ.removed_by(
        move || drop(dev.attr_show("slow")),
        move || {
            let settle = SettleRemovals::after_unlock();
            let guard = LOCK.lock();
            root.remove_child("dev");
            REMOVED.store(1, Ordering::Release);
            drop(guard);
            REMOVER_ON.store(cpu(), Ordering::Release);
            drop(settle);
        },
    );
    if step != 3 {
        let [came_to, gave_way, reader_on, remover_on] =
            [&CAME_TO, &GAVE_WAY, &READER_ON, &REMOVER_ON]
                .map(|value| value.load(Ordering::Acquire));
        return TestResult::Fail(
            alloc::format!(
                "the reader was waited for under the lock, or not after it: at step {step}, it \
                 came to {came_to} in the callback and gave way {gave_way} times, last on CPU \
                 {reader_on}, and the wait after the lock was on CPU {remover_on}"
            )
            .leak(),
        );
    }
    if DROPPED.load(Ordering::Acquire) != 0 {
        return TestResult::Fail("what the callback captured was dropped under it");
    }
    if READ.dropped.load(Ordering::Acquire) != 1 {
        return TestResult::Fail("what the callback captured was not dropped");
    }
    TestResult::Pass
}
kernel_test_in!(
    "filesystem/sysfs/published",
    smoke_removal_under_a_lock_does_not_wait
);

/// A driver may ask for the PCI devices to be published, and for the names of
/// all PCI drivers. The table of their matches is over the 32 KiB that a
/// domain can be given while a lock is held, so it is not copied under one.
fn smoke_a_driver_lists_and_publishes_the_pci_bus() -> TestResult {
    static TABLE: IrqSafeSpinLock<TcbVec<[u64; 4]>> = IrqSafeSpinLock::new(TcbVec::new());
    const ENTRIES: u64 = 1500;
    for n in 0..ENTRIES {
        narf_lib::sync::tcb_vec_reserve_outside_lock(&TABLE, 1);
        TABLE.lock().push([n; 4]);
    }
    let names = narf_bus::pci_driver_core::driver_names();
    let devices = narf_bus::snapshot().len();
    let (table, seen_names, seen_devices) = {
        let _driver = BuiltinDomainScope::enter(PUBLISHER);
        populate_pci_devices();
        if here() != PUBLISHER.raw() {
            return TestResult::Fail("publishing the PCI devices left the driver's domain");
        }
        let table = narf_lib::sync::tcb_vec_snapshot_pre_reserved(&TABLE);
        let in_order = table
            .iter()
            .zip(0..ENTRIES)
            .all(|(entry, n)| *entry == [n; 4]);
        (
            in_order && table.len() as u64 == ENTRIES,
            narf_bus::pci_driver_core::driver_names() == names,
            narf_bus::snapshot().len(),
        )
    };
    let filled = core::mem::take(&mut *TABLE.lock());
    drop(filled);
    if !table {
        return TestResult::Fail("the copy of a long table is not the table");
    }
    if !seen_names || seen_devices != devices {
        return TestResult::Fail("a driver sees another PCI bus than the kernel");
    }
    TestResult::Pass
}
kernel_test_in!(
    "filesystem/sysfs/published",
    smoke_a_driver_lists_and_publishes_the_pci_bus
);

/// The domain that the cache of the next test was asked in.
static RECLAIMED_IN: AtomicU8 = AtomicU8::new(NEVER);

/// Memory that is plugged in is announced from the domain of the driver that brings it.
/// The files of its node are the kernel's, so a write to `nodeN/reclaim` does not go
/// through all caches with the driver's rights and in its memory.
fn smoke_files_of_a_node_are_the_kernels() -> TestResult {
    use narf_memory::reclaim::{self, Holds, ReclaimCtx, Shrinker};

    const CACHE: &str = "published-node-smoke";
    fn count(_ctx: &ReclaimCtx) -> usize {
        1 << 16
    }
    fn scan(_ctx: &ReclaimCtx, pages: usize) -> usize {
        RECLAIMED_IN.store(here(), Ordering::Relaxed);
        pages
    }

    let before = here();
    let Some(block) = narf_memory::memory_blocks()
        .into_iter()
        .find(|block| block.online)
    else {
        return TestResult::Skip("there are no memory blocks");
    };
    {
        let _driver = BuiltinDomainScope::enter(DomainId::MEMORY_MGR);
        refresh_memory_blocks();
        if here() != DomainId::MEMORY_MGR.raw() {
            return TestResult::Fail("announcing memory left the driver's domain");
        }
    }
    let name = alloc::format!("node{}", block.node);
    let node = ["devices", "system", "node", name.as_str()]
        .into_iter()
        .fold(get_root(), |dir, name| get_or_create_child(&dir, name));
    if !reclaim::__register_shrinker_first_for_test(Shrinker {
        name: CACHE,
        holds: Holds::Heap,
        count,
        scan,
    }) {
        return TestResult::Fail("test shrinker registry was full");
    }
    RECLAIMED_IN.store(NEVER, Ordering::Relaxed);
    let written = node.attr_store("reclaim", b"8K swappiness=0\n");
    reclaim::__unregister_shrinker_for_test(CACHE);
    if written != Some(Ok(())) {
        return TestResult::Fail("a write to nodeN/reclaim failed");
    }
    if RECLAIMED_IN.load(Ordering::Relaxed) != before {
        return TestResult::Fail("nodeN/reclaim ran in the domain of a driver");
    }
    TestResult::Pass
}
kernel_test_in!(
    "filesystem/sysfs/published",
    smoke_files_of_a_node_are_the_kernels
);

/// Whoever still has a directory of a removed tree in hand finds its files
/// closed, however far down it is.
fn smoke_a_removed_tree_is_closed_down_to_its_leaves() -> TestResult {
    let root = Kobject::new_root("closed-tree-smoke");
    let mut dirs = Vec::new();
    // Two branches of thirteen levels below the directory that goes.
    let top = Kobject::new_child(root.clone(), "top");
    for branch in ["left", "right"] {
        let mut dir = Kobject::new_child(top.clone(), branch);
        dirs.push(dir.clone());
        for _ in 0..12 {
            dir = Kobject::new_child(dir, "below");
            dirs.push(dir.clone());
        }
    }
    let beside = Kobject::new_child(root.clone(), "beside");
    let open = |dir: &TcbArc<Kobject>| dir.active("file", || ()).is_some();
    let before = dirs.iter().all(open);
    root.remove_child("top");
    let after = dirs.iter().any(open);
    let spared = open(&beside);
    root.remove_child("beside");
    // A directory and its parent hold each other.
    for dir in &dirs {
        dir.remove_child("below");
    }
    top.remove_child("left");
    top.remove_child("right");
    if !before {
        return TestResult::Fail("a file was closed before its tree was removed");
    }
    if after {
        return TestResult::Fail("a file of a removed tree still runs its callback");
    }
    if !spared {
        return TestResult::Fail("the removal closed a directory beside the tree");
    }
    TestResult::Pass
}
kernel_test_in!(
    "filesystem/sysfs/published",
    smoke_a_removed_tree_is_closed_down_to_its_leaves
);
