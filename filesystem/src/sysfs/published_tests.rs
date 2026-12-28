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
use core::sync::atomic::{AtomicU8, Ordering};

use narf_kernel_test::{kernel_test_in, TestResult};
use narf_lib::id::DomainId;
use narf_memory::is_shared;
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
    // The two hold each other until the child is removed.
    root.remove_child("dev");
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
