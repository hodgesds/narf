// SPDX-License-Identifier: GPL-2.0-or-later
// SPDX-FileCopyrightText: NARF contributors
// Linux kernel credits: see LICENSES.md.

//! How `/dev/vhost-*` copies `struct vhost_memory` from the caller.

use alloc::vec::Vec;
use core::future::Future;
use core::pin::pin;
use core::sync::atomic::{AtomicBool, Ordering};
use core::task::{Context, Poll, Waker};

use narf_kernel_test::{kernel_test_in, TestResult};
use narf_lib::sync::IrqSafeSpinLock;

use crate::devfs_misc::{
    publish_vhost_parameters, read_vhost_mem_table, swap_vhost_hooks, vhost_max_mem_regions,
    DevVhost, VhostHooks,
};
use crate::sysfs::{
    __forget_builtin_module_for_test, find_module_kobject, is_builtin_module,
    remove_module_kobject, SysKobjDir,
};
use crate::{DirOps, FileOps, FsError, IoctlContext};

/// User memory at address 0 whose `nregions` becomes `then` after the first
/// read, as another thread can make it.
struct UserTable {
    bytes: IrqSafeSpinLock<Vec<u8>>,
    then: u32,
}

impl UserTable {
    fn new(nregions: u32, padding: u32, len: usize, then: u32) -> Self {
        let mut bytes = alloc::vec![0x5au8; len];
        bytes[..4].copy_from_slice(&nregions.to_ne_bytes());
        bytes[4..8].copy_from_slice(&padding.to_ne_bytes());
        Self {
            bytes: IrqSafeSpinLock::new(bytes),
            then,
        }
    }
}

impl IoctlContext for UserTable {
    fn read(&self, address: u64, destination: &mut [u8]) -> Result<(), FsError> {
        narf_lib::context::might_fault();
        let mut bytes = self.bytes.lock();
        let start = address as usize;
        let source = bytes
            .get(start..start + destination.len())
            .ok_or(FsError::BadAddress)?;
        destination.copy_from_slice(source);
        bytes[..4].copy_from_slice(&self.then.to_ne_bytes());
        Ok(())
    }
    fn write(&self, _address: u64, _source: &[u8]) -> Result<(), FsError> {
        narf_lib::context::might_fault();
        Err(FsError::BadAddress)
    }
    fn nonblocking(&self) -> bool {
        false
    }
}

/// The count that was checked is the count the table is used with, and the
/// refusals are Linux's (`vhost_set_memory`).
fn smoke_vhost_mem_table_count_is_read_once() -> TestResult {
    let user = UserTable::new(2, 0, 8 + 2 * 32, u32::MAX);
    match read_vhost_mem_table(0, &user) {
        Ok(table) => {
            if table.len() != 8 + 2 * 32 || table[..4] != 2u32.to_ne_bytes() {
                return TestResult::Fail("the table's count is not the one that was checked");
            }
            if table[8..].iter().any(|b| *b != 0x5a) {
                return TestResult::Fail("the regions were not copied");
            }
        }
        Err(_) => return TestResult::Fail("a good table was refused"),
    }
    let max = vhost_max_mem_regions() as u32;
    for (user, want) in [
        (
            UserTable::new(max + 1, 0, 8, 1),
            FsError::ArgumentListTooLong,
        ),
        (
            UserTable::new(1, 1, 8 + 32, 1),
            FsError::OperationNotSupported,
        ),
        // Shorter than it says.
        (UserTable::new(3, 0, 8 + 32, 3), FsError::BadAddress),
    ] {
        if read_vhost_mem_table(0, &user) != Err(want) {
            return TestResult::Fail("a bad table did not get Linux's errno");
        }
    }
    TestResult::Pass
}
kernel_test_in!("filesystem/devfs", smoke_vhost_mem_table_count_is_read_once);

/// `/sys/module/vhost/parameters/max_mem_regions` has the limit that is
/// used, for a VMM to go by, and nobody can write it.
fn smoke_vhost_memory_region_limit_is_published() -> TestResult {
    let published = is_builtin_module("vhost");
    publish_vhost_parameters();
    let parameters = find_module_kobject("vhost").and_then(|module| module.get_child("parameters"));
    let limit = vhost_max_mem_regions();
    let file = parameters
        .clone()
        .and_then(|kobj| SysKobjDir { kobj }.lookup("max_mem_regions"));
    let mut cx = Context::from_waker(Waker::noop());
    let written = file
        .as_ref()
        .map(|file| pin!(file.write(0, b"1\n")).poll(&mut cx));
    let shown = parameters.and_then(|parameters| parameters.attr_show("max_mem_regions"));
    if !published {
        __forget_builtin_module_for_test("vhost");
        remove_module_kobject("vhost");
    }
    if written != Some(Poll::Ready(Err(FsError::PermissionDenied)))
        || vhost_max_mem_regions() != limit
    {
        return TestResult::Fail("max_mem_regions was written at run time");
    }
    if shown != Some(alloc::format!("{limit}\n")) {
        return TestResult::Fail("max_mem_regions is not the limit that is used");
    }
    TestResult::Pass
}
kernel_test_in!(
    "filesystem/devfs",
    smoke_vhost_memory_region_limit_is_published
);

/// Whether the device behind the test's hooks has an owner.
static OWNED: AtomicBool = AtomicBool::new(false);

/// A device without an owner answers before the caller's table is read.
fn smoke_vhost_owner_comes_before_the_table() -> TestResult {
    const SET_OWNER: u32 = 0xaf01;
    const SET_MEM_TABLE: u32 = 0x4008_af03;
    let before = swap_vhost_hooks(Some(VhostHooks {
        open: |_| 1,
        close: |_| {},
        owned: |_| OWNED.load(Ordering::Relaxed),
        ioctl: |_, cmd, _, _| {
            OWNED.fetch_or(cmd == SET_OWNER, Ordering::Relaxed);
            Ok(0)
        },
    }));
    // Nothing of it is readable: EFAULT if it is read.
    let nothing = UserTable {
        bytes: IrqSafeSpinLock::new(Vec::new()),
        then: 0,
    };
    let device = DevVhost::new(0);
    let ioctl = |cmd| {
        let mut cx = Context::from_waker(Waker::noop());
        match pin!(device.ioctl_user(cmd, 0, &nothing)).poll(&mut cx) {
            Poll::Ready(result) => result,
            Poll::Pending => Err(FsError::WouldBlock),
        }
    };
    let answers = [SET_MEM_TABLE, SET_OWNER, SET_MEM_TABLE].map(ioctl);
    drop(device);
    OWNED.store(false, Ordering::Relaxed);
    swap_vhost_hooks(before);
    if answers
        != [
            Err(FsError::OperationNotPermitted),
            Ok(0),
            Err(FsError::BadAddress),
        ]
    {
        return TestResult::Fail("the owner was not asked for before the table was read");
    }
    TestResult::Pass
}
kernel_test_in!("filesystem/devfs", smoke_vhost_owner_comes_before_the_table);
