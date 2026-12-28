// SPDX-License-Identifier: GPL-2.0-or-later
// SPDX-FileCopyrightText: NARF contributors
// Linux kernel credits: see LICENSES.md.

//! Which user namespace a superblock belongs to ([`crate::super_owner`]).

#![cfg(any(test, feature = "kernel-test"))]

use alloc::sync::Arc;
use alloc::vec::Vec;

use narf_kernel_test::{kernel_test_in, TestResult};

use crate::idmap::{IdMap, IdmappedFs};
use crate::{
    bootstrap_mount_authority, clone_filesystem_subtree, super_owner, FsInstance, MemFs,
    MountNamespace, NsOwner,
};
use narf_lib::tcb_arena::TcbArc;

type Outcome = Result<(), &'static str>;

fn report(outcome: Outcome) -> TestResult {
    match outcome {
        Ok(()) => TestResult::Pass,
        Err(why) => TestResult::Fail(why),
    }
}

#[derive(Debug)]
struct UserNs(u64);

impl NsOwner for UserNs {
    fn as_any(&self) -> &dyn core::any::Any {
        self
    }
    fn ns_id(&self) -> u64 {
        self.0
    }
}

fn owner_id(fs: &TcbArc<dyn FsInstance>) -> Option<u64> {
    fs.user_ns().map(|owner| owner.ns_id())
}

fn every_view_has_the_first_owner() -> Outcome {
    // A shutdown that an earlier test left behind also releases owners.
    let _ = crate::__test_flush_deactivations();
    let (first, second) = (Arc::new(UserNs(1)), Arc::new(UserNs(2)));
    let fs: TcbArc<dyn FsInstance> = TcbArc::new(MemFs::new("super-owner"));
    super_owner::record(&fs, None);
    if owner_id(&fs).is_some() {
        return Err("a filesystem of the initial user namespace has another owner");
    }
    super_owner::record(&fs, Some(first.clone()));
    super_owner::record(&fs, Some(second.clone()));
    let bound = clone_filesystem_subtree(&fs, "").map_err(|_| "binding a memfs failed")?;
    let mapped = IdmappedFs::mapped(&bound, IdMap::new(Vec::new(), Vec::new()));
    for view in [&fs, &bound, &mapped] {
        if owner_id(view) != Some(1) {
            return Err("a view of a superblock does not have the owner it was made with");
        }
    }
    if Arc::strong_count(&second) != 1 {
        return Err("a namespace that owns nothing is kept");
    }
    drop((fs, bound));
    super_owner::release_unused();
    if owner_id(&mapped) != Some(1) {
        return Err("a superblock lost its owner while a mount shows it");
    }
    drop(mapped);
    super_owner::release_unused();
    if Arc::strong_count(&first) != 1 {
        return Err("the owner of a filesystem that is gone is kept");
    }
    Ok(())
}

fn smoke_super_owner_every_view_has_the_first_owner() -> TestResult {
    report(every_view_has_the_first_owner())
}
kernel_test_in!(
    "filesystem/super_owner",
    smoke_super_owner_every_view_has_the_first_owner
);

fn mounted_filesystem_keeps_the_host_as_owner() -> Outcome {
    let fs: TcbArc<dyn FsInstance> = TcbArc::new(MemFs::new("super-owner-host"));
    let ns = MountNamespace::from_mounts(&[], None, None);
    ns.mount_arc_on_top(&bootstrap_mount_authority(), "/", fs.clone(), 0, None)
        .map(|_| ())
        .map_err(|_| "mounting an in-memory filesystem failed")?;
    super_owner::record(&fs, Some(Arc::new(UserNs(3))));
    if owner_id(&fs).is_some() {
        return Err("a mounted filesystem of the host's was given to another owner");
    }
    Ok(())
}

fn smoke_super_owner_mounted_filesystem_keeps_the_host() -> TestResult {
    report(mounted_filesystem_keeps_the_host_as_owner())
}
kernel_test_in!(
    "filesystem/super_owner",
    smoke_super_owner_mounted_filesystem_keeps_the_host
);
