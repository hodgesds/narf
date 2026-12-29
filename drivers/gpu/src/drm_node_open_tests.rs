// SPDX-License-Identifier: GPL-2.0-or-later
// SPDX-FileCopyrightText: NARF contributors
// Linux kernel credits: see LICENSES.md.

//! What a path walk to a DRM node leaves alone and what an open of it does:
//! `drm_open`, `drm_master_open` and `drm_master_check_perm`
//! (`drivers/gpu/drm/drm_file.c`, `drm_auth.c`).

use alloc::sync::Arc;
use narf_lib::tcb_arena::TcbArc;

use narf_filesystem::{DirOps, FileOps, FsError, IoctlContext};
use narf_kernel_test::{kernel_test_in, TestResult};

use super::{open_node, DriDir};

/// `DRM_IO(0x1e)` and `DRM_IO(0x1f)`.
const SET_MASTER: u32 = 0x641e;
const DROP_MASTER: u32 = 0x641f;

/// A caller that does or does not hold CAP_SYS_ADMIN.
struct Caller {
    sys_admin: bool,
}

impl IoctlContext for Caller {
    fn read(&self, _address: u64, _destination: &mut [u8]) -> Result<(), FsError> {
        narf_lib::context::might_fault();
        Err(FsError::BadAddress)
    }
    fn write(&self, _address: u64, _source: &[u8]) -> Result<(), FsError> {
        narf_lib::context::might_fault();
        Err(FsError::BadAddress)
    }
    fn nonblocking(&self) -> bool {
        false
    }
    fn capable(&self, cap: u32) -> bool {
        cap == crate::drm_file::CAP_SYS_ADMIN && self.sys_admin
    }
}

const USER: Caller = Caller { sys_admin: false };
const ADMIN: Caller = Caller { sys_admin: true };

/// An ioctl on a file by a caller, the answer it gets and what it shows.
type Step<'a> = (
    &'a TcbArc<dyn FileOps>,
    u32,
    &'a Caller,
    Result<u64, FsError>,
    &'static str,
);

fn register_card() -> u32 {
    let card = crate::drm::card::Card::new("narf-test", "NARF test GPU driver", (0, 1, 0));
    crate::drm_registry::register_drm_card_with_state(
        Arc::new(super::BochsCard::new(alloc::format!(
            "card{}",
            crate::drm_registry::count()
        ))),
        card,
    )
}

fn master(index: u32) -> Option<u64> {
    crate::drm_registry::mode_state(index).and_then(|state| state.lock().current_master())
}

fn call(file: &TcbArc<dyn FileOps>, cmd: u32, caller: &Caller) -> Result<u64, FsError> {
    narf_scheduler::block_on_spin(file.ioctl_user(cmd, 0, caller))
}

/// Finding the primary or render node, describing it and keeping it, as
/// `stat` and an `O_PATH` descriptor do, makes no DRM file and no master.
/// Opening it does, unless the open is exclusive, and closing that gives the
/// master up again while the node is still held.
fn drm_node_lookup_is_not_an_open() -> TestResult {
    let index = register_card();
    let card = DriDir.lookup(&alloc::format!("card{index}"));
    let render = DriDir.lookup(&alloc::format!("renderD{}", index + 128));
    let (Some(card), Some(render)) = (card, render) else {
        return TestResult::Fail("the test card has no nodes");
    };
    if card.rdev() != super::card_rdev(index) || render.rdev() != super::render_rdev(index) {
        return TestResult::Fail("a node reports the wrong device number");
    }
    if master(index).is_some() || !crate::drm_file::files_of(index).is_empty() {
        return TestResult::Fail("looking a node up opened the device");
    }
    // O_RDWR | O_EXCL: DRM has no exclusive opens.
    for node in [&card, &render] {
        if !matches!(node.open_with(0o202, &USER), Err(FsError::Busy)) {
            return TestResult::Fail("an exclusive open is not EBUSY");
        }
    }
    if master(index).is_some() || !crate::drm_file::files_of(index).is_empty() {
        return TestResult::Fail("a refused open left a file or a master");
    }
    let Some(file) = open_node(card.clone()) else {
        return TestResult::Fail("the primary node did not open");
    };
    if master(index).is_none() || crate::drm_file::files_of(index).len() != 1 {
        return TestResult::Fail("the first open did not become master");
    }
    if (file.ino(), file.rdev(), file.owners()) != (card.ino(), card.rdev(), card.owners()) {
        return TestResult::Fail("the open file is not the node's inode");
    }
    drop(file);
    if master(index).is_some() || !crate::drm_file::files_of(index).is_empty() {
        return TestResult::Fail("closing the file left the device open");
    }
    let Some(file) = open_node(render) else {
        return TestResult::Fail("the render node did not open");
    };
    let opened = crate::drm_file::files_of(index).len() == 1 && master(index).is_none();
    drop(file);
    if opened {
        TestResult::Pass
    } else {
        TestResult::Fail("a render open is not one file without master")
    }
}
kernel_test_in!("drivers/gpu/drm/node", drm_node_lookup_is_not_an_open);

/// `drm_master_check_perm`: the first open sets and drops master without a
/// capability because it has held it; an open that never did is EACCES even
/// while the master is free, unless the caller has CAP_SYS_ADMIN, as logind
/// has when it hands the display over.
fn drm_master_ioctls_check_the_caller() -> TestResult {
    let index = register_card();
    let open = || {
        DriDir
            .lookup(&alloc::format!("card{index}"))
            .and_then(open_node)
    };
    let (Some(first), Some(second)) = (open(), open()) else {
        return TestResult::Fail("the test card did not open twice");
    };
    let denied = Err(FsError::PermissionDenied);
    let steps: [Step<'_>; 9] = [
        (
            &second,
            SET_MASTER,
            &USER,
            denied,
            "SET_MASTER of a non-master",
        ),
        (
            &second,
            DROP_MASTER,
            &USER,
            denied,
            "DROP_MASTER of a non-master",
        ),
        (
            &first,
            DROP_MASTER,
            &USER,
            Ok(0),
            "DROP_MASTER of the master",
        ),
        (
            &second,
            SET_MASTER,
            &USER,
            denied,
            "SET_MASTER of a free device",
        ),
        (
            &first,
            SET_MASTER,
            &USER,
            Ok(0),
            "SET_MASTER of a former master",
        ),
        (
            &second,
            SET_MASTER,
            &ADMIN,
            Err(FsError::Busy),
            "SET_MASTER while held",
        ),
        (
            &first,
            DROP_MASTER,
            &ADMIN,
            Ok(0),
            "an administrator's DROP_MASTER",
        ),
        (
            &second,
            SET_MASTER,
            &ADMIN,
            Ok(0),
            "an administrator's SET_MASTER",
        ),
        (
            &second,
            DROP_MASTER,
            &USER,
            Ok(0),
            "DROP_MASTER after an administrator's SET_MASTER",
        ),
    ];
    for (file, cmd, caller, want, what) in steps {
        if call(file, cmd, caller) != want {
            return TestResult::Fail(what);
        }
    }
    TestResult::Pass
}
kernel_test_in!("drivers/gpu/drm/node", drm_master_ioctls_check_the_caller);

/// A buffer is made and mapped by the driver in the graphics domain. The
/// process keeps the mapping, and ends it with the rights of a system call.
fn drm_mapping_is_shared_memory() -> TestResult {
    use crate::drm_uapi::{
        DrmModeCreateDumbUapi, DrmModeMapDumbUapi, DRM_IOCTL_MODE_CREATE_DUMB,
        DRM_IOCTL_MODE_MAP_DUMB,
    };
    use narf_lib::id::DomainId;
    use narf_scheduler::domain_scope::BuiltinDomainScope;

    let index = register_card();
    let _caller = BuiltinDomainScope::enter(DomainId::USERSPACE_K);
    let Some(file) = DriDir
        .lookup(&alloc::format!("card{index}"))
        .and_then(open_node)
    else {
        return TestResult::Fail("the test card did not open");
    };
    if !narf_memory::is_shared(&*file) {
        return TestResult::Fail("an open DRM file is the driver's own memory");
    }
    let mut create = DrmModeCreateDumbUapi {
        height: 32,
        width: 64,
        bpp: 32,
        ..Default::default()
    };
    if file
        .ioctl(
            DRM_IOCTL_MODE_CREATE_DUMB,
            core::ptr::from_mut(&mut create) as usize,
        )
        .is_err()
    {
        return TestResult::Fail("CREATE_DUMB");
    }
    let mut map = DrmModeMapDumbUapi {
        handle: create.handle,
        ..Default::default()
    };
    if file
        .ioctl(
            DRM_IOCTL_MODE_MAP_DUMB,
            core::ptr::from_mut(&mut map) as usize,
        )
        .is_err()
    {
        return TestResult::Fail("MAP_DUMB");
    }
    let len = create.size as usize;
    let Ok(backing) = file.mmap_backing(map.offset, len) else {
        return TestResult::Fail("mmap");
    };
    let owner_shared = backing
        .lifetime
        .as_ref()
        .is_some_and(|owner| narf_memory::is_shared(&**owner));
    let list_shared = narf_memory::is_shared(backing.frames.as_slice());
    let frames_shared = file
        .mmap_frames(map.offset, len)
        .is_ok_and(|frames| narf_memory::is_shared(frames.as_slice()));
    drop(file);
    drop(backing);
    if !owner_shared || !list_shared || !frames_shared {
        return TestResult::Fail("a DRM mapping holds the driver's own memory");
    }
    TestResult::Pass
}
kernel_test_in!("drivers/gpu/drm/node", drm_mapping_is_shared_memory);
