// SPDX-License-Identifier: GPL-2.0-or-later
// SPDX-FileCopyrightText: NARF contributors
// Linux kernel credits: see LICENSES.md.

//! DRM core debugfs fixtures (`drivers/gpu/drm_debugfs`), laid out from
//! Linux 7.4-rc6 `drm_debugfs.c`: `drm_name_info`, `drm_debugfs_dev_init`
//! (`dri/<unique>`) and `drm_debugfs_register` (`dri/<minor>` links).

use super::*;
use alloc::boxed::Box;
use narf_filesystem::{DirOps, FileOps, FileType, FsInstance};
use narf_kernel_test::{kernel_test_in, TestResult};
use narf_lib::tcb_arena::TcbArc;

/// A card with no real device behind it (a vendor no fixture uses), so its
/// parent is the test PCI slot `drm_sysfs_bridge` reserves.
#[derive(Debug)]
pub(crate) struct TestCard;

impl crate::drm_registry::DrmCard for TestCard {
    fn name(&self) -> &str {
        "card-debugfs-test"
    }
    fn driver(&self) -> &str {
        "debugfs-test"
    }
    fn vendor_id(&self) -> u16 {
        0xfeed
    }
    fn device_id(&self) -> u16 {
        0x0d0b
    }
    fn subsystem_vendor(&self) -> u16 {
        0
    }
    fn subsystem_device(&self) -> u16 {
        0
    }
    fn vbios_version(&self) -> Option<&str> {
        None
    }
    fn gpu_busy_percent(&self) -> Option<u32> {
        None
    }
    fn power_state(&self) -> &str {
        "D0"
    }
}

pub(crate) fn poll_once<F: core::future::Future>(fut: F) -> Option<F::Output> {
    use core::task::{Context, Poll, RawWaker, RawWakerVTable, Waker};
    fn raw_waker() -> RawWaker {
        unsafe fn no_clone(_: *const ()) -> RawWaker {
            raw_waker()
        }
        unsafe fn no_op(_: *const ()) {}
        const VTAB: RawWakerVTable = RawWakerVTable::new(no_clone, no_op, no_op, no_op);
        RawWaker::new(core::ptr::null(), &VTAB)
    }
    // SAFETY: the vtable's functions do nothing, which is sound for one poll.
    let waker = unsafe { Waker::from_raw(raw_waker()) };
    let mut cx = Context::from_waker(&waker);
    let mut fut = Box::pin(fut);
    match fut.as_mut().poll(&mut cx) {
        Poll::Ready(v) => Some(v),
        Poll::Pending => None,
    }
}

pub(crate) fn read_text(file: &TcbArc<dyn FileOps>) -> Result<String, narf_filesystem::FsError> {
    let mut buf = alloc::vec![0u8; 512];
    let n = poll_once(file.read(0, &mut buf)).ok_or(narf_filesystem::FsError::WouldBlock)??;
    Ok(String::from_utf8_lossy(&buf[..n]).into_owned())
}

/// `/sys/kernel/debug/dri` as the VFS sees it.
pub(crate) fn vfs_dri() -> Option<TcbArc<dyn DirOps>> {
    narf_filesystem::debugfs::DebugFs::new()
        .root()
        .lookup_dir("dri")
}

/// `drm_name_info`'s line: the driver, then dev=, master= and unique= when
/// present.
fn smoke_drm_debugfs_name_text() -> TestResult {
    let pci = "0000:03:00.0";
    if name_text("amdgpu", Some(pci), None, Some(pci))
        != "amdgpu dev=0000:03:00.0 unique=0000:03:00.0\n"
        || name_text("amdgpu", Some(pci), Some("pci:0000:03:00.0"), Some(pci))
            != "amdgpu dev=0000:03:00.0 master=pci:0000:03:00.0 unique=0000:03:00.0\n"
        || name_text("simpledrm", None, None, None) != "simpledrm\n"
    {
        return TestResult::Fail("drm_name_info text");
    }
    TestResult::Pass
}
kernel_test_in!("drivers/gpu/drm_debugfs", smoke_drm_debugfs_name_text);

/// The whole `dri/` listing, paged through: one `enumerate` page holds
/// 256 entries and the registry keeps every card an earlier test
/// registered, so a single page no longer covers the directory once the
/// suite holds ~85 live cards (three entries each).
fn dri_listing(dri: &TcbArc<dyn DirOps>) -> Vec<(String, FileType)> {
    let mut all = Vec::new();
    let mut cursor = 0;
    loop {
        let page = dri.enumerate(cursor, 256);
        if page.is_empty() {
            break;
        }
        cursor += page.len();
        all.extend(page);
    }
    all
}

/// A registered card gets `dri/<unique>/name` (0444) and the `dri/<minor>`
/// and `dri/<128 + minor>` links to it; `name` reports the master's unique
/// name once a master set it; unplugging the card takes it all away.
fn smoke_drm_debugfs_device_dir_follows_the_registry() -> TestResult {
    init();
    let kms = crate::drm::card::Card::new("narf-drmdbg", "debugfs test", (1, 0, 0));
    let card = crate::drm_registry::register_drm_card_with_state(Arc::new(TestCard), kms);
    let finish = |result| {
        crate::drm_registry::unplug(card);
        result
    };
    let Some(u) = unique(card) else {
        return finish(TestResult::Fail("test card has no parent"));
    };
    let Some(dri) = vfs_dri() else {
        return finish(TestResult::Fail("dri/ missing"));
    };
    let primary = alloc::format!("{card}");
    let render = alloc::format!("{}", RENDER_MINOR_BASE + card);
    let listed = dri_listing(&dri);
    for (name, ty) in [
        (u.as_str(), FileType::Dir),
        (primary.as_str(), FileType::Symlink),
        (render.as_str(), FileType::Symlink),
    ] {
        if !listed.iter().any(|(n, t)| n == name && *t == ty) {
            return finish(TestResult::Fail("dri/ listing"));
        }
    }
    for link in [&primary, &render] {
        match dri.lookup(link) {
            Some(file) if read_text(&file).as_deref() == Ok(u.as_str()) => {}
            _ => return finish(TestResult::Fail("minor link target")),
        }
    }
    let Some(name) = dri.lookup_dir(&u).and_then(|d| d.lookup("name")) else {
        return finish(TestResult::Fail("dri/<unique>/name missing"));
    };
    if name.stat().mode.perms != 0o444
        || read_text(&name) != Ok(alloc::format!("narf-drmdbg dev={u} unique={u}\n"))
    {
        return finish(TestResult::Fail("name before a master"));
    }
    // `drm_gem_name_info` with no flink names: the header alone.
    match dri.lookup_dir(&u).and_then(|d| d.lookup("gem_names")) {
        Some(file)
            if file.stat().mode.perms == 0o444
                && read_text(&file).as_deref() == Ok(super::GEM_NAMES_HEADER) => {}
        _ => return finish(TestResult::Fail("gem_names")),
    }
    if let Some(state) = crate::drm_registry::mode_state(card) {
        let mut kms = state.lock();
        kms.master_open(0x7e57_0001);
        kms.set_unique(0x7e57_0001);
    }
    if read_text(&name)
        != Ok(alloc::format!(
            "narf-drmdbg dev={u} master=pci:{u} unique={u}\n"
        ))
    {
        return finish(TestResult::Fail("name with a master"));
    }
    if device_dir(card).map(|d| d.ino()) != dri.lookup_dir(&u).map(|d| d.ino()) {
        return finish(TestResult::Fail("device_dir"));
    }
    crate::drm_registry::unplug(card);
    let listed = dri_listing(&dri);
    if listed
        .iter()
        .any(|(n, _)| *n == u || *n == primary || *n == render)
        || device_dir(card).is_some()
    {
        return TestResult::Fail("unplugged card still listed");
    }
    TestResult::Pass
}
kernel_test_in!(
    "drivers/gpu/drm_debugfs",
    smoke_drm_debugfs_device_dir_follows_the_registry
);
