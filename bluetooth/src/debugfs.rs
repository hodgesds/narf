// SPDX-License-Identifier: GPL-2.0-or-later
// SPDX-FileCopyrightText: NARF contributors
// Linux kernel credits: see LICENSES.md.

//! `/sys/kernel/debug/bluetooth/hciN/` (Linux 7.4-rc6 `af_bluetooth.c`
//! `bt_debugfs`, `hci_core.c::hci_register_dev`, `hci_debugfs.c::
//! hci_debugfs_create_common`), one directory per live controller, removed
//! when it detaches, with the controller's identity as `debugfs_create_u8`
//! and `debugfs_create_u16` print it (`%llu`, 0444):
//!
//! - `manufacturer`, `hci_version`, `hci_revision`: from
//!   HCI_Read_Local_Version_Information, zero until it completes.
//!
//! LINUX-GAP: the rest of `hci_debugfs_create_common` and the BR/EDR and LE
//! files (`features`, `hardware_error`, `device_id`, the device and key
//! lists, `uuids`, the timing knobs) are not created: the controller keeps
//! no local feature pages, hardware-error code or debugfs-tunable state.

use alloc::format;
use alloc::string::String;
use alloc::vec::Vec;

use narf_filesystem::debugfs::{DebugDir, DebugFile};
use narf_filesystem::FsError;

use crate::controller::{self, ControllerInfo};

/// `"%llu\n"`, the `debugfs_create_u8`/`u16` format.
pub(crate) fn unsigned_text(value: u64) -> String {
    format!("{value}\n")
}

/// The controller index a `hciN` name stands for.
fn index_of(name: &str) -> Option<usize> {
    let digits = name.strip_prefix("hci")?;
    if digits.is_empty() || !digits.bytes().all(|b| b.is_ascii_digit()) {
        return None;
    }
    digits.parse().ok()
}

/// Reads one identity field of a controller.
type Getter = fn(&ControllerInfo) -> u64;

fn field(index: usize, out: &mut String, get: Getter) -> Result<(), FsError> {
    let info = controller::get_live(index).ok_or(FsError::NoDevice)?.info();
    out.push_str(&unsigned_text(get(&info)));
    Ok(())
}

fn bt_dir() -> Option<DebugDir> {
    DebugDir::root().dir("bluetooth")
}

/// Bring `bluetooth/` in line with the live controllers.
fn refresh() {
    let Some(bt) = bt_dir() else {
        return;
    };
    let live = controller::live_indices();
    let stale: Vec<String> = bt
        .names()
        .into_iter()
        .filter(|name| index_of(name).is_some_and(|i| !live.contains(&i)))
        .collect();
    for name in stale {
        bt.remove(&name);
    }
    for index in live {
        let Some(dir) = bt.dir(&format!("hci{index}")) else {
            continue;
        };
        let files: [(&str, Getter); 3] = [
            ("manufacturer", |i| u64::from(i.manufacturer)),
            ("hci_version", |i| u64::from(i.hci_version)),
            ("hci_revision", |i| u64::from(i.hci_revision)),
        ];
        for (name, get) in files {
            dir.ensure_file(name, || {
                DebugFile::show(0o444, move |out| field(index, out, get))
            });
        }
    }
}

/// `bt_debugfs = debugfs_create_dir("bluetooth", NULL)`, kept in step with
/// the controller registry.
pub fn init() {
    if let Some(bt) = bt_dir() {
        bt.set_refresh("bluetooth", refresh);
    }
}

#[cfg(feature = "kernel-test")]
mod tests {
    use super::*;
    use alloc::sync::Arc;
    use narf_filesystem::{FileOps, FsInstance};
    use narf_kernel_test::{kernel_test_in, TestResult};

    fn read_now(file: &Arc<dyn FileOps>) -> Option<String> {
        use core::task::{Context, Poll, RawWaker, RawWakerVTable, Waker};
        fn raw_waker() -> RawWaker {
            unsafe fn clone(_: *const ()) -> RawWaker {
                raw_waker()
            }
            unsafe fn no_op(_: *const ()) {}
            const VTAB: RawWakerVTable = RawWakerVTable::new(clone, no_op, no_op, no_op);
            RawWaker::new(core::ptr::null(), &VTAB)
        }
        // SAFETY: the vtable's functions do nothing, which is sound for one poll.
        let waker = unsafe { Waker::from_raw(raw_waker()) };
        let mut cx = Context::from_waker(&waker);
        let mut buf = [0u8; 32];
        let mut fut = file.read(0, &mut buf);
        let n = match fut.as_mut().poll(&mut cx) {
            Poll::Ready(Ok(n)) => n,
            _ => return None,
        };
        drop(fut);
        Some(String::from_utf8_lossy(&buf[..n]).into_owned())
    }

    /// The `%llu` texts, `hciN` parsing, a stale directory's removal, and
    /// each live controller's files reading its identity through debugfs.
    fn smoke_bluetooth_debugfs_hci_dirs_follow_controllers() -> TestResult {
        if unsigned_text(0) != "0\n" || unsigned_text(0x1d) != "29\n" {
            return TestResult::Fail("u8/u16 text");
        }
        if index_of("hci12") != Some(12)
            || index_of("hci").is_some()
            || index_of("hci1a").is_some()
            || index_of("sco").is_some()
        {
            return TestResult::Fail("hciN parse");
        }
        init();
        let Some(bt) = bt_dir() else {
            return TestResult::Fail("no bluetooth/");
        };
        let live = controller::live_indices();
        let unused = (0..).find(|i| !live.contains(i)).unwrap_or(usize::MAX);
        let stale = format!("hci{unused}");
        let _ = bt.dir(&stale);
        let root = narf_filesystem::debugfs::DebugFs::new().root();
        let Some(listed) = root.lookup_dir("bluetooth") else {
            return TestResult::Fail("bluetooth/ not reachable");
        };
        if listed.lookup_dir(&stale).is_some() || bt.contains(&stale) {
            return TestResult::Fail("stale hciN survived a refresh");
        }
        for index in controller::live_indices() {
            let Some(info) = controller::get_live(index).map(|c| c.info()) else {
                continue;
            };
            let Some(dir) = listed.lookup_dir(&format!("hci{index}")) else {
                return TestResult::Fail("live controller has no hciN");
            };
            let read = |name: &str| dir.lookup(name).and_then(|f| read_now(&f));
            if read("manufacturer") != Some(unsigned_text(info.manufacturer.into()))
                || read("hci_version") != Some(unsigned_text(info.hci_version.into()))
                || read("hci_revision") != Some(unsigned_text(info.hci_revision.into()))
            {
                return TestResult::Fail("hciN identity text");
            }
        }
        TestResult::Pass
    }
    kernel_test_in!(
        "bluetooth/debugfs",
        smoke_bluetooth_debugfs_hci_dirs_follow_controllers
    );
}
