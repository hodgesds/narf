// SPDX-License-Identifier: GPL-2.0-or-later
// SPDX-FileCopyrightText: NARF contributors
// Linux kernel credits: see LICENSES.md.

//! `io` controller smokes: requests a registered disk's guard sends to its
//! driver are charged to `io.stat` along the submitting process's cgroup
//! chain under the disk's `/dev` `MAJ:MIN`, and `io.max` paces them per
//! direction at every level (`block/blk-cgroup.c`, `block/blk-throttle.c`).
//!
//! The disk is a RAM device registered for the test and removed after it;
//! only reads go through its guard, because the disk write policy refuses
//! writes to a disk that is not the boot medium. Write and discard pacing
//! are driven through the controller's charge entry point directly.

use alloc::string::{String, ToString};
use alloc::sync::Arc;
use alloc::vec;
use alloc::vec::Vec;
use core::fmt::Write as _;
use core::sync::atomic::{AtomicU64, Ordering};
use narf_lib::tcb_arena::TcbArc;

use narf_block::{BlockDeviceSync, BlockIoError, IoDir};
use narf_kernel_test::{kernel_test_in, TestResult};
use narf_lib::sync::IrqSafeSpinLock;

use super::{attach_pid, poll_once, read_attr, root_dir, write_attr};
use crate::cgroupfs::io::{charge_io, set_pid_source, unit_dev, IoController};
use crate::cgroupfs::{register_controller, task_exited};
use crate::DirOps;

const LBA: u32 = 512;
const MS: u64 = 1_000_000;

/// A 64-block RAM disk.
struct RamDisk {
    data: IrqSafeSpinLock<Vec<u8>>,
}

impl core::fmt::Debug for RamDisk {
    fn fmt(&self, f: &mut core::fmt::Formatter<'_>) -> core::fmt::Result {
        f.debug_struct("RamDisk").finish_non_exhaustive()
    }
}

impl BlockDeviceSync for RamDisk {
    fn lba_size(&self) -> u32 {
        LBA
    }
    fn capacity(&self) -> u64 {
        64
    }
    fn read(&self, lba: u64, n_blocks: u16, out: &mut [u8]) -> Result<(), BlockIoError> {
        let g = self.data.lock();
        let start = lba as usize * LBA as usize;
        let end = start + usize::from(n_blocks) * LBA as usize;
        let src = g.get(start..end).ok_or(BlockIoError::OutOfRange)?;
        out.get_mut(..src.len())
            .ok_or(BlockIoError::BufferTooSmall)?
            .copy_from_slice(src);
        Ok(())
    }
    fn write(&self, lba: u64, n_blocks: u16, data: &[u8]) -> Result<(), BlockIoError> {
        let mut g = self.data.lock();
        let start = lba as usize * LBA as usize;
        let end = start + usize::from(n_blocks) * LBA as usize;
        g.get_mut(start..end)
            .ok_or(BlockIoError::OutOfRange)?
            .copy_from_slice(
                data.get(..end - start)
                    .ok_or(BlockIoError::BufferTooSmall)?,
            );
        Ok(())
    }
}

/// The process the charge hook attributes requests to while a test runs.
static TEST_PID: AtomicU64 = AtomicU64::new(0);

fn test_pid() -> Option<u64> {
    match TEST_PID.load(Ordering::Acquire) {
        0 => None,
        pid => Some(pid),
    }
}

/// The `MAJ:MIN` the disk registered as `name` shows in `/dev`.
fn dev_of(name: &str) -> Option<String> {
    let dev = unit_dev(name)?;
    let mut s = String::new();
    let _ = write!(s, "{}:{}", dev >> 20, dev & 0xf_ffff);
    Some(s)
}

/// `name`'s `io.stat` row for `dev`, without the device.
fn stat_row(cg: &TcbArc<dyn DirOps>, dev: &str) -> String {
    let stat = read_attr(cg, "io.stat").unwrap_or_default();
    stat.lines()
        .find_map(|l| l.strip_prefix(dev).and_then(|r| r.strip_prefix(' ')))
        .unwrap_or("")
        .to_string()
}

/// Register a RAM disk as `disk`, enable `io` on the root and on a parent
/// cgroup, and run `f(parent, child, dev)` with pid `pid` in the child and
/// the charge hook attributing to it. Everything is undone after.
fn with_io_disk(
    disk: &'static str,
    parent: &str,
    pid: u64,
    f: impl FnOnce(&TcbArc<dyn DirOps>, &TcbArc<dyn DirOps>, &str) -> TestResult,
) -> TestResult {
    register_controller(TcbArc::new(IoController));
    let snap = narf_block::registry::__snapshot_for_test();
    narf_block::registry::register_block_device(
        disk,
        TcbArc::new(RamDisk {
            data: IrqSafeSpinLock::new(vec![0x5a; 64 * LBA as usize]),
        }),
    );
    let root = root_dir();
    let run = || -> TestResult {
        let Some(dev) = dev_of(disk) else {
            return TestResult::Fail("the test disk did not register");
        };
        if write_attr(&root, "cgroup.subtree_control", b"+io").is_err() {
            return TestResult::Fail("could not enable io on the root");
        }
        let Some(Ok(p)) = poll_once(root.mkdir(parent)) else {
            return TestResult::Fail("mkdir parent failed");
        };
        if write_attr(&p, "cgroup.subtree_control", b"+io").is_err() {
            return TestResult::Fail("could not enable io on the parent");
        }
        let Some(Ok(c)) = poll_once(p.mkdir("c")) else {
            return TestResult::Fail("mkdir child failed");
        };
        if attach_pid(&c, pid).is_err() {
            return TestResult::Fail("attach to the child failed");
        }
        set_pid_source(Some(test_pid));
        TEST_PID.store(pid, Ordering::Release);
        let result = f(&p, &c, &dev);
        TEST_PID.store(0, Ordering::Release);
        set_pid_source(None);
        result
    };
    let result = run();
    task_exited(pid);
    if let Some(p) = root.lookup_dir(parent) {
        let _ = poll_once(p.rmdir("c"));
        let _ = write_attr(&p, "cgroup.subtree_control", b"-io");
    }
    let _ = poll_once(root.rmdir(parent));
    let _ = write_attr(&root, "cgroup.subtree_control", b"-io");
    narf_block::registry::__restore_for_test(snap);
    result
}

/// Reads through the registered guard are charged to the child and its
/// parent under the disk's `/dev` number, in bytes and I/Os; a request with
/// no process behind it is charged nowhere.
fn smoke_cgroup_io_stat_charges_guard_reads() -> TestResult {
    let pid: u64 = 4_300_000_101;
    with_io_disk("tiostat0", "t_io_stat", pid, |p, c, dev| {
        let Some(guard) = narf_block::find_block_device("tiostat0") else {
            return TestResult::Fail("guard lookup failed");
        };
        let mut buf = vec![0u8; 8 * LBA as usize];
        if guard.read(0, 8, &mut buf).is_err() || guard.read(8, 2, &mut buf).is_err() {
            return TestResult::Fail("guard read failed");
        }
        if buf[0] != 0x5a {
            return TestResult::Fail("guard read returned the wrong data");
        }
        let want = "rbytes=5120 wbytes=0 rios=2 wios=0 dbytes=0 dios=0";
        if stat_row(c, dev) != want {
            return TestResult::Fail("child io.stat does not count the two reads");
        }
        if stat_row(p, dev) != want {
            return TestResult::Fail("parent io.stat does not include the child's reads");
        }
        // Writeback and other kernel work: no process, no charge.
        TEST_PID.store(0, Ordering::Release);
        let _ = guard.read(0, 1, &mut buf);
        TEST_PID.store(pid, Ordering::Release);
        if stat_row(c, dev) != want {
            return TestResult::Fail("a request with no process was charged");
        }
        TestResult::Pass
    })
}
kernel_test_in!(
    "filesystem/cgroupfs",
    smoke_cgroup_io_stat_charges_guard_reads
);

/// `io.max` on the parent paces the child's requests: each read takes
/// `1 / riops` of the budget, writes are not touched by read limits,
/// discards are paced as writes, rewriting the row starts afresh, and the
/// guard really holds a paced read back.
fn smoke_cgroup_io_max_paces_hierarchy() -> TestResult {
    let pid: u64 = 4_300_000_102;
    with_io_disk("tiomax0", "t_io_max", pid, |p, c, dev| {
        let row = |limits: &str| {
            let mut s = String::from(dev);
            s.push(' ');
            s.push_str(limits);
            s
        };
        if write_attr(p, "io.max", row("riops=10").as_bytes()).is_err() {
            return TestResult::Fail("set parent io.max failed");
        }
        let d1 = charge_io(pid, "tiomax0", IoDir::Read, 512);
        let d2 = charge_io(pid, "tiomax0", IoDir::Read, 512);
        let d3 = charge_io(pid, "tiomax0", IoDir::Read, 512);
        if d1 != 0 {
            return TestResult::Fail("the first read in an idle direction was held back");
        }
        if !(80 * MS..=100 * MS).contains(&d2) || !(180 * MS..=200 * MS).contains(&d3) {
            return TestResult::Fail("reads under riops=10 are not 100 ms apart");
        }
        if charge_io(pid, "tiomax0", IoDir::Write, 4096) != 0 {
            return TestResult::Fail("a read limit held a write back");
        }
        // A discard is paced as a write: 1 MiB at wbps=1 MiB/s takes a second.
        if write_attr(p, "io.max", row("riops=max wbps=1048576").as_bytes()).is_err() {
            return TestResult::Fail("rewrite parent io.max failed");
        }
        if charge_io(pid, "tiomax0", IoDir::Read, 512) != 0 {
            return TestResult::Fail("clearing riops did not end read pacing");
        }
        if charge_io(pid, "tiomax0", IoDir::Discard, 1 << 20) != 0 {
            return TestResult::Fail("the first discard was held back");
        }
        let d = charge_io(pid, "tiomax0", IoDir::Write, 512);
        if !(900 * MS..=1_000 * MS).contains(&d) {
            return TestResult::Fail("a discard did not take the write budget");
        }
        // The child's own, tighter limit applies too; the later start wins.
        if write_attr(p, "io.max", row("wbps=max riops=1000").as_bytes()).is_err()
            || write_attr(c, "io.max", row("riops=4").as_bytes()).is_err()
        {
            return TestResult::Fail("set child io.max failed");
        }
        let _ = charge_io(pid, "tiomax0", IoDir::Read, 512);
        let d = charge_io(pid, "tiomax0", IoDir::Read, 512);
        if !(230 * MS..=250 * MS).contains(&d) {
            return TestResult::Fail("the child's riops=4 did not pace its reads");
        }
        // The guard waits: three reads at riops=20 span at least 100 ms.
        if write_attr(p, "io.max", row("riops=max").as_bytes()).is_err()
            || write_attr(c, "io.max", row("riops=20").as_bytes()).is_err()
        {
            return TestResult::Fail("rewrite child io.max failed");
        }
        let Some(guard) = narf_block::find_block_device("tiomax0") else {
            return TestResult::Fail("guard lookup failed");
        };
        let mut buf = vec![0u8; LBA as usize];
        let start = narf_time::monotonic_ns();
        for lba in 0..3 {
            if guard.read(lba, 1, &mut buf).is_err() {
                return TestResult::Fail("guard read failed");
            }
        }
        if narf_time::monotonic_ns() - start < 95 * MS {
            return TestResult::Fail("the guard did not hold paced reads back");
        }
        TestResult::Pass
    })
}
kernel_test_in!("filesystem/cgroupfs", smoke_cgroup_io_max_paces_hierarchy);
