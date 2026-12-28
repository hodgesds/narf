// SPDX-License-Identifier: GPL-2.0-or-later
// SPDX-FileCopyrightText: NARF contributors
// Linux kernel credits: see LICENSES.md.

//! blk-mq debugfs: `sbitmap_bitmap_show`, `blk_flags_show` and the queue
//! flags, and the `block/<disk>/` tree for a two-queue disk read through
//! the debugfs `DirOps` / `FileOps` surface.

use alloc::string::String;
use alloc::sync::Arc;
use alloc::vec;
use narf_lib::tcb_arena::TcbArc;

use narf_block::queue::{ready_completion, BoxedCancel, BoxedCompletion, BoxedResult};
use narf_block::registry::BlockDeviceSync;
use narf_block::{BlockQueue, BlockRequest, CancelResult, QueueLimits};
use narf_kernel_test::{kernel_test_in, TestResult};

use super::*;
use crate::debugfs::DebugFs;
use crate::{DirOps, FileOps, FsInstance};

fn smoke_blk_mq_debugfs_formats() -> TestResult {
    if !sbitmap_bitmap_show(&[0xff], 0).is_empty() {
        return TestResult::Fail("an empty map shows nothing");
    }
    // A partial last byte is shown whole.
    if sbitmap_bitmap_show(&[0b0101], 4) != "00000000: 05\n" {
        return TestResult::Fail("4-bit map");
    }
    // Bits past the depth are not shown.
    let bits = (1 << 0) | (1 << 9) | (1 << 31) | (1 << 40);
    if sbitmap_bitmap_show(&[bits], 32) != "00000000: 0102 0080\n" {
        return TestResult::Fail("32-bit map, byte pairs");
    }
    // Sixteen bytes to a line, the next line at offset 0x10.
    let want = "00000000: 0000 0000 0000 0000 0000 0000 0000 0000\n00000010: 80\n";
    if sbitmap_bitmap_show(&[0, 0, 1 << 7], 136) != want {
        return TestResult::Fail("line wrap at 16 bytes");
    }
    let cases = [
        (0, 0, "INIT_DONE|REGISTERED\n"),
        (0, 1, "SAME_COMP|INIT_DONE|REGISTERED\n"),
        (1, 0, "NOXMERGES|INIT_DONE|REGISTERED\n"),
        (2, 2, "NOMERGES|SAME_COMP|SAME_FORCE|INIT_DONE|REGISTERED\n"),
    ];
    for (nomerges, affinity, want) in cases {
        if flags_text(queue_flags(nomerges, affinity), &QUEUE_FLAG_NAMES) != want {
            return TestResult::Fail("queue state flags");
        }
    }
    if flags_text(0, &QUEUE_FLAG_NAMES) != "\n" || flags_text(1 << 20 | 1, &[]) != "0|20\n" {
        return TestResult::Fail("blk_flags_show: empty, unnamed bits");
    }
    let mut cpus = hctx_cpus(1, 2, 5);
    if (cpus.next(), cpus.next(), cpus.next()) != (Some(1), Some(3), None) {
        return TestResult::Fail("cpu % nr_hw_queues");
    }
    TestResult::Pass
}
kernel_test_in!("filesystem/debugfs-blk-mq", smoke_blk_mq_debugfs_formats);

/// So many hardware queues of four tags each.
struct Queues(u32);

impl BlockQueue for Queues {
    fn limits(&self) -> QueueLimits {
        QueueLimits {
            logical_block_size: 512,
            max_transfer_bytes: 128 * 1024,
            max_segments: 32,
            max_segment_bytes: 128 * 1024,
            dma_alignment: 4,
            queue_depth: 4 * self.0,
            nr_queues: self.0,
        }
    }
    fn submit(&self, req: BlockRequest) -> BoxedCompletion {
        ready_completion(req.user_tag, Ok(()))
    }
    fn flush(&self) -> BoxedResult {
        alloc::boxed::Box::pin(core::future::ready(Ok(())))
    }
    fn cancel(&self, _tag: u64) -> BoxedCancel {
        alloc::boxed::Box::pin(core::future::ready(CancelResult::Completed))
    }
    fn in_flight(&self) -> usize {
        0
    }
}

struct MqDisk(Arc<Queues>);

impl BlockDeviceSync for MqDisk {
    fn lba_size(&self) -> u32 {
        512
    }
    fn capacity(&self) -> u64 {
        1 << 16
    }
    fn read(&self, _: u64, _: u16, _: &mut [u8]) -> Result<(), narf_block::BlockIoError> {
        Ok(())
    }
    fn write(&self, _: u64, _: u16, _: &[u8]) -> Result<(), narf_block::BlockIoError> {
        Ok(())
    }
    fn queue(&self) -> Option<Arc<dyn BlockQueue>> {
        Some(self.0.clone())
    }
}

/// A synchronous disk: no request queue.
struct SyncDisk;

impl BlockDeviceSync for SyncDisk {
    fn lba_size(&self) -> u32 {
        512
    }
    fn capacity(&self) -> u64 {
        1 << 16
    }
    fn read(&self, _: u64, _: u16, _: &mut [u8]) -> Result<(), narf_block::BlockIoError> {
        Ok(())
    }
    fn write(&self, _: u64, _: u16, _: &[u8]) -> Result<(), narf_block::BlockIoError> {
        Ok(())
    }
}

fn poll_once<F: core::future::Future>(fut: F) -> Option<F::Output> {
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
    let mut fut = core::pin::pin!(fut);
    match fut.as_mut().poll(&mut cx) {
        Poll::Ready(v) => Some(v),
        Poll::Pending => None,
    }
}

fn read(dir: &TcbArc<dyn DirOps>, name: &str) -> Option<String> {
    let file: TcbArc<dyn FileOps> = dir.lookup(name)?;
    let mut buf = vec![0u8; 512];
    match poll_once(file.read(0, &mut buf))? {
        Ok(n) => Some(String::from_utf8_lossy(&buf[..n]).into_owned()),
        Err(_) => None,
    }
}

fn write(dir: &TcbArc<dyn DirOps>, name: &str, text: &str) -> Option<Result<usize, FsError>> {
    let file: TcbArc<dyn FileOps> = dir.lookup(name)?;
    poll_once(file.write(0, text.as_bytes()))
}

fn smoke_blk_mq_debugfs_disk_tree() -> TestResult {
    let snap = narf_block::registry::__snapshot_for_test();
    narf_block::registry::__reset_for_test();
    init();
    narf_block::registry::register_block_device("dbgmq0", TcbArc::new(MqDisk(Arc::new(Queues(2)))));
    narf_block::registry::register_block_device("dbgsync0", TcbArc::new(SyncDisk));
    narf_block::registry::register_partition_device(
        "dbgmq0p1",
        "dbgmq0",
        TcbArc::new(narf_block::partition::PartitionBlockDevice::new(
            TcbArc::new(MqDisk(Arc::new(Queues(2)))),
            2048,
            4096,
        )),
        None,
    );
    let cpus = narf_lib::smp::cpu_count();
    let result = (|| -> Result<(), &'static str> {
        let root = DebugFs::new().root();
        let block = root.lookup_dir(ROOT).ok_or("no block/")?;
        if block.lookup_dir("dbgmq0p1").is_some() {
            return Err("a partition has no queue directory");
        }
        // A disk without a request queue gets its directory only.
        let sync = block.lookup_dir("dbgsync0").ok_or("no dbgsync0/")?;
        if sync.lookup("state").is_some() || sync.lookup_dir("hctx0").is_some() {
            return Err("a synchronous disk has no blk-mq files");
        }
        let disk = block.lookup_dir("dbgmq0").ok_or("no dbgmq0/")?;
        for (name, want) in [
            ("state", "SAME_COMP|INIT_DONE|REGISTERED\n"),
            ("pm_only", "0\n"),
            ("poll_stat", ""),
            ("requeue_list", ""),
            ("zone_wplugs", ""),
        ] {
            if read(&disk, name).as_deref() != Some(want) {
                return Err("queue file");
            }
        }
        if write(&disk, "state", "run\n").is_none_or(|r| r.is_err())
            || write(&disk, "state", "kick").is_none_or(|r| r.is_err())
            || write(&disk, "state", "stop\n") != Some(Err(FsError::InvalidData))
            || write(&disk, "state", "run run run run\n") != Some(Err(FsError::InvalidData))
        {
            return Err("state accepts run / start / kick only");
        }
        if disk.lookup_dir("hctx2").is_some() {
            return Err("two hardware queues, two hctx directories");
        }
        for hctx in 0..2u32 {
            let h = disk
                .lookup_dir(&alloc::format!("hctx{hctx}"))
                .ok_or("no hctx dir")?;
            for (name, want) in [
                ("state", "\n"),
                ("flags", "\n"),
                ("dispatch", ""),
                ("sched_tags", ""),
                ("sched_tags_bitmap", ""),
                ("active", "0\n"),
                ("dispatch_busy", "0\n"),
                ("type", "default\n"),
                // Four tags (eight over two queues), none in use.
                ("tags_bitmap", "00000000: 00\n"),
            ] {
                if read(&h, name).as_deref() != Some(want) {
                    return Err("hctx file");
                }
            }
            let mapped = hctx_cpus(hctx, 2, cpus).count();
            if read(&h, "ctx_map") != Some(sbitmap_bitmap_show(&[], mapped)) {
                return Err("ctx_map covers the CPUs mapped here");
            }
            if h.lookup("busy").is_some() || h.lookup("tags").is_some() {
                return Err("busy and tags are not published");
            }
            for cpu in 0..cpus {
                let ctx = h.lookup_dir(&alloc::format!("cpu{cpu}"));
                if ctx.is_some() != (cpu % 2 == hctx) {
                    return Err("cpu<M> under the hctx that serves it");
                }
                if let Some(ctx) = ctx {
                    if read(&ctx, "default_rq_list").as_deref() != Some("")
                        || read(&ctx, "read_rq_list").as_deref() != Some("")
                        || read(&ctx, "poll_rq_list").as_deref() != Some("")
                    {
                        return Err("ctx lists");
                    }
                }
            }
        }
        // nomerges and rq_affinity reach state.
        let knobs = narf_block::knobs::knobs_of("dbgmq0").ok_or("no knobs")?;
        knobs.set_nomerges(2);
        if read(&disk, "state").as_deref() != Some("NOMERGES|SAME_COMP|INIT_DONE|REGISTERED\n") {
            return Err("nomerges 2 shows NOMERGES");
        }
        // An unregistered disk's directory goes.
        narf_block::registry::unregister_block_device("dbgsync0");
        if block.lookup_dir("dbgsync0").is_some() {
            return Err("an unregistered disk keeps its directory");
        }
        Ok(())
    })();
    narf_block::registry::__restore_for_test(snap);
    if let Some(block) = DebugDir::root().child(ROOT) {
        for name in ["dbgmq0", "dbgsync0"] {
            block.remove(name);
        }
    }
    match result {
        Ok(()) => TestResult::Pass,
        Err(e) => TestResult::Fail(e),
    }
}
kernel_test_in!("filesystem/debugfs-blk-mq", smoke_blk_mq_debugfs_disk_tree);

/// `queue/scheduler`, `queue/iosched/` and debugfs `sched/` of a disk with
/// one hardware queue, which starts with mq-deadline, and of one with two.
fn smoke_block_scheduler_files() -> TestResult {
    crate::sysfs::__reset_for_test();
    let snap = narf_block::registry::__snapshot_for_test();
    narf_block::registry::__reset_for_test();
    init();
    let disk = |queues| TcbArc::new(MqDisk(Arc::new(Queues(queues))));
    narf_block::registry::register_block_device("dbgsch0", disk(1));
    narf_block::registry::register_block_device("dbgsch1", disk(2));
    crate::sysfs::refresh_block_devices();
    let result = (|| -> Result<(), &'static str> {
        let queue = |name: &str| {
            crate::sysfs::sysfs_root()
                .get_child("devices")
                .and_then(|d| d.get_child("virtual"))
                .and_then(|d| d.get_child("block"))
                .and_then(|d| d.get_child(name))
                .and_then(|d| d.get_child("queue"))
                .ok_or("queue directory")
        };
        let one = queue("dbgsch0")?;
        let two = queue("dbgsch1")?;
        let show = |attr: &str| one.attr_show(attr).unwrap_or_default();
        let store = |attr: &str, text: &str| one.attr_store(attr, text.as_bytes());
        if show("scheduler") != "none [mq-deadline] \n"
            || show("nr_requests") != "8\n"
            || two.attr_show("scheduler").as_deref() != Some("[none] mq-deadline \n")
            || two.get_child("iosched").is_some()
        {
            return Err("the scheduler a disk starts with");
        }
        let iosched = one.get_child("iosched").ok_or("no iosched/")?;
        for (attr, want, stored, then) in [
            ("read_expire", "500\n", "0x10\n", "16\n"),
            ("write_expire", "5000\n", "-3", "0\n"),
            ("writes_starved", "2\n", "-3", "-3\n"),
            ("front_merges", "1\n", "0", "0\n"),
            ("async_depth", "8\n", "0", "1\n"),
            ("fifo_batch", "16\n", "4", "4\n"),
            ("prio_aging_expire", "10000\n", "1", "1\n"),
        ] {
            if iosched.attr_show(attr).as_deref() != Some(want)
                || iosched.attr_store(attr, stored.as_bytes()) != Some(Ok(()))
                || iosched.attr_show(attr).as_deref() != Some(then)
                || iosched.attr_store(attr, b"many") != Some(Err(FsError::InvalidData))
            {
                return Err("a setting in iosched/");
            }
        }
        let debug = DebugFs::new().root().lookup_dir(ROOT).ok_or("no block/")?;
        let dir = debug.lookup_dir("dbgsch0").ok_or("no dbgsch0/")?;
        let sched = dir.lookup_dir("sched").ok_or("no sched/")?;
        for (name, want) in [
            ("batching", "0\n"),
            ("starved", "0\n"),
            ("async_depth", "1\n"),
            ("dispatch", ""),
            ("owned_by_driver", "0 0 0\n"),
            ("queued", "0 0 0\n"),
        ] {
            if read(&sched, name).as_deref() != Some(want) {
                return Err("a file in sched/");
            }
        }
        let hctx = dir.lookup_dir("hctx0").ok_or("no hctx0/")?;
        if read(&dir, "state").as_deref() != Some("SAME_COMP|INIT_DONE|REGISTERED|SQ_SCHED\n")
            || read(&hctx, "tags_bitmap").as_deref() != Some("00000000: 00\n")
            || read(&hctx, "sched_tags_bitmap").as_deref() != Some("00000000: 00\n")
        {
            return Err("queue files with a scheduler");
        }

        if store("scheduler", "kyber\n") != Some(Err(FsError::InvalidData))
            || store("scheduler", "none\n") != Some(Ok(()))
            || show("scheduler") != "[none] mq-deadline \n"
            || show("nr_requests") != "4\n"
            || one.get_child("iosched").is_some()
        {
            return Err("change to none");
        }
        let dir = debug.lookup_dir("dbgsch0").ok_or("no dbgsch0/")?;
        if dir.lookup_dir("sched").is_some() {
            return Err("sched/ without a scheduler");
        }
        // Its alias, and with the settings it starts with.
        if store("scheduler", " deadline ") != Some(Ok(()))
            || show("scheduler") != "none [mq-deadline] \n"
            || one
                .get_child("iosched")
                .and_then(|d| d.attr_show("fifo_batch"))
                .as_deref()
                != Some("16\n")
        {
            return Err("change back to mq-deadline");
        }
        Ok(())
    })();
    narf_block::registry::__restore_for_test(snap);
    crate::sysfs::__reset_for_test();
    if let Some(block) = DebugDir::root().child(ROOT) {
        block.remove("dbgsch0");
        block.remove("dbgsch1");
    }
    match result {
        Ok(()) => TestResult::Pass,
        Err(e) => TestResult::Fail(e),
    }
}
kernel_test_in!("filesystem/debugfs-blk-mq", smoke_block_scheduler_files);
