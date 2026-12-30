// SPDX-License-Identifier: GPL-2.0-or-later
// SPDX-FileCopyrightText: NARF contributors
// Linux kernel credits: see LICENSES.md.

//! What one protection domain makes and another uses: a disk that a driver
//! registers from its own domain, the futures and buffers its queue returns,
//! and the table of a mapped device. The scopes here are the bare ones, without
//! the shared-allocation window that a block device file's ioctl opens, so the
//! layer has to see to its objects itself. On a machine with protection keys an
//! object in the driver's own memory faults in the other domain; without them
//! the check is that it is shared memory.

use alloc::boxed::Box;
use alloc::sync::Arc;
use alloc::vec::Vec;
use core::sync::atomic::{AtomicUsize, Ordering};

use narf_crypto::api::Dir;
use narf_kernel_test::{kernel_test_in, TestResult};
use narf_lib::id::DomainId;
use narf_lib::sync::shared_arc;
use narf_memory::is_shared;
use narf_scheduler::domain_scope::BuiltinDomainScope;

use crate::dm::{TableBuilder, TableDevice};
use crate::dm_crypt::{CryptEngine, CryptOptions};
use crate::{
    BlockDeviceSync, BlockError, BlockIoError, BlockQueue, BlockRequest, BoxedCancel,
    BoxedCompletion, BoxedResult, CancelResult, QueueLimits,
};

/// Marked bytes at sector 4, a partition from sector 2 on.
fn image() -> Vec<u8> {
    let mut image = alloc::vec![0u8; 16 * 512];
    // One Linux partition of 8 sectors.
    image[446 + 4] = 0x83;
    image[446 + 8] = 2;
    image[446 + 12] = 8;
    image[510] = 0x55;
    image[511] = 0xaa;
    image[4 * 512..5 * 512].fill(0xc3);
    image
}

/// A read-only disk with the bytes of [`image`]. They are shared memory, as a
/// driver's buffers are.
struct ImageDisk(Vec<u8>);

fn image_disk() -> narf_lib::tcb_arena::TcbArc<ImageDisk> {
    narf_lib::tcb_arena::TcbArc::new(ImageDisk(image()))
}

impl BlockDeviceSync for ImageDisk {
    fn lba_size(&self) -> u32 {
        512
    }
    fn capacity(&self) -> u64 {
        self.0.len() as u64 / 512
    }
    fn read(&self, lba: u64, n: u16, out: &mut [u8]) -> Result<(), BlockIoError> {
        let from = lba as usize * 512;
        let len = usize::from(n) * 512;
        let bytes = self
            .0
            .get(from..from + len)
            .ok_or(BlockIoError::OutOfRange)?;
        out[..len].copy_from_slice(bytes);
        Ok(())
    }
    fn write(&self, _lba: u64, _n: u16, _data: &[u8]) -> Result<(), BlockIoError> {
        Err(BlockIoError::ReadOnly)
    }
    fn is_read_only(&self) -> bool {
        true
    }
}

/// A disk and its partitions, registered and scanned in a driver's domain,
/// are found, read and withdrawn by a system call.
fn smoke_disk_of_a_driver() -> TestResult {
    const DISK: &str = "domsd0";
    {
        let _driver = BuiltinDomainScope::enter(DomainId::DRIVER_1);
        crate::register_block_device(DISK, image_disk());
        let Some(disk) = crate::find_block_device(DISK) else {
            return TestResult::Fail("the disk is not there");
        };
        if crate::partition::scan_and_register_partitions(disk, DISK).is_err() {
            crate::unregister_block_device(DISK);
            return TestResult::Fail("the partition table was not read");
        }
    }
    let _task = BuiltinDomainScope::enter(DomainId::USERSPACE_K);
    let entries: Vec<_> = crate::block_devices()
        .into_iter()
        .filter(|entry| entry.name == DISK || entry.parent == Some(DISK))
        .collect();
    let result = check_disk_and_partition(&entries);
    crate::unregister_block_device(DISK);
    // The last references.
    drop(entries);
    result
}
kernel_test_in!("block/domains", smoke_disk_of_a_driver);

fn check_disk_and_partition(entries: &[crate::RegisteredBlockDevice]) -> TestResult {
    let [disk, part] = entries else {
        return TestResult::Fail("the disk does not have its one partition");
    };
    if !is_shared(&*disk.dev) || !is_shared(&*part.dev) || !is_shared(part.name) {
        return TestResult::Fail("a disk's entry is the driver's own memory");
    }
    let mut sector = [0u8; 512];
    if part.dev.read(2, 1, &mut sector).is_err() || sector != [0xc3; 512] {
        return TestResult::Fail("the partition does not read its disk's bytes");
    }
    TestResult::Pass
}

/// A driver's queue whose futures keep objects that it allocates in the calls
/// and in the polls.
struct Recorder {
    /// Objects that were not shared memory.
    own: Arc<AtomicUsize>,
    made: Arc<AtomicUsize>,
}

impl Recorder {
    fn object(own: &AtomicUsize, made: &AtomicUsize) -> Arc<u64> {
        let object = Arc::new(7u64);
        made.fetch_add(1, Ordering::Relaxed);
        if !is_shared(&*object) {
            own.fetch_add(1, Ordering::Relaxed);
        }
        object
    }

    /// Pending once, as a command at the device is.
    fn command(&self) -> BoxedResult {
        let (own, made) = (self.own.clone(), self.made.clone());
        let submitted = Self::object(&own, &made);
        Box::pin(async move {
            let mut waited = false;
            core::future::poll_fn(|cx| {
                if core::mem::replace(&mut waited, true) {
                    return core::task::Poll::Ready(());
                }
                cx.waker().wake_by_ref();
                core::task::Poll::Pending
            })
            .await;
            let polled = Self::object(&own, &made);
            if *submitted == *polled {
                Ok(())
            } else {
                Err(BlockError::IOError)
            }
        })
    }
}

impl BlockQueue for Recorder {
    fn limits(&self) -> QueueLimits {
        QueueLimits {
            logical_block_size: 512,
            max_transfer_bytes: 64 * 1024,
            max_segments: 16,
            max_segment_bytes: 64 * 1024,
            dma_alignment: 4,
            queue_depth: 4,
            nr_queues: 1,
        }
    }
    fn submit(&self, req: BlockRequest) -> BoxedCompletion {
        crate::queue::ready_completion(req.user_tag, Err(BlockError::IOError))
    }
    fn flush(&self) -> BoxedResult {
        self.command()
    }
    fn cancel(&self, _tag: u64) -> BoxedCancel {
        Box::pin(core::future::ready(CancelResult::NotFound))
    }
    fn in_flight(&self) -> usize {
        0
    }
}

struct RecorderDisk {
    queue: Arc<Recorder>,
}

impl BlockDeviceSync for RecorderDisk {
    fn lba_size(&self) -> u32 {
        512
    }
    fn capacity(&self) -> u64 {
        16
    }
    fn read(&self, _lba: u64, _n: u16, out: &mut [u8]) -> Result<(), BlockIoError> {
        out.fill(0);
        Ok(())
    }
    fn write(&self, _lba: u64, _n: u16, _data: &[u8]) -> Result<(), BlockIoError> {
        Ok(())
    }
    fn flush(&self) -> Result<(), BlockIoError> {
        // The driver's own bookkeeping of a synchronous request.
        let _ = Recorder::object(&self.queue.own, &self.queue.made);
        Ok(())
    }
    fn has_real_flush(&self) -> bool {
        true
    }
    fn queue(&self) -> Option<Arc<dyn BlockQueue>> {
        Some(self.queue.clone())
    }
}

/// A request goes to the driver in the submitter's domain and is finished, or
/// given up, in another. All that the driver allocates in those calls is
/// shared.
fn smoke_request_is_finished_elsewhere() -> TestResult {
    use crate::disk_policy::{DiskPolicy, __set_policy_for_test};
    const DISK: &str = "domsd1";
    let own = Arc::new(AtomicUsize::new(0));
    let made = Arc::new(AtomicUsize::new(0));
    let recorder = Arc::new(Recorder {
        own: own.clone(),
        made: made.clone(),
    });
    crate::register_block_device(
        DISK,
        narf_lib::tcb_arena::TcbArc::new(RecorderDisk { queue: recorder }),
    );
    __set_policy_for_test(Some(DiskPolicy::All));
    let requests = {
        // A filesystem's worker.
        let _submitter = BuiltinDomainScope::enter(DomainId::DRIVER_1);
        crate::find_block_device(DISK).and_then(|disk| {
            let queue = disk.queue()?;
            let flushed = disk.flush();
            Some((queue.flush(), queue.flush(), flushed))
        })
    };
    let result = {
        let _finisher = BuiltinDomainScope::enter(DomainId::USERSPACE_K);
        requests.map(|(first, given_up, flushed)| {
            drop(given_up);
            (narf_scheduler::block_on_spin(first), flushed)
        })
    };
    __set_policy_for_test(None);
    crate::unregister_block_device(DISK);
    let Some((flush, flushed)) = result else {
        return TestResult::Fail("the disk has no queue");
    };
    if flush.is_err() || flushed.is_err() {
        return TestResult::Fail("a flush failed");
    }
    if made.load(Ordering::Relaxed) < 3 {
        return TestResult::Fail("the requests did not reach the driver");
    }
    if own.load(Ordering::Relaxed) != 0 {
        return TestResult::Fail("a driver's request is its submitter's own memory");
    }
    TestResult::Pass
}
kernel_test_in!("block/domains", smoke_request_is_finished_elsewhere);

/// A table that is loaded in the control device's domain maps the reads of a
/// system call, which also drops the last reference to it.
fn smoke_mapped_table_of_another_domain() -> TestResult {
    const DISK: &str = "domsd2";
    crate::register_block_device(DISK, image_disk());
    let entry = crate::block_devices()
        .into_iter()
        .find(|entry| entry.name == DISK);
    let Some(entry) = entry else {
        return TestResult::Fail("the disk is not there");
    };
    let table = {
        let _control = BuiltinDomainScope::enter(DomainId::DRIVER_1);
        let lookup = |_: &str| -> Result<narf_lib::tcb_arena::TcbArc<TableDevice>, i32> {
            Ok(TableDevice::new(
                entry.dev.clone(),
                entry.name,
                0x801,
                entry.dev_id,
            ))
        };
        let mut table = TableBuilder::new(true, &lookup);
        // Two targets, so that the table's lists grow.
        table
            .add_target("linear", 0, 4, "domsd2 4")
            .and_then(|()| table.add_target("linear", 4, 4, "domsd2 0"))
            .and_then(|()| table.complete())
            .map(shared_arc)
    };
    let _task = BuiltinDomainScope::enter(DomainId::USERSPACE_K);
    let mut sector = [0u8; 512];
    let read = table.as_ref().map(|table| table.read(0, &mut sector));
    crate::unregister_block_device(DISK);
    let (Ok(mapped), Ok(read)) = (&table, read) else {
        return TestResult::Fail("the table was refused");
    };
    if !mapped.devices().iter().all(|device| is_shared(&**device)) {
        return TestResult::Fail("a table's device is the loader's own memory");
    }
    if read.is_err() || sector != [0xc3; 512] {
        return TestResult::Fail("the mapping does not read its disk");
    }
    drop(table);
    TestResult::Pass
}
kernel_test_in!("block/domains", smoke_mapped_table_of_another_domain);

/// A volume key stays in KEYS memory. It is handed over from the memory of the
/// domain that loads the table, used in the domains that read and write the
/// volume, and wiped wherever the mapping is dropped.
fn smoke_volume_key_never_leaves_keys() -> TestResult {
    // One with a key for the IVs besides that of the cipher.
    for (spec, key_size) in [("aes-xts-plain64", 64), ("aes:64-cbc-lmk", 1040)] {
        let mut sector = [0x3cu8; 512];
        let engine = {
            let _loader = BuiltinDomainScope::enter(DomainId::DRIVER_2);
            let key: Vec<u8> = (0..key_size).map(|i| (i * 7) as u8).collect();
            let Ok(mut engine) = CryptEngine::prepare(spec, key_size, CryptOptions::default())
            else {
                continue;
            };
            if engine.set_key(&key).is_err() {
                return TestResult::Fail("the loader's key was refused");
            }
            // A buffer that KEYS cannot reach.
            let mut own = sector.to_vec();
            if engine.crypt(Dir::Encrypt, 8, &mut own).is_err() {
                return TestResult::Fail("the loader's buffer was not encrypted");
            }
            sector.copy_from_slice(&own);
            engine
        };
        if sector == [0x3c; 512] {
            return TestResult::Fail("the sector was not encrypted");
        }
        let _task = BuiltinDomainScope::enter(DomainId::USERSPACE_K);
        let result = engine.crypt(Dir::Decrypt, 8, &mut sector);
        drop(engine);
        if result.is_err() || sector != [0x3c; 512] {
            return TestResult::Fail("another domain did not get the plaintext back");
        }
        if narf_lib::assert::current_domain() != DomainId::USERSPACE_K {
            return TestResult::Fail("the drop of the key left its scope open");
        }
    }
    TestResult::Pass
}
kernel_test_in!("block/domains", smoke_volume_key_never_leaves_keys);
