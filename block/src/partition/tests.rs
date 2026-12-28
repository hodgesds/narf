// SPDX-License-Identifier: GPL-2.0-or-later
// SPDX-FileCopyrightText: NARF contributors
// Linux kernel credits: see LICENSES.md.

//! DOS partition tables with logical partitions, and changes to the
//! partitions of a registered disk.

use narf_lib::tcb_arena::TcbArc;
use alloc::vec::Vec;
use core::sync::atomic::{AtomicBool, Ordering};

use narf_kernel_test::{kernel_test_in, TestResult};
use narf_lib::sync::IrqSafeSpinLock;

use super::{drop_partitions, scan_and_register_partitions, PartitionError, ScanError};
use crate::registry::{
    __reset_for_test, __restore_for_test, __snapshot_for_test, block_devices, find_block_device,
    register_block_device, BlockDeviceSync, BlockIoError, PartitionChange, RegisteredBlockDevice,
};

const DISK: &str = "ptdisk0";
const SIGNATURE: u32 = 0x1234_abcd;

macro_rules! check {
    ($cond:expr, $msg:literal) => {
        if !$cond {
            return Err($msg);
        }
    };
}

/// A disk of `blocks` blocks, each filled with its own number.
struct Disk {
    bytes: IrqSafeSpinLock<Vec<u8>>,
    block_size: u32,
    failing: AtomicBool,
}

impl Disk {
    fn new(blocks: usize, block_size: u32) -> TcbArc<Self> {
        let mut bytes = alloc::vec![0u8; blocks * block_size as usize];
        for (i, block) in bytes.chunks_mut(block_size as usize).enumerate() {
            block.fill(i as u8);
        }
        TcbArc::new(Self {
            bytes: IrqSafeSpinLock::new(bytes),
            block_size,
            failing: AtomicBool::new(false),
        })
    }

    /// Make block `at` a partition table of `entries`: type, start, length.
    fn put_table(&self, at: usize, entries: &[(u8, u32, u32)]) {
        let size = self.block_size as usize;
        let mut bytes = self.bytes.lock();
        let block = &mut bytes[at * size..][..size];
        block.fill(0);
        block[440..444].copy_from_slice(&SIGNATURE.to_le_bytes());
        for (slot, (kind, start, blocks)) in entries.iter().enumerate() {
            let entry = &mut block[446 + slot * 16..][..16];
            entry[4] = *kind;
            entry[8..12].copy_from_slice(&start.to_le_bytes());
            entry[12..16].copy_from_slice(&blocks.to_le_bytes());
        }
        block[510..512].copy_from_slice(&[0x55, 0xaa]);
    }

    fn range(&self, lba: u64, n: u16) -> Result<core::ops::Range<usize>, BlockIoError> {
        if self.failing.load(Ordering::Relaxed) {
            return Err(BlockIoError::DriverError);
        }
        let from = lba as usize * self.block_size as usize;
        let to = from + usize::from(n) * self.block_size as usize;
        if to > self.bytes.lock().len() {
            return Err(BlockIoError::OutOfRange);
        }
        Ok(from..to)
    }
}

impl BlockDeviceSync for Disk {
    fn lba_size(&self) -> u32 {
        self.block_size
    }
    fn capacity(&self) -> u64 {
        self.bytes.lock().len() as u64 / u64::from(self.block_size)
    }
    fn read(&self, lba: u64, n: u16, out: &mut [u8]) -> Result<(), BlockIoError> {
        let range = self.range(lba, n)?;
        out[..range.len()].copy_from_slice(&self.bytes.lock()[range]);
        Ok(())
    }
    fn write(&self, lba: u64, n: u16, data: &[u8]) -> Result<(), BlockIoError> {
        let range = self.range(lba, n)?;
        let len = range.len();
        self.bytes.lock()[range].copy_from_slice(&data[..len]);
        Ok(())
    }
}

/// Run `test` with an otherwise empty registry.
fn with_registry(test: fn() -> Result<(), &'static str>) -> TestResult {
    let saved = __snapshot_for_test();
    __reset_for_test();
    let result = test();
    __restore_for_test(saved);
    match result {
        Ok(()) => TestResult::Pass,
        Err(why) => TestResult::Fail(why),
    }
}

fn entry(name: &str) -> Option<RegisteredBlockDevice> {
    block_devices().into_iter().find(|e| e.name == name)
}

fn disk(name: &str) -> Result<RegisteredBlockDevice, PartitionError> {
    entry(name).ok_or(PartitionError::NoDevice)
}

fn rescan(name: &str) -> Result<(PartitionChange, Option<BlockIoError>), PartitionError> {
    super::rescan(&disk(name)?)
}

fn add_partition(
    name: &str,
    partno: u32,
    start: u64,
    blocks: u64,
) -> Result<PartitionChange, PartitionError> {
    super::add_partition(&disk(name)?, partno, start, blocks)
}

fn delete_partition(name: &str, partno: u32) -> Result<PartitionChange, PartitionError> {
    super::delete_partition(&disk(name)?, partno)
}

fn resize_partition(
    name: &str,
    partno: u32,
    start: u64,
    blocks: u64,
) -> Result<(), PartitionError> {
    super::resize_partition(&disk(name)?, partno, start, blocks)
}

/// Name, start, length and PARTUUID of every partition, in registry order.
fn partitions() -> Vec<(&'static str, u64, u64, alloc::string::String)> {
    block_devices()
        .into_iter()
        .filter_map(|e| {
            let window = e.window?;
            Some((
                e.name,
                window.start(),
                window.blocks(),
                e.partition?.partuuid,
            ))
        })
        .collect()
}

fn listed(expected: &[(&str, u64, u64, &str)]) -> bool {
    let found = partitions();
    found.len() == expected.len()
        && found
            .iter()
            .zip(expected)
            .all(|(f, e)| (f.0, f.1, f.2, f.3.as_str()) == *e)
}

fn logical_partitions() -> Result<(), &'static str> {
    let disk = Disk::new(4096, 512);
    disk.put_table(
        0,
        &[
            (0x83, 64, 100),
            (0x0f, 1000, 2000),
            // Starts past the end of the disk.
            (0x83, 5000, 10),
            // Type 0 is a partition to Linux as long as it has a size.
            (0, 200, 10),
        ],
    );
    disk.put_table(1000, &[(0x83, 63, 100), (0x05, 500, 600)]);
    disk.put_table(1500, &[(0x82, 1, 10), (0x05, 800, 100)]);
    // Nothing but a link here.
    disk.put_table(1800, &[(0, 0, 0), (0x85, 900, 1000)]);
    // One that runs past the disk, and garbage in the last two entries.
    disk.put_table(
        1900,
        &[
            (0x83, 8, 3000),
            (0, 0, 0),
            (0x6f, 10, 5000),
            (0x20, 0xffff_0000, 1),
        ],
    );
    register_block_device(DISK, disk.clone());
    let report = scan_and_register_partitions(disk.clone(), DISK).map_err(|_| "scan")?;
    check!(
        !report.is_gpt && report.registered.len() == 6,
        "report of the scan"
    );
    check!(
        listed(&[
            ("ptdisk0p1", 64, 100, "1234abcd-01"),
            // Only the room for a boot loader of the extended partition.
            ("ptdisk0p2", 1000, 2, ""),
            ("ptdisk0p4", 200, 10, "1234abcd-04"),
            ("ptdisk0p5", 1063, 100, "1234abcd-05"),
            ("ptdisk0p6", 1501, 10, "1234abcd-06"),
            ("ptdisk0p7", 1908, 2188, "1234abcd-07"),
        ]),
        "logical partitions"
    );
    let mut out = [0u8; 512];
    let logical = find_block_device("ptdisk0p5").ok_or("partition 5")?;
    check!(
        logical.read(2, 1, &mut out).is_ok() && out[0] == (1065 % 256) as u8,
        "read of a logical partition"
    );
    check!(
        crate::find_by_partuuid("1234ABCD-06").is_some_and(|e| e.name == "ptdisk0p6"),
        "lookup by PARTUUID"
    );
    drop(logical);

    // A chain that links to itself ends, with every number used up.
    disk.put_table(1000, &[(0x83, 1, 1), (0x05, 0, 1)]);
    let report = scan_and_register_partitions(disk.clone(), DISK).map_err(|_| "rescan")?;
    check!(
        report.registered.last().is_some_and(|n| n == "ptdisk0p255"),
        "a chain without end"
    );
    disk.put_table(1000, &[(0, 0, 0), (0x05, 0, 1)]);
    let report = scan_and_register_partitions(disk, DISK).map_err(|_| "rescan")?;
    check!(report.registered.len() == 3, "a chain without partitions");
    Ok(())
}
fn smoke_partition_logical() -> TestResult {
    with_registry(logical_partitions)
}
kernel_test_in!("block/partition", smoke_partition_logical);

fn block_sizes_and_signatures() -> Result<(), &'static str> {
    // Tables count in the disk's blocks, whatever their size.
    let disk = Disk::new(256, 4096);
    disk.put_table(0, &[(0x05, 16, 200)]);
    disk.put_table(16, &[(0x83, 4, 32)]);
    register_block_device(DISK, disk.clone());
    scan_and_register_partitions(disk.clone(), DISK).map_err(|_| "scan")?;
    check!(
        listed(&[
            ("ptdisk0p1", 16, 1, ""),
            ("ptdisk0p5", 20, 32, "1234abcd-05"),
        ]),
        "4096-byte blocks"
    );
    // A boot sector has the signature as well, but no boot indicators.
    disk.bytes.lock()[446] = 0x20;
    let (change, _) = rescan(DISK).map_err(|_| "rescan of a boot sector")?;
    check!(
        partitions().is_empty() && !change.table,
        "a boot sector taken for a table"
    );
    // Linux knows that of a FAT filesystem.
    disk.bytes.lock()[14..22].copy_from_slice(&[1, 0, 2, 0, 2, 0, 0, 0xf8]);
    let (change, _) = rescan(DISK).map_err(|_| "rescan of a FAT boot sector")?;
    check!(
        partitions().is_empty() && change.table,
        "a FAT boot sector not recognized"
    );
    // Neither is a protective MBR whose GPT is not where it says.
    disk.put_table(0, &[(0xee, 2, 100), (0x83, 16, 8)]);
    rescan(DISK).map_err(|_| "rescan of a protective MBR")?;
    check!(
        partitions().is_empty(),
        "a protective MBR taken for a table"
    );
    Ok(())
}

/// Tables on disks whose blocks are above the page: the DOS one, and a GPT
/// whose header is in block 1, whose entries lie in blocks and whose
/// partitions are counted in them.
fn tables_in_large_blocks() -> Result<(), &'static str> {
    for block_size in [8192u32, 16384, 32768, 65536] {
        let size = block_size as usize;
        let disk = Disk::new(16, block_size);
        disk.put_table(0, &[(0x05, 4, 8)]);
        disk.put_table(4, &[(0x83, 1, 3)]);
        register_block_device(DISK, disk.clone());
        scan_and_register_partitions(disk.clone(), DISK).map_err(|_| "scan of a DOS table")?;
        check!(
            listed(&[("ptdisk0p1", 4, 1, ""), ("ptdisk0p5", 5, 3, "1234abcd-05"),]),
            "a DOS table in large blocks"
        );

        disk.put_table(0, &[(0xee, 1, 15)]);
        {
            let mut bytes = disk.bytes.lock();
            let header = &mut bytes[size..][..size];
            header.fill(0);
            header[..8].copy_from_slice(b"EFI PART");
            header[8..12].copy_from_slice(&0x0001_0000u32.to_le_bytes());
            header[12..16].copy_from_slice(&92u32.to_le_bytes());
            header[72..80].copy_from_slice(&2u64.to_le_bytes());
            header[80..84].copy_from_slice(&128u32.to_le_bytes());
            header[84..88].copy_from_slice(&128u32.to_le_bytes());
            // 16 KiB of entries, the second of them in use.
            let entries = &mut bytes[2 * size..][..128 * 128];
            entries.fill(0);
            let entry = &mut entries[128..][..128];
            entry[..32].fill(0x11);
            entry[32..40].copy_from_slice(&6u64.to_le_bytes());
            entry[40..48].copy_from_slice(&9u64.to_le_bytes());
        }
        let report = scan_and_register_partitions(disk.clone(), DISK).map_err(|_| "GPT scan")?;
        let uuid = "11111111-1111-1111-1111-111111111111";
        check!(
            report.is_gpt && listed(&[("ptdisk0p2", 6, 4, uuid)]),
            "a GPT in large blocks"
        );
        let partition = find_block_device("ptdisk0p2").ok_or("no partition")?;
        let mut block = alloc::vec![0u8; size];
        partition.read(1, 1, &mut block).map_err(|_| "read")?;
        check!(
            partition.lba_size() == block_size && block.iter().all(|&b| b == 7),
            "a block of a partition"
        );
    }
    Ok(())
}
fn smoke_partition_tables_in_large_blocks() -> TestResult {
    with_registry(tables_in_large_blocks)
}
kernel_test_in!("block/partition", smoke_partition_tables_in_large_blocks);

/// A disk whose block size no disk has is not registered.
fn odd_block_sizes() -> Result<(), &'static str> {
    for block_size in [0, 3, 256, 520, 0x2_0000, 0x10_0000] {
        let disk = TcbArc::new(Disk {
            bytes: IrqSafeSpinLock::new(alloc::vec![0u8; 8192]),
            block_size,
            failing: AtomicBool::new(false),
        });
        register_block_device(DISK, disk);
        check!(entry(DISK).is_none(), "an impossible disk was registered");
    }
    Ok(())
}
fn smoke_partition_odd_block_sizes_not_registered() -> TestResult {
    with_registry(odd_block_sizes)
}
kernel_test_in!(
    "block/partition",
    smoke_partition_odd_block_sizes_not_registered
);

fn smoke_partition_block_sizes_and_signatures() -> TestResult {
    with_registry(block_sizes_and_signatures)
}
kernel_test_in!(
    "block/partition",
    smoke_partition_block_sizes_and_signatures
);

fn table_reread() -> Result<(), &'static str> {
    let disk = Disk::new(1024, 512);
    disk.put_table(0, &[(0x83, 64, 100), (0x83, 200, 100)]);
    register_block_device(DISK, disk.clone());
    scan_and_register_partitions(disk.clone(), DISK).map_err(|_| "scan")?;
    register_block_device("ptother0", Disk::new(8, 512));
    let first = entry("ptdisk0p1").ok_or("partition 1")?;
    let other = entry("ptother0").ok_or("other disk")?;
    check!(
        (first.minor, other.minor) == (1, 3),
        "minors in order of registration"
    );
    let (name, id) = (first.name, first.dev_id);

    // `first` holds the partition.
    disk.put_table(0, &[(0x83, 64, 50)]);
    check!(
        rescan(DISK).err() == Some(PartitionError::Busy) && partitions().len() == 2,
        "rescan with a partition in use"
    );
    drop(first);
    let (change, error) = rescan(DISK).map_err(|_| "rescan")?;
    check!(
        change.removed.len() == 2 && change.added.len() == 1 && error.is_none(),
        "what the rescan did"
    );
    check!(change.table, "a table that was read");
    drop(change);
    check!(
        listed(&[("ptdisk0p1", 64, 50, "1234abcd-01")]),
        "the new table"
    );
    let again = entry("ptdisk0p1").ok_or("partition 1 again")?;
    check!(
        core::ptr::eq(again.name, name) && again.dev_id != id && again.minor == 1,
        "one name, a new registration"
    );
    check!(
        entry("ptother0").is_some_and(|e| e.minor == other.minor),
        "another disk's minor changed"
    );
    drop(again);

    // Unreadable: the partitions go and the error is told.
    disk.failing.store(true, Ordering::Relaxed);
    let (change, error) = rescan(DISK).map_err(|_| "rescan of a failing disk")?;
    check!(
        error == Some(BlockIoError::DriverError) && !change.table && partitions().is_empty(),
        "a table that cannot be read"
    );
    disk.failing.store(false, Ordering::Relaxed);
    check!(
        rescan("ptnone0").err() == Some(PartitionError::NoDevice),
        "rescan of no disk"
    );
    rescan(DISK).map_err(|_| "last rescan")?;
    check!(
        rescan("ptdisk0p1").err() == Some(PartitionError::NoDevice),
        "rescan of a partition"
    );
    let held = find_block_device("ptdisk0p1").ok_or("partition 1")?;
    let change = drop_partitions(DISK);
    check!(
        change.removed.len() == 1 && partitions().is_empty() && held.capacity() == 50,
        "partitions of a disk that goes away"
    );
    rescan(DISK).map_err(|_| "rescan before the disk goes")?;
    check!(partitions().len() == 1, "partitions of the disk");
    crate::unregister_block_device(DISK);
    check!(partitions().is_empty(), "a partition outlived its disk");
    Ok(())
}
fn smoke_partition_table_reread() -> TestResult {
    with_registry(table_reread)
}
kernel_test_in!("block/partition", smoke_partition_table_reread);

fn single_partitions() -> Result<(), &'static str> {
    let disk = Disk::new(1024, 512);
    register_block_device(DISK, disk.clone());
    let refused = |partno, start, blocks| add_partition(DISK, partno, start, blocks).err();
    check!(add_partition(DISK, 3, 100, 100).is_ok(), "add");
    check!(
        refused(3, 500, 10) == Some(PartitionError::Busy)
            && refused(4, 199, 10) == Some(PartitionError::Busy)
            && refused(4, 50, 200) == Some(PartitionError::Busy),
        "a number or blocks in use"
    );
    check!(
        refused(4, 1000, 25) == Some(PartitionError::Invalid)
            && refused(4, u64::MAX, 2) == Some(PartitionError::Invalid)
            && refused(4, 300, 0) == Some(PartitionError::Invalid)
            && refused(0, 300, 10) == Some(PartitionError::Invalid)
            && refused(256, 300, 10) == Some(PartitionError::Invalid),
        "a range or number that cannot be"
    );
    check!(add_partition(DISK, 1, 200, 100).is_ok(), "add next to it");

    // Resized while held, and the holder sees it.
    let held = find_block_device("ptdisk0p3").ok_or("partition 3")?;
    let mut out = [0u8; 512];
    check!(
        resize_partition(DISK, 3, 100, 50).is_ok()
            && held.capacity() == 50
            && held.read(49, 1, &mut out).is_ok()
            && held.read(50, 1, &mut out) == Err(BlockIoError::OutOfRange),
        "resize"
    );
    check!(
        resize_partition(DISK, 3, 101, 50) == Err(PartitionError::Invalid)
            && resize_partition(DISK, 3, 100, 101) == Err(PartitionError::Busy)
            && resize_partition(DISK, 1, 200, 825) == Err(PartitionError::Invalid)
            && resize_partition(DISK, 2, 100, 50) == Err(PartitionError::NoDevice),
        "resizes that cannot be"
    );
    check!(
        resize_partition(DISK, 1, 200, 824).is_ok(),
        "resize to the end of the disk"
    );
    check!(
        delete_partition(DISK, 3).err() == Some(PartitionError::Busy)
            && delete_partition(DISK, 2).err() == Some(PartitionError::NoDevice),
        "delete of a partition in use, or of none"
    );
    drop(held);
    check!(
        delete_partition(DISK, 3).is_ok_and(|c| c.removed.len() == 1)
            && listed(&[("ptdisk0p1", 200, 824, "")]),
        "delete"
    );
    Ok(())
}
fn smoke_partition_single_changes() -> TestResult {
    with_registry(single_partitions)
}
kernel_test_in!("block/partition", smoke_partition_single_changes);

/// A partition that alone may be written cannot take in what is beside it.
fn protected_growth() -> Result<(), &'static str> {
    use crate::disk_policy::{
        DiskPolicy, __designate_for_test, __reset_root_for_test, __set_policy_for_test,
    };
    struct Reset;
    impl Drop for Reset {
        fn drop(&mut self) {
            __reset_root_for_test();
            __set_policy_for_test(None);
        }
    }

    let _reset = Reset;
    __reset_root_for_test();
    __set_policy_for_test(Some(DiskPolicy::RootRw));
    register_block_device(DISK, Disk::new(1024, 512));
    let change = add_partition(DISK, 1, 100, 100).map_err(|_| "add")?;
    check!(change.added.len() == 1, "partition 1");
    let devices = crate::registry::block_devices();
    let root = devices
        .iter()
        .find(|e| e.name == change.added[0].name)
        .ok_or("partition 1")?;
    __designate_for_test(root.dev_id);
    check!(
        root.dev.write(99, 1, &[0; 512]).is_ok(),
        "write to the root partition"
    );
    check!(
        resize_partition(DISK, 1, 100, 101) == Err(PartitionError::Protected)
            && resize_partition(DISK, 1, 100, 50).is_ok()
            && resize_partition(DISK, 1, 100, 100) == Err(PartitionError::Protected),
        "growth of the root partition"
    );
    add_partition(DISK, 2, 300, 100).map_err(|_| "add another")?;
    check!(
        resize_partition(DISK, 2, 300, 200).is_ok(),
        "growth of a partition that is read-only"
    );
    Ok(())
}

/// A partition that `BLKPG` made does not become the writable boot-log stick,
/// which is looked for when userspace runs already.
fn log_stick_not_from_blkpg() -> Result<(), &'static str> {
    use crate::disk_policy::{
        trust_boot_medium, write_allowed, DiskPolicy, __reset_root_for_test, __set_policy_for_test,
    };
    const STICK: &str = "usb-msc90";
    struct Reset;
    impl Drop for Reset {
        fn drop(&mut self) {
            __set_policy_for_test(None);
        }
    }

    let _reset = Reset;
    __reset_root_for_test();
    __set_policy_for_test(Some(DiskPolicy::RootRw));
    register_block_device(STICK, Disk::new(1024, 512));
    add_partition(STICK, 1, 100, 100).map_err(|_| "add")?;
    let disk = crate::registry::disk_of("usb-msc90p1").ok_or("the partition")?;
    trust_boot_medium("usb-msc90p1", disk);
    check!(!write_allowed("usb-msc90p1"), "a window of the user's");
    Ok(())
}
fn smoke_partition_log_stick_not_from_blkpg() -> TestResult {
    with_registry(log_stick_not_from_blkpg)
}
kernel_test_in!("block/partition", smoke_partition_log_stick_not_from_blkpg);

fn smoke_partition_protected_growth() -> TestResult {
    with_registry(protected_growth)
}
kernel_test_in!("block/partition", smoke_partition_protected_growth);

/// The scan reads by the block sizes Linux's `blk_validate_block_size` takes,
/// and makes no buffer for any other.
fn smoke_block_partition_scan_checks_block_size() -> TestResult {
    let scan = |block_size: u32| {
        let disk = TcbArc::new(Disk {
            bytes: IrqSafeSpinLock::new(alloc::vec![0u8; 65536]),
            block_size,
            failing: AtomicBool::new(false),
        });
        scan_and_register_partitions(disk, DISK)
    };
    for size in [0, 1, 3, 256, 520, 0x2_0000, 0x10_0000, u32::MAX] {
        if scan(size) != Err(ScanError::Mbr(BlockIoError::DriverError)) {
            return TestResult::Fail("a block size the scan does not take was not refused");
        }
    }
    for size in [512, 1024, 2048, 4096, 8192, 16384, 32768, 65536] {
        // All zeroes, so there is no table; but the block was read.
        if !matches!(scan(size), Err(ScanError::MbrSignature(_))) {
            return TestResult::Fail("a supported block size was not read");
        }
    }
    TestResult::Pass
}
kernel_test_in!(
    "block/partition",
    smoke_block_partition_scan_checks_block_size
);
