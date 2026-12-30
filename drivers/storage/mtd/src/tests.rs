// SPDX-License-Identifier: GPL-2.0-or-later
// SPDX-FileCopyrightText: NARF contributors
// Linux kernel credits: see LICENSES.md.

//! Smokes for the MTD core. Expectations come from the Linux
//! behaviour each module cites (`mtdcore.c` checks, `mtdpart.c`
//! `allocate_partition()` rules, `cmdlinepart.c` grammar,
//! `ofpart_core.c` layouts). Every smoke snapshots the registry and
//! restores it, so devices a boot path registered survive.

use alloc::string::String;
use alloc::sync::Arc;
use alloc::vec;
use alloc::vec::Vec;
use core::sync::atomic::{AtomicU32, Ordering};

use narf_bus::of_cpu::FdtBuilder;
use narf_filesystem::sysfs::{get_or_create_child, Kobject};
use narf_filesystem::{FsError, IoctlContext};
use narf_kernel_test::{kernel_test_in, kt_assert, kt_assert_eq, TestResult};
use narf_lib::sync::IrqSafeSpinLock;

use crate::cmdlinepart::{self, CmdlineError};
use crate::partitions::{
    self, MtdPartition, ParserData, MTDPART_OFS_APPEND, MTDPART_OFS_NXTBLK, MTDPART_OFS_RETAIN,
    MTDPART_SIZ_FULL,
};
use crate::registry::{self, MtdUser};
use crate::{chardev, class, mtdblock, procfs};
use crate::{
    mtdram, EccReport, EraseRegion, MtdError, MtdGeometry, MtdInfo, MtdOps, MtdType, OobMode,
    OobReadOps, MTD_CAP_NANDFLASH, MTD_CAP_ROM, MTD_POWERUP_LOCK, MTD_WRITEABLE,
};

struct RegistryGuard(Option<registry::Snapshot>);

impl RegistryGuard {
    fn new() -> Self {
        let snap = registry::__snapshot_for_test();
        registry::__reset_for_test();
        Self(Some(snap))
    }
}

impl Drop for RegistryGuard {
    fn drop(&mut self) {
        if let Some(s) = self.0.take() {
            registry::__restore_for_test(s);
        }
    }
}

/// NOR with honest semantics: program ANDs, erase resets whole
/// blocks to 0xff and refuses unaligned ranges; one block can be set
/// to fail erase.
#[derive(Debug)]
struct NorFake {
    data: IrqSafeSpinLock<Vec<u8>>,
    erasesize: u32,
    bad_erase_at: Option<u64>,
}

impl NorFake {
    fn new(size: usize, erasesize: u32) -> Self {
        Self {
            data: IrqSafeSpinLock::new(vec![0xff; size]),
            erasesize,
            bad_erase_at: None,
        }
    }
}

impl MtdOps for NorFake {
    fn read(&self, from: u64, buf: &mut [u8]) -> Result<EccReport, MtdError> {
        let d = self.data.lock();
        let f = from as usize;
        buf.copy_from_slice(d.get(f..f + buf.len()).ok_or(MtdError::Invalid)?);
        Ok(EccReport::default())
    }
    fn write(&self, to: u64, buf: &[u8]) -> Result<(), MtdError> {
        let mut d = self.data.lock();
        let t = to as usize;
        for (dst, src) in d
            .get_mut(t..t + buf.len())
            .ok_or(MtdError::Invalid)?
            .iter_mut()
            .zip(buf)
        {
            *dst &= *src;
        }
        Ok(())
    }
    fn erase(&self, addr: u64, len: u64) -> Result<(), MtdError> {
        let es = self.erasesize as u64;
        if addr % es != 0 || len % es != 0 {
            return Err(MtdError::Invalid);
        }
        let mut blk = addr;
        while blk < addr + len {
            if Some(blk) == self.bad_erase_at {
                return Err(MtdError::EraseFailed { fail_addr: blk });
            }
            let mut d = self.data.lock();
            d[blk as usize..(blk + es) as usize].fill(0xff);
            blk += es;
        }
        Ok(())
    }
}

fn nor(name: &str, size: u64, erasesize: u32) -> Arc<MtdInfo> {
    MtdInfo::new_master(
        name,
        MtdGeometry::nor(size, erasesize),
        Arc::new(NorFake::new(size as usize, erasesize)),
    )
    .expect("valid NOR geometry")
}

// ── Registry ────────────────────────────────────────────────────────

static ADDS: AtomicU32 = AtomicU32::new(0);
static REMOVES: AtomicU32 = AtomicU32::new(0);

fn count_add(_: &Arc<MtdInfo>) {
    ADDS.fetch_add(1, Ordering::Relaxed);
}
fn count_remove(_: &Arc<MtdInfo>) {
    REMOVES.fetch_add(1, Ordering::Relaxed);
}

fn smoke_mtd_registry_numbers_like_idr_and_notifies_users() -> TestResult {
    let _g = RegistryGuard::new();
    ADDS.store(0, Ordering::Relaxed);
    REMOVES.store(0, Ordering::Relaxed);
    let a = nor("a", 64 * 1024, 4096);
    let b = nor("b", 64 * 1024, 4096);
    let c = nor("c", 64 * 1024, 4096);
    kt_assert_eq!(registry::add_device(&a), Ok(0));
    // A user sees devices already present.
    registry::register_user(MtdUser {
        name: "test-counter",
        add: count_add,
        remove: count_remove,
    });
    kt_assert_eq!(ADDS.load(Ordering::Relaxed), 1);
    kt_assert_eq!(registry::add_device(&b), Ok(1));
    kt_assert_eq!(ADDS.load(Ordering::Relaxed), 2);
    // The same record twice is refused.
    kt_assert_eq!(registry::add_device(&b), Err(MtdError::Busy));
    kt_assert_eq!(registry::del_device(&a), Ok(()));
    kt_assert_eq!(REMOVES.load(Ordering::Relaxed), 1);
    kt_assert_eq!(a.index(), -1);
    // Lowest free index is reused: c becomes mtd0.
    kt_assert_eq!(registry::add_device(&c), Ok(0));
    kt_assert!(registry::get(0).is_some_and(|d| Arc::ptr_eq(&d, &c)));
    kt_assert!(registry::get_by_name("b").is_some_and(|d| d.index() == 1));
    kt_assert_eq!(registry::count(), 2);
    registry::unregister_user("test-counter");
    // Unregistering reports every present device as removed.
    kt_assert_eq!(REMOVES.load(Ordering::Relaxed), 3);
    TestResult::Pass
}
kernel_test_in!(
    "drivers/storage/mtd",
    smoke_mtd_registry_numbers_like_idr_and_notifies_users
);

// ── Core checks ─────────────────────────────────────────────────────

fn smoke_mtd_core_checks_bounds_readonly_and_alignment() -> TestResult {
    let _g = RegistryGuard::new();
    let dev = nor("nor0", 64 * 1024, 4096);
    let mut buf = [0u8; 16];
    // Bounds: a read ending exactly at the end is fine, one byte
    // more is -EINVAL.
    kt_assert!(dev.read(64 * 1024 - 16, &mut buf).is_ok());
    kt_assert_eq!(dev.read(64 * 1024 - 15, &mut buf), Err(MtdError::Invalid));
    kt_assert_eq!(dev.read(u64::MAX, &mut buf), Err(MtdError::Invalid));
    // NOR program ANDs.
    kt_assert_eq!(dev.write(0, &[0x3c]), Ok(1));
    kt_assert_eq!(dev.write(0, &[0xc3]), Ok(1));
    kt_assert!(dev.read(0, &mut buf[..1]).is_ok());
    kt_assert_eq!(buf[0], 0x00);
    // Erase: -EINVAL past the end, the driver refuses misalignment,
    // len 0 is a no-op.
    kt_assert_eq!(dev.erase(64 * 1024, 4096), Err(MtdError::Invalid));
    kt_assert_eq!(dev.erase(16, 4096), Err(MtdError::Invalid));
    kt_assert_eq!(dev.erase(0, 0), Ok(()));
    kt_assert_eq!(dev.erase(0, 4096), Ok(()));
    kt_assert!(dev.read(0, &mut buf[..1]).is_ok());
    kt_assert_eq!(buf[0], 0xff);
    // Locking is optional: -EOPNOTSUPP from a driver without it.
    kt_assert_eq!(dev.lock(0, 4096), Err(MtdError::NotSupported));
    kt_assert_eq!(dev.block_isbad(0), Ok(false));
    kt_assert_eq!(dev.block_markbad(0), Err(MtdError::NotSupported));
    kt_assert_eq!(dev.block_isbad(64 * 1024), Err(MtdError::Invalid));
    TestResult::Pass
}
kernel_test_in!(
    "drivers/storage/mtd",
    smoke_mtd_core_checks_bounds_readonly_and_alignment
);

fn smoke_mtd_core_refuses_bad_master_geometry() -> TestResult {
    let ops: Arc<dyn MtdOps> = Arc::new(NorFake::new(8192, 4096));
    let mut g = MtdGeometry::nor(8192, 4096);
    g.writesize = 0;
    kt_assert!(MtdInfo::new_master("x", g, ops.clone()).is_err());
    let mut g = MtdGeometry::nor(8192, 0);
    g.flags = MTD_WRITEABLE; // erase size 0 without MTD_NO_ERASE
    kt_assert!(MtdInfo::new_master("x", g, ops.clone()).is_err());
    // Regions must tile the device.
    let mut g = MtdGeometry::nor(8192, 4096);
    g.erase_regions = vec![EraseRegion {
        offset: 0,
        erasesize: 4096,
        numblocks: 1,
    }];
    kt_assert!(MtdInfo::new_master("x", g, ops).is_err());
    TestResult::Pass
}
kernel_test_in!(
    "drivers/storage/mtd",
    smoke_mtd_core_refuses_bad_master_geometry
);

/// NAND-shaped fake: 2 KiB pages, 128 KiB blocks, page writes only,
/// reads report a programmable ECC result, block 1 is bad.
#[derive(Debug)]
struct NandFake {
    data: IrqSafeSpinLock<Vec<u8>>,
    report: IrqSafeSpinLock<EccReport>,
    bad: IrqSafeSpinLock<Vec<u64>>,
}

impl MtdOps for NandFake {
    fn read(&self, from: u64, buf: &mut [u8]) -> Result<EccReport, MtdError> {
        let d = self.data.lock();
        let f = from as usize;
        buf.copy_from_slice(&d[f..f + buf.len()]);
        Ok(*self.report.lock())
    }
    fn write(&self, to: u64, buf: &[u8]) -> Result<(), MtdError> {
        let mut d = self.data.lock();
        let t = to as usize;
        d[t..t + buf.len()].copy_from_slice(buf);
        Ok(())
    }
    fn erase(&self, _addr: u64, _len: u64) -> Result<(), MtdError> {
        Ok(())
    }
    fn has_bad_blocks(&self) -> bool {
        true
    }
    fn block_isbad(&self, ofs: u64) -> Result<bool, MtdError> {
        Ok(self.bad.lock().contains(&(ofs & !(128 * 1024 - 1))))
    }
    fn block_markbad(&self, ofs: u64) -> Result<(), MtdError> {
        self.bad.lock().push(ofs & !(128 * 1024 - 1));
        Ok(())
    }
}

fn nand(name: &str) -> (Arc<MtdInfo>, Arc<NandFake>) {
    let size = 8 * 128 * 1024u64;
    let ops = Arc::new(NandFake {
        data: IrqSafeSpinLock::new(vec![0xff; size as usize]),
        report: IrqSafeSpinLock::new(EccReport::default()),
        bad: IrqSafeSpinLock::new(vec![128 * 1024]),
    });
    let g = MtdGeometry {
        mtd_type: MtdType::NandFlash,
        flags: MTD_CAP_NANDFLASH,
        size,
        erasesize: 128 * 1024,
        writesize: 2048,
        writebufsize: 0,
        oobsize: 64,
        oobavail: 24,
        erase_regions: Vec::new(),
        ecc_strength: 8,
        ecc_step_size: 512,
        bitflip_threshold: 6,
    };
    let dev = MtdInfo::new_master(name, g, ops.clone()).expect("valid NAND geometry");
    (dev, ops)
}

fn smoke_mtd_core_ecc_status_and_stats_follow_mtdcore() -> TestResult {
    let _g = RegistryGuard::new();
    let (dev, ops) = nand("nand0");
    // Page writes only: unaligned is -EINVAL.
    kt_assert_eq!(dev.write(1, &[0u8; 2048]), Err(MtdError::Invalid));
    kt_assert_eq!(dev.write(0, &[0u8; 100]), Err(MtdError::Invalid));
    kt_assert_eq!(dev.write(2048, &[0x5a; 2048]), Ok(2048));
    let parts = partitions::add_partitions(&dev, &[MtdPartition::new("p", 0, MTDPART_SIZ_FULL)]);
    let Ok(parts) = parts else {
        return TestResult::Fail("partition add failed");
    };
    let part = &parts[0];
    let mut buf = [0u8; 2048];
    // Below the threshold: clean.
    *ops.report.lock() = EccReport {
        max_bitflips: 5,
        corrected: 5,
        failed: 0,
    };
    let st = part.read(2048, &mut buf);
    kt_assert!(st.is_ok_and(|s| !s.needs_scrub && s.max_bitflips == 5));
    kt_assert_eq!(buf[0], 0x5a);
    // At the threshold: -EUCLEAN equivalent, data still valid.
    *ops.report.lock() = EccReport {
        max_bitflips: 6,
        corrected: 6,
        failed: 0,
    };
    kt_assert!(part.read(2048, &mut buf).is_ok_and(|s| s.needs_scrub));
    // Uncorrectable: -EBADMSG after the data was transferred.
    buf.fill(0);
    *ops.report.lock() = EccReport {
        max_bitflips: 0,
        corrected: 0,
        failed: 1,
    };
    kt_assert_eq!(part.read(2048, &mut buf), Err(MtdError::EccFailed));
    kt_assert_eq!(buf[0], 0x5a);
    // Statistics land on the partition and its master.
    kt_assert_eq!(part.ecc_stats().corrected, 11);
    kt_assert_eq!(part.ecc_stats().failed, 1);
    kt_assert_eq!(dev.ecc_stats().corrected, 11);
    // The bad block scan at partition creation counted block 1.
    kt_assert_eq!(part.ecc_stats().badblocks, 1);
    kt_assert_eq!(part.block_isbad(128 * 1024), Ok(true));
    kt_assert_eq!(part.block_markbad(2 * 128 * 1024), Ok(()));
    kt_assert_eq!(part.ecc_stats().badblocks, 2);
    // A data-only OOB read falls back on the plain read hook.
    *ops.report.lock() = EccReport::default();
    let mut ops_rd = OobReadOps {
        mode: OobMode::Place,
        data: Some(&mut buf[..]),
        oob: None,
        ooboffs: 0,
        retlen: 0,
        oobretlen: 0,
    };
    kt_assert!(part.read_oob(2048, &mut ops_rd).is_ok());
    kt_assert_eq!(ops_rd.retlen, 2048);
    // OOB beyond the device's OOB area is -EINVAL before any driver
    // call; an in-range OOB read reaches the driver (-EOPNOTSUPP).
    let mut oob = [0u8; 8];
    let mut ops_oob = OobReadOps {
        mode: OobMode::Auto,
        data: None,
        oob: Some(&mut oob[..]),
        ooboffs: 24,
        retlen: 0,
        oobretlen: 0,
    };
    kt_assert_eq!(part.read_oob(0, &mut ops_oob), Err(MtdError::Invalid));
    ops_oob.ooboffs = 0;
    kt_assert_eq!(part.read_oob(0, &mut ops_oob), Err(MtdError::NotSupported));
    TestResult::Pass
}
kernel_test_in!(
    "drivers/storage/mtd",
    smoke_mtd_core_ecc_status_and_stats_follow_mtdcore
);

// ── Partitions ──────────────────────────────────────────────────────

fn smoke_mtd_partitions_follow_allocate_partition_rules() -> TestResult {
    let _g = RegistryGuard::new();
    let base = nor("base", 64 * 1024, 4096);
    let parts = [
        MtdPartition::new("boot", 0, 8192).read_only(),
        MtdPartition::new("env", MTDPART_OFS_APPEND, 4096),
        // Misaligned start: forced read-only.
        MtdPartition::new("odd", 12 * 1024 + 512, 4096),
        // Next erase block after "odd" (ends at 0x4200 -> 0x5000).
        MtdPartition::new("nxt", MTDPART_OFS_NXTBLK, 8192),
        // Retain 16 KiB at the end: 0x7000 .. 0xc000.
        MtdPartition::new("ret", MTDPART_OFS_RETAIN, 16 * 1024),
        // Runs past the end: truncated to 0xc000 .. 0x10000.
        MtdPartition::new("tail", 48 * 1024, 64 * 1024),
        // Starts past the end: kept, size 0, for stable numbering.
        MtdPartition::new("gone", 128 * 1024, 4096),
    ];
    let Ok(added) = partitions::add_partitions(&base, &parts) else {
        return TestResult::Fail("add_partitions failed");
    };
    kt_assert_eq!(added.len(), 7);
    let geo: Vec<(u64, u64, bool)> = added
        .iter()
        .map(|d| (d.offset_in_parent(), d.size(), d.is_writeable()))
        .collect();
    kt_assert_eq!(geo[0], (0, 8192, false));
    kt_assert_eq!(geo[1], (8192, 4096, true));
    kt_assert_eq!(geo[2], (12 * 1024 + 512, 4096, false));
    kt_assert_eq!(geo[3], (20 * 1024, 8192, true));
    kt_assert_eq!(geo[4], (28 * 1024, 20 * 1024, true));
    kt_assert_eq!(geo[5], (48 * 1024, 16 * 1024, true));
    kt_assert_eq!(geo[6], (0, 0, true));
    // Indices follow table order.
    kt_assert_eq!(added[3].index(), 3);
    // I/O lands at the partition offset; erase failures are
    // reported relative to the partition.
    let env = &added[1];
    kt_assert_eq!(env.write(0, &[0xa5]), Ok(1));
    let mut b = [0u8; 1];
    kt_assert!(base.read(8192, &mut b).is_ok());
    kt_assert_eq!(b[0], 0xa5);
    kt_assert_eq!(added[0].write(0, &[0]), Err(MtdError::ReadOnly));
    kt_assert_eq!(added[0].erase(0, 4096), Err(MtdError::ReadOnly));
    kt_assert_eq!(env.read(4096, &mut b), Err(MtdError::Invalid));
    // Removing the master's partitions frees every index.
    kt_assert_eq!(partitions::del_partitions(&base), 7);
    kt_assert_eq!(registry::count(), 0);
    TestResult::Pass
}
kernel_test_in!(
    "drivers/storage/mtd",
    smoke_mtd_partitions_follow_allocate_partition_rules
);

fn smoke_mtd_partition_erase_failure_and_regions() -> TestResult {
    let _g = RegistryGuard::new();
    // Boot-block NOR: 8 x 8 KiB, then 3 x 64 KiB (256 KiB).
    let size = 8 * 8192 + 3 * 65536;
    let ops = Arc::new(NorFake {
        data: IrqSafeSpinLock::new(vec![0xff; size]),
        erasesize: 8192,
        bad_erase_at: Some(3 * 65536),
    });
    let mut g = MtdGeometry::nor(size as u64, 65536);
    g.erase_regions = vec![
        EraseRegion {
            offset: 0,
            erasesize: 8192,
            numblocks: 8,
        },
        EraseRegion {
            offset: 65536,
            erasesize: 65536,
            numblocks: 3,
        },
    ];
    let Ok(base) = MtdInfo::new_master("bb", g, ops) else {
        return TestResult::Fail("region geometry refused");
    };
    kt_assert_eq!(base.master_erasesize_at(8192), 8192);
    kt_assert_eq!(base.master_erasesize_at(65536), 65536);
    kt_assert_eq!(base.check_erase_alignment(8192, 8192), Ok(()));
    kt_assert_eq!(
        base.check_erase_alignment(65536, 8192),
        Err(MtdError::Invalid)
    );
    kt_assert_eq!(base.check_erase_alignment(65536, 65536), Ok(()));
    let Ok(added) = partitions::add_partitions(
        &base,
        &[
            MtdPartition::new("small", 0, 16384),
            MtdPartition::new("span", 16384, 2 * 65536 - 16384),
            MtdPartition::new("big", MTDPART_OFS_APPEND, MTDPART_SIZ_FULL),
        ],
    ) else {
        return TestResult::Fail("add_partitions failed");
    };
    // Erase size: the biggest region the partition overlaps.
    kt_assert_eq!(added[0].erasesize(), 8192);
    kt_assert_eq!(added[1].erasesize(), 65536);
    // "span" reaches the 64 KiB region but starts at 16 KiB, which
    // is not a 64 KiB boundary: read-only, as in Linux.
    kt_assert!(!added[1].is_writeable());
    // "big" is the last two 64 KiB blocks (128 KiB .. 256 KiB).
    kt_assert_eq!(
        (added[2].offset_in_parent(), added[2].size()),
        (2 * 65536, 2 * 65536)
    );
    kt_assert!(added[2].is_writeable());
    // The block failing erase at master 192 KiB is 64 KiB into "big".
    kt_assert_eq!(
        added[2].erase(0, 2 * 65536),
        Err(MtdError::EraseFailed { fail_addr: 65536 })
    );
    TestResult::Pass
}
kernel_test_in!(
    "drivers/storage/mtd",
    smoke_mtd_partition_erase_failure_and_regions
);

// ── cmdlinepart ─────────────────────────────────────────────────────

fn smoke_mtd_cmdlinepart_grammar() -> TestResult {
    kt_assert_eq!(cmdlinepart::memparse("256k(x)"), (256 * 1024, "(x)"));
    kt_assert_eq!(cmdlinepart::memparse("0x100M@"), (0x100 << 20, "@"));
    kt_assert_eq!(cmdlinepart::memparse("010"), (8, ""));
    kt_assert_eq!(cmdlinepart::memparse("1G"), (1 << 30, ""));
    let Ok(defs) = cmdlinepart::parse("edb7312-nor:256k(ARMboot)ro,-(root);edb7312-nand:-(home)")
    else {
        return TestResult::Fail("Linux doc example refused");
    };
    kt_assert_eq!(defs.len(), 2);
    kt_assert_eq!(defs[0].mtd_id.as_str(), "edb7312-nor");
    kt_assert_eq!(defs[0].parts[0].name.as_str(), "ARMboot");
    kt_assert_eq!(defs[0].parts[0].mask_flags, MTD_WRITEABLE);
    kt_assert_eq!(defs[0].parts[1].size, cmdlinepart::SIZE_REMAINING);
    kt_assert_eq!(defs[1].parts[0].name.as_str(), "home");
    // An id containing ':' and a name containing ':' and ';'.
    let Ok(defs) = cmdlinepart::parse("spi0.0:x:1M(a:b;c)lk,1M@3M") else {
        return TestResult::Fail("id with ':' refused");
    };
    kt_assert_eq!(defs[0].mtd_id.as_str(), "spi0.0:x");
    kt_assert_eq!(defs[0].parts[0].name.as_str(), "a:b;c");
    kt_assert_eq!(defs[0].parts[0].mask_flags, MTD_POWERUP_LOCK);
    kt_assert_eq!(defs[0].parts[1].name.as_str(), "Partition_001");
    kt_assert_eq!(defs[0].parts[1].offset, 3 << 20);
    // Errors.
    kt_assert_eq!(cmdlinepart::parse("nomtdid"), Err(CmdlineError::NoMtdId));
    kt_assert_eq!(cmdlinepart::parse("d:0(x)"), Err(CmdlineError::ZeroSize));
    kt_assert_eq!(
        cmdlinepart::parse("d:1M(x"),
        Err(CmdlineError::UnclosedName)
    );
    kt_assert_eq!(
        cmdlinepart::parse("d:-,1M"),
        Err(CmdlineError::PartAfterFillUp)
    );
    kt_assert_eq!(
        cmdlinepart::parse("d:1M(x)q"),
        Err(CmdlineError::BadCharacter)
    );
    TestResult::Pass
}
kernel_test_in!("drivers/storage/mtd", smoke_mtd_cmdlinepart_grammar);

fn smoke_mtd_cmdlinepart_resolve_fits_the_device() -> TestResult {
    let Ok(defs) = cmdlinepart::parse("f:1M(a),1M(b),-(c);g:1M;f:64k(x),8M(y),1M(z)") else {
        return TestResult::Fail("parse failed");
    };
    // The later definition of "f" wins; y truncates at 2 MiB and z,
    // left with 0 bytes, is skipped.
    let Some(parts) = cmdlinepart::resolve(&defs, "f", 2 << 20) else {
        return TestResult::Fail("no definition for f");
    };
    kt_assert_eq!(parts.len(), 2);
    kt_assert_eq!(parts[0].name.as_str(), "x");
    kt_assert_eq!(
        (parts[1].offset, parts[1].size),
        (64 * 1024, (2 << 20) - 64 * 1024)
    );
    kt_assert!(cmdlinepart::resolve(&defs, "nothere", 1 << 20).is_none());
    TestResult::Pass
}
kernel_test_in!(
    "drivers/storage/mtd",
    smoke_mtd_cmdlinepart_resolve_fits_the_device
);

// ── ofpart ──────────────────────────────────────────────────────────

fn flash_blob(dedicated_compat: Option<&str>) -> Vec<u8> {
    let mut b = FdtBuilder::new();
    b.cells("#address-cells", &[1]).cells("#size-cells", &[1]);
    b.begin("flash@0")
        .string("compatible", "cfi-flash")
        .cells("reg", &[0, 0x0100_0000])
        .cells("#address-cells", &[1])
        .cells("#size-cells", &[1]);
    match dedicated_compat {
        Some(compat) => {
            b.begin("partitions")
                .string("compatible", compat)
                .cells("#address-cells", &[1])
                .cells("#size-cells", &[1]);
            b.begin("partition@0")
                .string("label", "u-boot")
                .cells("reg", &[0, 0x40000])
                .prop("read-only", &[])
                .end();
            b.begin("partition@40000")
                .cells("reg", &[0x40000, 0x20000])
                .prop("lock", &[])
                .end();
            b.end();
        }
        None => {
            b.begin("legacy@0").cells("reg", &[0, 0x10000]).end();
            // A child with a compatible is a device, not a partition.
            b.begin("nvmem@10000")
                .string("compatible", "fixed-layout")
                .cells("reg", &[0x10000, 0x10000])
                .end();
            b.begin("noreg@20000").end();
        }
    }
    b.end();
    b.finish()
}

fn smoke_mtd_ofpart_fixed_partitions_and_legacy_layout() -> TestResult {
    let blob = flash_blob(Some("fixed-partitions"));
    let Ok(parts) = crate::ofpart::parse(&blob, "/flash@0") else {
        return TestResult::Fail("fixed-partitions refused");
    };
    kt_assert_eq!(parts.len(), 2);
    kt_assert_eq!(parts[0].name.as_str(), "u-boot");
    kt_assert_eq!((parts[0].offset, parts[0].size), (0, 0x40000));
    kt_assert_eq!(parts[0].mask_flags, MTD_WRITEABLE);
    // Unlabelled: the node name without its unit address.
    kt_assert_eq!(parts[1].name.as_str(), "partition");
    kt_assert_eq!(parts[1].mask_flags, MTD_POWERUP_LOCK);
    // A `partitions` node for another parser yields nothing.
    let blob = flash_blob(Some("brcm,trx"));
    kt_assert!(crate::ofpart::parse(&blob, "/flash@0").is_ok_and(|p| p.is_empty()));
    // Legacy: direct children without compatible, no-reg skipped.
    let blob = flash_blob(None);
    let Ok(parts) = crate::ofpart::parse(&blob, "/flash@0") else {
        return TestResult::Fail("legacy layout refused");
    };
    kt_assert_eq!(parts.len(), 1);
    kt_assert_eq!(parts[0].name.as_str(), "legacy");
    // Unknown node: nothing.
    kt_assert!(crate::ofpart::parse(&blob, "/flash@1").is_ok_and(|p| p.is_empty()));
    TestResult::Pass
}
kernel_test_in!(
    "drivers/storage/mtd",
    smoke_mtd_ofpart_fixed_partitions_and_legacy_layout
);

fn smoke_mtd_ofpart_dedicated_partition_without_reg_fails() -> TestResult {
    let mut b = FdtBuilder::new();
    b.begin("flash@0")
        .cells("#address-cells", &[1])
        .cells("#size-cells", &[1]);
    b.begin("partitions")
        .string("compatible", "fixed-partitions")
        .cells("#address-cells", &[1])
        .cells("#size-cells", &[1]);
    b.begin("partition@0").string("label", "x").end();
    b.end();
    b.end();
    let blob = b.finish();
    kt_assert_eq!(
        crate::ofpart::parse(&blob, "/flash@0"),
        Err(MtdError::Invalid)
    );
    TestResult::Pass
}
kernel_test_in!(
    "drivers/storage/mtd",
    smoke_mtd_ofpart_dedicated_partition_without_reg_fails
);

// ── mtd_device_parse_register + mtdram ─────────────────────────────

/// A flash that its driver registers from its own domain, with partitions, is
/// read and taken away by system calls.
fn smoke_mtd_device_of_a_driver() -> TestResult {
    use narf_filesystem::ioctl_domain::enter_instance;
    use narf_lib::id::DomainId;
    let _g = RegistryGuard::new();
    let made = {
        let _driver = enter_instance(DomainId::DRIVER_3);
        mtdram::new_device("dom", 1 << 20, 64 * 1024).and_then(|ram| {
            let data = ParserData {
                of_node: None,
                mtdparts: Some("dom:512k(first),-(rest)"),
            };
            let parts = partitions::device_parse_register(&ram, None, &data, &[])?;
            Ok((ram, parts.len()))
        })
    };
    let _task = enter_instance(DomainId::USERSPACE_K);
    let Ok((ram, 2)) = made else {
        return TestResult::Fail("the driver's flash did not get its partitions");
    };
    let Some(first) = registry::get_by_name("first") else {
        return TestResult::Fail("the partition is not there");
    };
    if !narf_memory::is_shared(&*first) || !narf_memory::is_shared(first.name()) {
        return TestResult::Fail("a partition is the driver's own memory");
    }
    let mut b = [0u8; 2];
    kt_assert_eq!(first.write(0, &[0x12, 0x34]), Ok(2));
    kt_assert!(first.read(0, &mut b).is_ok());
    kt_assert_eq!(b, [0x12, 0x34]);
    drop(first);
    kt_assert_eq!(partitions::device_unregister(&ram), Ok(()));
    TestResult::Pass
}
kernel_test_in!("drivers/storage/mtd", smoke_mtd_device_of_a_driver);

fn smoke_mtd_device_parse_register_order_and_mtdram() -> TestResult {
    let _g = RegistryGuard::new();
    let blob = flash_blob(Some("fixed-partitions"));
    // mtdram's semantics: plain copy writes, block-aligned erase.
    let Ok(ram) = mtdram::new_device("ram0", 1 << 20, 64 * 1024) else {
        return TestResult::Fail("mtdram refused");
    };
    kt_assert_eq!(ram.mtd_type(), MtdType::Ram);
    kt_assert_eq!(ram.write(0, &[0x00, 0x00]), Ok(2));
    kt_assert_eq!(ram.write(0, &[0x12, 0x34]), Ok(2));
    let mut b = [0u8; 2];
    kt_assert!(ram.read(0, &mut b).is_ok());
    kt_assert_eq!(b, [0x12, 0x34]);
    kt_assert_eq!(ram.erase(4096, 64 * 1024), Err(MtdError::Invalid));
    // cmdlinepart is tried before ofpart.
    let data = ParserData {
        of_node: Some((&blob, "/flash@0")),
        mtdparts: Some("ram0:512k(first),-(rest)"),
    };
    let Ok(devs) = partitions::device_parse_register(&ram, None, &data, &[]) else {
        return TestResult::Fail("device_parse_register failed");
    };
    kt_assert_eq!(devs.len(), 2);
    kt_assert_eq!(devs[0].name(), "first");
    // A partitioned master is not itself registered.
    kt_assert_eq!(ram.index(), -1);
    kt_assert_eq!(partitions::device_unregister(&ram), Ok(()));
    kt_assert_eq!(registry::count(), 0);
    // No cmdline match: ofpart's table.
    let data = ParserData {
        of_node: Some((&blob, "/flash@0")),
        mtdparts: Some("other:1M"),
    };
    let Ok(devs) = partitions::device_parse_register(&ram, None, &data, &[]) else {
        return TestResult::Fail("ofpart registration failed");
    };
    kt_assert_eq!(devs[0].name(), "u-boot");
    kt_assert!(!devs[0].is_writeable());
    let _ = partitions::device_unregister(&ram);
    // Neither: the driver's fallback table, then the bare master.
    let data = ParserData {
        of_node: None,
        mtdparts: Some(""),
    };
    let fallback = [MtdPartition::new("fb", 0, MTDPART_SIZ_FULL)];
    let Ok(devs) = partitions::device_parse_register(&ram, None, &data, &fallback) else {
        return TestResult::Fail("fallback registration failed");
    };
    kt_assert_eq!(devs[0].name(), "fb");
    let _ = partitions::device_unregister(&ram);
    let Ok(devs) = partitions::device_parse_register(&ram, None, &data, &[]) else {
        return TestResult::Fail("bare master registration failed");
    };
    kt_assert!(Arc::ptr_eq(&devs[0], &ram));
    kt_assert_eq!(ram.index(), 0);
    kt_assert_eq!(partitions::device_unregister(&ram), Ok(()));
    let _: String = partitions::describe(&ram);
    TestResult::Pass
}
kernel_test_in!(
    "drivers/storage/mtd",
    smoke_mtd_device_parse_register_order_and_mtdram
);

// ── /proc/mtd, /sys/class/mtd and /dev/mtdN ─────────────────────────

fn smoke_mtd_proc_mtd_lists_devices_like_mtd_proc_show() -> TestResult {
    let _g = RegistryGuard::new();
    kt_assert_eq!(
        registry::add_device(&nor("boot", 256 * 1024, 64 * 1024)),
        Ok(0)
    );
    kt_assert_eq!(
        registry::add_device(&nor("data", 1024 * 1024, 128 * 1024)),
        Ok(1)
    );
    kt_assert_eq!(
        procfs::render(&registry::list()),
        String::from(
            "dev:    size   erasesize  name\n\
             mtd0: 00040000 00010000 \"boot\"\n\
             mtd1: 00100000 00020000 \"data\"\n"
        )
    );
    TestResult::Pass
}
kernel_test_in!(
    "drivers/storage/mtd",
    smoke_mtd_proc_mtd_lists_devices_like_mtd_proc_show
);

fn smoke_mtd_sysfs_attributes_follow_mtd_attrs() -> TestResult {
    let _g = RegistryGuard::new();
    let root = Kobject::new_root("mtd-smoke");
    let (dev, _ops) = nand("nand0");
    let parts = partitions::add_partitions(
        &dev,
        &[MtdPartition::new("rootfs", 256 * 1024, MTDPART_SIZ_FULL)],
    );
    let Ok(parts) = parts else {
        return TestResult::Fail("partition add failed");
    };
    let dir = get_or_create_child(&root, "mtd0");
    class::populate(&dir, &parts[0]);
    let show = |n: &str| dir.attr_show(n).unwrap_or_default();
    kt_assert_eq!(show("type"), "nand\n");
    kt_assert_eq!(show("flags"), "0x400\n");
    kt_assert_eq!(show("size"), "786432\n");
    kt_assert_eq!(show("erasesize"), "131072\n");
    kt_assert_eq!(show("writesize"), "2048\n");
    kt_assert_eq!(show("subpagesize"), "2048\n");
    kt_assert_eq!(show("oobsize"), "64\n");
    kt_assert_eq!(show("oobavail"), "24\n");
    kt_assert_eq!(show("numeraseregions"), "0\n");
    kt_assert_eq!(show("name"), "rootfs\n");
    kt_assert_eq!(show("ecc_strength"), "8\n");
    kt_assert_eq!(show("ecc_step_size"), "512\n");
    kt_assert_eq!(show("bitflip_threshold"), "6\n");
    kt_assert_eq!(show("offset"), "262144\n");
    // kstrtouint(buf, 0, ...): hex, octal, a trailing newline.
    kt_assert!(matches!(
        dir.attr_store("bitflip_threshold", b"0x10\n"),
        Some(Ok(()))
    ));
    kt_assert_eq!(parts[0].bitflip_threshold(), 16);
    kt_assert!(matches!(
        dir.attr_store("bitflip_threshold", b"010"),
        Some(Ok(()))
    ));
    kt_assert_eq!(show("bitflip_threshold"), "8\n");
    kt_assert!(matches!(
        dir.attr_store("bitflip_threshold", b"six"),
        Some(Err(FsError::InvalidData))
    ));
    kt_assert_eq!(class::parse_uint(b""), Err(FsError::InvalidData));
    kt_assert_eq!(class::parse_uint(b"4294967296"), Err(FsError::InvalidData));
    kt_assert_eq!(class::parse_uint(b"0\n"), Ok(0));

    // A master has no `offset`, and its attributes go with it.
    let (lone, _lone_ops) = nand("lone");
    let ldir = get_or_create_child(&root, "mtd1");
    class::populate(&ldir, &lone);
    kt_assert!(ldir.attr_show("offset").is_none());
    kt_assert_eq!(ldir.attr_show("name").unwrap_or_default(), "lone\n");
    drop(lone);
    kt_assert_eq!(ldir.attr_show_result("size"), Err(FsError::NoDevice));
    TestResult::Pass
}
kernel_test_in!(
    "drivers/storage/mtd",
    smoke_mtd_sysfs_attributes_follow_mtd_attrs
);

fn smoke_mtd_chardev_names_and_fixed_size_llseek() -> TestResult {
    kt_assert_eq!(chardev::minor_of("mtd0"), Some(0));
    kt_assert_eq!(chardev::minor_of("mtd3ro"), Some(7));
    kt_assert_eq!(chardev::minor_of("mtd127"), Some(254));
    for bad in [
        "mtd",
        "mtdro",
        "mtd01",
        "mtd128",
        "mtd1x",
        "mtdblock0",
        "mtd-1",
    ] {
        kt_assert_eq!(chardev::minor_of(bad), None);
    }
    let size = 4096;
    kt_assert_eq!(chardev::llseek(size, 100, 0, 0), Ok(100));
    kt_assert_eq!(chardev::llseek(size, -1, 2, 0), Ok(4095));
    kt_assert_eq!(chardev::llseek(size, 1, 2, 0), Err(22));
    kt_assert_eq!(chardev::llseek(size, 5, 1, 10), Ok(15));
    kt_assert_eq!(chardev::llseek(size, 0, 1, 77), Ok(77));
    kt_assert_eq!(chardev::llseek(size, -1, 0, 0), Err(22));
    kt_assert_eq!(chardev::llseek(size, 4096, 3, 0), Err(6));
    kt_assert_eq!(chardev::llseek(size, 10, 3, 0), Ok(10));
    kt_assert_eq!(chardev::llseek(size, 0, 4, 0), Ok(4096));
    kt_assert_eq!(chardev::llseek(size, 0, 9, 0), Err(22));
    TestResult::Pass
}
kernel_test_in!(
    "drivers/storage/mtd",
    smoke_mtd_chardev_names_and_fixed_size_llseek
);

fn smoke_mtd_chardev_open_read_write_follow_mtdchar() -> TestResult {
    let _g = RegistryGuard::new();
    let ram = match mtdram::new_device("ram", 64 * 1024, 4096) {
        Ok(d) => d,
        Err(_) => return TestResult::Fail("mtdram device"),
    };
    kt_assert_eq!(registry::add_device(&ram), Ok(0));
    let mut g = MtdGeometry::nor(64 * 1024, 4096);
    g.flags = MTD_CAP_ROM;
    let rom = match MtdInfo::new_master("rom", g, Arc::new(NorFake::new(64 * 1024, 4096))) {
        Ok(d) => d,
        Err(_) => return TestResult::Fail("rom device"),
    };
    kt_assert_eq!(registry::add_device(&rom), Ok(1));

    // The ro node and a device without MTD_WRITEABLE refuse writers.
    kt_assert!(matches!(
        chardev::open(1, true),
        Err(FsError::PermissionDenied)
    ));
    kt_assert!(matches!(
        chardev::open(2, true),
        Err(FsError::PermissionDenied)
    ));
    kt_assert!(chardev::open(3, false).is_ok());
    kt_assert!(matches!(chardev::open(4, false), Err(FsError::NoDevice)));
    let Ok(f) = chardev::open(0, true) else {
        return TestResult::Fail("open mtd0 for writing");
    };
    let m = f.mtd();
    let n = chardev::MTD_FILE_MODE_NORMAL;
    kt_assert_eq!(chardev::write_at(m, n, 4096, b"hello"), Ok(5));
    let mut buf = [0u8; 5];
    kt_assert_eq!(chardev::read_at(m, n, 4096, &mut buf), Ok(5));
    kt_assert_eq!(&buf, b"hello");
    // Clipped at the end; at the end a write is ENOSPC, a read 0.
    let end = 64 * 1024;
    kt_assert_eq!(chardev::write_at(m, n, end - 2, b"abcde"), Ok(2));
    kt_assert_eq!(chardev::write_at(m, n, end, b"x"), Err(FsError::NoSpace));
    let mut tail = [0u8; 8];
    kt_assert_eq!(chardev::read_at(m, n, end - 1, &mut tail), Ok(1));
    kt_assert_eq!(tail[0], b'b');
    kt_assert_eq!(chardev::read_at(m, n, end, &mut tail), Ok(0));
    kt_assert_eq!(
        chardev::write_at(m, chardev::MTD_FILE_MODE_OTP_FACTORY, 0, b"x"),
        Err(FsError::ReadOnly)
    );
    TestResult::Pass
}
kernel_test_in!(
    "drivers/storage/mtd",
    smoke_mtd_chardev_open_read_write_follow_mtdchar
);

/// User memory for the ioctl smokes: `len` bytes at [`USER_BASE`].
struct UserMem {
    mem: IrqSafeSpinLock<Vec<u8>>,
}

const USER_BASE: u64 = 0x10_0000;

impl UserMem {
    fn new(len: usize) -> Self {
        Self {
            mem: IrqSafeSpinLock::new(vec![0; len]),
        }
    }
    fn range(&self, addr: u64, len: usize) -> Result<core::ops::Range<usize>, FsError> {
        let start = addr.checked_sub(USER_BASE).ok_or(FsError::BadAddress)? as usize;
        let end = start.checked_add(len).ok_or(FsError::BadAddress)?;
        if end > self.mem.lock().len() {
            return Err(FsError::BadAddress);
        }
        Ok(start..end)
    }
    fn put(&self, addr: u64, bytes: &[u8]) {
        if let Ok(r) = self.range(addr, bytes.len()) {
            self.mem.lock()[r].copy_from_slice(bytes);
        }
    }
    fn get(&self, addr: u64, len: usize) -> Vec<u8> {
        match self.range(addr, len) {
            Ok(r) => self.mem.lock()[r].to_vec(),
            Err(_) => Vec::new(),
        }
    }
    fn u32_at(&self, addr: u64) -> u32 {
        let b = self.get(addr, 4);
        u32::from_ne_bytes([b[0], b[1], b[2], b[3]])
    }
}

impl IoctlContext for UserMem {
    fn read(&self, address: u64, destination: &mut [u8]) -> Result<(), FsError> {
        narf_lib::context::might_fault();
        let r = self.range(address, destination.len())?;
        destination.copy_from_slice(&self.mem.lock()[r]);
        Ok(())
    }
    fn write(&self, address: u64, source: &[u8]) -> Result<(), FsError> {
        narf_lib::context::might_fault();
        let r = self.range(address, source.len())?;
        self.mem.lock()[r].copy_from_slice(source);
        Ok(())
    }
    fn nonblocking(&self) -> bool {
        false
    }
}

fn smoke_mtd_chardev_ioctls_follow_mtdchar() -> TestResult {
    use chardev::*;
    let _g = RegistryGuard::new();
    let (dev, ops) = nand("nand0");
    kt_assert_eq!(registry::add_device(&dev), Ok(0));
    let user = UserMem::new(16 * 1024);
    let arg = USER_BASE;
    let data = USER_BASE + 4096;

    // Read-only descriptors may only look.
    let Ok(ro) = open(1, false) else {
        return TestResult::Fail("open mtd0ro");
    };
    kt_assert_eq!(
        ro.ioctl(MEMERASE, arg, &user),
        Err(FsError::OperationNotPermitted)
    );
    kt_assert_eq!(
        ro.ioctl(MEMWRITE, arg, &user),
        Err(FsError::OperationNotPermitted)
    );
    kt_assert_eq!(ro.ioctl(0x4d99, arg, &user), Err(FsError::Unsupported));
    kt_assert_eq!(ro.ioctl(MEMGETINFO, arg, &user), Ok(0));
    let info = user.get(arg, 32);
    kt_assert_eq!(info[0], MtdType::NandFlash as u8);
    kt_assert_eq!(user.u32_at(arg + 4), MTD_CAP_NANDFLASH);
    kt_assert_eq!(user.u32_at(arg + 8), 1024 * 1024);
    kt_assert_eq!(user.u32_at(arg + 12), 128 * 1024);
    kt_assert_eq!(user.u32_at(arg + 16), 2048);
    kt_assert_eq!(user.u32_at(arg + 20), 64);

    let Ok(f) = open(0, true) else {
        return TestResult::Fail("open mtd0");
    };
    // Bad blocks: MEMGETBADBLOCK returns the answer itself.
    user.put(arg, &(128i64 * 1024).to_ne_bytes());
    kt_assert_eq!(f.ioctl(MEMGETBADBLOCK, arg, &user), Ok(1));
    user.put(arg, &0i64.to_ne_bytes());
    kt_assert_eq!(f.ioctl(MEMGETBADBLOCK, arg, &user), Ok(0));
    user.put(arg, &(256i64 * 1024).to_ne_bytes());
    kt_assert_eq!(f.ioctl(MEMSETBADBLOCK, arg, &user), Ok(0));
    kt_assert_eq!(f.ioctl(MEMGETBADBLOCK, arg, &user), Ok(1));
    user.put(arg, &(-1i64).to_ne_bytes());
    kt_assert_eq!(
        f.ioctl(MEMGETBADBLOCK, arg, &user),
        Err(FsError::InvalidData)
    );
    kt_assert_eq!(f.ioctl(ECCGETSTATS, arg, &user), Ok(0));
    kt_assert_eq!(user.u32_at(arg + 8), dev.ecc_stats().badblocks);

    kt_assert_eq!(f.ioctl(MEMGETREGIONCOUNT, arg, &user), Ok(0));
    kt_assert_eq!(user.u32_at(arg), 0);
    user.put(arg + 12, &0u32.to_ne_bytes());
    kt_assert_eq!(
        f.ioctl(MEMGETREGIONINFO, arg, &user),
        Err(FsError::InvalidData)
    );

    // MEMERASE: { u32 start; u32 length; }.
    user.put(arg, &0u32.to_ne_bytes());
    user.put(arg + 4, &(128u32 * 1024).to_ne_bytes());
    kt_assert_eq!(f.ioctl(MEMERASE, arg, &user), Ok(0));

    // MEMWRITE one page, then MEMREAD it back.
    user.put(data, &[0xa5; 2048]);
    let mut req = [0u8; 48];
    req[0..8].copy_from_slice(&4096u64.to_ne_bytes());
    req[8..16].copy_from_slice(&2048u64.to_ne_bytes());
    req[24..32].copy_from_slice(&data.to_ne_bytes());
    req[40] = OobMode::Place as u8;
    user.put(arg, &req);
    kt_assert_eq!(f.ioctl(MEMWRITE, arg, &user), Ok(0));
    kt_assert_eq!(&ops.data.lock()[4096..6144], &[0xa5; 2048][..]);

    user.put(data, &[0; 2048]);
    let mut rreq = [0u8; 64];
    rreq[0..48].copy_from_slice(&req);
    rreq[8..16].copy_from_slice(&4096u64.to_ne_bytes());
    user.put(arg, &rreq);
    kt_assert_eq!(f.ioctl(MEMREAD, arg, &user), Ok(0));
    kt_assert_eq!(user.get(data, 2048), vec![0xa5; 2048]);
    kt_assert_eq!(user.get(arg + 8, 8), 4096u64.to_ne_bytes().to_vec());
    // Past the end: EINVAL, with nothing transferred.
    rreq[0..8].copy_from_slice(&(1024u64 * 1024 - 2048).to_ne_bytes());
    user.put(arg, &rreq);
    kt_assert_eq!(f.ioctl(MEMREAD, arg, &user), Err(FsError::InvalidData));
    kt_assert_eq!(user.get(arg + 8, 8), 0u64.to_ne_bytes().to_vec());

    // OOB requests above 4096 bytes are refused before any I/O.
    user.put(arg, &0u32.to_ne_bytes());
    user.put(arg + 4, &5000u32.to_ne_bytes());
    kt_assert_eq!(f.ioctl(MEMREADOOB, arg, &user), Err(FsError::InvalidData));

    // MTDFILEMODE: raw needs OOB; this device has no OTP; junk is
    // EINVAL.
    kt_assert_eq!(f.ioctl(MTDFILEMODE, MTD_FILE_MODE_RAW as u64, &user), Ok(0));
    kt_assert_eq!(f.mode(), MTD_FILE_MODE_RAW);
    kt_assert_eq!(f.ioctl(MTDFILEMODE, 9, &user), Err(FsError::InvalidData));
    kt_assert_eq!(f.mode(), MTD_FILE_MODE_NORMAL);
    kt_assert_eq!(
        f.ioctl(MTDFILEMODE, MTD_FILE_MODE_OTP_USER as u64, &user),
        Err(FsError::OperationNotSupported)
    );
    user.put(arg, &chardev::MTD_OTP_USER.to_ne_bytes());
    kt_assert_eq!(
        f.ioctl(OTPSELECT, arg, &user),
        Err(FsError::OperationNotSupported)
    );
    kt_assert_eq!(
        f.ioctl(OTPGETREGIONCOUNT, arg, &user),
        Err(FsError::InvalidData)
    );
    user.put(arg, &chardev::MTD_OTP_OFF.to_ne_bytes());
    kt_assert_eq!(f.ioctl(OTPSELECT, arg, &user), Ok(0));
    kt_assert_eq!(f.ioctl(BLKRRPART, 0, &user), Ok(0));
    kt_assert_eq!(f.ioctl(BLKPG, 0, &user), Err(FsError::Unsupported));
    TestResult::Pass
}
kernel_test_in!(
    "drivers/storage/mtd",
    smoke_mtd_chardev_ioctls_follow_mtdchar
);

// ── mtdblock ────────────────────────────────────────────────────────

fn smoke_mtdblock_caches_partial_erase_block_writes() -> TestResult {
    use narf_block::registry::{BlockDeviceSync, BlockIoError};
    let size = 64 * 1024u64;
    let ops = Arc::new(NorFake::new(size as usize, 4096));
    let Ok(mtd) = MtdInfo::new_master("nor", MtdGeometry::nor(size, 4096), ops.clone()) else {
        return TestResult::Fail("nor device");
    };
    // Block 1 holds a pattern the cache must keep.
    ops.data.lock()[4096..8192].fill(0x11);
    let blk = mtdblock::MtdBlock::new(mtd.clone());
    kt_assert_eq!(blk.lba_size(), 512);
    kt_assert_eq!(blk.capacity(), 128);
    kt_assert!(blk.capabilities().volatile_cache && blk.has_real_flush());

    // A partial write stays in the cache until a flush.
    kt_assert_eq!(blk.write(9, 1, &[0xab; 512]), Ok(()));
    kt_assert!(blk.has_dirty_cache());
    kt_assert_eq!(ops.data.lock()[4608], 0x11);
    let mut sector = [0u8; 1024];
    kt_assert_eq!(blk.read(8, 2, &mut sector), Ok(()));
    kt_assert!(sector[..512].iter().all(|&b| b == 0x11));
    kt_assert!(sector[512..].iter().all(|&b| b == 0xab));
    kt_assert_eq!(blk.flush(), Ok(()));
    kt_assert!(!blk.has_dirty_cache());
    {
        let d = ops.data.lock();
        kt_assert!(d[4096..4608].iter().all(|&b| b == 0x11));
        kt_assert!(d[4608..5120].iter().all(|&b| b == 0xab));
        kt_assert!(d[5120..8192].iter().all(|&b| b == 0x11));
    }

    // Moving to another erase block writes the dirty one back.
    kt_assert_eq!(blk.write(0, 1, &[0x01; 512]), Ok(()));
    kt_assert_eq!(blk.write(16, 1, &[0x02; 512]), Ok(()));
    kt_assert_eq!(ops.data.lock()[0], 0x01);
    kt_assert_eq!(ops.data.lock()[8192], 0xff);
    // A whole aligned erase block bypasses the cache.
    kt_assert_eq!(blk.write(24, 8, &[0x33; 4096]), Ok(()));
    kt_assert_eq!(ops.data.lock()[12288], 0x33);
    kt_assert_eq!(blk.flush(), Ok(()));
    kt_assert_eq!(ops.data.lock()[8192], 0x02);

    // Range and buffer checks.
    kt_assert_eq!(blk.read(127, 2, &mut sector), Err(BlockIoError::OutOfRange));
    kt_assert_eq!(
        blk.write(0, 3, &[0; 1024]),
        Err(BlockIoError::BufferTooSmall)
    );
    TestResult::Pass
}
kernel_test_in!(
    "drivers/storage/mtd",
    smoke_mtdblock_caches_partial_erase_block_writes
);

fn smoke_mtdblock_failed_erase_ram_and_read_only() -> TestResult {
    use narf_block::registry::{BlockDeviceSync, BlockIoError};
    let size = 64 * 1024u64;
    let mut fake = NorFake::new(size as usize, 4096);
    fake.bad_erase_at = Some(8192);
    let Ok(mtd) = MtdInfo::new_master("nor", MtdGeometry::nor(size, 4096), Arc::new(fake)) else {
        return TestResult::Fail("nor device");
    };
    let blk = mtdblock::MtdBlock::new(mtd);
    kt_assert_eq!(blk.write(16, 1, &[0; 512]), Ok(()));
    // The erase fails: the error reaches the flush and the block is
    // dropped from the cache instead of being retried forever.
    kt_assert_eq!(blk.flush(), Err(BlockIoError::DriverError));
    kt_assert!(!blk.has_dirty_cache());
    kt_assert_eq!(blk.flush(), Ok(()));

    // RAM has no erase: writes go straight through.
    let Ok(ram) = mtdram::new_device("ram", 64 * 1024, 4096) else {
        return TestResult::Fail("mtdram device");
    };
    let rblk = mtdblock::MtdBlock::new(ram.clone());
    kt_assert_eq!(rblk.write(3, 1, &[0x5c; 512]), Ok(()));
    kt_assert!(!rblk.has_dirty_cache());
    let mut b = [0u8; 4];
    kt_assert!(ram.read(3 * 512, &mut b).is_ok());
    kt_assert_eq!(b, [0x5c; 4]);

    // No MTD_WRITEABLE: a read-only disk.
    let mut g = MtdGeometry::nor(size, 4096);
    g.flags = MTD_CAP_ROM;
    let Ok(rom) = MtdInfo::new_master("rom", g, Arc::new(NorFake::new(size as usize, 4096))) else {
        return TestResult::Fail("rom device");
    };
    let ro = mtdblock::MtdBlock::new(rom.clone());
    kt_assert!(ro.is_read_only());
    kt_assert_eq!(ro.write(0, 1, &[0; 512]), Err(BlockIoError::ReadOnly));
    kt_assert!(mtdblock::wants(&rom));
    TestResult::Pass
}
kernel_test_in!(
    "drivers/storage/mtd",
    smoke_mtdblock_failed_erase_ram_and_read_only
);
