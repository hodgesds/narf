// SPDX-License-Identifier: GPL-2.0-or-later
// SPDX-FileCopyrightText: NARF contributors
// Linux kernel credits: see LICENSES.md.

//! Kernel tests for UBI over a NAND model with bad blocks, ECC
//! errors, failing programs and erases, and power cuts.

use alloc::collections::BTreeSet;
use alloc::string::String;
use alloc::sync::Arc;
use alloc::vec;
use alloc::vec::Vec;

use narf_kernel_test::{kernel_test_in, kt_assert, kt_assert_eq, TestResult};
use narf_lib::sync::IrqSafeSpinLock;

use crate::ubi::media::{
    crc32, EcHdr, VtblRecord, UBI_CRC32_INIT, UBI_EC_HDR_MAGIC, UBI_EC_HDR_SIZE,
};
use crate::ubi::{
    self, UbiDevice, UbiError, UbiMkvolReq, VolumeMode, UBI_DEV_NUM_AUTO, UBI_DYNAMIC_VOLUME,
    UBI_STATIC_VOLUME, UBI_VOL_NUM_AUTO, UBI_VOL_SKIP_CRC_CHECK_FLG,
};
use crate::{EccReport, MtdError, MtdGeometry, MtdInfo, MtdOps, MtdType, MTD_CAP_NANDFLASH};

const PAGE: usize = 512;
const BLOCK: usize = 16 * 1024;
const BLOCKS: usize = 64;

#[derive(Debug)]
struct NandState {
    data: Vec<u8>,
    programmed: Vec<bool>,
    bad: Vec<bool>,
    erase_fail: Vec<bool>,
    ecc_fail: BTreeSet<usize>,
    flips: BTreeSet<usize>,
    /// Page programs that fail before the next one succeeds.
    write_fail: u32,
    /// Page programs left before power is lost; afterwards every
    /// program, erase and bad-block mark fails.
    budget: Option<u32>,
}

/// SLC NAND: 512-byte pages, programmed once between erases.
#[derive(Debug)]
struct Nand(IrqSafeSpinLock<NandState>);

impl Nand {
    fn new() -> Arc<Self> {
        Arc::new(Self(IrqSafeSpinLock::new(NandState {
            data: vec![0xFF; BLOCKS * BLOCK],
            programmed: vec![false; BLOCKS * BLOCK / PAGE],
            bad: vec![false; BLOCKS],
            erase_fail: vec![false; BLOCKS],
            ecc_fail: BTreeSet::new(),
            flips: BTreeSet::new(),
            write_fail: 0,
            budget: None,
        })))
    }

    fn mtd(self: &Arc<Self>, writeable: bool) -> Arc<MtdInfo> {
        let g = MtdGeometry {
            mtd_type: MtdType::NandFlash,
            flags: if writeable { MTD_CAP_NANDFLASH } else { 0 },
            size: (BLOCKS * BLOCK) as u64,
            erasesize: BLOCK as u32,
            writesize: PAGE as u32,
            writebufsize: 0,
            oobsize: 16,
            oobavail: 8,
            erase_regions: Vec::new(),
            ecc_strength: 4,
            ecc_step_size: PAGE as u32,
            bitflip_threshold: 0,
        };
        MtdInfo::new_master("ubi-nand", g, self.clone()).expect("NAND geometry is valid")
    }

    fn ec_hdr(&self, pnum: usize) -> EcHdr {
        let st = self.0.lock();
        EcHdr::parse(&st.data[pnum * BLOCK..pnum * BLOCK + UBI_EC_HDR_SIZE])
    }
}

impl MtdOps for Nand {
    fn read(&self, from: u64, buf: &mut [u8]) -> Result<EccReport, MtdError> {
        let st = self.0.lock();
        let from = from as usize;
        buf.copy_from_slice(&st.data[from..from + buf.len()]);
        let mut r = EccReport::default();
        for page in from / PAGE..(from + buf.len()).div_ceil(PAGE) {
            if st.ecc_fail.contains(&page) {
                r.failed += 1;
            }
            if st.flips.contains(&page) {
                r.corrected += 4;
                r.max_bitflips = 4;
            }
        }
        Ok(r)
    }

    fn write(&self, to: u64, buf: &[u8]) -> Result<(), MtdError> {
        let mut st = self.0.lock();
        let to = to as usize;
        if to % PAGE != 0 || buf.len() % PAGE != 0 {
            return Err(MtdError::Invalid);
        }
        for (i, chunk) in buf.chunks(PAGE).enumerate() {
            let page = to / PAGE + i;
            match st.budget {
                Some(0) => return Err(MtdError::Io),
                Some(ref mut n) => *n -= 1,
                None => {}
            }
            if st.write_fail > 0 {
                st.write_fail -= 1;
                return Err(MtdError::Io);
            }
            if st.programmed[page] {
                // Programming a page twice is a UBI bug.
                return Err(MtdError::Invalid);
            }
            st.programmed[page] = true;
            for (d, s) in st.data[page * PAGE..(page + 1) * PAGE]
                .iter_mut()
                .zip(chunk)
            {
                *d &= *s;
            }
        }
        Ok(())
    }

    fn erase(&self, addr: u64, len: u64) -> Result<(), MtdError> {
        let mut st = self.0.lock();
        let first = addr as usize / BLOCK;
        for b in first..first + len as usize / BLOCK {
            if st.budget == Some(0) || st.bad[b] {
                return Err(MtdError::Io);
            }
            if st.erase_fail[b] {
                return Err(MtdError::EraseFailed {
                    fail_addr: (b * BLOCK) as u64,
                });
            }
            st.data[b * BLOCK..(b + 1) * BLOCK].fill(0xFF);
            st.programmed[b * BLOCK / PAGE..(b + 1) * BLOCK / PAGE].fill(false);
        }
        Ok(())
    }

    fn has_bad_blocks(&self) -> bool {
        true
    }

    fn block_isbad(&self, ofs: u64) -> Result<bool, MtdError> {
        Ok(self.0.lock().bad[ofs as usize / BLOCK])
    }

    fn block_markbad(&self, ofs: u64) -> Result<(), MtdError> {
        let mut st = self.0.lock();
        if st.budget == Some(0) {
            return Err(MtdError::Io);
        }
        st.bad[ofs as usize / BLOCK] = true;
        Ok(())
    }
}

fn attach(mtd: &Arc<MtdInfo>, wl_threshold: i32) -> Result<Arc<UbiDevice>, UbiError> {
    let num = ubi::attach_mtd_dev(mtd, UBI_DEV_NUM_AUTO, 0, 0, wl_threshold)?;
    Ok(ubi::get_device(num).expect("attached device is registered"))
}

fn detach(dev: Arc<UbiDevice>) {
    let num = dev.num();
    drop(dev);
    let _ = ubi::detach_mtd_dev(num, true);
}

fn pattern(seed: u8, len: usize) -> Vec<u8> {
    (0..len)
        .map(|i| (i as u8).wrapping_mul(31).wrapping_add(seed))
        .collect()
}

fn smoke_ubi_media_headers() -> TestResult {
    // The CRC of an empty volume table record, as Linux's
    // `vtbl.c` computes it at build time.
    kt_assert_eq!(VtblRecord::empty().crc(), 0xf116_c36b);
    kt_assert_eq!(VtblRecord::zeroed().calc_crc(), 0xf116_c36b);
    kt_assert_eq!(crc32(UBI_CRC32_INIT, b"123456789"), 0x340b_c6d9);
    let h = EcHdr {
        magic: UBI_EC_HDR_MAGIC,
        version: 1,
        ec: 7,
        vid_hdr_offset: 512,
        data_offset: 1024,
        image_seq: 0xdead_beef,
        hdr_crc: 0,
    };
    let mut b = [0u8; UBI_EC_HDR_SIZE];
    h.encode(&mut b);
    let p = EcHdr::parse(&b);
    kt_assert_eq!(&b[..4], b"UBI#");
    kt_assert_eq!(p.ec, 7);
    kt_assert_eq!(p.image_seq, 0xdead_beef);
    kt_assert_eq!(p.hdr_crc, crc32(UBI_CRC32_INIT, &b[..UBI_EC_HDR_SIZE - 4]));
    TestResult::Pass
}
kernel_test_in!("drivers/storage/mtd", smoke_ubi_media_headers);

fn smoke_ubi_attach_empty_flash() -> TestResult {
    let nand = Nand::new();
    nand.0.lock().bad[9] = true;
    let mtd = nand.mtd(true);
    let Ok(dev) = attach(&mtd, 0) else {
        return TestResult::Fail("attach of empty NAND failed");
    };
    let info = dev.info();
    kt_assert_eq!(info.leb_start, 1024);
    kt_assert_eq!(info.leb_size, (BLOCK - 1024) as u32);
    kt_assert_eq!(info.min_io_size, PAGE as u32);
    kt_assert_eq!(info.bad_peb_count, 1);
    kt_assert_eq!(info.good_peb_count, BLOCKS as i32 - 1);
    kt_assert_eq!(info.vol_count, 0);
    kt_assert_eq!(info.max_vol_count, 89);
    // 20 per 1024 of 64 PEBs, rounded up: 2 reserved for bad
    // blocks, of which one is already used.
    kt_assert_eq!(info.beb_rsvd_pebs, 1);
    // Layout volume, the EBA and the WL reserve.
    kt_assert_eq!(info.avail_pebs, BLOCKS as i32 - 1 - 2 - 1 - 1 - 1);
    // Every good PEB was formatted with one image sequence number.
    let seq = nand.ec_hdr(0).image_seq;
    for p in 0..BLOCKS {
        if p == 9 {
            continue;
        }
        let h = nand.ec_hdr(p);
        kt_assert_eq!(h.magic, UBI_EC_HDR_MAGIC);
        kt_assert_eq!(h.image_seq, seq);
    }
    kt_assert_eq!(
        ubi::attach_mtd_dev(&mtd, UBI_DEV_NUM_AUTO, 0, 0, 0),
        Err(UbiError::Exists)
    );
    detach(dev);
    let Ok(dev) = attach(&mtd, 0) else {
        return TestResult::Fail("re-attach failed");
    };
    // The empty PEBs were erased once to get their EC headers.
    let again = dev.info();
    kt_assert_eq!(again.mean_ec, 1);
    kt_assert_eq!(again.max_ec, 1);
    kt_assert_eq!(
        UbiDeviceInfoCounts::of(&again),
        UbiDeviceInfoCounts::of(&info)
    );
    kt_assert!((0..BLOCKS)
        .filter(|&p| p != 9)
        .all(|p| nand.ec_hdr(p).ec == 1));
    detach(dev);
    TestResult::Pass
}
kernel_test_in!("drivers/storage/mtd", smoke_ubi_attach_empty_flash);

#[derive(Debug, PartialEq, Eq)]
struct UbiDeviceInfoCounts(i32, i32, i32, i32, i32);

impl UbiDeviceInfoCounts {
    fn of(i: &ubi::UbiDeviceInfo) -> Self {
        Self(
            i.good_peb_count,
            i.avail_pebs,
            i.beb_rsvd_pebs,
            i.bad_peb_count,
            i.vol_count,
        )
    }
}

fn smoke_ubi_dynamic_volume_io() -> TestResult {
    let nand = Nand::new();
    let mtd = nand.mtd(true);
    let Ok(dev) = attach(&mtd, 0) else {
        return TestResult::Fail("attach failed");
    };
    let leb = dev.info().leb_size as usize;
    let req = UbiMkvolReq::new(
        UBI_VOL_NUM_AUTO,
        "data",
        10 * leb as i64 - 5,
        UBI_DYNAMIC_VOLUME,
    );
    kt_assert_eq!(dev.create_volume(&req), Ok(0));
    let Ok(rw) = dev.open_volume(0, VolumeMode::ReadWrite) else {
        return TestResult::Fail("open failed");
    };
    let info = rw.info();
    kt_assert_eq!(info.size, 10);
    kt_assert_eq!(info.used_bytes, 10 * leb as i64);
    let a = pattern(1, 2048);
    let b = pattern(2, 1024);
    kt_assert_eq!(rw.write(0, 0, &a), Ok(()));
    kt_assert_eq!(rw.write(0, 2048, &b), Ok(()));
    kt_assert_eq!(rw.write(3, 0, &b), Ok(()));
    kt_assert_eq!(rw.write(0, 100, &b), Err(UbiError::Invalid));
    kt_assert_eq!(rw.write(10, 0, &b), Err(UbiError::Invalid));
    kt_assert_eq!(rw.is_mapped(0), Ok(true));
    kt_assert_eq!(rw.is_mapped(1), Ok(false));
    let mut got = vec![0u8; 3072];
    kt_assert_eq!(rw.read(0, 0, &mut got, false), Ok(()));
    kt_assert_eq!(&got[..2048], &a[..]);
    kt_assert_eq!(&got[2048..], &b[..]);
    kt_assert_eq!(rw.read(1, 0, &mut got, false), Ok(()));
    kt_assert!(got.iter().all(|&x| x == 0xFF));
    // Mode conflicts.
    kt_assert!(matches!(
        dev.open_volume(0, VolumeMode::ReadWrite),
        Err(UbiError::Busy)
    ));
    kt_assert!(matches!(
        dev.open_volume(0, VolumeMode::Exclusive),
        Err(UbiError::Busy)
    ));
    let Ok(ro) = ubi::open_volume_nm(dev.num(), "data", VolumeMode::ReadOnly) else {
        return TestResult::Fail("open by name failed");
    };
    kt_assert_eq!(ro.write(1, 0, &b), Err(UbiError::ReadOnly));
    kt_assert!(matches!(
        dev.open_volume(1, VolumeMode::ReadOnly),
        Err(UbiError::NoDevice)
    ));
    kt_assert!(matches!(
        dev.open_volume(500, VolumeMode::ReadOnly),
        Err(UbiError::Invalid)
    ));
    // map/unmap.
    kt_assert_eq!(rw.map(5), Ok(()));
    kt_assert_eq!(rw.map(5), Err(UbiError::BadMsg));
    kt_assert_eq!(rw.unmap(5), Ok(()));
    kt_assert_eq!(rw.is_mapped(5), Ok(false));
    // Busy with descriptors open.
    kt_assert_eq!(ubi::detach_mtd_dev(dev.num(), false), Err(UbiError::Busy));
    drop(ro);
    drop(rw);
    let before = dev.info();
    detach(dev);
    let Ok(dev) = attach(&mtd, 0) else {
        return TestResult::Fail("re-attach failed");
    };
    kt_assert_eq!(dev.info().avail_pebs, before.avail_pebs);
    let vols = dev.volumes();
    kt_assert_eq!(vols.len(), 1);
    kt_assert_eq!(vols[0].name.as_str(), "data");
    let Ok(ro) = dev.open_volume(0, VolumeMode::ReadOnly) else {
        return TestResult::Fail("open after re-attach failed");
    };
    kt_assert_eq!(ro.read(0, 0, &mut got, false), Ok(()));
    kt_assert_eq!(&got[..2048], &a[..]);
    kt_assert_eq!(&got[2048..], &b[..]);
    let mut small = vec![0u8; 1024];
    kt_assert_eq!(ro.read(3, 0, &mut small, false), Ok(()));
    kt_assert_eq!(small, b);
    drop(ro);
    detach(dev);
    TestResult::Pass
}
kernel_test_in!("drivers/storage/mtd", smoke_ubi_dynamic_volume_io);

fn smoke_ubi_static_volume_update() -> TestResult {
    let nand = Nand::new();
    let mtd = nand.mtd(true);
    let Ok(dev) = attach(&mtd, 0) else {
        return TestResult::Fail("attach failed");
    };
    let info = dev.info();
    let leb = info.leb_size as usize;
    let mut req = UbiMkvolReq::new(7, "image", 3 * leb as i64, UBI_STATIC_VOLUME);
    kt_assert_eq!(dev.create_volume(&req), Ok(7));
    req.vol_id = UBI_VOL_NUM_AUTO;
    kt_assert_eq!(dev.create_volume(&req), Err(UbiError::Exists));
    let Ok(mut d) = dev.open_volume(7, VolumeMode::ReadWrite) else {
        return TestResult::Fail("open failed");
    };
    kt_assert_eq!(d.info().used_bytes, 0);
    kt_assert_eq!(d.write(0, 0, &[0; 512]), Err(UbiError::ReadOnly));
    let img = pattern(9, leb + 1000);
    kt_assert_eq!(d.start_update(img.len() as i64), Ok(()));
    kt_assert_eq!(d.mode(), VolumeMode::Exclusive);
    kt_assert!(matches!(
        dev.open_volume(7, VolumeMode::ReadOnly),
        Err(UbiError::Busy)
    ));
    let mut taken = 0;
    for chunk in img.chunks(7000) {
        match d.write_update(chunk) {
            Ok(n) => taken += n,
            Err(_) => return TestResult::Fail("update write failed"),
        }
    }
    kt_assert_eq!(taken, img.len());
    kt_assert_eq!(d.mode(), VolumeMode::ReadWrite);
    let vi = d.info();
    kt_assert_eq!(vi.used_bytes, img.len() as i64);
    kt_assert_eq!(vi.used_ebs, 2);
    kt_assert!(!vi.upd_marker && !vi.corrupted);
    let mut got = vec![0u8; img.len() + 50];
    kt_assert_eq!(d.read_at(0, &mut got), Ok(img.len()));
    kt_assert_eq!(&got[..img.len()], &img[..]);
    let mut last = vec![0u8; 1000];
    kt_assert_eq!(d.read(1, 0, &mut last, true), Ok(()));
    kt_assert_eq!(&last[..], &img[leb..]);
    kt_assert_eq!(
        d.read(1, 0, &mut got[..1001], false),
        Err(UbiError::Invalid)
    );
    drop(d);
    // Re-attach: the data, and its size from the VID headers, are
    // found again; then corrupt one byte of the second LEB.
    detach(dev);
    let Ok(dev) = attach(&mtd, 0) else {
        return TestResult::Fail("re-attach failed");
    };
    let Ok(d) = dev.open_volume(7, VolumeMode::ReadOnly) else {
        return TestResult::Fail("open after re-attach failed");
    };
    let vi = d.info();
    kt_assert_eq!(vi.used_bytes, img.len() as i64);
    kt_assert!(!vi.corrupted);
    let (pnum, _) = dev.__leb_peb(7, 1);
    kt_assert!(pnum >= 0);
    drop(d);
    {
        let mut st = nand.0.lock();
        st.data[pnum as usize * BLOCK + 1024 + 10] ^= 0x01;
    }
    detach(dev);
    let Ok(dev) = attach(&mtd, 0) else {
        return TestResult::Fail("attach of corrupted image failed");
    };
    let Ok(mut d) = dev.open_volume(7, VolumeMode::ReadWrite) else {
        return TestResult::Fail("open of corrupted volume failed");
    };
    kt_assert!(d.info().corrupted);
    // An update cut short leaves the update marker set.
    kt_assert_eq!(d.start_update(2 * leb as i64), Ok(()));
    kt_assert_eq!(d.write_update(&img[..leb]), Ok(leb));
    drop(d);
    let Ok(d) = dev.open_volume(7, VolumeMode::ReadOnly) else {
        return TestResult::Fail("re-open failed");
    };
    kt_assert!(d.info().upd_marker);
    kt_assert_eq!(d.read_at(0, &mut got), Err(UbiError::BadFd));
    drop(d);
    detach(dev);
    let Ok(dev) = attach(&mtd, 0) else {
        return TestResult::Fail("attach with update marker failed");
    };
    let Ok(mut d) = dev.open_volume(7, VolumeMode::ReadWrite) else {
        return TestResult::Fail("open with update marker failed");
    };
    kt_assert!(d.info().upd_marker);
    // An empty update clears it.
    kt_assert_eq!(d.start_update(0), Ok(()));
    let vi = d.info();
    kt_assert!(!vi.upd_marker && !vi.corrupted);
    kt_assert_eq!(vi.used_bytes, 0);
    drop(d);
    detach(dev);
    TestResult::Pass
}
kernel_test_in!("drivers/storage/mtd", smoke_ubi_static_volume_update);

fn smoke_ubi_atomic_change_power_cut() -> TestResult {
    let nand = Nand::new();
    let mtd = nand.mtd(true);
    let Ok(dev) = attach(&mtd, 0) else {
        return TestResult::Fail("attach failed");
    };
    let leb = dev.info().leb_size as i64;
    kt_assert_eq!(
        dev.create_volume(&UbiMkvolReq::new(0, "cfg", 2 * leb, UBI_DYNAMIC_VOLUME)),
        Ok(0)
    );
    let Ok(mut d) = dev.open_volume(0, VolumeMode::ReadWrite) else {
        return TestResult::Fail("open failed");
    };
    let a = pattern(3, 2048);
    let b = pattern(4, 2048);
    let c = pattern(5, 2048);
    kt_assert_eq!(d.change(0, &a), Ok(()));
    kt_assert_eq!(d.change(0, &b), Ok(()));
    let mut got = vec![0u8; 2048];
    kt_assert_eq!(d.read(0, 0, &mut got, false), Ok(()));
    kt_assert_eq!(got, b);
    // The same change fed in pieces.
    kt_assert_eq!(d.start_leb_change(1, 1500), Ok(()));
    kt_assert_eq!(d.write_update(&c[..700]), Ok(700));
    kt_assert_eq!(d.write_update(&c[700..1500]), Ok(800));
    kt_assert_eq!(d.mode(), VolumeMode::ReadWrite);
    let mut got1 = vec![0u8; 2048];
    kt_assert_eq!(d.read(1, 0, &mut got1, false), Ok(()));
    kt_assert_eq!(&got1[..1500], &c[..1500]);
    kt_assert!(got1[1500..].iter().all(|&x| x == 0xFF));
    // Lose power after the VID header and half the new data.
    nand.0.lock().budget = Some(3);
    kt_assert!(d.change(0, &c).is_err());
    drop(d);
    detach(dev);
    nand.0.lock().budget = None;
    let Ok(dev) = attach(&mtd, 0) else {
        return TestResult::Fail("attach after power cut failed");
    };
    kt_assert!(!dev.info().ro_mode);
    let Ok(d) = dev.open_volume(0, VolumeMode::ReadOnly) else {
        return TestResult::Fail("open after power cut failed");
    };
    kt_assert_eq!(d.read(0, 0, &mut got, false), Ok(()));
    kt_assert_eq!(got, b);
    drop(d);
    detach(dev);
    TestResult::Pass
}
kernel_test_in!("drivers/storage/mtd", smoke_ubi_atomic_change_power_cut);

fn smoke_ubi_erase_counters_and_wear_leveling() -> TestResult {
    let nand = Nand::new();
    let mtd = nand.mtd(true);
    let Ok(dev) = attach(&mtd, 4) else {
        return TestResult::Fail("attach failed");
    };
    let leb = dev.info().leb_size as i64;
    kt_assert_eq!(
        dev.create_volume(&UbiMkvolReq::new(0, "wl", 2 * leb, UBI_DYNAMIC_VOLUME)),
        Ok(0)
    );
    let Ok(d) = dev.open_volume(0, VolumeMode::ReadWrite) else {
        return TestResult::Fail("open failed");
    };
    let cold = pattern(6, 4096);
    kt_assert_eq!(d.write(1, 0, &cold), Ok(()));
    let (cold_pnum, cold_ec) = dev.__leb_peb(0, 1);
    kt_assert_eq!(cold_ec, Some(1));
    // ubi_leb_erase(): the PEB is erased before it returns.
    kt_assert_eq!(d.write(0, 0, &cold), Ok(()));
    let (pnum, ec) = dev.__leb_peb(0, 0);
    kt_assert_eq!(d.erase(0), Ok(()));
    kt_assert_eq!(d.is_mapped(0), Ok(false));
    kt_assert_eq!(nand.ec_hdr(pnum as usize).ec as i32, ec.unwrap_or(-1) + 1);
    // Rewrite LEB 0 until wear-leveling moves the cold LEB off its
    // little-worn PEB.
    let hot = pattern(7, 512);
    let mut moved = false;
    for _ in 0..1000 {
        if d.change(0, &hot).is_err() {
            return TestResult::Fail("LEB change failed");
        }
        if dev.__leb_peb(0, 1).0 != cold_pnum {
            moved = true;
            break;
        }
    }
    kt_assert!(moved);
    kt_assert_eq!(dev.flush(), Ok(()));
    let mut got = vec![0u8; 4096];
    kt_assert_eq!(d.read(1, 0, &mut got, false), Ok(()));
    kt_assert_eq!(got, cold);
    let [free, used, scrub, erroneous, protected, works] = dev.__wl_counts();
    kt_assert_eq!((scrub, erroneous, works), (0, 0, 0));
    // Layout volume (2), LEB 0 and LEB 1 in use, recently written
    // PEBs protected from wear-leveling for a while; all else free.
    kt_assert_eq!(used + protected, 4);
    kt_assert_eq!(free + used + protected, BLOCKS);
    drop(d);
    detach(dev);
    TestResult::Pass
}
kernel_test_in!(
    "drivers/storage/mtd",
    smoke_ubi_erase_counters_and_wear_leveling
);

fn smoke_ubi_bad_blocks_and_io_errors() -> TestResult {
    let nand = Nand::new();
    let mtd = nand.mtd(true);
    let Ok(dev) = attach(&mtd, 0) else {
        return TestResult::Fail("attach failed");
    };
    let leb = dev.info().leb_size as i64;
    kt_assert_eq!(
        dev.create_volume(&UbiMkvolReq::new(0, "v", 4 * leb, UBI_DYNAMIC_VOLUME)),
        Ok(0)
    );
    let Ok(d) = dev.open_volume(0, VolumeMode::ReadWrite) else {
        return TestResult::Fail("open failed");
    };
    // A failed program is recovered on another PEB.
    let a = pattern(8, 2048);
    nand.0.lock().write_fail = 1;
    kt_assert_eq!(d.write(0, 0, &a), Ok(()));
    let mut got = vec![0u8; 2048];
    kt_assert_eq!(d.read(0, 0, &mut got, false), Ok(()));
    kt_assert_eq!(got, a);
    // A PEB whose erase fails is marked bad and replaced from the
    // reserve.
    let before = dev.info();
    let (pnum, _) = dev.__leb_peb(0, 0);
    nand.0.lock().erase_fail[pnum as usize] = true;
    kt_assert_eq!(d.erase(0), Ok(()));
    let after = dev.info();
    kt_assert!(nand.0.lock().bad[pnum as usize]);
    kt_assert_eq!(after.bad_peb_count, before.bad_peb_count + 1);
    kt_assert_eq!(after.beb_rsvd_pebs, before.beb_rsvd_pebs - 1);
    kt_assert!(!after.ro_mode);
    // An uncorrectable ECC error on a dynamic volume.
    kt_assert_eq!(d.write(1, 0, &a), Ok(()));
    let (pnum, _) = dev.__leb_peb(0, 1);
    nand.0
        .lock()
        .ecc_fail
        .insert(pnum as usize * BLOCK / PAGE + 2);
    kt_assert_eq!(d.read(1, 0, &mut got, false), Err(UbiError::BadMsg));
    nand.0.lock().ecc_fail.clear();
    // Bitflips get the LEB scrubbed to another PEB.
    nand.0.lock().flips.insert(pnum as usize * BLOCK / PAGE + 2);
    kt_assert_eq!(d.read(1, 0, &mut got, false), Ok(()));
    kt_assert_eq!(got, a);
    nand.0.lock().flips.clear();
    kt_assert_eq!(dev.flush(), Ok(()));
    kt_assert!(dev.__leb_peb(0, 1).0 != pnum);
    kt_assert_eq!(d.read(1, 0, &mut got, false), Ok(()));
    kt_assert_eq!(got, a);
    drop(d);
    detach(dev);
    let Ok(dev) = attach(&mtd, 0) else {
        return TestResult::Fail("re-attach failed");
    };
    kt_assert_eq!(dev.info().bad_peb_count, 1);
    detach(dev);
    TestResult::Pass
}
kernel_test_in!("drivers/storage/mtd", smoke_ubi_bad_blocks_and_io_errors);

fn smoke_ubi_volume_management() -> TestResult {
    let nand = Nand::new();
    let mtd = nand.mtd(true);
    let Ok(dev) = attach(&mtd, 0) else {
        return TestResult::Fail("attach failed");
    };
    let info = dev.info();
    let leb = info.leb_size as i64;
    let avail = info.avail_pebs;
    let mut req = UbiMkvolReq::new(UBI_VOL_NUM_AUTO, "a", 4 * leb, UBI_DYNAMIC_VOLUME);
    kt_assert_eq!(dev.create_volume(&req), Ok(0));
    req.name = String::from("b");
    kt_assert_eq!(dev.create_volume(&req), Ok(1));
    kt_assert_eq!(dev.info().avail_pebs, avail - 8);
    // Requests verify_mkvol_req() turns down.
    req.name = String::from("c");
    req.bytes = (avail as i64) * leb;
    kt_assert_eq!(dev.create_volume(&req), Err(UbiError::NoSpace));
    req.bytes = leb;
    req.flags = UBI_VOL_SKIP_CRC_CHECK_FLG;
    kt_assert_eq!(dev.create_volume(&req), Err(UbiError::Invalid));
    req.flags = 0;
    req.alignment = 100;
    kt_assert_eq!(dev.create_volume(&req), Err(UbiError::Invalid));
    req.alignment = 2048;
    req.name = "n".repeat(128);
    kt_assert_eq!(dev.create_volume(&req), Err(UbiError::NameTooLong));
    req.name = String::from("c");
    kt_assert_eq!(dev.create_volume(&req), Ok(2));
    let vols = dev.volumes();
    kt_assert_eq!(vols[2].usable_leb_size as i64, leb - leb % 2048);
    kt_assert_eq!(vols[2].alignment, 2048);
    // Re-size.
    // 2 LEBs: the alignment leaves 14 KiB of each usable.
    kt_assert_eq!(vols[2].size, 2);
    kt_assert_eq!(dev.resize_volume(0, 6 * leb), Ok(()));
    kt_assert_eq!(dev.info().avail_pebs, avail - 12);
    let Ok(d) = dev.open_volume(0, VolumeMode::ReadWrite) else {
        return TestResult::Fail("open failed");
    };
    kt_assert_eq!(d.write(5, 0, &[0x55; 512]), Ok(()));
    kt_assert_eq!(dev.resize_volume(0, 2 * leb), Err(UbiError::Busy));
    kt_assert_eq!(dev.remove_volume(0), Err(UbiError::Busy));
    drop(d);
    kt_assert_eq!(dev.resize_volume(0, 2 * leb), Ok(()));
    kt_assert_eq!(dev.info().avail_pebs, avail - 8);
    // Swap two names, then rename "a" onto "c", which removes "c".
    kt_assert_eq!(dev.rename_volumes(&[(0, "b"), (1, "a")]), Ok(()));
    let vols = dev.volumes();
    kt_assert_eq!(vols[0].name.as_str(), "b");
    kt_assert_eq!(vols[1].name.as_str(), "a");
    kt_assert_eq!(dev.rename_volumes(&[(1, "c")]), Ok(()));
    let vols = dev.volumes();
    kt_assert_eq!(vols.len(), 2);
    kt_assert_eq!(vols[1].name.as_str(), "c");
    kt_assert_eq!(dev.info().avail_pebs, avail - 6);
    kt_assert_eq!(
        dev.rename_volumes(&[(0, "x"), (1, "x")]),
        Err(UbiError::Invalid)
    );
    detach(dev);
    let Ok(dev) = attach(&mtd, 0) else {
        return TestResult::Fail("re-attach failed");
    };
    let vols = dev.volumes();
    kt_assert_eq!(vols.len(), 2);
    kt_assert_eq!(
        (vols[0].vol_id, vols[0].name.as_str(), vols[0].size),
        (0, "b", 2)
    );
    kt_assert_eq!(
        (vols[1].vol_id, vols[1].name.as_str(), vols[1].size),
        (1, "c", 4)
    );
    kt_assert_eq!(dev.remove_volume(1), Ok(()));
    kt_assert_eq!(dev.remove_volume(0), Ok(()));
    kt_assert_eq!(dev.info().avail_pebs, avail);
    kt_assert!(dev.volumes().is_empty());
    detach(dev);
    TestResult::Pass
}
kernel_test_in!("drivers/storage/mtd", smoke_ubi_volume_management);

fn smoke_ubi_read_only_and_mtdram() -> TestResult {
    let nand = Nand::new();
    let mtd = nand.mtd(true);
    let Ok(dev) = attach(&mtd, 0) else {
        return TestResult::Fail("attach failed");
    };
    kt_assert_eq!(
        dev.create_volume(&UbiMkvolReq::new(0, "ro", 4096, UBI_DYNAMIC_VOLUME)),
        Ok(0)
    );
    let Ok(d) = dev.open_volume(0, VolumeMode::ReadWrite) else {
        return TestResult::Fail("open failed");
    };
    kt_assert_eq!(d.write(0, 0, &[0xA5; 1024]), Ok(()));
    drop(d);
    detach(dev);
    // The same flash through a write-protected MTD device.
    let ro_mtd = nand.mtd(false);
    let Ok(dev) = attach(&ro_mtd, 0) else {
        return TestResult::Fail("read-only attach failed");
    };
    kt_assert!(dev.info().ro_mode);
    kt_assert_eq!(
        dev.create_volume(&UbiMkvolReq::new(1, "new", 4096, UBI_DYNAMIC_VOLUME)),
        Err(UbiError::ReadOnly)
    );
    let Ok(d) = dev.open_volume(0, VolumeMode::ReadWrite) else {
        return TestResult::Fail("open on read-only device failed");
    };
    let mut got = vec![0u8; 1024];
    kt_assert_eq!(d.read(0, 0, &mut got, false), Ok(()));
    kt_assert!(got.iter().all(|&x| x == 0xA5));
    kt_assert_eq!(d.write(0, 1024, &[0; 512]), Err(UbiError::ReadOnly));
    drop(d);
    detach(dev);
    // UBI on mtdram: a 1-byte minimal I/O unit and no bad blocks.
    let Ok(ram) = crate::mtdram::new_device("ubi-ram", 256 * 1024, 16 * 1024) else {
        return TestResult::Fail("mtdram failed");
    };
    let Ok(dev) = attach(&ram, 0) else {
        return TestResult::Fail("attach on mtdram failed");
    };
    let info = dev.info();
    kt_assert_eq!(info.min_io_size, 1);
    kt_assert_eq!(info.leb_start, 128);
    kt_assert_eq!(info.beb_rsvd_pebs, 0);
    kt_assert_eq!(
        dev.create_volume(&UbiMkvolReq::new(
            UBI_VOL_NUM_AUTO,
            "r",
            3000,
            UBI_DYNAMIC_VOLUME
        )),
        Ok(0)
    );
    let Ok(d) = dev.open_volume(0, VolumeMode::ReadWrite) else {
        return TestResult::Fail("open on mtdram failed");
    };
    kt_assert_eq!(d.write(0, 3, b"hello"), Ok(()));
    let mut got = [0u8; 8];
    kt_assert_eq!(d.read(0, 1, &mut got, false), Ok(()));
    kt_assert_eq!(&got, b"\xff\xffhello\xff");
    drop(d);
    detach(dev);
    TestResult::Pass
}
kernel_test_in!("drivers/storage/mtd", smoke_ubi_read_only_and_mtdram);
