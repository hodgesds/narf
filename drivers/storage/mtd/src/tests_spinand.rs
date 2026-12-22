// SPDX-License-Identifier: GPL-2.0-or-later
// SPDX-FileCopyrightText: NARF contributors
// Linux kernel credits: see LICENSES.md.

//! Smokes for SPI NAND.
//!
//! The chip is modelled behind [`SpiMem`]: it answers `READID` only
//! the way its part entry says (any other way gives a shifted,
//! unmatchable ID, as real parts do), keeps per-die configuration,
//! block-lock and status registers with a busy bit that stays set for
//! a few polls, a page cache per die, and a sparse array with NAND
//! semantics (program ANDs the cache in, erase sets a block to
//! `0xff`). It refuses a program or erase without write enable or
//! while blocks are locked, a page read while OTP mode is on (on parts
//! without OTP pages), and a column whose plane bit is wrong. Parts
//! with OTP pages get the MT29F2G01ABAGD OTP area: in OTP mode page
//! reads and programs go to the OTP pages (factory pages and a locked
//! area fail to program), and in the OTP lock state a program locks
//! the user area and a read gives zeros once it is locked. Bitflip counts, uncorrectable
//! pages and program or erase failures are injected per row, and are
//! only reported while the configuration register has ECC on. Every
//! operation is logged so the smokes can check what the driver sent.

use alloc::boxed::Box;
use alloc::collections::{BTreeMap, BTreeSet};
use alloc::sync::Arc;
use alloc::vec;
use alloc::vec::Vec;

use narf_kernel_test::{kernel_test_in, kt_assert, kt_assert_eq, TestResult};
use narf_lib::sync::IrqSafeSpinLock;

use crate::spi_mem::{SpiMem, SpiMemData, SpiMemOp};
use crate::spinand::{
    self, op, BbtEntry, OobLayout, OtpOps, ReadIdMethod, SpinandInfo, CFG_ECC_ENABLE,
    CFG_OTP_ENABLE, CFG_QUAD_ENABLE, MICRON_MT29F2G01ABAGD_CFG_OTP_STATE, REG_BLOCK_LOCK, REG_CFG,
    REG_STATUS,
};
use crate::{otp_op, MtdError, MtdType, OobMode, OobReadOps, OobWriteOps, OtpInfo};

// ── The chip model ──────────────────────────────────────────────────

#[derive(Clone, Debug, PartialEq, Eq)]
struct Logged {
    opcode: u8,
    addr_nbytes: u8,
    addr: u64,
    dummy: u8,
    len: usize,
    /// The target selected when the operation ran.
    target: u32,
    /// The configuration register's ECC bit when the operation ran.
    ecc: bool,
}

#[derive(Debug, Default, Clone)]
struct Die {
    cfg: u8,
    lock: u8,
    wel: bool,
    status: u8,
    cache: Vec<u8>,
    /// `0x30` feature: max bitflips of the last page read.
    mbf: u8,
    /// Plane bit of the last program load.
    load_plane: u32,
}

#[derive(Debug, Default)]
pub(super) struct State {
    info: Option<&'static SpinandInfo>,
    mfr: u8,
    dies: Vec<Die>,
    target: usize,
    /// `(target, row)` → page and OOB.
    array: BTreeMap<(usize, u32), Vec<u8>>,
    busy_polls: u32,
    max_data: Option<usize>,
    /// `(target, row)` → (status ECC bits, `0x30` feature value).
    flips: BTreeMap<(usize, u32), (u8, u8)>,
    prog_fail: BTreeSet<(usize, u32)>,
    /// `(target, block)` erase failures.
    erase_fail: BTreeSet<(usize, u32)>,
    log: Vec<Logged>,
    fault: Option<&'static str>,
    /// `(target, OTP page)` → page and OOB.
    otp: BTreeMap<(usize, u32), Vec<u8>>,
    /// The user OTP area is locked.
    otp_locked: bool,
}

impl State {
    fn info(&self) -> &'static SpinandInfo {
        self.info.unwrap()
    }

    fn page_len(&self) -> usize {
        let m = self.info().memorg;
        (m.pagesize + m.oobsize) as usize
    }

    fn eb_shift(&self) -> u32 {
        32 - (self.info().memorg.pages_per_eraseblock - 1).leading_zeros()
    }

    fn fail(&mut self, why: &'static str) -> Result<(), MtdError> {
        if self.fault.is_none() {
            self.fault = Some(why);
        }
        Err(MtdError::Io)
    }

    /// Strip and check the plane bit of a cache column.
    fn column(&mut self, col: u64, row_plane: Option<u32>, flag: u32) -> Result<usize, MtdError> {
        let ps = self.info().memorg.pagesize;
        let shift = 32 - ps.leading_zeros();
        let plane = (col >> shift) as u32;
        if self.info().flags & flag != 0 {
            if let Some(p) = row_plane {
                if plane != p {
                    self.fail("wrong plane bit in the column")?;
                }
            }
        } else if plane != 0 {
            self.fail("plane bit on a part without plane select")?;
        }
        Ok((col & ((1 << shift) - 1)) as usize)
    }

    /// The plane of the block the die's cache was last loaded from or
    /// is about to be programmed to (`None` before any page read).
    /// The part has OTP pages.
    fn has_otp(&self) -> bool {
        self.info().otp.ops != OtpOps::None
    }

    /// Pages of the OTP area: factory then user.
    fn otp_pages(&self) -> u32 {
        let otp = self.info().otp;
        otp.user.start_page + otp.user.npages
    }

    fn last_plane(&self) -> Option<u32> {
        let planes = self.info().memorg.planes_per_lun;
        self.log
            .iter()
            .rev()
            .find(|l| matches!(l.opcode, op::PAGE_READ | op::PROG_EXEC))
            .map(|l| ((l.addr as u32) >> self.eb_shift()) % planes)
    }
}

#[derive(Debug, Clone)]
pub(super) struct Model(Arc<IrqSafeSpinLock<State>>);

impl Model {
    pub(super) fn new(mfr: u8, info: &'static SpinandInfo) -> Self {
        let m = info.memorg;
        let die = Die {
            // Power-up: OTP off, ECC on, everything locked; some parts
            // come up with QE set.
            cfg: CFG_ECC_ENABLE | CFG_QUAD_ENABLE,
            lock: 0x7c,
            cache: vec![0xff; (m.pagesize + m.oobsize) as usize],
            ..Die::default()
        };
        let st = State {
            info: Some(info),
            mfr,
            dies: vec![die; m.ntargets as usize],
            ..State::default()
        };
        Self(Arc::new(IrqSafeSpinLock::new(st)))
    }

    fn with_max_data(self, n: usize) -> Self {
        self.0.lock().max_data = Some(n);
        self
    }

    fn take_log(&self) -> Vec<Logged> {
        core::mem::take(&mut self.0.lock().log)
    }

    pub(super) fn fault(&self) -> Option<&'static str> {
        self.0.lock().fault
    }

    fn die(&self, t: usize) -> Die {
        self.0.lock().dies[t].clone()
    }

    fn row(&self, page: u64) -> (usize, u32) {
        let st = self.0.lock();
        let m = st.info().memorg;
        let pos = m.page_to_pos(page);
        (pos.target as usize, m.pos_to_row(&pos))
    }

    fn page(&self, page: u64) -> Vec<u8> {
        let key = self.row(page);
        let st = self.0.lock();
        st.array
            .get(&key)
            .cloned()
            .unwrap_or_else(|| vec![0xff; st.page_len()])
    }

    fn set_page(&self, page: u64, data: Vec<u8>) {
        let key = self.row(page);
        self.0.lock().array.insert(key, data);
    }

    fn flip(&self, page: u64, status: u8, mbf: u8) {
        let key = self.row(page);
        self.0.lock().flips.insert(key, (status, mbf));
    }
}

impl SpiMem for Model {
    fn exec_op(&mut self, o: &mut SpiMemOp<'_>) -> Result<(), MtdError> {
        let mut st = self.0.lock();
        let t = st.target;
        let ecc = st.dies[t].cfg & CFG_ECC_ENABLE != 0;
        st.log.push(Logged {
            opcode: o.opcode,
            addr_nbytes: o.addr_nbytes,
            addr: o.addr,
            dummy: o.dummy_nbytes,
            len: o.data.len(),
            target: t as u32,
            ecc,
        });
        if let Some(m) = st.max_data {
            if o.data.len() > m {
                return st.fail("data phase over the controller limit");
            }
        }
        let info = st.info();
        let m = info.memorg;
        let eb_shift = st.eb_shift();
        match (o.opcode, &mut o.data) {
            (op::RESET, SpiMemData::None) => {
                for d in st.dies.iter_mut() {
                    d.status = 0;
                    d.wel = false;
                }
                st.busy_polls = 2;
            }
            (op::READID, SpiMemData::In(buf)) => {
                let (naddr, ndummy) = match info.method {
                    ReadIdMethod::Opcode => (0, 0),
                    ReadIdMethod::OpcodeAddr => (1, 0),
                    ReadIdMethod::OpcodeDummy => (0, 1),
                };
                let mut id = vec![st.mfr];
                id.extend_from_slice(info.devid);
                // Asked the wrong way, the bytes come out shifted by
                // one cycle.
                if (o.addr_nbytes, o.dummy_nbytes) != (naddr, ndummy) {
                    id.insert(0, 0x00);
                }
                for (i, b) in buf.iter_mut().enumerate() {
                    *b = id.get(i).copied().unwrap_or(0);
                }
            }
            (op::GET_FEATURE, SpiMemData::In(buf)) if o.addr_nbytes == 1 && buf.len() == 1 => {
                buf[0] = match o.addr as u8 {
                    REG_BLOCK_LOCK => st.dies[t].lock,
                    REG_CFG => st.dies[t].cfg,
                    REG_STATUS => {
                        let mut s = st.dies[t].status;
                        if st.busy_polls > 0 {
                            st.busy_polls -= 1;
                            s |= 1;
                        }
                        s | if st.dies[t].wel { 2 } else { 0 }
                    }
                    0x30 => st.dies[t].mbf << 4,
                    0xf0 => 0,
                    _ => return st.fail("unknown feature read"),
                };
            }
            (op::SET_FEATURE, SpiMemData::Out(buf)) if o.addr_nbytes == 1 && buf.len() == 1 => {
                let v = buf[0];
                match o.addr as u8 {
                    REG_BLOCK_LOCK => st.dies[t].lock = v,
                    REG_CFG => st.dies[t].cfg = v,
                    0xd0 if info.select_target == spinand::SelectTarget::Micron => {
                        st.target = (v >> 6) as usize;
                    }
                    _ => return st.fail("unknown feature write"),
                }
            }
            (op::WINBOND_SELECT_TARGET, SpiMemData::Out(buf))
                if info.select_target == spinand::SelectTarget::W25m02gv =>
            {
                st.target = buf[0] as usize;
            }
            (op::WR_EN, SpiMemData::None) => st.dies[t].wel = true,
            (op::PAGE_READ, SpiMemData::None)
                if o.addr_nbytes == 3 && st.has_otp() && st.dies[t].cfg & CFG_OTP_ENABLE != 0 =>
            {
                let cfg = st.dies[t].cfg;
                let row = o.addr as u32;
                let len = st.page_len();
                if cfg & MICRON_MT29F2G01ABAGD_CFG_OTP_STATE != 0 {
                    // The lock state: zeros once the area is locked.
                    let v = if st.otp_locked { 0 } else { 0xff };
                    st.dies[t].cache = vec![v; len];
                } else {
                    if row >= st.otp_pages() {
                        return st.fail("OTP page read past the OTP area");
                    }
                    let page = st.otp.get(&(t, row)).cloned().unwrap_or(vec![0xff; len]);
                    st.dies[t].cache = page;
                }
                st.busy_polls = 1;
            }
            (op::PAGE_READ, SpiMemData::None) if o.addr_nbytes == 3 => {
                if st.dies[t].cfg & CFG_OTP_ENABLE != 0 {
                    return st.fail("page read in OTP mode");
                }
                let row = o.addr as u32;
                let len = st.page_len();
                let page = st.array.get(&(t, row)).cloned().unwrap_or(vec![0xff; len]);
                st.dies[t].cache = page;
                let (status, mbf) = match st.flips.get(&(t, row)) {
                    Some(f) if ecc => *f,
                    _ => (0, 0),
                };
                st.dies[t].status = (st.dies[t].status & !0x30) | status;
                st.dies[t].mbf = mbf;
                st.busy_polls = 1;
            }
            (op::READ_FROM_CACHE_FAST, SpiMemData::In(buf)) => {
                if o.addr_nbytes != info.read_addr_nbytes || o.dummy_nbytes != 1 {
                    return st.fail("cache read with the wrong address or dummy width");
                }
                let plane = st.last_plane();
                let col = st.column(o.addr, plane, spinand::F_HAS_READ_PLANE_SELECT_BIT)?;
                if col + buf.len() > st.page_len() {
                    return st.fail("cache read past the page");
                }
                buf.copy_from_slice(&st.dies[t].cache[col..col + buf.len()]);
            }
            (op::PROG_LOAD | op::PROG_LOAD_RANDOM, SpiMemData::Out(buf)) if o.addr_nbytes == 2 => {
                // The plane is checked when the program executes.
                let ps = m.pagesize;
                let shift = 32 - ps.leading_zeros();
                let col = (o.addr & ((1 << shift) - 1)) as usize;
                let plane = (o.addr >> shift) as u32;
                if info.flags & spinand::F_HAS_PROG_PLANE_SELECT_BIT == 0 && plane != 0 {
                    return st.fail("plane bit on a part without plane select");
                }
                if col + buf.len() > st.page_len() {
                    return st.fail("program load past the page");
                }
                let len = st.page_len();
                let die = &mut st.dies[t];
                if o.opcode == op::PROG_LOAD {
                    die.cache = vec![0xff; len];
                }
                die.cache[col..col + buf.len()].copy_from_slice(buf);
                // Remember the plane bit for PROG_EXEC.
                die.load_plane = plane;
            }
            (op::PROG_EXEC, SpiMemData::None)
                if o.addr_nbytes == 3 && st.dies[t].cfg & CFG_OTP_ENABLE != 0 =>
            {
                if !st.has_otp() {
                    return st.fail("program in OTP mode");
                }
                if !st.dies[t].wel {
                    return st.fail("program without write enable");
                }
                st.dies[t].wel = false;
                st.busy_polls = 2;
                let row = o.addr as u32;
                let user_start = st.info().otp.user.start_page;
                if st.dies[t].cfg & MICRON_MT29F2G01ABAGD_CFG_OTP_STATE != 0 {
                    if row != 0 {
                        return st.fail("OTP lock not at row 0");
                    }
                    st.otp_locked = true;
                    st.dies[t].status &= !spinand::STATUS_PROG_FAILED;
                } else if row >= st.otp_pages() {
                    return st.fail("OTP program past the OTP area");
                } else if row < user_start || st.otp_locked {
                    st.dies[t].status |= spinand::STATUS_PROG_FAILED;
                } else {
                    st.dies[t].status &= !spinand::STATUS_PROG_FAILED;
                    let len = st.page_len();
                    let cache = st.dies[t].cache.clone();
                    let page = st.otp.entry((t, row)).or_insert(vec![0xff; len]);
                    for (p, c) in page.iter_mut().zip(cache) {
                        *p &= c;
                    }
                }
            }
            (op::PROG_EXEC, SpiMemData::None) if o.addr_nbytes == 3 => {
                if !st.dies[t].wel {
                    return st.fail("program without write enable");
                }
                if st.dies[t].lock != 0 {
                    return st.fail("program while locked");
                }
                let row = o.addr as u32;
                let plane = (row >> eb_shift) % m.planes_per_lun;
                if info.flags & spinand::F_HAS_PROG_PLANE_SELECT_BIT != 0
                    && st.dies[t].load_plane != plane
                {
                    return st.fail("wrong plane bit in the program load");
                }
                st.dies[t].wel = false;
                if st.prog_fail.contains(&(t, row)) {
                    st.dies[t].status |= spinand::STATUS_PROG_FAILED;
                } else {
                    st.dies[t].status &= !spinand::STATUS_PROG_FAILED;
                    let len = st.page_len();
                    let cache = st.dies[t].cache.clone();
                    let page = st.array.entry((t, row)).or_insert(vec![0xff; len]);
                    for (p, c) in page.iter_mut().zip(cache) {
                        *p &= c;
                    }
                }
                st.busy_polls = 2;
            }
            (op::BLK_ERASE, SpiMemData::None) if o.addr_nbytes == 3 => {
                if !st.dies[t].wel {
                    return st.fail("erase without write enable");
                }
                if st.dies[t].lock != 0 {
                    return st.fail("erase while locked");
                }
                let row = o.addr as u32;
                if row & ((1 << eb_shift) - 1) != 0 {
                    return st.fail("erase row not at a block start");
                }
                st.dies[t].wel = false;
                let block = row >> eb_shift;
                if st.erase_fail.contains(&(t, block)) {
                    st.dies[t].status |= spinand::STATUS_ERASE_FAILED;
                } else {
                    st.dies[t].status &= !spinand::STATUS_ERASE_FAILED;
                    st.array
                        .retain(|(tt, r), _| !(*tt == t && r >> eb_shift == block));
                }
                st.busy_polls = 3;
            }
            (0x7c, SpiMemData::In(buf)) if o.dummy_nbytes == 1 => buf[0] = st.dies[t].mbf,
            _ => return st.fail("unexpected operation"),
        }
        Ok(())
    }

    fn max_data_len(&self, _header_len: usize) -> Option<usize> {
        Some(self.0.lock().max_data.unwrap_or(usize::MAX))
    }
}

pub(super) fn part(table: &'static [SpinandInfo], model: &str) -> &'static SpinandInfo {
    table.iter().find(|i| i.model == model).unwrap()
}

fn opcodes(log: &[Logged]) -> Vec<u8> {
    log.iter().map(|l| l.opcode).collect()
}

fn pattern(len: usize, seed: u8) -> Vec<u8> {
    (0..len)
        .map(|i| (i as u8).wrapping_mul(31).wrapping_add(seed))
        .collect()
}

// ── Detection and set-up ────────────────────────────────────────────

fn smoke_spinand_detect_and_init() -> TestResult {
    // W25N02KV answers READID after a dummy byte: the driver must try
    // the two other ways first and not match their shifted bytes.
    let info = part(spinand::WINBOND, "W25N02KV");
    let model = Model::new(spinand::MFR_WINBOND, info);
    let (mtd, nand) = match spinand::new_device_with_chip("spi0.0", Box::new(model.clone())) {
        Ok(v) => v,
        Err(_) => return TestResult::Fail("W25N02KV not detected"),
    };
    kt_assert_eq!(model.fault(), None);
    kt_assert_eq!(nand.info().model, "W25N02KV");
    kt_assert_eq!(nand.manufacturer().name, "Winbond");
    kt_assert_eq!(nand.id(), &[0xef, 0xaa, 0x22][..]);
    let log = model.take_log();
    let ids: Vec<(u8, u8)> = log
        .iter()
        .filter(|l| l.opcode == op::READID)
        .map(|l| (l.addr_nbytes, l.dummy))
        .collect();
    kt_assert_eq!(ids, vec![(0, 0), (1, 0), (0, 1)]);
    kt_assert_eq!(log[0].opcode, op::RESET);
    // Geometry: 2048 blocks of 64 x 2 KiB pages, 128 OOB bytes, of
    // which the four 14-byte free regions are available.
    kt_assert_eq!(mtd.size(), 256 << 20);
    kt_assert_eq!(mtd.erasesize(), 128 << 10);
    kt_assert_eq!(mtd.writesize(), 2048);
    kt_assert_eq!(mtd.oobsize(), 128);
    kt_assert_eq!(mtd.oobavail(), 56);
    kt_assert_eq!(mtd.ecc_strength(), 8);
    kt_assert_eq!(mtd.ecc_step_size(), 512);
    kt_assert_eq!(mtd.bitflip_threshold(), 6);
    kt_assert_eq!(mtd.mtd_type(), MtdType::NandFlash);
    // spinand_init_flash(): blocks unlocked, OTP off, buffer-read mode
    // on (Winbond), the power-up ECC bit left alone; no QE bit on
    // this part, so QE stays as it came up.
    let die = model.die(0);
    kt_assert_eq!(die.lock, 0);
    kt_assert_eq!(die.cfg & CFG_OTP_ENABLE, 0);
    kt_assert!(die.cfg & (1 << 3) != 0);
    kt_assert_eq!(nand.cfg(0), Some(die.cfg));
    // The bad-block scan looked at every block once, raw.
    let reads: Vec<&Logged> = log.iter().filter(|l| l.opcode == op::PAGE_READ).collect();
    kt_assert_eq!(reads.len(), 2048);
    kt_assert!(reads.iter().all(|l| !l.ecc));
    kt_assert_eq!(mtd.ecc_stats().badblocks, 0);

    // GD5F1GQ4xA answers READID after an address byte and has a QE
    // bit, which the driver clears.
    let info = part(spinand::GIGADEVICE, "GD5F1GQ4xA");
    let model = Model::new(spinand::MFR_GIGADEVICE, info);
    let nand = match spinand::new_device_with_chip("spi0.1", Box::new(model.clone())) {
        Ok((_, n)) => n,
        Err(_) => return TestResult::Fail("GD5F1GQ4xA not detected"),
    };
    kt_assert_eq!(model.fault(), None);
    kt_assert_eq!(nand.info().model, "GD5F1GQ4xA");
    kt_assert_eq!(model.die(0).cfg & CFG_QUAD_ENABLE, 0);
    // Four free regions: one marker byte, then 7 + 8 + 8 + 8.
    kt_assert_eq!(nand.free_regions().len(), 4);
    kt_assert_eq!(nand.free_regions()[0].offset, 1);

    // An unknown ID is not a SPI NAND.
    let fake: &'static SpinandInfo = Box::leak(Box::new(SpinandInfo {
        devid: &[0x5a, 0x5a],
        ..*info
    }));
    let model = Model::new(0x11, fake);
    kt_assert_eq!(
        spinand::new_device("spi0.2", Box::new(model)).err(),
        Some(MtdError::NoDevice)
    );
    TestResult::Pass
}

kernel_test_in!("drivers/storage/mtd", smoke_spinand_detect_and_init);

// ── Page I/O and ECC status ─────────────────────────────────────────

fn smoke_spinand_page_io_and_ecc() -> TestResult {
    let info = part(spinand::WINBOND, "W25N02KV");
    let model = Model::new(spinand::MFR_WINBOND, info);
    let mtd = match spinand::new_device("spi0.0", Box::new(model.clone())) {
        Ok(m) => m,
        Err(_) => return TestResult::Fail("probe failed"),
    };
    model.take_log();

    // Two pages at block 5: PROGRAM LOAD (cache reset) + EXECUTE each,
    // with write enable and the on-die ECC on.
    let ws = 2048usize;
    let at = 5 * (128u64 << 10);
    let data = pattern(2 * ws, 7);
    kt_assert_eq!(mtd.write(at, &data), Ok(2 * ws));
    kt_assert_eq!(model.fault(), None);
    let log = model.take_log();
    let prog: Vec<u8> = opcodes(&log)
        .into_iter()
        .filter(|o| {
            matches!(
                *o,
                op::WR_EN | op::PROG_LOAD | op::PROG_LOAD_RANDOM | op::PROG_EXEC
            )
        })
        .collect();
    kt_assert_eq!(
        prog,
        vec![
            op::WR_EN,
            op::PROG_LOAD,
            op::PROG_EXEC,
            op::WR_EN,
            op::PROG_LOAD,
            op::PROG_EXEC
        ]
    );
    let exec: Vec<&Logged> = log.iter().filter(|l| l.opcode == op::PROG_EXEC).collect();
    kt_assert_eq!(exec[0].addr, 5 * 64);
    kt_assert_eq!(exec[1].addr, 5 * 64 + 1);
    kt_assert!(exec.iter().all(|l| l.ecc));
    // The whole page and OOB are loaded, the OOB left erased.
    let page = model.page(5 * 64);
    kt_assert_eq!(&page[..ws], &data[..ws]);
    kt_assert!(page[ws..].iter().all(|b| *b == 0xff));

    // Read back across the page boundary.
    let mut back = vec![0u8; 3000];
    let st = match mtd.read(at + 100, &mut back) {
        Ok(s) => s,
        Err(_) => return TestResult::Fail("read failed"),
    };
    kt_assert_eq!(&back[..], &data[100..3100]);
    kt_assert_eq!(st.max_bitflips, 0);
    let log = model.take_log();
    let cache: Vec<&Logged> = log
        .iter()
        .filter(|l| l.opcode == op::READ_FROM_CACHE_FAST)
        .collect();
    kt_assert_eq!(cache.len(), 2);
    kt_assert!(cache.iter().all(|l| l.addr == 0 && l.len == 2048 + 128));

    // Bitflips: W25N02KV refines the count from feature 0x30. Three
    // is under the threshold of six; seven is over it.
    model.flip(5 * 64, 0x10, 3);
    let mut buf = vec![0u8; ws];
    let st = mtd.read(at, &mut buf).unwrap_or_default();
    kt_assert_eq!(st.max_bitflips, 3);
    kt_assert!(!st.needs_scrub);
    kt_assert_eq!(mtd.ecc_stats().corrected, 3);
    model.flip(5 * 64 + 1, 0x30, 7);
    let st = mtd.read(at, &mut back).unwrap_or_default();
    kt_assert_eq!(st.max_bitflips, 7);
    kt_assert!(st.needs_scrub);
    kt_assert_eq!(mtd.ecc_stats().corrected, 13);

    // Uncorrectable: the data still comes back, then EBADMSG.
    model.flip(5 * 64 + 1, 0x20, 0);
    let mut both = vec![0u8; 2 * ws];
    kt_assert_eq!(mtd.read(at, &mut both), Err(MtdError::EccFailed));
    kt_assert_eq!(&both[..], &data[..]);
    kt_assert_eq!(mtd.ecc_stats().failed, 1);

    // Raw reads leave the on-die engine off and report nothing.
    model.take_log();
    let mut ops = OobReadOps {
        mode: OobMode::Raw,
        data: Some(&mut buf),
        oob: None,
        ooboffs: 0,
        retlen: 0,
        oobretlen: 0,
    };
    kt_assert!(mtd.read_oob(at + ws as u64, &mut ops).is_ok());
    kt_assert_eq!(ops.retlen, ws);
    let log = model.take_log();
    kt_assert!(log
        .iter()
        .filter(|l| l.opcode == op::PAGE_READ)
        .all(|l| !l.ecc));

    // A controller that moves 300 bytes at most: the cache read and
    // program load are split, and only the first load resets.
    let model = Model::new(spinand::MFR_WINBOND, info).with_max_data(300);
    let mtd = match spinand::new_device("spi0.1", Box::new(model.clone())) {
        Ok(m) => m,
        Err(_) => return TestResult::Fail("probe with a small controller failed"),
    };
    model.take_log();
    let data = pattern(ws, 99);
    kt_assert_eq!(mtd.write(0, &data), Ok(ws));
    let log = model.take_log();
    let loads: Vec<&Logged> = log
        .iter()
        .filter(|l| matches!(l.opcode, op::PROG_LOAD | op::PROG_LOAD_RANDOM))
        .collect();
    kt_assert_eq!(loads.len(), 8);
    kt_assert_eq!(loads[0].opcode, op::PROG_LOAD);
    kt_assert!(loads[1..].iter().all(|l| l.opcode == op::PROG_LOAD_RANDOM));
    kt_assert_eq!(loads[7].addr, 7 * 300);
    let mut back = vec![0u8; ws];
    kt_assert!(mtd.read(0, &mut back).is_ok());
    kt_assert_eq!(back, data);
    kt_assert_eq!(model.fault(), None);
    TestResult::Pass
}

kernel_test_in!("drivers/storage/mtd", smoke_spinand_page_io_and_ecc);

// ── OOB ─────────────────────────────────────────────────────────────

fn smoke_spinand_oob_modes() -> TestResult {
    let info = part(spinand::WINBOND, "W25N01GV");
    let model = Model::new(spinand::MFR_WINBOND, info);
    let (mtd, nand) = match spinand::new_device_with_chip("spi0.0", Box::new(model.clone())) {
        Ok(v) => v,
        Err(_) => return TestResult::Fail("probe failed"),
    };
    kt_assert_eq!(info.layout, OobLayout::W25m02gv);
    kt_assert_eq!(mtd.oobavail(), 24);
    let _ = nand;
    let ws = 2048usize;

    // Auto OOB with data: 10 free bytes from free byte 3 land in the
    // free regions (section 0 at 2..8, section 1 at 18..24).
    let data = pattern(ws, 1);
    let user: Vec<u8> = (0..10u8).map(|i| 0xa0 + i).collect();
    let mut ops = OobWriteOps {
        mode: OobMode::Auto,
        data: Some(&data),
        oob: Some(&user),
        ooboffs: 3,
        retlen: 0,
        oobretlen: 0,
    };
    kt_assert!(mtd.write_oob(0, &mut ops).is_ok());
    kt_assert_eq!((ops.retlen, ops.oobretlen), (ws, 10));
    let page = model.page(0);
    let oob = &page[ws..];
    kt_assert_eq!(&oob[..5], &[0xff; 5][..]);
    kt_assert_eq!(&oob[5..8], &user[..3]);
    kt_assert_eq!(&oob[8..18], &[0xff; 10][..]);
    kt_assert_eq!(&oob[18..24], &user[3..9]);
    kt_assert_eq!(
        &oob[24..34],
        &[0xff, 0xff, 0xff, 0xff, 0xff, 0xff, 0xff, 0xff, 0xff, 0xff][..]
    );
    kt_assert_eq!(oob[34], user[9]);

    // Read it back the same way, OOB only: one page read, the cache
    // read starts at the OOB column.
    model.take_log();
    let mut got = [0u8; 10];
    let mut ops = OobReadOps {
        mode: OobMode::Auto,
        data: None,
        oob: Some(&mut got),
        ooboffs: 3,
        retlen: 0,
        oobretlen: 0,
    };
    kt_assert!(mtd.read_oob(0, &mut ops).is_ok());
    kt_assert_eq!(ops.oobretlen, 10);
    kt_assert_eq!(&got[..], &user[..]);
    let log = model.take_log();
    let cache: Vec<&Logged> = log
        .iter()
        .filter(|l| l.opcode == op::READ_FROM_CACHE_FAST)
        .collect();
    kt_assert_eq!(cache.len(), 1);
    kt_assert_eq!((cache[0].addr, cache[0].len), (ws as u64, 64));
    kt_assert!(log
        .iter()
        .filter(|l| l.opcode == op::PAGE_READ)
        .all(|l| l.ecc));

    // Placed OOB over two pages: 64 bytes per page, the second page's
    // from its start.
    let place: Vec<u8> = (0..80u8).collect();
    let mut ops = OobWriteOps {
        mode: OobMode::Place,
        data: None,
        oob: Some(&place),
        ooboffs: 40,
        retlen: 0,
        oobretlen: 0,
    };
    kt_assert!(mtd.write_oob(4 * ws as u64, &mut ops).is_ok());
    kt_assert_eq!(ops.oobretlen, 80);
    kt_assert_eq!(&model.page(4)[ws + 40..ws + 64], &place[..24]);
    kt_assert!(model.page(4)[..ws].iter().all(|b| *b == 0xff));
    kt_assert_eq!(&model.page(5)[ws..ws + 56], &place[24..]);

    // Raw OOB reads see the marker bytes.
    let mut raw = [0u8; 64];
    let mut ops = OobReadOps {
        mode: OobMode::Raw,
        data: None,
        oob: Some(&mut raw),
        ooboffs: 0,
        retlen: 0,
        oobretlen: 0,
    };
    kt_assert!(mtd.read_oob(4 * ws as u64, &mut ops).is_ok());
    kt_assert_eq!(&raw[40..], &place[..24]);
    kt_assert_eq!(&raw[..2], &[0xff, 0xff][..]);
    kt_assert_eq!(model.fault(), None);
    TestResult::Pass
}

kernel_test_in!("drivers/storage/mtd", smoke_spinand_oob_modes);

// ── Erase, failures and bad blocks ──────────────────────────────────

fn smoke_spinand_erase_and_bad_blocks() -> TestResult {
    let info = part(spinand::MACRONIX, "MX35LF1GE4AB");
    let model = Model::new(spinand::MFR_MACRONIX, info);
    let ws = 2048usize;
    let es = 64 * ws as u64;
    // Block 3 comes bad from the factory: a zero in its marker.
    let mut bad = vec![0xff; ws + 64];
    bad[ws + 1] = 0x00;
    model.set_page(3 * 64, bad);
    let (mtd, nand) = match spinand::new_device_with_chip("spi0.0", Box::new(model.clone())) {
        Ok(v) => v,
        Err(_) => return TestResult::Fail("probe failed"),
    };
    kt_assert_eq!(mtd.block_isbad(3 * es), Ok(true));
    kt_assert_eq!(mtd.block_isbad(2 * es), Ok(false));
    kt_assert_eq!(nand.bbt_entry(3 * es), Some(BbtEntry::FactoryBad));
    kt_assert_eq!(mtd.ecc_stats().badblocks, 1);

    // Erase: each block, block-start rows; written data goes.
    kt_assert_eq!(mtd.write(es, &pattern(ws, 5)), Ok(ws));
    model.take_log();
    kt_assert_eq!(mtd.erase(es, 2 * es), Ok(()));
    let log = model.take_log();
    let erases: Vec<u64> = log
        .iter()
        .filter(|l| l.opcode == op::BLK_ERASE)
        .map(|l| l.addr)
        .collect();
    kt_assert_eq!(erases, vec![64, 128]);
    kt_assert!(model.page(64).iter().all(|b| *b == 0xff));

    // A range over the bad block stops there with its address.
    kt_assert_eq!(
        mtd.erase(2 * es, 2 * es),
        Err(MtdError::EraseFailed { fail_addr: 3 * es })
    );
    // An erase failure reports the failing block.
    model.0.lock().erase_fail.insert((0, 6));
    kt_assert_eq!(
        mtd.erase(5 * es, 2 * es),
        Err(MtdError::EraseFailed { fail_addr: 6 * es })
    );
    // A program failure is an I/O error.
    let row = model.row(7 * 64);
    model.0.lock().prog_fail.insert(row);
    kt_assert_eq!(mtd.write(7 * es, &pattern(ws, 3)), Err(MtdError::Io));

    // Macronix refines a "has bitflips" verdict with READ ECCSR.
    kt_assert_eq!(mtd.write(8 * es, &pattern(ws, 4)), Ok(ws));
    model.flip(8 * 64, 0x10, 2);
    let mut buf = vec![0u8; ws];
    kt_assert_eq!(mtd.read(8 * es, &mut buf).map(|s| s.max_bitflips), Ok(2));

    // Mark block 7 bad: a raw program of a zero marker, no erase, and
    // the table and the count follow.
    model.0.lock().prog_fail.clear();
    model.take_log();
    kt_assert_eq!(mtd.block_markbad(7 * es), Ok(()));
    let log = model.take_log();
    kt_assert!(!log.iter().any(|l| l.opcode == op::BLK_ERASE));
    let exec: Vec<&Logged> = log.iter().filter(|l| l.opcode == op::PROG_EXEC).collect();
    kt_assert_eq!(exec.len(), 1);
    kt_assert!(!exec[0].ecc);
    kt_assert_eq!(&model.page(7 * 64)[ws..ws + 2], &[0, 0][..]);
    kt_assert_eq!(mtd.block_isbad(7 * es), Ok(true));
    kt_assert_eq!(nand.bbt_entry(7 * es), Some(BbtEntry::Worn));
    kt_assert_eq!(mtd.ecc_stats().badblocks, 2);
    kt_assert_eq!(model.fault(), None);
    TestResult::Pass
}

kernel_test_in!("drivers/storage/mtd", smoke_spinand_erase_and_bad_blocks);

// ── Dies and planes ─────────────────────────────────────────────────

fn smoke_spinand_targets_and_planes() -> TestResult {
    // Micron MT29F4G01ADAGD: two dies behind feature 0xd0, two planes
    // without a plane bit in the column.
    let info = part(spinand::MICRON, "MT29F4G01ADAGD");
    let model = Model::new(spinand::MFR_MICRON, info);
    let mtd = match spinand::new_device("spi0.0", Box::new(model.clone())) {
        Ok(m) => m,
        Err(_) => return TestResult::Fail("MT29F4G01ADAGD not detected"),
    };
    kt_assert_eq!(mtd.size(), 512 << 20);
    // Both dies were set up.
    kt_assert_eq!((model.die(0).lock, model.die(1).lock), (0, 0));
    let ws = 2048usize;
    let die1 = 256u64 << 20;
    let data = pattern(ws, 42);
    model.take_log();
    kt_assert_eq!(mtd.write(die1 + 64 * ws as u64, &data), Ok(ws));
    let log = model.take_log();
    let exec = log.iter().find(|l| l.opcode == op::PROG_EXEC);
    kt_assert_eq!(exec.map(|l| (l.target, l.addr)), Some((1, 64)));
    kt_assert_eq!(
        model.0.lock().array.get(&(1, 64)).map(|p| p[..ws].to_vec()),
        Some(data.clone())
    );
    let mut back = vec![0u8; ws];
    kt_assert!(mtd.read(die1 + 64 * ws as u64, &mut back).is_ok());
    kt_assert_eq!(back, data);
    // Micron's three-bit status: 4 to 6 bitflips report 6.
    let key = (1usize, 64u32);
    model.0.lock().flips.insert(key, (0x30, 0));
    kt_assert_eq!(
        mtd.read(die1 + 64 * ws as u64, &mut back)
            .map(|s| s.max_bitflips),
        Ok(6)
    );
    kt_assert_eq!(model.fault(), None);

    // Macronix MX35LF2GE4AB: the plane goes in column bit 12 for both
    // cache reads and program loads; block 1 is on plane 1.
    let info = part(spinand::MACRONIX, "MX35LF2GE4AB");
    let model = Model::new(spinand::MFR_MACRONIX, info);
    let mtd = match spinand::new_device("spi0.1", Box::new(model.clone())) {
        Ok(m) => m,
        Err(_) => return TestResult::Fail("MX35LF2GE4AB not detected"),
    };
    model.take_log();
    let at = 64 * ws as u64;
    kt_assert_eq!(mtd.write(at, &data), Ok(ws));
    kt_assert!(mtd.read(at, &mut back).is_ok());
    kt_assert_eq!(back, data);
    let log = model.take_log();
    let load = log.iter().find(|l| l.opcode == op::PROG_LOAD);
    kt_assert_eq!(load.map(|l| l.addr), Some(1 << 12));
    let read = log.iter().find(|l| l.opcode == op::READ_FROM_CACHE_FAST);
    kt_assert_eq!(read.map(|l| l.addr), Some(1 << 12));
    kt_assert_eq!(model.fault(), None);

    // Winbond W25M02GV: two dies selected with opcode 0xc2.
    let info = part(spinand::WINBOND, "W25M02GV");
    let model = Model::new(spinand::MFR_WINBOND, info);
    let mtd = match spinand::new_device("spi0.2", Box::new(model.clone())) {
        Ok(m) => m,
        Err(_) => return TestResult::Fail("W25M02GV not detected"),
    };
    // The bad-block scan ended on die 1.
    model.take_log();
    kt_assert!(mtd.read(0, &mut back).is_ok());
    let log = model.take_log();
    kt_assert_eq!(log[0].opcode, op::WINBOND_SELECT_TARGET);
    kt_assert_eq!(model.0.lock().target, 0);
    kt_assert!(mtd.read(128 << 20, &mut back).is_ok());
    let log = model.take_log();
    kt_assert_eq!(log[0].opcode, op::WINBOND_SELECT_TARGET);
    kt_assert_eq!(model.0.lock().target, 1);
    kt_assert_eq!(log[1].target, 1);
    kt_assert_eq!(model.fault(), None);
    TestResult::Pass
}

kernel_test_in!("drivers/storage/mtd", smoke_spinand_targets_and_planes);

// ── OTP areas (nand/spi/otp.c, micron.c) ────────────────────────────

fn smoke_spinand_otp_areas() -> TestResult {
    let info = part(spinand::MICRON, "MT29F2G01ABAGD");
    let model = Model::new(spinand::MFR_MICRON, info);
    // Two factory pages, written at the factory.
    let ps = 2048 + 128;
    let fact = pattern(2 * ps, 7);
    {
        let mut st = model.0.lock();
        st.otp.insert((0, 0), fact[..ps].to_vec());
        st.otp.insert((0, 1), fact[ps..].to_vec());
    }
    let (mtd, nand) = match spinand::new_device_with_chip("spi0.0", Box::new(model.clone())) {
        Ok(v) => v,
        Err(_) => return TestResult::Fail("MT29F2G01ABAGD not detected"),
    };
    kt_assert_eq!(model.fault(), None);
    kt_assert_eq!(nand.otp_page_size(), ps);
    kt_assert_eq!(nand.user_otp_size(), 12 * ps as u64);
    kt_assert_eq!(nand.fact_otp_size(), 2 * ps as u64);
    kt_assert_eq!(
        mtd.otp_ops(),
        otp_op::FACT_INFO
            | otp_op::FACT_READ
            | otp_op::USER_INFO
            | otp_op::USER_READ
            | otp_op::USER_WRITE
            | otp_op::USER_LOCK
    );
    let otp_off = |model: &Model| {
        model.die(0).cfg & (CFG_OTP_ENABLE | MICRON_MT29F2G01ABAGD_CFG_OTP_STATE) == 0
    };

    // One region per area, unlocked.
    let user = OtpInfo {
        start: 0,
        length: 12 * ps as u32,
        locked: 0,
    };
    kt_assert_eq!(mtd.get_user_prot_info(12), Ok(vec![user]));
    kt_assert_eq!(
        mtd.get_fact_prot_info(4096),
        Ok(vec![OtpInfo {
            length: 2 * ps as u32,
            ..user
        }])
    );
    kt_assert_eq!(mtd.get_user_prot_info(11), Err(MtdError::Invalid));
    kt_assert!(otp_off(&model));

    // The factory area reads back page by page, OOB included, raw.
    let _ = model.take_log();
    let mut buf = vec![0u8; 2 * ps];
    kt_assert_eq!(mtd.read_fact_prot_reg(0, &mut buf), Ok(2 * ps));
    kt_assert_eq!(buf, fact);
    let log = model.take_log();
    let rows: Vec<u64> = log
        .iter()
        .filter(|l| l.opcode == op::PAGE_READ)
        .map(|l| l.addr)
        .collect();
    kt_assert_eq!(rows, vec![0, 1]);
    kt_assert!(log
        .iter()
        .filter(|l| l.opcode == op::PAGE_READ)
        .all(|l| !l.ecc));
    kt_assert!(otp_off(&model));
    // A range past the area is refused whole, not clipped.
    let mut buf = vec![0u8; 16];
    kt_assert_eq!(
        mtd.read_fact_prot_reg(2 * ps as u64 - 8, &mut buf),
        Err(MtdError::Invalid)
    );

    // A user write across a page boundary lands in OTP pages 2 and 3;
    // the rest of each page stays erased.
    let data = pattern(500, 3);
    kt_assert_eq!(mtd.write_user_prot_reg(2000, &data), Ok(500));
    kt_assert_eq!(model.fault(), None);
    kt_assert!(otp_off(&model));
    {
        let st = model.0.lock();
        let p2 = st.otp.get(&(0, 2)).cloned().unwrap_or_default();
        let p3 = st.otp.get(&(0, 3)).cloned().unwrap_or_default();
        kt_assert_eq!(p2.len(), ps);
        kt_assert_eq!(&p2[2000..], &data[..ps - 2000]);
        kt_assert!(p2[..2000].iter().all(|&b| b == 0xff));
        kt_assert_eq!(&p3[..500 - (ps - 2000)], &data[ps - 2000..]);
        kt_assert!(p3[500 - (ps - 2000)..].iter().all(|&b| b == 0xff));
        // The main array was not touched.
        kt_assert!(!st.array.contains_key(&(0, 2)));
    }
    let mut back = vec![0u8; 500];
    kt_assert_eq!(mtd.read_user_prot_reg(2000, &mut back), Ok(500));
    kt_assert_eq!(back, data);
    kt_assert_eq!(
        mtd.write_user_prot_reg(12 * ps as u64, &[0]),
        Err(MtdError::Invalid)
    );
    // The normal array still reads with OTP mode off.
    let mut page = vec![0u8; 2048];
    kt_assert_eq!(mtd.read(0, &mut page).map(|_| ()), Ok(()));
    kt_assert_eq!(model.fault(), None);

    // Locking programs row 0 in the lock state; the area then reads
    // as locked and refuses programs.
    kt_assert_eq!(mtd.lock_user_prot_reg(0, 12 * ps as u64), Ok(()));
    kt_assert!(model.0.lock().otp_locked);
    kt_assert!(otp_off(&model));
    kt_assert_eq!(
        mtd.get_user_prot_info(12),
        Ok(vec![OtpInfo { locked: 1, ..user }])
    );
    kt_assert_eq!(mtd.write_user_prot_reg(0, &[0]), Err(MtdError::Io));
    kt_assert!(otp_off(&model));
    kt_assert_eq!(nand.cfg(0), Some(model.die(0).cfg));
    kt_assert_eq!(
        mtd.lock_user_prot_reg(0, 12 * ps as u64 + 1),
        Err(MtdError::Invalid)
    );
    kt_assert_eq!(model.fault(), None);

    // A part without OTP pages offers no OTP hooks.
    let info = part(spinand::WINBOND, "W25N02KV");
    let model = Model::new(spinand::MFR_WINBOND, info);
    let (mtd, _) = match spinand::new_device_with_chip("spi0.1", Box::new(model.clone())) {
        Ok(v) => v,
        Err(_) => return TestResult::Fail("W25N02KV not detected"),
    };
    kt_assert_eq!(mtd.otp_ops(), 0);
    let mut buf = [0u8; 4];
    kt_assert_eq!(
        mtd.read_user_prot_reg(0, &mut buf),
        Err(MtdError::NotSupported)
    );
    kt_assert_eq!(model.fault(), None);
    TestResult::Pass
}
kernel_test_in!("drivers/storage/mtd", smoke_spinand_otp_areas);
