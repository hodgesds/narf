// SPDX-License-Identifier: GPL-2.0-or-later
// SPDX-FileCopyrightText: NARF contributors
// Linux kernel credits: see LICENSES.md.

//! Smokes for software Hamming ECC and raw NAND.
//!
//! The chip is modelled behind [`NandController`]: it answers READID
//! (with or without an ONFI signature and parameter page), RESET and
//! STATUS, keeps a page register that READ0/READSTART fill and
//! SEQIN/data-out/PAGEPROG drain with NAND semantics (a program only
//! clears bits), erases blocks to `0xff`, honours a write-protect pin,
//! can fail a chosen program or erase, and logs every operation so the
//! smokes can check the command, address and data cycles. Pages are
//! stored sparsely; unwritten pages read as `0xff`.

use alloc::boxed::Box;
use alloc::collections::BTreeMap;
use alloc::sync::Arc;
use alloc::vec;
use alloc::vec::Vec;

use narf_kernel_test::{kernel_test_in, kt_assert, kt_assert_eq, TestResult};
use narf_lib::sync::IrqSafeSpinLock;

use crate::nand_hamming::{self, Correction};
use crate::rawnand::{
    self, BbtEntry, EccMode, NandController, NandInstr, RawNand, NAND_CMD_ERASE1, NAND_CMD_ERASE2,
    NAND_CMD_PAGEPROG, NAND_CMD_PARAM, NAND_CMD_READ0, NAND_CMD_READID, NAND_CMD_READSTART,
    NAND_CMD_RESET, NAND_CMD_SEQIN, NAND_CMD_STATUS, NAND_STATUS_FAIL, NAND_STATUS_READY,
    NAND_STATUS_WP, ONFI_CRC_BASE,
};
use crate::{MtdError, MtdInfo, MtdType, OobMode, OobReadOps, OobWriteOps, MTD_CAP_NANDFLASH};

// ── The chip model ──────────────────────────────────────────────────

#[derive(Clone, Debug, PartialEq, Eq)]
enum Ev {
    Cmd(u8),
    Addr(Vec<u8>),
    In(usize),
    Out(usize),
    Wait,
}

#[derive(Copy, Clone, Debug, PartialEq, Eq)]
enum Src {
    None,
    Id(u8),
    Status,
    Reg,
    Param,
}

#[derive(Debug)]
struct State {
    id: [u8; 8],
    /// ID returned from the second READID on (a flaky bus).
    later_id: Option<[u8; 8]>,
    id_reads: u32,
    onfi: Vec<u8>,
    pagesize: usize,
    oobsize: usize,
    ppb: u32,
    row_cycles: usize,
    pages: BTreeMap<u32, Vec<u8>>,
    wp: bool,
    fail_prog: Option<u32>,
    fail_erase: Option<u32>,
    log: Vec<Vec<Ev>>,
    fault: Option<&'static str>,
    last_cmd: u8,
    col: usize,
    page: u32,
    reg: Vec<u8>,
    fail: bool,
    src: Src,
}

impl State {
    fn new(id: [u8; 8], pagesize: usize, oobsize: usize, ppb: u32, row_cycles: usize) -> Self {
        Self {
            id,
            later_id: None,
            id_reads: 0,
            onfi: Vec::new(),
            pagesize,
            oobsize,
            ppb,
            row_cycles,
            pages: BTreeMap::new(),
            wp: false,
            fail_prog: None,
            fail_erase: None,
            log: Vec::new(),
            fault: None,
            last_cmd: 0,
            col: 0,
            page: 0,
            reg: Vec::new(),
            fail: false,
            src: Src::None,
        }
    }

    fn raw_page(&self, page: u32) -> Vec<u8> {
        self.pages
            .get(&page)
            .cloned()
            .unwrap_or_else(|| vec![0xff; self.pagesize + self.oobsize])
    }

    fn page_mut(&mut self, page: u32) -> &mut Vec<u8> {
        let len = self.pagesize + self.oobsize;
        self.pages.entry(page).or_insert_with(|| vec![0xff; len])
    }

    fn status(&self) -> u8 {
        let mut s = NAND_STATUS_READY;
        if !self.wp {
            s |= NAND_STATUS_WP;
        }
        if self.fail {
            s |= NAND_STATUS_FAIL;
        }
        s
    }

    fn cmd(&mut self, c: u8) {
        match c {
            NAND_CMD_RESET => {
                self.fail = false;
                self.src = Src::None;
            }
            NAND_CMD_READSTART => {
                if self.last_cmd != NAND_CMD_READ0 {
                    self.fault = Some("READSTART without READ0");
                }
                self.reg = self.raw_page(self.page);
                self.src = Src::Reg;
            }
            NAND_CMD_SEQIN => self.reg = vec![0xff; self.pagesize + self.oobsize],
            NAND_CMD_PAGEPROG => {
                if self.last_cmd != NAND_CMD_SEQIN {
                    self.fault = Some("PAGEPROG without SEQIN");
                }
                self.fail = self.wp || self.fail_prog == Some(self.page);
                if !self.fail {
                    let reg = core::mem::take(&mut self.reg);
                    let page = self.page;
                    for (d, s) in self.page_mut(page).iter_mut().zip(reg) {
                        *d &= s;
                    }
                }
            }
            NAND_CMD_ERASE2 => {
                if self.last_cmd != NAND_CMD_ERASE1 {
                    self.fault = Some("ERASE2 without ERASE1");
                }
                let block = self.page / self.ppb;
                self.fail = self.wp || self.fail_erase == Some(block);
                if self.page % self.ppb != 0 {
                    self.fault = Some("erase row not block-aligned");
                }
                if !self.fail {
                    let first = block * self.ppb;
                    self.pages
                        .retain(|p, _| *p < first || *p >= first + self.ppb);
                }
            }
            NAND_CMD_STATUS => self.src = Src::Status,
            NAND_CMD_READ0 | NAND_CMD_READID | NAND_CMD_PARAM | NAND_CMD_ERASE1 => {}
            _ => self.fault = Some("unexpected command"),
        }
        if c != NAND_CMD_STATUS {
            self.last_cmd = c;
        }
    }

    fn addr(&mut self, a: &[u8]) {
        match self.last_cmd {
            NAND_CMD_READID => self.src = Src::Id(a[0]),
            NAND_CMD_PARAM => {
                self.src = Src::Param;
                self.col = 0;
            }
            NAND_CMD_READ0 | NAND_CMD_SEQIN => {
                if a.len() != 2 + self.row_cycles {
                    self.fault = Some("wrong number of address cycles");
                    return;
                }
                self.col = a[0] as usize | (a[1] as usize) << 8;
                self.page = a[2..]
                    .iter()
                    .rev()
                    .fold(0u32, |acc, &b| acc << 8 | b as u32);
            }
            NAND_CMD_ERASE1 => {
                if a.len() != self.row_cycles {
                    self.fault = Some("wrong number of row cycles");
                    return;
                }
                self.page = a.iter().rev().fold(0u32, |acc, &b| acc << 8 | b as u32);
            }
            _ => self.fault = Some("unexpected address"),
        }
    }

    fn data_in(&mut self, buf: &mut [u8]) {
        match self.src {
            Src::Id(0) => {
                self.id_reads += 1;
                let id = match self.later_id {
                    Some(l) if self.id_reads > 1 => l,
                    _ => self.id,
                };
                for (i, b) in buf.iter_mut().enumerate() {
                    *b = id[i % 8];
                }
            }
            Src::Id(0x20) => {
                let sig: &[u8] = if self.onfi.is_empty() {
                    &[0; 4]
                } else {
                    b"ONFI"
                };
                for (i, b) in buf.iter_mut().enumerate() {
                    *b = sig[i % 4];
                }
            }
            Src::Status => buf.fill(self.status()),
            Src::Reg => {
                if self.col + buf.len() > self.reg.len() {
                    self.fault = Some("read past the page register");
                    return;
                }
                buf.copy_from_slice(&self.reg[self.col..self.col + buf.len()]);
                self.col += buf.len();
            }
            Src::Param => {
                if self.col + buf.len() > self.onfi.len() {
                    self.fault = Some("read past the parameter pages");
                    return;
                }
                buf.copy_from_slice(&self.onfi[self.col..self.col + buf.len()]);
                self.col += buf.len();
            }
            _ => self.fault = Some("data in with nothing to read"),
        }
    }

    fn data_out(&mut self, buf: &[u8]) {
        if self.last_cmd != NAND_CMD_SEQIN || self.col + buf.len() > self.reg.len() {
            self.fault = Some("bad data out");
            return;
        }
        self.reg[self.col..self.col + buf.len()].copy_from_slice(buf);
        self.col += buf.len();
    }

    fn flip(&mut self, page: u32, byte: usize, bit: u8) {
        self.page_mut(page)[byte] ^= 1 << bit;
    }
}

type Shared = Arc<IrqSafeSpinLock<State>>;

#[derive(Debug)]
struct Ctl(Shared);

impl NandController for Ctl {
    fn exec_op(&mut self, instrs: &mut [NandInstr<'_>]) -> Result<(), MtdError> {
        let mut s = self.0.lock();
        let mut evs = Vec::new();
        for i in instrs.iter_mut() {
            match i {
                NandInstr::Cmd(c) => {
                    evs.push(Ev::Cmd(*c));
                    s.cmd(*c);
                }
                NandInstr::Addr(a) => {
                    evs.push(Ev::Addr(a.to_vec()));
                    s.addr(a);
                }
                NandInstr::DataIn(b) => {
                    evs.push(Ev::In(b.len()));
                    s.data_in(b);
                }
                NandInstr::DataOut(b) => {
                    evs.push(Ev::Out(b.len()));
                    s.data_out(b);
                }
                NandInstr::WaitRdy { .. } => evs.push(Ev::Wait),
            }
        }
        s.log.push(evs);
        Ok(())
    }
}

/// An ONFI 2.0 parameter page (one copy) with a valid CRC.
fn onfi_page(pagesize: u32, oobsize: u16, ppb: u32, blocks: u32) -> [u8; 256] {
    let mut p = [0u8; 256];
    p[..4].copy_from_slice(b"ONFI");
    p[4..6].copy_from_slice(&((1u16 << 1) | (1 << 2)).to_le_bytes());
    p[8..10].copy_from_slice(&(1u16 << 1).to_le_bytes()); // read cache
    p[32..44].copy_from_slice(b"MICRON      ");
    p[44..64].copy_from_slice(b"MT29F16M08TEST      ");
    p[80..84].copy_from_slice(&pagesize.to_le_bytes());
    p[84..86].copy_from_slice(&oobsize.to_le_bytes());
    p[92..96].copy_from_slice(&ppb.to_le_bytes());
    p[96..100].copy_from_slice(&blocks.to_le_bytes());
    p[100] = 1; // lun_count
    p[101] = 0x23;
    p[102] = 1; // bits_per_cell
    p[112] = 4; // ecc_bits
    p[133..135].copy_from_slice(&600u16.to_le_bytes());
    p[135..137].copy_from_slice(&3000u16.to_le_bytes());
    p[137..139].copy_from_slice(&25u16.to_le_bytes());
    let crc = rawnand::onfi_crc16(ONFI_CRC_BASE, &p[..254]);
    p[254..].copy_from_slice(&crc.to_le_bytes());
    p
}

const PAGE: usize = 2048;
const OOB: usize = 64;
const PPB: u32 = 64;
const BLOCKS: u32 = 16;
const ES: u64 = PAGE as u64 * PPB as u64;

/// A 2 MiB ONFI chip: 2 KiB pages, 64 OOB bytes, 64 pages per block.
fn onfi_chip() -> Shared {
    let mut s = State::new([0x2c, 0x01, 0, 0, 0, 0, 0, 0], PAGE, OOB, PPB, 2);
    let p = onfi_page(PAGE as u32, OOB as u16, PPB, BLOCKS);
    for _ in 0..3 {
        s.onfi.extend_from_slice(&p);
    }
    Arc::new(IrqSafeSpinLock::new(s))
}

fn scan(chip: &Shared, ecc: EccMode) -> Result<(Arc<MtdInfo>, Arc<RawNand>), MtdError> {
    rawnand::new_device_with_chip("nand0", Box::new(Ctl(chip.clone())), ecc)
}

const HAMMING_256: EccMode = EccMode::SoftHamming { step: 256 };

fn pattern(len: usize, seed: u8) -> Vec<u8> {
    (0..len)
        .map(|i| (i as u8).wrapping_mul(31).wrapping_add(seed) ^ (i >> 8) as u8)
        .collect()
}

// ── Software Hamming ────────────────────────────────────────────────

fn smoke_nand_hamming_ecc() -> TestResult {
    // An erased step's code is all ones, so erased pages read clean.
    kt_assert_eq!(nand_hamming::calculate(&[0xff; 256], false), [0xff; 3]);
    kt_assert_eq!(nand_hamming::calculate(&[0xff; 512], false), [0xff; 3]);
    let mut data = pattern(256, 7);
    let code = nand_hamming::calculate(&data, false);
    let sm = nand_hamming::calculate(&data, true);
    // Smart Media order swaps the first two bytes.
    kt_assert_eq!((sm[0], sm[1], sm[2]), (code[1], code[0], code[2]));
    // Every single data bitflip is corrected.
    for byte in [0usize, 1, 100, 255] {
        for bit in 0..8 {
            data[byte] ^= 1 << bit;
            let calc = nand_hamming::calculate(&data, false);
            kt_assert_eq!(
                nand_hamming::correct(&mut data, &code, &calc, false),
                Correction::Corrected
            );
            kt_assert_eq!(data, pattern(256, 7));
        }
    }
    // A flip in the stored code is reported, the data left alone.
    let mut bad = code;
    bad[1] ^= 0x10;
    kt_assert_eq!(
        nand_hamming::correct(&mut data, &bad, &code, false),
        Correction::Corrected
    );
    kt_assert_eq!(data, pattern(256, 7));
    // Two data flips cannot be corrected.
    data[3] ^= 1;
    data[200] ^= 0x40;
    let calc = nand_hamming::calculate(&data, false);
    kt_assert_eq!(
        nand_hamming::correct(&mut data, &code, &calc, false),
        Correction::Uncorrectable
    );
    TestResult::Pass
}
kernel_test_in!("drivers/storage/mtd", smoke_nand_hamming_ecc);

// ── Detection ───────────────────────────────────────────────────────

fn smoke_rawnand_onfi_detect() -> TestResult {
    let p = onfi_page(PAGE as u32, OOB as u16, PPB, 20);
    let mut three = Vec::new();
    for _ in 0..3 {
        three.extend_from_slice(&p);
    }
    let onfi = match rawnand::parse_onfi(&three) {
        Some(o) => o,
        None => return TestResult::Fail("ONFI page not parsed"),
    };
    kt_assert_eq!(onfi.version, 20);
    kt_assert_eq!(onfi.manufacturer.as_str(), "MICRON");
    kt_assert_eq!(onfi.model.as_str(), "MT29F16M08TEST");
    // 20 blocks per LUN round down to 16.
    kt_assert_eq!(onfi.memorg.eraseblocks_per_lun, 16);
    kt_assert_eq!(onfi.memorg.pages_per_eraseblock, PPB);
    kt_assert_eq!(onfi.ecc_bits, Some(4));
    kt_assert_eq!(
        (onfi.t_prog_us, onfi.t_bers_us, onfi.t_r_us),
        (600, 3000, 25)
    );
    kt_assert!(onfi.read_cache);
    // A bad first copy falls through to the second.
    three[10] ^= 0xff;
    kt_assert!(rawnand::parse_onfi(&three).is_some());
    // Every copy bad in a different place: the bit-wise majority
    // recovers the page.
    three[256 + 50] ^= 0x01;
    three[512 + 90] ^= 0x80;
    kt_assert_eq!(
        rawnand::parse_onfi(&three).map(|o| o.memorg),
        Some(onfi.memorg)
    );
    // Two copies bad in the same bit: nothing to recover.
    three[256 + 10] ^= 0xff;
    kt_assert!(rawnand::parse_onfi(&three).is_none());

    // Device ID 0x01 is not in the table, so ONFI sizes the chip.
    let chip = onfi_chip();
    let (mtd, nand) = match scan(&chip, HAMMING_256) {
        Ok(x) => x,
        Err(_) => return TestResult::Fail("ONFI chip not detected"),
    };
    let probe = nand.probe_info();
    kt_assert_eq!(probe.manufacturer, Some("Micron"));
    kt_assert_eq!(probe.model.as_str(), "MT29F16M08TEST");
    kt_assert_eq!(probe.ecc_requirement, (4, 512));
    kt_assert_eq!(probe.row_cycles, 2);
    kt_assert_eq!(probe.timings.t_prog_us, 600);
    kt_assert_eq!(mtd.mtd_type(), MtdType::NandFlash);
    kt_assert_eq!(mtd.flags(), MTD_CAP_NANDFLASH);
    kt_assert_eq!(mtd.size(), BLOCKS as u64 * ES);
    kt_assert_eq!(mtd.erasesize() as u64, ES);
    kt_assert_eq!(mtd.writesize() as usize, PAGE);
    kt_assert_eq!(mtd.oobsize() as usize, OOB);
    // Hamming layout for 64 OOB bytes: ECC at 40..64, free 2..40.
    kt_assert_eq!(mtd.oobavail(), 38);
    kt_assert_eq!(mtd.ecc_strength(), 1);
    kt_assert_eq!(mtd.ecc_step_size(), 256);
    kt_assert_eq!(mtd.bitflip_threshold(), 1);
    // Reset, READID 2, READID 8, READID 0x20, PARAM, then one OOB read
    // per block for the bad block scan.
    let log = chip.lock().log.clone();
    kt_assert_eq!(log[0], vec![Ev::Cmd(NAND_CMD_RESET), Ev::Wait]);
    kt_assert_eq!(
        log[1],
        vec![Ev::Cmd(NAND_CMD_READID), Ev::Addr(vec![0]), Ev::In(2)]
    );
    kt_assert_eq!(log[2][2], Ev::In(8));
    kt_assert_eq!(log[3][1], Ev::Addr(vec![0x20]));
    kt_assert_eq!(
        log[4],
        vec![
            Ev::Cmd(NAND_CMD_PARAM),
            Ev::Addr(vec![0]),
            Ev::Wait,
            Ev::In(768)
        ]
    );
    kt_assert_eq!(log.len(), 5 + BLOCKS as usize);
    kt_assert_eq!(
        log[5 + 3],
        vec![
            Ev::Cmd(NAND_CMD_READ0),
            Ev::Addr(vec![0x00, 0x08, 3 * PPB as u8, 0]),
            Ev::Cmd(NAND_CMD_READSTART),
            Ev::Wait,
            Ev::In(OOB)
        ]
    );
    kt_assert!(chip.lock().fault.is_none());
    TestResult::Pass
}
kernel_test_in!("drivers/storage/mtd", smoke_rawnand_onfi_detect);

fn smoke_rawnand_id_table_detect() -> TestResult {
    kt_assert_eq!(rawnand::id_len(&[0xec, 0xda, 0x10, 0x95, 0x44, 0, 0, 0]), 5);
    kt_assert_eq!(
        rawnand::id_len(&[0x98, 0xda, 0x90, 0x15, 0x76, 0x98, 0xda, 0x90]),
        5
    );
    kt_assert_eq!(
        rawnand::id_len(&[0x2c, 0x2c, 0x2c, 0x2c, 0x2c, 0x2c, 0x2c, 0x2c]),
        1
    );
    kt_assert_eq!(rawnand::id_len(&[0; 8]), 0);
    kt_assert_eq!(rawnand::id_len(&[1, 2, 3, 4, 5, 6, 7, 8]), 8);

    // Extended ID: 2 KiB pages, 64 OOB bytes, 128 KiB blocks, 8-bit;
    // 256 MiB needs a third row cycle.
    let id = [0xec, 0xda, 0x10, 0x95, 0x44, 0, 0, 0];
    let m = rawnand::decode_ext_id(&id);
    kt_assert_eq!(
        (m.pagesize, m.oobsize, m.erasesize(), m.bus16),
        (2048, 64, 128 * 1024, false)
    );
    kt_assert_eq!(m.bits_per_cell, 1);
    let chip = Arc::new(IrqSafeSpinLock::new(State::new(id, 2048, 64, 64, 3)));
    let (mtd, nand) = match scan(&chip, HAMMING_256) {
        Ok(x) => x,
        Err(_) => return TestResult::Fail("extended-ID chip not detected"),
    };
    kt_assert_eq!(nand.probe_info().manufacturer, Some("Samsung"));
    kt_assert_eq!(nand.probe_info().model.as_str(), "NAND 256MiB 3,3V 8-bit");
    kt_assert_eq!(nand.probe_info().id_len, 5);
    kt_assert_eq!(nand.probe_info().row_cycles, 3);
    kt_assert!(nand.probe_info().onfi.is_none());
    kt_assert_eq!(mtd.size(), 256 * 1024 * 1024);
    // Erase a block with three row cycles.
    kt_assert!(mtd.erase(2 * 128 * 1024, 128 * 1024).is_ok());
    let last = chip.lock().log.iter().rev().nth(1).cloned();
    kt_assert_eq!(
        last,
        Some(vec![
            Ev::Cmd(NAND_CMD_ERASE1),
            Ev::Addr(vec![128, 0, 0]),
            Ev::Cmd(NAND_CMD_ERASE2),
            Ev::Wait
        ])
    );
    kt_assert_eq!(
        chip.lock().log.last().cloned(),
        Some(vec![Ev::Cmd(NAND_CMD_STATUS), Ev::In(1)])
    );

    // Full ID: TC58NVG1S3H, 128 OOB bytes, repeated ID bytes.
    let id = [0x98, 0xda, 0x90, 0x15, 0x76, 0x98, 0xda, 0x90];
    let chip = Arc::new(IrqSafeSpinLock::new(State::new(id, 2048, 128, 64, 3)));
    let (mtd, nand) = match scan(&chip, HAMMING_256) {
        Ok(x) => x,
        Err(_) => return TestResult::Fail("full-ID chip not detected"),
    };
    kt_assert_eq!(
        nand.probe_info().model.as_str(),
        "TC58NVG1S3H 2G 3.3V 8-bit"
    );
    kt_assert_eq!(nand.probe_info().ecc_requirement, (8, 512));
    kt_assert_eq!(mtd.oobsize(), 128);
    // ECC at 80..104, free 2..80 and 104..128.
    kt_assert_eq!(mtd.oobavail(), 78 + 24);

    // Unknown chip without ONFI.
    let chip = Arc::new(IrqSafeSpinLock::new(State::new(
        [0x2c, 0x01, 0, 0, 0, 0, 0, 0],
        2048,
        64,
        64,
        2,
    )));
    kt_assert_eq!(scan(&chip, HAMMING_256).err(), Some(MtdError::NoDevice));
    // Nothing on the bus.
    let chip = Arc::new(IrqSafeSpinLock::new(State::new([0; 8], 2048, 64, 64, 2)));
    kt_assert_eq!(scan(&chip, HAMMING_256).err(), Some(MtdError::NoDevice));
    // The two ID reads disagree.
    let mut s = State::new(id, 2048, 128, 64, 3);
    s.later_id = Some([0x98, 0xdc, 0, 0, 0, 0, 0, 0]);
    let chip = Arc::new(IrqSafeSpinLock::new(s));
    kt_assert_eq!(scan(&chip, HAMMING_256).err(), Some(MtdError::NoDevice));
    // A 16-bit part is not driven.
    let chip = Arc::new(IrqSafeSpinLock::new(State::new(
        [0xec, 0xca, 0x10, 0x95, 0x44, 0, 0, 0],
        2048,
        64,
        64,
        3,
    )));
    kt_assert_eq!(scan(&chip, HAMMING_256).err(), Some(MtdError::NotSupported));
    TestResult::Pass
}
kernel_test_in!("drivers/storage/mtd", smoke_rawnand_id_table_detect);

// ── Page I/O and ECC ────────────────────────────────────────────────

fn smoke_rawnand_read_write_ecc() -> TestResult {
    let chip = onfi_chip();
    let (mtd, nand) = match scan(&chip, HAMMING_256) {
        Ok(x) => x,
        Err(_) => return TestResult::Fail("ONFI chip not detected"),
    };
    // An erased page reads clean.
    let mut buf = vec![0u8; PAGE];
    kt_assert_eq!(mtd.read(0, &mut buf).map(|s| s.max_bitflips), Ok(0));
    kt_assert!(buf.iter().all(|&b| b == 0xff));

    // Two pages round-trip, and the stored OOB holds the Hamming code
    // of each 256-byte step at 40..64.
    let data = pattern(2 * PAGE, 3);
    kt_assert_eq!(mtd.write(ES, &data), Ok(2 * PAGE));
    {
        let s = chip.lock();
        let raw = s.raw_page(PPB);
        kt_assert_eq!(&raw[..PAGE], &data[..PAGE]);
        for step in 0..8 {
            let code = nand_hamming::calculate(&data[step * 256..(step + 1) * 256], false);
            kt_assert_eq!(&raw[PAGE + 40 + step * 3..PAGE + 43 + step * 3], &code[..]);
        }
        kt_assert!(raw[PAGE..PAGE + 40].iter().all(|&b| b == 0xff));
    }
    let mut back = vec![0u8; 2 * PAGE];
    kt_assert!(mtd.read(ES, &mut back).is_ok());
    kt_assert_eq!(back, data);
    // A read across the page boundary at an odd offset.
    let mut part = vec![0u8; 3000];
    kt_assert!(mtd.read(ES + 100, &mut part).is_ok());
    kt_assert_eq!(&part[..], &data[100..3100]);
    // Unaligned writes are refused by the core.
    kt_assert_eq!(mtd.write(ES + 1, &data[..PAGE]), Err(MtdError::Invalid));

    // One flipped bit: corrected, reported for scrubbing.
    chip.lock().flip(PPB, 777, 5);
    let st = mtd.read(ES, &mut back);
    kt_assert_eq!(st.map(|s| (s.max_bitflips, s.needs_scrub)), Ok((1, true)));
    kt_assert_eq!(back, data);
    kt_assert_eq!(mtd.ecc_stats().corrected, 1);
    // A second flip in the same step: uncorrectable.
    chip.lock().flip(PPB, 800, 1);
    kt_assert_eq!(mtd.read(ES, &mut back).err(), Some(MtdError::EccFailed));
    kt_assert_eq!(mtd.ecc_stats().failed, 1);
    // A raw read sees the flipped bits as they are.
    let mut oob = vec![0u8; OOB];
    let mut ops = OobReadOps {
        mode: OobMode::Raw,
        data: Some(&mut buf),
        oob: Some(&mut oob),
        ooboffs: 0,
        retlen: 0,
        oobretlen: 0,
    };
    kt_assert!(mtd.read_oob(ES, &mut ops).is_ok());
    kt_assert_eq!((ops.retlen, ops.oobretlen), (PAGE, OOB));
    kt_assert_eq!(buf[777], data[777] ^ (1 << 5));
    kt_assert_eq!(buf[800], data[800] ^ (1 << 1));

    // A program the chip fails, then a failing erase.
    chip.lock().fail_prog = Some(5);
    kt_assert_eq!(mtd.write(5 * PAGE as u64, &data[..PAGE]), Err(MtdError::Io));
    chip.lock().fail_erase = Some(3);
    kt_assert_eq!(
        mtd.erase(2 * ES, 2 * ES),
        Err(MtdError::EraseFailed { fail_addr: 3 * ES })
    );
    // Erase brings the block back to all ones.
    kt_assert!(mtd.erase(ES, ES).is_ok());
    kt_assert!(mtd.read(ES, &mut back).is_ok());
    kt_assert!(back.iter().all(|&b| b == 0xff));

    // Write protect: data writes and erases fail with EIO, OOB writes
    // with EROFS, as in nand_base.c.
    chip.lock().wp = true;
    kt_assert_eq!(mtd.write(0, &data[..PAGE]), Err(MtdError::Io));
    kt_assert_eq!(mtd.erase(0, ES), Err(MtdError::Io));
    let mut wops = OobWriteOps {
        mode: OobMode::Place,
        data: None,
        oob: Some(&[1, 2]),
        ooboffs: 2,
        retlen: 0,
        oobretlen: 0,
    };
    kt_assert_eq!(mtd.write_oob(0, &mut wops), Err(MtdError::ReadOnly));
    kt_assert!(chip.lock().fault.is_none());
    kt_assert!(nand.bbt_entry(0) == Some(BbtEntry::Good));
    TestResult::Pass
}
kernel_test_in!("drivers/storage/mtd", smoke_rawnand_read_write_ecc);

fn smoke_rawnand_oob_modes() -> TestResult {
    let chip = onfi_chip();
    let (mtd, _) = match scan(&chip, HAMMING_256) {
        Ok(x) => x,
        Err(_) => return TestResult::Fail("ONFI chip not detected"),
    };
    // Data with auto-placed OOB: the user bytes land in the free
    // region at 2.., and the ECC still covers the data.
    let data = pattern(PAGE, 9);
    let user: Vec<u8> = (1..=10).collect();
    let mut wops = OobWriteOps {
        mode: OobMode::Auto,
        data: Some(&data),
        oob: Some(&user),
        ooboffs: 0,
        retlen: 0,
        oobretlen: 0,
    };
    kt_assert!(mtd.write_oob(0, &mut wops).is_ok());
    kt_assert_eq!((wops.retlen, wops.oobretlen), (PAGE, 10));
    let raw = chip.lock().raw_page(0);
    kt_assert_eq!(&raw[PAGE + 2..PAGE + 12], &user[..]);
    kt_assert_eq!(raw[PAGE], 0xff);
    kt_assert_eq!(raw[PAGE + 1], 0xff);

    let mut back = vec![0u8; PAGE];
    let mut oob = vec![0u8; 10];
    let mut ops = OobReadOps {
        mode: OobMode::Auto,
        data: Some(&mut back),
        oob: Some(&mut oob),
        ooboffs: 0,
        retlen: 0,
        oobretlen: 0,
    };
    kt_assert!(mtd.read_oob(0, &mut ops).is_ok());
    kt_assert_eq!(back, data);
    kt_assert_eq!(oob, user);

    // OOB only, in place: four bytes at offset 4 of page 3.
    let mut wops = OobWriteOps {
        mode: OobMode::Place,
        data: None,
        oob: Some(&[0xa1, 0xa2, 0xa3, 0xa4]),
        ooboffs: 4,
        retlen: 0,
        oobretlen: 0,
    };
    kt_assert!(mtd.write_oob(3 * PAGE as u64, &mut wops).is_ok());
    kt_assert_eq!(wops.oobretlen, 4);
    let mut whole = vec![0u8; OOB];
    let mut ops = OobReadOps {
        mode: OobMode::Place,
        data: None,
        oob: Some(&mut whole),
        ooboffs: 0,
        retlen: 0,
        oobretlen: 0,
    };
    kt_assert!(mtd.read_oob(3 * PAGE as u64, &mut ops).is_ok());
    kt_assert_eq!(
        &whole[..8],
        &[0xff, 0xff, 0xff, 0xff, 0xa1, 0xa2, 0xa3, 0xa4]
    );
    // The OOB program is a column write at the page size.
    let prog = chip
        .lock()
        .log
        .iter()
        .rev()
        .find(|op| op.first() == Some(&Ev::Cmd(NAND_CMD_SEQIN)))
        .cloned();
    kt_assert_eq!(
        prog,
        Some(vec![
            Ev::Cmd(NAND_CMD_SEQIN),
            Ev::Addr(vec![0x00, 0x08, 3, 0]),
            Ev::Out(OOB),
            Ev::Cmd(NAND_CMD_PAGEPROG),
            Ev::Wait
        ])
    );
    // Auto-mode OOB across two pages: 38 free bytes on each.
    let mut two = vec![0u8; 60];
    let mut ops = OobReadOps {
        mode: OobMode::Auto,
        data: None,
        oob: Some(&mut two),
        ooboffs: 0,
        retlen: 0,
        oobretlen: 0,
    };
    kt_assert!(mtd.read_oob(2 * PAGE as u64, &mut ops).is_ok());
    kt_assert_eq!(ops.oobretlen, 60);
    kt_assert_eq!(&two[38 + 2..38 + 6], &[0xa1, 0xa2, 0xa3, 0xa4]);
    // An in-place OOB write past the page's OOB is refused.
    let mut wops = OobWriteOps {
        mode: OobMode::Place,
        data: None,
        oob: Some(&[0; 8]),
        ooboffs: 60,
        retlen: 0,
        oobretlen: 0,
    };
    kt_assert_eq!(mtd.write_oob(0, &mut wops), Err(MtdError::Invalid));

    // Without ECC every OOB byte after the marker is free and nothing
    // is computed.
    let chip = onfi_chip();
    let (mtd, _) = match scan(&chip, EccMode::None) {
        Ok(x) => x,
        Err(_) => return TestResult::Fail("ONFI chip not detected"),
    };
    kt_assert_eq!(mtd.oobavail(), 62);
    kt_assert_eq!(mtd.ecc_strength(), 0);
    kt_assert_eq!(mtd.write(0, &data), Ok(PAGE));
    kt_assert!(chip.lock().raw_page(0)[PAGE..].iter().all(|&b| b == 0xff));
    chip.lock().flip(0, 10, 0);
    let mut back = vec![0u8; PAGE];
    kt_assert_eq!(mtd.read(0, &mut back).map(|s| s.max_bitflips), Ok(0));
    kt_assert_eq!(back[10], data[10] ^ 1);
    kt_assert!(chip.lock().fault.is_none());
    TestResult::Pass
}
kernel_test_in!("drivers/storage/mtd", smoke_rawnand_oob_modes);

// ── Bad blocks ──────────────────────────────────────────────────────

fn smoke_rawnand_bad_blocks() -> TestResult {
    let chip = onfi_chip();
    // Factory marker on block 5's first page.
    chip.lock().page_mut(5 * PPB)[PAGE] = 0x00;
    let (mtd, nand) = match scan(&chip, HAMMING_256) {
        Ok(x) => x,
        Err(_) => return TestResult::Fail("ONFI chip not detected"),
    };
    kt_assert_eq!(mtd.ecc_stats().badblocks, 1);
    kt_assert_eq!(mtd.block_isbad(5 * ES), Ok(true));
    kt_assert_eq!(mtd.block_isbad(4 * ES), Ok(false));
    kt_assert_eq!(mtd.block_isreserved(5 * ES), Ok(false));
    kt_assert!(nand.bbt_entry(5 * ES) == Some(BbtEntry::FactoryBad));
    // Erasing over a bad block stops there.
    kt_assert_eq!(mtd.erase(4 * ES, 2 * ES), Err(MtdError::Io));

    // Mark block 7 bad: it is erased, the marker is written and the
    // table says worn.
    let data = pattern(PAGE, 1);
    kt_assert_eq!(mtd.write(7 * ES + PAGE as u64, &data), Ok(PAGE));
    kt_assert!(mtd.block_markbad(7 * ES).is_ok());
    kt_assert_eq!(mtd.block_isbad(7 * ES), Ok(true));
    kt_assert!(nand.bbt_entry(7 * ES) == Some(BbtEntry::Worn));
    kt_assert_eq!(mtd.ecc_stats().badblocks, 2);
    {
        let s = chip.lock();
        kt_assert_eq!(s.raw_page(7 * PPB)[PAGE], 0x00);
        kt_assert!(s.raw_page(7 * PPB + 1).iter().all(|&b| b == 0xff));
    }
    // Marking it again changes nothing on the chip.
    let ops = chip.lock().log.len();
    kt_assert!(mtd.block_markbad(7 * ES).is_ok());
    kt_assert_eq!(chip.lock().log.len(), ops);

    // A fresh scan finds both markers.
    let (mtd2, _) = match scan(&chip, HAMMING_256) {
        Ok(x) => x,
        Err(_) => return TestResult::Fail("rescan failed"),
    };
    kt_assert_eq!(mtd2.ecc_stats().badblocks, 2);
    kt_assert_eq!(mtd2.block_isbad(7 * ES), Ok(true));
    kt_assert!(chip.lock().fault.is_none());
    TestResult::Pass
}
kernel_test_in!("drivers/storage/mtd", smoke_rawnand_bad_blocks);
