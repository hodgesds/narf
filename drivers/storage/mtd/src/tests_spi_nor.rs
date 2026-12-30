// SPDX-License-Identifier: GPL-2.0-or-later
// SPDX-FileCopyrightText: NARF contributors
// Linux kernel credits: see LICENSES.md.

//! Smokes for spi-mem, SFDP and SPI NOR.
//!
//! The flash is modelled behind [`SpiMem`]: it answers Read JEDEC ID
//! and Read SFDP, keeps a status register with WEL and a WIP bit that
//! stays set for a few polls after a program or erase, tracks 3- or
//! 4-byte address mode (EN4B, EX4B, BRWR), refuses a program or erase
//! without WEL, an address of the wrong width, a read with the wrong
//! dummy count or a program that crosses a page, and applies NOR
//! semantics (program ANDs, erase sets to `0xff`). It also has the
//! Winbond security registers (Read/Program/Erase Security Register at
//! 0x1000, 0x2000, 0x3000) and an SR2 whose lock bits LB1..LB3 only
//! ever get set and then make their register ignore programs and
//! erases. Every operation is logged so the smokes can check the
//! opcodes `spi_nor_scan()` picks.

use alloc::boxed::Box;
use alloc::collections::BTreeMap;
use alloc::sync::Arc;
use alloc::vec;
use alloc::vec::Vec;

use narf_drivers_spi::{SpiDevice, SpiError};
use narf_filesystem::{FsError, IoctlContext};
use narf_kernel_test::{kernel_test_in, kt_assert, kt_assert_eq, TestResult};
use narf_lib::sync::IrqSafeSpinLock;

use crate::sfdp::{self, ParamHeader};
use crate::spi_mem::{SpiDeviceMem, SpiMem, SpiMemData, SpiMemOp};
use crate::spi_nor::{self, op, EraseType, FourByteMode, NorParams, F_4B_OPCODES, F_HAS_4BAIT};
use crate::{chardev, otp_op, registry, MtdError, MtdType, OtpInfo, MTD_CAP_NORFLASH};

// ── The flash model ─────────────────────────────────────────────────

const SECTOR: u64 = 4096;
const PAGE: u64 = 256;

#[derive(Clone, Debug, PartialEq, Eq)]
struct Logged {
    opcode: u8,
    addr_nbytes: u8,
    addr: u64,
    dummy: u8,
    len: usize,
    out: Vec<u8>,
}

#[derive(Debug, Default)]
pub(super) struct State {
    id: [u8; 6],
    size: u64,
    sfdp: Vec<u8>,
    data: BTreeMap<u64, Vec<u8>>,
    wel: bool,
    busy_polls: u32,
    four_byte: bool,
    max_data: Option<usize>,
    log: Vec<Logged>,
    fault: Option<&'static str>,
    secr: BTreeMap<u64, Vec<u8>>,
    sr2: u8,
}

impl State {
    fn sector(&mut self, addr: u64) -> &mut Vec<u8> {
        self.data
            .entry(addr / SECTOR)
            .or_insert_with(|| vec![0xff; SECTOR as usize])
    }

    fn byte(&self, addr: u64) -> u8 {
        self.data
            .get(&(addr / SECTOR))
            .map_or(0xff, |s| s[(addr % SECTOR) as usize])
    }

    fn erase(&mut self, addr: u64, len: u64) {
        let mut a = addr;
        while a < addr + len {
            self.data.remove(&(a / SECTOR));
            a += SECTOR;
        }
    }

    /// The security register and byte that `addr` names, if the op
    /// of `len` bytes stays inside one register.
    fn secr_at(&self, addr: u64, len: usize) -> Option<(u64, usize)> {
        let reg = addr >> 12;
        let byte = (addr & 0xfff) as usize;
        if !(1..=3).contains(&reg) || byte + len > 256 {
            return None;
        }
        Some((reg, byte))
    }

    fn secr_locked(&self, reg: u64) -> bool {
        self.sr2 & spi_nor::SR2_LB[reg as usize - 1] != 0
    }

    fn fail(&mut self, why: &'static str) -> Result<(), MtdError> {
        if self.fault.is_none() {
            self.fault = Some(why);
        }
        Err(MtdError::Io)
    }
}

#[derive(Debug, Clone)]
pub(super) struct Model(Arc<IrqSafeSpinLock<State>>);

impl Model {
    pub(super) fn new(id: &[u8], size: u64, sfdp: Vec<u8>) -> Self {
        let mut st = State {
            size,
            sfdp,
            ..State::default()
        };
        st.id[..id.len()].copy_from_slice(id);
        Self(Arc::new(IrqSafeSpinLock::new(st)))
    }

    fn opcodes(&self) -> Vec<u8> {
        self.0.lock().log.iter().map(|l| l.opcode).collect()
    }

    fn take_log(&self) -> Vec<Logged> {
        core::mem::take(&mut self.0.lock().log)
    }

    pub(super) fn fault(&self) -> Option<&'static str> {
        self.0.lock().fault
    }
}

fn mode_width(st: &State) -> u8 {
    if st.four_byte {
        4
    } else {
        3
    }
}

impl SpiMem for Model {
    fn exec_op(&mut self, o: &mut SpiMemOp<'_>) -> Result<(), MtdError> {
        let mut st = self.0.lock();
        let out = match &o.data {
            SpiMemData::Out(b) => b.to_vec(),
            _ => Vec::new(),
        };
        st.log.push(Logged {
            opcode: o.opcode,
            addr_nbytes: o.addr_nbytes,
            addr: o.addr,
            dummy: o.dummy_nbytes,
            len: o.data.len(),
            out,
        });
        if let Some(m) = st.max_data {
            if o.data.len() > m {
                return st.fail("data phase over the controller limit");
            }
        }
        let width = mode_width(&st);
        let addr = o.addr;
        match o.opcode {
            op::RDID => {
                if let SpiMemData::In(b) = &mut o.data {
                    for (i, x) in b.iter_mut().enumerate() {
                        *x = st.id.get(i).copied().unwrap_or(0);
                    }
                }
                Ok(())
            }
            op::RDSFDP => {
                if o.addr_nbytes != 3 || o.dummy_nbytes != 1 {
                    return st.fail("RDSFDP needs 3 address bytes and 8 dummy clocks");
                }
                if let SpiMemData::In(b) = &mut o.data {
                    for (i, x) in b.iter_mut().enumerate() {
                        *x = st.sfdp.get(addr as usize + i).copied().unwrap_or(0xff);
                    }
                }
                Ok(())
            }
            op::RDSR => {
                let mut sr = 0;
                if st.busy_polls > 0 {
                    st.busy_polls -= 1;
                    sr |= spi_nor::SR_WIP;
                }
                if st.wel {
                    sr |= spi_nor::SR_WEL;
                }
                if let SpiMemData::In(b) = &mut o.data {
                    b.fill(sr);
                }
                Ok(())
            }
            op::WREN => {
                st.wel = true;
                Ok(())
            }
            op::WRDI => {
                st.wel = false;
                Ok(())
            }
            op::EN4B | op::EX4B => {
                st.four_byte = o.opcode == op::EN4B;
                Ok(())
            }
            op::BRWR => {
                let v = match &o.data {
                    SpiMemData::Out(b) if b.len() == 1 => b[0],
                    _ => return st.fail("BRWR takes one data byte"),
                };
                st.four_byte = v & 0x80 != 0;
                Ok(())
            }
            op::READ | op::READ_FAST | op::READ_4B | op::READ_FAST_4B => {
                let want_w = if matches!(o.opcode, op::READ_4B | op::READ_FAST_4B) {
                    4
                } else {
                    width
                };
                let want_d = if matches!(o.opcode, op::READ_FAST | op::READ_FAST_4B) {
                    1
                } else {
                    0
                };
                if o.addr_nbytes != want_w || o.dummy_nbytes != want_d {
                    return st.fail("read with the wrong address width or dummy count");
                }
                if let SpiMemData::In(b) = &mut o.data {
                    for (i, x) in b.iter_mut().enumerate() {
                        *x = st.byte((addr + i as u64) % st.size);
                    }
                }
                Ok(())
            }
            op::PP | op::PP_4B => {
                let want_w = if o.opcode == op::PP_4B { 4 } else { width };
                if o.addr_nbytes != want_w {
                    return st.fail("program with the wrong address width");
                }
                if !st.wel {
                    return st.fail("program without WEL");
                }
                let SpiMemData::Out(b) = &o.data else {
                    return st.fail("program without data");
                };
                let b = b.to_vec();
                if b.is_empty() || (addr % PAGE) + b.len() as u64 > PAGE {
                    return st.fail("program crosses a page");
                }
                for (i, v) in b.iter().enumerate() {
                    let a = addr + i as u64;
                    let s = st.sector(a);
                    s[(a % SECTOR) as usize] &= v;
                }
                st.wel = false;
                st.busy_polls = 2;
                Ok(())
            }
            op::BE_4K | op::BE_4K_4B | op::BE_32K | op::BE_32K_4B | op::SE | op::SE_4B => {
                let four = matches!(o.opcode, op::BE_4K_4B | op::BE_32K_4B | op::SE_4B);
                let want_w = if four { 4 } else { width };
                let size = match o.opcode {
                    op::BE_4K | op::BE_4K_4B => 4096,
                    op::BE_32K | op::BE_32K_4B => 32768,
                    _ => 65536,
                };
                if o.addr_nbytes != want_w {
                    return st.fail("erase with the wrong address width");
                }
                if !st.wel {
                    return st.fail("erase without WEL");
                }
                let base = addr & !(size - 1);
                st.erase(base, size);
                st.wel = false;
                st.busy_polls = 3;
                Ok(())
            }
            op::CHIP_ERASE => {
                if !st.wel {
                    return st.fail("chip erase without WEL");
                }
                st.data.clear();
                st.wel = false;
                st.busy_polls = 5;
                Ok(())
            }
            op::RDCR => {
                let sr2 = st.sr2;
                if let SpiMemData::In(b) = &mut o.data {
                    b.fill(sr2);
                }
                Ok(())
            }
            op::WRSR => {
                let v = match &o.data {
                    SpiMemData::Out(b) if b.len() == 2 => [b[0], b[1]],
                    _ => return st.fail("WRSR here takes SR1 and SR2"),
                };
                if !st.wel {
                    return st.fail("WRSR without WEL");
                }
                // LB1..LB3 are one-time: once set they stay set.
                let lb = 0x38;
                st.sr2 = (v[1] & !lb) | ((st.sr2 | v[1]) & lb);
                st.wel = false;
                st.busy_polls = 1;
                Ok(())
            }
            op::RSECR => {
                if o.addr_nbytes != width || o.dummy_nbytes != 1 {
                    return st.fail("RSECR with the wrong address width or dummy count");
                }
                let Some((reg, byte)) = st.secr_at(addr, o.data.len()) else {
                    return st.fail("RSECR outside one security register");
                };
                let src = st.secr.get(&reg).cloned();
                if let SpiMemData::In(b) = &mut o.data {
                    for (i, x) in b.iter_mut().enumerate() {
                        *x = src.as_ref().map_or(0xff, |r| r[byte + i]);
                    }
                }
                Ok(())
            }
            op::PSECR => {
                if o.addr_nbytes != width {
                    return st.fail("PSECR with the wrong address width");
                }
                if !st.wel {
                    return st.fail("PSECR without WEL");
                }
                let SpiMemData::Out(b) = &o.data else {
                    return st.fail("PSECR without data");
                };
                let b = b.to_vec();
                let Some((reg, byte)) = st.secr_at(addr, b.len()) else {
                    return st.fail("PSECR outside one security register");
                };
                if !st.secr_locked(reg) {
                    let r = st.secr.entry(reg).or_insert_with(|| vec![0xff; 256]);
                    for (i, v) in b.iter().enumerate() {
                        r[byte + i] &= v;
                    }
                }
                st.wel = false;
                st.busy_polls = 2;
                Ok(())
            }
            op::ESECR => {
                if o.addr_nbytes != width {
                    return st.fail("ESECR with the wrong address width");
                }
                if !st.wel {
                    return st.fail("ESECR without WEL");
                }
                let Some((reg, _)) = st.secr_at(addr, 0) else {
                    return st.fail("ESECR outside the security registers");
                };
                if !st.secr_locked(reg) {
                    st.secr.remove(&reg);
                }
                st.wel = false;
                st.busy_polls = 3;
                Ok(())
            }
            _ => st.fail("unknown opcode"),
        }
    }

    fn max_data_len(&self, _header_len: usize) -> Option<usize> {
        Some(self.0.lock().max_data.unwrap_or(usize::MAX))
    }
}

// ── SFDP blobs ──────────────────────────────────────────────────────

const BFPT_AT: usize = 0x30;
const FOURBAIT_AT: usize = 0x100;

fn param_header(id: u16, minor: u8, length: u8, ptp: usize) -> [u8; 8] {
    [
        id as u8,
        minor,
        1,
        length,
        ptp as u8,
        (ptp >> 8) as u8,
        (ptp >> 16) as u8,
        (id >> 8) as u8,
    ]
}

/// An SFDP area with a BFPT of `bfpt.len()` DWORDs and optionally a
/// 4BAIT of `fourbait.len()` DWORDs.
fn sfdp_blob(bfpt: &[u32], fourbait: Option<&[u32]>) -> Vec<u8> {
    let mut b = vec![0xffu8; 0x200];
    b[0..4].copy_from_slice(b"SFDP");
    b[4] = 6; // JESD216B
    b[5] = 1;
    b[6] = fourbait.is_some() as u8;
    b[7] = 0xff;
    b[8..16].copy_from_slice(&param_header(sfdp::BFPT_ID, 6, bfpt.len() as u8, BFPT_AT));
    for (i, d) in bfpt.iter().enumerate() {
        b[BFPT_AT + 4 * i..BFPT_AT + 4 * i + 4].copy_from_slice(&d.to_le_bytes());
    }
    if let Some(t) = fourbait {
        b[16..24].copy_from_slice(&param_header(
            sfdp::FOURBAIT_ID,
            0,
            t.len() as u8,
            FOURBAIT_AT,
        ));
        for (i, d) in t.iter().enumerate() {
            b[FOURBAIT_AT + 4 * i..FOURBAIT_AT + 4 * i + 4].copy_from_slice(&d.to_le_bytes());
        }
    }
    b
}

/// A JESD216B BFPT: `mbits` of density, 4 KiB (0x20), 32 KiB (0x52)
/// and 64 KiB (0xd8) erase types, 256-byte pages.
fn bfpt(dw1: u32, mbits: u32, dw16: u32) -> Vec<u32> {
    let mut d = vec![0u32; 16];
    d[0] = dw1;
    d[1] = mbits * 1024 * 1024 - 1;
    d[7] = 0x520f_200c;
    d[8] = 0x0000_d810;
    d[10] = 8 << 4;
    d[15] = dw16;
    d
}

const EN4B_EX4B: u32 = (1 << 24) | (1 << 14);
const WREN_EN4B_EX4B: u32 = (1 << 25) | (1 << 15);
const ADDR_3_OR_4: u32 = 1 << 17;

// ── spi-mem ─────────────────────────────────────────────────────────

#[derive(Debug, Default)]
struct WireLog {
    writes: Vec<Vec<u8>>,
    read_lens: Vec<usize>,
}

#[derive(Debug)]
struct Wire(Arc<IrqSafeSpinLock<WireLog>>);

impl SpiDevice for Wire {
    fn transaction(&mut self, write: &[u8], read: &mut [u8]) -> Result<(), SpiError> {
        let mut l = self.0.lock();
        l.writes.push(write.to_vec());
        l.read_lens.push(read.len());
        read.fill(0x5a);
        Ok(())
    }
}

fn smoke_spi_mem_device_encoding() -> TestResult {
    let log = Arc::new(IrqSafeSpinLock::new(WireLog::default()));
    let mut m = SpiDeviceMem::new(Box::new(Wire(log.clone())), 16);
    let mut buf = [0u8; 4];
    let r = m.exec_op(
        &mut SpiMemOp::cmd(op::READ_FAST)
            .with_addr(3, 0x12_3456)
            .with_dummy(1)
            .data_in(&mut buf),
    );
    kt_assert!(r.is_ok());
    kt_assert_eq!(buf, [0x5a; 4]);
    let data = [1u8, 2, 3];
    kt_assert!(m
        .exec_op(
            &mut SpiMemOp::cmd(op::PP_4B)
                .with_addr(4, 0x0102_0304)
                .data_out(&data)
        )
        .is_ok());
    kt_assert!(m.exec_op(&mut SpiMemOp::cmd(op::WREN)).is_ok());
    {
        let l = log.lock();
        kt_assert_eq!(l.writes[0], vec![0x0b, 0x12, 0x34, 0x56, 0xff]);
        kt_assert_eq!(l.read_lens[0], 4);
        kt_assert_eq!(l.writes[1], vec![0x12, 1, 2, 3, 4, 1, 2, 3]);
        kt_assert_eq!(l.read_lens[1], 0);
        kt_assert_eq!(l.writes[2], vec![0x06]);
    }
    // spi_mem_adjust_op_size(): what is left after the header.
    kt_assert_eq!(m.max_data_len(5), Some(11));
    kt_assert_eq!(m.max_data_len(16), None);
    let mut big = [0u8; 12];
    kt_assert_eq!(
        m.exec_op(
            &mut SpiMemOp::cmd(op::READ_FAST)
                .with_addr(3, 0)
                .with_dummy(1)
                .data_in(&mut big)
        ),
        Err(MtdError::Invalid)
    );
    TestResult::Pass
}
kernel_test_in!("drivers/storage/mtd", smoke_spi_mem_device_encoding);

// ── SFDP parsing ────────────────────────────────────────────────────

fn smoke_sfdp_bfpt_and_4bait() -> TestResult {
    let mut p = NorParams::defaults(&spi_nor::GENERIC);
    kt_assert!(sfdp::parse_bfpt(&mut p, 16, &{
        let mut d = bfpt(ADDR_3_OR_4, 256, WREN_EN4B_EX4B);
        d.resize(20, 0);
        d
    })
    .is_ok());
    kt_assert_eq!(p.size, 32 * 1024 * 1024);
    kt_assert_eq!(p.page_size, 256);
    kt_assert_eq!((p.addr_nbytes, p.addr_mode_nbytes), (3, 3));
    kt_assert_eq!(p.four_byte_mode, Some(FourByteMode::WrenEn4bEx4b));
    // Unused type 4 sorts first; the rest smallest first.
    let sizes: Vec<u32> = p.erase_types.iter().map(|e| e.size).collect();
    kt_assert_eq!(sizes, vec![0, 4096, 32768, 65536]);
    kt_assert_eq!(p.uniform_erase_mask, 0b1110);
    kt_assert_eq!(
        p.select_uniform_erase(),
        Some(EraseType {
            size: 4096,
            opcode: op::BE_4K,
            idx: 0
        })
    );

    // 4BAIT: Read, Fast Read and PP in 4-byte form, erase types 1
    // and 3 (4 KiB and 64 KiB) with opcodes 0x21 and 0xdc.
    let h = ParamHeader {
        id: sfdp::FOURBAIT_ID,
        minor: 0,
        major: 1,
        length: 2,
        ptp: 0,
    };
    let d = [
        (1 << 0) | (1 << 1) | (1 << 6) | (1 << 9) | (1 << 11),
        0x00dc_5c21,
    ];
    kt_assert!(sfdp::parse_4bait(&mut p, &h, &d).is_ok());
    kt_assert_eq!(p.read_fast.map(|r| r.opcode), Some(op::READ_FAST_4B));
    kt_assert_eq!(p.read.map(|r| r.opcode), Some(op::READ_4B));
    kt_assert_eq!(p.pp, Some(op::PP_4B));
    let erases: Vec<(u32, u8)> = p.erase_types.iter().map(|e| (e.size, e.opcode)).collect();
    kt_assert_eq!(erases[1], (4096, 0x21));
    kt_assert_eq!(erases[2].0, 0);
    kt_assert_eq!(erases[3], (65536, 0xdc));
    kt_assert_eq!(p.addr_nbytes, 4);
    kt_assert_eq!(
        p.flags & (F_4B_OPCODES | F_HAS_4BAIT),
        F_4B_OPCODES | F_HAS_4BAIT
    );

    // A 4BAIT with no erase listed changes nothing.
    let mut q = NorParams::defaults(&spi_nor::GENERIC);
    let before = q.clone();
    kt_assert!(sfdp::parse_4bait(&mut q, &h, &[(1 << 1) | (1 << 6), 0]).is_ok());
    kt_assert_eq!(q, before);

    // JESD216 (9 DWORDs) stops before the page size; 2^N density.
    let mut j = NorParams::defaults(&spi_nor::GENERIC);
    let mut d9 = vec![0u32; 20];
    d9[1] = (1 << 31) | 26; // 2^26 bits = 8 MiB
    d9[7] = 0x0000_200c;
    kt_assert!(sfdp::parse_bfpt(&mut j, 9, &d9).is_ok());
    kt_assert_eq!(j.size, 8 * 1024 * 1024);
    kt_assert_eq!(j.page_size, 256);
    kt_assert_eq!(j.four_byte_mode, None);
    d9[1] = (1 << 31) | 64;
    kt_assert_eq!(sfdp::parse_bfpt(&mut j, 9, &d9), Err(MtdError::Invalid));
    kt_assert_eq!(sfdp::parse_bfpt(&mut j, 8, &d9), Err(MtdError::Invalid));
    TestResult::Pass
}
kernel_test_in!("drivers/storage/mtd", smoke_sfdp_bfpt_and_4bait);

// ── SPI NOR ─────────────────────────────────────────────────────────

fn smoke_spi_nor_generic_sfdp_flash() -> TestResult {
    // ISSI-style ID that is not in the part table: generic via SFDP.
    let model = Model::new(
        &[0x9d, 0x60, 0x14],
        1 << 20,
        sfdp_blob(&bfpt(0, 8, 0), None),
    );
    let mtd = match spi_nor::new_device("spi0.0", Box::new(model.clone())) {
        Ok(m) => m,
        Err(_) => return TestResult::Fail("generic SFDP flash did not probe"),
    };
    kt_assert_eq!(mtd.mtd_type(), MtdType::NorFlash);
    kt_assert_eq!(mtd.flags(), MTD_CAP_NORFLASH);
    kt_assert_eq!(mtd.size(), 1 << 20);
    kt_assert_eq!(mtd.erasesize(), 4096);
    kt_assert_eq!(mtd.writesize(), 1);
    kt_assert_eq!(mtd.writebufsize(), 256);
    let probe_ops = model.opcodes();
    kt_assert_eq!(probe_ops[0], op::RDID);
    kt_assert!(!probe_ops.contains(&op::EN4B) && !probe_ops.contains(&op::BRWR));
    model.take_log();

    // A write across a page boundary is two page programs.
    let data: Vec<u8> = (0..0x40u8).collect();
    kt_assert!(mtd.write(0xf0, &data).is_ok());
    let pps: Vec<(u64, usize)> = model
        .take_log()
        .iter()
        .filter(|l| l.opcode == op::PP)
        .map(|l| (l.addr, l.len))
        .collect();
    kt_assert_eq!(pps, vec![(0xf0, 0x10), (0x100, 0x30)]);
    let mut back = vec![0u8; 0x40];
    kt_assert!(mtd.read(0xf0, &mut back).is_ok());
    kt_assert_eq!(back, data);
    let reads: Vec<Logged> = model.take_log();
    kt_assert!(reads
        .iter()
        .all(|l| l.opcode == op::READ_FAST && l.addr_nbytes == 3 && l.dummy == 1));

    // NOR programs AND; erase restores 0xff in that sector only.
    kt_assert!(mtd.write(0xf0, &[0x0f]).is_ok());
    let mut one = [0u8; 1];
    kt_assert!(mtd.read(0xf0, &mut one).is_ok());
    kt_assert_eq!(one[0], 0x00);
    kt_assert!(mtd.write(0x1000, &[0x11; 4]).is_ok());
    kt_assert!(mtd.erase(0, 4096).is_ok());
    let erase_ops: Vec<u8> = model.take_log().iter().map(|l| l.opcode).collect();
    kt_assert!(erase_ops.ends_with(&[
        op::WREN,
        op::BE_4K,
        op::RDSR,
        op::RDSR,
        op::RDSR,
        op::RDSR,
        op::WRDI
    ]));
    kt_assert!(mtd.read(0xf0, &mut one).is_ok());
    kt_assert_eq!(one[0], 0xff);
    kt_assert!(mtd.read(0x1000, &mut one).is_ok());
    kt_assert_eq!(one[0], 0x11);
    // Misaligned erase is refused; the whole chip is one die erase.
    kt_assert_eq!(mtd.erase(0x800, 4096), Err(MtdError::Invalid));
    kt_assert!(mtd.erase(0, 1 << 20).is_ok());
    kt_assert!(model.opcodes().contains(&op::CHIP_ERASE));
    kt_assert!(mtd.read(0x1000, &mut one).is_ok());
    kt_assert_eq!(one[0], 0xff);
    kt_assert_eq!(model.fault(), None);
    TestResult::Pass
}
kernel_test_in!("drivers/storage/mtd", smoke_spi_nor_generic_sfdp_flash);

fn smoke_spi_nor_legacy_parts() -> TestResult {
    // w25q64 has no SFDP here: the table gives 8 MiB with 4 KiB
    // sectors.
    let mut w = Model::new(&[0xef, 0x40, 0x17], 8 << 20, Vec::new());
    let p = match spi_nor::probe(&mut w) {
        Ok(p) => p,
        Err(_) => return TestResult::Fail("w25q64 did not probe"),
    };
    kt_assert_eq!(p.info.name, Some("w25q64"));
    kt_assert_eq!(p.params.size, 8 << 20);
    kt_assert_eq!(p.setup.erasesize, 4096);
    kt_assert_eq!(p.setup.erase_opcode, op::BE_4K);
    kt_assert_eq!(p.setup.read_opcode, op::READ_FAST);
    kt_assert_eq!(p.setup.read_dummy, 1);
    kt_assert_eq!(p.setup.addr_nbytes, 3);
    kt_assert_eq!(p.id[..3], [0xef, 0x40, 0x17]);

    // mx25l8005 has no SECT_4K: 64 KiB sectors.
    let mut mx = Model::new(&[0xc2, 0x20, 0x14], 1 << 20, Vec::new());
    let p = match spi_nor::probe(&mut mx) {
        Ok(p) => p,
        Err(_) => return TestResult::Fail("mx25l8005 did not probe"),
    };
    kt_assert_eq!(p.setup.erasesize, 65536);
    kt_assert_eq!(p.setup.erase_opcode, op::SE);

    // Unknown ID and no SFDP: nothing to bind.
    let mut none = Model::new(&[0x12, 0x34, 0x56], 1 << 20, Vec::new());
    kt_assert_eq!(spi_nor::probe(&mut none).err(), Some(MtdError::NoDevice));
    let mut ff = Model::new(&[0xff; 6], 1 << 20, Vec::new());
    kt_assert_eq!(spi_nor::probe(&mut ff).err(), Some(MtdError::NoDevice));
    TestResult::Pass
}
kernel_test_in!("drivers/storage/mtd", smoke_spi_nor_legacy_parts);

fn rw_high(mtd: &crate::MtdInfo, model: &Model) -> Result<(), &'static str> {
    let at = (24u64 << 20) + 0x1000;
    let data = [0xa5u8, 0x5a, 0x3c, 0xc3];
    mtd.erase(at, 4096)
        .map_err(|_| "erase above 16 MiB failed")?;
    mtd.write(at, &data)
        .map_err(|_| "write above 16 MiB failed")?;
    let mut back = [0u8; 4];
    mtd.read(at, &mut back)
        .map_err(|_| "read above 16 MiB failed")?;
    if back != data {
        return Err("data above 16 MiB did not read back");
    }
    if model.fault().is_some() {
        return Err("the model saw a bad operation");
    }
    Ok(())
}

fn smoke_spi_nor_4byte_addressing() -> TestResult {
    // 32 MiB with EN4B/EX4B: 3-byte opcodes after EN4B.
    let m = Model::new(
        &[0x01, 0x02, 0x19],
        32 << 20,
        sfdp_blob(&bfpt(ADDR_3_OR_4, 256, EN4B_EX4B), None),
    );
    let mtd = match spi_nor::new_device("spi1.0", Box::new(m.clone())) {
        Ok(x) => x,
        Err(_) => return TestResult::Fail("EN4B flash did not probe"),
    };
    kt_assert_eq!(mtd.size(), 32 << 20);
    kt_assert!(m.opcodes().ends_with(&[op::EN4B]));
    m.take_log();
    if let Err(e) = rw_high(&mtd, &m) {
        return TestResult::Fail(e);
    }
    let log = m.take_log();
    kt_assert!(log
        .iter()
        .filter(|l| l.addr_nbytes != 0)
        .all(|l| l.addr_nbytes == 4 && matches!(l.opcode, op::READ_FAST | op::PP | op::BE_4K)));

    // WREN + EN4B + WRDI.
    let m = Model::new(
        &[0x01, 0x02, 0x19],
        32 << 20,
        sfdp_blob(&bfpt(ADDR_3_OR_4, 256, WREN_EN4B_EX4B), None),
    );
    let mtd = match spi_nor::new_device("spi1.1", Box::new(m.clone())) {
        Ok(x) => x,
        Err(_) => return TestResult::Fail("WREN+EN4B flash did not probe"),
    };
    kt_assert!(m.opcodes().ends_with(&[op::WREN, op::EN4B, op::WRDI]));
    m.take_log();
    if let Err(e) = rw_high(&mtd, &m) {
        return TestResult::Fail(e);
    }

    // No method declared (JESD216 BFPT): the BRWR default.
    let mut d9 = bfpt(ADDR_3_OR_4, 256, 0);
    d9.truncate(9);
    let m = Model::new(&[0x01, 0x02, 0x19], 32 << 20, sfdp_blob(&d9, None));
    let mtd = match spi_nor::new_device("spi1.2", Box::new(m.clone())) {
        Ok(x) => x,
        Err(_) => return TestResult::Fail("BRWR flash did not probe"),
    };
    let brwr = m.take_log().into_iter().find(|l| l.opcode == op::BRWR);
    kt_assert_eq!(brwr.map(|l| l.out), Some(vec![0x80]));
    if let Err(e) = rw_high(&mtd, &m) {
        return TestResult::Fail(e);
    }

    // 4BAIT: 4-byte opcodes and no mode switch.
    let fourbait = [
        (1 << 1) | (1 << 6) | (1 << 9) | (1 << 10) | (1 << 11),
        0x00dc_5c21,
    ];
    let m = Model::new(
        &[0x01, 0x02, 0x19],
        32 << 20,
        sfdp_blob(&bfpt(ADDR_3_OR_4, 256, EN4B_EX4B), Some(&fourbait)),
    );
    let mut probe_mem = m.clone();
    let p = match spi_nor::probe(&mut probe_mem) {
        Ok(p) => p,
        Err(_) => return TestResult::Fail("4BAIT flash did not probe"),
    };
    kt_assert_eq!(p.setup.read_opcode, op::READ_FAST_4B);
    kt_assert_eq!(p.setup.program_opcode, op::PP_4B);
    kt_assert_eq!(p.setup.erase_opcode, op::BE_4K_4B);
    kt_assert_eq!(p.setup.addr_nbytes, 4);
    m.take_log();
    let mtd = match spi_nor::new_device("spi1.3", Box::new(m.clone())) {
        Ok(x) => x,
        Err(_) => return TestResult::Fail("4BAIT flash did not register"),
    };
    let ops = m.opcodes();
    kt_assert!(!ops.contains(&op::EN4B) && !ops.contains(&op::BRWR));
    if let Err(e) = rw_high(&mtd, &m) {
        return TestResult::Fail(e);
    }

    // A 4BAIT too short to parse is skipped: back to EN4B.
    let m = Model::new(
        &[0x01, 0x02, 0x19],
        32 << 20,
        sfdp_blob(&bfpt(ADDR_3_OR_4, 256, EN4B_EX4B), Some(&fourbait[..1])),
    );
    let mut probe_mem = m.clone();
    let p = match spi_nor::probe(&mut probe_mem) {
        Ok(p) => p,
        Err(_) => return TestResult::Fail("flash with a short 4BAIT did not probe"),
    };
    kt_assert_eq!(p.setup.read_opcode, op::READ_FAST);
    kt_assert_eq!(p.params.flags & F_HAS_4BAIT, 0);
    TestResult::Pass
}
kernel_test_in!("drivers/storage/mtd", smoke_spi_nor_4byte_addressing);

fn smoke_spi_nor_controller_limit() -> TestResult {
    // A controller that moves 64 data bytes per operation: reads and
    // page programs are split (spi_mem_adjust_op_size()).
    let m = Model::new(
        &[0x9d, 0x60, 0x14],
        1 << 20,
        sfdp_blob(&bfpt(0, 8, 0), None),
    );
    m.0.lock().max_data = Some(64);
    let mtd = match spi_nor::new_device("spi2.0", Box::new(m.clone())) {
        Ok(x) => x,
        Err(_) => return TestResult::Fail("flash behind a small controller did not probe"),
    };
    m.take_log();
    let data: Vec<u8> = (0..=255u8).collect();
    kt_assert!(mtd.write(0x200, &data).is_ok());
    let pps: Vec<usize> = m
        .take_log()
        .iter()
        .filter(|l| l.opcode == op::PP)
        .map(|l| l.len)
        .collect();
    kt_assert_eq!(pps, vec![64, 64, 64, 64]);
    let mut back = vec![0u8; 256];
    kt_assert!(mtd.read(0x200, &mut back).is_ok());
    kt_assert_eq!(back, data);
    let reads: Vec<usize> = m
        .take_log()
        .iter()
        .filter(|l| l.opcode == op::READ_FAST)
        .map(|l| l.len)
        .collect();
    kt_assert_eq!(reads, vec![64, 64, 64, 64]);
    kt_assert_eq!(m.fault(), None);
    TestResult::Pass
}
kernel_test_in!("drivers/storage/mtd", smoke_spi_nor_controller_limit);

// ── OTP: security registers ─────────────────────────────────────────

fn smoke_spi_nor_otp_security_registers() -> TestResult {
    // w25q32dw describes three 256-byte security registers; the MTD
    // layer sees them back to back as a 768-byte user OTP area.
    let m = Model::new(&[0xef, 0x60, 0x16], 4 << 20, Vec::new());
    let mtd = match spi_nor::new_device("spi3.0", Box::new(m.clone())) {
        Ok(x) => x,
        Err(_) => return TestResult::Fail("w25q32dw did not probe"),
    };
    kt_assert_eq!(
        mtd.otp_ops(),
        otp_op::USER_INFO
            | otp_op::USER_READ
            | otp_op::USER_WRITE
            | otp_op::USER_LOCK
            | otp_op::USER_ERASE
    );
    kt_assert_eq!(
        mtd.read_fact_prot_reg(0, &mut [0u8; 4]),
        Err(MtdError::NotSupported)
    );
    let regions = match mtd.get_user_prot_info(4096) {
        Ok(r) => r,
        Err(_) => return TestResult::Fail("OTP region info failed"),
    };
    kt_assert_eq!(regions.len(), 3);
    for (i, r) in regions.iter().enumerate() {
        kt_assert_eq!(
            *r,
            OtpInfo {
                start: i as u32 * 256,
                length: 256,
                locked: 0
            }
        );
    }
    kt_assert_eq!(regions[1].to_user()[..4], 256u32.to_ne_bytes());
    // spi_nor_mtd_otp_info(): ENOSPC when the regions do not fit.
    kt_assert_eq!(mtd.get_user_prot_info(24), Err(MtdError::NoSpace));

    // A write across registers 1 and 2 is split at the boundary and
    // mapped to 0x1000 + 200 and 0x2000.
    m.take_log();
    let data: Vec<u8> = (0..300u32).map(|i| i as u8 ^ 0x5a).collect();
    kt_assert_eq!(mtd.write_user_prot_reg(200, &data), Ok(300));
    let progs: Vec<(u64, usize)> = m
        .take_log()
        .iter()
        .filter(|l| l.opcode == op::PSECR)
        .map(|l| (l.addr, l.len))
        .collect();
    kt_assert_eq!(progs, vec![(0x1000 + 200, 56), (0x2000, 244)]);
    let mut back = vec![0u8; 300];
    kt_assert_eq!(mtd.read_user_prot_reg(200, &mut back), Ok(300));
    kt_assert_eq!(back, data);
    let reads: Vec<(u64, u8, u8)> = m
        .take_log()
        .iter()
        .filter(|l| l.opcode == op::RSECR)
        .map(|l| (l.addr, l.addr_nbytes, l.dummy))
        .collect();
    kt_assert_eq!(reads, vec![(0x1000 + 200, 3, 1), (0x2000, 3, 1)]);

    // The area ends at 768: reads are clipped, past the end they
    // return nothing and a write is ENOSPC.
    let mut tail = [0u8; 16];
    kt_assert_eq!(mtd.read_user_prot_reg(760, &mut tail), Ok(8));
    kt_assert_eq!(tail[..8], [0xff; 8]);
    kt_assert_eq!(mtd.read_user_prot_reg(768, &mut tail), Ok(0));
    kt_assert_eq!(mtd.write_user_prot_reg(768, b"x"), Err(MtdError::NoSpace));
    kt_assert_eq!(mtd.write_user_prot_reg(0, b""), Ok(0));

    // Erase and lock take whole registers inside the area.
    kt_assert_eq!(mtd.erase_user_prot_reg(0, 100), Err(MtdError::Invalid));
    kt_assert_eq!(mtd.erase_user_prot_reg(512, 512), Err(MtdError::Invalid));
    kt_assert_eq!(mtd.lock_user_prot_reg(256, 1024), Err(MtdError::Invalid));
    kt_assert_eq!(mtd.erase_user_prot_reg(256, 256), Ok(()));
    kt_assert_eq!(
        m.take_log()
            .iter()
            .filter(|l| l.opcode == op::ESECR)
            .map(|l| l.addr)
            .collect::<Vec<_>>(),
        vec![0x2000]
    );
    let mut r2 = [0u8; 44];
    kt_assert_eq!(mtd.read_user_prot_reg(256, &mut r2), Ok(44));
    kt_assert_eq!(r2, [0xff; 44]);
    kt_assert_eq!(mtd.read_user_prot_reg(200, &mut r2), Ok(44));
    kt_assert_eq!(r2[..], data[..44]);

    // Locking register 2 writes SR1 and SR2 with LB2 set, once.
    kt_assert_eq!(mtd.lock_user_prot_reg(256, 256), Ok(()));
    let wrsr: Vec<Vec<u8>> = m
        .take_log()
        .iter()
        .filter(|l| l.opcode == op::WRSR)
        .map(|l| l.out.clone())
        .collect();
    kt_assert_eq!(wrsr, vec![vec![0, spi_nor::SR2_LB[1]]]);
    kt_assert_eq!(mtd.lock_user_prot_reg(256, 256), Ok(()));
    kt_assert!(!m.opcodes().contains(&op::WRSR));
    match mtd.get_user_prot_info(4096) {
        Ok(r) => kt_assert_eq!(
            r.iter().map(|x| x.locked).collect::<Vec<_>>(),
            vec![0, 1, 0]
        ),
        Err(_) => return TestResult::Fail("OTP region info after lock failed"),
    }
    // A locked register in the range makes all of it read-only.
    kt_assert_eq!(
        mtd.write_user_prot_reg(250, &[0u8; 10]),
        Err(MtdError::ReadOnly)
    );
    kt_assert_eq!(mtd.erase_user_prot_reg(0, 512), Err(MtdError::ReadOnly));
    kt_assert_eq!(mtd.write_user_prot_reg(512, b"ok"), Ok(2));
    kt_assert_eq!(m.fault(), None);

    // A part without security registers has no OTP hooks.
    let plain = Model::new(&[0xef, 0x40, 0x17], 8 << 20, Vec::new());
    let mtd = match spi_nor::new_device("spi3.1", Box::new(plain)) {
        Ok(x) => x,
        Err(_) => return TestResult::Fail("w25q64 did not probe"),
    };
    kt_assert_eq!(mtd.otp_ops(), 0);
    kt_assert_eq!(
        mtd.read_user_prot_reg(0, &mut [0u8; 4]),
        Err(MtdError::NotSupported)
    );
    kt_assert_eq!(mtd.lock_user_prot_reg(0, 0), Err(MtdError::NotSupported));
    TestResult::Pass
}
kernel_test_in!("drivers/storage/mtd", smoke_spi_nor_otp_security_registers);

/// Swaps the device registry out for the length of a smoke.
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

/// User memory for the `/dev/mtd` OTP ioctls, at [`USER_BASE`].
struct UserMem(IrqSafeSpinLock<Vec<u8>>);

const USER_BASE: u64 = 0x20_0000;

impl UserMem {
    fn range(&self, addr: u64, len: usize) -> Result<core::ops::Range<usize>, FsError> {
        let start = addr.checked_sub(USER_BASE).ok_or(FsError::BadAddress)? as usize;
        let end = start.checked_add(len).ok_or(FsError::BadAddress)?;
        if end > self.0.lock().len() {
            return Err(FsError::BadAddress);
        }
        Ok(start..end)
    }
    fn put(&self, addr: u64, bytes: &[u8]) {
        if let Ok(r) = self.range(addr, bytes.len()) {
            self.0.lock()[r].copy_from_slice(bytes);
        }
    }
    fn get(&self, addr: u64, len: usize) -> Vec<u8> {
        self.range(addr, len)
            .map(|r| self.0.lock()[r].to_vec())
            .unwrap_or_default()
    }
}

impl IoctlContext for UserMem {
    fn read(&self, address: u64, destination: &mut [u8]) -> Result<(), FsError> {
        narf_lib::context::might_fault();
        let r = self.range(address, destination.len())?;
        destination.copy_from_slice(&self.0.lock()[r]);
        Ok(())
    }
    fn write(&self, address: u64, source: &[u8]) -> Result<(), FsError> {
        narf_lib::context::might_fault();
        let r = self.range(address, source.len())?;
        self.0.lock()[r].copy_from_slice(source);
        Ok(())
    }
    fn nonblocking(&self) -> bool {
        false
    }
}

fn otp_info_arg(start: u32, length: u32) -> [u8; 12] {
    OtpInfo {
        start,
        length,
        locked: 0,
    }
    .to_user()
}

fn smoke_mtd_chardev_otp_follows_mtdchar() -> TestResult {
    use chardev::*;
    let _g = RegistryGuard::new();
    let m = Model::new(&[0xef, 0x80, 0x16], 4 << 20, Vec::new());
    let mtd = match spi_nor::new_device("spi4.0", Box::new(m.clone())) {
        Ok(x) => x,
        Err(_) => return TestResult::Fail("w25q32jwm did not probe"),
    };
    kt_assert_eq!(registry::add_device(&mtd), Ok(0));
    let Ok(f) = open(0, true) else {
        return TestResult::Fail("open mtd0");
    };
    let user = UserMem(IrqSafeSpinLock::new(vec![0; 8192]));
    let arg = USER_BASE;

    // Outside an OTP mode the region and lock requests are EINVAL.
    kt_assert_eq!(
        f.ioctl(OTPGETREGIONCOUNT, arg, &user),
        Err(FsError::InvalidData)
    );
    kt_assert_eq!(f.ioctl(OTPLOCK, arg, &user), Err(FsError::InvalidData));

    // SPI NOR has no factory area: OTPSELECT fails and leaves the
    // descriptor in normal mode; a junk mode is EINVAL.
    user.put(arg, &MTD_OTP_FACTORY.to_ne_bytes());
    kt_assert_eq!(
        f.ioctl(OTPSELECT, arg, &user),
        Err(FsError::OperationNotSupported)
    );
    kt_assert_eq!(f.mode(), MTD_FILE_MODE_NORMAL);
    user.put(arg, &7i32.to_ne_bytes());
    kt_assert_eq!(f.ioctl(OTPSELECT, arg, &user), Err(FsError::InvalidData));
    kt_assert_eq!(
        f.ioctl(MTDFILEMODE, MTD_FILE_MODE_OTP_FACTORY as u64, &user),
        Err(FsError::OperationNotSupported)
    );

    // The user area: three regions, as flash_otp_info prints them.
    user.put(arg, &MTD_OTP_USER.to_ne_bytes());
    kt_assert_eq!(f.ioctl(OTPSELECT, arg, &user), Ok(0));
    kt_assert_eq!(f.mode(), MTD_FILE_MODE_OTP_USER);
    kt_assert_eq!(f.ioctl(OTPGETREGIONCOUNT, arg, &user), Ok(0));
    kt_assert_eq!(user.get(arg, 4), 3i32.to_ne_bytes().to_vec());
    kt_assert_eq!(f.ioctl(OTPGETREGIONINFO, arg, &user), Ok(0));
    let mut want = Vec::new();
    for i in 0..3u32 {
        want.extend_from_slice(&otp_info_arg(i * 256, 256));
    }
    kt_assert_eq!(user.get(arg, 36), want);

    // read/write reach the OTP area: flash_otp_write appends, and a
    // write that runs off the end is clipped, then ENOSPC.
    kt_assert_eq!(write_at(&mtd, f.mode(), 10, b"serial-0042"), Ok(11));
    let mut back = [0u8; 11];
    kt_assert_eq!(read_at(&mtd, f.mode(), 10, &mut back), Ok(11));
    kt_assert_eq!(&back, b"serial-0042");
    kt_assert_eq!(write_at(&mtd, f.mode(), 764, b"abcdefgh"), Ok(4));
    kt_assert_eq!(write_at(&mtd, f.mode(), 768, b"x"), Err(FsError::NoSpace));
    let mut tail = [0u8; 32];
    kt_assert_eq!(read_at(&mtd, f.mode(), 760, &mut tail), Ok(8));
    kt_assert_eq!(&tail[4..8], b"abcd");

    // OTPERASE and OTPLOCK take { start, length } in user mode.
    user.put(arg, &otp_info_arg(0, 256));
    kt_assert_eq!(f.ioctl(OTPERASE, arg, &user), Ok(0));
    kt_assert_eq!(read_at(&mtd, f.mode(), 10, &mut back), Ok(11));
    kt_assert_eq!(back, [0xff; 11]);
    user.put(arg, &otp_info_arg(512, 256));
    kt_assert_eq!(f.ioctl(OTPLOCK, arg, &user), Ok(0));
    kt_assert_eq!(f.ioctl(OTPGETREGIONINFO, arg, &user), Ok(0));
    kt_assert_eq!(user.get(arg + 24 + 8, 4), 1u32.to_ne_bytes().to_vec());
    kt_assert_eq!(write_at(&mtd, f.mode(), 600, b"x"), Err(FsError::ReadOnly));
    user.put(arg, &otp_info_arg(100, 256));
    kt_assert_eq!(f.ioctl(OTPLOCK, arg, &user), Err(FsError::InvalidData));

    // A read-only descriptor may not lock or erase.
    let Ok(ro) = open(1, false) else {
        return TestResult::Fail("open mtd0ro");
    };
    kt_assert_eq!(
        ro.ioctl(OTPLOCK, arg, &user),
        Err(FsError::OperationNotPermitted)
    );

    // The factory mode is read-only, and MTD_OTP_OFF goes back to the
    // array.
    kt_assert_eq!(
        write_at(&mtd, MTD_FILE_MODE_OTP_FACTORY, 0, b"x"),
        Err(FsError::ReadOnly)
    );
    user.put(arg, &MTD_OTP_OFF.to_ne_bytes());
    kt_assert_eq!(f.ioctl(OTPSELECT, arg, &user), Ok(0));
    kt_assert_eq!(f.mode(), MTD_FILE_MODE_NORMAL);
    kt_assert_eq!(m.fault(), None);
    TestResult::Pass
}
kernel_test_in!("drivers/storage/mtd", smoke_mtd_chardev_otp_follows_mtdchar);
