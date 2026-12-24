// SPDX-License-Identifier: GPL-2.0-or-later
// SPDX-FileCopyrightText: NARF contributors
// Linux kernel credits: see LICENSES.md.

//! Smokes for CFI NOR, `mtdconcat` and `physmap`.
//!
//! The chips are modelled one per lane behind a [`CfiMap`]: each
//! sees only its own slice of every bus word and its own word
//! address, answers the query table, and runs the Intel or AMD
//! command state machine with NOR semantics (program ANDs, erase sets
//! a whole block to `0xff`, locked blocks refuse). The probe has to
//! find the interleave and device type the way `genprobe_new_chip()`
//! does to talk to them at all. Expectations are Linux's: the bus
//! geometry `cfi_probe` reports, the erase layout of
//! `cfi_intelext_setup()` / `cfi_amdstd_setup()` and the errnos of
//! `do_write_oneword()` / `do_erase_oneblock()`. An Intel chip can
//! also carry a primary extended query and protection registers
//! (one field with a factory and a user group, one with sixteen user
//! groups), read in read-identifier mode and programmed with `0xC0`,
//! with a group refusing programs once its lock bit is clear. An AMD
//! chip has a 256-byte Secured Silicon region behind the `0x88`
//! entry and `0x90`/`0x00` exit sequences, and a lock register
//! (`0x40`) whose bit 0 stops programs into it once clear.

use alloc::string::String;
use alloc::sync::Arc;
use alloc::vec;
use alloc::vec::Vec;

use narf_bus::of_cpu::FdtBuilder;
use narf_kernel_test::{kernel_test_in, kt_assert, kt_assert_eq, TestResult};
use narf_lib::sync::IrqSafeSpinLock;

use crate::cfi::{self, BusGeometry, CfiIdent, CfiMap, CmdSet, IntelExt, IntelOtpField};
use crate::physmap::{self, PhysmapNode};
use crate::registry;
use crate::{otp_op, EraseRegion, MtdError, MtdType, OtpInfo, MTD_CAP_NORFLASH, MTD_WRITEABLE};

// ── The chip model ──────────────────────────────────────────────────

#[derive(Copy, Clone, Debug, PartialEq, Eq)]
enum Kind {
    Intel,
    Amd,
}

#[derive(Copy, Clone, Debug, PartialEq, Eq)]
enum Mode {
    Array,
    Query,
    Id,
    Status,
    /// AMD Secured Silicon region in place of the array.
    Secsi,
    /// AMD lock register.
    LockReg,
}

#[derive(Copy, Clone, Debug, PartialEq, Eq)]
enum Pending {
    None,
    Program,
    EraseConfirm,
    LockConfirm,
    OtpProgram,
    LockRegProgram,
}

/// One chip: `width` bytes per word, addressed in words.
#[derive(Debug)]
struct Chip {
    kind: Kind,
    width: u64,
    data: Vec<u8>,
    /// Query table from offset 0x10.
    query: Vec<u8>,
    /// Primary extended query table at `p_adr` (AMD only).
    pri: Vec<u8>,
    p_adr: u64,
    /// `(start, len)` of each erase block, in chip bytes.
    blocks: Vec<(u64, u64)>,
    locked: Vec<bool>,
    mode: Mode,
    sr: u8,
    pending: Pending,
    unlock: u8,
    device_id: u16,
    /// Protection registers from word [`PROT_BASE`], empty without.
    prot: Vec<u8>,
    /// JEDEC manufacturer ID in read-identifier mode.
    mfr_id: u16,
    /// AMD Secured Silicon region.
    secsi: Vec<u8>,
    /// AMD lock register.
    lockreg: u8,
    /// Query byte 3 (M29EW: bit 7 = SecSi factory locked).
    qry3: u8,
}

/// Word address of the first protection field's lock word.
const PROT_BASE: u64 = 0x80;
/// Word address of the second field's lock word.
const PROT_FIELD2: u64 = 0x89;
/// Words of protection registers: two lock words, 4 + 4 words in the
/// first field, sixteen groups of 8 words in the second.
const PROT_WORDS: u64 = PROT_FIELD2 + 1 + 16 * 8 - PROT_BASE;

impl Chip {
    fn block_of(&self, byte: u64) -> usize {
        self.blocks
            .iter()
            .position(|&(s, l)| byte >= s && byte < s + l)
            .unwrap_or(0)
    }

    fn data_word(&self, word: u64) -> u64 {
        let at = (word * self.width) as usize;
        let mut v = 0u64;
        for i in 0..self.width as usize {
            v |= (*self.data.get(at + i).unwrap_or(&0) as u64) << (8 * i);
        }
        v
    }

    fn program(&mut self, word: u64, v: u64) {
        let at = (word * self.width) as usize;
        for i in 0..self.width as usize {
            if let Some(b) = self.data.get_mut(at + i) {
                *b &= (v >> (8 * i)) as u8;
            }
        }
    }

    fn erase_block(&mut self, idx: usize) {
        let (s, l) = self.blocks[idx];
        self.data[s as usize..(s + l) as usize].fill(0xff);
    }

    fn query_byte(&self, word: u64) -> u64 {
        if word == 3 {
            return self.qry3 as u64;
        }
        if self.p_adr != 0 && word >= self.p_adr && word < self.p_adr + self.pri.len() as u64 {
            return self.pri[(word - self.p_adr) as usize] as u64;
        }
        if (0x10..0x10 + self.query.len() as u64).contains(&word) {
            return self.query[(word - 0x10) as usize] as u64;
        }
        0
    }

    fn prot_word(&self, word: u64) -> Option<u64> {
        if self.prot.is_empty() || !(PROT_BASE..PROT_BASE + PROT_WORDS).contains(&word) {
            return None;
        }
        let at = ((word - PROT_BASE) * self.width) as usize;
        let mut v = 0u64;
        for i in 0..self.width as usize {
            v |= (self.prot[at + i] as u64) << (8 * i);
        }
        Some(v)
    }

    /// The lock word and bit guarding a protection data word, or
    /// `None` for a lock word itself.
    fn prot_lock_of(word: u64) -> Option<(u64, u32)> {
        match word {
            w if w == PROT_BASE || w == PROT_FIELD2 => None,
            w if w < PROT_BASE + 5 => Some((PROT_BASE, 0)),
            w if w < PROT_FIELD2 => Some((PROT_BASE, 1)),
            w => Some((PROT_FIELD2, ((w - PROT_FIELD2 - 1) / 8) as u32)),
        }
    }

    fn program_prot(&mut self, word: u64, v: u64) {
        if self.prot_word(word).is_none() {
            self.sr |= 0x10;
            return;
        }
        if let Some((lw, bit)) = Self::prot_lock_of(word) {
            if self.prot_word(lw).unwrap_or(0) & (1 << bit) == 0 {
                self.sr |= 0x12;
                return;
            }
        }
        let at = ((word - PROT_BASE) * self.width) as usize;
        for i in 0..self.width as usize {
            self.prot[at + i] &= (v >> (8 * i)) as u8;
        }
    }

    fn read(&self, word: u64) -> u64 {
        match self.mode {
            Mode::Array => self.data_word(word),
            Mode::Query => self.query_byte(word),
            Mode::Status => self.sr as u64,
            Mode::LockReg => self.lockreg as u64,
            Mode::Secsi => {
                let at = (word * self.width) as usize;
                let mut v = 0u64;
                for i in 0..self.width as usize {
                    v |= (*self.secsi.get(at + i).unwrap_or(&0xff) as u64) << (8 * i);
                }
                v
            }
            Mode::Id if self.prot_word(word).is_some() => self.prot_word(word).unwrap_or(0),
            Mode::Id => {
                let byte = word * self.width;
                let blk = self.blocks[self.block_of(byte)].0;
                match word {
                    0 => self.mfr_id as u64,
                    1 => self.device_id as u64,
                    _ if (byte - blk) / self.width == 2 => self.locked[self.block_of(byte)] as u64,
                    _ => 0,
                }
            }
        }
    }

    fn write(&mut self, word: u64, v: u64) {
        match self.kind {
            Kind::Intel => self.write_intel(word, v),
            Kind::Amd => self.write_amd(word, v),
        }
    }

    fn write_intel(&mut self, word: u64, v: u64) {
        let byte = word * self.width;
        let blk = self.block_of(byte);
        let cmd = (v & 0xff) as u8;
        match core::mem::replace(&mut self.pending, Pending::None) {
            Pending::Program => {
                if self.locked[blk] {
                    self.sr |= 0x12;
                } else {
                    self.program(word, v);
                }
                self.mode = Mode::Status;
                return;
            }
            Pending::EraseConfirm => {
                if cmd != 0xD0 {
                    self.sr |= 0x30;
                } else if self.locked[blk] {
                    self.sr |= 0x22;
                } else {
                    self.erase_block(blk);
                }
                self.mode = Mode::Status;
                return;
            }
            Pending::OtpProgram => {
                self.program_prot(word, v);
                self.mode = Mode::Status;
                return;
            }
            Pending::LockConfirm => {
                match cmd {
                    0x01 => self.locked[blk] = true,
                    0xD0 => self.locked[blk] = false,
                    _ => self.sr |= 0x30,
                }
                self.mode = Mode::Status;
                return;
            }
            Pending::None | Pending::LockRegProgram => {}
        }
        match cmd {
            0xFF | 0xF0 => self.mode = Mode::Array,
            0x98 => self.mode = Mode::Query,
            0x90 => self.mode = Mode::Id,
            0x70 => self.mode = Mode::Status,
            0x50 => self.sr = 0x80,
            0x40 | 0x10 => self.pending = Pending::Program,
            0xC0 => self.pending = Pending::OtpProgram,
            0x20 => self.pending = Pending::EraseConfirm,
            0x60 => self.pending = Pending::LockConfirm,
            _ => {}
        }
    }

    fn write_amd(&mut self, word: u64, v: u64) {
        let cmd = (v & 0xff) as u8;
        if self.pending == Pending::Program {
            self.pending = Pending::None;
            if self.mode == Mode::Secsi {
                // A locked region ignores programs.
                if self.lockreg & 1 != 0 {
                    let at = (word * self.width) as usize;
                    for i in 0..self.width as usize {
                        if let Some(b) = self.secsi.get_mut(at + i) {
                            *b &= (v >> (8 * i)) as u8;
                        }
                    }
                }
            } else {
                self.program(word, v);
            }
            return;
        }
        if self.pending == Pending::LockRegProgram {
            self.pending = Pending::None;
            self.lockreg &= v as u8;
            return;
        }
        if cmd == 0xF0 {
            // The reset leaves the Secured Silicon region in place.
            if self.mode != Mode::Secsi {
                self.mode = Mode::Array;
            }
            self.unlock = 0;
            return;
        }
        if self.mode == Mode::LockReg && self.unlock == 0 {
            match cmd {
                0xA0 => self.pending = Pending::LockRegProgram,
                0x90 => self.mode = Mode::Id,
                _ => {}
            }
            return;
        }
        // The second half of the 0x90/0x00 exit.
        if cmd == 0x00 && self.unlock == 0 && self.mode == Mode::Id {
            self.mode = Mode::Array;
            return;
        }
        if cmd == 0x98 && word == 0x55 {
            self.mode = Mode::Query;
            self.unlock = 0;
            return;
        }
        self.unlock = match (self.unlock, cmd, word) {
            (0, 0xAA, 0x555) => 1,
            (1, 0x55, 0x2AA) => 2,
            (2, 0xA0, 0x555) => {
                self.pending = Pending::Program;
                0
            }
            (2, 0x90, 0x555) => {
                self.mode = Mode::Id;
                0
            }
            (2, 0x88, 0x555) => {
                self.mode = Mode::Secsi;
                0
            }
            (2, 0x40, 0x555) => {
                self.mode = Mode::LockReg;
                0
            }
            (2, 0x80, 0x555) => 3,
            (3, 0xAA, 0x555) => 4,
            (4, 0x55, 0x2AA) => 5,
            (5, 0x30, _) => {
                let blk = self.block_of(word * self.width);
                self.erase_block(blk);
                0
            }
            _ => 0,
        };
    }
}

/// A bank of `interleave` chips per chip set, `sets` chip sets along
/// the map.
#[derive(Debug)]
struct ModelMap {
    bankwidth: u32,
    lane: u64,
    chip_size: u64,
    sets: Vec<Vec<IrqSafeSpinLock<Chip>>>,
}

impl ModelMap {
    fn set_size(&self) -> u64 {
        self.chip_size * self.sets[0].len() as u64
    }

    fn locate(&self, ofs: u64) -> (usize, u64) {
        let set = (ofs / self.set_size()) as usize;
        let word = (ofs % self.set_size()) / self.bankwidth as u64;
        (set, word)
    }
}

impl CfiMap for ModelMap {
    fn bankwidth(&self) -> u32 {
        self.bankwidth
    }

    fn size(&self) -> u64 {
        self.set_size() * self.sets.len() as u64
    }

    fn read(&self, ofs: u64) -> u64 {
        let (set, word) = self.locate(ofs);
        let Some(chips) = self.sets.get(set) else {
            return 0;
        };
        let mask = if self.lane >= 8 {
            u64::MAX
        } else {
            (1 << (8 * self.lane)) - 1
        };
        let mut v = 0;
        for (i, c) in chips.iter().enumerate() {
            v |= (c.lock().read(word) & mask) << (8 * self.lane * i as u64);
        }
        v
    }

    fn write(&self, ofs: u64, val: u64) {
        let (set, word) = self.locate(ofs);
        let Some(chips) = self.sets.get(set) else {
            return;
        };
        let mask = if self.lane >= 8 {
            u64::MAX
        } else {
            (1 << (8 * self.lane)) - 1
        };
        for (i, c) in chips.iter().enumerate() {
            c.lock()
                .write(word, (val >> (8 * self.lane * i as u64)) & mask);
        }
    }
}

/// The CFI query table from offset 0x10: `regions` are `(block size,
/// blocks)` per chip in table order.
fn query_table(p_id: u16, p_adr: u16, dev_size: u8, regions: &[(u32, u32)]) -> Vec<u8> {
    let mut q = vec![0u8; 0x1d];
    q[0..3].copy_from_slice(b"QRY");
    q[3..5].copy_from_slice(&p_id.to_le_bytes());
    q[5..7].copy_from_slice(&p_adr.to_le_bytes());
    q[0x0b] = 0x27; // Vcc min 2.7 V
    q[0x0c] = 0x36; // Vcc max 3.6 V
    q[0x0f] = 4; // word program 16 µs typical
    q[0x10] = 7; // buffer program 128 µs typical
    q[0x11] = 4; // block erase 16 ms typical
    q[0x13] = 3; // word program max 8× typical
    q[0x14] = 3;
    q[0x15] = 3; // block erase max 8× typical
    q[0x17] = dev_size;
    q[0x18..0x1a].copy_from_slice(&1u16.to_le_bytes()); // x16
    q[0x1a..0x1c].copy_from_slice(&5u16.to_le_bytes()); // 32-byte buffer
    q[0x1c] = regions.len() as u8;
    for &(size, n) in regions {
        let info = (n - 1) | ((size / 256) << 16);
        q.extend_from_slice(&info.to_le_bytes());
    }
    q
}

/// Chip blocks in address order.
fn chip_blocks(layout: &[(u32, u32)]) -> Vec<(u64, u64)> {
    let mut out = Vec::new();
    let mut at = 0u64;
    for &(size, n) in layout {
        for _ in 0..n {
            out.push((at, size as u64));
            at += size as u64;
        }
    }
    out
}

fn chip(kind: Kind, width: u64, dev_size: u8, table: &[(u32, u32)], layout: &[(u32, u32)]) -> Chip {
    let (p_id, p_adr, pri) = match kind {
        Kind::Intel => (cfi::P_ID_INTEL_EXT, 0, Vec::new()),
        Kind::Amd => {
            // "PRI" 1.3, TopBottom = 3 (top boot) at offset 0xF.
            let mut pri = vec![0u8; 16];
            pri[0..5].copy_from_slice(b"PRI13");
            pri[0xf] = 3;
            (cfi::P_ID_AMD_STD, 0x40u16, pri)
        }
    };
    let blocks = chip_blocks(layout);
    Chip {
        kind,
        width,
        data: vec![0xff; 1 << dev_size],
        query: query_table(p_id, p_adr, dev_size, table),
        pri,
        p_adr: p_adr as u64,
        locked: vec![false; blocks.len()],
        blocks,
        mode: Mode::Array,
        sr: 0x80,
        pending: Pending::None,
        unlock: 0,
        device_id: if kind == Kind::Intel { 0x18 } else { 0x22c4 },
        prot: Vec::new(),
        mfr_id: if kind == Kind::Intel { 0x89 } else { 0x01 },
        secsi: vec![0xff; 256],
        lockreg: 0xff,
        qry3: 0,
    }
}

/// Word address of the Intel primary extended query.
const INTEL_P_ADR: u16 = 0x31;

/// An Intel primary extended query 1.3 with two protection fields:
/// one factory and one user group of 8 bytes at `0x80`, then sixteen
/// user groups of 16 bytes at `0x89`.
fn intel_pri(feature_support: u32) -> Vec<u8> {
    let mut pri = Vec::new();
    pri.extend_from_slice(b"PRI13");
    pri.extend_from_slice(&feature_support.to_le_bytes());
    pri.push(0x01); // SuspendCmdSupport
    pri.extend_from_slice(&3u16.to_le_bytes()); // BlkStatusRegMask
    pri.extend_from_slice(&[0x33, 0x00]); // VccOptimal, VppOptimal
    pri.push(2); // NumProtectionFields
    pri.extend_from_slice(&(PROT_BASE as u16).to_le_bytes());
    pri.extend_from_slice(&[3, 3]); // 8-byte factory and user groups
    pri.extend_from_slice(&(PROT_FIELD2 as u32).to_le_bytes());
    pri.extend_from_slice(&0u16.to_le_bytes()); // FactGroups
    pri.push(0);
    pri.extend_from_slice(&16u16.to_le_bytes()); // UserGroups
    pri.push(4); // 16 bytes each
    pri
}

/// Give an Intel chip the extended query and protection registers:
/// the factory group holds `factory` and is locked, everything else
/// is erased and unlocked.
fn with_intel_otp(c: &mut Chip, factory: [u8; 8]) {
    c.pri = intel_pri(0x40);
    c.p_adr = INTEL_P_ADR as u64;
    c.query[5..7].copy_from_slice(&INTEL_P_ADR.to_le_bytes());
    c.prot = vec![0xff; (PROT_WORDS * c.width) as usize];
    // Lock word 1: bit 0 (factory group) clear.
    c.prot[0] = 0xfe;
    c.prot[c.width as usize..c.width as usize + 8].copy_from_slice(&factory);
}

/// [`intel_bank`] with protection registers; chip `i`'s factory
/// group is `0x10 * i + 1, 0x10 * i + 2, ...`.
fn intel_otp_bank() -> Arc<ModelMap> {
    let map = intel_bank();
    for (i, c) in map.sets[0].iter().enumerate() {
        let f: [u8; 8] = core::array::from_fn(|j| (0x10 * i + j + 1) as u8);
        with_intel_otp(&mut c.lock(), f);
    }
    map
}

/// QEMU-like Intel bank: 32-bit bus, two x16 chips of 64 KiB, each
/// with eight 8 KiB blocks — 128 KiB in 16 KiB bus blocks.
fn intel_bank() -> Arc<ModelMap> {
    let layout = [(8192u32, 8u32)];
    Arc::new(ModelMap {
        bankwidth: 4,
        lane: 2,
        chip_size: 1 << 16,
        sets: vec![(0..2)
            .map(|_| IrqSafeSpinLock::new(chip(Kind::Intel, 2, 16, &layout, &layout)))
            .collect()],
    })
}

/// AMD boot-block bank: 16-bit bus, one x16 chip of 32 KiB per chip
/// set, two chip sets. The table lists the regions bottom-up (4 × 2
/// KiB, 3 × 8 KiB) and the PRI table says top boot, so the chip's
/// real layout is 3 × 8 KiB then 4 × 2 KiB.
fn amd_bank() -> Arc<ModelMap> {
    let table = [(2048u32, 4u32), (8192, 3)];
    let layout = [(8192u32, 3u32), (2048, 4)];
    Arc::new(ModelMap {
        bankwidth: 2,
        lane: 2,
        chip_size: 1 << 15,
        sets: (0..2)
            .map(|_| {
                vec![IrqSafeSpinLock::new(chip(
                    Kind::Amd,
                    2,
                    15,
                    &table,
                    &layout,
                ))]
            })
            .collect(),
    })
}

/// Plain memory: no chip answers the query.
#[derive(Debug)]
struct Rom(IrqSafeSpinLock<Vec<u8>>);

impl CfiMap for Rom {
    fn bankwidth(&self) -> u32 {
        2
    }
    fn size(&self) -> u64 {
        self.0.lock().len() as u64
    }
    fn read(&self, ofs: u64) -> u64 {
        let d = self.0.lock();
        let o = ofs as usize;
        d.get(o..o + 2)
            .map_or(0, |w| u16::from_le_bytes([w[0], w[1]]) as u64)
    }
    fn write(&self, ofs: u64, val: u64) {
        // Writable memory: commands land as data. Outside the window
        // they go nowhere, as with MmioMap.
        let mut d = self.0.lock();
        let o = ofs as usize;
        if let Some(w) = d.get_mut(o..o + 2) {
            w.copy_from_slice(&(val as u16).to_le_bytes());
        }
    }
}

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

// ── Smokes ──────────────────────────────────────────────────────────

fn smoke_cfi_bus_geometry_commands() -> TestResult {
    // Two x16 chips on a 32-bit bus: commands go into both lanes,
    // addresses scale by 4 (cfi_build_cmd / cfi_build_cmd_addr).
    let g = BusGeometry {
        bankwidth: 4,
        interleave: 2,
        device_type: 2,
    };
    kt_assert_eq!(g.cmd(0x98), 0x0098_0098);
    kt_assert_eq!(g.cmd_addr(0x55), 0x154);
    kt_assert_eq!(g.ofs_factor(), 4);
    kt_assert_eq!(g.merge_status(0x0080_0012), 0x92);
    // An x16 chip on an 8-bit bus: the unlock tweak sets the low bit
    // of 0xAA-pattern addresses only.
    let x8 = BusGeometry {
        bankwidth: 1,
        interleave: 1,
        device_type: 2,
    };
    kt_assert_eq!(x8.cmd_addr(0x555), 0xAAA);
    kt_assert_eq!(x8.cmd_addr(0x2AA), 0x555);
    kt_assert_eq!(x8.cmd(0x1F0), 0xF0);
    // Four x8 chips on a 32-bit bus.
    let x4 = BusGeometry {
        bankwidth: 4,
        interleave: 4,
        device_type: 1,
    };
    kt_assert_eq!(x4.cmd(0x70), 0x7070_7070);
    kt_assert_eq!(x4.merge_status(0x8000_0080), 0x80);
    // The identification table decoder.
    let t = query_table(1, 0x31, 25, &[(0x20000, 256)]);
    let Some(id) = CfiIdent::parse(&t) else {
        return TestResult::Fail("query table refused");
    };
    kt_assert_eq!((id.p_id, id.p_adr, id.dev_size), (1, 0x31, 25));
    kt_assert_eq!(id.erase_region_info, vec![0x0200_00ff]);
    kt_assert_eq!(id.max_buf_write_size, 5);
    kt_assert!(CfiIdent::parse(&t[..0x1c]).is_none());
    kt_assert!(CfiIdent::parse(b"QRZ_____________________________").is_none());
    TestResult::Pass
}
kernel_test_in!("drivers/storage/mtd", smoke_cfi_bus_geometry_commands);

fn smoke_cfi_intel_probe_program_erase_lock() -> TestResult {
    let map = intel_bank();
    let Some(p) = cfi::probe(&*map) else {
        return TestResult::Fail("Intel bank not found");
    };
    // "Found 2 x16 devices at 0x0 in 32-bit bank".
    kt_assert_eq!(p.bus.interleave, 2);
    kt_assert_eq!(p.bus.device_type, 2);
    kt_assert_eq!((p.mfr, p.id), (0x89, 0x18));
    kt_assert_eq!(p.numchips, 1);
    let Ok(mtd) = cfi::new_device("intel", map.clone()) else {
        return TestResult::Fail("Intel device refused");
    };
    kt_assert_eq!(mtd.mtd_type(), MtdType::NorFlash);
    kt_assert_eq!(mtd.flags(), MTD_CAP_NORFLASH);
    kt_assert_eq!(mtd.size(), 128 * 1024);
    kt_assert_eq!(mtd.erasesize(), 16 * 1024);
    kt_assert_eq!(mtd.writesize(), 1);
    // interleave << MaxBufWriteSize.
    kt_assert_eq!(mtd.writebufsize(), 64);
    kt_assert_eq!(
        mtd.erase_regions(),
        &[EraseRegion {
            offset: 0,
            erasesize: 16 * 1024,
            numblocks: 8
        }]
    );

    // Unaligned program, read back, neighbours untouched.
    kt_assert_eq!(mtd.write(5, b"abc"), Ok(3));
    let mut b = [0u8; 10];
    kt_assert!(mtd.read(2, &mut b).is_ok());
    kt_assert_eq!(&b, b"\xff\xff\xffabc\xff\xff\xff\xff");
    // AND semantics: programming can only clear bits.
    kt_assert_eq!(mtd.write(0x100, &[0xf0]), Ok(1));
    kt_assert_eq!(mtd.write(0x100, &[0x0f]), Ok(1));
    let mut one = [0u8; 1];
    kt_assert!(mtd.read(0x100, &mut one).is_ok());
    kt_assert_eq!(one[0], 0);
    // Erase one block: 0xff again, the next block keeps its data.
    kt_assert_eq!(mtd.write(0x4000, &[0x11; 4]), Ok(4));
    kt_assert_eq!(mtd.erase(0, 0x4000), Ok(()));
    kt_assert!(mtd.read(0, &mut b).is_ok());
    kt_assert_eq!(b, [0xff; 10]);
    let mut n = [0u8; 4];
    kt_assert!(mtd.read(0x4000, &mut n).is_ok());
    kt_assert_eq!(n, [0x11; 4]);
    kt_assert_eq!(mtd.erase(0x2000, 0x4000), Err(MtdError::Invalid));

    // Block locking: program and erase refuse with -EROFS.
    kt_assert_eq!(mtd.is_locked(0x8000, 0x4000), Ok(false));
    kt_assert_eq!(mtd.lock(0x8000, 0x4000), Ok(()));
    kt_assert_eq!(mtd.is_locked(0x8000, 0x4000), Ok(true));
    kt_assert_eq!(mtd.is_locked(0x4000, 0x4000), Ok(false));
    kt_assert_eq!(mtd.write(0x8000, &[0]), Err(MtdError::ReadOnly));
    kt_assert_eq!(mtd.erase(0x8000, 0x4000), Err(MtdError::ReadOnly));
    kt_assert!(mtd.read(0x8000, &mut n).is_ok());
    kt_assert_eq!(n, [0xff; 4]);
    kt_assert_eq!(mtd.unlock(0x8000, 0x4000), Ok(()));
    kt_assert_eq!(mtd.write(0x8000, &[0x42]), Ok(1));
    kt_assert!(mtd.read(0x8000, &mut one).is_ok());
    kt_assert_eq!(one[0], 0x42);
    kt_assert_eq!(mtd.lock(0x8001, 0x4000), Err(MtdError::Invalid));

    // A window with no CFI chip.
    let rom: Arc<dyn CfiMap> = Arc::new(Rom(IrqSafeSpinLock::new(vec![0u8; 4096])));
    kt_assert!(cfi::probe(&*rom).is_none());
    kt_assert_eq!(cfi::new_device("rom", rom).err(), Some(MtdError::NoDevice));
    TestResult::Pass
}
kernel_test_in!(
    "drivers/storage/mtd",
    smoke_cfi_intel_probe_program_erase_lock
);

fn smoke_cfi_amd_boot_block_two_chips() -> TestResult {
    let map = amd_bank();
    let Some(p) = cfi::probe(&*map) else {
        return TestResult::Fail("AMD bank not found");
    };
    kt_assert_eq!((p.bus.interleave, p.bus.device_type), (1, 2));
    kt_assert_eq!((p.mfr, p.id), (0x01, 0x22c4));
    // The second chip set answers at 1 << chipshift, not as an alias.
    kt_assert_eq!(p.numchips, 2);
    kt_assert_eq!(p.chipshift, 15);
    kt_assert_eq!(CmdSet::from_p_id(p.ident.p_id), Some(CmdSet::Amd));
    let Ok(mtd) = cfi::new_device("amd", map.clone()) else {
        return TestResult::Fail("AMD device refused");
    };
    kt_assert_eq!(mtd.size(), 64 * 1024);
    kt_assert_eq!(mtd.erasesize(), 8192);
    // Top boot: the table's regions are swapped, once per chip.
    let r = |offset, erasesize, numblocks| EraseRegion {
        offset,
        erasesize,
        numblocks,
    };
    kt_assert_eq!(
        mtd.erase_regions(),
        &[
            r(0, 8192, 3),
            r(0x6000, 2048, 4),
            r(0x8000, 8192, 3),
            r(0xe000, 2048, 4)
        ]
    );
    // Program across the chip boundary, odd start and length.
    kt_assert_eq!(mtd.write(0x7ffd, b"hello"), Ok(5));
    let mut b = [0u8; 7];
    kt_assert!(mtd.read(0x7ffc, &mut b).is_ok());
    kt_assert_eq!(&b, b"\xffhello\xff");
    // Erasing the boot blocks of chip 0 and the first big block of
    // chip 1 in one request.
    kt_assert_eq!(mtd.erase(0x6000, 0x4000), Ok(()));
    kt_assert!(mtd.read(0x7ffc, &mut b).is_ok());
    kt_assert_eq!(b, [0xff; 7]);
    // Ends inside an 8 KiB block, or starts mid-block: refused.
    kt_assert_eq!(mtd.erase(0x6000, 0x3000), Err(MtdError::Invalid));
    kt_assert_eq!(mtd.erase(0x1000, 0x2000), Err(MtdError::Invalid));
    // NOR cannot set bits: chip_good() never sees the datum.
    kt_assert_eq!(mtd.write(0x10, &[0x00, 0x00]), Ok(2));
    kt_assert_eq!(mtd.write(0x10, &[0x0f, 0x00]), Err(MtdError::Io));
    // A partial word is padded with the old contents, so writing
    // what is already there is a no-op that succeeds.
    kt_assert_eq!(mtd.write(0x10, &[0x00]), Ok(1));
    // No block locking on the AMD command set here.
    kt_assert_eq!(mtd.lock(0, 0x2000), Err(MtdError::NotSupported));
    TestResult::Pass
}
kernel_test_in!("drivers/storage/mtd", smoke_cfi_amd_boot_block_two_chips);

fn smoke_mtd_concat_uniform_and_mixed() -> TestResult {
    let (Ok(a), Ok(b)) = (
        cfi::new_device("bank", intel_bank()),
        cfi::new_device("bank", intel_bank()),
    ) else {
        return TestResult::Fail("banks refused");
    };
    let Ok(c) = crate::concat::create(vec![a.clone(), b.clone()], "0.flash") else {
        return TestResult::Fail("concat refused");
    };
    kt_assert_eq!(c.name(), "0.flash");
    kt_assert_eq!(c.size(), 256 * 1024);
    kt_assert_eq!(c.erasesize(), 16 * 1024);
    // One erase size throughout: no regions (numeraseregions = 0).
    kt_assert!(c.erase_regions().is_empty());
    kt_assert_eq!(c.writebufsize(), 64);
    // Straddle the join.
    kt_assert_eq!(c.write(0x1fffe, b"join"), Ok(4));
    let mut x = [0u8; 2];
    kt_assert!(a.read(0x1fffe, &mut x).is_ok());
    kt_assert_eq!(&x, b"jo");
    kt_assert!(b.read(0, &mut x).is_ok());
    kt_assert_eq!(&x, b"in");
    kt_assert_eq!(c.erase(0x1c000, 0x8000), Ok(()));
    let mut y = [0u8; 4];
    kt_assert!(c.read(0x1fffe, &mut y).is_ok());
    kt_assert_eq!(y, [0xff; 4]);
    // A locked block in the second bank: the erase stops there with
    // -EROFS.
    kt_assert_eq!(b.lock(0x4000, 0x4000), Ok(()));
    kt_assert_eq!(c.is_locked(0x24000, 0x4000), Ok(true));
    kt_assert_eq!(c.erase(0x20000, 0x8000), Err(MtdError::ReadOnly));
    kt_assert_eq!(c.unlock(0x20000, 0x8000), Ok(()));

    // Mixed erase sizes: runs of one size become regions.
    let (Ok(i), Ok(m)) = (
        cfi::new_device("intel", intel_bank()),
        cfi::new_device("amd", amd_bank()),
    ) else {
        return TestResult::Fail("mixed banks refused");
    };
    let Ok(mix) = crate::concat::create(vec![i, m], "mix") else {
        return TestResult::Fail("mixed concat refused");
    };
    kt_assert_eq!(mix.size(), 192 * 1024);
    kt_assert_eq!(mix.erasesize(), 16 * 1024);
    let sizes: Vec<(u64, u32, u32)> = mix
        .erase_regions()
        .iter()
        .map(|r| (r.offset, r.erasesize, r.numblocks))
        .collect();
    kt_assert_eq!(
        sizes,
        vec![
            (0, 16384, 8),
            (0x20000, 8192, 3),
            (0x26000, 2048, 4),
            (0x28000, 8192, 3),
            (0x2e000, 2048, 4)
        ]
    );
    kt_assert_eq!(mix.erase(0x26000, 0x2000), Ok(()));
    // 16 KiB block of the first bank, then two 8 KiB blocks of the
    // second; starting inside a 16 KiB block is refused.
    kt_assert_eq!(mix.erase(0x1c000, 0x8000), Ok(()));
    kt_assert_eq!(mix.erase(0x1e000, 0x4000), Err(MtdError::Invalid));

    // One device, or a partition, is not something to concatenate.
    kt_assert!(crate::concat::create(vec![a.clone()], "x").is_err());
    let Ok(ram) = crate::mtdram::new_device("ram", 64 * 1024, 4096) else {
        return TestResult::Fail("ram");
    };
    // Different flags beyond MTD_WRITEABLE (RAM has MTD_NO_ERASE).
    kt_assert!(crate::concat::create(vec![a, ram], "x").is_err());
    TestResult::Pass
}
kernel_test_in!("drivers/storage/mtd", smoke_mtd_concat_uniform_and_mixed);

fn flash_node(bank_width: Option<u32>, banks: &[u32], name: Option<&str>, parts: bool) -> Vec<u8> {
    let mut b = FdtBuilder::new();
    b.cells("#address-cells", &[1]).cells("#size-cells", &[1]);
    b.begin("flash@0").string("compatible", "cfi-flash");
    b.cells("reg", banks);
    if let Some(w) = bank_width {
        b.cells("bank-width", &[w]);
    }
    if let Some(n) = name {
        b.string("linux,mtd-name", n);
    }
    if parts {
        b.begin("partitions")
            .string("compatible", "fixed-partitions")
            .cells("#address-cells", &[1])
            .cells("#size-cells", &[1]);
        b.begin("partition@0")
            .string("label", "boot")
            .cells("reg", &[0, 0x10000])
            .prop("read-only", &[])
            .end();
        b.begin("partition@10000")
            .string("label", "data")
            .cells("reg", &[0x10000, 0x30000])
            .end();
        b.end();
    }
    b.end();
    b.finish()
}

fn smoke_physmap_dt_banks_concat_partitions() -> TestResult {
    let _g = RegistryGuard::new();
    // QEMU virt's shape: two banks, 32-bit bus.
    let blob = flash_node(Some(4), &[0, 0x20000, 0x20000, 0x20000], None, true);
    let Ok(node) = physmap::parse_node(&blob, "/flash@0") else {
        return TestResult::Fail("node refused");
    };
    kt_assert_eq!(
        node,
        PhysmapNode {
            banks: vec![(0, 0x20000), (0x20000, 0x20000)],
            bankwidth: 4,
            mtd_name: None,
            dev_name: String::from("0.flash"),
        }
    );
    kt_assert_eq!(PhysmapNode::map_size(0x3000_0000), 0x2000_0000);
    kt_assert_eq!(PhysmapNode::map_size(0x400_0000), 0x400_0000);
    let maps: Vec<Arc<dyn CfiMap>> = vec![intel_bank(), intel_bank()];
    let Ok(devs) = physmap::build(&node, maps, Some((&blob, "/flash@0"))) else {
        return TestResult::Fail("build refused");
    };
    kt_assert_eq!(devs.len(), 2);
    let names: Vec<&str> = devs.iter().map(|d| d.name()).collect();
    kt_assert_eq!(names, vec!["boot", "data"]);
    let Some(master) = devs[0].parent() else {
        return TestResult::Fail("partition without its master");
    };
    kt_assert_eq!(master.name(), "0.flash");
    kt_assert_eq!(master.size(), 0x40000);
    kt_assert_eq!(master.dev_parent().as_deref(), Some("platform/0.flash"));
    kt_assert_eq!(devs[0].flags() & MTD_WRITEABLE, 0);
    kt_assert_eq!(devs[1].size(), 0x30000);
    kt_assert!(registry::get_by_name("data").is_some());
    kt_assert!(registry::get_by_name("0.flash").is_none());
    // "data" spans both banks.
    kt_assert_eq!(devs[1].write(0xfffe, b"ab"), Ok(2));
    let mut x = [0u8; 2];
    kt_assert!(master.read(0x1fffe, &mut x).is_ok());
    kt_assert_eq!(&x, b"ab");
    for d in &devs {
        kt_assert_eq!(registry::del_device(d), Ok(()));
    }

    // One bank, linux,mtd-name, no partitions: the bank itself.
    let blob = flash_node(Some(4), &[0x800_0000, 0x20000], Some("nor0"), false);
    let Ok(node) = physmap::parse_node(&blob, "/flash@0") else {
        return TestResult::Fail("single-bank node refused");
    };
    kt_assert_eq!(node.dev_name.as_str(), "8000000.flash");
    let Ok(devs) = physmap::build(&node, vec![intel_bank()], None) else {
        return TestResult::Fail("single bank refused");
    };
    kt_assert_eq!(devs.len(), 1);
    kt_assert_eq!(devs[0].name(), "nor0");
    kt_assert_eq!(
        devs[0].dev_parent().as_deref(),
        Some("platform/8000000.flash")
    );
    kt_assert_eq!(registry::del_device(&devs[0]), Ok(()));

    // bank-width is required; a missing node is not ours.
    let blob = flash_node(None, &[0, 0x20000], None, false);
    kt_assert_eq!(
        physmap::parse_node(&blob, "/flash@0").err(),
        Some(MtdError::Invalid)
    );
    kt_assert_eq!(
        physmap::parse_node(&blob, "/flash@1").err(),
        Some(MtdError::NoDevice)
    );
    // A bank with nothing that answers CFI fails the whole probe.
    let rom: Arc<dyn CfiMap> = Arc::new(Rom(IrqSafeSpinLock::new(vec![0u8; 4096])));
    kt_assert_eq!(
        physmap::build(&node_one(), vec![rom], None).err(),
        Some(MtdError::NoDevice)
    );
    kt_assert!(registry::list().is_empty());
    TestResult::Pass
}
kernel_test_in!(
    "drivers/storage/mtd",
    smoke_physmap_dt_banks_concat_partitions
);

fn node_one() -> PhysmapNode {
    PhysmapNode {
        banks: vec![(0, 0x1000)],
        bankwidth: 2,
        mtd_name: None,
        dev_name: String::from("0.flash"),
    }
}

/// QEMU aarch64 `virt`: the `cfi-flash` node at 0 with two 64 MiB
/// banks of two x16 Intel chips (`pflash_cfi01`, width 4,
/// device-width 2, 256 KiB sectors). Read-only: the banks may hold
/// firmware, so nothing is programmed or erased.
#[cfg(target_arch = "aarch64")]
fn smoke_physmap_virt_flash_live() -> TestResult {
    let Some(phys) = narf_bus::boot_dtb() else {
        return TestResult::Skip("no boot device tree");
    };
    // SAFETY: the boot DTB address the bus recorded at boot; discover
    // validates the header and bounds the blob by its own size.
    let Some(blob) = (unsafe { narf_firmware_fdt::discover(phys.raw() as usize, 2 * 1024 * 1024) })
    else {
        return TestResult::Skip("boot device tree unreadable");
    };
    let mut path = None;
    narf_firmware_fdt::walk_with_cells(blob, |p, props, _| {
        if path.is_some() {
            return;
        }
        let ours = props.into_iter().any(|(n, v)| {
            n == "compatible" && narf_firmware_fdt::compatible_matches(v, "cfi-flash")
        });
        if ours {
            let mut s = String::new();
            for i in 0..p.depth() as usize {
                s.push('/');
                s.push_str(p.segment(i).unwrap_or(""));
            }
            path = Some(s);
        }
    });
    let Some(path) = path else {
        return TestResult::Skip("no cfi-flash node");
    };
    let Ok(node) = physmap::parse_node(blob, &path) else {
        return TestResult::Fail("virt flash node refused");
    };
    kt_assert_eq!(node.bankwidth, 4);
    kt_assert_eq!(node.banks.len(), 2);
    kt_assert_eq!(node.dev_name.as_str(), "0.flash");

    // Bound at boot by the DT walk: the concatenated device.
    if let Some(mtd) = registry::list().into_iter().find(|m| {
        let mut top: &crate::MtdInfo = m;
        while let Some(p) = top.parent() {
            top = p;
        }
        top.name() == "0.flash"
    }) {
        let mut top: &crate::MtdInfo = &mtd;
        while let Some(p) = top.parent() {
            top = p;
        }
        kt_assert_eq!(top.size(), 0x800_0000);
        kt_assert_eq!(top.erasesize(), 0x40000);
        kt_assert_eq!(top.mtd_type(), MtdType::NorFlash);
        let mut b = [0u8; 16];
        kt_assert!(mtd.read(0, &mut b).is_ok());
        return TestResult::Pass;
    }

    // Not bound in this build: probe bank 0 directly (query and read
    // array only).
    let (base, len) = node.banks[0];
    let size = PhysmapNode::map_size(len);
    // SAFETY: the flash node's own reg window; the mapping is kept.
    let Ok(m) = (unsafe {
        narf_memory::ioremap::ioremap(base, size, narf_memory::ioremap::MmioAttrs::Device)
    }) else {
        return TestResult::Fail("ioremap of the virt flash bank failed");
    };
    // SAFETY: the mapping covers `size` bytes and is never unmapped.
    let map = unsafe { cfi::MmioMap::new(m.va(), size, node.bankwidth) };
    let Some(p) = cfi::probe(&map) else {
        return TestResult::Fail("no CFI answer from the virt flash");
    };
    kt_assert_eq!((p.bus.interleave, p.bus.device_type), (2, 2));
    kt_assert_eq!(p.mfr, 0x89);
    kt_assert_eq!(CmdSet::from_p_id(p.ident.p_id), Some(CmdSet::Intel));
    kt_assert_eq!((1u64 << p.ident.dev_size) * 2, 0x400_0000);
    let Some((regions, erasesize)) = cfi::erase_layout(&p, &p.ident.erase_region_info) else {
        return TestResult::Fail("virt flash regions do not add up");
    };
    kt_assert_eq!(erasesize, 0x40000);
    kt_assert_eq!(regions.len(), 1);
    // Back in read-array mode: two reads of the same word agree.
    kt_assert_eq!(map.read(0), map.read(0));
    TestResult::Pass
}
#[cfg(target_arch = "aarch64")]
kernel_test_in!("drivers/storage/mtd", smoke_physmap_virt_flash_live);

fn smoke_cfi_intel_protection_registers() -> TestResult {
    // The extended query decoder.
    let Some(ext) = IntelExt::parse(&intel_pri(0x40)) else {
        return TestResult::Fail("extended query refused");
    };
    kt_assert_eq!((ext.major, ext.minor), (b'1', b'3'));
    kt_assert!(ext.has_otp());
    kt_assert_eq!(
        ext.fields,
        vec![
            IntelOtpField {
                prot_reg_addr: 0x80,
                fact_groups: 1,
                fact_prot_reg_size: 3,
                user_groups: 1,
                user_prot_reg_size: 3,
            },
            IntelOtpField {
                prot_reg_addr: 0x89,
                fact_groups: 0,
                fact_prot_reg_size: 0,
                user_groups: 16,
                user_prot_reg_size: 4,
            },
        ]
    );
    kt_assert!(!IntelExt::parse(&intel_pri(0)).is_some_and(|e| e.has_otp()));
    let mut v16 = intel_pri(0x40);
    v16[4] = b'6';
    kt_assert!(IntelExt::parse(&v16).is_none());
    kt_assert!(IntelExt::parse(&intel_pri(0x40)[..25]).is_none());

    let map = intel_otp_bank();
    let Ok(mtd) = cfi::new_device("intel-otp", map.clone()) else {
        return TestResult::Fail("Intel device refused");
    };
    kt_assert_eq!(
        mtd.otp_ops(),
        otp_op::FACT_INFO
            | otp_op::FACT_READ
            | otp_op::USER_INFO
            | otp_op::USER_READ
            | otp_op::USER_WRITE
            | otp_op::USER_LOCK
    );
    // Two x16 chips side by side: every group is twice one chip's.
    kt_assert_eq!(
        mtd.get_fact_prot_info(4096),
        Ok(vec![OtpInfo {
            start: 0,
            length: 16,
            locked: 1,
        }])
    );
    let user = match mtd.get_user_prot_info(4096) {
        Ok(v) => v,
        Err(_) => return TestResult::Fail("user info"),
    };
    kt_assert_eq!(user.len(), 17);
    kt_assert_eq!(
        user[0],
        OtpInfo {
            start: 0,
            length: 16,
            locked: 0,
        }
    );
    kt_assert_eq!(
        user[16],
        OtpInfo {
            start: 16 + 15 * 32,
            length: 32,
            locked: 0,
        }
    );
    // `len -= 12; if (len <= 0) return -ENOSPC;`
    kt_assert_eq!(mtd.get_user_prot_info(17 * 12), Err(MtdError::NoSpace));
    kt_assert!(mtd.get_user_prot_info(17 * 12 + 1).is_ok());

    // The factory group, both lanes interleaved word by word.
    let mut fact = [0u8; 16];
    kt_assert_eq!(mtd.read_fact_prot_reg(0, &mut fact), Ok(16));
    kt_assert_eq!(
        fact,
        [1, 2, 0x11, 0x12, 3, 4, 0x13, 0x14, 5, 6, 0x15, 0x16, 7, 8, 0x17, 0x18]
    );
    kt_assert_eq!(mtd.read_fact_prot_reg(16, &mut fact), Ok(0));

    // A user write across the first two groups (the first field's
    // and the second field's group 0), read back; the array is not
    // touched and the chips are back in array mode.
    let data: Vec<u8> = (0..40u8).map(|i| i.wrapping_mul(7) ^ 0x5a).collect();
    kt_assert_eq!(mtd.write_user_prot_reg(10, &data), Ok(40));
    let mut back = vec![0u8; 40];
    kt_assert_eq!(mtd.read_user_prot_reg(10, &mut back), Ok(40));
    kt_assert_eq!(back, data);
    {
        // data[2..4] is byte 12 of the user area: the first half of
        // group 0's bus word 3, which is chip 0's word 0x85 + 3.
        let c0 = map.sets[0][0].lock();
        let w = (5 + 3) * 2;
        kt_assert_eq!(&c0.prot[w..w + 2], &data[2..4]);
    }
    let mut arr = [0u8; 64];
    kt_assert!(mtd.read(0, &mut arr).is_ok());
    kt_assert!(arr.iter().all(|&b| b == 0xff));
    kt_assert_eq!(
        mtd.write_user_prot_reg(16 + 16 * 32, &[0]),
        Err(MtdError::NoSpace)
    );

    // Locking: whole groups only; a locked group refuses programs.
    kt_assert_eq!(mtd.lock_user_prot_reg(20, 28), Err(MtdError::CrossDevice));
    kt_assert_eq!(mtd.lock_user_prot_reg(16, 32), Ok(()));
    kt_assert_eq!(mtd.get_user_prot_info(4096).map(|v| v[1].locked), Ok(1));
    kt_assert_eq!(mtd.get_user_prot_info(4096).map(|v| v[0].locked), Ok(0));
    kt_assert_eq!(mtd.write_user_prot_reg(16, &[0]), Err(MtdError::ReadOnly));
    kt_assert_eq!(mtd.lock_user_prot_reg(0, 16), Ok(()));
    kt_assert_eq!(mtd.get_user_prot_info(4096).map(|v| v[0].locked), Ok(1));
    kt_assert_eq!(mtd.write_user_prot_reg(48, &[0xa5]), Ok(1));
    kt_assert!(mtd.read(0, &mut arr).is_ok());
    kt_assert!(arr.iter().all(|&b| b == 0xff));

    // Without protection registers every request is ENODATA, though
    // the hooks are there (cfi_intelext_otp_walk()).
    let Ok(plain) = cfi::new_device("intel", intel_bank()) else {
        return TestResult::Fail("Intel device refused");
    };
    kt_assert_eq!(plain.otp_ops(), mtd.otp_ops());
    kt_assert_eq!(plain.get_user_prot_info(4096), Err(MtdError::NoData));
    kt_assert_eq!(
        plain.read_fact_prot_reg(0, &mut fact),
        Err(MtdError::NoData)
    );
    kt_assert_eq!(MtdError::NoData.errno(), 61);
    kt_assert_eq!(MtdError::CrossDevice.errno(), 18);
    TestResult::Pass
}
kernel_test_in!("drivers/storage/mtd", smoke_cfi_intel_protection_registers);

fn smoke_cfi_amd_secsi() -> TestResult {
    // Micron M29EW (manufacturer 0x89, x16 ID 0x227e, AMD command
    // set): chip set 0's region is the user's, chip set 1's was
    // locked at the factory.
    let map = amd_bank();
    let fact: Vec<u8> = (0..=255u8).map(|i| i ^ 0xa5).collect();
    for (i, set) in map.sets.iter().enumerate() {
        let mut c = set[0].lock();
        c.mfr_id = 0x89;
        c.device_id = 0x227e;
        if i == 1 {
            c.qry3 = 0x80;
            c.secsi.copy_from_slice(&fact);
        }
    }
    let Ok(mtd) = cfi::new_device("m29ew", map.clone()) else {
        return TestResult::Fail("M29EW refused");
    };
    kt_assert_eq!(mtd.otp_ops() & otp_op::USER_LOCK, otp_op::USER_LOCK);
    let region = OtpInfo {
        start: 0,
        length: 256,
        locked: 0,
    };
    kt_assert_eq!(mtd.get_user_prot_info(4096), Ok(vec![region]));
    kt_assert_eq!(
        mtd.get_fact_prot_info(4096),
        Ok(vec![OtpInfo {
            locked: 1,
            ..region
        }])
    );
    kt_assert_eq!(mtd.get_user_prot_info(12), Err(MtdError::NoSpace));
    let mut buf = vec![0u8; 256];
    kt_assert_eq!(mtd.read_fact_prot_reg(0, &mut buf), Ok(256));
    kt_assert_eq!(buf, fact);
    kt_assert_eq!(mtd.read_fact_prot_reg(256, &mut buf), Ok(0));

    // A user write with partial words at both ends goes into chip
    // set 0's region only; the array and the modes are untouched.
    let data = [1u8, 2, 3, 4, 5, 6];
    kt_assert_eq!(mtd.write_user_prot_reg(3, &data), Ok(6));
    {
        let c = map.sets[0][0].lock();
        kt_assert_eq!(&c.secsi[3..9], &data[..]);
        kt_assert!(c.secsi[..3].iter().all(|&b| b == 0xff));
        kt_assert!(c.secsi[9..].iter().all(|&b| b == 0xff));
        kt_assert_eq!(c.mode, Mode::Array);
        kt_assert!(c.data.iter().all(|&b| b == 0xff));
    }
    let mut back = [0u8; 6];
    kt_assert_eq!(mtd.read_user_prot_reg(3, &mut back), Ok(6));
    kt_assert_eq!(back, data);

    // Locking takes the whole region and clears lock register bit 0.
    kt_assert_eq!(mtd.lock_user_prot_reg(1, 255), Err(MtdError::Invalid));
    kt_assert_eq!(mtd.lock_user_prot_reg(0, 255), Err(MtdError::Invalid));
    kt_assert_eq!(mtd.lock_user_prot_reg(0, 256), Ok(()));
    kt_assert_eq!(map.sets[0][0].lock().lockreg, 0xfe);
    kt_assert_eq!(map.sets[1][0].lock().lockreg, 0xff);
    kt_assert_eq!(
        mtd.get_user_prot_info(4096),
        Ok(vec![OtpInfo {
            locked: 1,
            ..region
        }])
    );
    kt_assert!(map.sets.iter().all(|s| s[0].lock().mode == Mode::Array));

    // fixup_use_secsi parts: 8 SecSi bytes per chip set for both
    // reads, and no regions for the walk.
    let map = amd_bank();
    for (i, set) in map.sets.iter().enumerate() {
        let mut c = set[0].lock();
        c.device_id = 0x0050;
        for (j, b) in c.secsi.iter_mut().enumerate().take(8) {
            *b = (0x10 * i + j) as u8;
        }
    }
    let Ok(amd) = cfi::new_device("am29", map.clone()) else {
        return TestResult::Fail("AMD 0x50 refused");
    };
    let mut six = [0u8; 6];
    kt_assert_eq!(amd.read_fact_prot_reg(5, &mut six), Ok(6));
    kt_assert_eq!(six, [5, 6, 7, 0x10, 0x11, 0x12]);
    let mut all = [0u8; 20];
    kt_assert_eq!(amd.read_user_prot_reg(0, &mut all), Ok(16));
    kt_assert_eq!(
        &all[8..16],
        &[0x10, 0x11, 0x12, 0x13, 0x14, 0x15, 0x16, 0x17]
    );
    kt_assert_eq!(amd.get_user_prot_info(4096), Ok(Vec::new()));
    kt_assert_eq!(amd.write_user_prot_reg(0, &[0]), Err(MtdError::NoSpace));
    kt_assert!(map.sets.iter().all(|s| s[0].lock().mode == Mode::Array));

    // Any other AMD part: the hooks, but no OTP area.
    let Ok(plain) = cfi::new_device("amd", amd_bank()) else {
        return TestResult::Fail("AMD device refused");
    };
    kt_assert_eq!(plain.otp_ops(), mtd.otp_ops());
    kt_assert_eq!(plain.read_fact_prot_reg(0, &mut six), Ok(0));
    kt_assert_eq!(plain.get_fact_prot_info(4096), Ok(Vec::new()));
    TestResult::Pass
}
kernel_test_in!("drivers/storage/mtd", smoke_cfi_amd_secsi);

fn smoke_mtd_nvmem_providers() -> TestResult {
    use crate::nvmem::{self, NvmemCellInfo, NvmemSource, NvmemType};
    use crate::partitions::{self, MtdPartition, ParserData};
    use alloc::format;
    let _g = RegistryGuard::new();
    let data = ParserData {
        of_node: None,
        mtdparts: Some(""),
    };

    // A flash with protection registers: the OTP providers come with
    // mtd_device_parse_register(), the device's own with
    // add_mtd_device().
    let Ok(mtd) = cfi::new_device("intel-otp", intel_otp_bank()) else {
        return TestResult::Fail("Intel device refused");
    };
    let Ok(devs) = partitions::device_parse_register(&mtd, None, &data, &[]) else {
        return TestResult::Fail("device_parse_register failed");
    };
    kt_assert_eq!(devs.len(), 1);
    let provs = nvmem::of_mtd(&mtd);
    kt_assert_eq!(provs.len(), 3);
    let by = |s: NvmemSource| provs.iter().find(|d| d.source() == s).cloned();
    let (Some(user), Some(fact), Some(whole)) = (
        by(NvmemSource::UserOtp),
        by(NvmemSource::FactoryOtp),
        by(NvmemSource::Mtd),
    ) else {
        return TestResult::Fail("a provider is missing");
    };
    // NVMEM_DEVID_AUTO names; the MTD one is the device's name.
    kt_assert_eq!(user.name(), format!("user-otp{}", user.id()).as_str());
    kt_assert_eq!(fact.name(), format!("factory-otp{}", fact.id()).as_str());
    kt_assert_eq!(whole.name(), format!("mtd{}", mtd.index()).as_str());
    kt_assert!(user.id() != fact.id() && fact.id() != whole.id());
    kt_assert!(nvmem::get(whole.name()).is_some_and(|d| Arc::ptr_eq(&d, &whole)));
    // Sizes: the sums of the OTP regions (16 + 16 * 32 user bytes).
    kt_assert_eq!(user.size(), 528);
    kt_assert_eq!(fact.size(), 16);
    kt_assert_eq!(whole.size(), mtd.size());
    kt_assert_eq!(user.nvmem_type(), NvmemType::Otp);
    kt_assert_eq!(whole.nvmem_type().sysfs_name(), "Unknown");
    kt_assert_eq!(fact.nvmem_type().sysfs_name(), "OTP");
    kt_assert!(whole.read_only() && whole.root_only());
    kt_assert_eq!(whole.mode(), 0o400);

    // Reads go through the OTP and array readers.
    let mut f = [0u8; 16];
    kt_assert_eq!(fact.read(0, &mut f), Ok(()));
    kt_assert_eq!(
        f,
        [1, 2, 0x11, 0x12, 3, 4, 0x13, 0x14, 5, 6, 0x15, 0x16, 7, 8, 0x17, 0x18]
    );
    let data_w: Vec<u8> = (0..24u8).map(|i| i ^ 0xa5).collect();
    kt_assert_eq!(mtd.write_user_prot_reg(500, &data_w), Ok(24));
    let mut u = [0u8; 24];
    kt_assert_eq!(user.read(500, &mut u), Ok(()));
    kt_assert_eq!(&u[..], &data_w[..]);
    // nvmem_access_locked(): -ERANGE past the end; up to it is fine.
    kt_assert_eq!(user.read(520, &mut u), Err(MtdError::OutOfRange));
    kt_assert_eq!(user.read(529, &mut []), Err(MtdError::OutOfRange));
    kt_assert_eq!(user.read(528, &mut []), Ok(()));
    kt_assert_eq!(MtdError::OutOfRange.errno(), 34);
    let mut arr = [0u8; 32];
    kt_assert_eq!(whole.read(0, &mut arr), Ok(()));
    kt_assert!(arr.iter().all(|&b| b == 0xff));
    // The sysfs file: clamped to the size, 0 bytes at or past it.
    kt_assert_eq!(fact.bin_read(12, &mut arr), Ok(4));
    kt_assert_eq!(&arr[..4], &[7, 8, 0x17, 0x18]);
    kt_assert_eq!(fact.bin_read(16, &mut arr), Ok(0));
    kt_assert_eq!(fact.bin_read(0, &mut []), Ok(0));
    let root = narf_filesystem::sysfs::Kobject::new_root("nvmem-smoke");
    let dir = narf_filesystem::sysfs::get_or_create_child(&root, fact.name());
    nvmem::populate(&dir, &fact);
    kt_assert_eq!(dir.attr_show("type").unwrap_or_default(), "OTP\n");
    kt_assert_eq!(dir.attr_mode("nvmem"), Some(0o400));
    kt_assert_eq!(dir.bin_attr_size("nvmem"), Some(16));
    kt_assert_eq!(dir.bin_attr_read("nvmem", 14, &mut arr), Some(2));
    kt_assert_eq!(&arr[..2], &[0x17, 0x18]);

    // Cells: whole bytes, and a bit field shifted down
    // (nvmem_shift_read_buffer_in_place()): bits 4..12 of 0x11 0x12
    // are 0x21, and the byte past nbits is cleared.
    let cell = NvmemCellInfo {
        offset: 4,
        bytes: 4,
        ..NvmemCellInfo::default()
    };
    kt_assert_eq!(fact.cell_read(&cell), Ok(vec![3, 4, 0x13, 0x14]));
    let bits = NvmemCellInfo {
        offset: 2,
        bytes: 0,
        bit_offset: 4,
        nbits: 8,
    };
    kt_assert_eq!(fact.cell_read(&bits), Ok(vec![0x21, 0x00]));
    let past = NvmemCellInfo {
        offset: 14,
        bytes: 4,
        ..NvmemCellInfo::default()
    };
    kt_assert_eq!(fact.cell_read(&past), Err(MtdError::OutOfRange));

    // mtd_device_unregister() takes all three away; a reader holding
    // one sees -ENODEV once the device is gone.
    kt_assert_eq!(partitions::device_unregister(&mtd), Ok(()));
    kt_assert!(nvmem::of_mtd(&mtd).is_empty());
    kt_assert!(nvmem::get(fact.name()).is_none());
    drop(devs);
    drop(mtd);
    kt_assert_eq!(fact.read(0, &mut f), Err(MtdError::NoDevice));

    // Without protection registers the info hooks answer -ENODATA:
    // no OTP providers, and registration still succeeds.
    let Ok(plain) = cfi::new_device("intel", intel_bank()) else {
        return TestResult::Fail("Intel device refused");
    };
    kt_assert!(partitions::device_parse_register(&plain, None, &data, &[]).is_ok());
    let provs = nvmem::of_mtd(&plain);
    kt_assert_eq!(provs.len(), 1);
    kt_assert_eq!(provs[0].source(), NvmemSource::Mtd);

    // Partitions are providers too; the master is not registered.
    let _ = partitions::device_unregister(&plain);
    let parts = [
        MtdPartition::new("a", 0, 64 * 1024),
        MtdPartition::new("b", 64 * 1024, 64 * 1024),
    ];
    let Ok(children) = partitions::device_parse_register(&plain, None, &data, &parts) else {
        return TestResult::Fail("partitioned registration failed");
    };
    kt_assert!(nvmem::of_mtd(&plain).is_empty());
    let Some(b) = nvmem::of_mtd(&children[1]).pop() else {
        return TestResult::Fail("partition provider missing");
    };
    kt_assert_eq!(b.size(), 64 * 1024);
    kt_assert_eq!(b.name(), format!("mtd{}", children[1].index()).as_str());
    kt_assert_eq!(partitions::device_unregister(&plain), Ok(()));
    kt_assert!(nvmem::of_mtd(&children[1]).is_empty());
    TestResult::Pass
}
kernel_test_in!("drivers/storage/mtd", smoke_mtd_nvmem_providers);
