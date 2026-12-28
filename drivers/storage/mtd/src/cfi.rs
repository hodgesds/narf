// SPDX-License-Identifier: GPL-2.0-only
// SPDX-FileCopyrightText: NARF contributors
// Copyright (C) 2000-2010 David Woodhouse <dwmw2@infradead.org> et al.
// Copyright (C) 2000 Red Hat, Inc.
// Linux sources for portions of this file:
// - drivers/mtd/chips/cfi_probe.c, drivers/mtd/chips/gen_probe.c,
//   drivers/mtd/chips/cfi_util.c (GPL-2.0)
//   Derived work from Linux: https://github.com/torvalds/linux/blob/v7.4-rc7/drivers/mtd/chips/cfi_probe.c
//   Derived work from Linux: https://github.com/torvalds/linux/blob/v7.4-rc7/drivers/mtd/chips/gen_probe.c
//   Derived work from Linux: https://github.com/torvalds/linux/blob/v7.4-rc7/drivers/mtd/chips/cfi_util.c
// - drivers/mtd/chips/cfi_cmdset_0001.c (GPL-2.0)
//   Derived work from Linux: https://github.com/torvalds/linux/blob/v7.4-rc7/drivers/mtd/chips/cfi_cmdset_0001.c
//   Original authors: David Woodhouse, Nicolas Pitre and contributors
// - drivers/mtd/chips/cfi_cmdset_0002.c (GPL-2.0)
//   Derived work from Linux: https://github.com/torvalds/linux/blob/v7.4-rc7/drivers/mtd/chips/cfi_cmdset_0002.c
//   Original authors: Jonas Holmberg, David Woodhouse and contributors
// - include/linux/mtd/cfi.h, include/linux/mtd/map.h
//   Derived work from Linux: https://github.com/torvalds/linux/blob/v7.4-rc7/include/linux/mtd/cfi.h
// Modified for NARF (Rust rewrite). 2026-12-15.
// Linux kernel credits: see LICENSES.md.

//! CFI (Common Flash Interface) NOR flash: probe and the Intel
//! (`0x0001`) and AMD (`0x0002`) command sets.
//!
//! A CFI part answers a query command with a table that describes
//! itself: device size, erase regions, timeouts and the command set
//! it speaks. Linux probes it in `gen_probe.c`/`cfi_probe.c` and
//! drives it with `cfi_cmdset_0001.c` (Intel/Sharp extended) or
//! `cfi_cmdset_0002.c` (AMD/Fujitsu standard). This module follows
//! those files:
//!
//! - **Bus geometry.** A bank of `bankwidth` bytes may hold
//!   `interleave` chips side by side, each `device_type` bytes wide
//!   (x8/x16/x32). The probe tries interleaves from one chip per byte
//!   down to `bankwidth / 4`, and device types from `bankwidth /
//!   interleave` up to x32, exactly as `genprobe_new_chip()` does.
//!   Every command is replicated into each chip's lane
//!   (`cfi_build_cmd()`), command addresses are scaled by the device
//!   type times the interleave (`cfi_build_cmd_addr()`, with the
//!   x16-in-x8 unlock tweak), and a status word is ready only when
//!   every chip says so.
//! - **Query.** `cfi_qry_mode_on()`'s five entry sequences, the
//!   `QRY` check across all lanes, and `cfi_chip_setup()`'s read of
//!   the identification table (one byte per `ofs_factor` step) and the
//!   JEDEC ID. Further chips are probed at every `1 << chipshift`
//!   step with `cfi_probe_chip()`'s alias detection.
//! - **Geometry.** Erase regions come from the query table, one set
//!   per chip, scaled by the interleave (`cfi_intelext_setup()` /
//!   `cfi_amdstd_setup()`); a top-boot AMD part's regions are swapped
//!   as Linux does from the primary extended query.
//! - **Intel 0001.** Word program (`0x40`), block erase
//!   (`0x20`/`0xD0`), block lock/unlock (`0x60` + `0x01`/`0xD0`) and
//!   the lock status from read-identifier mode, with
//!   `do_write_oneword()` / `do_erase_oneblock()`'s status-register
//!   checks and retries.
//! - **Intel protection registers (OTP).** The primary extended query
//!   (`read_pri_intelext()`) gives the protection fields; the factory
//!   and user groups of every field on every chip set are walked as
//!   `cfi_intelext_otp_walk()` does, read in read-identifier mode,
//!   programmed with `0xC0` and locked by clearing the group's bit in
//!   the field's lock word. A part without protection registers
//!   answers every OTP request with `ENODATA`, as in Linux.
//! - **AMD SecSi (OTP).** The Micron M29EW's 256-byte Secured Silicon
//!   region per chip set is factory locked or user lockable (query
//!   byte 3, bit 7), read and programmed between the `0x88` entry and
//!   `0x90`/`0x00` exit sequences, and locked through the lock
//!   register (`cfi_amdstd_otp_walk()`). The AMD parts of
//!   `fixup_use_secsi` read 8 SecSi bytes per chip set instead
//!   (`cfi_amdstd_secsi_read()`). Other AMD parts have the hooks but
//!   no OTP area, as in Linux.
//! - **AMD 0002.** The unlock cycles, word program (`0xA0`) and sector
//!   erase (`0x80` + `0x30`), polling with `chip_good()` (two equal
//!   reads that equal the expected value) and the `0xF0` reset and
//!   retries on timeout.
//!
//! Writes go one bus word at a time. A partial word is padded with
//! `0xFF` on Intel parts (`cfi_intelext_write_words()`), which leaves
//! the other bytes unchanged under NOR's AND semantics, and with the
//! word's current contents on AMD parts
//! (`cfi_amdstd_write_words()`), whose completion check compares the
//! whole word. Buffered
//! writes, suspend/resume of erases, XIP and the per-vendor fixup
//! tables other than `fixup_use_secsi` are not ported. A primary extended query
//! of an unknown version, which stops Linux's probe, only leaves the
//! part without OTP here.

use alloc::sync::Arc;
use alloc::vec::Vec;
use core::sync::atomic::{AtomicBool, Ordering};

use crate::{
    otp_op, EccReport, EraseRegion, MtdError, MtdGeometry, MtdInfo, MtdOps, MtdType, OtpInfo,
    OTP_INFO_SIZE,
};

// ── The map ─────────────────────────────────────────────────────────

/// How the flash is wired: `struct map_info` reduced to what the CFI
/// code uses. `read` and `write` move one bus word of
/// [`bankwidth`](CfiMap::bankwidth) bytes at an offset that is a
/// multiple of the bank width; the low byte of the returned value is
/// the byte at the lowest address (`map_word` on a little-endian,
/// `CONFIG_MTD_CFI_NOSWAP` kernel).
pub trait CfiMap: Send + Sync + core::fmt::Debug {
    /// Bus width in bytes: 1, 2, 4 or 8.
    fn bankwidth(&self) -> u32;
    /// Size of the mapped window in bytes.
    fn size(&self) -> u64;
    /// `map_read()`.
    fn read(&self, ofs: u64) -> u64;
    /// `map_write()`.
    fn write(&self, ofs: u64, val: u64);

    /// `map_copy_from()`: read array-mode data, one aligned bus word
    /// at a time.
    fn copy_from(&self, from: u64, buf: &mut [u8]) {
        let bw = self.bankwidth() as u64;
        let mut i = 0usize;
        while i < buf.len() {
            let addr = from + i as u64;
            let word_ofs = addr & !(bw - 1);
            let word = self.read(word_ofs).to_le_bytes();
            let start = (addr - word_ofs) as usize;
            let n = (bw as usize - start).min(buf.len() - i);
            buf[i..i + n].copy_from_slice(&word[start..start + n]);
            i += n;
        }
    }
}

/// A [`CfiMap`] over memory-mapped flash (`simple_map_init()`).
#[derive(Debug)]
pub struct MmioMap {
    va: u64,
    size: u64,
    bankwidth: u32,
}

impl MmioMap {
    /// A map of `size` bytes at kernel virtual address `va`.
    ///
    /// # Safety
    ///
    /// `[va, va + size)` must be a live device mapping of the flash
    /// window that stays mapped for the life of the map, and
    /// `bankwidth` must be 1, 2, 4 or 8.
    pub unsafe fn new(va: u64, size: u64, bankwidth: u32) -> Self {
        Self {
            va,
            size,
            bankwidth,
        }
    }
}

impl CfiMap for MmioMap {
    fn bankwidth(&self) -> u32 {
        self.bankwidth
    }

    fn size(&self) -> u64 {
        self.size
    }

    fn read(&self, ofs: u64) -> u64 {
        if ofs >= self.size {
            return 0;
        }
        let p = self.va + ofs;
        // SAFETY: `new()`'s contract makes `[va, va + size)` a live
        // device mapping, `ofs` is inside it and a multiple of the
        // bank width, so the access is aligned and in bounds.
        unsafe {
            match self.bankwidth {
                1 => core::ptr::read_volatile(p as *const u8) as u64,
                2 => core::ptr::read_volatile(p as *const u16) as u64,
                4 => core::ptr::read_volatile(p as *const u32) as u64,
                _ => core::ptr::read_volatile(p as *const u64),
            }
        }
    }

    fn write(&self, ofs: u64, val: u64) {
        if ofs >= self.size {
            return;
        }
        let p = self.va + ofs;
        // SAFETY: as in `read`.
        unsafe {
            match self.bankwidth {
                1 => core::ptr::write_volatile(p as *mut u8, val as u8),
                2 => core::ptr::write_volatile(p as *mut u16, val as u16),
                4 => core::ptr::write_volatile(p as *mut u32, val as u32),
                _ => core::ptr::write_volatile(p as *mut u64, val),
            }
        }
    }
}

// ── Bus geometry ────────────────────────────────────────────────────

/// `P_ID_INTEL_EXT`.
pub const P_ID_INTEL_EXT: u16 = 0x0001;
/// `P_ID_AMD_STD`.
pub const P_ID_AMD_STD: u16 = 0x0002;
/// `P_ID_INTEL_STD`: handled by the Intel command set in Linux.
pub const P_ID_INTEL_STD: u16 = 0x0003;
/// `P_ID_INTEL_PERFORMANCE`: handled by the Intel command set.
pub const P_ID_INTEL_PERFORMANCE: u16 = 0x0200;
/// `P_ID_SST_OLD`: old SST parts with `0x5555`/`0x2AAA` unlocks.
pub const P_ID_SST_OLD: u16 = 0x0701;
/// `CFI_MFR_AMD`.
pub const CFI_MFR_AMD: u16 = 0x0001;
/// `CFI_MFR_INTEL` (also the Micron M29EW's manufacturer ID).
pub const CFI_MFR_INTEL: u16 = 0x0089;
/// The AMD device IDs `cfi_fixup_table` gives `fixup_use_secsi`.
pub const AMD_SECSI_IDS: [u16; 6] = [0x0050, 0x0053, 0x0055, 0x0056, 0x005C, 0x005F];
/// Bytes of SecSi per chip set that `cfi_amdstd_secsi_read()` reads.
const AMD_SECSI_LEN: u64 = 8;
/// Size of the M29EW's Secured Silicon region.
const M29EW_OTP_LEN: u64 = 0x100;

/// Bank width, interleave and device type: everything
/// `cfi_build_cmd()` and friends need.
#[derive(Copy, Clone, Debug, PartialEq, Eq)]
pub struct BusGeometry {
    /// Bytes per bus word.
    pub bankwidth: u32,
    /// Chips side by side in one bus word.
    pub interleave: u32,
    /// Bytes per chip access (1 = x8, 2 = x16, 4 = x32).
    pub device_type: u32,
}

impl BusGeometry {
    fn word_mask(&self) -> u64 {
        if self.bankwidth >= 8 {
            u64::MAX
        } else {
            (1u64 << (self.bankwidth * 8)) - 1
        }
    }

    fn chip_mode(&self) -> u32 {
        self.bankwidth / self.interleave
    }

    /// `ofs_factor`: bytes between consecutive query-table entries.
    pub fn ofs_factor(&self) -> u64 {
        (self.interleave * self.device_type) as u64
    }

    /// `cfi_build_cmd()`: `cmd` for one chip, replicated into every
    /// chip's lane.
    pub fn cmd(&self, cmd: u64) -> u64 {
        let lane_bits = self.chip_mode() * 8;
        let lane_mask = if lane_bits >= 64 {
            u64::MAX
        } else {
            (1u64 << lane_bits) - 1
        };
        let one = cmd & lane_mask;
        let mut v = 0u64;
        for i in 0..self.interleave {
            v |= one << (i * lane_bits);
        }
        v & self.word_mask()
    }

    /// `cfi_build_cmd_addr()`.
    pub fn cmd_addr(&self, cmd_ofs: u32) -> u64 {
        let mut addr = cmd_ofs as u64 * self.device_type as u64 * self.interleave as u64;
        // A 16-bit device on an 8-bit lane (or 32 on 16): set the low
        // bit of the alternating unlock pattern.
        if self.device_type * self.interleave > self.bankwidth && cmd_ofs & 0xff == 0xaa {
            addr |= ((self.device_type >> 1) * self.interleave) as u64;
        }
        addr
    }

    /// `cfi_merge_status()`: every chip's status ORed into one chip's
    /// value.
    pub fn merge_status(&self, val: u64) -> u64 {
        let lane_bits = self.chip_mode() * 8;
        let lane_mask = if lane_bits >= 64 {
            u64::MAX
        } else {
            (1u64 << lane_bits) - 1
        };
        let mut res = 0u64;
        for i in 0..self.interleave {
            res |= (val >> (i * lane_bits)) & lane_mask;
        }
        res
    }
}

/// `cfi_interleave_supported()`.
fn interleave_supported(n: u32) -> bool {
    matches!(n, 1 | 2 | 4 | 8)
}

fn send_cmd(map: &dyn CfiMap, g: &BusGeometry, cmd: u64, cmd_ofs: u32, base: u64) {
    map.write(base + g.cmd_addr(cmd_ofs), g.cmd(cmd));
}

/// `cfi_read_query()`: one representative chip's byte.
fn read_query(map: &dyn CfiMap, addr: u64) -> u8 {
    map.read(addr) as u8
}

/// `cfi_read_query16()`.
fn read_query16(map: &dyn CfiMap, addr: u64) -> u16 {
    let v = map.read(addr);
    if map.bankwidth() == 1 {
        (v & 0xff) as u16
    } else {
        v as u16
    }
}

/// `cfi_qry_present()`: `Q`, `R`, `Y` in every lane.
fn qry_present(map: &dyn CfiMap, g: &BusGeometry, base: u64) -> bool {
    let osf = g.ofs_factor();
    let mask = g.word_mask();
    [b'Q', b'R', b'Y']
        .iter()
        .enumerate()
        .all(|(i, &c)| map.read(base + osf * (0x10 + i as u64)) & mask == g.cmd(c as u64))
}

/// `cfi_qry_mode_on()`: try the query entry sequences Linux knows.
fn qry_mode_on(map: &dyn CfiMap, g: &BusGeometry, base: u64) -> bool {
    const SEQUENCES: &[&[(u64, u32)]] = &[
        &[(0xF0, 0), (0x98, 0x55)],
        // Some revisions of some old Intel chips.
        &[(0xF0, 0), (0xFF, 0), (0x98, 0x55)],
        // ST M29DW.
        &[(0xF0, 0), (0x98, 0x555)],
        // Some old SST chips, e.g. 39VF160x/39VF320x.
        &[(0xF0, 0), (0xAA, 0x5555), (0x55, 0x2AAA), (0x98, 0x5555)],
        // SST 39VF640xB.
        &[(0xF0, 0), (0xAA, 0x555), (0x55, 0x2AA), (0x98, 0x555)],
    ];
    for seq in SEQUENCES {
        for &(cmd, ofs) in *seq {
            send_cmd(map, g, cmd, ofs, base);
        }
        if qry_present(map, g, base) {
            return true;
        }
    }
    false
}

/// `cfi_qry_mode_off()`: back to read-array mode.
fn qry_mode_off(map: &dyn CfiMap, g: &BusGeometry, base: u64) {
    send_cmd(map, g, 0xF0, 0, base);
    send_cmd(map, g, 0xFF, 0, base);
}

// ── The query table ─────────────────────────────────────────────────

/// `struct cfi_ident`: the CFI identification table, read from query
/// offsets `0x10` onwards.
#[derive(Clone, Debug, Default, PartialEq, Eq)]
pub struct CfiIdent {
    /// Primary vendor command set (`P_ID`).
    pub p_id: u16,
    /// Primary extended query table address (`P_ADR`).
    pub p_adr: u16,
    /// Alternate command set (`A_ID`).
    pub a_id: u16,
    /// Alternate extended query table address (`A_ADR`).
    pub a_adr: u16,
    /// Typical word-program time, `2^n` µs.
    pub word_write_timeout_typ: u8,
    /// Typical buffer-program time, `2^n` µs.
    pub buf_write_timeout_typ: u8,
    /// Typical block-erase time, `2^n` ms.
    pub block_erase_timeout_typ: u8,
    /// Typical chip-erase time, `2^n` ms.
    pub chip_erase_timeout_typ: u8,
    /// Maximum word-program time, `2^n` times typical.
    pub word_write_timeout_max: u8,
    /// Maximum buffer-program time, `2^n` times typical.
    pub buf_write_timeout_max: u8,
    /// Maximum block-erase time, `2^n` times typical.
    pub block_erase_timeout_max: u8,
    /// Maximum chip-erase time, `2^n` times typical.
    pub chip_erase_timeout_max: u8,
    /// One chip's size, `2^n` bytes.
    pub dev_size: u8,
    /// Device interface code (x8, x16, x8/x16, ...).
    pub interface_desc: u16,
    /// Write buffer of one chip, `2^n` bytes.
    pub max_buf_write_size: u16,
    /// `EraseRegionInfo`: bits 0-15 hold blocks - 1, bits 16-31 the
    /// block size / 256.
    pub erase_region_info: Vec<u32>,
}

/// Size of `struct cfi_ident` without the erase-region array.
const CFI_IDENT_LEN: usize = 0x1d;

impl CfiIdent {
    /// Decode the table from its bytes (`bytes[0]` is query offset
    /// `0x10`). `None` when the bytes do not start with `QRY` or are
    /// too short for the regions they announce.
    pub fn parse(bytes: &[u8]) -> Option<Self> {
        if bytes.len() < CFI_IDENT_LEN || &bytes[0..3] != b"QRY" {
            return None;
        }
        let u16_at = |i: usize| u16::from_le_bytes([bytes[i], bytes[i + 1]]);
        let n = bytes[0x1c] as usize;
        if bytes.len() < CFI_IDENT_LEN + 4 * n {
            return None;
        }
        let erase_region_info = (0..n)
            .map(|i| {
                let o = CFI_IDENT_LEN + 4 * i;
                u32::from_le_bytes([bytes[o], bytes[o + 1], bytes[o + 2], bytes[o + 3]])
            })
            .collect();
        Some(Self {
            p_id: u16_at(0x03),
            p_adr: u16_at(0x05),
            a_id: u16_at(0x07),
            a_adr: u16_at(0x09),
            word_write_timeout_typ: bytes[0x0f],
            buf_write_timeout_typ: bytes[0x10],
            block_erase_timeout_typ: bytes[0x11],
            chip_erase_timeout_typ: bytes[0x12],
            word_write_timeout_max: bytes[0x13],
            buf_write_timeout_max: bytes[0x14],
            block_erase_timeout_max: bytes[0x15],
            chip_erase_timeout_max: bytes[0x16],
            dev_size: bytes[0x17],
            interface_desc: u16_at(0x18),
            max_buf_write_size: u16_at(0x1a),
            erase_region_info,
        })
    }
}

/// What the probe found (`struct cfi_private` after `cfi_probe()`).
#[derive(Clone, Debug, PartialEq, Eq)]
pub struct CfiProbe {
    /// Bus geometry the chips answered on.
    pub bus: BusGeometry,
    /// The identification table.
    pub ident: CfiIdent,
    /// JEDEC manufacturer ID.
    pub mfr: u16,
    /// JEDEC device ID.
    pub id: u16,
    /// Chip sets found along the map.
    pub numchips: u32,
    /// `log2` of one chip set's size in the map.
    pub chipshift: u32,
}

/// `cfi_chip_setup()`: read the identification table and the JEDEC
/// ID of the chip set at offset 0, which is in query mode.
fn chip_setup(map: &dyn CfiMap, g: &BusGeometry) -> Option<(CfiIdent, u16, u16)> {
    let osf = g.ofs_factor();
    let n = read_query(map, (0x10 + 28) * osf) as usize;
    if n == 0 {
        return None;
    }
    let len = CFI_IDENT_LEN + 4 * n;
    let mut bytes = alloc::vec![0u8; len];
    for (i, b) in bytes.iter_mut().enumerate() {
        *b = read_query(map, (0x10 + i as u64) * osf);
    }
    let ident = CfiIdent::parse(&bytes)?;
    let (unlock1, unlock2) = if ident.p_id == P_ID_SST_OLD {
        (0x5555, 0x2AAA)
    } else {
        (0x555, 0x2AA)
    };
    // Read mode first, then autoselect: some parts nest modes and
    // some do not. On Intel parts the unlock writes are no-ops.
    send_cmd(map, g, 0xF0, 0, 0);
    send_cmd(map, g, 0xAA, unlock1, 0);
    send_cmd(map, g, 0x55, unlock2, 0);
    send_cmd(map, g, 0x90, unlock1, 0);
    let mfr = read_query16(map, 0);
    let mut id = read_query16(map, osf);
    if mfr == CFI_MFR_AMD && id & 0xff == 0x7e {
        id = ((read_query(map, 0xe * osf) as u16) << 8) | read_query(map, 0xf * osf) as u16;
    }
    qry_mode_off(map, g, 0);
    Some((ident, mfr, id))
}

/// `cfi_probe_chip()` for a chip set after the first: is there a new
/// chip set at `base`, rather than an alias of one already found?
fn probe_more(map: &dyn CfiMap, g: &BusGeometry, base: u64, chipshift: u32, found: u32) -> bool {
    if base + 0xff >= map.size() {
        return false;
    }
    if !qry_mode_on(map, g, base) {
        qry_mode_off(map, g, base);
        return false;
    }
    for i in 0..found {
        let start = (i as u64) << chipshift;
        // That chip set should be in read mode; if it shows QRY too it
        // may be the same chips seen through an address alias.
        if qry_present(map, g, start) {
            qry_mode_off(map, g, start);
            if !qry_present(map, g, start) {
                return false; // alias: the marker went away
            }
            // "QRY" is data there. Put the new one in read mode; if
            // its marker goes too, the two are the same chips.
            qry_mode_off(map, g, base);
            if qry_present(map, g, base) {
                return false;
            }
        }
    }
    qry_mode_off(map, g, base);
    true
}

/// `genprobe_ident_chips()` with `cfi_probe_chip()`: find the bus
/// geometry, read the query table, and count the chip sets along the
/// map. Leaves every chip in read-array mode.
pub fn probe(map: &dyn CfiMap) -> Option<CfiProbe> {
    let bw = map.bankwidth();
    if !matches!(bw, 1 | 2 | 4 | 8) || map.size() <= 0xff {
        return None;
    }
    let min_chips = (bw / 4).max(1);
    let mut nr_chips = bw;
    while nr_chips >= min_chips {
        if interleave_supported(nr_chips) {
            let mut device_type = bw / nr_chips;
            while device_type <= 4 {
                let bus = BusGeometry {
                    bankwidth: bw,
                    interleave: nr_chips,
                    device_type,
                };
                if qry_mode_on(map, &bus, 0) {
                    if let Some((ident, mfr, id)) = chip_setup(map, &bus) {
                        return Some(finish_probe(map, bus, ident, mfr, id));
                    }
                }
                qry_mode_off(map, &bus, 0);
                device_type <<= 1;
            }
        }
        nr_chips >>= 1;
    }
    None
}

fn finish_probe(
    map: &dyn CfiMap,
    bus: BusGeometry,
    ident: CfiIdent,
    mfr: u16,
    id: u16,
) -> CfiProbe {
    let chipshift = ident.dev_size as u32 + bus.interleave.trailing_zeros();
    let max_chips = if chipshift >= 64 {
        1
    } else {
        (map.size() >> chipshift).max(1)
    };
    let mut numchips = 1u32;
    for i in 1..max_chips.min(64) as u32 {
        let base = (i as u64) << chipshift;
        if probe_more(map, &bus, base, chipshift, numchips) {
            numchips += 1;
        }
    }
    CfiProbe {
        bus,
        ident,
        mfr,
        id,
        numchips,
        chipshift,
    }
}

// ── Erase layout ────────────────────────────────────────────────────

/// `cfi_amdstd_setup()`'s boot-block handling: read the primary
/// extended query's `TopBottom` byte and, for a top-boot part, reverse
/// the erase regions. CFI 1.0 tables are not trusted; the JEDEC ID's
/// bit 7 says top boot then (`fixup_amd_bootblock()`).
fn amd_top_boot(map: &dyn CfiMap, bus: &BusGeometry, ident: &CfiIdent, id: u16) -> bool {
    if ident.p_adr == 0 || ident.erase_region_info.len() < 2 {
        return false;
    }
    let osf = bus.ofs_factor();
    if !qry_mode_on(map, bus, 0) {
        qry_mode_off(map, bus, 0);
        return false;
    }
    let mut pri = [0u8; 16];
    for (i, b) in pri.iter_mut().enumerate() {
        *b = read_query(map, (ident.p_adr as u64 + i as u64) * osf);
    }
    qry_mode_off(map, bus, 0);
    if &pri[0..3] != b"PRI" {
        return false;
    }
    let version = ((pri[3] as u16) << 8) | pri[4] as u16;
    let mut bootloc = pri[0xf];
    if version < 0x3131 {
        bootloc = if id & 0x80 != 0 { 3 } else { 2 };
    }
    if !(2..=5).contains(&bootloc) {
        bootloc = 2;
    }
    bootloc == 3
}

/// The erase regions of `numchips` chip sets, scaled by the
/// interleave (`cfi_intelext_setup()` / `cfi_amdstd_setup()`), and the
/// largest erase size. `None` when the regions do not add up to the
/// chip size ("Sum of regions != total size").
pub fn erase_layout(p: &CfiProbe, info: &[u32]) -> Option<(Vec<EraseRegion>, u32)> {
    let devsize = (1u64 << p.ident.dev_size) * p.bus.interleave as u64;
    let mut regions = Vec::new();
    let mut max = 0u32;
    for chip in 0..p.numchips as u64 {
        let mut offset = 0u64;
        for &r in info {
            let ersize = ((r >> 8) & !0xff).checked_mul(p.bus.interleave)?;
            let ernum = (r & 0xffff) + 1;
            regions.push(EraseRegion {
                offset: chip * devsize + offset,
                erasesize: ersize,
                numblocks: ernum,
            });
            offset += ersize as u64 * ernum as u64;
            max = max.max(ersize);
        }
        if offset != devsize {
            return None;
        }
    }
    Some((regions, max))
}

// ── Intel primary extended query ────────────────────────────────────

/// One protection field: `struct cfi_intelext_otpinfo`, or the first
/// field built from `struct cfi_pri_intelext`'s fixed part (one
/// factory and one user group).
#[derive(Copy, Clone, Debug, PartialEq, Eq)]
pub struct IntelOtpField {
    /// Word address of the field's lock word; its data follows.
    pub prot_reg_addr: u32,
    /// Factory groups.
    pub fact_groups: u16,
    /// One factory group of one chip, `2^n` bytes.
    pub fact_prot_reg_size: u8,
    /// User groups.
    pub user_groups: u16,
    /// One user group of one chip, `2^n` bytes.
    pub user_prot_reg_size: u8,
}

/// What the OTP code uses of `struct cfi_pri_intelext`.
#[derive(Clone, Debug, PartialEq, Eq)]
pub struct IntelExt {
    /// `MajorVersion` (ASCII).
    pub major: u8,
    /// `MinorVersion` (ASCII).
    pub minor: u8,
    /// `FeatureSupport`; bit 6 is "protection bits supported".
    pub feature_support: u32,
    /// The protection fields, `NumProtectionFields` of them.
    pub fields: Vec<IntelOtpField>,
}

/// Size of `struct cfi_pri_intelext` without `extra`.
const INTELEXT_LEN: usize = 19;
/// Size of `struct cfi_intelext_otpinfo`.
const INTELEXT_OTPINFO_LEN: usize = 10;

impl IntelExt {
    /// Decode the table from its bytes (`bytes[0]` is at `P_ADR`).
    /// `None` without the `PRI` marker, for a version Linux does not
    /// know (`1.0` to `1.5`), or when the bytes are too short for the
    /// protection fields they announce.
    pub fn parse(bytes: &[u8]) -> Option<Self> {
        if bytes.len() < INTELEXT_LEN || &bytes[0..3] != b"PRI" {
            return None;
        }
        let (major, minor) = (bytes[3], bytes[4]);
        if major != b'1' || !(b'0'..=b'5').contains(&minor) {
            return None;
        }
        let feature_support = u32::from_le_bytes([bytes[5], bytes[6], bytes[7], bytes[8]]);
        let n = bytes[14] as usize;
        let mut fields = Vec::new();
        if n != 0 {
            fields.push(IntelOtpField {
                prot_reg_addr: u16::from_le_bytes([bytes[15], bytes[16]]) as u32,
                fact_groups: 1,
                fact_prot_reg_size: bytes[17],
                user_groups: 1,
                user_prot_reg_size: bytes[18],
            });
            if bytes.len() < INTELEXT_LEN + (n - 1) * INTELEXT_OTPINFO_LEN {
                return None;
            }
            for i in 0..n - 1 {
                let o = INTELEXT_LEN + i * INTELEXT_OTPINFO_LEN;
                let b = &bytes[o..o + INTELEXT_OTPINFO_LEN];
                fields.push(IntelOtpField {
                    prot_reg_addr: u32::from_le_bytes([b[0], b[1], b[2], b[3]]),
                    fact_groups: u16::from_le_bytes([b[4], b[5]]),
                    fact_prot_reg_size: b[6],
                    user_groups: u16::from_le_bytes([b[7], b[8]]),
                    user_prot_reg_size: b[9],
                });
            }
        }
        Some(Self {
            major,
            minor,
            feature_support,
            fields,
        })
    }

    /// `FeatureSupport & 64` and at least one field: the check at the
    /// top of `cfi_intelext_otp_walk()`.
    pub fn has_otp(&self) -> bool {
        self.feature_support & 64 != 0 && !self.fields.is_empty()
    }
}

/// `read_pri_intelext()`: the primary extended query of chip set 0,
/// enough of it for the protection fields.
fn read_pri_intelext(map: &dyn CfiMap, bus: &BusGeometry, ident: &CfiIdent) -> Option<IntelExt> {
    if ident.p_adr == 0 {
        return None;
    }
    let osf = bus.ofs_factor();
    if !qry_mode_on(map, bus, 0) {
        qry_mode_off(map, bus, 0);
        return None;
    }
    let read = |n: usize| -> Vec<u8> {
        (0..n)
            .map(|i| read_query(map, (ident.p_adr as u64 + i as u64) * osf))
            .collect()
    };
    let mut bytes = read(INTELEXT_LEN);
    if bytes[14] > 1 && &bytes[0..3] == b"PRI" {
        bytes = read(INTELEXT_LEN + (bytes[14] as usize - 1) * INTELEXT_OTPINFO_LEN);
    }
    qry_mode_off(map, bus, 0);
    IntelExt::parse(&bytes)
}

/// One protection register group of one chip set, as
/// `cfi_intelext_otp_walk()` visits it. Offsets are bytes from the
/// chip set's start, scaled by the interleave and device type.
#[derive(Copy, Clone, Debug, PartialEq, Eq)]
struct OtpGroup {
    chip: u64,
    prot: u64,
    data: u64,
    size: u64,
    groupno: u32,
}

// ── The command sets ────────────────────────────────────────────────

/// Which command set drives the chips.
#[derive(Copy, Clone, Debug, PartialEq, Eq)]
pub enum CmdSet {
    /// Intel/Sharp extended (`cfi_cmdset_0001`).
    Intel,
    /// AMD/Fujitsu standard (`cfi_cmdset_0002`).
    Amd,
}

impl CmdSet {
    /// `cfi_cmdset_xxxx` selection by primary vendor ID.
    pub fn from_p_id(p_id: u16) -> Option<Self> {
        match p_id {
            P_ID_INTEL_EXT | P_ID_INTEL_STD | P_ID_INTEL_PERFORMANCE => Some(CmdSet::Intel),
            P_ID_AMD_STD | P_ID_SST_OLD => Some(CmdSet::Amd),
            _ => None,
        }
    }
}

/// Bounded waits, in microseconds, from the query table's maximums
/// (Linux waits up to eight times the maximum).
#[derive(Copy, Clone, Debug)]
struct Timeouts {
    word_us: u64,
    erase_us: u64,
    lock_us: u64,
}

impl Timeouts {
    fn from_ident(i: &CfiIdent) -> Self {
        let max_of = |typ: u8, max: u8, unit_us: u64, default_us: u64| {
            if typ == 0 {
                default_us
            } else {
                let shift = (typ as u32 + max as u32).min(30);
                unit_us << shift
            }
        };
        Self {
            word_us: (max_of(
                i.word_write_timeout_typ,
                i.word_write_timeout_max,
                1,
                50_000,
            ) * 8)
                .max(1_000),
            erase_us: (max_of(
                i.block_erase_timeout_typ,
                i.block_erase_timeout_max,
                1_000,
                2_000_000,
            ) * 8)
                .max(100_000),
            lock_us: 1_000_000,
        }
    }
}

/// Spin until `done` or `us` microseconds pass; one last look after
/// the deadline, so a slow tick never turns success into a timeout.
fn wait_until(us: u64, mut done: impl FnMut() -> bool) -> bool {
    let deadline = narf_time::Deadline::after_us(us);
    loop {
        if done() {
            return true;
        }
        if deadline.expired() {
            return done();
        }
        core::hint::spin_loop();
    }
}

/// The chip mutex (`chip->mutex` across all chips): a spinning lock
/// that leaves interrupts enabled, since an erase can take seconds.
#[derive(Debug, Default)]
struct ChipLock(AtomicBool);

struct ChipGuard<'a>(&'a AtomicBool);

impl ChipLock {
    fn lock(&self) -> ChipGuard<'_> {
        while self
            .0
            .compare_exchange_weak(false, true, Ordering::Acquire, Ordering::Relaxed)
            .is_err()
        {
            core::hint::spin_loop();
        }
        ChipGuard(&self.0)
    }
}

impl Drop for ChipGuard<'_> {
    fn drop(&mut self) {
        self.0.store(false, Ordering::Release);
    }
}

/// A probed CFI flash: the [`MtdOps`] of `cfi_intelext_*` or
/// `cfi_amdstd_*`.
#[derive(Debug)]
pub struct CfiFlash {
    map: Arc<dyn CfiMap>,
    probe: CfiProbe,
    cmdset: CmdSet,
    regions: Vec<EraseRegion>,
    size: u64,
    unlock1: u32,
    unlock2: u32,
    timeouts: Timeouts,
    lock: ChipLock,
    /// The Intel primary extended query, when the part has one.
    intel_ext: Option<IntelExt>,
}

/// `MAX_RETRIES` of `cfi_cmdset_0002.c`.
const AMD_MAX_RETRIES: u32 = 3;
/// `retries` of `do_erase_oneblock()` in `cfi_cmdset_0001.c`.
const INTEL_ERASE_RETRIES: u32 = 3;

impl CfiFlash {
    /// What the probe found.
    pub fn probe_info(&self) -> &CfiProbe {
        &self.probe
    }

    /// The command set in use.
    pub fn cmdset(&self) -> CmdSet {
        self.cmdset
    }

    fn bus(&self) -> &BusGeometry {
        &self.probe.bus
    }

    fn chip_base(&self, ofs: u64) -> u64 {
        if self.probe.chipshift >= 64 {
            0
        } else {
            (ofs >> self.probe.chipshift) << self.probe.chipshift
        }
    }

    fn bw(&self) -> u64 {
        self.bus().bankwidth as u64
    }

    fn ff(&self) -> u64 {
        self.bus().word_mask()
    }

    /// The erase blocks of `[ofs, ofs + len)`; `Invalid` unless both
    /// ends fall on block boundaries (`cfi_varsize_frob()`).
    fn blocks(&self, ofs: u64, len: u64) -> Result<Vec<u64>, MtdError> {
        let end = ofs.checked_add(len).ok_or(MtdError::Invalid)?;
        if end > self.size {
            return Err(MtdError::Invalid);
        }
        let mut out = Vec::new();
        let mut at = ofs;
        let mut started = false;
        for r in &self.regions {
            let es = r.erasesize as u64;
            let mut b = r.offset;
            while b < r.end() && b < end {
                if b == ofs {
                    started = true;
                }
                if started && b >= ofs {
                    if b != at {
                        return Err(MtdError::Invalid);
                    }
                    out.push(b);
                    at = b + es;
                }
                b += es;
            }
        }
        if !started || at != end {
            return Err(MtdError::Invalid);
        }
        Ok(out)
    }

    /// Read-array mode at `adr`'s chip set.
    fn read_mode(&self, adr: u64) {
        let g = self.bus();
        match self.cmdset {
            CmdSet::Intel => self.map.write(adr, g.cmd(0xFF)),
            CmdSet::Amd => self.map.write(self.chip_base(adr), g.cmd(0xF0)),
        }
    }

    // ── Intel 0001 ──────────────────────────────────────────────────

    /// Wait for SR.7 in every chip, then return the status word.
    fn intel_wait(&self, adr: u64, us: u64) -> Result<u64, MtdError> {
        let g = *self.bus();
        let ready = g.cmd(0x80);
        let mut status = 0;
        if !wait_until(us, || {
            status = self.map.read(adr);
            status & ready == ready
        }) {
            // Linux: "waiting for chip to be ready timed out" → -ETIME;
            // put the chips back into a known state.
            self.map.write(adr, g.cmd(0x70));
            self.map.write(adr, g.cmd(0xFF));
            return Err(MtdError::Io);
        }
        Ok(status)
    }

    /// `do_write_oneword()`: `0x40` for the array (`FL_WRITING`),
    /// `0xC0` for a protection register (`FL_OTP_WRITE`).
    fn intel_write_word(&self, adr: u64, datum: u64, cmd: u64) -> Result<(), MtdError> {
        let g = *self.bus();
        self.map.write(adr, g.cmd(cmd));
        self.map.write(adr, datum);
        let status = self.intel_wait(adr, self.timeouts.word_us)?;
        let errs = g.cmd(0x1a);
        let r = if status & errs != 0 {
            let chipstatus = g.merge_status(status);
            self.map.write(adr, g.cmd(0x50));
            self.map.write(adr, g.cmd(0x70));
            if chipstatus & 0x02 != 0 {
                Err(MtdError::ReadOnly) // block locked
            } else if chipstatus & 0x08 != 0 {
                Err(MtdError::Io) // bad VPP
            } else {
                Err(MtdError::Invalid) // word write error
            }
        } else {
            Ok(())
        };
        self.map.write(adr, g.cmd(0xFF));
        r
    }

    fn intel_erase_block(&self, adr: u64) -> Result<(), MtdError> {
        let g = *self.bus();
        let mut retries = INTEL_ERASE_RETRIES;
        loop {
            self.map.write(adr, g.cmd(0x50));
            self.map.write(adr, g.cmd(0x20));
            self.map.write(adr, g.cmd(0xD0));
            let status = self.intel_wait(adr, self.timeouts.erase_us)?;
            if status & g.cmd(0x3a) == 0 {
                self.map.write(adr, g.cmd(0xFF));
                return Ok(());
            }
            let chipstatus = g.merge_status(status);
            self.map.write(adr, g.cmd(0x50));
            self.map.write(adr, g.cmd(0x70));
            let r = if chipstatus & 0x30 == 0x30 {
                Err(MtdError::Invalid) // bad command sequence
            } else if chipstatus & 0x02 != 0 {
                Err(MtdError::ReadOnly) // block locked
            } else if chipstatus & 0x08 != 0 {
                Err(MtdError::Io) // bad VPP
            } else if chipstatus & 0x20 != 0 && retries > 0 {
                retries -= 1;
                continue; // block erase error: try again
            } else {
                Err(MtdError::EraseFailed { fail_addr: adr })
            };
            self.map.write(adr, g.cmd(0xFF));
            return r;
        }
    }

    fn intel_xxlock(&self, adr: u64, lock: bool) -> Result<(), MtdError> {
        let g = *self.bus();
        self.map.write(adr, g.cmd(0x60));
        self.map.write(adr, g.cmd(if lock { 0x01 } else { 0xD0 }));
        let r = self.intel_wait(adr, self.timeouts.lock_us).map(|_| ());
        self.map.write(adr, g.cmd(0xFF));
        r
    }

    fn intel_lock_status(&self, adr: u64) -> u8 {
        let g = *self.bus();
        self.map.write(adr, g.cmd(0x90));
        let status = read_query(&*self.map, adr + 2 * g.ofs_factor());
        self.map.write(adr, g.cmd(0xFF));
        status
    }

    // ── Intel protection registers: cfi_intelext_otp_walk() ─────────

    /// The intel extended query, if it describes protection registers
    /// (`ENODATA` otherwise).
    fn intel_otp_ext(&self) -> Result<&IntelExt, MtdError> {
        self.intel_ext
            .as_ref()
            .filter(|e| e.has_otp())
            .ok_or(MtdError::NoData)
    }

    /// Every factory or user group, chip set by chip set and field by
    /// field. Linux starts at the last chip of a partitioned top-boot
    /// part (28F256L18T); without partitions here every chip set is
    /// one chip and that start is chip 0.
    fn intel_otp_groups(&self, user: bool) -> Result<Vec<OtpGroup>, MtdError> {
        let ext = self.intel_otp_ext()?;
        let g = self.bus();
        let scale = g.ofs_factor();
        let il = g.interleave as u64;
        let size_of = |shift: u8| 1u64.checked_shl(shift as u32).filter(|&s| s <= 1 << 31);
        let mut out = Vec::new();
        for chip in 0..self.probe.numchips as u64 {
            let start = if self.probe.chipshift >= 64 {
                0
            } else {
                chip << self.probe.chipshift
            };
            for f in &ext.fields {
                let prot = f.prot_reg_addr as u64 * scale;
                let mut data = (f.prot_reg_addr as u64 + 1) * scale;
                let fact_size = size_of(f.fact_prot_reg_size).ok_or(MtdError::Invalid)? * il;
                let user_size = size_of(f.user_prot_reg_size).ok_or(MtdError::Invalid)? * il;
                let (groups, size, mut groupno) = if user {
                    // Skip over the factory groups.
                    data += f.fact_groups as u64 * fact_size;
                    (f.user_groups, user_size, f.fact_groups as u32)
                } else {
                    (f.fact_groups, fact_size, 0)
                };
                for _ in 0..groups {
                    out.push(OtpGroup {
                        chip: start,
                        prot,
                        data,
                        size,
                        groupno,
                    });
                    data += size;
                    groupno += 1;
                }
            }
        }
        Ok(out)
    }

    /// `do_otp_read()`: read in read-identifier mode, then back to
    /// array mode.
    fn intel_otp_read(&self, chip: u64, ofs: u64, buf: &mut [u8]) {
        let g = *self.bus();
        self.map.write(chip, g.cmd(0x90));
        self.map.copy_from(chip + ofs, buf);
        self.map.write(chip, g.cmd(0xFF));
    }

    /// `do_otp_write()`: `0xC0` one bus word at a time, padded with
    /// `0xff`.
    fn intel_otp_write(&self, chip: u64, ofs: u64, buf: &[u8]) -> Result<(), MtdError> {
        let bw = self.bw();
        let mut done = 0usize;
        while done < buf.len() {
            let addr = ofs + done as u64;
            let bus_ofs = addr & !(bw - 1);
            let gap = (addr - bus_ofs) as usize;
            let n = (bw as usize - gap).min(buf.len() - done);
            let mut bytes = self.ff().to_le_bytes();
            bytes[gap..gap + n].copy_from_slice(&buf[done..done + n]);
            let datum = u64::from_le_bytes(bytes) & self.ff();
            self.intel_write_word(chip + bus_ofs, datum, 0xC0)?;
            done += n;
        }
        Ok(())
    }

    /// `do_otp_lock()`: only a whole group, by clearing its bit in
    /// the field's lock word.
    fn intel_otp_lock(&self, grp: &OtpGroup, size: u64) -> Result<(), MtdError> {
        if size != grp.size {
            return Err(MtdError::CrossDevice);
        }
        let bit = 1u64.checked_shl(grp.groupno).unwrap_or(0);
        let datum = self.ff() & !self.bus().cmd(bit);
        self.intel_write_word(grp.chip + grp.prot, datum, 0xC0)
    }

    /// The `NULL` action: one [`OtpInfo`] per group while `len`
    /// bytes of them fit (`ENOSPC` once they do not).
    fn intel_otp_info(&self, len: usize, user: bool) -> Result<Vec<OtpInfo>, MtdError> {
        let groups = self.intel_otp_groups(user)?;
        let _g = self.lock.lock();
        let mut len = len;
        let mut from = 0u64;
        let mut out = Vec::new();
        for grp in groups {
            // `len -= sizeof(struct otp_info); if (len <= 0)`.
            if len <= OTP_INFO_SIZE {
                return Err(MtdError::NoSpace);
            }
            len -= OTP_INFO_SIZE;
            let mut lockword = [0u8; 8];
            self.intel_otp_read(grp.chip, grp.prot, &mut lockword[..self.bw() as usize]);
            let lockword = u64::from_le_bytes(lockword);
            let bit = 1u64.checked_shl(grp.groupno).unwrap_or(0);
            out.push(OtpInfo {
                start: from as u32,
                length: grp.size as u32,
                locked: u32::from(lockword & self.bus().cmd(bit) == 0),
            });
            from += grp.size;
        }
        Ok(out)
    }

    /// The data actions: `f(group, offset in the chip set, offset in
    /// the caller's range, size)` for each group `[from, from + len)`
    /// touches. Returns the bytes covered.
    fn intel_otp_walk(
        &self,
        from: u64,
        len: usize,
        user: bool,
        mut f: impl FnMut(&OtpGroup, u64, usize, usize) -> Result<(), MtdError>,
    ) -> Result<usize, MtdError> {
        let groups = self.intel_otp_groups(user)?;
        let _g = self.lock.lock();
        let mut from = from;
        let mut done = 0usize;
        for grp in &groups {
            if done == len {
                break;
            }
            if from >= grp.size {
                from -= grp.size;
                continue;
            }
            let size = ((grp.size - from) as usize).min(len - done);
            f(grp, grp.data + from, done, size)?;
            done += size;
            from = 0;
        }
        Ok(done)
    }

    // ── AMD 0002 ────────────────────────────────────────────────────

    fn amd_unlock(&self, base: u64) {
        let g = self.bus();
        send_cmd(&*self.map, g, 0xAA, self.unlock1, base);
        send_cmd(&*self.map, g, 0x55, self.unlock2, base);
    }

    /// `chip_good()`: two equal reads that equal `expected`.
    fn amd_good(&self, adr: u64, expected: u64) -> bool {
        let mask = self.ff();
        let old = self.map.read(adr) & mask;
        let cur = self.map.read(adr) & mask;
        old == cur && cur == expected & mask
    }

    fn amd_write_word(&self, adr: u64, datum: u64) -> Result<(), MtdError> {
        let base = self.chip_base(adr);
        // "NOP": nothing to program.
        if self.map.read(adr) & self.ff() == datum & self.ff() {
            return Ok(());
        }
        for _ in 0..=AMD_MAX_RETRIES {
            self.amd_unlock(base);
            send_cmd(&*self.map, self.bus(), 0xA0, self.unlock1, base);
            self.map.write(adr, datum);
            if wait_until(self.timeouts.word_us, || self.amd_good(adr, datum)) {
                return Ok(());
            }
            // Timed out or failed: reset the chip and try again.
            self.map.write(base, self.bus().cmd(0xF0));
        }
        Err(MtdError::Io)
    }

    /// Both OTP reads: the Intel walk, `cfi_amdstd_secsi_read()` on
    /// `fixup_use_secsi` parts, or the AMD walk.
    fn otp_read(&self, from: u64, buf: &mut [u8], user: bool) -> Result<usize, MtdError> {
        match self.cmdset {
            CmdSet::Intel => self.intel_otp_walk(from, buf.len(), user, |grp, ofs, at, n| {
                self.intel_otp_read(grp.chip, ofs, &mut buf[at..at + n]);
                Ok(())
            }),
            CmdSet::Amd if self.amd_use_secsi() => Ok(self.amd_secsi_read(from, buf)),
            CmdSet::Amd => self.amd_otp_walk(from, buf.len(), user, |chip, ofs, at, n, _| {
                self.amd_read_secsi(chip, ofs, &mut buf[at..at + n]);
                Ok(())
            }),
        }
    }

    // ── AMD SecSi: cfi_amdstd_otp_walk() ────────────────────────────

    fn chip_start(&self, chipnum: u32) -> u64 {
        if self.probe.chipshift >= 64 {
            0
        } else {
            (chipnum as u64) << self.probe.chipshift
        }
    }

    /// `is_m29ew()`.
    fn is_m29ew(&self) -> bool {
        let p = &self.probe;
        p.mfr == CFI_MFR_INTEL
            && ((p.bus.device_type == 1 && p.id & 0xff == 0x7e)
                || (p.bus.device_type == 2 && p.id == 0x227e))
    }

    /// `fixup_use_secsi`: both OTP reads go to
    /// `cfi_amdstd_secsi_read()`.
    fn amd_use_secsi(&self) -> bool {
        self.probe.mfr == CFI_MFR_AMD && AMD_SECSI_IDS.contains(&self.probe.id)
    }

    /// `otp_enter()`: the Secured Silicon region replaces the first
    /// sector.
    fn amd_otp_enter(&self, chip: u64) {
        self.amd_unlock(chip);
        send_cmd(&*self.map, self.bus(), 0x88, self.unlock1, chip);
    }

    /// `otp_exit()`.
    fn amd_otp_exit(&self, chip: u64) {
        self.amd_unlock(chip);
        send_cmd(&*self.map, self.bus(), 0x90, self.unlock1, chip);
        send_cmd(&*self.map, self.bus(), 0x00, self.unlock1, chip);
    }

    /// `do_read_secsi_onechip()`.
    fn amd_read_secsi(&self, chip: u64, ofs: u64, buf: &mut [u8]) {
        self.amd_otp_enter(chip);
        self.map.copy_from(chip + ofs, buf);
        self.amd_otp_exit(chip);
    }

    /// `cfi_amdstd_secsi_read()`: 8 bytes per chip set, chip set
    /// after chip set.
    fn amd_secsi_read(&self, from: u64, buf: &mut [u8]) -> usize {
        let _g = self.lock.lock();
        let mut chipnum = from >> 3;
        let mut ofs = from & 7;
        let mut done = 0usize;
        while done < buf.len() {
            if chipnum >= self.probe.numchips as u64 {
                break;
            }
            let len = (buf.len() - done) as u64;
            let thislen = if (len + ofs - 1) >> 3 != 0 {
                AMD_SECSI_LEN - ofs
            } else {
                len
            } as usize;
            self.amd_read_secsi(
                self.chip_start(chipnum as u32),
                ofs,
                &mut buf[done..done + thislen],
            );
            done += thislen;
            ofs = 0;
            chipnum += 1;
        }
        done
    }

    /// Enter the lock register (`0x40`), read it, and leave
    /// (`0x90`/`0x00`). Linux reads it at offset 0 of the map, which
    /// is chip set 0's; this reads the chip set's own.
    fn amd_read_lockreg(&self, chip: u64) -> u8 {
        let g = *self.bus();
        self.amd_unlock(chip);
        send_cmd(&*self.map, &g, 0x40, self.unlock1, chip);
        let lockreg = read_query(&*self.map, chip);
        self.map.write(chip, g.cmd(0x90));
        self.map.write(chip, g.cmd(0x00));
        lockreg
    }

    /// One chip set's factory or user region, as
    /// `cfi_amdstd_otp_walk()` finds it: `(size, locked)`. Only the
    /// M29EW has one; query byte 3 bit 7 says it is factory locked,
    /// otherwise it is the user's, locked once the lock register's
    /// bit 0 is clear.
    fn amd_otp_region(&self, chip: u64, user: bool) -> Option<(u64, bool)> {
        if !self.is_m29ew() {
            return None;
        }
        let g = *self.bus();
        qry_mode_on(&*self.map, &g, chip);
        let otp = read_query(&*self.map, chip + 3 * g.ofs_factor());
        qry_mode_off(&*self.map, &g, chip);
        let factory = otp & 0x80 != 0;
        match (factory, user) {
            (true, false) => Some((M29EW_OTP_LEN, true)),
            (false, true) => {
                let locked = self.amd_read_lockreg(chip) & 0x01 == 0;
                Some((M29EW_OTP_LEN, locked))
            }
            _ => None,
        }
    }

    /// The `NULL` action of `cfi_amdstd_otp_walk()`.
    fn amd_otp_info(&self, len: usize, user: bool) -> Result<Vec<OtpInfo>, MtdError> {
        let _g = self.lock.lock();
        let mut len = len;
        let mut from = 0u64;
        let mut out = Vec::new();
        for chipnum in 0..self.probe.numchips {
            let Some((size, locked)) = self.amd_otp_region(self.chip_start(chipnum), user) else {
                continue;
            };
            if len <= OTP_INFO_SIZE {
                return Err(MtdError::NoSpace);
            }
            len -= OTP_INFO_SIZE;
            out.push(OtpInfo {
                start: from as u32,
                length: size as u32,
                locked: u32::from(locked),
            });
            from += size;
        }
        Ok(out)
    }

    /// The data actions of `cfi_amdstd_otp_walk()`: `f(chip set,
    /// offset in the region, offset in the caller's range, size,
    /// region size)` for each region `[from, from + len)` touches.
    fn amd_otp_walk(
        &self,
        from: u64,
        len: usize,
        user: bool,
        mut f: impl FnMut(u64, u64, usize, usize, u64) -> Result<(), MtdError>,
    ) -> Result<usize, MtdError> {
        let _g = self.lock.lock();
        let mut from = from;
        let mut done = 0usize;
        for chipnum in 0..self.probe.numchips {
            if done == len {
                break;
            }
            let chip = self.chip_start(chipnum);
            let Some((size, _)) = self.amd_otp_region(chip, user) else {
                continue;
            };
            if from < size {
                let n = ((size - from) as usize).min(len - done);
                f(chip, from, done, n, size)?;
                done += n;
                from = 0;
            } else {
                from -= size;
            }
        }
        Ok(done)
    }

    /// `do_otp_write()`: one bus word at a time; a partial word is
    /// padded with its current SecSi contents.
    fn amd_otp_write(&self, chip: u64, ofs: u64, buf: &[u8]) -> Result<(), MtdError> {
        let bw = self.bw();
        let mut done = 0usize;
        while done < buf.len() {
            let addr = chip + ofs + done as u64;
            let bus_ofs = addr & !(bw - 1);
            let gap = (addr - bus_ofs) as usize;
            let n = (bw as usize - gap).min(buf.len() - done);
            let fill = if n != bw as usize {
                self.amd_otp_enter(chip);
                let old = self.map.read(bus_ofs);
                self.amd_otp_exit(chip);
                old
            } else {
                self.ff()
            };
            let mut bytes = fill.to_le_bytes();
            bytes[gap..gap + n].copy_from_slice(&buf[done..done + n]);
            let datum = u64::from_le_bytes(bytes) & self.ff();
            // do_write_oneword(FL_OTP_WRITE): the program runs inside
            // the Secured Silicon region.
            self.amd_otp_enter(chip);
            let r = self.amd_write_word(bus_ofs, datum);
            self.amd_otp_exit(chip);
            r?;
            done += n;
        }
        Ok(())
    }

    /// `do_otp_lock()`: the whole region only; clear lock register
    /// bit 0 and wait for the chip.
    fn amd_otp_lock(&self, chip: u64, ofs: u64, len: u64, region: u64) -> Result<(), MtdError> {
        if ofs != 0 || len != region {
            return Err(MtdError::Invalid);
        }
        let g = *self.bus();
        self.amd_unlock(chip);
        send_cmd(&*self.map, &g, 0x40, self.unlock1, chip);
        let lockreg = read_query(&*self.map, chip) & !0x01;
        self.map.write(chip, g.cmd(0xA0));
        self.map.write(chip, g.cmd(lockreg as u64));
        // chip_ready(): two equal reads, within 2 ms.
        let ready = wait_until(2_000, || self.map.read(chip) == self.map.read(chip));
        self.map.write(chip, g.cmd(0x90));
        self.map.write(chip, g.cmd(0x00));
        if ready {
            Ok(())
        } else {
            narf_console::klog!("cfi: Waiting for chip to be ready timed out.");
            Err(MtdError::Io)
        }
    }

    fn amd_erase_block(&self, adr: u64) -> Result<(), MtdError> {
        let base = self.chip_base(adr);
        let ff = self.ff();
        for _ in 0..=AMD_MAX_RETRIES {
            self.amd_unlock(base);
            send_cmd(&*self.map, self.bus(), 0x80, self.unlock1, base);
            self.amd_unlock(base);
            self.map.write(adr, self.bus().cmd(0x30));
            if wait_until(self.timeouts.erase_us, || self.amd_good(adr, ff)) {
                return Ok(());
            }
            self.map.write(base, self.bus().cmd(0xF0));
        }
        Err(MtdError::EraseFailed { fail_addr: adr })
    }
}

impl MtdOps for CfiFlash {
    fn read(&self, from: u64, buf: &mut [u8]) -> Result<EccReport, MtdError> {
        if from
            .checked_add(buf.len() as u64)
            .is_none_or(|e| e > self.size)
        {
            return Err(MtdError::Invalid);
        }
        let _g = self.lock.lock();
        self.map.copy_from(from, buf);
        Ok(EccReport::default())
    }

    fn write(&self, to: u64, buf: &[u8]) -> Result<(), MtdError> {
        if to
            .checked_add(buf.len() as u64)
            .is_none_or(|e| e > self.size)
        {
            return Err(MtdError::Invalid);
        }
        let _g = self.lock.lock();
        let bw = self.bw();
        let mut done = 0usize;
        while done < buf.len() {
            let addr = to + done as u64;
            let word_ofs = addr & !(bw - 1);
            let gap = (addr - word_ofs) as usize;
            let n = (bw as usize - gap).min(buf.len() - done);
            // map_word_load_partial(): Intel pads with 0xff, which
            // programs nothing; AMD pads with the old contents,
            // because chip_good() compares the whole word.
            let fill = match self.cmdset {
                CmdSet::Intel => self.ff(),
                CmdSet::Amd => self.map.read(word_ofs),
            };
            let mut bytes = fill.to_le_bytes();
            bytes[gap..gap + n].copy_from_slice(&buf[done..done + n]);
            let datum = u64::from_le_bytes(bytes) & self.ff();
            match self.cmdset {
                CmdSet::Intel => self.intel_write_word(word_ofs, datum, 0x40)?,
                CmdSet::Amd => self.amd_write_word(word_ofs, datum)?,
            }
            done += n;
        }
        Ok(())
    }

    fn erase(&self, addr: u64, len: u64) -> Result<(), MtdError> {
        let blocks = self.blocks(addr, len)?;
        let _g = self.lock.lock();
        for b in blocks {
            let r = match self.cmdset {
                CmdSet::Intel => self.intel_erase_block(b),
                CmdSet::Amd => self.amd_erase_block(b),
            };
            if let Err(e) = r {
                self.read_mode(b);
                return Err(match e {
                    MtdError::Io => MtdError::EraseFailed { fail_addr: b },
                    other => other,
                });
            }
        }
        Ok(())
    }

    fn lock(&self, ofs: u64, len: u64) -> Result<(), MtdError> {
        if self.cmdset != CmdSet::Intel {
            return Err(MtdError::NotSupported);
        }
        let blocks = self.blocks(ofs, len)?;
        let _g = self.lock.lock();
        blocks
            .into_iter()
            .try_for_each(|b| self.intel_xxlock(b, true))
    }

    fn unlock(&self, ofs: u64, len: u64) -> Result<(), MtdError> {
        if self.cmdset != CmdSet::Intel {
            return Err(MtdError::NotSupported);
        }
        let blocks = self.blocks(ofs, len)?;
        let _g = self.lock.lock();
        blocks
            .into_iter()
            .try_for_each(|b| self.intel_xxlock(b, false))
    }

    fn is_locked(&self, ofs: u64, len: u64) -> Result<bool, MtdError> {
        if self.cmdset != CmdSet::Intel {
            return Err(MtdError::NotSupported);
        }
        let blocks = self.blocks(ofs, len)?;
        let _g = self.lock.lock();
        // cfi_intelext_is_locked(): the first block whose lock status
        // is non-zero answers for the range.
        Ok(blocks.into_iter().any(|b| self.intel_lock_status(b) != 0))
    }

    fn sync(&self) {
        // Every operation completes before it returns; taking the
        // lock waits for one in progress (cfi_*_sync()).
        drop(self.lock.lock());
    }

    // cfi_intelext_setup() and cfi_cmdset_0002() install every OTP
    // hook: an Intel part without protection registers answers them
    // with ENODATA, an AMD part without a SecSi region with nothing.
    fn otp_ops(&self) -> u32 {
        otp_op::FACT_INFO
            | otp_op::FACT_READ
            | otp_op::USER_INFO
            | otp_op::USER_READ
            | otp_op::USER_WRITE
            | otp_op::USER_LOCK
    }

    fn get_fact_prot_info(&self, len: usize) -> Result<Vec<OtpInfo>, MtdError> {
        match self.cmdset {
            CmdSet::Intel => self.intel_otp_info(len, false),
            CmdSet::Amd => self.amd_otp_info(len, false),
        }
    }

    fn get_user_prot_info(&self, len: usize) -> Result<Vec<OtpInfo>, MtdError> {
        match self.cmdset {
            CmdSet::Intel => self.intel_otp_info(len, true),
            CmdSet::Amd => self.amd_otp_info(len, true),
        }
    }

    fn read_fact_prot_reg(&self, from: u64, buf: &mut [u8]) -> Result<usize, MtdError> {
        self.otp_read(from, buf, false)
    }

    fn read_user_prot_reg(&self, from: u64, buf: &mut [u8]) -> Result<usize, MtdError> {
        self.otp_read(from, buf, true)
    }

    fn write_user_prot_reg(&self, to: u64, buf: &[u8]) -> Result<usize, MtdError> {
        match self.cmdset {
            CmdSet::Intel => self.intel_otp_walk(to, buf.len(), true, |grp, ofs, at, n| {
                self.intel_otp_write(grp.chip, ofs, &buf[at..at + n])
            }),
            CmdSet::Amd => self.amd_otp_walk(to, buf.len(), true, |chip, ofs, at, n, _| {
                self.amd_otp_write(chip, ofs, &buf[at..at + n])
            }),
        }
    }

    fn lock_user_prot_reg(&self, from: u64, len: u64) -> Result<(), MtdError> {
        let len = usize::try_from(len).map_err(|_| MtdError::Invalid)?;
        match self.cmdset {
            CmdSet::Intel => self.intel_otp_walk(from, len, true, |grp, _, _, n| {
                self.intel_otp_lock(grp, n as u64)
            }),
            CmdSet::Amd => self.amd_otp_walk(from, len, true, |chip, ofs, _, n, region| {
                self.amd_otp_lock(chip, ofs, n as u64, region)
            }),
        }
        .map(|_| ())
    }
}

/// `do_map_probe("cfi_probe", map)`: probe `map` and build the MTD
/// master called `name` over it (`cfi_intelext_setup()` /
/// `cfi_amdstd_setup()`). `NoDevice` when no CFI chip answers or the
/// command set is not supported, `Invalid` when the chips do not fit
/// the map or their erase regions do not add up.
pub fn new_device(name: &str, map: Arc<dyn CfiMap>) -> Result<Arc<MtdInfo>, MtdError> {
    let probe = probe(&*map).ok_or(MtdError::NoDevice)?;
    let cmdset = match CmdSet::from_p_id(probe.ident.p_id) {
        Some(c) => c,
        None => {
            narf_console::klog!(
                "cfi: {}: unsupported command set {:#06x}",
                name,
                probe.ident.p_id
            );
            return Err(MtdError::NoDevice);
        }
    };
    narf_console::klog!(
        "{}: Found {} x{} devices at 0x0 in {}-bit bank. Manufacturer ID {:#08x} Chip ID {:#08x}",
        name,
        probe.bus.interleave,
        probe.bus.device_type * 8,
        probe.bus.bankwidth * 8,
        probe.mfr,
        probe.id
    );
    if probe.ident.dev_size >= 48 {
        return Err(MtdError::Invalid);
    }
    let devsize = (1u64 << probe.ident.dev_size) * probe.bus.interleave as u64;
    let size = devsize * probe.numchips as u64;
    if size > map.size() {
        narf_console::klog!(
            "cfi: {}: chips of {:#x} bytes do not fit the {:#x}-byte map",
            name,
            size,
            map.size()
        );
        return Err(MtdError::Invalid);
    }
    let mut info = probe.ident.erase_region_info.clone();
    if cmdset == CmdSet::Amd && amd_top_boot(&*map, &probe.bus, &probe.ident, probe.id) {
        info.reverse();
    }
    let (regions, erasesize) = erase_layout(&probe, &info).ok_or_else(|| {
        narf_console::klog!("cfi: {}: sum of regions != total size", name);
        MtdError::Invalid
    })?;
    let unlock = if probe.ident.p_id == P_ID_SST_OLD {
        (0x5555, 0x2AAA)
    } else {
        (0x555, 0x2AA)
    };
    let geometry = MtdGeometry {
        writebufsize: probe.bus.interleave << probe.ident.max_buf_write_size.min(20),
        erase_regions: regions.clone(),
        ..MtdGeometry::nor(size, erasesize)
    };
    debug_assert_eq!(geometry.mtd_type, MtdType::NorFlash);
    let timeouts = Timeouts::from_ident(&probe.ident);
    let intel_ext = if cmdset == CmdSet::Intel && probe.ident.p_adr != 0 {
        let ext = read_pri_intelext(&*map, &probe.bus, &probe.ident);
        if ext.is_none() {
            narf_console::klog!("cfi: {}: unknown Intel/Sharp Extended Query, no OTP", name);
        }
        ext
    } else {
        None
    };
    let ops = narf_lib::sync::shared_arc(CfiFlash {
        map,
        probe,
        cmdset,
        regions,
        size,
        unlock1: unlock.0,
        unlock2: unlock.1,
        timeouts,
        lock: ChipLock::default(),
        intel_ext,
    });
    MtdInfo::new_master(name, geometry, ops)
}
