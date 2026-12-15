// SPDX-License-Identifier: GPL-2.0-only
// SPDX-FileCopyrightText: NARF contributors
// Copyright (C) 2005, Intec Automation Inc.
// Copyright (C) 2014, Freescale Semiconductor, Inc.
// Linux sources for portions of this file:
// - drivers/mtd/spi-nor/sfdp.c, drivers/mtd/spi-nor/sfdp.h (GPL-2.0)
//   Derived work from Linux: https://github.com/torvalds/linux/blob/v7.4-rc7/drivers/mtd/spi-nor/sfdp.c
//   Derived work from Linux: https://github.com/torvalds/linux/blob/v7.4-rc7/drivers/mtd/spi-nor/sfdp.h
//   Original authors: Cyrille Pitchen, Tudor Ambarus and the SPI NOR
//   contributors
// Modified for NARF (Rust rewrite). 2026-12-15.
// Linux kernel credits: see LICENSES.md.

//! Serial Flash Discoverable Parameters (JEDEC JESD216).
//!
//! [`parse`] is `spi_nor_parse_sfdp()`: read the SFDP header and the
//! parameter headers, parse the newest Basic Flash Parameter Table
//! (density, address bytes, erase types, page size, 4-byte address
//! mode method, soft reset) and then the 4-byte Address Instruction
//! Table. A failed optional table rolls back to the parameters
//! before it; a failed BFPT rolls back everything. Multi-line read
//! settings, the quad-enable requirements, the sector map, xSPI
//! Profile 1.0 and the status/control register maps describe
//! features NARF's 1-1-1 driver does not use and are skipped.

use alloc::vec;
use alloc::vec::Vec;

use crate::spi_mem::SpiMem;
use crate::spi_nor::{
    convert_3to4_read, op, EraseType, FourByteMode, NorParams, ERASE_TYPE_MAX, F_4B_OPCODES,
    F_HAS_4BAIT, F_SOFT_RESET,
};
use crate::MtdError;

/// `SFDP_SIGNATURE` ("SFDP", little endian).
pub const SFDP_SIGNATURE: u32 = 0x5044_4653;
/// `SFDP_JESD216_MAJOR`.
pub const JESD216_MAJOR: u8 = 1;
/// `SFDP_BFPT_ID`.
pub const BFPT_ID: u16 = 0xff00;
/// `SFDP_SECTOR_MAP_ID`.
pub const SECTOR_MAP_ID: u16 = 0xff81;
/// `SFDP_4BAIT_ID`.
pub const FOURBAIT_ID: u16 = 0xff84;

/// `BFPT_DWORD_MAX`.
const BFPT_DWORD_MAX: usize = 20;
/// `BFPT_DWORD_MAX_JESD216`.
const BFPT_DWORD_MAX_JESD216: u8 = 9;
/// `BFPT_DWORD_MAX_JESD216B`.
const BFPT_DWORD_MAX_JESD216B: u8 = 16;
/// `SFDP_4BAIT_DWORD_MAX`.
const FOURBAIT_DWORD_MAX: usize = 2;

const BFPT_DWORD1_ADDRESS_BYTES_MASK: u32 = 0b11 << 17;
const BFPT_DWORD1_ADDRESS_BYTES_3_ONLY: u32 = 0 << 17;
const BFPT_DWORD1_ADDRESS_BYTES_3_OR_4: u32 = 1 << 17;
const BFPT_DWORD1_ADDRESS_BYTES_4_ONLY: u32 = 2 << 17;
const BFPT_DWORD11_PAGE_SIZE_SHIFT: u32 = 4;
const BFPT_DWORD11_PAGE_SIZE_MASK: u32 = 0xf << 4;
const BFPT_DWORD16_EN4B_EN4B: u32 = 1 << 24;
const BFPT_DWORD16_EN4B_WREN_EN4B: u32 = 1 << 25;
const BFPT_DWORD16_EN4B_BRWR: u32 = 1 << 27;
const BFPT_DWORD16_EX4B_EX4B: u32 = 1 << 14;
const BFPT_DWORD16_EX4B_WREN_EX4B: u32 = 1 << 15;
const BFPT_DWORD16_EX4B_BRWR: u32 = 1 << 17;
const BFPT_DWORD16_4B_ADDR_MODE_MASK: u32 = (0xff << 24) | (0x1f << 14);
const BFPT_DWORD16_SWRST_EN_RST: u32 = 1 << 12;
const BFPT_DWORD18_CMD_EXT_MASK: u32 = 0b11 << 29;
const BFPT_DWORD18_CMD_EXT_16B: u32 = 0b11 << 29;

/// `struct sfdp_parameter_header`.
#[derive(Clone, Copy, Debug, Default, PartialEq, Eq)]
pub struct ParamHeader {
    /// Table ID (`id_msb << 8 | id_lsb`).
    pub id: u16,
    /// Minor revision.
    pub minor: u8,
    /// Major revision.
    pub major: u8,
    /// Length in DWORDs.
    pub length: u8,
    /// Byte address of the table (`parameter_table_pointer`).
    pub ptp: u32,
}

impl ParamHeader {
    /// Decode the eight bytes of a parameter header.
    pub fn parse(b: &[u8; 8]) -> Self {
        Self {
            id: ((b[7] as u16) << 8) | b[0] as u16,
            minor: b[1],
            major: b[2],
            length: b[3],
            ptp: u32::from_le_bytes([b[4], b[5], b[6], 0]),
        }
    }
}

fn dwords(bytes: &[u8], count: usize) -> Vec<u32> {
    let mut d = vec![0u32; count];
    for (i, c) in bytes.chunks(4).take(count).enumerate() {
        let mut w = [0u8; 4];
        w[..c.len()].copy_from_slice(c);
        d[i] = u32::from_le_bytes(w);
    }
    d
}

/// `spi_nor_check_sfdp_signature()`.
pub fn check_signature(mem: &mut dyn SpiMem) -> Result<(), MtdError> {
    let mut sig = [0u8; 4];
    crate::spi_nor::read_sfdp(mem, 0, &mut sig)?;
    if u32::from_le_bytes(sig) != SFDP_SIGNATURE {
        return Err(MtdError::Invalid);
    }
    Ok(())
}

/// `spi_nor_parse_bfpt()` over the table's DWORDs (zero-padded to
/// 20), with `length` the table's declared length in DWORDs.
pub fn parse_bfpt(params: &mut NorParams, length: u8, bfpt: &[u32]) -> Result<(), MtdError> {
    if length < BFPT_DWORD_MAX_JESD216 || bfpt.len() < BFPT_DWORD_MAX {
        return Err(MtdError::Invalid);
    }
    let dw = |i: usize| bfpt[i - 1];

    // Number of address bytes.
    match dw(1) & BFPT_DWORD1_ADDRESS_BYTES_MASK {
        BFPT_DWORD1_ADDRESS_BYTES_3_ONLY | BFPT_DWORD1_ADDRESS_BYTES_3_OR_4 => {
            params.addr_nbytes = 3;
            params.addr_mode_nbytes = 3;
        }
        BFPT_DWORD1_ADDRESS_BYTES_4_ONLY => {
            params.addr_nbytes = 4;
            params.addr_mode_nbytes = 4;
        }
        _ => {}
    }

    // Flash memory density, in bits.
    let val = dw(2);
    let bits = if val & (1 << 31) != 0 {
        let v = val & !(1 << 31);
        if v > 63 {
            return Err(MtdError::Invalid);
        }
        1u64 << v
    } else {
        val as u64 + 1
    };
    params.size = bits >> 3;

    // Sector erase settings: reinitialize the uniform erase map from
    // the four erase types of DWORDs 8 and 9.
    let mut erase_mask = 0u8;
    params.erase_types = [EraseType::default(); ERASE_TYPE_MAX];
    params.uniform_erase_mask = 0;
    for i in 0..ERASE_TYPE_MAX {
        let half = (dw(8 + i / 2) >> (16 * (i % 2))) & 0xffff;
        let shift = half & 0xff;
        if shift == 0 || shift >= 32 {
            continue;
        }
        erase_mask |= 1 << i;
        params.erase_types[i] = EraseType {
            size: 1 << shift,
            opcode: (half >> 8) as u8,
            idx: i as u8,
        };
    }
    params.erase_types.sort_by_key(|e| e.size);
    params.uniform_erase_mask = params.sort_erase_mask(erase_mask);

    // Stop here if not JESD216 rev A or later.
    if length == BFPT_DWORD_MAX_JESD216 {
        return Ok(());
    }

    // Page size: 2^N bytes.
    params.page_size =
        1 << ((dw(11) & BFPT_DWORD11_PAGE_SIZE_MASK) >> BFPT_DWORD11_PAGE_SIZE_SHIFT);

    // 4-byte address mode method.
    let d16 = dw(16) & BFPT_DWORD16_4B_ADDR_MODE_MASK;
    let has = |m: u32| d16 & m == m;
    if has(BFPT_DWORD16_EN4B_BRWR | BFPT_DWORD16_EX4B_BRWR) {
        params.four_byte_mode = Some(FourByteMode::Brwr);
    } else if has(BFPT_DWORD16_EN4B_WREN_EN4B | BFPT_DWORD16_EX4B_WREN_EX4B) {
        params.four_byte_mode = Some(FourByteMode::WrenEn4bEx4b);
    } else if has(BFPT_DWORD16_EN4B_EN4B | BFPT_DWORD16_EX4B_EX4B) {
        params.four_byte_mode = Some(FourByteMode::En4bEx4b);
    }

    // Soft reset support.
    if dw(16) & BFPT_DWORD16_SWRST_EN_RST != 0 {
        params.flags |= F_SOFT_RESET;
    }

    // Stop here if not JESD216 rev C or later.
    if length == BFPT_DWORD_MAX_JESD216B {
        return Ok(());
    }

    // 16-bit opcodes in 8D-8D-8D mode are refused outright.
    if dw(18) & BFPT_DWORD18_CMD_EXT_MASK == BFPT_DWORD18_CMD_EXT_16B {
        return Err(MtdError::NotSupported);
    }
    Ok(())
}

/// `spi_nor_parse_4bait()` over the table's two DWORDs, for the
/// 1-1-1 commands.
pub fn parse_4bait(
    params: &mut NorParams,
    header: &ParamHeader,
    d: &[u32],
) -> Result<(), MtdError> {
    if header.major != JESD216_MAJOR
        || (header.length as usize) < FOURBAIT_DWORD_MAX
        || d.len() < FOURBAIT_DWORD_MAX
    {
        return Err(MtdError::Invalid);
    }
    let supported = d[0];
    // Reads for which the 4-byte version is supported: Read (bit 0)
    // and Fast Read (bit 1), intersected with what the flash has.
    let read = params.read.is_some() && supported & (1 << 0) != 0;
    let read_fast = params.read_fast.is_some() && supported & (1 << 1) != 0;
    // Page programs: 4BAIT is the only authority. PP is bit 6; the
    // quad and octal programs (bits 7, 8, 23, 24) count toward
    // "has a 4-byte program" as in Linux but are not usable here.
    let pp_bits = (1 << 6) | (1 << 7) | (1 << 8) | (1 << 23) | (1 << 24);
    let pp_any = supported & pp_bits != 0;
    let pp = supported & (1 << 6) != 0;
    // Erases: bits 9..12 per BFPT erase type.
    let mut erase_mask = 0u8;
    for i in 0..ERASE_TYPE_MAX {
        if supported & (1 << (9 + i)) != 0 {
            erase_mask |= 1 << i;
        }
    }
    let erase_mask = params.sort_erase_mask(erase_mask);

    // At least one 4-byte opcode per read, program and erase.
    if !(read || read_fast) || !pp_any || erase_mask == 0 {
        return Ok(());
    }

    // Discard the 3-byte reads and programs the table does not list
    // in 4-byte form, then switch the rest to 4-byte opcodes.
    if !read {
        params.read = None;
    }
    if !read_fast {
        params.read_fast = None;
    }
    if let Some(r) = params.read.as_mut() {
        r.opcode = convert_3to4_read(r.opcode);
    }
    if let Some(r) = params.read_fast.as_mut() {
        r.opcode = convert_3to4_read(r.opcode);
    }
    params.pp = if pp { Some(op::PP_4B) } else { None };
    for (i, e) in params.erase_types.iter_mut().enumerate() {
        if erase_mask & (1 << i) != 0 {
            e.opcode = (d[1] >> (e.idx as u32 * 8)) as u8;
        } else {
            e.size = 0;
        }
    }
    params.addr_nbytes = 4;
    params.flags |= F_4B_OPCODES | F_HAS_4BAIT;
    Ok(())
}

fn read_table(
    mem: &mut dyn SpiMem,
    h: &ParamHeader,
    max_dwords: usize,
) -> Result<Vec<u32>, MtdError> {
    let len = (h.length as usize * 4).min(max_dwords * 4);
    let mut buf = vec![0u8; len];
    crate::spi_nor::read_sfdp(mem, h.ptp, &mut buf)?;
    Ok(dwords(&buf, max_dwords))
}

/// `spi_nor_parse_sfdp()`: update `params` from the chip's SFDP.
/// On error `params` is left as it was.
pub fn parse(mem: &mut dyn SpiMem, params: &mut NorParams) -> Result<(), MtdError> {
    let saved = params.clone();
    let r = parse_inner(mem, params);
    if r.is_err() {
        *params = saved;
    }
    r
}

fn parse_inner(mem: &mut dyn SpiMem, params: &mut NorParams) -> Result<(), MtdError> {
    let mut hdr = [0u8; 16];
    crate::spi_nor::read_sfdp(mem, 0, &mut hdr)?;
    let signature = u32::from_le_bytes([hdr[0], hdr[1], hdr[2], hdr[3]]);
    let major = hdr[5];
    let nph = hdr[6] as usize;
    if signature != SFDP_SIGNATURE || major != JESD216_MAJOR {
        return Err(MtdError::Invalid);
    }
    let mut first = [0u8; 8];
    first.copy_from_slice(&hdr[8..16]);
    let mut bfpt_header = ParamHeader::parse(&first);
    if bfpt_header.id != BFPT_ID || bfpt_header.major != JESD216_MAJOR {
        return Err(MtdError::Invalid);
    }

    let mut headers = Vec::with_capacity(nph);
    if nph != 0 {
        let mut raw = vec![0u8; nph * 8];
        crate::spi_nor::read_sfdp(mem, 16, &mut raw)?;
        for c in raw.chunks_exact(8) {
            let mut b = [0u8; 8];
            b.copy_from_slice(c);
            headers.push(ParamHeader::parse(&b));
        }
    }

    // The newest revision of the BFPT.
    for h in &headers {
        if h.id == BFPT_ID
            && h.major == JESD216_MAJOR
            && (h.minor > bfpt_header.minor
                || (h.minor == bfpt_header.minor && h.length > bfpt_header.length))
        {
            bfpt_header = *h;
        }
    }
    if bfpt_header.length < BFPT_DWORD_MAX_JESD216 {
        return Err(MtdError::Invalid);
    }
    let bfpt = read_table(mem, &bfpt_header, BFPT_DWORD_MAX)?;
    parse_bfpt(params, bfpt_header.length, &bfpt)?;

    // Optional tables: a failure rolls back that table only.
    for h in &headers {
        let before = params.clone();
        let r = match h.id {
            FOURBAIT_ID => {
                if h.major != JESD216_MAJOR || (h.length as usize) < FOURBAIT_DWORD_MAX {
                    Err(MtdError::Invalid)
                } else {
                    read_table(mem, h, FOURBAIT_DWORD_MAX).and_then(|d| parse_4bait(params, h, &d))
                }
            }
            _ => Ok(()),
        };
        if r.is_err() {
            narf_console::klog!(
                "spi-nor: Failed to parse optional parameter table: {:04x}",
                h.id
            );
            *params = before;
        }
    }
    Ok(())
}
