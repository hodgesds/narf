// SPDX-License-Identifier: GPL-2.0-only
// SPDX-FileCopyrightText: NARF contributors
// Copyright (C) 2005, Intec Automation Inc.
// Copyright (C) 2014, Freescale Semiconductor, Inc.
// Linux sources for portions of this file:
// - drivers/mtd/spi-nor/core.c, drivers/mtd/spi-nor/core.h (GPL-2.0)
//   Derived work from Linux: https://github.com/torvalds/linux/blob/v7.4-rc7/drivers/mtd/spi-nor/core.c
//   Derived work from Linux: https://github.com/torvalds/linux/blob/v7.4-rc7/drivers/mtd/spi-nor/core.h
// - include/linux/mtd/spi-nor.h (GPL-2.0+)
//   Derived work from Linux: https://github.com/torvalds/linux/blob/v7.4-rc7/include/linux/mtd/spi-nor.h
// - drivers/mtd/spi-nor/otp.c (GPL-2.0)
//   Derived work from Linux: https://github.com/torvalds/linux/blob/v7.4-rc7/drivers/mtd/spi-nor/otp.c
//   Original author: Michael Walle
// - drivers/mtd/spi-nor/winbond.c, macronix.c, gigadevice.c (GPL-2.0)
//   (part entries and the Winbond OTP operations)
//   Derived work from Linux: https://github.com/torvalds/linux/blob/v7.4-rc7/drivers/mtd/spi-nor/winbond.c
//   Derived work from Linux: https://github.com/torvalds/linux/blob/v7.4-rc7/drivers/mtd/spi-nor/macronix.c
//   Derived work from Linux: https://github.com/torvalds/linux/blob/v7.4-rc7/drivers/mtd/spi-nor/gigadevice.c
//   Original authors: Mike Lavender, Huang Shijie, Tudor Ambarus and
//   the SPI NOR contributors
// Modified for NARF (Rust rewrite). 2026-12-15.
// Linux kernel credits: see LICENSES.md.

//! SPI NOR flash (`drivers/mtd/spi-nor/core.c`).
//!
//! [`new_device`] is `spi_nor_scan()` followed by the MTD set-up of
//! `spi_nor_probe()`: read the JEDEC ID, match it against the part
//! table or fall back to the generic part when the chip has SFDP,
//! build the flash parameters (defaults, then the table's legacy
//! description, then [`crate::sfdp`]), select the read, page-program
//! and erase opcodes and the address width, enter 4-byte address
//! mode when the chip needs it and has no 4-byte opcodes, and wrap it
//! all as an MTD master over a [`SpiMem`].
//!
//! Supported: the 1-1-1 protocol (Read and Fast Read, Page Program),
//! uniform erase with the 4 KiB sector preferred
//! (`CONFIG_MTD_SPI_NOR_USE_4K_SECTORS=y`), chip erase, 3- and 4-byte
//! addressing (4BAIT opcodes, EN4B, WREN+EN4B or BRWR) and the
//! WIP-polling ready check, and the user OTP area of parts with
//! security registers (`otp.c`: Read/Program/Erase Security Register
//! and the SR2 lock bits, as on the Winbond parts that describe one).
//! Not ported: dual/quad/octal and DTR protocols, the sector map table
//! (non-uniform erase), block protection (`swp.c`), manufacturer
//! fixups, read-while-write, soft reset and suspend/resume.

use alloc::boxed::Box;
use alloc::sync::Arc;
use alloc::vec::Vec;
use core::cell::UnsafeCell;
use core::sync::atomic::{AtomicBool, Ordering};

use crate::spi_mem::{SpiMem, SpiMemOp};
use crate::{otp_op, EccReport, MtdError, MtdGeometry, MtdInfo, MtdOps, OtpInfo, OTP_INFO_SIZE};

/// `SPINOR_OP_*` opcodes (`include/linux/mtd/spi-nor.h`).
pub mod op {
    /// Write enable.
    pub const WREN: u8 = 0x06;
    /// Write disable.
    pub const WRDI: u8 = 0x04;
    /// Read status register 1.
    pub const RDSR: u8 = 0x05;
    /// Read data bytes (low frequency).
    pub const READ: u8 = 0x03;
    /// Read data bytes (high frequency).
    pub const READ_FAST: u8 = 0x0b;
    /// Page program.
    pub const PP: u8 = 0x02;
    /// Erase 4 KiB block.
    pub const BE_4K: u8 = 0x20;
    /// Erase 32 KiB block.
    pub const BE_32K: u8 = 0x52;
    /// Erase the whole chip.
    pub const CHIP_ERASE: u8 = 0xc7;
    /// Sector erase (usually 64 KiB).
    pub const SE: u8 = 0xd8;
    /// Write Status Register 1 (and SR2 with a second byte).
    pub const WRSR: u8 = 0x01;
    /// Read Configuration Register (SR2 on Winbond parts).
    pub const RDCR: u8 = 0x35;
    /// Erase Security Register.
    pub const ESECR: u8 = 0x44;
    /// Program Security Register.
    pub const PSECR: u8 = 0x42;
    /// Read Security Register.
    pub const RSECR: u8 = 0x48;
    /// Read JEDEC ID.
    pub const RDID: u8 = 0x9f;
    /// Read SFDP.
    pub const RDSFDP: u8 = 0x5a;
    /// 4-byte address read.
    pub const READ_4B: u8 = 0x13;
    /// 4-byte address fast read.
    pub const READ_FAST_4B: u8 = 0x0c;
    /// 4-byte address page program.
    pub const PP_4B: u8 = 0x12;
    /// 4-byte address 4 KiB erase.
    pub const BE_4K_4B: u8 = 0x21;
    /// 4-byte address 32 KiB erase.
    pub const BE_32K_4B: u8 = 0x5c;
    /// 4-byte address sector erase.
    pub const SE_4B: u8 = 0xdc;
    /// Enter 4-byte address mode.
    pub const EN4B: u8 = 0xb7;
    /// Exit 4-byte address mode.
    pub const EX4B: u8 = 0xe9;
    /// Bank register write.
    pub const BRWR: u8 = 0x17;
}

/// Status register 1: write in progress.
pub const SR_WIP: u8 = 1 << 0;
/// Status register 2: `SR2_LB1`..`SR2_LB3`, the security register
/// lock bits.
pub const SR2_LB: [u8; 3] = [1 << 3, 1 << 4, 1 << 5];
/// Status register 1: write enable latch.
pub const SR_WEL: u8 = 1 << 1;

/// `SPI_NOR_MAX_ID_LEN`.
pub const SPI_NOR_MAX_ID_LEN: usize = 6;
/// `SPI_NOR_DEFAULT_PAGE_SIZE`.
pub const DEFAULT_PAGE_SIZE: u32 = 256;
/// `SPI_NOR_DEFAULT_SECTOR_SIZE`.
pub const DEFAULT_SECTOR_SIZE: u32 = 64 * 1024;
/// `SNOR_ERASE_TYPE_MAX`.
pub const ERASE_TYPE_MAX: usize = 4;

/// `DEFAULT_READY_WAIT_JIFFIES` (40 s) in microseconds.
const READY_WAIT_US: u64 = 40_000_000;
/// `CHIP_ERASE_2MB_READY_WAIT_JIFFIES` (40 s) in microseconds.
const CHIP_ERASE_2MB_WAIT_US: u64 = 40_000_000;

/// A `struct flash_info` part entry. `size == 0` means the part is
/// described by SFDP alone (`spi_nor_needs_sfdp()`).
#[derive(Clone, Copy, Debug)]
pub struct FlashInfo {
    /// Part name (`NULL` for parts named only by SFDP).
    pub name: Option<&'static str>,
    /// JEDEC ID bytes to match.
    pub id: &'static [u8],
    /// Size in bytes, 0 when SFDP gives it.
    pub size: u64,
    /// Sector size, 0 for the 64 KiB default.
    pub sector_size: u32,
    /// `SECT_4K` in `no_sfdp_flags`.
    pub sect_4k: bool,
    /// `otp`: the security-register OTP area, if the part has one.
    pub otp: Option<OtpOrg>,
}

/// `struct spi_nor_otp_organization`: `n_regions` regions of `len`
/// bytes, region `i` at flash address `base + i * offset`. The MTD
/// layer sees them back to back from offset 0.
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub struct OtpOrg {
    /// Bytes per region.
    pub len: u32,
    /// Address of region 0 in the security-register space.
    pub base: u32,
    /// Distance between regions.
    pub offset: u32,
    /// Number of regions.
    pub n_regions: u32,
}

impl OtpOrg {
    /// `spi_nor_otp_size()`.
    pub const fn size(&self) -> u64 {
        self.len as u64 * self.n_regions as u64
    }

    /// `spi_nor_otp_region_start()`.
    const fn region_start(&self, region: u32) -> u64 {
        self.base as u64 + region as u64 * self.offset as u64
    }
}

/// `SNOR_OTP(len, n_regions, base, offset)`.
const fn snor_otp(len: u32, n_regions: u32, base: u32, offset: u32) -> OtpOrg {
    OtpOrg {
        len,
        base,
        offset,
        n_regions,
    }
}

/// The Winbond security registers: three 256-byte registers at
/// 0x1000, 0x2000 and 0x3000.
pub const WINBOND_OTP: OtpOrg = snor_otp(256, 3, 0x1000, 0x1000);

const fn part(name: &'static str, id: &'static [u8], size: u64, sect_4k: bool) -> FlashInfo {
    FlashInfo {
        name: Some(name),
        id,
        size,
        sector_size: 0,
        sect_4k,
        otp: None,
    }
}

const fn part_otp(
    name: &'static str,
    id: &'static [u8],
    size: u64,
    sect_4k: bool,
    otp: OtpOrg,
) -> FlashInfo {
    FlashInfo {
        otp: Some(otp),
        ..part(name, id, size, sect_4k)
    }
}

const KIB: u64 = 1024;
const MIB: u64 = 1024 * 1024;

/// Part entries, in `manufacturers[]` order (GigaDevice, Macronix,
/// Winbond). Only the legacy entries that carry a size are ported;
/// newer parts are handled by the SFDP-only generic part, apart from
/// the Winbond parts ported for their OTP description.
pub static PARTS: &[FlashInfo] = &[
    part("gd25q16", &[0xc8, 0x40, 0x15], 2 * MIB, true),
    part("gd25q32", &[0xc8, 0x40, 0x16], 4 * MIB, true),
    part("gd25q64", &[0xc8, 0x40, 0x17], 8 * MIB, true),
    part("gd25q128", &[0xc8, 0x40, 0x18], 16 * MIB, true),
    part("mx25l512e", &[0xc2, 0x20, 0x10], 64 * KIB, true),
    part("mx25l2005a", &[0xc2, 0x20, 0x12], 256 * KIB, true),
    part("mx25l4005a", &[0xc2, 0x20, 0x13], 512 * KIB, true),
    part("mx25l8005", &[0xc2, 0x20, 0x14], MIB, false),
    part("mx25l3205d", &[0xc2, 0x20, 0x16], 4 * MIB, true),
    part("mx25l6405d", &[0xc2, 0x20, 0x17], 8 * MIB, true),
    part("w25x05", &[0xef, 0x30, 0x10], 64 * KIB, true),
    part("w25x10", &[0xef, 0x30, 0x11], 128 * KIB, true),
    part("w25x20", &[0xef, 0x30, 0x12], 256 * KIB, true),
    part("w25x40", &[0xef, 0x30, 0x13], 512 * KIB, true),
    part("w25x80", &[0xef, 0x30, 0x14], MIB, true),
    part("w25x16", &[0xef, 0x30, 0x15], 2 * MIB, true),
    part("w25x32", &[0xef, 0x30, 0x16], 4 * MIB, true),
    part("w25x64", &[0xef, 0x30, 0x17], 8 * MIB, true),
    part("w25q20cl", &[0xef, 0x40, 0x12], 256 * KIB, true),
    part("w25q80bl", &[0xef, 0x40, 0x14], MIB, true),
    part("w25q32", &[0xef, 0x40, 0x16], 4 * MIB, true),
    part("w25q64", &[0xef, 0x40, 0x17], 8 * MIB, true),
    part("w25q128", &[0xef, 0x40, 0x18], 16 * MIB, true),
    part_otp("w25q32dw", &[0xef, 0x60, 0x16], 4 * MIB, true, WINBOND_OTP),
    part_otp("w25q512nwq", &[0xef, 0x60, 0x20], 0, false, WINBOND_OTP),
    part_otp("w25q32jwm", &[0xef, 0x80, 0x16], 4 * MIB, true, WINBOND_OTP),
    part_otp("w25q512nwm", &[0xef, 0x80, 0x20], 0, false, WINBOND_OTP),
];

/// `spi_nor_generic_flash`: a part described only by its SFDP.
pub static GENERIC: FlashInfo = FlashInfo {
    name: Some("spi-nor-generic"),
    id: &[],
    size: 0,
    sector_size: 0,
    sect_4k: false,
    otp: None,
};

/// `spi_nor_match_id()`.
pub fn match_id(id: &[u8]) -> Option<&'static FlashInfo> {
    PARTS
        .iter()
        .find(|p| !p.id.is_empty() && id.len() >= p.id.len() && id[..p.id.len()] == *p.id)
}

/// One `struct spi_nor_erase_type`; `size == 0` is an unsupported
/// or masked type.
#[derive(Clone, Copy, Debug, Default, PartialEq, Eq)]
pub struct EraseType {
    /// Bytes erased.
    pub size: u32,
    /// Erase opcode.
    pub opcode: u8,
    /// Index of the type as numbered in the BFPT.
    pub idx: u8,
}

/// `params->set_4byte_addr_mode`.
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub enum FourByteMode {
    /// `spi_nor_set_4byte_addr_mode_en4b_ex4b()`.
    En4bEx4b,
    /// `spi_nor_set_4byte_addr_mode_wren_en4b_ex4b()`.
    WrenEn4bEx4b,
    /// `spi_nor_set_4byte_addr_mode_brwr()`.
    Brwr,
}

/// A read command: opcode and dummy clocks
/// (`struct spi_nor_read_command`, 1-1-1 only).
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub struct ReadCmd {
    /// Opcode.
    pub opcode: u8,
    /// Mode plus wait-state clocks.
    pub dummy_clocks: u8,
}

/// `SNOR_F_4B_OPCODES`.
pub const F_4B_OPCODES: u32 = 1 << 0;
/// `SNOR_F_HAS_4BAIT`.
pub const F_HAS_4BAIT: u32 = 1 << 1;
/// `SNOR_F_SOFT_RESET`.
pub const F_SOFT_RESET: u32 = 1 << 2;

/// `struct spi_nor_flash_parameter`, restricted to what the 1-1-1
/// protocol uses.
#[derive(Clone, Debug, PartialEq, Eq)]
pub struct NorParams {
    /// Size in bytes.
    pub size: u64,
    /// Page program size.
    pub page_size: u32,
    /// Address bytes declared by SFDP (0 = not declared).
    pub addr_nbytes: u8,
    /// Address bytes of the current address mode.
    pub addr_mode_nbytes: u8,
    /// `SNOR_HWCAPS_READ` with its command.
    pub read: Option<ReadCmd>,
    /// `SNOR_HWCAPS_READ_FAST` with its command.
    pub read_fast: Option<ReadCmd>,
    /// `SNOR_HWCAPS_PP` with its opcode.
    pub pp: Option<u8>,
    /// Erase types sorted by size, smallest first.
    pub erase_types: [EraseType; ERASE_TYPE_MAX],
    /// Uniform region erase mask over the sorted [`Self::erase_types`].
    pub uniform_erase_mask: u8,
    /// Chip (die) erase opcode.
    pub die_erase: u8,
    /// How to enter 4-byte address mode.
    pub four_byte_mode: Option<FourByteMode>,
    /// `SNOR_F_*` flags.
    pub flags: u32,
}

impl NorParams {
    /// `spi_nor_init_default_params()` and
    /// `spi_nor_no_sfdp_init_params()` for `info`. Fast Read is
    /// enabled, as for a flash without a DT node.
    pub fn defaults(info: &FlashInfo) -> Self {
        let mut p = Self {
            size: info.size,
            page_size: DEFAULT_PAGE_SIZE,
            addr_nbytes: 0,
            addr_mode_nbytes: 0,
            read: Some(ReadCmd {
                opcode: op::READ,
                dummy_clocks: 0,
            }),
            read_fast: Some(ReadCmd {
                opcode: op::READ_FAST,
                dummy_clocks: 8,
            }),
            pp: Some(op::PP),
            erase_types: [EraseType::default(); ERASE_TYPE_MAX],
            uniform_erase_mask: 0,
            die_erase: 0,
            four_byte_mode: None,
            flags: 0,
        };
        let mut i = 0;
        if info.sect_4k {
            p.erase_types[i] = EraseType {
                size: 4096,
                opcode: op::BE_4K,
                idx: 0,
            };
            i += 1;
        }
        p.erase_types[i] = EraseType {
            size: if info.sector_size == 0 {
                DEFAULT_SECTOR_SIZE
            } else {
                info.sector_size
            },
            opcode: op::SE,
            idx: 0,
        };
        p.uniform_erase_mask = (1u8 << (i + 1)) - 1;
        p
    }

    /// `spi_nor_sort_erase_mask()`: map a mask of BFPT erase-type
    /// indices onto the sorted [`Self::erase_types`].
    pub fn sort_erase_mask(&self, mask: u8) -> u8 {
        let mut sorted = 0;
        for (i, e) in self.erase_types.iter().enumerate() {
            if e.size != 0 && mask & (1 << e.idx) != 0 {
                sorted |= 1 << i;
            }
        }
        sorted
    }

    /// `spi_nor_select_uniform_erase()` with
    /// `CONFIG_MTD_SPI_NOR_USE_4K_SECTORS=y`: the 4 KiB type if the
    /// uniform region has one, otherwise the largest.
    pub fn select_uniform_erase(&self) -> Option<EraseType> {
        let mut erase = None;
        for i in (0..ERASE_TYPE_MAX).rev() {
            if self.uniform_erase_mask & (1 << i) == 0 {
                continue;
            }
            let e = self.erase_types[i];
            if e.size == 0 {
                continue;
            }
            if e.size == 4096 {
                return Some(e);
            }
            if erase.is_none() {
                erase = Some(e);
            }
        }
        erase
    }
}

/// `spi_nor_convert_3to4_read()` for the 1-1-1 reads.
pub fn convert_3to4_read(opcode: u8) -> u8 {
    match opcode {
        op::READ => op::READ_4B,
        op::READ_FAST => op::READ_FAST_4B,
        o => o,
    }
}

/// `spi_nor_convert_3to4_program()` for the 1-1-1 program.
pub fn convert_3to4_program(opcode: u8) -> u8 {
    match opcode {
        op::PP => op::PP_4B,
        o => o,
    }
}

/// `spi_nor_convert_3to4_erase()`.
pub fn convert_3to4_erase(opcode: u8) -> u8 {
    match opcode {
        op::BE_4K => op::BE_4K_4B,
        op::BE_32K => op::BE_32K_4B,
        op::SE => op::SE_4B,
        o => o,
    }
}

/// The opcodes and widths [`new_device`] selected
/// (`spi_nor_setup()`).
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub struct NorSetup {
    /// Read opcode.
    pub read_opcode: u8,
    /// Dummy bytes after a read address.
    pub read_dummy: u8,
    /// Page program opcode.
    pub program_opcode: u8,
    /// Sector erase opcode.
    pub erase_opcode: u8,
    /// Erase size.
    pub erasesize: u32,
    /// Address bytes.
    pub addr_nbytes: u8,
}

/// Spin lock around the [`SpiMem`] (`nor->lock`). A spin lock with
/// interrupts left on, since erases poll for up to tens of seconds.
struct MemLock {
    busy: AtomicBool,
    mem: UnsafeCell<Box<dyn SpiMem>>,
}

// SAFETY: `mem` is only reached through `MemGuard`, which `busy`
// makes exclusive, and `Box<dyn SpiMem>` is `Send`.
unsafe impl Sync for MemLock {}

struct MemGuard<'a>(&'a MemLock);

impl MemLock {
    fn lock(&self) -> MemGuard<'_> {
        while self
            .busy
            .compare_exchange_weak(false, true, Ordering::Acquire, Ordering::Relaxed)
            .is_err()
        {
            core::hint::spin_loop();
        }
        MemGuard(self)
    }
}

impl MemGuard<'_> {
    fn mem(&mut self) -> &mut dyn SpiMem {
        // SAFETY: the guard holds `busy`, so no other reference to
        // `mem` exists while it lives.
        unsafe { &mut **self.0.mem.get() }
    }
}

impl Drop for MemGuard<'_> {
    fn drop(&mut self) {
        self.0.busy.store(false, Ordering::Release);
    }
}

impl core::fmt::Debug for MemLock {
    fn fmt(&self, f: &mut core::fmt::Formatter<'_>) -> core::fmt::Result {
        f.debug_struct("MemLock")
            .field("busy", &self.busy.load(Ordering::Relaxed))
            .finish_non_exhaustive()
    }
}

/// Run one operation, splitting nothing: `spi_nor_spimem_exec_op()`
/// for register operations.
fn exec(mem: &mut dyn SpiMem, mut op: SpiMemOp<'_>) -> Result<(), MtdError> {
    mem.exec_op(&mut op)
}

/// `spi_nor_read_data()` + `spi_mem_adjust_op_size()`: read at most
/// `buf.len()` bytes, returning how many were read.
fn read_data(
    mem: &mut dyn SpiMem,
    opcode: u8,
    addr_nbytes: u8,
    dummy: u8,
    from: u64,
    buf: &mut [u8],
) -> Result<usize, MtdError> {
    let header = 1 + addr_nbytes as usize + dummy as usize;
    let n = mem
        .max_data_len(header)
        .ok_or(MtdError::Invalid)?
        .min(buf.len());
    if n == 0 {
        return Err(MtdError::Invalid);
    }
    exec(
        mem,
        SpiMemOp::cmd(opcode)
            .with_addr(addr_nbytes, from)
            .with_dummy(dummy)
            .data_in(&mut buf[..n]),
    )?;
    Ok(n)
}

/// `spi_nor_read_raw()`: read all of `buf`.
fn read_raw(
    mem: &mut dyn SpiMem,
    opcode: u8,
    addr_nbytes: u8,
    dummy: u8,
    mut from: u64,
    buf: &mut [u8],
) -> Result<(), MtdError> {
    let mut done = 0;
    while done < buf.len() {
        let n = read_data(mem, opcode, addr_nbytes, dummy, from, &mut buf[done..])?;
        done += n;
        from += n as u64;
    }
    Ok(())
}

/// `spi_nor_read_sfdp()`: Read SFDP with a 3-byte address and 8
/// dummy clocks.
pub(crate) fn read_sfdp(mem: &mut dyn SpiMem, addr: u32, buf: &mut [u8]) -> Result<(), MtdError> {
    read_raw(mem, op::RDSFDP, 3, 1, addr as u64, buf)
}

/// `spi_nor_read_sr1()`.
fn read_sr(mem: &mut dyn SpiMem) -> Result<u8, MtdError> {
    let mut sr = [0u8; 1];
    exec(mem, SpiMemOp::cmd(op::RDSR).data_in(&mut sr))?;
    Ok(sr[0])
}

/// `spi_nor_wait_till_ready_with_timeout()`: poll WIP.
fn wait_till_ready(mem: &mut dyn SpiMem, timeout_us: u64) -> Result<(), MtdError> {
    let deadline = narf_time::Deadline::after_us(timeout_us);
    loop {
        let timed_out = deadline.expired();
        if read_sr(mem)? & SR_WIP == 0 {
            return Ok(());
        }
        if timed_out {
            narf_console::klog!("spi-nor: flash operation timed out");
            return Err(MtdError::Io);
        }
        core::hint::spin_loop();
    }
}

fn write_enable(mem: &mut dyn SpiMem) -> Result<(), MtdError> {
    exec(mem, SpiMemOp::cmd(op::WREN))
}

fn write_disable(mem: &mut dyn SpiMem) -> Result<(), MtdError> {
    exec(mem, SpiMemOp::cmd(op::WRDI))
}

/// `spi_nor_read_sr2()` with the default `RDCR` opcode.
fn read_sr2(mem: &mut dyn SpiMem) -> Result<u8, MtdError> {
    let mut sr = [0u8; 1];
    exec(mem, SpiMemOp::cmd(op::RDCR).data_in(&mut sr))?;
    Ok(sr[0])
}

/// `spi_nor_write_sr1_and_sr2_and_check()` with the default
/// two-byte `WRSR`: write both, wait, read both back.
fn write_sr1_and_sr2_and_check(mem: &mut dyn SpiMem, sr: [u8; 2]) -> Result<(), MtdError> {
    write_enable(mem)?;
    exec(mem, SpiMemOp::cmd(op::WRSR).data_out(&sr))?;
    wait_till_ready(mem, READY_WAIT_US)?;
    if read_sr(mem)? != sr[0] || read_sr2(mem)? != sr[1] {
        return Err(MtdError::Io);
    }
    Ok(())
}

// ── OTP: drivers/mtd/spi-nor/otp.c ──────────────────────────────────

/// `spi_nor_otp_lock_bit_cr()`.
fn otp_lock_bit(region: u32) -> Result<u8, MtdError> {
    SR2_LB
        .get(region as usize)
        .copied()
        .ok_or(MtdError::Invalid)
}

/// `spi_nor_otp_is_locked_sr2()`.
fn otp_is_locked_sr2(mem: &mut dyn SpiMem, region: u32) -> Result<bool, MtdError> {
    let bit = otp_lock_bit(region)?;
    Ok(read_sr2(mem)? & bit != 0)
}

/// `spi_nor_otp_lock_sr2()`: set the region's lock bit for good.
fn otp_lock_sr2(mem: &mut dyn SpiMem, region: u32) -> Result<(), MtdError> {
    let bit = otp_lock_bit(region)?;
    let sr1 = read_sr(mem)?;
    let sr2 = read_sr2(mem)?;
    if sr2 & bit != 0 {
        return Ok(());
    }
    write_sr1_and_sr2_and_check(mem, [sr1, sr2 | bit])
}

/// `spi_nor_otp_write_secr()`: WREN, one Program Security Register
/// (as much as the controller takes), wait. Returns the bytes
/// written.
fn otp_write_secr(
    mem: &mut dyn SpiMem,
    addr_nbytes: u8,
    addr: u64,
    buf: &[u8],
) -> Result<usize, MtdError> {
    write_enable(mem)?;
    let n = mem
        .max_data_len(1 + addr_nbytes as usize)
        .ok_or(MtdError::Invalid)?
        .min(buf.len());
    if n == 0 {
        return Err(MtdError::Invalid);
    }
    exec(
        mem,
        SpiMemOp::cmd(op::PSECR)
            .with_addr(addr_nbytes, addr)
            .data_out(&buf[..n]),
    )?;
    wait_till_ready(mem, READY_WAIT_US)?;
    Ok(n)
}

/// `spi_nor_otp_erase_secr()`.
fn otp_erase_secr(mem: &mut dyn SpiMem, addr_nbytes: u8, addr: u64) -> Result<(), MtdError> {
    write_enable(mem)?;
    exec(mem, SpiMemOp::cmd(op::ESECR).with_addr(addr_nbytes, addr))?;
    wait_till_ready(mem, READY_WAIT_US)
}

/// `spi_nor_set_4byte_addr_mode()` with `enable`.
fn set_4byte_addr_mode(
    mem: &mut dyn SpiMem,
    mode: FourByteMode,
    enable: bool,
) -> Result<(), MtdError> {
    let en = if enable { op::EN4B } else { op::EX4B };
    match mode {
        FourByteMode::En4bEx4b => exec(mem, SpiMemOp::cmd(en)),
        FourByteMode::WrenEn4bEx4b => {
            write_enable(mem)?;
            exec(mem, SpiMemOp::cmd(en))?;
            write_disable(mem)
        }
        FourByteMode::Brwr => {
            let bank = [(enable as u8) << 7];
            exec(mem, SpiMemOp::cmd(op::BRWR).data_out(&bank))
        }
    }
}

/// A scanned SPI NOR flash: the `mtd_info` hooks of `core.c`.
#[derive(Debug)]
pub struct SpiNor {
    mem: MemLock,
    info: &'static FlashInfo,
    id: [u8; SPI_NOR_MAX_ID_LEN],
    params: NorParams,
    setup: NorSetup,
}

impl SpiNor {
    /// The matched part entry ([`GENERIC`] for SFDP-only parts).
    pub fn info(&self) -> &'static FlashInfo {
        self.info
    }

    /// The JEDEC ID read at probe.
    pub fn id(&self) -> [u8; SPI_NOR_MAX_ID_LEN] {
        self.id
    }

    /// The final flash parameters.
    pub fn params(&self) -> &NorParams {
        &self.params
    }

    /// The selected opcodes and address width.
    pub fn setup(&self) -> NorSetup {
        self.setup
    }

    /// The OTP organisation when the OTP hooks are set
    /// (`spi_nor_set_mtd_otp_ops()`: only for power-of-two regions).
    pub fn otp(&self) -> Option<OtpOrg> {
        self.info
            .otp
            .filter(|o| o.len.is_power_of_two() && o.n_regions != 0)
    }

    fn otp_org(&self) -> Result<OtpOrg, MtdError> {
        self.otp().ok_or(MtdError::NotSupported)
    }

    /// `spi_nor_mtd_otp_range_is_locked()`: any locked region in the
    /// range locks all of it.
    fn otp_range_is_locked(
        mem: &mut dyn SpiMem,
        org: OtpOrg,
        ofs: u64,
        len: u64,
    ) -> Result<bool, MtdError> {
        let first = (ofs / org.len as u64) as u32;
        let last = ((ofs + len - 1) / org.len as u64) as u32;
        for region in first..=last {
            if otp_is_locked_sr2(mem, region)? {
                return Ok(true);
            }
        }
        Ok(false)
    }

    /// `spi_nor_mtd_otp_read_write()`: the OTP bytes `[ofs, ofs +
    /// total)` as `(flash address, buffer range)` pieces, one region
    /// at a time.
    fn otp_pieces(org: OtpOrg, ofs: u64, done: usize, total: usize) -> (u64, usize) {
        let rlen = org.len as u64;
        let at = ofs + done as u64;
        let rofs = at & (rlen - 1);
        let len = (total - done).min((rlen - rofs) as usize);
        (org.region_start((at / rlen) as u32) + rofs, len)
    }

    /// `spi_nor_mtd_otp_read_write()` for a read.
    fn otp_read(&self, ofs: u64, buf: &mut [u8]) -> Result<usize, MtdError> {
        let org = self.otp_org()?;
        if ofs >= org.size() {
            return Ok(0);
        }
        let total = (org.size() - ofs).min(buf.len() as u64) as usize;
        let mut g = self.mem.lock();
        let mut done = 0;
        while done < total {
            let (addr, len) = Self::otp_pieces(org, ofs, done, total);
            // spi_nor_otp_read_secr(): 8 dummy clocks.
            let n = read_data(
                g.mem(),
                op::RSECR,
                self.setup.addr_nbytes,
                1,
                addr,
                &mut buf[done..done + len],
            )?;
            if n == 0 {
                return Err(MtdError::Io);
            }
            done += n;
        }
        Ok(done)
    }

    /// `spi_nor_mtd_otp_read_write()` for a write: `EROFS` when any
    /// region in the range is locked.
    fn otp_write(&self, ofs: u64, buf: &[u8]) -> Result<usize, MtdError> {
        let org = self.otp_org()?;
        if ofs >= org.size() {
            return Ok(0);
        }
        let total = (org.size() - ofs).min(buf.len() as u64) as usize;
        if total == 0 {
            return Ok(0);
        }
        let mut g = self.mem.lock();
        if Self::otp_range_is_locked(g.mem(), org, ofs, total as u64)? {
            return Err(MtdError::ReadOnly);
        }
        let mut done = 0;
        while done < total {
            let (addr, len) = Self::otp_pieces(org, ofs, done, total);
            let n = otp_write_secr(
                g.mem(),
                self.setup.addr_nbytes,
                addr,
                &buf[done..done + len],
            )?;
            if n == 0 {
                return Err(MtdError::Io);
            }
            done += n;
        }
        Ok(done)
    }

    /// Whole regions only, inside the area (`spi_nor_mtd_otp_lock()`
    /// and `spi_nor_mtd_otp_erase()`).
    fn otp_regions(org: OtpOrg, from: u64, len: u64) -> Result<core::ops::Range<u32>, MtdError> {
        let rlen = org.len as u64;
        match from.checked_add(len) {
            Some(end) if end <= org.size() => {}
            _ => return Err(MtdError::Invalid),
        }
        if len % rlen != 0 || from % rlen != 0 {
            return Err(MtdError::Invalid);
        }
        Ok((from / rlen) as u32..((from + len) / rlen) as u32)
    }

    fn erase_dice(&self, mem: &mut dyn SpiMem) -> Result<(), MtdError> {
        let timeout = CHIP_ERASE_2MB_WAIT_US
            .max(CHIP_ERASE_2MB_WAIT_US.saturating_mul(self.params.size / (2 * MIB)));
        write_enable(mem)?;
        exec(mem, SpiMemOp::cmd(self.params.die_erase))?;
        wait_till_ready(mem, timeout)
    }
}

impl MtdOps for SpiNor {
    fn read(&self, mut from: u64, buf: &mut [u8]) -> Result<EccReport, MtdError> {
        let mut g = self.mem.lock();
        let s = self.setup;
        let mut done = 0;
        while done < buf.len() {
            let n = read_data(
                g.mem(),
                s.read_opcode,
                s.addr_nbytes,
                s.read_dummy,
                from,
                &mut buf[done..],
            )?;
            done += n;
            from += n as u64;
        }
        Ok(EccReport::default())
    }

    fn write(&self, to: u64, buf: &[u8]) -> Result<(), MtdError> {
        let mut g = self.mem.lock();
        let s = self.setup;
        let page = self.params.page_size as u64;
        let header = 1 + s.addr_nbytes as usize;
        let mut i = 0usize;
        while i < buf.len() {
            let addr = to + i as u64;
            let page_offset = addr & (page - 1);
            let page_remain = ((page - page_offset) as usize).min(buf.len() - i);
            let n = g
                .mem()
                .max_data_len(header)
                .ok_or(MtdError::Invalid)?
                .min(page_remain);
            if n == 0 {
                return Err(MtdError::Io);
            }
            write_enable(g.mem())?;
            exec(
                g.mem(),
                SpiMemOp::cmd(s.program_opcode)
                    .with_addr(s.addr_nbytes, addr)
                    .data_out(&buf[i..i + n]),
            )?;
            wait_till_ready(g.mem(), READY_WAIT_US)?;
            i += n;
        }
        Ok(())
    }

    fn erase(&self, mut addr: u64, mut len: u64) -> Result<(), MtdError> {
        let es = self.setup.erasesize as u64;
        // spi_nor_erase() checks only the length; a misaligned start
        // would erase the whole sector before it, so it is refused.
        if len % es != 0 || addr % es != 0 {
            return Err(MtdError::Invalid);
        }
        let mut g = self.mem.lock();
        if addr == 0 && len == self.params.size {
            self.erase_dice(g.mem())?;
        } else {
            while len != 0 {
                write_enable(g.mem())?;
                exec(
                    g.mem(),
                    SpiMemOp::cmd(self.setup.erase_opcode).with_addr(self.setup.addr_nbytes, addr),
                )?;
                wait_till_ready(g.mem(), READY_WAIT_US)?;
                addr += es;
                len -= es;
            }
        }
        write_disable(g.mem())
    }

    fn sync(&self) {
        drop(self.mem.lock());
    }

    // spi_nor_set_mtd_otp_ops(): the user hooks only; the factory
    // variants of some parts are not described.
    fn otp_ops(&self) -> u32 {
        if self.otp().is_some() {
            otp_op::USER_INFO
                | otp_op::USER_READ
                | otp_op::USER_WRITE
                | otp_op::USER_LOCK
                | otp_op::USER_ERASE
        } else {
            0
        }
    }

    // spi_nor_mtd_otp_info()
    fn get_user_prot_info(&self, len: usize) -> Result<Vec<OtpInfo>, MtdError> {
        let org = self.otp_org()?;
        if len < org.n_regions as usize * OTP_INFO_SIZE {
            return Err(MtdError::NoSpace);
        }
        let mut g = self.mem.lock();
        let mut out = Vec::with_capacity(org.n_regions as usize);
        for i in 0..org.n_regions {
            out.push(OtpInfo {
                start: i * org.len,
                length: org.len,
                locked: u32::from(otp_is_locked_sr2(g.mem(), i)?),
            });
        }
        Ok(out)
    }

    fn read_user_prot_reg(&self, from: u64, buf: &mut [u8]) -> Result<usize, MtdError> {
        self.otp_read(from, buf)
    }

    fn write_user_prot_reg(&self, to: u64, buf: &[u8]) -> Result<usize, MtdError> {
        self.otp_write(to, buf)
    }

    // spi_nor_mtd_otp_lock()
    fn lock_user_prot_reg(&self, from: u64, len: u64) -> Result<(), MtdError> {
        let org = self.otp_org()?;
        let regions = Self::otp_regions(org, from, len)?;
        let mut g = self.mem.lock();
        for region in regions {
            otp_lock_sr2(g.mem(), region)?;
        }
        Ok(())
    }

    // spi_nor_mtd_otp_erase()
    fn erase_user_prot_reg(&self, from: u64, len: u64) -> Result<(), MtdError> {
        let org = self.otp_org()?;
        if len == 0 {
            return Ok(());
        }
        let regions = Self::otp_regions(org, from, len)?;
        let mut g = self.mem.lock();
        if Self::otp_range_is_locked(g.mem(), org, from, len)? {
            return Err(MtdError::ReadOnly);
        }
        for region in regions {
            otp_erase_secr(g.mem(), self.setup.addr_nbytes, org.region_start(region))?;
        }
        Ok(())
    }
}

/// `spi_nor_detect()` and `spi_nor_init_params()`: identify the chip
/// and build its parameters.
fn identify(
    mem: &mut dyn SpiMem,
) -> Result<([u8; SPI_NOR_MAX_ID_LEN], &'static FlashInfo, NorParams), MtdError> {
    let mut id = [0u8; SPI_NOR_MAX_ID_LEN];
    exec(mem, SpiMemOp::cmd(op::RDID).data_in(&mut id))?;
    let info = match match_id(&id) {
        Some(i) => i,
        None if crate::sfdp::check_signature(mem).is_ok() => &GENERIC,
        None => {
            narf_console::klog!("spi-nor: unrecognized JEDEC id bytes: {:02x?}", id);
            return Err(MtdError::NoDevice);
        }
    };
    let mut params = NorParams::defaults(info);
    if let Err(e) = crate::sfdp::parse(mem, &mut params) {
        if info.size == 0 {
            narf_console::klog!(
                "spi-nor: SFDP parsing failed. You need to manually declare the flash parameters."
            );
            return Err(e);
        }
    }
    // spi_nor_late_init_params()
    if params.die_erase == 0 {
        params.die_erase = op::CHIP_ERASE;
    }
    if params.four_byte_mode.is_none() {
        params.four_byte_mode = Some(FourByteMode::Brwr);
    }
    if !params.page_size.is_power_of_two() {
        return Err(MtdError::Invalid);
    }
    Ok((id, info, params))
}

/// `spi_nor_setup()`: pick opcodes, erase size and address width.
pub fn select(params: &NorParams) -> Result<NorSetup, MtdError> {
    let read = params
        .read_fast
        .or(params.read)
        .ok_or(MtdError::NotSupported)?;
    let program_opcode = params.pp.ok_or(MtdError::NotSupported)?;
    let erase = params.select_uniform_erase().ok_or(MtdError::Invalid)?;
    // spi_nor_set_addr_nbytes()
    let mut addr_nbytes = if params.addr_nbytes != 0 {
        params.addr_nbytes
    } else {
        3
    };
    if addr_nbytes == 3 && params.size > 0x100_0000 {
        addr_nbytes = 4;
    }
    if addr_nbytes > 4 {
        return Err(MtdError::Invalid);
    }
    let mut setup = NorSetup {
        read_opcode: read.opcode,
        read_dummy: read.dummy_clocks / 8,
        program_opcode,
        erase_opcode: erase.opcode,
        erasesize: erase.size,
        addr_nbytes,
    };
    if addr_nbytes == 4 && params.flags & F_4B_OPCODES != 0 && params.flags & F_HAS_4BAIT == 0 {
        setup.read_opcode = convert_3to4_read(setup.read_opcode);
        setup.program_opcode = convert_3to4_program(setup.program_opcode);
        setup.erase_opcode = convert_3to4_erase(setup.erase_opcode);
    }
    Ok(setup)
}

/// What [`probe`] found: the ID, the part entry, the parameters and
/// the selected opcodes.
#[derive(Clone, Debug)]
pub struct NorProbe {
    /// JEDEC ID bytes.
    pub id: [u8; SPI_NOR_MAX_ID_LEN],
    /// Matched part ([`GENERIC`] for SFDP-only parts).
    pub info: &'static FlashInfo,
    /// Flash parameters.
    pub params: NorParams,
    /// Selected opcodes and address width.
    pub setup: NorSetup,
}

/// The read-only half of `spi_nor_scan()`: identify the chip, build
/// its parameters and select the opcodes, without changing the
/// chip's address mode.
pub fn probe(mem: &mut dyn SpiMem) -> Result<NorProbe, MtdError> {
    let (id, info, params) = identify(mem)?;
    let setup = select(&params)?;
    Ok(NorProbe {
        id,
        info,
        params,
        setup,
    })
}

/// `spi_nor_scan()` + `spi_nor_set_mtd_info()`: probe the flash on
/// `mem` and build the MTD master called `name`. `NoDevice` when the
/// ID is unknown and the chip has no SFDP.
pub fn new_device(name: &str, mut mem: Box<dyn SpiMem>) -> Result<Arc<MtdInfo>, MtdError> {
    let NorProbe {
        id,
        info,
        params,
        setup,
    } = probe(&mut *mem)?;
    // spi_nor_init()
    if setup.addr_nbytes == 4 && params.flags & F_4B_OPCODES == 0 {
        let mode = params.four_byte_mode.unwrap_or(FourByteMode::Brwr);
        set_4byte_addr_mode(&mut *mem, mode, true)?;
    }
    narf_console::klog!(
        "spi-nor: {}: {} ({} Kbytes)",
        name,
        info.name.unwrap_or("spi-nor"),
        params.size >> 10
    );
    let geometry = MtdGeometry {
        writebufsize: params.page_size,
        ..MtdGeometry::nor(params.size, setup.erasesize)
    };
    let nor = narf_lib::sync::shared_arc(SpiNor {
        mem: MemLock {
            busy: AtomicBool::new(false),
            mem: UnsafeCell::new(mem),
        },
        info,
        id,
        params,
        setup,
    });
    MtdInfo::new_master(name, geometry, nor)
}
