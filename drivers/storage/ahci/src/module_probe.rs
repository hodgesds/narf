// SPDX-License-Identifier: GPL-2.0-or-later
// SPDX-FileCopyrightText: NARF contributors
// Linux kernel credits: see LICENSES.md.

//! Loadable-module AHCI driver: a polled SATA host that publishes
//! each ATA disk port as a module-backed disk (`sata<N>`).
//!
//! Everything goes through KSYMTAB exports (`modules/src/kabi.rs`); a
//! module build links no kernel crate, and cargo narf's `nm -u` gate
//! enforces it. The probe performs the same HBA bring-up the
//! built-in driver does (AHCI enable, BIOS/OS handoff, global reset
//! with saved-config restore, per-port COMRESET + signature
//! classification — Linux `ahci_save_initial_config` /
//! `sata_link_hardreset` lineage), IDENTIFYs every SATA port, and
//! registers it with `narf_blk_register`. Each block request runs
//! one READ/WRITE DMA EXT command (FLUSH CACHE EXT for flush) to
//! completion inside the request callback, staging through one
//! module-owned DMA buffer; the kernel copies sector data with
//! `narf_blk_copy_in` / `narf_blk_copy_out`. No interrupts are used
//! (`GHC.IE` stays clear, so a shared INTx line can never storm).
//!
//! Scope, honestly: ATA disks on implemented ports only. ATAPI,
//! port-multiplier and enclosure ports are classified and left
//! alone; LBA28-only disks are not published (the datapath is DMA
//! EXT); there is no hot-plug, NCQ, TRIM or runtime PM — those stay
//! built-in-driver features. Boot-disk caution from tracker #3944
//! applies: keep the built-in fallback until autoload-before-root
//! is proven for this driver.

use core::sync::atomic::{AtomicBool, AtomicU32, AtomicU64, Ordering};

use crate::codec::{self, PortKind};

const HBA_CAP: u64 = 0x00;
const HBA_GHC: u64 = 0x04;
const HBA_IS: u64 = 0x08;
const HBA_PI: u64 = 0x0C;
const HBA_VS: u64 = 0x10;
const HBA_CAP2: u64 = 0x24;
const HBA_BOHC: u64 = 0x28;

const CAP_SSS: u32 = 1 << 27;
const CAP_S64A: u32 = 1 << 31;
const CAP2_BOH: u32 = 1 << 0;
const BOHC_BOS: u32 = 1 << 0;
const BOHC_OOS: u32 = 1 << 1;
const BOHC_BB: u32 = 1 << 4;
const GHC_HR: u32 = 1 << 0;
const GHC_IE: u32 = 1 << 1;
const GHC_AE: u32 = 1 << 31;

const PORT_IS: u64 = 0x10;
const PORT_IE: u64 = 0x14;
const PORT_CMD: u64 = 0x18;
const PORT_TFD: u64 = 0x20;
const PORT_SIG: u64 = 0x24;
const PORT_SSTS: u64 = 0x28;
const PORT_SCTL: u64 = 0x2C;
const PORT_SERR: u64 = 0x30;
const PORT_CI: u64 = 0x38;

const CMD_ST: u32 = 1 << 0;
const CMD_SUD: u32 = 1 << 1;
const CMD_FRE: u32 = 1 << 4;
const CMD_FR: u32 = 1 << 14;
const CMD_CR: u32 = 1 << 15;
const CMD_ICC_MASK: u32 = 0xF << 28;
const CMD_ICC_ACTIVE: u32 = 1 << 28;
const CMD_CAP_MASK: u32 = (1 << 18) | (1 << 19) | (1 << 20) | (1 << 21) | (1 << 22);
const TFD_ERR: u32 = 1 << 0;
const TFD_DRQ: u32 = 1 << 3;
const TFD_BSY: u32 = 1 << 7;

const ATA_IDENTIFY: u8 = 0xEC;
const ATA_READ_DMA_EXT: u8 = 0x25;
const ATA_WRITE_DMA_EXT: u8 = 0x35;
const ATA_FLUSH_CACHE: u8 = 0xE7;
const ATA_FLUSH_CACHE_EXT: u8 = 0xEA;

const ABAR_BAR: u8 = 5;
const OFF_CMD_LIST: u64 = 0x000;
const OFF_FIS_RECV: u64 = 0x400;
const OFF_CMD_TBL: u64 = 0x500;
const OFF_IDENTIFY: u64 = 0x600;
const SCRATCH_LEN: u64 = 4096;
const DATA_LEN: u64 = 64 * 1024;

const EIO: i32 = -5;
const ENOMEM: i32 = -12;
const EBUSY: i32 = -16;
const EEXIST: i32 = -17;
const ENODEV: i32 = -19;
const EINVAL: i32 = -22;
const ENOSPC: i32 = -28;
const ETIMEDOUT: i32 = -110;

const BLK_READ: u32 = 0;
const BLK_WRITE: u32 = 1;
const BLK_FLUSH: u32 = 2;
const BLK_FLAG_VOLATILE_CACHE: u64 = 1 << 0;

const PCI_CMD_MEM_SPACE: u16 = 1 << 1;
const PCI_CMD_BUS_MASTER: u16 = 1 << 2;

unsafe extern "C" {
    fn narf_register_pci_class_driver(
        name: *const u8,
        name_len: usize,
        class: u8,
        subclass: u8,
        prog_if: u8,
        probe: usize,
    ) -> i32;
    fn narf_printk(ptr: *const u8, len: usize) -> i32;
    fn narf_udelay(ns: u64) -> i32;
    fn narf_monotonic_ns() -> u64;
    fn narf_pci_prepare_probe(dev: u64) -> i32;
    fn narf_pci_enable(dev: u64, cmd_bits: u16) -> i32;
    fn narf_pci_register_remove(dev: u64, callback: usize, cookie: u64) -> i32;
    fn narf_pci_register_shutdown(dev: u64, callback: usize, cookie: u64) -> i32;
    fn narf_bar_map(dev: u64, bar_idx: u8) -> u64;
    fn narf_bar_len(dev: u64, bar: u64, out_len: *mut u64) -> i32;
    fn narf_mmio_read32(dev: u64, bar: u64, off: u64, out: *mut u32) -> i32;
    fn narf_mmio_write32(dev: u64, bar: u64, off: u64, value: u32) -> i32;
    fn narf_dma_alloc(dev: u64, len: usize) -> u64;
    fn narf_dma_retain_on_teardown(dev: u64, retain: u32) -> i32;
    fn narf_dma_addr(dev: u64, dma: u64, off: u64, out: *mut u64) -> i32;
    fn narf_dma_write(dev: u64, dma: u64, off: u64, src: *const u8, len: usize) -> i32;
    fn narf_dma_read(dev: u64, dma: u64, off: u64, dst: *mut u8, len: usize) -> i32;
    fn narf_blk_register(
        dev: u64,
        name: *const u8,
        name_len: usize,
        geometry: *const u64,
        request: usize,
        cookie: u64,
    ) -> i32;
    fn narf_blk_copy_in(
        dev: u64,
        request: u64,
        dma: u64,
        dma_off: u64,
        req_off: usize,
        len: usize,
    ) -> i32;
    fn narf_blk_copy_out(
        dev: u64,
        request: u64,
        dma: u64,
        dma_off: u64,
        req_off: usize,
        len: usize,
    ) -> i32;
}

struct Controller {
    dev: AtomicU64,
    bar: AtomicU64,
    bar_len: AtomicU64,
    cap: AtomicU32,
    port_map: AtomicU32,
    scratch: AtomicU64,
    scratch_addr: AtomicU64,
    data: AtomicU64,
    data_addr: AtomicU64,
    capacity: [AtomicU64; 32],
    lba_size: [AtomicU32; 32],
    published: AtomicU32,
    flush_ext: AtomicU32,
    flush_plain: AtomicU32,
    dma_published: AtomicBool,
    busy: AtomicBool,
    ready: AtomicBool,
}

impl Controller {
    const fn new() -> Self {
        Self {
            dev: AtomicU64::new(0),
            bar: AtomicU64::new(0),
            bar_len: AtomicU64::new(0),
            cap: AtomicU32::new(0),
            port_map: AtomicU32::new(0),
            scratch: AtomicU64::new(0),
            scratch_addr: AtomicU64::new(0),
            data: AtomicU64::new(0),
            data_addr: AtomicU64::new(0),
            capacity: [const { AtomicU64::new(0) }; 32],
            lba_size: [const { AtomicU32::new(0) }; 32],
            published: AtomicU32::new(0),
            flush_ext: AtomicU32::new(0),
            flush_plain: AtomicU32::new(0),
            dma_published: AtomicBool::new(false),
            busy: AtomicBool::new(false),
            ready: AtomicBool::new(false),
        }
    }
}

/// Slots are never recycled while module text is live — a failed or
/// removed probe burns its slot — so a stale cookie (disk, remove,
/// shutdown) can never reach a newer controller reusing the index.
const MAX_CONTROLLERS: usize = 8;
static CONTROLLERS: [Controller; MAX_CONTROLLERS] = [const { Controller::new() }; MAX_CONTROLLERS];
static ZEROES: [u8; 256] = [0; 256];

fn log(msg: &[u8]) {
    // SAFETY: `msg` is live for the call.
    unsafe {
        let _ = narf_printk(msg.as_ptr(), msg.len());
    }
}

fn sleep_ms(ms: u64) {
    let mut left = ms;
    while left > 0 {
        let chunk = left.min(100);
        // SAFETY: bounded delay export (ticks the sleep pumps).
        unsafe {
            let _ = narf_udelay(chunk * 1_000_000);
        }
        left -= chunk;
    }
}

fn wait_until(timeout_ms: u64, mut cond: impl FnMut() -> bool) -> bool {
    // SAFETY: monotonic clock export.
    let start = unsafe { narf_monotonic_ns() };
    loop {
        if cond() {
            return true;
        }
        // SAFETY: as above.
        let now = unsafe { narf_monotonic_ns() };
        if now.wrapping_sub(start) >= timeout_ms * 1_000_000 {
            return cond();
        }
        // SAFETY: 100 µs bounded delay.
        unsafe {
            let _ = narf_udelay(100_000);
        }
    }
}

fn mmio_read(dev: u64, bar: u64, off: u64) -> Result<u32, i32> {
    let mut value = 0u32;
    // SAFETY: the kernel validates the context and BAR bounds.
    match unsafe { narf_mmio_read32(dev, bar, off, &mut value) } {
        0 => Ok(value),
        rc => Err(rc),
    }
}

fn mmio_write(dev: u64, bar: u64, off: u64, value: u32) -> Result<(), i32> {
    // SAFETY: as `mmio_read`.
    match unsafe { narf_mmio_write32(dev, bar, off, value) } {
        0 => Ok(()),
        rc => Err(rc),
    }
}

fn dma_alloc(dev: u64, len: u64) -> Result<u64, i32> {
    // SAFETY: the buffer belongs to this device context until unload.
    match unsafe { narf_dma_alloc(dev, len as usize) } {
        0 => Err(ENOMEM),
        handle => Ok(handle),
    }
}

fn dma_addr(dev: u64, dma: u64, off: u64) -> Result<u64, i32> {
    let mut addr = 0u64;
    // SAFETY: `addr` is a writable local; the kernel checks the range.
    match unsafe { narf_dma_addr(dev, dma, off, &mut addr) } {
        0 if addr != 0 => Ok(addr),
        0 => Err(EIO),
        rc => Err(rc),
    }
}

fn dma_write(dev: u64, dma: u64, off: u64, bytes: &[u8]) -> Result<(), i32> {
    // SAFETY: `bytes` is live for the call; the kernel checks the range.
    match unsafe { narf_dma_write(dev, dma, off, bytes.as_ptr(), bytes.len()) } {
        0 => Ok(()),
        rc => Err(rc),
    }
}

fn dma_zero(dev: u64, dma: u64, off: u64, len: u64) -> Result<(), i32> {
    let mut done = 0;
    while done < len {
        let chunk = (len - done).min(ZEROES.len() as u64) as usize;
        dma_write(dev, dma, off + done, &ZEROES[..chunk])?;
        done += chunk as u64;
    }
    Ok(())
}

/// Linux `ahci_enable_ahci`: set GHC.AE, retrying five times.
fn enable_ahci(dev: u64, bar: u64) -> Result<(), i32> {
    let mut ghc = mmio_read(dev, bar, HBA_GHC)?;
    if ghc & GHC_AE != 0 {
        return Ok(());
    }
    for _ in 0..5 {
        ghc |= GHC_AE;
        mmio_write(dev, bar, HBA_GHC, ghc)?;
        ghc = mmio_read(dev, bar, HBA_GHC)?;
        if ghc & GHC_AE != 0 {
            return Ok(());
        }
        sleep_ms(10);
    }
    Err(EIO)
}

/// BIOS/OS handoff (AHCI 1.3.1 §10.6.3); proceeds either way.
fn bios_handoff(dev: u64, bar: u64, cap2: u32) -> Result<(), i32> {
    if cap2 & CAP2_BOH == 0 {
        return Ok(());
    }
    let bohc = mmio_read(dev, bar, HBA_BOHC)?;
    if bohc & BOHC_BOS == 0 && bohc & BOHC_OOS != 0 {
        return Ok(());
    }
    mmio_write(dev, bar, HBA_BOHC, bohc | BOHC_OOS)?;
    let released = wait_until(25, || {
        mmio_read(dev, bar, HBA_BOHC).map_or(false, |v| v & BOHC_BOS == 0)
    });
    if released && mmio_read(dev, bar, HBA_BOHC)? & BOHC_BB == 0 {
        return Ok(());
    }
    let _ = wait_until(2_000, || {
        mmio_read(dev, bar, HBA_BOHC).map_or(false, |v| v & (BOHC_BOS | BOHC_BB) == 0)
    });
    Ok(())
}

fn hba_global_init(ctrl: &Controller, dev: u64, bar: u64) -> Result<(u32, u32), i32> {
    enable_ahci(dev, bar)?;
    let vs = mmio_read(dev, bar, HBA_VS)?;
    if vs == u32::MAX {
        return Err(ENODEV);
    }
    let cap2 = if vs >= 0x0001_0200 {
        mmio_read(dev, bar, HBA_CAP2)?
    } else {
        0
    };
    bios_handoff(dev, bar, cap2)?;
    let cap = mmio_read(dev, bar, HBA_CAP)?;
    let raw_pi = mmio_read(dev, bar, HBA_PI)?;
    let port_map = codec::effective_port_map(cap, vs, raw_pi);
    let saved_pi = if raw_pi == 0 { port_map } else { raw_pi };
    let bar_len = ctrl.bar_len.load(Ordering::Relaxed);
    let mut saved_cmd = [0u32; 32];
    for (n, slot) in saved_cmd.iter_mut().enumerate() {
        if port_map & (1u32 << n) != 0 && codec::port_off(n as u8) + PORT_CMD + 4 <= bar_len {
            *slot = mmio_read(dev, bar, codec::port_off(n as u8) + PORT_CMD)? & CMD_CAP_MASK;
        }
    }
    enable_ahci(dev, bar)?;
    let ghc = mmio_read(dev, bar, HBA_GHC)?;
    if ghc & GHC_HR == 0 {
        mmio_write(dev, bar, HBA_GHC, ghc | GHC_HR)?;
        let _ = mmio_read(dev, bar, HBA_GHC);
    }
    if !wait_until(1_000, || {
        mmio_read(dev, bar, HBA_GHC).map_or(false, |v| v & GHC_HR == 0)
    }) {
        return Err(ETIMEDOUT);
    }
    enable_ahci(dev, bar)?;
    mmio_write(dev, bar, HBA_CAP, cap)?;
    if cap2 != 0 {
        mmio_write(dev, bar, HBA_CAP2, cap2)?;
    }
    mmio_write(dev, bar, HBA_PI, saved_pi)?;
    let _ = mmio_read(dev, bar, HBA_PI);
    for (n, &bits) in saved_cmd.iter().enumerate() {
        if port_map & (1u32 << n) != 0 && codec::port_off(n as u8) + PORT_CMD + 4 <= bar_len {
            mmio_write(dev, bar, codec::port_off(n as u8) + PORT_CMD, bits)?;
        }
    }
    let is = mmio_read(dev, bar, HBA_IS)?;
    mmio_write(dev, bar, HBA_IS, is)?;
    let ghc = mmio_read(dev, bar, HBA_GHC)?;
    mmio_write(dev, bar, HBA_GHC, (ghc | GHC_AE) & !GHC_IE)?;
    Ok((cap, port_map))
}

/// Stop a port's engine + FIS receive (Linux `ahci_stop_engine` /
/// `ahci_stop_fis_rx`). Required before CLB/FB reprogramming or
/// releasing the memory they point at.
fn port_idle(dev: u64, bar: u64, port: u8) -> Result<(), i32> {
    let off = codec::port_off(port);
    let cmd = mmio_read(dev, bar, off + PORT_CMD)?;
    if cmd == u32::MAX {
        return Err(ENODEV);
    }
    if cmd & (CMD_ST | CMD_CR) != 0 {
        mmio_write(dev, bar, off + PORT_CMD, cmd & !CMD_ST)?;
        if !wait_until(500, || {
            mmio_read(dev, bar, off + PORT_CMD).map_or(false, |v| v & CMD_CR == 0)
        }) {
            return Err(ETIMEDOUT);
        }
    }
    let cmd = mmio_read(dev, bar, off + PORT_CMD)?;
    if cmd & (CMD_FRE | CMD_FR) != 0 {
        mmio_write(dev, bar, off + PORT_CMD, cmd & !CMD_FRE)?;
        if !wait_until(1_000, || {
            mmio_read(dev, bar, off + PORT_CMD).map_or(false, |v| v & CMD_FR == 0)
        }) {
            return Err(ETIMEDOUT);
        }
    }
    Ok(())
}

fn port_clear_pending(dev: u64, bar: u64, port: u8) -> Result<(), i32> {
    let off = codec::port_off(port);
    let serr = mmio_read(dev, bar, off + PORT_SERR)?;
    mmio_write(dev, bar, off + PORT_SERR, serr)?;
    mmio_write(dev, bar, off + PORT_IS, u32::MAX)?;
    mmio_write(dev, bar, HBA_IS, 1u32 << port)
}

fn port_program_scratch(ctrl: &Controller, dev: u64, bar: u64, port: u8) -> Result<(), i32> {
    let off = codec::port_off(port);
    let base = ctrl.scratch_addr.load(Ordering::Relaxed);
    let clb = base + OFF_CMD_LIST;
    let fb = base + OFF_FIS_RECV;
    if ctrl.cap.load(Ordering::Relaxed) & CAP_S64A != 0 {
        mmio_write(dev, bar, off + 0x04, (clb >> 32) as u32)?;
        mmio_write(dev, bar, off + 0x0C, (fb >> 32) as u32)?;
    }
    mmio_write(dev, bar, off, clb as u32)?;
    mmio_write(dev, bar, off + 0x08, fb as u32)
}

/// Linux `sata_link_hardreset` + debounce. Returns link-up (DET=3).
fn link_hardreset(dev: u64, bar: u64, port: u8) -> Result<bool, i32> {
    let off = codec::port_off(port);
    let sctl = mmio_read(dev, bar, off + PORT_SCTL)?;
    mmio_write(dev, bar, off + PORT_SCTL, (sctl & 0x0F0) | 0x301)?;
    let _ = mmio_read(dev, bar, off + PORT_SCTL);
    sleep_ms(1);
    let mut tries = 5;
    loop {
        let sctl = mmio_read(dev, bar, off + PORT_SCTL)?;
        mmio_write(dev, bar, off + PORT_SCTL, (sctl & 0x0F0) | 0x300)?;
        sleep_ms(200);
        let sctl = mmio_read(dev, bar, off + PORT_SCTL)?;
        tries -= 1;
        if sctl & 0xF0F == 0x300 || tries == 0 {
            break;
        }
    }
    // SAFETY: monotonic clock export.
    let start = unsafe { narf_monotonic_ns() };
    let mut last = mmio_read(dev, bar, off + PORT_SSTS)? & 0xF;
    // SAFETY: as above.
    let mut stable_since = unsafe { narf_monotonic_ns() };
    let det = loop {
        sleep_ms(5);
        let cur = mmio_read(dev, bar, off + PORT_SSTS)? & 0xF;
        // SAFETY: as above.
        let now = unsafe { narf_monotonic_ns() };
        if cur != last {
            last = cur;
            stable_since = now;
        } else if cur != 1 && now.wrapping_sub(stable_since) >= 100_000_000 {
            break cur;
        }
        if now.wrapping_sub(start) >= 2_000_000_000 {
            break cur;
        }
    };
    let serr = mmio_read(dev, bar, off + PORT_SERR)?;
    mmio_write(dev, bar, off + PORT_SERR, serr)?;
    Ok(det == 3)
}

fn port_bring_up(ctrl: &Controller, dev: u64, bar: u64, port: u8) -> PortKind {
    let off = codec::port_off(port);
    if port_idle(dev, bar, port).is_err() {
        return PortKind::None;
    }
    let _ = port_clear_pending(dev, bar, port);
    let scratch = ctrl.scratch.load(Ordering::Relaxed);
    let _ = dma_zero(dev, scratch, OFF_FIS_RECV, 256);
    let _ = dma_write(dev, scratch, OFF_FIS_RECV + 0x42, &[TFD_BSY as u8]);
    if port_program_scratch(ctrl, dev, bar, port).is_err() {
        return PortKind::None;
    }
    let cmd = match mmio_read(dev, bar, off + PORT_CMD) {
        Ok(v) => v,
        Err(_) => return PortKind::None,
    };
    if mmio_write(dev, bar, off + PORT_CMD, cmd | CMD_FRE).is_err() {
        return PortKind::None;
    }
    let mut cmd = match mmio_read(dev, bar, off + PORT_CMD) {
        Ok(v) => v & !CMD_ICC_MASK,
        Err(_) => return PortKind::None,
    };
    if ctrl.cap.load(Ordering::Relaxed) & CAP_SSS != 0 {
        cmd |= CMD_SUD;
        let _ = mmio_write(dev, bar, off + PORT_CMD, cmd);
    }
    let _ = mmio_write(dev, bar, off + PORT_CMD, cmd | CMD_ICC_ACTIVE);
    let kind = match link_hardreset(dev, bar, port) {
        Ok(true) => {
            let mut absent = false;
            let ready = wait_until(5_000, || match mmio_read(dev, bar, off + PORT_TFD) {
                Ok(tfd) => {
                    let st = tfd & 0xFF;
                    if st == 0xFF {
                        absent = true;
                        return true;
                    }
                    st & TFD_BSY == 0
                }
                Err(_) => true,
            });
            if absent || !ready {
                PortKind::None
            } else {
                let sig = mmio_read(dev, bar, off + PORT_SIG).unwrap_or(0);
                let ssts = mmio_read(dev, bar, off + PORT_SSTS).unwrap_or(0);
                codec::classify(sig, ssts)
            }
        }
        _ => PortKind::None,
    };
    let _ = port_idle(dev, bar, port);
    let _ = port_clear_pending(dev, bar, port);
    let _ = mmio_write(dev, bar, off + PORT_IE, 0);
    kind
}

/// Issue one ATA command through slot 0, poll PORT_CI. Caller
/// holds the busy gate; the port is left stopped.
#[allow(clippy::too_many_arguments)]
fn issue_command(
    ctrl: &Controller,
    dev: u64,
    bar: u64,
    port: u8,
    opcode: u8,
    lba: u64,
    count: u16,
    write: bool,
    data_addr: u64,
    data_bytes: u32,
) -> Result<(), i32> {
    let off = codec::port_off(port);
    port_idle(dev, bar, port)?;
    let scratch = ctrl.scratch.load(Ordering::Relaxed);
    let base = ctrl.scratch_addr.load(Ordering::Relaxed);
    dma_zero(dev, scratch, 0, OFF_IDENTIFY)?;
    let prdt_len = u16::from(data_bytes != 0);
    dma_write(
        dev,
        scratch,
        OFF_CMD_LIST,
        &codec::cmd_list_entry(write, prdt_len, base + OFF_CMD_TBL),
    )?;
    dma_write(
        dev,
        scratch,
        OFF_CMD_TBL,
        &codec::fis_h2d(opcode, lba, count),
    )?;
    if data_bytes != 0 {
        dma_write(
            dev,
            scratch,
            OFF_CMD_TBL + 0x80,
            &codec::prdt_entry(data_addr, data_bytes),
        )?;
    }
    port_program_scratch(ctrl, dev, bar, port)?;
    port_clear_pending(dev, bar, port)?;
    let cmd = mmio_read(dev, bar, off + PORT_CMD)?;
    mmio_write(dev, bar, off + PORT_CMD, cmd | CMD_FRE)?;
    if !wait_until(5_000, || {
        mmio_read(dev, bar, off + PORT_TFD).map_or(false, |tfd| tfd & (TFD_BSY | TFD_DRQ) == 0)
    }) {
        let _ = port_idle(dev, bar, port);
        return Err(ETIMEDOUT);
    }
    let cmd = mmio_read(dev, bar, off + PORT_CMD)?;
    mmio_write(dev, bar, off + PORT_CMD, cmd | CMD_ST)?;
    mmio_write(dev, bar, off + PORT_CI, 1)?;
    let mut errored = false;
    let done = wait_until(10_000, || match mmio_read(dev, bar, off + PORT_CI) {
        Ok(ci) => {
            if mmio_read(dev, bar, off + PORT_TFD).map_or(false, |tfd| tfd & TFD_ERR != 0) {
                errored = true;
                return true;
            }
            ci & 1 == 0
        }
        Err(_) => true,
    });
    if errored {
        let _ = port_idle(dev, bar, port);
        let _ = port_clear_pending(dev, bar, port);
        return Err(EIO);
    }
    if !done {
        // The HBA may still DMA into the buffers: poison the
        // controller; teardown retains the DMA.
        ctrl.ready.store(false, Ordering::Release);
        return Err(ETIMEDOUT);
    }
    port_idle(dev, bar, port)
}

fn identify(ctrl: &Controller, dev: u64, bar: u64, port: u8) -> Result<codec::Identify, i32> {
    let base = ctrl.scratch_addr.load(Ordering::Relaxed);
    issue_command(
        ctrl,
        dev,
        bar,
        port,
        ATA_IDENTIFY,
        0,
        0,
        false,
        base + OFF_IDENTIFY,
        512,
    )?;
    let scratch = ctrl.scratch.load(Ordering::Relaxed);
    let mut id = [0u8; 512];
    // SAFETY: `id` is a writable local; the kernel checks the range.
    let rc = unsafe { narf_dma_read(dev, scratch, OFF_IDENTIFY, id.as_mut_ptr(), id.len()) };
    if rc != 0 {
        return Err(rc);
    }
    codec::parse_identify(&id).ok_or(ENODEV)
}

fn run_request(
    ctrl: &Controller,
    port: u8,
    request: u64,
    op: u32,
    lba: u64,
    count: u32,
) -> Result<(), i32> {
    let dev = ctrl.dev.load(Ordering::Relaxed);
    let bar = ctrl.bar.load(Ordering::Relaxed);
    if op == BLK_FLUSH {
        let bit = 1u32 << port;
        let opcode = if ctrl.flush_ext.load(Ordering::Relaxed) & bit != 0 {
            ATA_FLUSH_CACHE_EXT
        } else if ctrl.flush_plain.load(Ordering::Relaxed) & bit != 0 {
            ATA_FLUSH_CACHE
        } else {
            return Ok(());
        };
        return issue_command(ctrl, dev, bar, port, opcode, 0, 0, false, 0, 0);
    }
    let lba_size = u64::from(ctrl.lba_size[port as usize].load(Ordering::Relaxed));
    let capacity = ctrl.capacity[port as usize].load(Ordering::Relaxed);
    let len = u64::from(count) * lba_size;
    if count == 0 || count > 0xFFFF || len > DATA_LEN {
        return Err(EINVAL);
    }
    match lba.checked_add(u64::from(count)) {
        Some(end) if end <= capacity => {}
        _ => return Err(EINVAL),
    }
    let opcode = match op {
        BLK_READ => ATA_READ_DMA_EXT,
        BLK_WRITE => ATA_WRITE_DMA_EXT,
        _ => return Err(EINVAL),
    };
    let data = ctrl.data.load(Ordering::Relaxed);
    if op == BLK_WRITE {
        // SAFETY: kernel export; checks request and DMA range.
        let rc = unsafe { narf_blk_copy_in(dev, request, data, 0, 0, len as usize) };
        if rc != 0 {
            return Err(rc);
        }
    }
    issue_command(
        ctrl,
        dev,
        bar,
        port,
        opcode,
        lba,
        count as u16,
        op == BLK_WRITE,
        ctrl.data_addr.load(Ordering::Relaxed),
        len as u32,
    )?;
    if op == BLK_READ {
        // SAFETY: as above.
        let rc = unsafe { narf_blk_copy_out(dev, request, data, 0, 0, len as usize) };
        if rc != 0 {
            return Err(rc);
        }
    }
    Ok(())
}

/// Cookie is `slot * 32 + port`, minted at publish, never recycled.
extern "C" fn on_request(cookie: u64, request: u64, op: u32, lba: u64, count: u32) -> i32 {
    let slot = (cookie / 32) as usize;
    let port = (cookie % 32) as u8;
    let Some(ctrl) = CONTROLLERS.get(slot) else {
        return ENODEV;
    };
    if !ctrl.ready.load(Ordering::Acquire)
        || ctrl.published.load(Ordering::Acquire) & (1u32 << port) == 0
    {
        return ENODEV;
    }
    if ctrl
        .busy
        .compare_exchange(false, true, Ordering::Acquire, Ordering::Relaxed)
        .is_err()
    {
        return EBUSY;
    }
    let result = if ctrl.ready.load(Ordering::Acquire)
        && ctrl.published.load(Ordering::Acquire) & (1u32 << port) != 0
    {
        run_request(ctrl, port, request, op, lba, count)
    } else {
        Err(ENODEV)
    };
    ctrl.busy.store(false, Ordering::Release);
    result.map_or_else(|rc| rc, |()| 0)
}

fn reserve(dev: u64) -> Result<usize, i32> {
    if dev == 0 {
        return Err(EINVAL);
    }
    for (slot, ctrl) in CONTROLLERS.iter().enumerate() {
        match ctrl
            .dev
            .compare_exchange(0, dev, Ordering::AcqRel, Ordering::Acquire)
        {
            Ok(_) => return Ok(slot),
            Err(existing) if existing == dev => return Err(EBUSY),
            Err(_) => {}
        }
    }
    Err(ENOSPC)
}

fn stop_controller(ctrl: &Controller, shutdown: bool) -> Result<(), i32> {
    let ready = ctrl.ready.swap(false, Ordering::AcqRel);
    if !ctrl.dma_published.load(Ordering::Acquire) {
        return Ok(());
    }
    if ctrl
        .busy
        .compare_exchange(false, true, Ordering::Acquire, Ordering::Relaxed)
        .is_err()
    {
        return Err(EBUSY);
    }
    let dev = ctrl.dev.load(Ordering::Relaxed);
    let bar = ctrl.bar.load(Ordering::Relaxed);
    let result = (|| {
        if shutdown && ready {
            let published = ctrl.published.load(Ordering::Relaxed);
            for port in 0..32u8 {
                if published & (1u32 << port) != 0 {
                    let _ = run_request(ctrl, port, 0, BLK_FLUSH, 0, 0);
                }
            }
        }
        let port_map = ctrl.port_map.load(Ordering::Relaxed);
        let mut stopped = true;
        for port in 0..32u8 {
            if port_map & (1u32 << port) != 0 && port_idle(dev, bar, port).is_err() {
                stopped = false;
            }
        }
        if let Ok(ghc) = mmio_read(dev, bar, HBA_GHC) {
            let _ = mmio_write(dev, bar, HBA_GHC, ghc & !GHC_IE);
        }
        if !stopped {
            return Err(EBUSY);
        }
        // SAFETY: every port acknowledged stop before this handoff.
        let rc = unsafe { narf_dma_retain_on_teardown(dev, 0) };
        if rc != 0 {
            return Err(rc);
        }
        ctrl.dma_published.store(false, Ordering::Release);
        Ok(())
    })();
    ctrl.busy.store(false, Ordering::Release);
    result
}

extern "C" fn remove(cookie: u64) -> i32 {
    CONTROLLERS.get(cookie as usize).map_or(ENODEV, |ctrl| {
        stop_controller(ctrl, false).map_or_else(|rc| rc, |()| 0)
    })
}

extern "C" fn shutdown(cookie: u64, _state: u32) -> i32 {
    CONTROLLERS.get(cookie as usize).map_or(ENODEV, |ctrl| {
        stop_controller(ctrl, true).map_or_else(|rc| rc, |()| 0)
    })
}

fn probe(ctrl: &Controller, slot: usize, dev: u64) -> i32 {
    // SAFETY: kernel export; `dev` is this probe's call-gated token.
    if unsafe { narf_pci_prepare_probe(dev) } != 0 {
        return EIO;
    }
    // SAFETY: the prepared context exclusively owns this function.
    if unsafe { narf_pci_enable(dev, PCI_CMD_MEM_SPACE | PCI_CMD_BUS_MASTER) } != 0 {
        return EIO;
    }
    // SAFETY: kernel export; BAR5 (ABAR) belongs to `dev`.
    let bar = unsafe { narf_bar_map(dev, ABAR_BAR) };
    if bar == 0 {
        return EIO;
    }
    let mut bar_len = 0u64;
    // SAFETY: `bar_len` is a writable local.
    if unsafe { narf_bar_len(dev, bar, &mut bar_len) } != 0 || bar_len < 0x100 {
        return ENODEV;
    }
    ctrl.bar.store(bar, Ordering::Relaxed);
    ctrl.bar_len.store(bar_len, Ordering::Relaxed);
    let (cap, port_map) = match hba_global_init(ctrl, dev, bar) {
        Ok(v) => v,
        Err(rc) => {
            log(b"ahci(.ko): HBA bring-up failed\n");
            return rc;
        }
    };
    ctrl.cap.store(cap, Ordering::Relaxed);
    ctrl.port_map.store(port_map, Ordering::Relaxed);
    if port_map == 0 {
        return ENODEV;
    }
    // Scratch only once a real HBA answered; retained before its
    // address is published to any port.
    let scratch = match dma_alloc(dev, SCRATCH_LEN) {
        Ok(h) => h,
        Err(rc) => return rc,
    };
    let scratch_addr = match dma_addr(dev, scratch, 0) {
        Ok(a) => a,
        Err(rc) => return rc,
    };
    if cap & CAP_S64A == 0 && scratch_addr + SCRATCH_LEN > 1u64 << 32 {
        log(b"ahci(.ko): 32-bit HBA, scratch above 4 GiB; refusing\n");
        return ENODEV;
    }
    ctrl.scratch.store(scratch, Ordering::Relaxed);
    ctrl.scratch_addr.store(scratch_addr, Ordering::Relaxed);
    // SAFETY: retain before exposing DMA addresses to this HBA.
    let retain = unsafe { narf_dma_retain_on_teardown(dev, 1) };
    if retain != 0 {
        return retain;
    }
    ctrl.dma_published.store(true, Ordering::Release);

    let mut disks = [(
        0u8,
        codec::Identify {
            sectors: 0,
            lba48: false,
            logical_sector_size: 512,
            write_cache_enabled: false,
            flush_cache: false,
            flush_cache_ext: false,
        },
    ); 32];
    let mut n_disks = 0usize;
    for port in 0..32u8 {
        if port_map & (1u32 << port) == 0 || codec::port_off(port) + PORT_CI + 4 > bar_len {
            continue;
        }
        if port_bring_up(ctrl, dev, bar, port) != PortKind::Sata {
            continue;
        }
        match identify(ctrl, dev, bar, port) {
            Ok(id) if id.lba48 => {
                disks[n_disks] = (port, id);
                n_disks += 1;
            }
            Ok(_) => log(b"ahci(.ko): LBA28-only disk not published\n"),
            Err(_) => log(b"ahci(.ko): IDENTIFY failed on a SATA port\n"),
        }
    }
    if n_disks == 0 {
        log(b"ahci(.ko): no ATA disk on any implemented port\n");
        return ENODEV;
    }
    // Lazy bulk buffer: only with a publishable disk.
    let data = match dma_alloc(dev, DATA_LEN) {
        Ok(h) => h,
        Err(rc) => return rc,
    };
    let data_addr = match dma_addr(dev, data, 0) {
        Ok(a) => a,
        Err(rc) => return rc,
    };
    if cap & CAP_S64A == 0 && data_addr + DATA_LEN > 1u64 << 32 {
        log(b"ahci(.ko): 32-bit HBA, data buffer above 4 GiB; refusing\n");
        return ENODEV;
    }
    ctrl.data.store(data, Ordering::Relaxed);
    ctrl.data_addr.store(data_addr, Ordering::Relaxed);

    // SAFETY: callbacks retained by the owner of this probe token.
    if unsafe { narf_pci_register_remove(dev, remove as *const () as usize, slot as u64) } != 0 {
        return EIO;
    }
    // SAFETY: same lifetime as the remove callback.
    if unsafe { narf_pci_register_shutdown(dev, shutdown as *const () as usize, slot as u64) } != 0
    {
        return EIO;
    }
    ctrl.ready.store(true, Ordering::Release);

    let mut published_any = false;
    for &(port, id) in &disks[..n_disks] {
        ctrl.capacity[port as usize].store(id.sectors, Ordering::Relaxed);
        ctrl.lba_size[port as usize].store(id.logical_sector_size, Ordering::Relaxed);
        if id.flush_cache_ext {
            ctrl.flush_ext.fetch_or(1u32 << port, Ordering::Relaxed);
        }
        if id.flush_cache {
            ctrl.flush_plain.fetch_or(1u32 << port, Ordering::Relaxed);
        }
        let flags = if id.write_cache_enabled {
            BLK_FLAG_VOLATILE_CACHE
        } else {
            0
        };
        let geometry = [
            u64::from(id.logical_sector_size),
            id.sectors,
            DATA_LEN / u64::from(id.logical_sector_size),
            flags,
        ];
        let mut name = *b"sata00";
        let mut rc = EEXIST;
        let mut name_len = 0;
        for n in 0..64u8 {
            name = if n < 10 {
                [b's', b'a', b't', b'a', b'0' + n, 0]
            } else {
                [b's', b'a', b't', b'a', b'0' + n / 10, b'0' + n % 10]
            };
            name_len = if n < 10 { 5 } else { 6 };
            // SAFETY: locals live for the call; `on_request` stays
            // mapped until the kernel retires the disk at unload.
            rc = unsafe {
                narf_blk_register(
                    dev,
                    name.as_ptr(),
                    name_len,
                    geometry.as_ptr(),
                    on_request as *const () as usize,
                    (slot * 32 + port as usize) as u64,
                )
            };
            if rc != EEXIST {
                break;
            }
        }
        if rc != 0 {
            log(b"ahci(.ko): disk registration failed\n");
            continue;
        }
        ctrl.published.fetch_or(1u32 << port, Ordering::Release);
        published_any = true;
        log(b"ahci(.ko): polled SATA disk live, registered ");
        if let Some(name) = name.get(..name_len) {
            log(name);
        }
        log(b"\n");
    }
    if !published_any {
        ctrl.ready.store(false, Ordering::Release);
        return EIO;
    }
    0
}

extern "C" fn probe_c(dev: u64, _reserved: u64) -> i32 {
    let slot = match reserve(dev) {
        Ok(slot) => slot,
        Err(rc) => return rc,
    };
    let Some(ctrl) = CONTROLLERS.get(slot) else {
        return ENOSPC;
    };
    let rc = probe(ctrl, slot, dev);
    if rc != 0 {
        let _ = stop_controller(ctrl, false);
        ctrl.ready.store(false, Ordering::Release);
    }
    rc
}

pub fn register() -> i32 {
    const NAME: &[u8] = b"ahci-module";
    // SAFETY: `NAME` is 'static; `probe_c` is a valid extern "C" fn.
    // Class 01:06:01 is Linux ahci's generic class entry.
    unsafe {
        narf_register_pci_class_driver(
            NAME.as_ptr(),
            NAME.len(),
            0x01,
            0x06,
            0x01,
            probe_c as *const () as usize,
        )
    }
}

pub fn exit() {
    for ctrl in &CONTROLLERS {
        let _ = stop_controller(ctrl, true);
    }
}
