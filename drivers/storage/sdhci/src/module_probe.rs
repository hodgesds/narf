// SPDX-License-Identifier: GPL-2.0-or-later
// SPDX-FileCopyrightText: NARF contributors
// Linux kernel credits: see LICENSES.md.

//! Loadable-module SDHCI driver: a polled SD host that publishes
//! the inserted SD card as a module-backed disk (`sd<N>`).
//!
//! Everything goes through KSYMTAB exports (`modules/src/kabi.rs`);
//! a module build links no kernel crate, and cargo narf's `nm -u`
//! gate enforces it. The probe resets the host, powers the slot at
//! 3.3 V, runs the SD identification sequence at the 400 kHz init
//! clock (CMD0 / CMD8 / ACMD41 / CMD2 / CMD3 / CMD9 / CMD7 /
//! CMD16, as the built-in driver does), raises the clock to
//! default-speed 25 MHz, and registers the card with
//! `narf_blk_register`. Requests move one 512-byte block at a time
//! through the Buffer Data Port (CMD17 / CMD24 PIO) and cross the
//! module boundary with `narf_blk_fill` / `narf_blk_fetch`, so
//! this driver allocates no DMA at all. A 1 ms poller callback
//! services card insertion/removal at 500 ms cadence.
//!
//! Scope, honestly: SD cards only, 1-bit bus, default speed, PIO.
//! eMMC (CMD1/EXT_CSD), 4-bit/UHS negotiation, SDMA/ADMA2, IRQ
//! completion and runtime PM stay built-in-driver features; an
//! eMMC card in the slot is refused, never misidentified as SD.
//! There is no block unregister export, so a removed card's disk
//! stays registered but every request fails `-ENODEV` until the
//! same card (CID + capacity match) is reinserted; a different
//! card is refused until unload rather than served under the old
//! geometry.

use core::sync::atomic::{AtomicBool, AtomicU32, AtomicU64, Ordering};

use crate::codec;

// SDHCI registers (3.00 §2), BAR0 offsets.
const REG_BLOCK_SIZE: u64 = 0x04;
const REG_BLOCK_COUNT: u64 = 0x06;
const REG_ARGUMENT: u64 = 0x08;
const REG_TRANSFER_MODE: u64 = 0x0C;
const REG_COMMAND: u64 = 0x0E;
const REG_RESPONSE_0: u64 = 0x10;
const REG_BUFFER_PORT: u64 = 0x20;
const REG_PRESENT_STATE: u64 = 0x24;
const REG_HOST_CONTROL_1: u64 = 0x28;
const REG_POWER_CONTROL: u64 = 0x29;
const REG_CLOCK_CONTROL: u64 = 0x2C;
const REG_TIMEOUT_CTRL: u64 = 0x2E;
const REG_SOFT_RESET: u64 = 0x2F;
const REG_NORMAL_INT_STS: u64 = 0x30;
const REG_ERROR_INT_STS: u64 = 0x32;
const REG_NORMAL_INT_EN: u64 = 0x34;
const REG_ERROR_INT_EN: u64 = 0x36;
const REG_NORMAL_INT_SIGNAL_EN: u64 = 0x38;
const REG_ERROR_INT_SIGNAL_EN: u64 = 0x3A;
const REG_CAPABILITIES: u64 = 0x40;
const REG_HOST_VERSION: u64 = 0xFE;

const SRST_ALL: u8 = 1 << 0;
const SRST_CMD: u8 = 1 << 1;
const SRST_DAT: u8 = 1 << 2;
const CLK_INTERNAL_EN: u16 = 1 << 0;
const CLK_INTERNAL_STABLE: u16 = 1 << 1;
const CLK_SD_EN: u16 = 1 << 2;
const POWER_ON: u8 = 1 << 0;
const POWER_3V3: u8 = 0b111 << 1;
const PSTATE_CMD_INHIBIT: u32 = 1 << 0;
const PSTATE_DAT_INHIBIT: u32 = 1 << 1;
const PSTATE_CARD_INSERTED: u32 = 1 << 16;
const PSTATE_CARD_STATE_STABLE: u32 = 1 << 17;
const NIS_CMD_COMPLETE: u16 = 1 << 0;
const NIS_TRANSFER_COMPLETE: u16 = 1 << 1;
const NIS_BUFFER_WRITE_READY: u16 = 1 << 4;
const NIS_BUFFER_READ_READY: u16 = 1 << 5;
const NIS_ERROR: u16 = 1 << 15;
const TM_DATA_DIR_READ: u16 = 1 << 4;
const HC_4BIT_BUS: u8 = 1 << 1;
const HC_DMA_MASK: u8 = 0x18;

const INIT_CLOCK_HZ: u32 = 400_000;
const DATA_CLOCK_HZ: u32 = 25_000_000;
const MAX_BLOCKS: u64 = 64;

const EIO: i32 = -5;
const EBUSY: i32 = -16;
const EEXIST: i32 = -17;
const ENODEV: i32 = -19;
const EINVAL: i32 = -22;
const ENOSPC: i32 = -28;
const ETIMEDOUT: i32 = -110;

const BLK_READ: u32 = 0;
const BLK_WRITE: u32 = 1;
const BLK_FLUSH: u32 = 2;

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
    fn narf_spawn_poller(dev: u64, callback: usize, cookie: u64) -> i32;
    fn narf_bar_map(dev: u64, bar_idx: u8) -> u64;
    fn narf_bar_len(dev: u64, bar: u64, out_len: *mut u64) -> i32;
    fn narf_mmio_read8(dev: u64, bar: u64, off: u64, out: *mut u8) -> i32;
    fn narf_mmio_write8(dev: u64, bar: u64, off: u64, value: u8) -> i32;
    fn narf_mmio_read16(dev: u64, bar: u64, off: u64, out: *mut u16) -> i32;
    fn narf_mmio_write16(dev: u64, bar: u64, off: u64, value: u16) -> i32;
    fn narf_mmio_read32(dev: u64, bar: u64, off: u64, out: *mut u32) -> i32;
    fn narf_mmio_write32(dev: u64, bar: u64, off: u64, value: u32) -> i32;
    fn narf_blk_register(
        dev: u64,
        name: *const u8,
        name_len: usize,
        geometry: *const u64,
        request: usize,
        cookie: u64,
    ) -> i32;
    fn narf_blk_fill(dev: u64, request: u64, req_off: usize, src: *const u8, len: usize) -> i32;
    fn narf_blk_fetch(dev: u64, request: u64, req_off: usize, dst: *mut u8, len: usize) -> i32;
}

struct Controller {
    dev: AtomicU64,
    bar: AtomicU64,
    /// Published identity: CID words, capacity, addressing mode.
    cid: [AtomicU32; 4],
    capacity_blocks: AtomicU64,
    rca: AtomicU32,
    ccs: AtomicBool,
    published: AtomicBool,
    card_ready: AtomicBool,
    poll_ticks: AtomicU32,
    busy: AtomicBool,
    ready: AtomicBool,
}

impl Controller {
    const fn new() -> Self {
        Self {
            dev: AtomicU64::new(0),
            bar: AtomicU64::new(0),
            cid: [const { AtomicU32::new(0) }; 4],
            capacity_blocks: AtomicU64::new(0),
            rca: AtomicU32::new(0),
            ccs: AtomicBool::new(false),
            published: AtomicBool::new(false),
            card_ready: AtomicBool::new(false),
            poll_ticks: AtomicU32::new(0),
            busy: AtomicBool::new(false),
            ready: AtomicBool::new(false),
        }
    }
}

/// Slots are never recycled while module text is live, so a stale
/// cookie (disk, poller, remove, shutdown) can never reach a newer
/// controller reusing the index.
const MAX_CONTROLLERS: usize = 8;
static CONTROLLERS: [Controller; MAX_CONTROLLERS] = [const { Controller::new() }; MAX_CONTROLLERS];

fn log(msg: &[u8]) {
    // SAFETY: `msg` is live for the call.
    unsafe {
        let _ = narf_printk(msg.as_ptr(), msg.len());
    }
}

fn sleep_ms(ms: u64) {
    // SAFETY: bounded delay export (ticks the sleep pumps).
    unsafe {
        let _ = narf_udelay(ms.min(1_000) * 1_000_000);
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

fn read8(dev: u64, bar: u64, off: u64) -> Result<u8, i32> {
    let mut v = 0u8;
    // SAFETY: kernel validates context/BAR bounds; writable local.
    match unsafe { narf_mmio_read8(dev, bar, off, &mut v) } {
        0 => Ok(v),
        rc => Err(rc),
    }
}
fn write8(dev: u64, bar: u64, off: u64, v: u8) -> Result<(), i32> {
    // SAFETY: as `read8`.
    match unsafe { narf_mmio_write8(dev, bar, off, v) } {
        0 => Ok(()),
        rc => Err(rc),
    }
}
fn read16(dev: u64, bar: u64, off: u64) -> Result<u16, i32> {
    let mut v = 0u16;
    // SAFETY: as `read8`.
    match unsafe { narf_mmio_read16(dev, bar, off, &mut v) } {
        0 => Ok(v),
        rc => Err(rc),
    }
}
fn write16(dev: u64, bar: u64, off: u64, v: u16) -> Result<(), i32> {
    // SAFETY: as `read8`.
    match unsafe { narf_mmio_write16(dev, bar, off, v) } {
        0 => Ok(()),
        rc => Err(rc),
    }
}
fn read32(dev: u64, bar: u64, off: u64) -> Result<u32, i32> {
    let mut v = 0u32;
    // SAFETY: as `read8`.
    match unsafe { narf_mmio_read32(dev, bar, off, &mut v) } {
        0 => Ok(v),
        rc => Err(rc),
    }
}
fn write32(dev: u64, bar: u64, off: u64, v: u32) -> Result<(), i32> {
    // SAFETY: as `read8`.
    match unsafe { narf_mmio_write32(dev, bar, off, v) } {
        0 => Ok(()),
        rc => Err(rc),
    }
}

fn clear_status(dev: u64, bar: u64) -> Result<(), i32> {
    write16(dev, bar, REG_NORMAL_INT_STS, 0xFFFF)?;
    write16(dev, bar, REG_ERROR_INT_STS, 0xFFFF)
}

/// Wait for any of `want` normal-status bits; consume and return
/// them. Error summary consumes the error status too.
fn wait_status(dev: u64, bar: u64, want: u16, timeout_ms: u64) -> Result<u16, i32> {
    let arrived = wait_until(timeout_ms, || {
        read16(dev, bar, REG_NORMAL_INT_STS).map_or(false, |nis| nis & want != 0)
    });
    if !arrived {
        return Err(ETIMEDOUT);
    }
    let nis = read16(dev, bar, REG_NORMAL_INT_STS)? & want;
    write16(dev, bar, REG_NORMAL_INT_STS, nis)?;
    if nis & NIS_ERROR != 0 {
        let _ = read16(dev, bar, REG_ERROR_INT_STS);
        write16(dev, bar, REG_ERROR_INT_STS, 0xFFFF)?;
        return Err(EIO);
    }
    Ok(nis)
}

fn wait_idle(dev: u64, bar: u64, with_data: bool) -> Result<(), i32> {
    let mask = if with_data {
        PSTATE_CMD_INHIBIT | PSTATE_DAT_INHIBIT
    } else {
        PSTATE_CMD_INHIBIT
    };
    if wait_until(1_000, || {
        read32(dev, bar, REG_PRESENT_STATE).map_or(false, |p| p & mask == 0)
    }) {
        Ok(())
    } else {
        Err(ETIMEDOUT)
    }
}

/// Issue one SD command and poll command-complete. Returns the
/// low response word; R2 callers read all four response registers.
fn cmd(
    dev: u64,
    bar: u64,
    idx: u8,
    arg: u32,
    resp_kind: u16,
    transfer: Option<u16>,
) -> Result<u32, i32> {
    wait_idle(dev, bar, transfer.is_some())?;
    clear_status(dev, bar)?;
    if let Some(tm) = transfer {
        write16(dev, bar, REG_BLOCK_SIZE, 512)?;
        write16(dev, bar, REG_BLOCK_COUNT, 1)?;
        write16(dev, bar, REG_TRANSFER_MODE, tm)?;
    }
    write32(dev, bar, REG_ARGUMENT, arg)?;
    write16(
        dev,
        bar,
        REG_COMMAND,
        codec::make_cmd(idx, resp_kind, transfer.is_some()),
    )?;
    wait_status(dev, bar, NIS_CMD_COMPLETE | NIS_ERROR, 1_000)?;
    read32(dev, bar, REG_RESPONSE_0)
}

fn read_response_136(dev: u64, bar: u64) -> Result<[u32; 4], i32> {
    let mut r = [0u32; 4];
    for (i, slot) in r.iter_mut().enumerate() {
        *slot = read32(dev, bar, REG_RESPONSE_0 + (i as u64) * 4)?;
    }
    Ok(r)
}

/// Program the SD clock to at most `target_hz` (built-in
/// `set_clock`): divider from the Capabilities base clock, or the
/// legacy 256 divider when the base is unreported.
fn set_clock(dev: u64, bar: u64, target_hz: u32) -> Result<(), i32> {
    let caps = read32(dev, bar, REG_CAPABILITIES)?;
    let spec = (read16(dev, bar, REG_HOST_VERSION)? & 0xFF) as u8;
    let base_hz = codec::caps_base_clock_hz(caps, spec);
    let div_word = if base_hz == 0 {
        codec::clock_control_word(256)
    } else {
        codec::clock_control_word(codec::clock_divisor(base_hz, target_hz, spec >= 2))
    };
    write16(dev, bar, REG_CLOCK_CONTROL, div_word | CLK_INTERNAL_EN)?;
    let _ = wait_until(150, || {
        read16(dev, bar, REG_CLOCK_CONTROL).map_or(false, |v| v & CLK_INTERNAL_STABLE != 0)
    });
    let v = read16(dev, bar, REG_CLOCK_CONTROL)?;
    write16(dev, bar, REG_CLOCK_CONTROL, v | CLK_SD_EN)
}

fn card_inserted(dev: u64, bar: u64, stable: bool) -> bool {
    let want = if stable {
        PSTATE_CARD_INSERTED | PSTATE_CARD_STATE_STABLE
    } else {
        PSTATE_CARD_INSERTED
    };
    read32(dev, bar, REG_PRESENT_STATE).map_or(false, |p| p & want == want)
}

struct CardInfo {
    cid: [u32; 4],
    capacity_blocks: u64,
    rca: u16,
    ccs: bool,
}

/// SD identification sequence at the init clock. An eMMC card does
/// not answer CMD55 and is refused with ENODEV, never misread.
fn identify(dev: u64, bar: u64) -> Result<CardInfo, i32> {
    set_clock(dev, bar, INIT_CLOCK_HZ)?;
    // 1-bit bus, PIO (DMA select bits clear).
    let hc = read8(dev, bar, REG_HOST_CONTROL_1)?;
    write8(
        dev,
        bar,
        REG_HOST_CONTROL_1,
        hc & !(HC_4BIT_BUS | HC_DMA_MASK),
    )?;

    cmd(dev, bar, 0, 0, codec::RESP_NONE, None)?;
    let if_cond_match = match cmd(dev, bar, 8, 0x1AA, codec::RESP_48, None) {
        Ok(r) => r & 0xFF == 0xAA,
        Err(_) => false,
    };
    // APP_CMD probe: eMMC ignores CMD55.
    if cmd(dev, bar, 55, 0, codec::RESP_48, None).is_err() {
        return Err(ENODEV);
    }
    let mut acmd41_arg = 0x4000_0000u32; // HCS
    if if_cond_match {
        acmd41_arg |= 0x0030_0000; // 3.3 V window
    }
    let mut ocr = 0u32;
    for _ in 0..1_000 {
        cmd(dev, bar, 55, 0, codec::RESP_48, None)?;
        ocr = cmd(dev, bar, 41, acmd41_arg, codec::RESP_48, None)?;
        if ocr & 0x8000_0000 != 0 {
            break;
        }
        sleep_ms(1);
    }
    if ocr & 0x8000_0000 == 0 {
        return Err(ETIMEDOUT);
    }
    let ccs = ocr & 0x4000_0000 != 0;

    cmd(dev, bar, 2, 0, codec::RESP_136, None)?;
    let cid = read_response_136(dev, bar)?;
    let r6 = cmd(dev, bar, 3, 0, codec::RESP_48, None)?;
    let rca = (r6 >> 16) as u16;
    if rca == 0 {
        return Err(EIO);
    }
    cmd(dev, bar, 9, u32::from(rca) << 16, codec::RESP_136, None)?;
    let csd = read_response_136(dev, bar)?;
    let capacity_bytes = codec::csd_capacity_bytes(&csd).ok_or(EIO)?;
    if capacity_bytes < 512 {
        return Err(EIO);
    }
    cmd(dev, bar, 7, u32::from(rca) << 16, codec::RESP_48_BUSY, None)?;
    cmd(dev, bar, 16, 512, codec::RESP_48, None)?;
    set_clock(dev, bar, DATA_CLOCK_HZ)?;
    Ok(CardInfo {
        cid,
        capacity_blocks: capacity_bytes / 512,
        rca,
        ccs,
    })
}

/// Host reset + slot power + status enables (signal enables stay
/// masked: this driver polls, and firmware may leave the line
/// asserted).
fn host_init(dev: u64, bar: u64) -> Result<(), i32> {
    write8(dev, bar, REG_SOFT_RESET, SRST_ALL)?;
    if !wait_until(100, || {
        read8(dev, bar, REG_SOFT_RESET).map_or(false, |v| v & SRST_ALL == 0)
    }) {
        return Err(ETIMEDOUT);
    }
    write8(dev, bar, REG_POWER_CONTROL, POWER_3V3 | POWER_ON)?;
    set_clock(dev, bar, INIT_CLOCK_HZ)?;
    write8(dev, bar, REG_TIMEOUT_CTRL, 0x0E)?;
    write16(dev, bar, REG_NORMAL_INT_EN, 0xFFFF)?;
    write16(dev, bar, REG_ERROR_INT_EN, 0xFFFF)?;
    write16(dev, bar, REG_NORMAL_INT_SIGNAL_EN, 0)?;
    write16(dev, bar, REG_ERROR_INT_SIGNAL_EN, 0)?;
    clear_status(dev, bar)
}

/// Publish `info` as `sd<N>`, or verify it against the published
/// identity when a disk already exists for this slot.
fn publish_or_verify(ctrl: &Controller, slot: usize, info: &CardInfo) -> Result<(), i32> {
    let dev = ctrl.dev.load(Ordering::Relaxed);
    if ctrl.published.load(Ordering::Acquire) {
        let same_cid = ctrl
            .cid
            .iter()
            .zip(info.cid.iter())
            .all(|(a, b)| a.load(Ordering::Relaxed) == *b);
        if same_cid && ctrl.capacity_blocks.load(Ordering::Relaxed) == info.capacity_blocks {
            ctrl.rca.store(u32::from(info.rca), Ordering::Relaxed);
            ctrl.ccs.store(info.ccs, Ordering::Relaxed);
            ctrl.card_ready.store(true, Ordering::Release);
            return Ok(());
        }
        log(b"sdhci(.ko): different card inserted; refusing until unload\n");
        return Err(ENODEV);
    }
    for (dst, src) in ctrl.cid.iter().zip(info.cid.iter()) {
        dst.store(*src, Ordering::Relaxed);
    }
    ctrl.capacity_blocks
        .store(info.capacity_blocks, Ordering::Relaxed);
    ctrl.rca.store(u32::from(info.rca), Ordering::Relaxed);
    ctrl.ccs.store(info.ccs, Ordering::Relaxed);
    let geometry = [512, info.capacity_blocks, MAX_BLOCKS, 0];
    let mut name = *b"sd00";
    let mut rc = EEXIST;
    let mut name_len = 0;
    for n in 0..64u8 {
        name = if n < 10 {
            [b's', b'd', b'0' + n, 0]
        } else {
            [b's', b'd', b'0' + n / 10, b'0' + n % 10]
        };
        name_len = if n < 10 { 3 } else { 4 };
        // SAFETY: locals live for the call; `on_request` stays
        // mapped until the kernel retires the disk at unload.
        rc = unsafe {
            narf_blk_register(
                dev,
                name.as_ptr(),
                name_len,
                geometry.as_ptr(),
                on_request as *const () as usize,
                slot as u64,
            )
        };
        if rc != EEXIST {
            break;
        }
    }
    if rc != 0 {
        return Err(rc);
    }
    ctrl.published.store(true, Ordering::Release);
    ctrl.card_ready.store(true, Ordering::Release);
    log(b"sdhci(.ko): polled SD card live, registered ");
    if let Some(name) = name.get(..name_len) {
        log(name);
    }
    log(b"\n");
    Ok(())
}

fn read_block(dev: u64, bar: u64, arg: u32, out: &mut [u8; 512]) -> Result<(), i32> {
    let r1 = cmd(dev, bar, 17, arg, codec::RESP_48, Some(TM_DATA_DIR_READ))?;
    if codec::r1_has_error(r1) {
        return Err(EIO);
    }
    wait_status(dev, bar, NIS_BUFFER_READ_READY | NIS_ERROR, 1_000)?;
    for i in 0..128usize {
        let w = read32(dev, bar, REG_BUFFER_PORT)?;
        out[i * 4..i * 4 + 4].copy_from_slice(&w.to_le_bytes());
    }
    wait_status(dev, bar, NIS_TRANSFER_COMPLETE | NIS_ERROR, 1_000)?;
    Ok(())
}

fn write_block(dev: u64, bar: u64, arg: u32, data: &[u8; 512]) -> Result<(), i32> {
    let r1 = cmd(dev, bar, 24, arg, codec::RESP_48, Some(0))?;
    if codec::r1_has_error(r1) {
        return Err(EIO);
    }
    wait_status(dev, bar, NIS_BUFFER_WRITE_READY | NIS_ERROR, 1_000)?;
    for i in 0..128usize {
        let w = u32::from_le_bytes([
            data[i * 4],
            data[i * 4 + 1],
            data[i * 4 + 2],
            data[i * 4 + 3],
        ]);
        write32(dev, bar, REG_BUFFER_PORT, w)?;
    }
    wait_status(dev, bar, NIS_TRANSFER_COMPLETE | NIS_ERROR, 1_000)?;
    Ok(())
}

/// After a write the card programs internally (DAT busy); wait
/// for CMD13 to report tran state before the next request.
fn wait_card_ready(ctrl: &Controller, dev: u64, bar: u64) -> Result<(), i32> {
    let rca = ctrl.rca.load(Ordering::Relaxed);
    if wait_until(1_000, || {
        cmd(dev, bar, 13, rca << 16, codec::RESP_48, None).map_or(false, |r1| {
            codec::r1_current_state(r1) == 4 && r1 & (1 << 8) != 0
        })
    }) {
        Ok(())
    } else {
        Err(ETIMEDOUT)
    }
}

fn run_request(ctrl: &Controller, request: u64, op: u32, lba: u64, count: u32) -> Result<(), i32> {
    let dev = ctrl.dev.load(Ordering::Relaxed);
    let bar = ctrl.bar.load(Ordering::Relaxed);
    if op == BLK_FLUSH {
        // SD writes are durable once programming completes, which
        // `write_block` + `wait_card_ready` already await: flush
        // is the write-through no-op, as in the built-in bridge.
        return Ok(());
    }
    if count == 0 || u64::from(count) > MAX_BLOCKS {
        return Err(EINVAL);
    }
    match lba.checked_add(u64::from(count)) {
        Some(end) if end <= ctrl.capacity_blocks.load(Ordering::Relaxed) => {}
        _ => return Err(EINVAL),
    }
    if !card_inserted(dev, bar, false) {
        ctrl.card_ready.store(false, Ordering::Release);
        return Err(ENODEV);
    }
    let ccs = ctrl.ccs.load(Ordering::Relaxed);
    let mut block = [0u8; 512];
    for i in 0..count {
        let arg = codec::card_addr(ccs, lba + u64::from(i)).ok_or(EINVAL)?;
        match op {
            BLK_READ => {
                read_block(dev, bar, arg, &mut block)?;
                // SAFETY: kernel export; checks request range.
                let rc =
                    unsafe { narf_blk_fill(dev, request, (i as usize) * 512, block.as_ptr(), 512) };
                if rc != 0 {
                    return Err(rc);
                }
            }
            BLK_WRITE => {
                // SAFETY: as above.
                let rc = unsafe {
                    narf_blk_fetch(dev, request, (i as usize) * 512, block.as_mut_ptr(), 512)
                };
                if rc != 0 {
                    return Err(rc);
                }
                write_block(dev, bar, arg, &block)?;
            }
            _ => return Err(EINVAL),
        }
    }
    if op == BLK_WRITE {
        wait_card_ready(ctrl, dev, bar)?;
    }
    Ok(())
}

extern "C" fn on_request(cookie: u64, request: u64, op: u32, lba: u64, count: u32) -> i32 {
    let Some(ctrl) = CONTROLLERS.get(cookie as usize) else {
        return ENODEV;
    };
    if !ctrl.ready.load(Ordering::Acquire) || !ctrl.card_ready.load(Ordering::Acquire) {
        return ENODEV;
    }
    if ctrl
        .busy
        .compare_exchange(false, true, Ordering::Acquire, Ordering::Relaxed)
        .is_err()
    {
        return EBUSY;
    }
    let result = if ctrl.ready.load(Ordering::Acquire) && ctrl.card_ready.load(Ordering::Acquire) {
        run_request(ctrl, request, op, lba, count)
    } else {
        Err(ENODEV)
    };
    ctrl.busy.store(false, Ordering::Release);
    result.map_or_else(|rc| rc, |()| 0)
}

/// 1 ms poller; services the slot every 500 ticks. Returning
/// non-zero retires the poller (only once the controller is gone).
extern "C" fn card_poll(cookie: u64) -> i32 {
    let Some(ctrl) = CONTROLLERS.get(cookie as usize) else {
        return ENODEV;
    };
    if !ctrl.ready.load(Ordering::Acquire) {
        return ENODEV;
    }
    let ticks = ctrl.poll_ticks.fetch_add(1, Ordering::Relaxed) + 1;
    if ticks % 500 != 0 {
        return 0;
    }
    if ctrl
        .busy
        .compare_exchange(false, true, Ordering::Acquire, Ordering::Relaxed)
        .is_err()
    {
        return 0;
    }
    let dev = ctrl.dev.load(Ordering::Relaxed);
    let bar = ctrl.bar.load(Ordering::Relaxed);
    if ctrl.ready.load(Ordering::Acquire) {
        if card_inserted(dev, bar, true) {
            if !ctrl.card_ready.load(Ordering::Acquire) {
                match identify(dev, bar) {
                    Ok(info) => {
                        let _ = publish_or_verify(ctrl, cookie as usize, &info);
                    }
                    Err(_) => log(b"sdhci(.ko): card identify failed; will retry\n"),
                }
            }
        } else if ctrl.card_ready.swap(false, Ordering::AcqRel) {
            // Quiesce lines a torn transfer may have left inhibited.
            let _ = write8(dev, bar, REG_SOFT_RESET, SRST_CMD | SRST_DAT);
            let _ = wait_until(100, || {
                read8(dev, bar, REG_SOFT_RESET).map_or(false, |v| v & (SRST_CMD | SRST_DAT) == 0)
            });
            log(b"sdhci(.ko): card removed; disk fails ENODEV until reinserted\n");
        }
    }
    ctrl.busy.store(false, Ordering::Release);
    0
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

fn stop_controller(ctrl: &Controller) -> Result<(), i32> {
    ctrl.ready.swap(false, Ordering::AcqRel);
    ctrl.card_ready.store(false, Ordering::Release);
    if ctrl
        .busy
        .compare_exchange(false, true, Ordering::Acquire, Ordering::Relaxed)
        .is_err()
    {
        return Err(EBUSY);
    }
    let dev = ctrl.dev.load(Ordering::Relaxed);
    let bar = ctrl.bar.load(Ordering::Relaxed);
    let result = if bar != 0 {
        // Signal enables off, SD clock off, slot power off.
        let _ = write16(dev, bar, REG_NORMAL_INT_SIGNAL_EN, 0);
        let _ = write16(dev, bar, REG_ERROR_INT_SIGNAL_EN, 0);
        if let Ok(clk) = read16(dev, bar, REG_CLOCK_CONTROL) {
            let _ = write16(dev, bar, REG_CLOCK_CONTROL, clk & !CLK_SD_EN);
        }
        write8(dev, bar, REG_POWER_CONTROL, 0)
    } else {
        Ok(())
    };
    ctrl.busy.store(false, Ordering::Release);
    result
}

extern "C" fn remove(cookie: u64) -> i32 {
    CONTROLLERS.get(cookie as usize).map_or(ENODEV, |ctrl| {
        stop_controller(ctrl).map_or_else(|rc| rc, |()| 0)
    })
}

extern "C" fn shutdown(cookie: u64, _state: u32) -> i32 {
    CONTROLLERS.get(cookie as usize).map_or(ENODEV, |ctrl| {
        stop_controller(ctrl).map_or_else(|rc| rc, |()| 0)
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
    // SAFETY: kernel export; BAR0 belongs to `dev`.
    let bar = unsafe { narf_bar_map(dev, 0) };
    if bar == 0 {
        return EIO;
    }
    let mut bar_len = 0u64;
    // SAFETY: `bar_len` is a writable local.
    if unsafe { narf_bar_len(dev, bar, &mut bar_len) } != 0 || bar_len < 0x100 {
        return ENODEV;
    }
    ctrl.bar.store(bar, Ordering::Relaxed);
    if let Err(rc) = host_init(dev, bar) {
        log(b"sdhci(.ko): host bring-up failed\n");
        return rc;
    }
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
    // A card may already be inserted; an empty slot is not a
    // failure — the poller publishes a later insertion.
    if card_inserted(dev, bar, false) {
        match identify(dev, bar) {
            Ok(info) => {
                if let Err(rc) = publish_or_verify(ctrl, slot, &info) {
                    log(b"sdhci(.ko): disk registration failed\n");
                    return rc;
                }
            }
            Err(_) => log(b"sdhci(.ko): no SD card identified at probe; poller will retry\n"),
        }
    }
    // SAFETY: poller callback is valid module text until teardown.
    if unsafe { narf_spawn_poller(dev, card_poll as *const () as usize, slot as u64) } != 0 {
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
        let _ = stop_controller(ctrl);
    }
    rc
}

pub fn register() -> i32 {
    const NAME: &[u8] = b"sdhci-module";
    // SAFETY: `NAME` is 'static; `probe_c` is a valid extern "C" fn.
    // Class 08:05:01 is the generic SDHCI class triple.
    unsafe {
        narf_register_pci_class_driver(
            NAME.as_ptr(),
            NAME.len(),
            0x08,
            0x05,
            0x01,
            probe_c as *const () as usize,
        )
    }
}

pub fn exit() {
    for ctrl in &CONTROLLERS {
        let _ = stop_controller(ctrl);
    }
}
