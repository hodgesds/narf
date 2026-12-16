// SPDX-License-Identifier: GPL-2.0-or-later
// SPDX-FileCopyrightText: NARF contributors
// Linux kernel credits: see LICENSES.md.

//! Loadable-module RTSX driver: a polled Realtek PCIe card reader
//! that publishes the inserted SD card as `mmcblk<N>`.
//!
//! Everything goes through KSYMTAB exports (`modules/src/kabi.rs`);
//! a module build links no kernel crate, and cargo narf's `nm -u`
//! gate enforces it. The driver mirrors the built-in one's two
//! mechanisms: the host command buffer (a DMA page of 4-byte
//! READ/WRITE/CHECK internal-register entries dispatched via
//! HCBAR/HCBCTLR, completion polled on BIPR) and the 512-byte
//! ping-pong buffer for R2 responses and single-block CMD17/CMD24
//! transfers (Linux `rtsx_pci_sdmmc.c` "normal_rw" path). Card
//! identification is CMD0 / CMD8 / ACMD41 / CMD2 / CMD3 / CMD9 /
//! CMD7 (CMD16 for SDSC); requests cross the module boundary with
//! `narf_blk_fill` / `narf_blk_fetch`. A 1 ms poller services
//! insertion/removal at 500 ms cadence.
//!
//! Scope, honestly: SD slot only, 1-bit bus, single-block PPBUF
//! transfers. MS/XD slots, the ADMA ring path, 4-bit/UHS and
//! runtime PM stay built-in-driver features. The command page is
//! allocated lazily, only once a card is present. There is no
//! block unregister export, so a removed card's disk stays
//! registered but fails `-ENODEV` until the same card (CID +
//! capacity match) returns; a different card is refused until
//! unload rather than served under the old geometry.

use core::sync::atomic::{AtomicBool, AtomicU32, AtomicU64, Ordering};

use crate::codec::{self, RspType};

// HBA registers (BAR0).
const HCBAR: u64 = 0x00;
const HCBCTLR: u64 = 0x04;
const HCBCTLR_TRIGGER: u32 = 1 << 31;
const HCBCTLR_HW_AUTO_RSP: u32 = 1 << 30;
const HCBCTLR_STOP_CMD: u32 = 1 << 28;
const HAIMR: u64 = 0x10;
const HAIMR_TRANS_START: u32 = 1 << 31;
const BIPR: u64 = 0x14;
const BIPR_CMD_DONE: u32 = 1 << 31;
const BIPR_TRANS_OK: u32 = 1 << 29;
const BIPR_TRANS_FAIL: u32 = 1 << 28;
const BIPR_SD_EXIST: u32 = 1 << 16;
const BIER: u64 = 0x18;
const BIER_TRANS_OK_EN: u32 = 1 << 29;
const BIER_TRANS_FAIL_EN: u32 = 1 << 28;
const BIER_SD_INT_EN: u32 = 1 << 25;

// Internal registers.
const SD_CMD0: u16 = 0xFDA9;
const SD_BYTE_CNT_L: u16 = 0xFDAF;
const SD_BYTE_CNT_H: u16 = 0xFDB0;
const SD_BLOCK_CNT_L: u16 = 0xFDB1;
const SD_BLOCK_CNT_H: u16 = 0xFDB2;
const SD_TRANSFER: u16 = 0xFDB3;
const SD_TRANSFER_START: u8 = 0x80;
const SD_TRANSFER_END: u8 = 0x40;
const SD_STAT_IDLE: u8 = 0x20;
const SD_TM_CMD_RSP: u8 = 0x08;
const SD_TM_AUTO_WRITE_2: u8 = 0x0A;
const SD_TM_NORMAL_READ: u8 = 0x0C;
const SD_STAT1: u16 = 0xFDA3;
const SD_STAT1_CRC7_ERR: u8 = 0x80;
const SD_CFG1: u16 = 0xFDA0;
const SD_CLK_DIVIDE_MASK: u8 = 0xC0;
const SD_CLK_DIVIDE_0: u8 = 0x00;
const SD_CLK_DIVIDE_128: u8 = 0x80;
const SD_BUS_WIDTH_MASK: u8 = 0x03;
const SD_BUS_WIDTH_1: u8 = 0x00;
const SD_CFG2: u16 = 0xFDA1;
const FPDCTL: u16 = 0xFC00;
const SSC_POWER_DOWN: u8 = 0x01;
const CARD_PWR_CTL: u16 = 0xFD50;
const SD_POWER_MASK: u8 = 0x03;
const SD_POWER_OFF: u8 = 0x03;
const SD_PARTIAL_POWER_ON: u8 = 0x01;
const SD_POWER_ON: u8 = 0x00;
const CARD_OE: u16 = 0xFD55;
const SD_OUTPUT_EN: u8 = 0x04;
const CARD_DATA_SOURCE: u16 = 0xFD5B;
const CARD_DATA_SOURCE_MASK: u8 = 0x01;
const PINGPONG_BUFFER: u8 = 0x01;
const CARD_SELECT: u16 = 0xFD5C;
const SD_MOD_SEL: u8 = 0x02;
const CARD_CLK_EN: u16 = 0xFD69;
const SD_CLK_EN: u8 = 0x04;
const PPBUF_BASE2: u16 = 0xFA00;

const VENDOR: u16 = 0x10EC;
const CMD_PAGE_LEN: u64 = 4096;
const MAX_BLOCKS: u64 = 64;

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

const PCI_CMD_MEM_SPACE: u16 = 1 << 1;
const PCI_CMD_BUS_MASTER: u16 = 1 << 2;

unsafe extern "C" {
    fn narf_register_pci_driver(
        name: *const u8,
        name_len: usize,
        vendor: u16,
        device: u16,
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
    fn narf_blk_fill(dev: u64, request: u64, req_off: usize, src: *const u8, len: usize) -> i32;
    fn narf_blk_fetch(dev: u64, request: u64, req_off: usize, dst: *mut u8, len: usize) -> i32;
}

struct Controller {
    dev: AtomicU64,
    bar: AtomicU64,
    cmd_page: AtomicU64,
    cmd_addr: AtomicU64,
    cid: [AtomicU32; 4],
    capacity_blocks: AtomicU64,
    rca: AtomicU32,
    high_capacity: AtomicBool,
    published: AtomicBool,
    card_ready: AtomicBool,
    dma_published: AtomicBool,
    poll_ticks: AtomicU32,
    busy: AtomicBool,
    ready: AtomicBool,
}

impl Controller {
    const fn new() -> Self {
        Self {
            dev: AtomicU64::new(0),
            bar: AtomicU64::new(0),
            cmd_page: AtomicU64::new(0),
            cmd_addr: AtomicU64::new(0),
            cid: [const { AtomicU32::new(0) }; 4],
            capacity_blocks: AtomicU64::new(0),
            rca: AtomicU32::new(0),
            high_capacity: AtomicBool::new(false),
            published: AtomicBool::new(false),
            card_ready: AtomicBool::new(false),
            dma_published: AtomicBool::new(false),
            poll_ticks: AtomicU32::new(0),
            busy: AtomicBool::new(false),
            ready: AtomicBool::new(false),
        }
    }
}

/// Slots are never recycled while module text is live, so a stale
/// cookie can never alias a newer controller.
const MAX_CONTROLLERS: usize = 4;
static CONTROLLERS: [Controller; MAX_CONTROLLERS] = [const { Controller::new() }; MAX_CONTROLLERS];

fn log(msg: &[u8]) {
    // SAFETY: `msg` is live for the call.
    unsafe {
        let _ = narf_printk(msg.as_ptr(), msg.len());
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

fn read32(dev: u64, bar: u64, off: u64) -> Result<u32, i32> {
    let mut v = 0u32;
    // SAFETY: kernel validates context/BAR bounds; writable local.
    match unsafe { narf_mmio_read32(dev, bar, off, &mut v) } {
        0 => Ok(v),
        rc => Err(rc),
    }
}
fn write32(dev: u64, bar: u64, off: u64, v: u32) -> Result<(), i32> {
    // SAFETY: as `read32`.
    match unsafe { narf_mmio_write32(dev, bar, off, v) } {
        0 => Ok(()),
        rc => Err(rc),
    }
}

fn card_inserted(dev: u64, bar: u64) -> bool {
    read32(dev, bar, BIPR).map_or(false, |v| v & BIPR_SD_EXIST != 0)
}

/// HAIMR single-register write (Linux `rtsx_pci_write_register`).
fn haimr_write(dev: u64, bar: u64, addr: u16, mask: u8, data: u8) -> Result<(), i32> {
    write32(dev, bar, HAIMR, codec::haimr_word(true, addr, mask, data))?;
    if !wait_until(100, || {
        read32(dev, bar, HAIMR).map_or(false, |v| v & HAIMR_TRANS_START == 0)
    }) {
        return Err(ETIMEDOUT);
    }
    if read32(dev, bar, HAIMR)? & 0xFF != u32::from(data) {
        return Err(EIO);
    }
    Ok(())
}

/// Allocate the command page on first card presence (lazy) and
/// retain it before HCBAR ever points at it. HCBAR is a 32-bit
/// register: a page above 4 GiB is refused, never truncated.
fn ensure_cmd_page(ctrl: &Controller, dev: u64) -> Result<(), i32> {
    if ctrl.cmd_page.load(Ordering::Acquire) != 0 {
        return Ok(());
    }
    // SAFETY: buffer belongs to this device context until unload.
    let page = unsafe { narf_dma_alloc(dev, CMD_PAGE_LEN as usize) };
    if page == 0 {
        return Err(ENOMEM);
    }
    let mut addr = 0u64;
    // SAFETY: writable local; kernel checks the range.
    if unsafe { narf_dma_addr(dev, page, 0, &mut addr) } != 0 || addr == 0 {
        return Err(EIO);
    }
    if addr + CMD_PAGE_LEN > 1u64 << 32 {
        log(b"rtsx(.ko): command page above 4 GiB; refusing\n");
        return Err(ENODEV);
    }
    ctrl.cmd_page.store(page, Ordering::Relaxed);
    ctrl.cmd_addr.store(addr, Ordering::Relaxed);
    // SAFETY: retain before exposing the address via HCBAR.
    let retain = unsafe { narf_dma_retain_on_teardown(dev, 1) };
    if retain != 0 {
        return Err(retain);
    }
    ctrl.dma_published.store(true, Ordering::Release);
    Ok(())
}

/// Dispatch a batch of command entries; READ/CHECK results land
/// at the start of the command page in entry order.
fn dispatch(
    ctrl: &Controller,
    dev: u64,
    bar: u64,
    entries: &[u32],
    resp: &mut [u8],
) -> Result<(), i32> {
    if entries.is_empty() || entries.len() > 256 {
        return Err(EINVAL);
    }
    ensure_cmd_page(ctrl, dev)?;
    let page = ctrl.cmd_page.load(Ordering::Relaxed);
    for (i, entry) in entries.iter().enumerate() {
        // SAFETY: entry bytes live for the call; range checked.
        let rc =
            unsafe { narf_dma_write(dev, page, (i * 4) as u64, entry.to_le_bytes().as_ptr(), 4) };
        if rc != 0 {
            return Err(rc);
        }
    }
    write32(
        dev,
        bar,
        BIPR,
        BIPR_CMD_DONE | BIPR_TRANS_OK | BIPR_TRANS_FAIL,
    )?;
    write32(
        dev,
        bar,
        HCBAR,
        ctrl.cmd_addr.load(Ordering::Relaxed) as u32,
    )?;
    let ctl = HCBCTLR_TRIGGER | HCBCTLR_HW_AUTO_RSP | ((entries.len() as u32 * 4) & 0x00FF_FFFF);
    write32(dev, bar, HCBCTLR, ctl)?;
    let mut failed = false;
    let done = wait_until(1_000, || match read32(dev, bar, BIPR) {
        Ok(bipr) => {
            if bipr & BIPR_TRANS_FAIL != 0 {
                failed = true;
                return true;
            }
            bipr & BIPR_TRANS_OK != 0
        }
        Err(_) => true,
    });
    if failed {
        let _ = write32(dev, bar, BIPR, BIPR_TRANS_FAIL);
        return Err(EIO);
    }
    if !done {
        // The engine may still write the page: poison the
        // controller; teardown retains the DMA.
        ctrl.ready.store(false, Ordering::Release);
        ctrl.card_ready.store(false, Ordering::Release);
        return Err(ETIMEDOUT);
    }
    let _ = write32(dev, bar, BIPR, BIPR_TRANS_OK);
    if !resp.is_empty() {
        // SAFETY: `resp` is a writable local; range checked.
        let rc = unsafe { narf_dma_read(dev, page, 0, resp.as_mut_ptr(), resp.len()) };
        if rc != 0 {
            return Err(rc);
        }
    }
    Ok(())
}

fn w(addr: u16, mask: u8, data: u8) -> u32 {
    codec::cmd_entry(codec::CMD_WRITE, addr, mask, data)
}
fn r(addr: u16) -> u32 {
    codec::cmd_entry(codec::CMD_READ, addr, 0, 0)
}

/// Enable the SD slot: two-step power ramp, mux/output/clock,
/// identification bus state (1-bit, divided clock).
fn enable_sd_slot(ctrl: &Controller, dev: u64, bar: u64) -> Result<(), i32> {
    dispatch(
        ctrl,
        dev,
        bar,
        &[w(CARD_PWR_CTL, SD_POWER_MASK, SD_PARTIAL_POWER_ON)],
        &mut [],
    )?;
    dispatch(
        ctrl,
        dev,
        bar,
        &[
            w(CARD_PWR_CTL, SD_POWER_MASK, SD_POWER_ON),
            w(CARD_SELECT, 0xFF, SD_MOD_SEL),
            w(CARD_OE, SD_OUTPUT_EN, SD_OUTPUT_EN),
            w(CARD_CLK_EN, SD_CLK_EN, SD_CLK_EN),
        ],
        &mut [],
    )?;
    dispatch(
        ctrl,
        dev,
        bar,
        &[
            w(SD_CFG1, SD_BUS_WIDTH_MASK, SD_BUS_WIDTH_1),
            w(SD_CFG1, SD_CLK_DIVIDE_MASK, SD_CLK_DIVIDE_128),
        ],
        &mut [],
    )
}

fn disable_sd_slot(ctrl: &Controller, dev: u64, bar: u64) -> Result<(), i32> {
    dispatch(
        ctrl,
        dev,
        bar,
        &[
            w(CARD_CLK_EN, SD_CLK_EN, 0),
            w(CARD_PWR_CTL, SD_POWER_MASK, SD_POWER_OFF),
        ],
        &mut [],
    )
}

enum SdResponse {
    None,
    Short(u32),
    Long([u32; 4]),
}

/// Issue one SD command via the command engine (Linux
/// `sd_send_cmd_get_rsp` batch) and decode its response.
fn issue_sd_cmd(
    ctrl: &Controller,
    dev: u64,
    bar: u64,
    index: u8,
    arg: u32,
    rsp: RspType,
) -> Result<SdResponse, i32> {
    let frame = codec::sd_cmd_frame(index, arg);
    let mut entries = [0u32; 32];
    let mut n = 0usize;
    let mut push = |e: u32| {
        entries[n] = e;
        n += 1;
    };
    for i in 0..5u16 {
        push(w(SD_CMD0 + i, 0xFF, frame[i as usize]));
    }
    push(w(SD_CFG2, 0xFF, rsp.cfg2()));
    push(w(CARD_DATA_SOURCE, CARD_DATA_SOURCE_MASK, PINGPONG_BUFFER));
    push(w(SD_TRANSFER, 0xFF, SD_TM_CMD_RSP | SD_TRANSFER_START));
    push(codec::cmd_entry(
        codec::CMD_CHECK,
        SD_TRANSFER,
        SD_TRANSFER_END | SD_STAT_IDLE,
        SD_TRANSFER_END | SD_STAT_IDLE,
    ));
    if rsp.is_long() {
        for i in 0..16u16 {
            push(r(PPBUF_BASE2 + i));
        }
        push(r(SD_STAT1));
    } else if rsp != RspType::None {
        for i in 0..5u16 {
            push(r(SD_CMD0 + i));
        }
        push(r(SD_STAT1));
    }
    let mut resp = [0u8; 20];
    let resp_len = match rsp {
        RspType::None => 1,
        RspType::R2 => 18,
        _ => 7,
    };
    dispatch(ctrl, dev, bar, &entries[..n], &mut resp[..resp_len])?;
    match rsp {
        RspType::None => Ok(SdResponse::None),
        RspType::R2 => {
            if resp[1] & 0xC0 != 0 {
                return Err(EIO);
            }
            if rsp.crc_checked() && resp[17] & SD_STAT1_CRC7_ERR != 0 {
                return Err(EIO);
            }
            let mut frame16 = [0u8; 16];
            frame16.copy_from_slice(&resp[1..17]);
            Ok(SdResponse::Long(codec::r2_frame_to_shifted_words(&frame16)))
        }
        _ => {
            if resp[1] & 0xC0 != 0 {
                return Err(EIO);
            }
            if rsp != RspType::R3 && resp[1] & 0x3F != index {
                return Err(EIO);
            }
            if rsp.crc_checked() && resp[6] & SD_STAT1_CRC7_ERR != 0 {
                return Err(EIO);
            }
            let value = (u32::from(resp[2]) << 24)
                | (u32::from(resp[3]) << 16)
                | (u32::from(resp[4]) << 8)
                | u32::from(resp[5]);
            Ok(SdResponse::Short(value))
        }
    }
}

fn short(resp: SdResponse) -> Result<u32, i32> {
    match resp {
        SdResponse::Short(v) => Ok(v),
        _ => Err(EIO),
    }
}

struct CardInfo {
    cid: [u32; 4],
    capacity_blocks: u64,
    rca: u16,
    high_capacity: bool,
}

fn identify(ctrl: &Controller, dev: u64, bar: u64) -> Result<CardInfo, i32> {
    enable_sd_slot(ctrl, dev, bar)?;
    match issue_sd_cmd(ctrl, dev, bar, 0, 0, RspType::None)? {
        SdResponse::None => {}
        _ => return Err(EIO),
    }
    let is_v2 = match issue_sd_cmd(ctrl, dev, bar, 8, 0x1AA, RspType::R1) {
        Ok(SdResponse::Short(r)) => (r >> 8) & 0xF == 1 && r & 0xFF == 0xAA,
        _ => false,
    };
    let acmd41_arg = 0x00FF_8000 | if is_v2 { 1 << 30 } else { 0 };
    let mut ocr = 0u32;
    for _ in 0..1_000 {
        let _ = issue_sd_cmd(ctrl, dev, bar, 55, 0, RspType::R1);
        ocr = match issue_sd_cmd(ctrl, dev, bar, 41, acmd41_arg, RspType::R3) {
            Ok(SdResponse::Short(v)) => v,
            _ => 0,
        };
        if ocr & (1 << 31) != 0 {
            break;
        }
    }
    if ocr & (1 << 31) == 0 {
        return Err(ETIMEDOUT);
    }
    let high_capacity = ocr & (1 << 30) != 0;
    let cid = match issue_sd_cmd(ctrl, dev, bar, 2, 0, RspType::R2)? {
        SdResponse::Long(w) => w,
        _ => return Err(EIO),
    };
    let rca = (short(issue_sd_cmd(ctrl, dev, bar, 3, 0, RspType::R1)?)? >> 16) as u16;
    if rca == 0 {
        return Err(EIO);
    }
    let csd = match issue_sd_cmd(ctrl, dev, bar, 9, u32::from(rca) << 16, RspType::R2)? {
        SdResponse::Long(w) => w,
        _ => return Err(EIO),
    };
    let capacity_bytes = codec::csd_capacity_bytes(&csd).ok_or(EIO)?;
    if capacity_bytes < 512 {
        return Err(EIO);
    }
    short(issue_sd_cmd(
        ctrl,
        dev,
        bar,
        7,
        u32::from(rca) << 16,
        RspType::R1b,
    )?)?;
    if !high_capacity {
        short(issue_sd_cmd(ctrl, dev, bar, 16, 512, RspType::R1)?)?;
    }
    haimr_write(dev, bar, SD_CFG1, SD_CLK_DIVIDE_MASK, SD_CLK_DIVIDE_0)?;
    Ok(CardInfo {
        cid,
        capacity_blocks: capacity_bytes / 512,
        rca,
        high_capacity,
    })
}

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
            ctrl.high_capacity
                .store(info.high_capacity, Ordering::Relaxed);
            ctrl.card_ready.store(true, Ordering::Release);
            return Ok(());
        }
        log(b"rtsx(.ko): different card inserted; refusing until unload\n");
        return Err(ENODEV);
    }
    for (dst, src) in ctrl.cid.iter().zip(info.cid.iter()) {
        dst.store(*src, Ordering::Relaxed);
    }
    ctrl.capacity_blocks
        .store(info.capacity_blocks, Ordering::Relaxed);
    ctrl.rca.store(u32::from(info.rca), Ordering::Relaxed);
    ctrl.high_capacity
        .store(info.high_capacity, Ordering::Relaxed);
    let geometry = [512, info.capacity_blocks, MAX_BLOCKS, 0];
    let mut name = *b"mmcblk00";
    let mut rc = EEXIST;
    let mut name_len = 0;
    for n in 0..64u8 {
        name = if n < 10 {
            [b'm', b'm', b'c', b'b', b'l', b'k', b'0' + n, 0]
        } else {
            [
                b'm',
                b'm',
                b'c',
                b'b',
                b'l',
                b'k',
                b'0' + n / 10,
                b'0' + n % 10,
            ]
        };
        name_len = if n < 10 { 7 } else { 8 };
        // SAFETY: locals live for the call; callback stays mapped
        // until the kernel retires the disk at unload.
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
    log(b"rtsx(.ko): polled SD card live, registered ");
    if let Some(name) = name.get(..name_len) {
        log(name);
    }
    log(b"\n");
    Ok(())
}

fn read_ppbuf(ctrl: &Controller, dev: u64, bar: u64, out: &mut [u8; 512]) -> Result<(), i32> {
    for chunk in 0..2usize {
        let mut entries = [0u32; 256];
        for (i, e) in entries.iter_mut().enumerate() {
            *e = r(PPBUF_BASE2 + (chunk * 256 + i) as u16);
        }
        dispatch(
            ctrl,
            dev,
            bar,
            &entries,
            &mut out[chunk * 256..(chunk + 1) * 256],
        )?;
    }
    Ok(())
}

fn write_ppbuf(ctrl: &Controller, dev: u64, bar: u64, data: &[u8; 512]) -> Result<(), i32> {
    for chunk in 0..2usize {
        let mut entries = [0u32; 256];
        for (i, e) in entries.iter_mut().enumerate() {
            *e = w(
                PPBUF_BASE2 + (chunk * 256 + i) as u16,
                0xFF,
                data[chunk * 256 + i],
            );
        }
        dispatch(ctrl, dev, bar, &entries, &mut [])?;
    }
    Ok(())
}

fn stage_data_transfer(entries: &mut [u32; 16], index: u8, arg: u32, mode: u8) -> usize {
    let frame = codec::sd_cmd_frame(index, arg);
    let mut n = 0;
    for i in 0..5u16 {
        entries[n] = w(SD_CMD0 + i, 0xFF, frame[i as usize]);
        n += 1;
    }
    // SD_CFG2 for data: R1 composite (calculate CRC7, check CRC16).
    entries[n] = w(SD_CFG2, 0xFF, RspType::R1.cfg2());
    n += 1;
    entries[n] = w(SD_BYTE_CNT_L, 0xFF, 0x00);
    n += 1;
    entries[n] = w(SD_BYTE_CNT_H, 0xFF, 0x02);
    n += 1;
    entries[n] = w(SD_BLOCK_CNT_L, 0xFF, 0x01);
    n += 1;
    entries[n] = w(SD_BLOCK_CNT_H, 0xFF, 0x00);
    n += 1;
    entries[n] = w(CARD_DATA_SOURCE, CARD_DATA_SOURCE_MASK, PINGPONG_BUFFER);
    n += 1;
    entries[n] = w(SD_TRANSFER, 0xFF, mode | SD_TRANSFER_START);
    n += 1;
    entries[n] = codec::cmd_entry(
        codec::CMD_CHECK,
        SD_TRANSFER,
        SD_TRANSFER_END | SD_STAT_IDLE,
        SD_TRANSFER_END | SD_STAT_IDLE,
    );
    n + 1
}

fn read_block(
    ctrl: &Controller,
    dev: u64,
    bar: u64,
    arg: u32,
    out: &mut [u8; 512],
) -> Result<(), i32> {
    let mut entries = [0u32; 16];
    let n = stage_data_transfer(&mut entries, 17, arg, SD_TM_NORMAL_READ);
    dispatch(ctrl, dev, bar, &entries[..n], &mut [])?;
    read_ppbuf(ctrl, dev, bar, out)
}

fn write_block(
    ctrl: &Controller,
    dev: u64,
    bar: u64,
    arg: u32,
    data: &[u8; 512],
) -> Result<(), i32> {
    write_ppbuf(ctrl, dev, bar, data)?;
    let mut entries = [0u32; 16];
    let n = stage_data_transfer(&mut entries, 24, arg, SD_TM_AUTO_WRITE_2);
    dispatch(ctrl, dev, bar, &entries[..n], &mut [])
}

fn run_request(ctrl: &Controller, request: u64, op: u32, lba: u64, count: u32) -> Result<(), i32> {
    let dev = ctrl.dev.load(Ordering::Relaxed);
    let bar = ctrl.bar.load(Ordering::Relaxed);
    if op == BLK_FLUSH {
        // SD writes are durable once the transfer completes
        // (CHECK on END|IDLE): flush is the write-through no-op,
        // as in the built-in bridge.
        return Ok(());
    }
    if count == 0 || u64::from(count) > MAX_BLOCKS {
        return Err(EINVAL);
    }
    match lba.checked_add(u64::from(count)) {
        Some(end) if end <= ctrl.capacity_blocks.load(Ordering::Relaxed) => {}
        _ => return Err(EINVAL),
    }
    if !card_inserted(dev, bar) {
        ctrl.card_ready.store(false, Ordering::Release);
        return Err(ENODEV);
    }
    let high_capacity = ctrl.high_capacity.load(Ordering::Relaxed);
    let mut block = [0u8; 512];
    for i in 0..count {
        let arg = codec::card_addr(high_capacity, lba + u64::from(i)).ok_or(EINVAL)?;
        match op {
            BLK_READ => {
                read_block(ctrl, dev, bar, arg, &mut block)?;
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
                write_block(ctrl, dev, bar, arg, &block)?;
            }
            _ => return Err(EINVAL),
        }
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
        if card_inserted(dev, bar) {
            if !ctrl.card_ready.load(Ordering::Acquire) {
                match identify(ctrl, dev, bar) {
                    Ok(info) => {
                        let _ = publish_or_verify(ctrl, cookie as usize, &info);
                    }
                    Err(_) => log(b"rtsx(.ko): card identify failed; will retry\n"),
                }
            }
        } else if ctrl.card_ready.swap(false, Ordering::AcqRel) {
            let _ = disable_sd_slot(ctrl, dev, bar);
            log(b"rtsx(.ko): card removed; disk fails ENODEV until reinserted\n");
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
    let result = (|| {
        if bar == 0 {
            return Ok(());
        }
        if ctrl.cmd_page.load(Ordering::Relaxed) != 0 {
            let _ = disable_sd_slot(ctrl, dev, bar);
            // Abort any command sequence before releasing retain.
            let _ = write32(dev, bar, HCBCTLR, HCBCTLR_STOP_CMD);
        }
        let _ = write32(dev, bar, BIER, 0);
        if ctrl.dma_published.load(Ordering::Acquire) {
            // SAFETY: engine stopped above; slot powered down.
            let rc = unsafe { narf_dma_retain_on_teardown(dev, 0) };
            if rc != 0 {
                return Err(rc);
            }
            ctrl.dma_published.store(false, Ordering::Release);
        }
        Ok(())
    })();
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
    if unsafe { narf_bar_len(dev, bar, &mut bar_len) } != 0 || bar_len < 0x20 {
        return ENODEV;
    }
    ctrl.bar.store(bar, Ordering::Relaxed);
    // Controller init (SD-relevant subset of Linux
    // `rtsx_pci_init_hw`): completion/card interrupt enables
    // (polled here, matching Linux state) + SSC clock power.
    if write32(
        dev,
        bar,
        BIER,
        BIER_TRANS_OK_EN | BIER_TRANS_FAIL_EN | BIER_SD_INT_EN,
    )
    .is_err()
        || haimr_write(dev, bar, FPDCTL, SSC_POWER_DOWN, 0).is_err()
    {
        log(b"rtsx(.ko): controller init failed\n");
        return EIO;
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
    if card_inserted(dev, bar) {
        match identify(ctrl, dev, bar) {
            Ok(info) => {
                if let Err(rc) = publish_or_verify(ctrl, slot, &info) {
                    log(b"rtsx(.ko): disk registration failed\n");
                    return rc;
                }
            }
            Err(_) => log(b"rtsx(.ko): no SD card identified at probe; poller will retry\n"),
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
    let mut first_err = 0;
    for &(device, name) in codec::DEVICE_IDS {
        // SAFETY: names are 'static; `probe_c` is a valid
        // extern "C" fn. Every supported ID is registered, as the
        // built-in driver registers its full table.
        let rc = unsafe {
            narf_register_pci_driver(
                name.as_ptr(),
                name.len(),
                VENDOR,
                device,
                probe_c as *const () as usize,
            )
        };
        if rc != 0 && first_err == 0 {
            first_err = rc;
        }
    }
    first_err
}

pub fn exit() {
    for ctrl in &CONTROLLERS {
        let _ = stop_controller(ctrl);
    }
}
