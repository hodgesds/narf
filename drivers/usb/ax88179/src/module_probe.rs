// SPDX-License-Identifier: GPL-2.0-or-later
// SPDX-FileCopyrightText: NARF contributors
// Linux kernel credits: see LICENSES.md.

//! Loadable AX88179 ethernet driver over the USB datapath
//! C-ABI, shaped like the cdc-ecm module probe: fixed table
//! of atomics, buffers `narf_kmalloc`'d at probe (never at
//! registration), every transfer through the `narf_usb_*`
//! KSYMTAB exports, every step in a completion callback.
//!
//! Bring-up mirrors the built-in bind: configure endpoints →
//! SET_CONFIGURATION → RESET_PRE → 500 ms → clock select →
//! 200 ms → auto-detach (best-effort) → station address from
//! `AX_NODE_ID` (never invented; invalid fails the bind) →
//! RESET_POST → autoneg restart → publish netif, post
//! bulk-IN + interrupt-IN drains. The two reset waits run on
//! the 1 ms USB poller (`narf_usb_spawn_poller`), counted in
//! ticks — no busy spin, no blocking callback.
//!
//! Slice-1 scope: one TX frame in flight (busy drops are
//! counted); link state is tracked from the interrupt
//! endpoint but not published (no carrier setter export for
//! module netifs yet); link-change medium/bulkin
//! reprogramming, multicast programming and offload
//! advertisement stay built-in-only.
//!
//! Lifecycle identity: each claim stamps a monotonic
//! generation; completion/poller cookies carry (slot,
//! generation, event) and stale generations are dropped.

use core::sync::atomic::{AtomicBool, AtomicU32, AtomicU64, AtomicUsize, Ordering};

use crate::codec;

const NAME: &[u8] = b"ax88179-module";
const MATCH_VENDOR_PRODUCT: u16 = 1 << 0;
/// The flag of `narf_register_usb_driver` for a driver whose device alone may
/// move its link into U1 or U2 (`disable_hub_initiated_lpm`).
const DRIVER_DISABLE_HUB_INITIATED_LPM: u16 = 1 << 6;
const MAX_DEVICES: usize = 4;
const CONFIG_BUF: usize = 1024;
const CTRL_BUF: usize = 64;
const TX_BUF: usize = 16 * 1024;

const EAGAIN: i32 = -11;
const ENODEV: i32 = -19;
const EINVAL: i32 = -22;
const ENOSPC: i32 = -28;
const ENOMEM: i32 = -12;

const EV_SETUP: u64 = 1;
const EV_RX: u64 = 2;
const EV_TX: u64 = 3;
const EV_NOTIFY: u64 = 4;
const EV_TICK: u64 = 5;

// Bring-up stages. RESET_POST stages are ST_POST + index.
const ST_CONFIGURE: u32 = 1;
const ST_SET_CONFIG: u32 = 2;
const ST_PRE0: u32 = 3;
const ST_PRE1: u32 = 4;
const ST_DELAY500: u32 = 5;
const ST_CLK: u32 = 6;
const ST_DELAY200: u32 = 7;
const ST_AUTO_EEPROM: u32 = 8;
const ST_AUTO_CLK_READ: u32 = 9;
const ST_AUTO_CLK_WRITE: u32 = 10;
const ST_AUTO_RST_READ: u32 = 11;
const ST_AUTO_RST_WRITE: u32 = 12;
const ST_MAC: u32 = 13;
const ST_POST: u32 = 14; // +0..8
const ST_BMCR_READ: u32 = 22;
const ST_BMCR_WRITE: u32 = 23;
const ST_RUNNING: u32 = 24;
const ST_STOPPED: u32 = 25;
const ST_FAILED: u32 = 0xff;

unsafe extern "C" {
    fn narf_monotonic_ns() -> u64;
    fn narf_preempt_disable();
    fn narf_preempt_enable();
    fn narf_printk(ptr: *const u8, len: usize) -> i32;
    fn narf_kmalloc(size: usize, align: usize) -> *mut u8;
    fn narf_kfree(ptr: *mut u8, size: usize, align: usize);
    #[allow(clippy::too_many_arguments)]
    fn narf_register_usb_driver(
        name: *const u8,
        name_len: usize,
        match_flags: u16,
        vendor: u16,
        product: u16,
        class: u8,
        subclass: u8,
        protocol: u8,
        probe: usize,
    ) -> i32;
    fn narf_usb_config_descriptor(dev: u64, buf: *mut u8, len: usize, out_len: *mut usize) -> i32;
    fn narf_usb_configure(
        dev: u64,
        endpoints: *const u8,
        count: usize,
        callback: usize,
        cookie: u64,
        out_urb: *mut u64,
    ) -> i32;
    fn narf_usb_control(
        dev: u64,
        setup: *const u8,
        data: *const u8,
        len: usize,
        callback: usize,
        cookie: u64,
        out_urb: *mut u64,
    ) -> i32;
    fn narf_usb_submit(
        dev: u64,
        endpoint: u8,
        data: *const u8,
        len: usize,
        callback: usize,
        cookie: u64,
        out_urb: *mut u64,
    ) -> i32;
    fn narf_usb_poll(dev: u64, urb: u64, buf: *mut u8, len: usize, out_len: *mut usize) -> i32;
    fn narf_usb_cancel(dev: u64, urb: u64) -> i32;
    fn narf_usb_spawn_poller(dev: u64, callback: usize, cookie: u64) -> i32;
    fn narf_usb_netif_register_with_context(
        dev: u64,
        mac: *const u8,
        tx_callback: usize,
        out_ifindex: *mut u32,
    ) -> i32;
    fn narf_usb_netif_rx(dev: u64, ifindex: u32, frame: *mut u8, len: usize) -> i32;
}

struct Device {
    token: AtomicU64,
    generation: AtomicU64,
    busy: AtomicBool,
    stage: AtomicU32,
    ticks: AtomicU32,
    config_value: AtomicU32,
    bulk_in: AtomicU32,
    bulk_out: AtomicU32,
    bulk_out_mps: AtomicU32,
    notify_ep: AtomicU32,
    mac: [AtomicU32; 2],
    ifindex: AtomicU32,
    link_up: AtomicBool,
    scratch: AtomicU32,
    setup_urb: AtomicU64,
    rx_urb: AtomicU64,
    tx_urb: AtomicU64,
    notify_urb: AtomicU64,
    ctrl_buf: AtomicUsize,
    rx_buf: AtomicUsize,
    tx_buf: AtomicUsize,
    rx_bytes: AtomicU64,
    tx_bytes: AtomicU64,
    drops: AtomicU64,
}

/// Take a lock word. Its holder is not preempted: a task that the timer put in
/// its place on the same CPU would wait for a holder that cannot go on.
fn lock_word(word: &AtomicBool) {
    // SAFETY: undone by `unlock_word`.
    unsafe { narf_preempt_disable() };
    while word
        .compare_exchange_weak(false, true, Ordering::Acquire, Ordering::Relaxed)
        .is_err()
    {
        // SAFETY: reads a clock. The kernel answers the holder's TLB flush there
        // for a waiter with interrupts masked.
        unsafe { narf_monotonic_ns() };
        core::hint::spin_loop();
    }
}

fn unlock_word(word: &AtomicBool) {
    word.store(false, Ordering::Release);
    // SAFETY: pairs with `lock_word`, or with a `try_lock` that took the lock.
    unsafe { narf_preempt_enable() };
}

impl Device {
    const fn new() -> Self {
        Self {
            token: AtomicU64::new(0),
            generation: AtomicU64::new(0),
            busy: AtomicBool::new(false),
            stage: AtomicU32::new(0),
            ticks: AtomicU32::new(0),
            config_value: AtomicU32::new(0),
            bulk_in: AtomicU32::new(0),
            bulk_out: AtomicU32::new(0),
            bulk_out_mps: AtomicU32::new(0),
            notify_ep: AtomicU32::new(0),
            mac: [AtomicU32::new(0), AtomicU32::new(0)],
            ifindex: AtomicU32::new(0),
            link_up: AtomicBool::new(false),
            scratch: AtomicU32::new(0),
            setup_urb: AtomicU64::new(0),
            rx_urb: AtomicU64::new(0),
            tx_urb: AtomicU64::new(0),
            notify_urb: AtomicU64::new(0),
            ctrl_buf: AtomicUsize::new(0),
            rx_buf: AtomicUsize::new(0),
            tx_buf: AtomicUsize::new(0),
            rx_bytes: AtomicU64::new(0),
            tx_bytes: AtomicU64::new(0),
            drops: AtomicU64::new(0),
        }
    }
    fn lock(&self) {
        lock_word(&self.busy);
    }
    fn try_lock(&self) -> bool {
        // SAFETY: undone here, or by `unlock`.
        unsafe { narf_preempt_disable() };
        let taken = self
            .busy
            .compare_exchange(false, true, Ordering::Acquire, Ordering::Relaxed)
            .is_ok();
        if !taken {
            // SAFETY: pairs with the call above.
            unsafe { narf_preempt_enable() };
        }
        taken
    }
    fn unlock(&self) {
        unlock_word(&self.busy);
    }
    fn mac_bytes(&self) -> [u8; 6] {
        let lo = self.mac[0].load(Ordering::Acquire).to_le_bytes();
        let hi = self.mac[1].load(Ordering::Acquire).to_le_bytes();
        [lo[0], lo[1], lo[2], lo[3], hi[0], hi[1]]
    }
}

static DEVICES: [Device; MAX_DEVICES] = [const { Device::new() }; MAX_DEVICES];
static NEXT_GENERATION: AtomicU64 = AtomicU64::new(1);

fn log(msg: &[u8]) {
    // SAFETY: live readable slice for the call.
    unsafe {
        narf_printk(msg.as_ptr(), msg.len());
    }
}
fn log_num(prefix: &[u8], value: u64, suffix: &[u8]) {
    let mut digits = [b'0'; 20];
    let mut first = digits.len();
    let mut v = value;
    for slot in digits.iter_mut().rev() {
        *slot = b'0' + (v % 10) as u8;
        first -= 1;
        v /= 10;
        if v == 0 {
            break;
        }
    }
    log(prefix);
    if let Some(n) = digits.get(first..) {
        log(n);
    }
    log(suffix);
}

fn cookie(dev: &Device, slot: usize, event: u64) -> u64 {
    (dev.generation.load(Ordering::Acquire) << 16) | ((slot as u64) << 8) | event
}
fn alloc_buf(size: usize) -> usize {
    // SAFETY: plain allocation request; null checked by callers.
    unsafe { narf_kmalloc(size, 8) as usize }
}
fn free_buf(ptr: &AtomicUsize, size: usize) {
    let p = ptr.swap(0, Ordering::AcqRel);
    if p != 0 {
        // SAFETY: p came from alloc_buf(size), freed once (swap).
        unsafe { narf_kfree(p as *mut u8, size, 8) };
    }
}
fn buf_slice<'a>(ptr: &AtomicUsize, len: usize) -> Option<&'a mut [u8]> {
    let p = ptr.load(Ordering::Acquire);
    if p == 0 {
        return None;
    }
    // SAFETY: probe-allocated buffer of at least `len` bytes,
    // owned by this device, touched only under its lock.
    Some(unsafe { core::slice::from_raw_parts_mut(p as *mut u8, len) })
}
fn release_claim(dev: &Device) {
    free_buf(&dev.ctrl_buf, CTRL_BUF);
    free_buf(&dev.rx_buf, codec::AX_RX_BUF_LEN);
    free_buf(&dev.tx_buf, TX_BUF);
    dev.stage.store(0, Ordering::Release);
    dev.token.store(0, Ordering::Release);
}

extern "C" fn probe_c(dev_token: u64) -> i32 {
    let mut cfg = core::mem::MaybeUninit::<[u8; CONFIG_BUF]>::uninit();
    let mut cfg_len = 0usize;
    // SAFETY: cfg writable for CONFIG_BUF; cfg_len writable.
    let rc = unsafe {
        narf_usb_config_descriptor(dev_token, cfg.as_mut_ptr().cast(), CONFIG_BUF, &mut cfg_len)
    };
    if rc != 0 {
        return if rc == ENODEV { ENODEV } else { EINVAL };
    }
    // SAFETY: kernel initialised cfg_len bytes on success.
    let cfg =
        unsafe { core::slice::from_raw_parts(cfg.as_ptr().cast::<u8>(), cfg_len.min(CONFIG_BUF)) };
    let Some(f) = codec::find_function(cfg) else {
        return ENODEV;
    };
    let Some((slot, dev)) = DEVICES.iter().enumerate().find(|(_, d)| {
        d.token
            .compare_exchange(0, dev_token, Ordering::AcqRel, Ordering::Acquire)
            .is_ok()
    }) else {
        return ENOSPC;
    };
    // Lazy allocation: buffers exist only for a claimed device.
    dev.ctrl_buf.store(alloc_buf(CTRL_BUF), Ordering::Release);
    dev.rx_buf
        .store(alloc_buf(codec::AX_RX_BUF_LEN), Ordering::Release);
    dev.tx_buf.store(alloc_buf(TX_BUF), Ordering::Release);
    if dev.ctrl_buf.load(Ordering::Acquire) == 0
        || dev.rx_buf.load(Ordering::Acquire) == 0
        || dev.tx_buf.load(Ordering::Acquire) == 0
    {
        release_claim(dev);
        return ENOMEM;
    }
    dev.generation.store(
        NEXT_GENERATION.fetch_add(1, Ordering::AcqRel),
        Ordering::Release,
    );
    dev.config_value
        .store(u32::from(f.config_value), Ordering::Relaxed);
    dev.bulk_in
        .store(u32::from(f.bulk_in_ep), Ordering::Relaxed);
    dev.bulk_out
        .store(u32::from(f.bulk_out_ep), Ordering::Relaxed);
    dev.bulk_out_mps
        .store(u32::from(f.bulk_out_max_packet), Ordering::Relaxed);
    dev.notify_ep
        .store(u32::from(f.notify_ep), Ordering::Relaxed);
    dev.ifindex.store(0, Ordering::Relaxed);
    dev.link_up.store(false, Ordering::Relaxed);
    dev.ticks.store(0, Ordering::Relaxed);
    // 1 ms poller drives the reset waits; it retires itself
    // once bring-up completes (non-zero return).
    // Under the lock: the poller may run on another CPU before the first
    // request is out, and a tick that finds stage 0 retires it.
    dev.lock();
    // SAFETY: on_event stays mapped until unload retires the
    // context (and with it the poller).
    let rc =
        unsafe { narf_usb_spawn_poller(dev_token, on_event as usize, cookie(dev, slot, EV_TICK)) };
    if rc != 0 {
        dev.unlock();
        release_claim(dev);
        return rc;
    }
    let rc = submit_setup(dev, slot, ST_CONFIGURE);
    dev.unlock();
    if rc != 0 {
        release_claim(dev);
        return rc;
    }
    0
}

fn setup_packet(rt: u8, req: u8, value: u16, index: u16, length: u16) -> [u8; 8] {
    let [v0, v1] = value.to_le_bytes();
    let [i0, i1] = index.to_le_bytes();
    let [l0, l1] = length.to_le_bytes();
    [rt, req, v0, v1, i0, i1, l0, l1]
}

/// One control transfer. `data` is the OUT data stage (its
/// length is `wLength`); for IN pass `None` + `in_len`.
fn control(
    dev: &Device,
    slot: usize,
    rt: u8,
    req: u8,
    value: u16,
    index: u16,
    data: Option<&[u8]>,
    in_len: u16,
) -> Result<u64, i32> {
    let wlength = data.map_or(in_len, |d| d.len() as u16);
    let setup = setup_packet(rt, req, value, index, wlength);
    let (ptr, len) = match data {
        Some(d) => (d.as_ptr(), d.len()),
        None => (core::ptr::null(), 0),
    };
    let mut urb = 0u64;
    // SAFETY: setup/data copied before return; urb writable;
    // on_event mapped until unload retires this context.
    let rc = unsafe {
        narf_usb_control(
            dev.token.load(Ordering::Acquire),
            setup.as_ptr(),
            ptr,
            len,
            on_event as usize,
            cookie(dev, slot, EV_SETUP),
            &mut urb,
        )
    };
    if rc == 0 {
        Ok(urb)
    } else {
        Err(rc)
    }
}

fn mac_write(dev: &Device, slot: usize, w: &codec::AxMacWrite) -> Result<u64, i32> {
    let (rt, req, value, index) = codec::ax_mac_setup(false, w.reg, w.data.len() as u16);
    control(dev, slot, rt, req, value, index, Some(w.data), 0)
}

/// Expected IN length for a stage (0 = no data stage back).
fn stage_in_len(stage: u32) -> u16 {
    match stage {
        ST_AUTO_EEPROM | ST_AUTO_RST_READ | ST_BMCR_READ => 2,
        ST_AUTO_CLK_READ => 1,
        ST_MAC => 6,
        _ => 0,
    }
}

fn submit_setup(dev: &Device, slot: usize, stage: u32) -> i32 {
    let token = dev.token.load(Ordering::Acquire);
    let result = match stage {
        ST_CONFIGURE => {
            let notify = dev.notify_ep.load(Ordering::Relaxed) as u8;
            let endpoints = [
                notify,
                dev.bulk_in.load(Ordering::Relaxed) as u8,
                dev.bulk_out.load(Ordering::Relaxed) as u8,
            ];
            let (ptr, count) = if notify != 0 {
                (endpoints.as_ptr(), 3)
            } else {
                // SAFETY: endpoints[1..] is the bulk pair.
                (unsafe { endpoints.as_ptr().add(1) }, 2)
            };
            let mut urb = 0u64;
            // SAFETY: endpoints readable; urb writable.
            let rc = unsafe {
                narf_usb_configure(
                    token,
                    ptr,
                    count,
                    on_event as usize,
                    cookie(dev, slot, EV_SETUP),
                    &mut urb,
                )
            };
            if rc == 0 {
                Ok(urb)
            } else {
                Err(rc)
            }
        }
        ST_SET_CONFIG => control(
            dev,
            slot,
            0x00,
            9,
            dev.config_value.load(Ordering::Relaxed) as u16,
            0,
            None,
            0,
        ),
        ST_PRE0 => mac_write(dev, slot, &codec::RESET_PRE[0]),
        ST_PRE1 => mac_write(dev, slot, &codec::RESET_PRE[1]),
        ST_CLK => mac_write(dev, slot, &codec::RESET_CLK),
        ST_AUTO_EEPROM => {
            let (rt, req, value, index) = codec::ax_eeprom_setup(true, 0x43);
            control(dev, slot, rt, req, value, index, None, 2)
        }
        ST_AUTO_CLK_READ => {
            let (rt, req, value, index) = codec::ax_mac_setup(true, codec::AX_CLK_SELECT, 1);
            control(dev, slot, rt, req, value, index, None, 1)
        }
        ST_AUTO_CLK_WRITE => {
            let v = [dev.scratch.load(Ordering::Relaxed) as u8 | codec::AX_CLK_SELECT_ULR];
            let (rt, req, value, index) = codec::ax_mac_setup(false, codec::AX_CLK_SELECT, 1);
            control(dev, slot, rt, req, value, index, Some(&v), 0)
        }
        ST_AUTO_RST_READ => {
            let (rt, req, value, index) = codec::ax_mac_setup(true, codec::AX_PHYPWR_RSTCTL, 2);
            control(dev, slot, rt, req, value, index, None, 2)
        }
        ST_AUTO_RST_WRITE => {
            let v = (dev.scratch.load(Ordering::Relaxed) as u16 | codec::AX_PHYPWR_RSTCTL_AT)
                .to_le_bytes();
            let (rt, req, value, index) = codec::ax_mac_setup(false, codec::AX_PHYPWR_RSTCTL, 2);
            control(dev, slot, rt, req, value, index, Some(&v), 0)
        }
        ST_MAC => {
            let (rt, req, value, index) = codec::ax_mac_setup(true, codec::AX_NODE_ID, 6);
            control(dev, slot, rt, req, value, index, None, 6)
        }
        ST_POST..=21 => mac_write(dev, slot, &codec::RESET_POST[(stage - ST_POST) as usize]),
        ST_BMCR_READ => {
            let (rt, req, value, index) = codec::ax_phy_setup(true, codec::MII_BMCR);
            control(dev, slot, rt, req, value, index, None, 2)
        }
        ST_BMCR_WRITE => {
            let v = (dev.scratch.load(Ordering::Relaxed) as u16
                | codec::BMCR_ANENABLE
                | codec::BMCR_ANRESTART)
                .to_le_bytes();
            let (rt, req, value, index) = codec::ax_phy_setup(false, codec::MII_BMCR);
            control(dev, slot, rt, req, value, index, Some(&v), 0)
        }
        _ => Err(EINVAL),
    };
    match result {
        Ok(urb) => {
            dev.stage.store(stage, Ordering::Release);
            dev.setup_urb.store(urb, Ordering::Release);
            0
        }
        Err(rc) => rc,
    }
}

fn fail(dev: &Device, stage: u32) {
    dev.stage.store(ST_FAILED, Ordering::Release);
    log_num(b"ax88179: bring-up step ", u64::from(stage), b" failed\n");
}

/// Advance, entering delay stages by arming the tick count.
fn advance(dev: &Device, slot: usize, next: u32) {
    if next == ST_DELAY500 || next == ST_DELAY200 {
        dev.ticks.store(0, Ordering::Release);
        dev.stage.store(next, Ordering::Release);
        return;
    }
    if submit_setup(dev, slot, next) != 0 {
        // Auto-detach is best-effort (built-in parity): any
        // failure skips straight to the MAC read.
        if (ST_AUTO_EEPROM..=ST_AUTO_RST_WRITE).contains(&next) {
            advance(dev, slot, ST_MAC);
        } else {
            fail(dev, next);
        }
    }
}

fn on_tick(dev: &Device, slot: usize) -> i32 {
    let stage = dev.stage.load(Ordering::Acquire);
    let wait = match stage {
        ST_DELAY500 => 500,
        ST_DELAY200 => 200,
        ST_RUNNING | ST_STOPPED | ST_FAILED | 0 => return 1, // retire poller
        _ => return 0,
    };
    if dev.ticks.fetch_add(1, Ordering::AcqRel) + 1 >= wait {
        advance(
            dev,
            slot,
            if stage == ST_DELAY500 {
                ST_CLK
            } else {
                ST_AUTO_EEPROM
            },
        );
    }
    0
}

fn on_setup(dev: &Device, slot: usize) {
    let token = dev.token.load(Ordering::Acquire);
    let stage = dev.stage.load(Ordering::Acquire);
    if !(ST_CONFIGURE..ST_RUNNING).contains(&stage) || stage == ST_DELAY500 || stage == ST_DELAY200
    {
        return;
    }
    let in_len = stage_in_len(stage);
    let mut n = 0usize;
    let status = if in_len > 0 {
        let Some(buf) = buf_slice(&dev.ctrl_buf, CTRL_BUF) else {
            return fail(dev, stage);
        };
        // SAFETY: buf writable for CTRL_BUF; n writable.
        unsafe {
            narf_usb_poll(
                token,
                dev.setup_urb.load(Ordering::Acquire),
                buf.as_mut_ptr(),
                CTRL_BUF,
                &mut n,
            )
        }
    } else {
        // SAFETY: no data comes back; n writable.
        unsafe {
            narf_usb_poll(
                token,
                dev.setup_urb.load(Ordering::Acquire),
                core::ptr::null_mut(),
                0,
                &mut n,
            )
        }
    };
    if status == EAGAIN {
        return;
    }
    if status != 0 || (in_len > 0 && n != in_len as usize) {
        if (ST_AUTO_EEPROM..=ST_AUTO_RST_WRITE).contains(&stage) {
            return advance(dev, slot, ST_MAC);
        }
        return fail(dev, stage);
    }
    match stage {
        ST_CONFIGURE => advance(dev, slot, ST_SET_CONFIG),
        ST_SET_CONFIG => advance(dev, slot, ST_PRE0),
        ST_PRE0 => advance(dev, slot, ST_PRE1),
        ST_PRE1 => advance(dev, slot, ST_DELAY500),
        ST_CLK => advance(dev, slot, ST_DELAY200),
        ST_AUTO_EEPROM => {
            let word = buf_slice(&dev.ctrl_buf, CTRL_BUF)
                .map(|b| u16::from_le_bytes([b[0], b[1]]))
                .unwrap_or(0xFFFF);
            if word == 0xFFFF || word & 0x0100 == 0 {
                advance(dev, slot, ST_MAC);
            } else {
                advance(dev, slot, ST_AUTO_CLK_READ);
            }
        }
        ST_AUTO_CLK_READ => {
            dev.scratch.store(
                buf_slice(&dev.ctrl_buf, CTRL_BUF).map_or(0, |b| u32::from(b[0])),
                Ordering::Release,
            );
            advance(dev, slot, ST_AUTO_CLK_WRITE);
        }
        ST_AUTO_CLK_WRITE => advance(dev, slot, ST_AUTO_RST_READ),
        ST_AUTO_RST_READ => {
            dev.scratch.store(
                buf_slice(&dev.ctrl_buf, CTRL_BUF)
                    .map_or(0, |b| u32::from(u16::from_le_bytes([b[0], b[1]]))),
                Ordering::Release,
            );
            advance(dev, slot, ST_AUTO_RST_WRITE);
        }
        ST_AUTO_RST_WRITE => advance(dev, slot, ST_MAC),
        ST_MAC => {
            let mac = buf_slice(&dev.ctrl_buf, CTRL_BUF).map(|b| {
                let mut m = [0u8; 6];
                m.copy_from_slice(&b[..6]);
                m
            });
            let Some(mac) = mac.filter(codec::mac_is_valid) else {
                return fail(dev, stage);
            };
            dev.mac[0].store(
                u32::from_le_bytes([mac[0], mac[1], mac[2], mac[3]]),
                Ordering::Release,
            );
            dev.mac[1].store(
                u32::from_le_bytes([mac[4], mac[5], 0, 0]),
                Ordering::Release,
            );
            advance(dev, slot, ST_POST);
        }
        ST_POST..=21 => advance(dev, slot, stage + 1),
        ST_BMCR_READ => {
            dev.scratch.store(
                buf_slice(&dev.ctrl_buf, CTRL_BUF)
                    .map_or(0, |b| u32::from(u16::from_le_bytes([b[0], b[1]]))),
                Ordering::Release,
            );
            advance(dev, slot, ST_BMCR_WRITE);
        }
        ST_BMCR_WRITE => publish(dev, slot),
        _ => {}
    }
}

fn publish(dev: &Device, slot: usize) {
    let token = dev.token.load(Ordering::Acquire);
    let mac = dev.mac_bytes();
    let mut ifindex = 0u32;
    // Registration waits for other tasks that configure interfaces, which no
    // holder of a spin lock may do. The device is not running yet, so nothing
    // but its removal, which changes the generation, happens meanwhile.
    let generation = dev.generation.load(Ordering::Acquire);
    dev.unlock();
    // SAFETY: mac readable; ifindex writable; tx_c mapped
    // until unload withdraws the netif.
    let rc = unsafe {
        narf_usb_netif_register_with_context(token, mac.as_ptr(), tx_c as usize, &mut ifindex)
    };
    dev.lock();
    if dev.generation.load(Ordering::Acquire) != generation {
        return;
    }
    if rc != 0 {
        fail(dev, ST_RUNNING);
        log(b"ax88179: netif registration failed\n");
        return;
    }
    dev.ifindex.store(ifindex, Ordering::Release);
    dev.stage.store(ST_RUNNING, Ordering::Release);
    log_num(
        b"ax88179: module driver bound ifindex ",
        u64::from(ifindex),
        b"\n",
    );
    submit_rx(dev, slot);
    if dev.notify_ep.load(Ordering::Acquire) != 0 {
        submit_notify(dev, slot);
    }
}

fn submit_in(dev: &Device, slot: usize, ep: u32, len: usize, event: u64, urb_slot: &AtomicU64) {
    let mut urb = 0u64;
    // SAFETY: IN transfer; urb writable; callback mapped.
    let rc = unsafe {
        narf_usb_submit(
            dev.token.load(Ordering::Acquire),
            ep as u8,
            core::ptr::null(),
            len,
            on_event as usize,
            cookie(dev, slot, event),
            &mut urb,
        )
    };
    urb_slot.store(if rc == 0 { urb } else { 0 }, Ordering::Release);
}
fn submit_rx(dev: &Device, slot: usize) {
    submit_in(
        dev,
        slot,
        dev.bulk_in.load(Ordering::Relaxed),
        codec::AX_RX_BUF_LEN,
        EV_RX,
        &dev.rx_urb,
    );
}
fn submit_notify(dev: &Device, slot: usize) {
    submit_in(
        dev,
        slot,
        dev.notify_ep.load(Ordering::Relaxed),
        16,
        EV_NOTIFY,
        &dev.notify_urb,
    );
}

fn on_rx(dev: &Device, slot: usize) {
    let token = dev.token.load(Ordering::Acquire);
    let urb = dev.rx_urb.load(Ordering::Acquire);
    if urb == 0 {
        return;
    }
    let Some(buf) = buf_slice(&dev.rx_buf, codec::AX_RX_BUF_LEN) else {
        return;
    };
    let mut n = 0usize;
    // SAFETY: buf writable for AX_RX_BUF_LEN; n writable.
    let status =
        unsafe { narf_usb_poll(token, urb, buf.as_mut_ptr(), codec::AX_RX_BUF_LEN, &mut n) };
    if status == EAGAIN {
        return;
    }
    dev.rx_urb.store(0, Ordering::Release);
    if status == ENODEV {
        return;
    }
    if status == 0 && n > 0 && n <= codec::AX_RX_BUF_LEN {
        let ifindex = dev.ifindex.load(Ordering::Acquire);
        let base = buf.as_mut_ptr();
        // Deliver with the slot lock dropped: the stack may answer
        // a frame at once, and `tx_c` takes the same lock. The RX
        // buffer stays ours meanwhile: no request has it, and only
        // the end of this function posts the next.
        let generation = dev.generation.load(Ordering::Acquire);
        dev.unlock();
        let mut walk = codec::RxWalk::new(&buf[..n]);
        for frame in walk.by_ref() {
            // SAFETY: frame lies inside buf[..n] by the walk.
            let rc =
                unsafe { narf_usb_netif_rx(token, ifindex, base.add(frame.offset), frame.len) };
            if rc == 0 {
                dev.rx_bytes.fetch_add(frame.len as u64, Ordering::Relaxed);
            } else {
                dev.drops.fetch_add(1, Ordering::Relaxed);
            }
        }
        dev.drops.fetch_add(walk.dropped as u64, Ordering::Relaxed);
        dev.lock();
        // The lock was free meanwhile: the module may have been stopped.
        if dev.generation.load(Ordering::Acquire) != generation {
            return;
        }
    }
    if dev.stage.load(Ordering::Acquire) == ST_RUNNING {
        submit_rx(dev, slot);
    }
}

fn on_notify(dev: &Device, slot: usize) {
    let token = dev.token.load(Ordering::Acquire);
    let urb = dev.notify_urb.load(Ordering::Acquire);
    if urb == 0 {
        return;
    }
    let mut note = [0u8; 16];
    let mut n = 0usize;
    // SAFETY: note writable; n writable.
    let status = unsafe { narf_usb_poll(token, urb, note.as_mut_ptr(), note.len(), &mut n) };
    if status == EAGAIN {
        return;
    }
    dev.notify_urb.store(0, Ordering::Release);
    if status == ENODEV {
        return;
    }
    if status == 0 {
        if let Some(up) = codec::ax_interrupt_link(&note[..n.min(note.len())]) {
            dev.link_up.store(up, Ordering::Release);
        }
    }
    if dev.stage.load(Ordering::Acquire) == ST_RUNNING {
        submit_notify(dev, slot);
    }
}

fn on_tx(dev: &Device) {
    let urb = dev.tx_urb.load(Ordering::Acquire);
    if urb == 0 {
        return;
    }
    let mut n = 0usize;
    // SAFETY: OUT transfer; n writable.
    let status = unsafe {
        narf_usb_poll(
            dev.token.load(Ordering::Acquire),
            urb,
            core::ptr::null_mut(),
            0,
            &mut n,
        )
    };
    if status == EAGAIN {
        return;
    }
    dev.tx_urb.store(0, Ordering::Release);
    if status == 0 {
        dev.tx_bytes.fetch_add(n as u64, Ordering::Relaxed);
    }
}

/// Netif TX: 8-byte segment header + frame on bulk-OUT.
extern "C" fn tx_c(dev_token: u64, frame: *const u8, len: usize) -> i32 {
    let Some((slot, dev)) = DEVICES
        .iter()
        .enumerate()
        .find(|(_, d)| d.token.load(Ordering::Acquire) == dev_token)
    else {
        return ENODEV;
    };
    if frame.is_null() || len == 0 || len + 8 > TX_BUF {
        return EINVAL;
    }
    dev.lock();
    let rc = tx_locked(dev, slot, frame, len);
    dev.unlock();
    rc
}

fn tx_locked(dev: &Device, slot: usize, frame: *const u8, len: usize) -> i32 {
    if dev.stage.load(Ordering::Acquire) != ST_RUNNING {
        return ENODEV;
    }
    if dev.tx_urb.load(Ordering::Acquire) != 0 {
        dev.drops.fetch_add(1, Ordering::Relaxed);
        return EAGAIN;
    }
    let Some(buf) = buf_slice(&dev.tx_buf, TX_BUF) else {
        return ENOMEM;
    };
    let mps = dev.bulk_out_mps.load(Ordering::Acquire) as u16;
    buf[..8].copy_from_slice(&codec::tx_header(len, mps));
    // SAFETY: stack promises len readable bytes for the call.
    let frame = unsafe { core::slice::from_raw_parts(frame, len) };
    buf[8..8 + len].copy_from_slice(frame);
    let mut urb = 0u64;
    // SAFETY: buf copied before return; urb writable.
    let rc = unsafe {
        narf_usb_submit(
            dev.token.load(Ordering::Acquire),
            dev.bulk_out.load(Ordering::Relaxed) as u8,
            buf.as_ptr(),
            len + 8,
            on_event as usize,
            cookie(dev, slot, EV_TX),
            &mut urb,
        )
    };
    if rc == 0 {
        dev.tx_urb.store(urb, Ordering::Release);
    }
    rc
}

extern "C" fn on_event(cookie_value: u64) -> i32 {
    let slot = ((cookie_value >> 8) & 0xff) as usize;
    let generation = cookie_value >> 16;
    let Some(dev) = DEVICES.get(slot) else {
        return EINVAL;
    };
    if dev.token.load(Ordering::Acquire) == 0
        || dev.generation.load(Ordering::Acquire) != generation
    {
        return ENODEV; // Stale binding: never act on it.
    }
    if cookie_value & 0xff == EV_TICK {
        // The poller may have taken the CPU from the probe while that holds the
        // lock: waiting here would keep it from ever releasing it. The next
        // tick is 1 ms away.
        if !dev.try_lock() {
            return 0;
        }
    } else {
        dev.lock();
    }
    let rc = match cookie_value & 0xff {
        EV_SETUP => {
            on_setup(dev, slot);
            0
        }
        EV_RX => {
            on_rx(dev, slot);
            0
        }
        EV_TX => {
            on_tx(dev);
            0
        }
        EV_NOTIFY => {
            on_notify(dev, slot);
            0
        }
        EV_TICK => on_tick(dev, slot),
        _ => 0,
    };
    dev.unlock();
    rc
}

pub fn register() {
    // SAFETY: NAME is 'static; probe_c mapped until unload
    // unregisters the match.
    let rc = unsafe {
        narf_register_usb_driver(
            NAME.as_ptr(),
            NAME.len(),
            MATCH_VENDOR_PRODUCT | DRIVER_DISABLE_HUB_INITIATED_LPM,
            codec::AX_VENDOR_ID,
            codec::AX_PRODUCT_ID,
            0,
            0,
            0,
            probe_c as usize,
        )
    };
    if rc != 0 {
        log(b"ax88179: match registration failed\n");
    }
}

/// Module unload: bump generation, cancel posted requests,
/// free probe buffers. Kernel sweep withdraws the netif.
pub fn exit() {
    for dev in DEVICES.iter() {
        let token = dev.token.load(Ordering::Acquire);
        if token == 0 {
            continue;
        }
        dev.lock();
        dev.stage.store(ST_STOPPED, Ordering::Release);
        dev.generation.store(
            NEXT_GENERATION.fetch_add(1, Ordering::AcqRel),
            Ordering::Release,
        );
        for urb in [
            dev.setup_urb.swap(0, Ordering::AcqRel),
            dev.rx_urb.swap(0, Ordering::AcqRel),
            dev.notify_urb.swap(0, Ordering::AcqRel),
            dev.tx_urb.swap(0, Ordering::AcqRel),
        ] {
            if urb != 0 {
                // SAFETY: this device's own request ids.
                unsafe { narf_usb_cancel(token, urb) };
            }
        }
        dev.unlock();
        release_claim(dev);
    }
}
