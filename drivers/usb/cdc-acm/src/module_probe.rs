// SPDX-License-Identifier: GPL-2.0-or-later
// SPDX-FileCopyrightText: NARF contributors
// Linux kernel credits: see LICENSES.md.

//! Loadable CDC-ACM serial driver over the USB datapath
//! C-ABI, shaped like the cp210x module probe: fixed table
//! of atomics, buffers `narf_kmalloc`'d at probe (never at
//! registration), every transfer through the `narf_usb_*`
//! KSYMTAB exports.
//!
//! Bring-up mirrors the built-in bind: configure endpoints
//! → SET_CONFIGURATION → `SET_LINE_CODING(115200 8N1)`
//! (advisory) → `SET_CONTROL_LINE_STATE(DTR|RTS)` (advisory)
//! → publish `/dev/ttyACM<N>` (`narf_usb_serial_register`
//! family 4), post bulk-IN + notification drains. Writer
//! kicks drain the node's TX ring onto bulk-OUT; received
//! bytes go to the node's RX ring. Termios/modem actuation
//! after bind runs kernel-side through the ttyACM bridge
//! transport seam (the module owns the byte datapath);
//! SerialState notifications are decoded and counted here —
//! folding them into node modem state has no export yet.
//!
//! Matches register Comm/ACM with protocols 0x00–0x06 (the
//! PSTN ACM protocol range) so an RNDIS function
//! (Comm/ACM/0xFF) is never claimed by this module.
//!
//! Lifecycle identity: monotonic generation in every
//! completion/kick cookie; stale generations dropped.

use core::sync::atomic::{AtomicBool, AtomicU32, AtomicU64, AtomicUsize, Ordering};

use crate::codec;

const NAME: &[u8] = b"cdc_acm-module";
const MATCH_INT_CLASS: u16 = 1 << 1;
const MATCH_INT_SUBCLASS: u16 = 1 << 2;
const MATCH_INT_PROTOCOL: u16 = 1 << 3;
/// The flag of `narf_register_usb_driver` for a driver whose device alone may
/// move its link into U1 or U2 (`disable_hub_initiated_lpm`).
const DRIVER_DISABLE_HUB_INITIATED_LPM: u16 = 1 << 6;
/// `narf_usb_serial_register` family code for ttyACM.
const FAMILY_CDC_ACM: u32 = 4;
const MAX_DEVICES: usize = 4;
const CONFIG_BUF: usize = 1024;
const RX_BUF: usize = 4096;
const TX_BUF: usize = 4096;

const EAGAIN: i32 = -11;
const ENODEV: i32 = -19;
const EINVAL: i32 = -22;
const ENOSPC: i32 = -28;
const ENOMEM: i32 = -12;

const EV_SETUP: u64 = 1;
const EV_RX: u64 = 2;
const EV_TX: u64 = 3;
const EV_NOTIFY: u64 = 4;
const EV_KICK: u64 = 5;

const ST_CONFIGURE: u32 = 1;
const ST_SET_CONFIG: u32 = 2;
const ST_LINE_CODING: u32 = 3;
const ST_CONTROL_LINES: u32 = 4;
const ST_RUNNING: u32 = 5;
const ST_STOPPED: u32 = 6;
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
    fn narf_usb_serial_register(
        dev: u64,
        family: u32,
        kick: usize,
        cookie: u64,
        out_port: *mut u32,
    ) -> i32;
    fn narf_usb_serial_tx(
        dev: u64,
        port: u32,
        buf: *mut u8,
        len: usize,
        out_len: *mut usize,
    ) -> i32;
    fn narf_usb_serial_rx(dev: u64, port: u32, data: *const u8, len: usize) -> i32;
}

struct Device {
    token: AtomicU64,
    generation: AtomicU64,
    busy: AtomicBool,
    stage: AtomicU32,
    config_value: AtomicU32,
    comm_iface: AtomicU32,
    bulk_in: AtomicU32,
    bulk_out: AtomicU32,
    notify_ep: AtomicU32,
    port: AtomicU32,
    setup_urb: AtomicU64,
    rx_urb: AtomicU64,
    tx_urb: AtomicU64,
    notify_urb: AtomicU64,
    rx_buf: AtomicUsize,
    tx_buf: AtomicUsize,
    rx_bytes: AtomicU64,
    tx_bytes: AtomicU64,
    notifications: AtomicU64,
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
    // SAFETY: pairs with `lock_word`.
    unsafe { narf_preempt_enable() };
}

impl Device {
    const fn new() -> Self {
        Self {
            token: AtomicU64::new(0),
            generation: AtomicU64::new(0),
            busy: AtomicBool::new(false),
            stage: AtomicU32::new(0),
            config_value: AtomicU32::new(0),
            comm_iface: AtomicU32::new(0),
            bulk_in: AtomicU32::new(0),
            bulk_out: AtomicU32::new(0),
            notify_ep: AtomicU32::new(0),
            port: AtomicU32::new(0),
            setup_urb: AtomicU64::new(0),
            rx_urb: AtomicU64::new(0),
            tx_urb: AtomicU64::new(0),
            notify_urb: AtomicU64::new(0),
            rx_buf: AtomicUsize::new(0),
            tx_buf: AtomicUsize::new(0),
            rx_bytes: AtomicU64::new(0),
            tx_bytes: AtomicU64::new(0),
            notifications: AtomicU64::new(0),
            drops: AtomicU64::new(0),
        }
    }
    fn lock(&self) {
        lock_word(&self.busy);
    }
    fn unlock(&self) {
        unlock_word(&self.busy);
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
    // SAFETY: probe-allocated, owned by this device, touched
    // only under its lock.
    Some(unsafe { core::slice::from_raw_parts_mut(p as *mut u8, len) })
}
fn release_claim(dev: &Device) {
    free_buf(&dev.rx_buf, RX_BUF);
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
    dev.rx_buf.store(alloc_buf(RX_BUF), Ordering::Release);
    dev.tx_buf.store(alloc_buf(TX_BUF), Ordering::Release);
    if dev.rx_buf.load(Ordering::Acquire) == 0 || dev.tx_buf.load(Ordering::Acquire) == 0 {
        release_claim(dev);
        return ENOMEM;
    }
    dev.generation.store(
        NEXT_GENERATION.fetch_add(1, Ordering::AcqRel),
        Ordering::Release,
    );
    dev.config_value
        .store(u32::from(f.config_value), Ordering::Relaxed);
    dev.comm_iface
        .store(u32::from(f.comm_iface), Ordering::Relaxed);
    dev.bulk_in
        .store(u32::from(f.bulk_in_ep), Ordering::Relaxed);
    dev.bulk_out
        .store(u32::from(f.bulk_out_ep), Ordering::Relaxed);
    dev.notify_ep
        .store(u32::from(f.notify_ep), Ordering::Relaxed);
    dev.lock();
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

fn control(
    dev: &Device,
    slot: usize,
    rt: u8,
    req: u8,
    value: u16,
    index: u16,
    data: &[u8],
) -> Result<u64, i32> {
    let setup = setup_packet(rt, req, value, index, data.len() as u16);
    let (ptr, len) = if data.is_empty() {
        (core::ptr::null(), 0)
    } else {
        (data.as_ptr(), data.len())
    };
    let mut urb = 0u64;
    // SAFETY: setup/data copied before return; urb writable.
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

fn submit_setup(dev: &Device, slot: usize, stage: u32) -> i32 {
    let token = dev.token.load(Ordering::Acquire);
    let comm = dev.comm_iface.load(Ordering::Relaxed) as u16;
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
            &[],
        ),
        ST_LINE_CODING => control(
            dev,
            slot,
            codec::RT_HOST_TO_DEV_CLASS_IFACE,
            codec::REQ_SET_LINE_CODING,
            0,
            comm,
            &codec::LineCoding::N_115200_8N1.encode(),
        ),
        ST_CONTROL_LINES => control(
            dev,
            slot,
            codec::RT_HOST_TO_DEV_CLASS_IFACE,
            codec::REQ_SET_CONTROL_LINE_STATE,
            codec::CTRL_DTR | codec::CTRL_RTS,
            comm,
            &[],
        ),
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
    log_num(b"cdc_acm: bring-up step ", u64::from(stage), b" failed\n");
}

fn advance(dev: &Device, slot: usize, next: u32) {
    if submit_setup(dev, slot, next) != 0 {
        // Line coding / control lines are advisory
        // (built-in parity: some chips ignore them).
        match next {
            ST_LINE_CODING => advance(dev, slot, ST_CONTROL_LINES),
            ST_CONTROL_LINES => publish(dev, slot),
            _ => fail(dev, next),
        }
    }
}

fn on_setup(dev: &Device, slot: usize) {
    let stage = dev.stage.load(Ordering::Acquire);
    if !(ST_CONFIGURE..ST_RUNNING).contains(&stage) {
        return;
    }
    let mut n = 0usize;
    // SAFETY: no data comes back; n writable.
    let status = unsafe {
        narf_usb_poll(
            dev.token.load(Ordering::Acquire),
            dev.setup_urb.load(Ordering::Acquire),
            core::ptr::null_mut(),
            0,
            &mut n,
        )
    };
    if status == EAGAIN {
        return;
    }
    if status != 0 {
        match stage {
            ST_LINE_CODING => return advance(dev, slot, ST_CONTROL_LINES),
            ST_CONTROL_LINES => return publish(dev, slot),
            _ => return fail(dev, stage),
        }
    }
    match stage {
        ST_CONFIGURE => advance(dev, slot, ST_SET_CONFIG),
        ST_SET_CONFIG => advance(dev, slot, ST_LINE_CODING),
        ST_LINE_CODING => advance(dev, slot, ST_CONTROL_LINES),
        ST_CONTROL_LINES => publish(dev, slot),
        _ => {}
    }
}

fn publish(dev: &Device, slot: usize) {
    let token = dev.token.load(Ordering::Acquire);
    let mut port = 0u32;
    // SAFETY: port writable; on_event (kick) mapped until
    // unload retires the context and its node.
    let rc = unsafe {
        narf_usb_serial_register(
            token,
            FAMILY_CDC_ACM,
            on_event as usize,
            cookie(dev, slot, EV_KICK),
            &mut port,
        )
    };
    if rc != 0 {
        fail(dev, ST_RUNNING);
        log(b"cdc_acm: ttyACM registration failed\n");
        return;
    }
    dev.port.store(port, Ordering::Release);
    dev.stage.store(ST_RUNNING, Ordering::Release);
    log_num(
        b"cdc_acm: module driver bound ttyACM",
        u64::from(port),
        b"\n",
    );
    submit_rx(dev, slot);
    if dev.notify_ep.load(Ordering::Acquire) != 0 {
        submit_notify(dev, slot);
    }
    pump_tx(dev, slot);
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
        RX_BUF,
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
    let Some(buf) = buf_slice(&dev.rx_buf, RX_BUF) else {
        return;
    };
    let mut n = 0usize;
    // SAFETY: buf writable for RX_BUF; n writable.
    let status = unsafe { narf_usb_poll(token, urb, buf.as_mut_ptr(), RX_BUF, &mut n) };
    if status == EAGAIN {
        return;
    }
    dev.rx_urb.store(0, Ordering::Release);
    if status == ENODEV {
        return;
    }
    if status == 0 && n > 0 && n <= RX_BUF {
        // SAFETY: buf[..n] readable for the call.
        let accepted =
            unsafe { narf_usb_serial_rx(token, dev.port.load(Ordering::Acquire), buf.as_ptr(), n) };
        if accepted > 0 {
            dev.rx_bytes.fetch_add(accepted as u64, Ordering::Relaxed);
        }
        if accepted < n as i32 {
            dev.drops.fetch_add(1, Ordering::Relaxed);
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
    if status == 0 && codec::decode_notification(&note[..n.min(note.len())]).is_some() {
        // Decoded + counted; node modem-state folding has no
        // export yet (stated remainder).
        dev.notifications.fetch_add(1, Ordering::Relaxed);
    }
    if dev.stage.load(Ordering::Acquire) == ST_RUNNING {
        submit_notify(dev, slot);
    }
}

/// Drain the ttyACM TX ring onto bulk-OUT, one transfer in
/// flight (writer kick + TX completion both land here).
fn pump_tx(dev: &Device, slot: usize) {
    if dev.stage.load(Ordering::Acquire) != ST_RUNNING || dev.tx_urb.load(Ordering::Acquire) != 0 {
        return;
    }
    let token = dev.token.load(Ordering::Acquire);
    let Some(buf) = buf_slice(&dev.tx_buf, TX_BUF) else {
        return;
    };
    let mut n = 0usize;
    // SAFETY: buf writable for TX_BUF; n writable.
    let rc = unsafe {
        narf_usb_serial_tx(
            token,
            dev.port.load(Ordering::Acquire),
            buf.as_mut_ptr(),
            TX_BUF,
            &mut n,
        )
    };
    if rc != 0 || n == 0 || n > TX_BUF {
        return;
    }
    let mut urb = 0u64;
    // SAFETY: buf[..n] copied before return; urb writable.
    let rc = unsafe {
        narf_usb_submit(
            token,
            dev.bulk_out.load(Ordering::Relaxed) as u8,
            buf.as_ptr(),
            n,
            on_event as usize,
            cookie(dev, slot, EV_TX),
            &mut urb,
        )
    };
    if rc == 0 {
        dev.tx_urb.store(urb, Ordering::Release);
    } else {
        dev.drops.fetch_add(1, Ordering::Relaxed);
    }
}

fn on_tx(dev: &Device, slot: usize) {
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
    if status != ENODEV {
        pump_tx(dev, slot);
    }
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
        return ENODEV;
    }
    dev.lock();
    match cookie_value & 0xff {
        EV_SETUP => on_setup(dev, slot),
        EV_RX => on_rx(dev, slot),
        EV_TX => on_tx(dev, slot),
        EV_NOTIFY => on_notify(dev, slot),
        EV_KICK => pump_tx(dev, slot),
        _ => {}
    }
    dev.unlock();
    0
}

pub fn register() {
    // PSTN ACM protocols 0x00–0x06; 0xFF is RNDIS, never ours.
    for protocol in 0..=6u8 {
        // SAFETY: NAME is 'static; probe_c mapped until
        // unload unregisters the matches.
        let rc = unsafe {
            narf_register_usb_driver(
                NAME.as_ptr(),
                NAME.len(),
                MATCH_INT_CLASS
                    | MATCH_INT_SUBCLASS
                    | MATCH_INT_PROTOCOL
                    | DRIVER_DISABLE_HUB_INITIATED_LPM,
                0,
                0,
                codec::USB_CLASS_CDC_COMM,
                codec::CDC_SUBCLASS_ACM,
                protocol,
                probe_c as usize,
            )
        };
        if rc != 0 {
            log(b"cdc_acm: match registration failed\n");
        }
    }
}

/// Module unload: bump generation, cancel, free buffers.
/// The kernel sweep withdraws the ttyACM node.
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
