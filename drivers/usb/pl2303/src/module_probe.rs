// SPDX-License-Identifier: GPL-2.0-only
// Copyright (C) 2001-2007 Greg Kroah-Hartman (greg@kroah.com)
// Copyright (C) 2003 IBM Corp.
// Linux sources for portions of this file:
// - drivers/usb/serial/pl2303.c (GPL-2.0-only)
//   Derived work from Linux: https://github.com/torvalds/linux/blob/master/drivers/usb/serial/pl2303.c
//   Original authors: Greg Kroah-Hartman, IBM Corp. (original 2.2.x driver by anonymous)
// Modified for NARF.

//! Loadable PL2303 USB-serial driver over the USB datapath C-ABI.
//!
//! The `.ko` half of this crate, shaped like `drivers/usb/ftdi`'s
//! `module_probe`. It holds only an opaque device token and request ids;
//! every transfer goes through the `narf_usb_*` KSYMTAB exports, and every
//! step of the driver runs in a completion callback the kernel calls in task
//! context, in the module's own isolation domain.
//!
//! Per device:
//!
//! 1. **probe** reads the probed configuration descriptor and finds the
//!    first vendor-specific (class 0xFF) interface with a bulk IN/OUT pair,
//!    plus its interrupt-IN endpoint if it has one.
//! 2. **bring-up**, one request per completion, exactly the sequence the
//!    built-in binder runs (`narf-drivers-usb`, `serial::port`:
//!    `try_bind_serial_already_addressed` → `init_prefix` +
//!    `configure_plan` for `ChipFamily::Pl2303` at `LineSettings::default`):
//!    endpoint configuration (bulk pair + interrupt-IN), SET_CONFIGURATION,
//!    vendor write 0x0404 = 0, vendor write 0x0404 = 1, SET_LINE_CODING
//!    115200 8N1, SET_CONTROL_LINE_STATE with DTR and RTS asserted. The
//!    values come from the shared `crate::codec`. In Linux these are the
//!    0x0404 writes of `pl2303_startup`, `pl2303_set_line_request` (called
//!    from `pl2303_set_termios`) and `pl2303_set_control_lines` (reached
//!    from `pl2303_dtr_rts` when the port opens), all in
//!    `drivers/usb/serial/pl2303.c`.
//! 3. **run**: publish `/dev/ttyUSB<N>` (family 2, pl2303); keep one bulk-IN
//!    posted and hand every byte to the node's readers (the PL2303 carries
//!    no status bytes in its bulk stream; modem status rides the interrupt
//!    endpoint, which neither build polls yet); on every writer kick or TX
//!    completion, move queued bytes to bulk-OUT.
//!
//! A module build links ONLY KSYMTAB imports (cargo narf's `nm -u` gate), so
//! there is no allocator here: device state is a fixed table of atomics, and
//! nothing copies slices or indexes in a way that could panic.

use core::sync::atomic::{AtomicBool, AtomicU32, AtomicU64, Ordering};

use crate::codec;

const NAME: &[u8] = b"pl2303-module";
/// `narf_usb_serial_register` family code for `pl2303`.
const FAMILY_PL2303: u32 = 2;
/// `usb_device_id` VID/PID match (`narf_bus::module_usb::MATCH_VENDOR_PRODUCT`).
const MATCH_VENDOR_PRODUCT: u16 = 1 << 0;
/// Standard `SET_CONFIGURATION` (host → device, standard, device).
const STD_REQ_SET_CONFIGURATION: u8 = 0x09;
const RT_STD_HOST_TO_DEV: u8 = 0x00;
/// Vendor-specific interface class.
const CLASS_VENDOR: u8 = 0xFF;

/// SETUP packets for the fixed bring-up requests, folded at compile time.
const SETUP_INIT_RESET: [u8; 8] = {
    let (rt, req, value, index, length) = codec::setup_vendor_write(codec::INIT_REG, 0);
    codec::setup_packet(rt, req, value, index, length)
};
const SETUP_INIT_RELEASE: [u8; 8] = {
    let (rt, req, value, index, length) = codec::setup_vendor_write(codec::INIT_REG, 1);
    codec::setup_packet(rt, req, value, index, length)
};
const SETUP_LINE_CODING: [u8; 8] = {
    let (rt, req, value, index, length) = codec::setup_set_line_coding();
    codec::setup_packet(rt, req, value, index, length)
};
/// The SET_LINE_CODING data stage: 115200 8N1, the built-in default
/// (`serial::port::LineSettings::default`).
static LINE_CODING: [u8; codec::LINE_CODING_LEN] =
    codec::line_coding(115_200, codec::STOP_BITS_1, codec::PARITY_NONE, 8);

const EAGAIN: i32 = -11;
const ENODEV: i32 = -19;
const EINVAL: i32 = -22;
const ENOSPC: i32 = -28;

const MAX_DEVICES: usize = 8;
/// Largest configuration descriptor this driver parses.
const CONFIG_BUF: usize = 512;
/// Bulk transfer size: one full-speed packet.
const PACKET: usize = 64;

// Cookie = (device slot << 8) | event.
const EV_SETUP: u64 = 1;
const EV_RX: u64 = 2;
const EV_TX: u64 = 3;
const EV_KICK: u64 = 4;

/// Bring-up steps, in order. `stage` names the request in flight.
const ST_CONFIGURE: u32 = 1;
const ST_SET_CONFIG: u32 = 2;
const ST_INIT_RESET: u32 = 3;
const ST_INIT_RELEASE: u32 = 4;
const ST_LINE_CODING: u32 = 5;
const ST_CONTROL_LINES: u32 = 6;
const ST_RUNNING: u32 = 7;
const ST_FAILED: u32 = 0xff;

unsafe extern "C" {
    fn narf_monotonic_ns() -> u64;
    fn narf_preempt_disable();
    fn narf_preempt_enable();
    fn narf_printk(ptr: *const u8, len: usize) -> i32;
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
    /// Serialises this device's callbacks (writer kicks can race the pump).
    busy: AtomicBool,
    stage: AtomicU32,
    config_value: AtomicU32,
    iface: AtomicU32,
    bulk_in: AtomicU32,
    bulk_out: AtomicU32,
    /// Interrupt-IN endpoint address, 0 when the interface has none.
    intr_in: AtomicU32,
    port: AtomicU32,
    setup_urb: AtomicU64,
    rx_urb: AtomicU64,
    tx_urb: AtomicU64,
    rx_bytes: AtomicU64,
    tx_bytes: AtomicU64,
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
            busy: AtomicBool::new(false),
            stage: AtomicU32::new(0),
            config_value: AtomicU32::new(0),
            iface: AtomicU32::new(0),
            bulk_in: AtomicU32::new(0),
            bulk_out: AtomicU32::new(0),
            intr_in: AtomicU32::new(0),
            port: AtomicU32::new(0),
            setup_urb: AtomicU64::new(0),
            rx_urb: AtomicU64::new(0),
            tx_urb: AtomicU64::new(0),
            rx_bytes: AtomicU64::new(0),
            tx_bytes: AtomicU64::new(0),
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

fn log(msg: &[u8]) {
    // SAFETY: `msg` is a live, readable byte slice for the call.
    unsafe {
        narf_printk(msg.as_ptr(), msg.len());
    }
}

/// `prefix` + decimal `value` + `suffix`, without an allocator.
///
/// Three console writes rather than one assembled line: this code is linked
/// alone into the `.ko`, so it avoids anything (slice copies, range
/// indexing) that would compile to an out-of-line `memcpy` or `core` panic
/// path the loader cannot resolve.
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
    if let Some(number) = digits.get(first..) {
        log(number);
    }
    log(suffix);
}

fn cookie(slot: usize, event: u64) -> u64 {
    ((slot as u64) << 8) | event
}

/// The serial interface found in a configuration descriptor.
struct SerialInterface {
    config_value: u8,
    iface: u8,
    bulk_in: u8,
    bulk_out: u8,
    /// 0 when the interface has no interrupt-IN endpoint.
    intr_in: u8,
}

/// Find the first vendor-specific interface that carries a bulk IN/OUT pair,
/// the rule the built-in binder applies (`serial::port::find_serial_endpoints`
/// in `narf-drivers-usb`): interfaces of any other class are walked past and
/// a malformed blob yields `None`. Slice patterns and checked splits only:
/// no indexing that could panic.
fn parse_config(cfg: &[u8]) -> Option<SerialInterface> {
    // The built-in binder refuses a header shorter than the 9-byte
    // configuration descriptor (`try_bind_serial_already_addressed`).
    let &[_, 0x02, _, _, _, config_value, _, _, _, ..] = cfg else {
        return None;
    };
    let mut found = SerialInterface {
        config_value,
        iface: 0,
        bulk_in: 0,
        bulk_out: 0,
        intr_in: 0,
    };
    let mut in_vendor = false;
    let mut rest = cfg;
    while let &[len, _, ..] = rest {
        let len = usize::from(len);
        if len < 2 {
            return None;
        }
        let (d, tail) = rest.split_at_checked(len)?;
        match *d {
            [_, 0x04, number, _, _, class, ..] if len >= 9 => {
                // A new interface closes the previous one: a vendor
                // interface that completed a bulk pair wins.
                if in_vendor && found.bulk_in != 0 && found.bulk_out != 0 {
                    return Some(found);
                }
                in_vendor = class == CLASS_VENDOR;
                found.iface = number;
                found.bulk_in = 0;
                found.bulk_out = 0;
                found.intr_in = 0;
            }
            [_, 0x05, address, attributes, ..] if len >= 7 && in_vendor => {
                let is_in = address & 0x80 != 0;
                match (attributes & 0x03, is_in) {
                    (2, true) if found.bulk_in == 0 => found.bulk_in = address,
                    (2, false) if found.bulk_out == 0 => found.bulk_out = address,
                    (3, true) if found.intr_in == 0 => found.intr_in = address,
                    _ => {}
                }
            }
            _ => {}
        }
        rest = tail;
    }
    (in_vendor && found.bulk_in != 0 && found.bulk_out != 0).then_some(found)
}

extern "C" fn probe_c(dev_token: u64, _reserved: u64) -> i32 {
    // Uninitialised on purpose (no `memset` in the `.ko`): the kernel writes
    // `cfg_len` bytes and only those are read.
    let mut cfg = core::mem::MaybeUninit::<[u8; CONFIG_BUF]>::uninit();
    let mut cfg_len = 0usize;
    // SAFETY: `cfg` is writable for CONFIG_BUF bytes; `cfg_len` is writable.
    let rc = unsafe {
        narf_usb_config_descriptor(dev_token, cfg.as_mut_ptr().cast(), CONFIG_BUF, &mut cfg_len)
    };
    if rc != 0 {
        return if rc == ENODEV { ENODEV } else { EINVAL };
    }
    // SAFETY: on success the kernel initialised the first `cfg_len` bytes,
    // and `cfg_len <= CONFIG_BUF` (it refuses a short buffer).
    let cfg =
        unsafe { core::slice::from_raw_parts(cfg.as_ptr().cast::<u8>(), cfg_len.min(CONFIG_BUF)) };
    let Some(found) = parse_config(cfg) else {
        return ENODEV;
    };
    let Some((slot, dev)) = DEVICES.iter().enumerate().find(|(_, d)| {
        d.token
            .compare_exchange(0, dev_token, Ordering::AcqRel, Ordering::Acquire)
            .is_ok()
    }) else {
        return ENOSPC;
    };
    dev.config_value
        .store(u32::from(found.config_value), Ordering::Relaxed);
    dev.iface.store(u32::from(found.iface), Ordering::Relaxed);
    dev.bulk_in
        .store(u32::from(found.bulk_in), Ordering::Relaxed);
    dev.bulk_out
        .store(u32::from(found.bulk_out), Ordering::Relaxed);
    dev.intr_in
        .store(u32::from(found.intr_in), Ordering::Relaxed);
    dev.rx_urb.store(0, Ordering::Relaxed);
    dev.tx_urb.store(0, Ordering::Relaxed);
    dev.rx_bytes.store(0, Ordering::Relaxed);
    dev.tx_bytes.store(0, Ordering::Relaxed);
    // Hold the device lock across submit: the completion may run on another
    // CPU before `submit_setup` has recorded the request id.
    dev.lock();
    let rc = submit_setup(dev, slot, ST_CONFIGURE);
    dev.unlock();
    if rc != 0 {
        dev.stage.store(0, Ordering::Release);
        dev.token.store(0, Ordering::Release);
        return rc;
    }
    0
}

/// Submit the request for bring-up stage `stage`.
fn submit_setup(dev: &Device, slot: usize, stage: u32) -> i32 {
    let token = dev.token.load(Ordering::Acquire);
    let mut urb = 0u64;
    if stage == ST_CONFIGURE {
        // The built-in binder configures the bulk pair and, when present,
        // the interrupt-IN endpoint; so does the module.
        let intr_in = dev.intr_in.load(Ordering::Relaxed) as u8;
        let endpoints = [
            dev.bulk_in.load(Ordering::Relaxed) as u8,
            dev.bulk_out.load(Ordering::Relaxed) as u8,
            intr_in,
        ];
        let count = if intr_in != 0 { 3 } else { 2 };
        // SAFETY: `endpoints` is readable for `count <= 3` bytes, `urb` is
        // writable, and `on_event` stays mapped until unload retires this
        // device's context.
        let rc = unsafe {
            narf_usb_configure(
                token,
                endpoints.as_ptr(),
                count,
                on_event as usize,
                cookie(slot, EV_SETUP),
                &mut urb,
            )
        };
        if rc == 0 {
            dev.stage.store(stage, Ordering::Release);
            dev.setup_urb.store(urb, Ordering::Release);
        }
        return rc;
    }
    let (setup, data, len) = match stage {
        ST_SET_CONFIG => (
            codec::setup_packet(
                RT_STD_HOST_TO_DEV,
                STD_REQ_SET_CONFIGURATION,
                dev.config_value.load(Ordering::Relaxed) as u16,
                0,
                0,
            ),
            core::ptr::null(),
            0,
        ),
        // `pl2303_startup`: release the chip from its power-on reset.
        ST_INIT_RESET => (SETUP_INIT_RESET, core::ptr::null(), 0),
        ST_INIT_RELEASE => (SETUP_INIT_RELEASE, core::ptr::null(), 0),
        // `pl2303_set_line_request`: 115200 8N1 in the OUT data stage
        // (`len` equals the SETUP packet's wLength, 7).
        ST_LINE_CODING => (SETUP_LINE_CODING, LINE_CODING.as_ptr(), LINE_CODING.len()),
        // `pl2303_set_control_lines`: DTR + RTS, wIndex = interface.
        ST_CONTROL_LINES => (
            codec::setup_packet(
                codec::SET_CONTROL_REQUEST_TYPE,
                codec::SET_CONTROL_REQUEST,
                codec::encode_control_lines(true, true),
                dev.iface.load(Ordering::Relaxed) as u16,
                0,
            ),
            core::ptr::null(),
            0,
        ),
        _ => return EINVAL,
    };
    // SAFETY: `setup` names 8 readable bytes; `data` is null with `len` 0
    // or names the `len` readable bytes of the static `LINE_CODING`; `urb`
    // is writable; `on_event` stays mapped until unload.
    let rc = unsafe {
        narf_usb_control(
            token,
            setup.as_ptr(),
            data,
            len,
            on_event as usize,
            cookie(slot, EV_SETUP),
            &mut urb,
        )
    };
    if rc == 0 {
        dev.stage.store(stage, Ordering::Release);
        dev.setup_urb.store(urb, Ordering::Release);
    }
    rc
}

fn on_setup(dev: &Device, slot: usize) {
    let token = dev.token.load(Ordering::Acquire);
    let stage = dev.stage.load(Ordering::Acquire);
    if !(ST_CONFIGURE..ST_RUNNING).contains(&stage) {
        return;
    }
    let mut n = 0usize;
    // SAFETY: no bring-up request returns data, so no buffer; `n` is
    // writable.
    let status = unsafe {
        narf_usb_poll(
            token,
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
        dev.stage.store(ST_FAILED, Ordering::Release);
        log_num(b"pl2303: bring-up step ", u64::from(stage), b" failed\n");
        return;
    }
    if stage < ST_CONTROL_LINES {
        if submit_setup(dev, slot, stage + 1) != 0 {
            dev.stage.store(ST_FAILED, Ordering::Release);
            log_num(
                b"pl2303: could not submit step ",
                u64::from(stage + 1),
                b"\n",
            );
        }
        return;
    }
    // Bring-up complete: publish the node and start receiving.
    let mut port = 0u32;
    // SAFETY: `port` is writable; `on_event` stays mapped until unload.
    let rc = unsafe {
        narf_usb_serial_register(
            token,
            FAMILY_PL2303,
            on_event as usize,
            cookie(slot, EV_KICK),
            &mut port,
        )
    };
    if rc != 0 {
        dev.stage.store(ST_FAILED, Ordering::Release);
        log(b"pl2303: serial node registration failed\n");
        return;
    }
    dev.port.store(port, Ordering::Release);
    dev.stage.store(ST_RUNNING, Ordering::Release);
    log_num(
        b"pl2303: module driver bound ttyUSB",
        u64::from(port),
        b"\n",
    );
    submit_rx(dev, slot);
    pump_tx(dev, slot);
}

fn submit_rx(dev: &Device, slot: usize) {
    let token = dev.token.load(Ordering::Acquire);
    let mut urb = 0u64;
    // SAFETY: IN transfer, so no data pointer; `urb` is writable;
    // `on_event` stays mapped until unload.
    let rc = unsafe {
        narf_usb_submit(
            token,
            dev.bulk_in.load(Ordering::Relaxed) as u8,
            core::ptr::null(),
            PACKET,
            on_event as usize,
            cookie(slot, EV_RX),
            &mut urb,
        )
    };
    dev.rx_urb
        .store(if rc == 0 { urb } else { 0 }, Ordering::Release);
}

fn on_rx(dev: &Device, slot: usize) {
    let token = dev.token.load(Ordering::Acquire);
    let urb = dev.rx_urb.load(Ordering::Acquire);
    if urb == 0 {
        return;
    }
    let mut packet = core::mem::MaybeUninit::<[u8; PACKET]>::uninit();
    let mut n = 0usize;
    // SAFETY: `packet` is writable for PACKET bytes; `n` is writable.
    let status = unsafe { narf_usb_poll(token, urb, packet.as_mut_ptr().cast(), PACKET, &mut n) };
    if status == EAGAIN {
        return;
    }
    dev.rx_urb.store(0, Ordering::Release);
    if status == ENODEV {
        return; // Detached: the kernel retired the context.
    }
    let len = n.min(PACKET);
    if status == 0 && len != 0 {
        // The PL2303 bulk-IN stream is pure payload (no status prefix).
        // SAFETY: a successful poll initialised the first `n` bytes, and
        // `len <= n`, `len <= PACKET`.
        let accepted = unsafe {
            narf_usb_serial_rx(
                token,
                dev.port.load(Ordering::Acquire),
                packet.as_ptr().cast(),
                len,
            )
        };
        if accepted > 0 {
            dev.rx_bytes.fetch_add(accepted as u64, Ordering::Relaxed);
        }
    }
    // Stalls and transaction errors on an idle line are not fatal: repost,
    // unless `exit` has stopped the device.
    if dev.stage.load(Ordering::Acquire) == ST_RUNNING {
        submit_rx(dev, slot);
    }
}

/// Move queued writer bytes to bulk-OUT if no transmit is in flight.
fn pump_tx(dev: &Device, slot: usize) {
    if dev.stage.load(Ordering::Acquire) != ST_RUNNING || dev.tx_urb.load(Ordering::Acquire) != 0 {
        return;
    }
    let token = dev.token.load(Ordering::Acquire);
    let mut chunk = core::mem::MaybeUninit::<[u8; PACKET]>::uninit();
    let mut n = 0usize;
    // SAFETY: `chunk` is writable for PACKET bytes; `n` is writable.
    let rc = unsafe {
        narf_usb_serial_tx(
            token,
            dev.port.load(Ordering::Acquire),
            chunk.as_mut_ptr().cast(),
            PACKET,
            &mut n,
        )
    };
    if rc != 0 || n == 0 || n > PACKET {
        return;
    }
    let mut urb = 0u64;
    // SAFETY: the kernel initialised `chunk[..n]`; it is copied before
    // return; `urb` is writable; `on_event` stays mapped until unload.
    let rc = unsafe {
        narf_usb_submit(
            token,
            dev.bulk_out.load(Ordering::Relaxed) as u8,
            chunk.as_ptr().cast(),
            n,
            on_event as usize,
            cookie(slot, EV_TX),
            &mut urb,
        )
    };
    if rc == 0 {
        dev.tx_urb.store(urb, Ordering::Release);
    }
}

fn on_tx(dev: &Device, slot: usize) {
    let token = dev.token.load(Ordering::Acquire);
    let urb = dev.tx_urb.load(Ordering::Acquire);
    if urb == 0 {
        return;
    }
    let mut n = 0usize;
    // SAFETY: OUT transfer, no data to copy back; `n` is writable.
    let status = unsafe { narf_usb_poll(token, urb, core::ptr::null_mut(), 0, &mut n) };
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

/// Every completion and writer kick lands here, in task context and in
/// this module's isolation domain.
extern "C" fn on_event(cookie: u64) -> i32 {
    let slot = (cookie >> 8) as usize;
    let Some(dev) = DEVICES.get(slot) else {
        return EINVAL;
    };
    if dev.token.load(Ordering::Acquire) == 0 {
        return ENODEV;
    }
    dev.lock();
    match cookie & 0xff {
        EV_SETUP => on_setup(dev, slot),
        EV_RX => on_rx(dev, slot),
        EV_TX => on_tx(dev, slot),
        EV_KICK => pump_tx(dev, slot),
        _ => {}
    }
    dev.unlock();
    0
}

pub fn register() {
    for &pid in &codec::PRODUCT_IDS {
        // SAFETY: `NAME` is 'static; `probe_c` is a valid extern "C" fn and
        // the loader unregisters the match before unmapping this image.
        let rc = unsafe {
            narf_register_usb_driver(
                NAME.as_ptr(),
                NAME.len(),
                MATCH_VENDOR_PRODUCT,
                codec::VENDOR_ID,
                pid,
                0,
                0,
                0,
                probe_c as usize,
            )
        };
        if rc != 0 {
            log_num(
                b"pl2303: match registration failed for pid ",
                u64::from(pid),
                b"\n",
            );
        }
    }
}

/// Module unload: stop every bound device before the kernel's bus-teardown
/// sweep retires its context. No new bulk-IN or bulk-OUT is submitted after
/// this, and the posted bulk-IN is cancelled (its completion then sees a
/// stopped device and does not repost).
pub fn exit() {
    for dev in DEVICES.iter() {
        if dev.token.load(Ordering::Acquire) == 0 {
            continue;
        }
        dev.lock();
        dev.stage.store(ST_FAILED, Ordering::Release);
        let token = dev.token.load(Ordering::Acquire);
        let urb = dev.rx_urb.load(Ordering::Acquire);
        if token != 0 && urb != 0 {
            // SAFETY: `token` and `urb` are this module's own device token
            // and bulk-IN request id. The result is not needed: the sweep
            // retires whatever is still pending.
            unsafe {
                narf_usb_cancel(token, urb);
            }
        }
        dev.unlock();
    }
}
