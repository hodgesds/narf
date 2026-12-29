// SPDX-License-Identifier: GPL-2.0-only
// Copyright 2007, Frank A Kingswood <frank@kingswood-consulting.co.uk>
// Copyright 2007, Werner Cornelius <werner@cornelius-consult.de>
// Copyright 2009, Boris Hajduk <boris@hajduk.org>
// Linux sources for portions of this file:
// - drivers/usb/serial/ch341.c (GPL-2.0-only)
//   Derived work from Linux: https://github.com/torvalds/linux/blob/master/drivers/usb/serial/ch341.c
//   Original authors: Frank A Kingswood, Werner Cornelius, Boris Hajduk
// Modified for NARF.

//! Loadable CH340/CH341 USB-serial driver over the USB datapath C-ABI.
//!
//! The `.ko` half of this crate, shaped like `narf-drivers-usb-ftdi`'s
//! module. It holds only an opaque device token and request ids; every
//! transfer goes through the `narf_usb_*` KSYMTAB exports, and every step of
//! the driver runs in a completion callback the kernel calls in task
//! context, in the module's own isolation domain.
//!
//! Per device:
//!
//! 1. **probe** reads the probed configuration descriptor and finds the
//!    first vendor-class interface's bulk IN/OUT pair (and its interrupt-IN
//!    endpoint, if any), as the built-in `serial::port::find_serial_endpoints`
//!    does.
//! 2. **bring-up**, one request per completion, the same sequence the
//!    built-in binder runs (`serial::port::try_bind_serial_already_addressed`
//!    then `open_plan(ChipFamily::Ch341, ..)` with `LineSettings::default()`):
//!    endpoint configuration, SET_CONFIGURATION, SERIAL_INIT, the two baud
//!    register writes for 115200, the 8N1 LCR write, DTR+RTS. Values come
//!    from `crate::codec`, which the built-in driver re-exports.
//! 3. **run**: publish `/dev/ttyUSB<N>`; keep one bulk-IN posted and hand
//!    its bytes to the node's readers (CH341 bulk-IN carries no status
//!    prefix); on every writer kick or TX completion, move queued bytes to
//!    bulk-OUT.
//!
//! A module build links ONLY KSYMTAB imports (cargo narf's `nm -u` gate), so
//! there is no allocator here: device state is a fixed table of atomics.

use core::sync::atomic::{AtomicBool, AtomicU32, AtomicU64, Ordering};

use crate::codec;

const NAME: &[u8] = b"ch341-module";
/// The built-in default line rate (`serial::port::LineSettings::default`).
const BAUD: u32 = 115_200;
/// `(wValue, wIndex)` pairs for the two baud register writes, folded at
/// compile time (the `.ko` carries no out-of-line division helpers).
const BAUD_WORDS: [(u16, u16); 2] = match codec::baud_control_words(BAUD) {
    Some(words) => words,
    None => panic!("115200 baud has no CH341 divisor"),
};
/// `(wValue, wIndex)` for the 8N1 LCR write.
const LCR_WORD: (u16, u16) = codec::lcr_write(codec::LCR_8N1);
/// `wValue` for MODEM_CTRL with DTR and RTS asserted.
const MODEM_WORD: u16 = codec::encode_modem_ctrl(true, true);
/// `narf_usb_serial_register` family code for `ch341`.
const FAMILY_CH341: u32 = 0;
/// `usb_device_id` VID/PID match (`narf_bus::module_usb::MATCH_VENDOR_PRODUCT`).
const MATCH_VENDOR_PRODUCT: u16 = 1 << 0;
/// Standard `SET_CONFIGURATION`.
const STD_REQ_SET_CONFIGURATION: u8 = 0x09;
/// `bInterfaceClass` of the CH341's vendor-specific interface.
const CLASS_VENDOR: u8 = 0xFF;

const EAGAIN: i32 = -11;
const ENODEV: i32 = -19;
const EINVAL: i32 = -22;
const ENOSPC: i32 = -28;

const MAX_DEVICES: usize = 8;
/// Largest configuration descriptor this driver parses.
const CONFIG_BUF: usize = 512;
/// Largest bulk transfer: one full-speed packet. Bulk-IN asks for the
/// endpoint's `wMaxPacketSize` capped here, as the built-in binder arms it.
const PACKET: usize = 64;

// Cookie = (device slot << 8) | event.
const EV_SETUP: u64 = 1;
const EV_RX: u64 = 2;
const EV_TX: u64 = 3;
const EV_KICK: u64 = 4;

/// Bring-up steps, in order. `stage` names the request in flight.
const ST_CONFIGURE: u32 = 1;
const ST_SET_CONFIG: u32 = 2;
const ST_SERIAL_INIT: u32 = 3;
const ST_BAUD_HIGH: u32 = 4;
const ST_BAUD_LOW: u32 = 5;
const ST_LCR: u32 = 6;
const ST_MODEM: u32 = 7;
const ST_RUNNING: u32 = 8;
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
    bulk_in: AtomicU32,
    bulk_out: AtomicU32,
    /// Interrupt-IN (modem status) endpoint, 0 when absent. Configured with
    /// the bulk pair, as the built-in binder does, but not polled.
    intr_in: AtomicU32,
    /// Bulk-IN request length: `wMaxPacketSize`, at most [`PACKET`].
    rx_len: AtomicU32,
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
            bulk_in: AtomicU32::new(0),
            bulk_out: AtomicU32::new(0),
            intr_in: AtomicU32::new(0),
            rx_len: AtomicU32::new(0),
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

/// The endpoints [`parse_config`] picked.
struct Endpoints {
    config_value: u8,
    bulk_in: u8,
    bulk_out: u8,
    /// 0 when the interface has no interrupt-IN endpoint.
    intr_in: u8,
    /// Bulk-IN `wMaxPacketSize`.
    bulk_in_max_packet: u16,
}

/// Find the first vendor-class interface with a bulk IN/OUT pair, the rule
/// of the built-in `serial::port::find_serial_endpoints`. Slice patterns and
/// `split_at_checked` only: no indexing that could panic.
fn parse_config(cfg: &[u8]) -> Option<Endpoints> {
    let &[_, 0x02, _, _, _, config_value, ..] = cfg else {
        return None;
    };
    let mut found = Endpoints {
        config_value,
        bulk_in: 0,
        bulk_out: 0,
        intr_in: 0,
        bulk_in_max_packet: 0,
    };
    let mut vendor = false;
    let mut rest = cfg;
    while let Some(&len) = rest.first() {
        let len = usize::from(len);
        if len < 2 {
            break;
        }
        let Some((d, tail)) = rest.split_at_checked(len) else {
            break;
        };
        match d {
            [_, 0x04, _, _, _, class, ..] if len >= 9 => {
                if vendor && found.bulk_in != 0 && found.bulk_out != 0 {
                    break; // The first complete vendor interface wins.
                }
                vendor = *class == CLASS_VENDOR;
                found.bulk_in = 0;
                found.bulk_out = 0;
                found.intr_in = 0;
                found.bulk_in_max_packet = 0;
            }
            &[_, 0x05, address, attributes, mps_lo, mps_hi, ..] if len >= 7 && vendor => {
                let is_in = address & 0x80 != 0;
                match (attributes & 0x03, is_in) {
                    (2, true) if found.bulk_in == 0 => {
                        found.bulk_in = address;
                        found.bulk_in_max_packet = u16::from_le_bytes([mps_lo, mps_hi]);
                    }
                    (2, false) if found.bulk_out == 0 => found.bulk_out = address,
                    (3, true) if found.intr_in == 0 => found.intr_in = address,
                    _ => {}
                }
            }
            _ => {}
        }
        rest = tail;
    }
    (vendor && found.bulk_in != 0 && found.bulk_out != 0).then_some(found)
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
    let Some(eps) = parse_config(cfg) else {
        return ENODEV;
    };
    let Some((slot, dev)) = DEVICES.iter().enumerate().find(|(_, d)| {
        d.token
            .compare_exchange(0, dev_token, Ordering::AcqRel, Ordering::Acquire)
            .is_ok()
    }) else {
        return ENOSPC;
    };
    // Built-in: `arm_interrupt_in(.., eps.bulk_in.max_packet.min(64))`.
    let rx_len = match usize::from(eps.bulk_in_max_packet).min(PACKET) {
        0 => PACKET,
        n => n,
    };
    dev.config_value
        .store(u32::from(eps.config_value), Ordering::Relaxed);
    dev.bulk_in.store(u32::from(eps.bulk_in), Ordering::Relaxed);
    dev.bulk_out
        .store(u32::from(eps.bulk_out), Ordering::Relaxed);
    dev.intr_in.store(u32::from(eps.intr_in), Ordering::Relaxed);
    dev.rx_len.store(rx_len as u32, Ordering::Relaxed);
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
///
/// The sequence is the built-in one: `try_bind_serial_already_addressed`
/// (endpoint configuration, SET_CONFIGURATION) then `open_plan` for
/// `ChipFamily::Ch341` (`init_prefix`: SERIAL_INIT; `configure_plan`: the
/// two `baud_control_words` writes, the `lcr_control_word` write,
/// MODEM_CTRL), all in `narf-drivers-usb`'s `serial/port.rs`. Linux
/// `ch341.c` `ch341_configure` runs the same order: SERIAL_INIT,
/// `ch341_set_baudrate_lcr`, `ch341_set_handshake`. Linux also reads the
/// chip version first (`CH341_REQ_READ_VERSION`) and keys two details of
/// `ch341_set_baudrate_lcr` on it; the built-in driver does not, so neither
/// does this module.
fn submit_setup(dev: &Device, slot: usize, stage: u32) -> i32 {
    let token = dev.token.load(Ordering::Acquire);
    let mut urb = 0u64;
    if stage == ST_CONFIGURE {
        let endpoints = [
            dev.bulk_in.load(Ordering::Relaxed) as u8,
            dev.bulk_out.load(Ordering::Relaxed) as u8,
            dev.intr_in.load(Ordering::Relaxed) as u8,
        ];
        // The interrupt-IN endpoint rides along only when present.
        let count = if dev.intr_in.load(Ordering::Relaxed) != 0 {
            3
        } else {
            2
        };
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
    let [(baud_high_reg, baud_high), (baud_low_reg, baud_low)] = BAUD_WORDS;
    let (lcr_reg, lcr) = LCR_WORD;
    let (request_type, request, value, index) = match stage {
        ST_SET_CONFIG => (
            0x00,
            STD_REQ_SET_CONFIGURATION,
            dev.config_value.load(Ordering::Relaxed) as u16,
            0,
        ),
        // wValue = wIndex = 0, the Linux `ch341_configure` form.
        ST_SERIAL_INIT => (codec::RT_HOST_TO_DEV_VENDOR, codec::REQ_SERIAL_INIT, 0, 0),
        ST_BAUD_HIGH => (
            codec::RT_HOST_TO_DEV_VENDOR,
            codec::REQ_WRITE_REG,
            baud_high_reg,
            baud_high,
        ),
        ST_BAUD_LOW => (
            codec::RT_HOST_TO_DEV_VENDOR,
            codec::REQ_WRITE_REG,
            baud_low_reg,
            baud_low,
        ),
        // 8 data bits, no parity, one stop bit, RX and TX enabled.
        ST_LCR => (
            codec::RT_HOST_TO_DEV_VENDOR,
            codec::REQ_WRITE_REG,
            lcr_reg,
            lcr,
        ),
        // DTR and RTS asserted (Linux `ch341_set_handshake`, active low).
        ST_MODEM => (
            codec::RT_HOST_TO_DEV_VENDOR,
            codec::REQ_MODEM_CTRL,
            MODEM_WORD,
            0,
        ),
        _ => return EINVAL,
    };
    let [v0, v1] = value.to_le_bytes();
    let [i0, i1] = index.to_le_bytes();
    // No data stage: every bring-up request is OUT with wLength 0.
    let setup = [request_type, request, v0, v1, i0, i1, 0, 0];
    // SAFETY: `setup` names 8 readable bytes; no data stage, so no data
    // pointer; `urb` is writable; `on_event` stays mapped until unload.
    let rc = unsafe {
        narf_usb_control(
            token,
            setup.as_ptr(),
            core::ptr::null(),
            0,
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
        log_num(b"ch341: bring-up step ", u64::from(stage), b" failed\n");
        return;
    }
    if stage < ST_MODEM {
        if submit_setup(dev, slot, stage + 1) != 0 {
            dev.stage.store(ST_FAILED, Ordering::Release);
            log_num(
                b"ch341: could not submit step ",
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
            FAMILY_CH341,
            on_event as usize,
            cookie(slot, EV_KICK),
            &mut port,
        )
    };
    if rc != 0 {
        dev.stage.store(ST_FAILED, Ordering::Release);
        log(b"ch341: serial node registration failed\n");
        return;
    }
    dev.port.store(port, Ordering::Release);
    dev.stage.store(ST_RUNNING, Ordering::Release);
    log_num(b"ch341: module driver bound ttyUSB", u64::from(port), b"\n");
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
            dev.rx_len.load(Ordering::Relaxed) as usize,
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
    let n = n.min(PACKET);
    // CH341 bulk-IN is all payload: no status prefix to strip.
    if status == 0 && n != 0 {
        // SAFETY: a successful poll initialised the first `n <= PACKET`
        // bytes of `packet`, which stays live for the call.
        let accepted = unsafe {
            narf_usb_serial_rx(
                token,
                dev.port.load(Ordering::Acquire),
                packet.as_ptr().cast(),
                n,
            )
        };
        if accepted > 0 {
            dev.rx_bytes.fetch_add(accepted as u64, Ordering::Relaxed);
        }
    }
    // Stalls and transaction errors on an idle line are not fatal: repost.
    submit_rx(dev, slot);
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
    for &(vid, pid) in &codec::IDS {
        // SAFETY: `NAME` is 'static; `probe_c` is a valid extern "C" fn and
        // the loader unregisters the match before unmapping this image.
        let rc = unsafe {
            narf_register_usb_driver(
                NAME.as_ptr(),
                NAME.len(),
                MATCH_VENDOR_PRODUCT,
                vid,
                pid,
                0,
                0,
                0,
                probe_c as usize,
            )
        };
        if rc != 0 {
            log_num(
                b"ch341: match registration failed for pid ",
                u64::from(pid),
                b"\n",
            );
        }
    }
}
