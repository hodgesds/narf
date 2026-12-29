// SPDX-License-Identifier: GPL-2.0-only
// Copyright (C) 2005 Craig Shelley (craig@microtron.org.uk)
// Copyright (C) 2010-2021 Johan Hovold (johan@kernel.org)
// Linux sources for portions of this file:
// - drivers/usb/serial/cp210x.c (GPL-2.0-only)
//   Derived work from Linux: https://github.com/torvalds/linux/blob/master/drivers/usb/serial/cp210x.c
//   Original authors: Craig Shelley, Johan Hovold, Karl Hiramoto, Munir Nassar
// Modified for NARF.

//! Loadable Silicon Labs CP210x USB-serial driver over the USB datapath C-ABI.
//!
//! The `.ko` half of this crate, shaped like `narf-drivers-usb-ftdi`'s. It
//! holds only an opaque device token and request ids; every transfer goes
//! through the `narf_usb_*` KSYMTAB exports, and every step of the driver
//! runs in a completion callback the kernel calls in task context, in the
//! module's own isolation domain.
//!
//! Per device:
//!
//! 1. **probe** reads the probed configuration descriptor and finds the
//!    first vendor-class interface with a bulk IN/OUT pair (the port the
//!    built-in `serial::port::find_serial_endpoints` binds; multi-port
//!    CP2105 / CP2108 bind their first interface only).
//! 2. **bring-up**, one request per completion, in the order the built-in
//!    `serial::port::try_bind_serial_already_addressed` programs it:
//!    endpoint configuration, SET_CONFIGURATION, then `open_plan`'s
//!    IFC_ENABLE (UART_ENABLE), SET_BAUDRATE 115200, SET_LINE_CTL 8N1 and
//!    SET_MHS DTR+RTS, all with `wIndex` = interface. That is the Linux
//!    order too: `cp210x_open` enables the UART, `cp210x_set_termios` sets
//!    the speed (`cp210x_change_speed`) then the line control, and the tty
//!    port's `dtr_rts` (`cp210x_dtr_rts` → `cp210x_tiocmset_port`) raises
//!    DTR and RTS. No flow-control request: the built-in plan sends none
//!    for `FlowControl::None` (the chip's power-on default).
//! 3. **run**: publish `/dev/ttyUSB<N>`; keep one bulk-IN posted and hand
//!    its payload to the node's readers (CP210x bulk-IN carries no status
//!    prefix while event-insertion mode is off, its default); on every
//!    writer kick or TX completion, move queued bytes to bulk-OUT.
//!
//! On unload, [`exit`] sends IFC_ENABLE (UART_DISABLE) to each port whose
//! UART it enabled, as Linux `cp210x_close` does (and as `cp210x_open`'s
//! error path does when bring-up fails after the enable).
//!
//! A module build links ONLY KSYMTAB imports (cargo narf's `nm -u` gate), so
//! there is no allocator here: device state is a fixed table of atomics.

use core::sync::atomic::{AtomicBool, AtomicU32, AtomicU64, Ordering};

use crate::codec;

/// Parts this module matches: the `cp210x.c` `id_table` entries of the
/// built-in table ([`codec::PIDS`] less 0xEA80, which Linux `cp210x.c`
/// does not list).
const PIDS: [u16; 5] = [
    codec::PID_CP2102,
    codec::PID_CP2101,
    codec::PID_CP2103,
    codec::PID_CP2105,
    codec::PID_CP2108,
];

const NAME: &[u8] = b"cp210x-module";
/// The built-in default line (`serial::port::LineSettings::default`).
const BAUD: u32 = 115_200;
/// `narf_usb_serial_register` family code for `cp210x`.
const FAMILY_CP210X: u32 = 3;
/// `usb_device_id` VID/PID match (`narf_bus::module_usb::MATCH_VENDOR_PRODUCT`).
const MATCH_VENDOR_PRODUCT: u16 = 1 << 0;
/// Standard `SET_CONFIGURATION`.
const STD_REQ_SET_CONFIGURATION: u8 = 0x09;
/// Vendor-specific interface class: every CP210x port interface.
const CLASS_VENDOR: u8 = 0xFF;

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
const ST_IFC_ENABLE: u32 = 3;
const ST_BAUD: u32 = 4;
const ST_LINE: u32 = 5;
const ST_MODEM: u32 = 6;
const ST_RUNNING: u32 = 7;
/// Unloading: completions no longer repost.
const ST_STOPPED: u32 = 8;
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
    /// `bInterfaceNumber` of the bound port: `wIndex` of every request.
    iface: AtomicU32,
    /// IFC_ENABLE (UART_ENABLE) completed: unload must disable the UART,
    /// even if a later bring-up step failed.
    uart_enabled: AtomicBool,
    bulk_in: AtomicU32,
    bulk_out: AtomicU32,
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
            uart_enabled: AtomicBool::new(false),
            bulk_in: AtomicU32::new(0),
            bulk_out: AtomicU32::new(0),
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

/// The port this driver binds: the first vendor-class interface that has a
/// bulk IN and a bulk OUT endpoint, as the built-in
/// `serial::port::find_serial_endpoints` picks it. Returns
/// `(bConfigurationValue, bInterfaceNumber, bulk_in, bulk_out)`. Slice
/// patterns and `get` only: no indexing that could panic.
fn parse_config(cfg: &[u8]) -> Option<(u8, u8, u8, u8)> {
    let &[_, 0x02, _, _, _, config_value, ..] = cfg else {
        return None;
    };
    let mut iface = 0u8;
    let mut is_vendor = false;
    let (mut bulk_in, mut bulk_out) = (0u8, 0u8);
    let mut rest = cfg;
    while let Some(&len) = rest.first() {
        let len = usize::from(len);
        if len < 2 {
            break;
        }
        let Some((d, tail)) = rest.split_at_checked(len) else {
            break;
        };
        match *d {
            [_, 0x04, number, _, _, class, ..] if len >= 9 => {
                if is_vendor && bulk_in != 0 && bulk_out != 0 {
                    break; // The previous interface completed a port.
                }
                iface = number;
                is_vendor = class == CLASS_VENDOR;
                bulk_in = 0;
                bulk_out = 0;
            }
            [_, 0x05, address, attributes, ..] if len >= 7 && is_vendor => {
                if attributes & 0x03 == 2 {
                    if address & 0x80 != 0 && bulk_in == 0 {
                        bulk_in = address;
                    } else if address & 0x80 == 0 && bulk_out == 0 {
                        bulk_out = address;
                    }
                }
            }
            _ => {}
        }
        rest = tail;
    }
    (is_vendor && bulk_in != 0 && bulk_out != 0).then_some((config_value, iface, bulk_in, bulk_out))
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
    let Some((config_value, iface, bulk_in, bulk_out)) = parse_config(cfg) else {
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
        .store(u32::from(config_value), Ordering::Relaxed);
    dev.iface.store(u32::from(iface), Ordering::Relaxed);
    dev.uart_enabled.store(false, Ordering::Relaxed);
    dev.bulk_in.store(u32::from(bulk_in), Ordering::Relaxed);
    dev.bulk_out.store(u32::from(bulk_out), Ordering::Relaxed);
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

/// A submit export's `(rc, request id)` as a `Result`.
fn submitted(rc: i32, urb: u64) -> Result<u64, i32> {
    if rc == 0 {
        Ok(urb)
    } else {
        Err(rc)
    }
}

/// Submit one vendor control OUT to the bound interface (Linux
/// `cp210x_write_u16_reg` / `cp210x_write_reg_block`). `data` is the data
/// stage (empty for none); `callback` 0 submits without a completion.
fn control_out(
    token: u64,
    request: u8,
    value: u16,
    index: u16,
    data: &[u8],
    callback: usize,
    cookie: u64,
) -> Result<u64, i32> {
    let setup = codec::setup_packet(
        codec::REQTYPE_HOST_TO_INTERFACE,
        request,
        value,
        index,
        data.len() as u16,
    );
    let data_ptr = if data.is_empty() {
        core::ptr::null()
    } else {
        data.as_ptr()
    };
    let mut urb = 0u64;
    // SAFETY: `setup` names 8 readable bytes and `data` its own length (null
    // when empty), both copied before return; `urb` is writable; `callback`
    // is 0 or `on_event`, which stays mapped until unload.
    let rc = unsafe {
        narf_usb_control(
            token,
            setup.as_ptr(),
            data_ptr,
            data.len(),
            callback,
            cookie,
            &mut urb,
        )
    };
    submitted(rc, urb)
}

/// Submit the request for bring-up stage `stage`.
fn submit_setup(dev: &Device, slot: usize, stage: u32) -> i32 {
    let token = dev.token.load(Ordering::Acquire);
    let iface = dev.iface.load(Ordering::Relaxed) as u8;
    let callback = on_event as usize;
    let event = cookie(slot, EV_SETUP);
    let result = match stage {
        ST_CONFIGURE => {
            let endpoints = [
                dev.bulk_in.load(Ordering::Relaxed) as u8,
                dev.bulk_out.load(Ordering::Relaxed) as u8,
            ];
            let mut urb = 0u64;
            // SAFETY: `endpoints` is readable for its length, `urb` is
            // writable, and `on_event` stays mapped until unload retires
            // this device's context.
            let rc = unsafe {
                narf_usb_configure(
                    token,
                    endpoints.as_ptr(),
                    endpoints.len(),
                    callback,
                    event,
                    &mut urb,
                )
            };
            submitted(rc, urb)
        }
        ST_SET_CONFIG => {
            // Standard, device recipient, no data stage (USB 2.0 §9.4.7).
            let setup = codec::setup_packet(
                0x00,
                STD_REQ_SET_CONFIGURATION,
                dev.config_value.load(Ordering::Relaxed) as u16,
                0,
                0,
            );
            let mut urb = 0u64;
            // SAFETY: `setup` names 8 readable bytes; no data stage; `urb`
            // is writable; `on_event` stays mapped until unload.
            let rc = unsafe {
                narf_usb_control(
                    token,
                    setup.as_ptr(),
                    core::ptr::null(),
                    0,
                    callback,
                    event,
                    &mut urb,
                )
            };
            submitted(rc, urb)
        }
        // cp210x_open: IFC_ENABLE before any other request takes effect.
        ST_IFC_ENABLE => {
            let (_, request, value, index, _) = codec::build_ifc_enable(true, iface);
            control_out(token, request, value, index, &[], callback, event)
        }
        // cp210x_change_speed: SET_BAUDRATE, the rate as a 4-byte LE data
        // stage (cp210x_write_u32_reg).
        ST_BAUD => {
            let (_, request, value, index, data) = codec::build_set_baudrate(BAUD, iface);
            control_out(token, request, value, index, &data, callback, event)
        }
        // cp210x_set_termios: SET_LINE_CTL, CS8 / no parity / 1 stop bit.
        ST_LINE => control_out(
            token,
            codec::SET_LINE_CTL,
            codec::LINE_CTL_8N1,
            u16::from(iface),
            &[],
            callback,
            event,
        ),
        // cp210x_dtr_rts(port, 1): SET_MHS raising DTR and RTS.
        ST_MODEM => control_out(
            token,
            codec::SET_MHS,
            codec::encode_modem_ctrl(true, true),
            u16::from(iface),
            &[],
            callback,
            event,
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

fn on_setup(dev: &Device, slot: usize) {
    let token = dev.token.load(Ordering::Acquire);
    let stage = dev.stage.load(Ordering::Acquire);
    if !(ST_CONFIGURE..ST_RUNNING).contains(&stage) {
        return;
    }
    let mut n = 0usize;
    // SAFETY: every bring-up request is configure or control OUT, so no
    // data comes back and no buffer is passed; `n` is writable.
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
        log_num(b"cp210x: bring-up step ", u64::from(stage), b" failed\n");
        return;
    }
    if stage == ST_IFC_ENABLE {
        dev.uart_enabled.store(true, Ordering::Release);
    }
    if stage < ST_MODEM {
        if submit_setup(dev, slot, stage + 1) != 0 {
            dev.stage.store(ST_FAILED, Ordering::Release);
            log_num(
                b"cp210x: could not submit step ",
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
            FAMILY_CP210X,
            on_event as usize,
            cookie(slot, EV_KICK),
            &mut port,
        )
    };
    if rc != 0 {
        dev.stage.store(ST_FAILED, Ordering::Release);
        log(b"cp210x: serial node registration failed\n");
        return;
    }
    dev.port.store(port, Ordering::Release);
    dev.stage.store(ST_RUNNING, Ordering::Release);
    log_num(
        b"cp210x: module driver bound ttyUSB",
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
    if status == 0 && n != 0 {
        // SAFETY: a successful poll initialised the first `n <= PACKET` bytes.
        let payload =
            unsafe { core::slice::from_raw_parts(packet.as_ptr().cast::<u8>(), n.min(PACKET)) };
        // SAFETY: `payload` is a live readable slice of `packet`.
        let accepted = unsafe {
            narf_usb_serial_rx(
                token,
                dev.port.load(Ordering::Acquire),
                payload.as_ptr(),
                payload.len(),
            )
        };
        if accepted > 0 {
            dev.rx_bytes.fetch_add(accepted as u64, Ordering::Relaxed);
        }
    }
    // Stalls and transaction errors on an idle line are not fatal: repost
    // while the port runs.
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
    for pid in PIDS {
        // SAFETY: `NAME` is 'static; `probe_c` is a valid extern "C" fn and
        // the loader unregisters the match before unmapping this image.
        let rc = unsafe {
            narf_register_usb_driver(
                NAME.as_ptr(),
                NAME.len(),
                MATCH_VENDOR_PRODUCT,
                codec::VID_SILABS,
                pid,
                0,
                0,
                0,
                probe_c as usize,
            )
        };
        if rc != 0 {
            log_num(
                b"cp210x: match registration failed for pid ",
                u64::from(pid),
                b"\n",
            );
        }
    }
}

/// Module unload, before the kernel's bus-teardown sweep: stop reposting
/// and disable each enabled UART (Linux `cp210x_close`: IFC_ENABLE with
/// UART_DISABLE), including one whose bring-up failed after the enable.
/// The request is submitted without a completion; the sweep retires the
/// context whether or not it has finished.
pub fn exit() {
    for dev in DEVICES.iter() {
        let token = dev.token.load(Ordering::Acquire);
        if token == 0 {
            continue;
        }
        dev.lock();
        dev.stage.store(ST_STOPPED, Ordering::Release);
        if dev.uart_enabled.load(Ordering::Acquire) {
            let (_, request, value, index, _) =
                codec::build_ifc_enable(false, dev.iface.load(Ordering::Relaxed) as u8);
            if control_out(token, request, value, index, &[], 0, 0).is_err() {
                log(b"cp210x: could not disable the UART on unload\n");
            }
        }
        dev.unlock();
    }
}
