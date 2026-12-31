// SPDX-License-Identifier: GPL-2.0-or-later
// SPDX-FileCopyrightText: NARF contributors
// Linux kernel credits: see LICENSES.md.

//! Loadable CDC-ECM ethernet driver over the USB datapath C-ABI.
//!
//! The `.ko` half of this crate, shaped like the cdc-mbim/cp210x
//! module probes: fixed table of atomics, no allocator of its own
//! (buffers are `narf_kmalloc`'d at probe, never at registration),
//! every transfer through the `narf_usb_*` KSYMTAB exports, every
//! step in a completion callback in task context in the module's
//! domain.
//!
//! Per device, mirroring the built-in `cdc_ecm` bind order (with
//! endpoint configuration first, as the module datapath requires):
//! configure endpoints → SET_CONFIGURATION → SET_INTERFACE (data
//! alt, when > 0) → iMACAddress string descriptor (LANGID table,
//! then the MAC string — ECM's only station-address source; a
//! device yielding no valid address fails the bind rather than
//! getting an invented one) → SET_ETHERNET_PACKET_FILTER (normal
//! filter, advisory) → publish the netif
//! (`narf_usb_netif_register_with_context`), keep one bulk-IN
//! posted and, when the function exposes one, one interrupt-IN
//! notification posted.
//!
//! Datapath is raw ECM: one Ethernet frame per bulk transfer,
//! verbatim, bounded by `wMaxSegmentSize` on TX; no NTB framing,
//! no FCS handling. One TX frame in flight; a frame arriving
//! while TX is busy is dropped and counted (the stack
//! retransmits).
//!
//! Lifecycle identity: each claim stamps a monotonic generation;
//! completion cookies carry (slot, generation, event) and stale
//! generations are dropped, so a completion from a previous
//! binding of the same slot can never act on the new one. Unload
//! bumps the generation, cancels posted requests and frees the
//! probe buffers; the kernel sweep then retires the context and
//! withdraws the netif.

use core::sync::atomic::{AtomicBool, AtomicU32, AtomicU64, AtomicUsize, Ordering};

use crate::codec;

const NAME: &[u8] = b"cdc_ecm-module";
const MATCH_INT_CLASS: u16 = 1 << 1;
const MATCH_INT_SUBCLASS: u16 = 1 << 2;
/// The flag of `narf_register_usb_driver` for a driver whose device alone may
/// move its link into U1 or U2 (`disable_hub_initiated_lpm`).
const DRIVER_DISABLE_HUB_INITIATED_LPM: u16 = 1 << 6;
const MAX_DEVICES: usize = 4;
const CONFIG_BUF: usize = 1024;
const CTRL_BUF: usize = 128;
const TX_BUF: usize = 16 * 1024;

const EAGAIN: i32 = -11;
const ENODEV: i32 = -19;
const EINVAL: i32 = -22;
const ENOSPC: i32 = -28;
const ENOMEM: i32 = -12;

// Cookie = (generation << 16) | (slot << 8) | event.
const EV_SETUP: u64 = 1;
const EV_RX: u64 = 2;
const EV_TX: u64 = 3;
const EV_NOTIFY: u64 = 4;

const ST_CONFIGURE: u32 = 1;
const ST_SET_CONFIG: u32 = 2;
const ST_SET_INTERFACE: u32 = 3;
const ST_MAC_LANG: u32 = 4;
const ST_MAC_STRING: u32 = 5;
const ST_PACKET_FILTER: u32 = 6;
const ST_RUNNING: u32 = 7;
const ST_STOPPED: u32 = 8;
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
    config_value: AtomicU32,
    comm_iface: AtomicU32,
    data_iface: AtomicU32,
    data_alt: AtomicU32,
    notify_ep: AtomicU32,
    bulk_in: AtomicU32,
    bulk_out: AtomicU32,
    mac_string_index: AtomicU32,
    max_segment_size: AtomicU32,
    langid: AtomicU32,
    mac: [AtomicU32; 2],
    ifindex: AtomicU32,
    link_up: AtomicBool,
    downlink_bps: AtomicU32,
    uplink_bps: AtomicU32,
    setup_urb: AtomicU64,
    rx_urb: AtomicU64,
    tx_urb: AtomicU64,
    notify_urb: AtomicU64,
    ctrl_buf: AtomicUsize,
    rx_buf: AtomicUsize,
    rx_len: AtomicUsize,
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
            data_iface: AtomicU32::new(0),
            data_alt: AtomicU32::new(0),
            notify_ep: AtomicU32::new(0),
            bulk_in: AtomicU32::new(0),
            bulk_out: AtomicU32::new(0),
            mac_string_index: AtomicU32::new(0),
            max_segment_size: AtomicU32::new(0),
            langid: AtomicU32::new(0x0409),
            mac: [AtomicU32::new(0), AtomicU32::new(0)],
            ifindex: AtomicU32::new(0),
            link_up: AtomicBool::new(false),
            downlink_bps: AtomicU32::new(0),
            uplink_bps: AtomicU32::new(0),
            setup_urb: AtomicU64::new(0),
            rx_urb: AtomicU64::new(0),
            tx_urb: AtomicU64::new(0),
            notify_urb: AtomicU64::new(0),
            ctrl_buf: AtomicUsize::new(0),
            rx_buf: AtomicUsize::new(0),
            rx_len: AtomicUsize::new(0),
            tx_buf: AtomicUsize::new(0),
            rx_bytes: AtomicU64::new(0),
            tx_bytes: AtomicU64::new(0),
            drops: AtomicU64::new(0),
        }
    }
    fn lock(&self) {
        lock_word(&self.busy);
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
    // SAFETY: plain allocation request; null is checked by callers.
    unsafe { narf_kmalloc(size, 8) as usize }
}
fn free_buf(ptr: &AtomicUsize, size: usize) {
    let p = ptr.swap(0, Ordering::AcqRel);
    if p != 0 && size != 0 {
        // SAFETY: p came from alloc_buf(size), freed once (swap).
        unsafe { narf_kfree(p as *mut u8, size, 8) };
    }
}
fn buf_slice<'a>(ptr: &AtomicUsize, len: usize) -> Option<&'a mut [u8]> {
    let p = ptr.load(Ordering::Acquire);
    if p == 0 {
        return None;
    }
    // SAFETY: probe-allocated buffer of at least `len` bytes, owned
    // by this device, only touched under its lock (or probe/exit).
    Some(unsafe { core::slice::from_raw_parts_mut(p as *mut u8, len) })
}

fn release_claim(dev: &Device) {
    free_buf(&dev.ctrl_buf, CTRL_BUF);
    let rx_len = dev.rx_len.swap(0, Ordering::AcqRel);
    free_buf(&dev.rx_buf, rx_len);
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
    let rx_len = codec::rx_buf_len(u32::from(f.max_segment_size));
    dev.rx_len.store(rx_len, Ordering::Release);
    dev.ctrl_buf.store(alloc_buf(CTRL_BUF), Ordering::Release);
    dev.rx_buf.store(alloc_buf(rx_len), Ordering::Release);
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
    dev.comm_iface
        .store(u32::from(f.comm_iface), Ordering::Relaxed);
    dev.data_iface
        .store(u32::from(f.data_iface), Ordering::Relaxed);
    dev.data_alt.store(u32::from(f.data_alt), Ordering::Relaxed);
    dev.notify_ep
        .store(u32::from(f.notify_ep), Ordering::Relaxed);
    dev.bulk_in
        .store(u32::from(f.bulk_in_ep), Ordering::Relaxed);
    dev.bulk_out
        .store(u32::from(f.bulk_out_ep), Ordering::Relaxed);
    dev.mac_string_index
        .store(u32::from(f.mac_string_index), Ordering::Relaxed);
    dev.max_segment_size
        .store(u32::from(f.max_segment_size), Ordering::Relaxed);
    dev.langid.store(0x0409, Ordering::Relaxed);
    dev.ifindex.store(0, Ordering::Relaxed);
    dev.link_up.store(false, Ordering::Relaxed);
    dev.lock();
    let rc = submit_setup(dev, slot, ST_CONFIGURE);
    dev.unlock();
    if rc != 0 {
        release_claim(dev);
        return rc;
    }
    0
}

fn submitted(rc: i32, urb: u64) -> Result<u64, i32> {
    if rc == 0 {
        Ok(urb)
    } else {
        Err(rc)
    }
}

fn setup_packet(request_type: u8, request: u8, value: u16, index: u16, length: u16) -> [u8; 8] {
    let [v0, v1] = value.to_le_bytes();
    let [i0, i1] = index.to_le_bytes();
    let [l0, l1] = length.to_le_bytes();
    [request_type, request, v0, v1, i0, i1, l0, l1]
}

/// Submit one no-data / IN control transfer (`in_len` = wLength).
fn control(
    dev: &Device,
    slot: usize,
    request_type: u8,
    request: u8,
    value: u16,
    index: u16,
    in_len: u16,
) -> Result<u64, i32> {
    let setup = setup_packet(request_type, request, value, index, in_len);
    let mut urb = 0u64;
    // SAFETY: setup copied before return; urb writable; on_event
    // stays mapped until unload retires this context.
    let rc = unsafe {
        narf_usb_control(
            dev.token.load(Ordering::Acquire),
            setup.as_ptr(),
            core::ptr::null(),
            0,
            on_event as usize,
            cookie(dev, slot, EV_SETUP),
            &mut urb,
        )
    };
    submitted(rc, urb)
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
            // SAFETY: endpoints readable; urb writable; callback mapped.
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
            submitted(rc, urb)
        }
        ST_SET_CONFIG => control(
            dev,
            slot,
            0x00,
            9,
            dev.config_value.load(Ordering::Relaxed) as u16,
            0,
            0,
        ),
        ST_SET_INTERFACE => control(
            dev,
            slot,
            0x01,
            0x0B,
            dev.data_alt.load(Ordering::Relaxed) as u16,
            dev.data_iface.load(Ordering::Relaxed) as u16,
            0,
        ),
        // GET_DESCRIPTOR string 0 (LANGID table), then iMACAddress.
        ST_MAC_LANG => control(dev, slot, 0x80, 6, 0x0300, 0, 4),
        ST_MAC_STRING => control(
            dev,
            slot,
            0x80,
            6,
            0x0300 | dev.mac_string_index.load(Ordering::Relaxed) as u16,
            dev.langid.load(Ordering::Relaxed) as u16,
            64,
        ),
        ST_PACKET_FILTER => control(
            dev,
            slot,
            0x21,
            codec::REQ_SET_ETHERNET_PACKET_FILTER,
            codec::PACKET_FILTER_NORMAL,
            dev.comm_iface.load(Ordering::Relaxed) as u16,
            0,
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
    log_num(b"cdc_ecm: bring-up step ", u64::from(stage), b" failed\n");
}

fn advance(dev: &Device, slot: usize, next: u32) {
    // SET_INTERFACE is skipped when the data alt is 0 (built-in
    // parity); a zero iMACAddress index means no MAC source, which
    // is fatal here rather than inventing an address.
    let next = if next == ST_SET_INTERFACE && dev.data_alt.load(Ordering::Acquire) == 0 {
        ST_MAC_LANG
    } else {
        next
    };
    if next == ST_MAC_LANG && dev.mac_string_index.load(Ordering::Acquire) == 0 {
        return fail(dev, next);
    }
    if submit_setup(dev, slot, next) != 0 {
        // Packet-filter failure is advisory (built-in parity).
        if next == ST_PACKET_FILTER {
            publish(dev, slot);
        } else {
            fail(dev, next);
        }
    }
}

fn on_setup(dev: &Device, slot: usize) {
    let token = dev.token.load(Ordering::Acquire);
    let stage = dev.stage.load(Ordering::Acquire);
    if !(ST_CONFIGURE..ST_RUNNING).contains(&stage) {
        return;
    }
    let recv_stage = matches!(stage, ST_MAC_LANG | ST_MAC_STRING);
    let mut n = 0usize;
    let status = if recv_stage {
        let Some(buf) = buf_slice(&dev.ctrl_buf, CTRL_BUF) else {
            fail(dev, stage);
            return;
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
    if status != 0 {
        match stage {
            // LANGID read failure falls back to en-US (built-in).
            ST_MAC_LANG => return advance(dev, slot, ST_MAC_STRING),
            // Packet filter is advisory (built-in parity).
            ST_PACKET_FILTER => return publish(dev, slot),
            _ => return fail(dev, stage),
        }
    }
    match stage {
        ST_CONFIGURE => advance(dev, slot, ST_SET_CONFIG),
        ST_SET_CONFIG => advance(dev, slot, ST_SET_INTERFACE),
        ST_SET_INTERFACE => advance(dev, slot, ST_MAC_LANG),
        ST_MAC_LANG => {
            if let Some(buf) = buf_slice(&dev.ctrl_buf, CTRL_BUF) {
                if n >= 4 {
                    dev.langid.store(
                        u32::from(u16::from_le_bytes([buf[2], buf[3]])),
                        Ordering::Release,
                    );
                }
            }
            advance(dev, slot, ST_MAC_STRING);
        }
        ST_MAC_STRING => {
            let mac = buf_slice(&dev.ctrl_buf, CTRL_BUF)
                .and_then(|buf| codec::parse_mac_string_descriptor(&buf[..n.min(CTRL_BUF)]));
            let Some(mac) = mac else {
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
            advance(dev, slot, ST_PACKET_FILTER);
        }
        ST_PACKET_FILTER => publish(dev, slot),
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
    // SAFETY: mac readable; ifindex writable; tx_c stays mapped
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
        log(b"cdc_ecm: netif registration failed\n");
        return;
    }
    dev.ifindex.store(ifindex, Ordering::Release);
    dev.stage.store(ST_RUNNING, Ordering::Release);
    log_num(
        b"cdc_ecm: module driver bound ifindex ",
        u64::from(ifindex),
        b"\n",
    );
    submit_rx(dev, slot);
    if dev.notify_ep.load(Ordering::Acquire) != 0 {
        submit_notify(dev, slot);
    }
}

fn submit_rx(dev: &Device, slot: usize) {
    let mut urb = 0u64;
    // SAFETY: IN transfer; urb writable; callback mapped until unload.
    let rc = unsafe {
        narf_usb_submit(
            dev.token.load(Ordering::Acquire),
            dev.bulk_in.load(Ordering::Relaxed) as u8,
            core::ptr::null(),
            dev.rx_len.load(Ordering::Acquire),
            on_event as usize,
            cookie(dev, slot, EV_RX),
            &mut urb,
        )
    };
    dev.rx_urb
        .store(if rc == 0 { urb } else { 0 }, Ordering::Release);
}

fn submit_notify(dev: &Device, slot: usize) {
    let mut urb = 0u64;
    // SAFETY: IN transfer; urb writable; callback mapped until unload.
    let rc = unsafe {
        narf_usb_submit(
            dev.token.load(Ordering::Acquire),
            dev.notify_ep.load(Ordering::Relaxed) as u8,
            core::ptr::null(),
            16,
            on_event as usize,
            cookie(dev, slot, EV_NOTIFY),
            &mut urb,
        )
    };
    dev.notify_urb
        .store(if rc == 0 { urb } else { 0 }, Ordering::Release);
}

fn on_rx(dev: &Device, slot: usize) {
    let token = dev.token.load(Ordering::Acquire);
    let urb = dev.rx_urb.load(Ordering::Acquire);
    if urb == 0 {
        return;
    }
    let rx_len = dev.rx_len.load(Ordering::Acquire);
    let Some(buf) = buf_slice(&dev.rx_buf, rx_len) else {
        return;
    };
    let mut n = 0usize;
    // SAFETY: buf writable for rx_len; n writable.
    let status = unsafe { narf_usb_poll(token, urb, buf.as_mut_ptr(), rx_len, &mut n) };
    if status == EAGAIN {
        return;
    }
    dev.rx_urb.store(0, Ordering::Release);
    if status == ENODEV {
        return;
    }
    if status == 0 && n > 0 && n <= rx_len {
        // Exactly one raw Ethernet frame per transfer. Deliver it with
        // the slot lock dropped: the stack may answer it at once, and
        // `tx_c` takes the same lock. The RX buffer stays ours
        // meanwhile: no request has it, and only the end of this
        // function posts the next.
        let generation = dev.generation.load(Ordering::Acquire);
        dev.unlock();
        // SAFETY: buf[..n] readable/writable for the call.
        let rc = unsafe {
            narf_usb_netif_rx(
                token,
                dev.ifindex.load(Ordering::Acquire),
                buf.as_mut_ptr(),
                n,
            )
        };
        if rc == 0 {
            dev.rx_bytes.fetch_add(n as u64, Ordering::Relaxed);
        } else {
            dev.drops.fetch_add(1, Ordering::Relaxed);
        }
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
        match codec::decode_notification(&note[..n.min(note.len())]) {
            Some(codec::Notification::NetworkConnection { up }) => {
                dev.link_up.store(up, Ordering::Release);
            }
            Some(codec::Notification::ConnectionSpeedChange {
                downlink_bps,
                uplink_bps,
            }) => {
                dev.downlink_bps.store(downlink_bps, Ordering::Release);
                dev.uplink_bps.store(uplink_bps, Ordering::Release);
            }
            _ => {}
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

/// Netif TX: one raw Ethernet frame, verbatim on bulk-OUT.
extern "C" fn tx_c(dev_token: u64, frame: *const u8, len: usize) -> i32 {
    let Some((slot, dev)) = DEVICES
        .iter()
        .enumerate()
        .find(|(_, d)| d.token.load(Ordering::Acquire) == dev_token)
    else {
        return ENODEV;
    };
    if frame.is_null() || len == 0 || len > TX_BUF {
        return EINVAL;
    }
    if !codec::tx_frame_ok(len, dev.max_segment_size.load(Ordering::Acquire) as u16) {
        dev.drops.fetch_add(1, Ordering::Relaxed);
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
    // SAFETY: stack promises len readable bytes for the call.
    let frame = unsafe { core::slice::from_raw_parts(frame, len) };
    buf[..len].copy_from_slice(frame);
    let mut urb = 0u64;
    // SAFETY: buf[..len] copied before return; urb writable.
    let rc = unsafe {
        narf_usb_submit(
            dev.token.load(Ordering::Acquire),
            dev.bulk_out.load(Ordering::Relaxed) as u8,
            buf.as_ptr(),
            len,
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
        return ENODEV; // Stale binding's completion: never act on it.
    }
    dev.lock();
    match cookie_value & 0xff {
        EV_SETUP => on_setup(dev, slot),
        EV_RX => on_rx(dev, slot),
        EV_TX => on_tx(dev),
        EV_NOTIFY => on_notify(dev, slot),
        _ => {}
    }
    dev.unlock();
    0
}

pub fn register() {
    // SAFETY: NAME is 'static; probe_c stays mapped until unload
    // unregisters the match.
    let rc = unsafe {
        narf_register_usb_driver(
            NAME.as_ptr(),
            NAME.len(),
            MATCH_INT_CLASS | MATCH_INT_SUBCLASS | DRIVER_DISABLE_HUB_INITIATED_LPM,
            0,
            0,
            codec::USB_CLASS_CDC_COMM,
            codec::CDC_SUBCLASS_ENCM,
            0,
            probe_c as usize,
        )
    };
    if rc != 0 {
        log(b"cdc_ecm: match registration failed\n");
    }
}

/// Module unload: bump generation (queued completions go stale),
/// cancel posted requests, free probe buffers. The kernel sweep
/// retires the context and withdraws the netif.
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
