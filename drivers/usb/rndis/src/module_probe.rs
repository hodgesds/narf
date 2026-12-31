// SPDX-License-Identifier: GPL-2.0-or-later
// SPDX-FileCopyrightText: NARF contributors
// Linux kernel credits: see LICENSES.md.

//! Loadable RNDIS Ethernet driver over the USB datapath C-ABI.
//!
//! Bring-up mirrors the built-in exchange
//! (`narf-drivers-usb::rndis`): configure endpoints,
//! SET_CONFIGURATION, SET_INTERFACE to the endpoint-bearing data
//! alt setting, then over the CDC encapsulated-command channel
//! INITIALIZE → QUERY current address → QUERY maximum frame size
//! (advisory) → SET packet filter (DIRECTED|MULTICAST|BROADCAST),
//! publish the net interface, post bulk-IN + notification drains,
//! and keep the device alive with a 5 s KEEPALIVE poller
//! ([MS-RNDIS] §3.1.1.2 SHOULD for USB).
//!
//! Slice-1 scope, stated: one PACKET_MSG per TX transfer (no
//! multipacket TX batching; RX multipacket is demuxed), no reset
//! recovery — a failed keepalive is counted and logged, and only
//! detach/re-enumeration recovers a wedged device, where the
//! built-in driver runs RESET + re-bring-up. Nothing allocates at
//! registration: buffers are `narf_kmalloc`'d in probe and freed
//! on unload.
//!
//! Lifecycle identity: completion/poller cookies carry the slot's
//! monotonic generation, stamped at probe and bumped on unload;
//! stale-generation callbacks are dropped, never delivered into a
//! successor binding.

use core::sync::atomic::{AtomicBool, AtomicU32, AtomicU64, AtomicUsize, Ordering};

use crate::codec;

const NAME: &[u8] = b"rndis_host-module";
const MATCH_INT_CLASS: u16 = 1 << 1;
const MATCH_INT_SUBCLASS: u16 = 1 << 2;
const MATCH_INT_PROTOCOL: u16 = 1 << 3;
/// The flag of `narf_register_usb_driver` for a driver whose device alone may
/// move its link into U1 or U2 (`disable_hub_initiated_lpm`).
const DRIVER_DISABLE_HUB_INITIATED_LPM: u16 = 1 << 6;

const EAGAIN: i32 = -11;
const ENODEV: i32 = -19;
const EINVAL: i32 = -22;
const ENOSPC: i32 = -28;

const MAX_DEVICES: usize = 4;
const CONFIG_BUF: usize = 1024;
const CTRL_BUF: usize = 1024;
const RX_BUF: usize = 16 * 1024;
const TX_BUF: usize = 2048;
const MAX_FRAME: usize = 1518;
/// GET_ENCAPSULATED_RESPONSE polls per request (built-in parity).
const MAX_RESPONSE_POLLS: u32 = 16;
/// Keepalive cadence in 1 ms poller ticks ([MS-RNDIS] §3.1.1.2).
const KEEPALIVE_TICKS: u32 = 5_000;

const EV_SETUP: u64 = 1;
const EV_RX: u64 = 2;
const EV_TX: u64 = 3;
const EV_NOTIF: u64 = 4;
const EV_POLLER: u64 = 5;

// Bring-up stages. Control-exchange stages come in send/recv pairs:
// SEND posts SEND_ENCAPSULATED_COMMAND, RECV polls
// GET_ENCAPSULATED_RESPONSE until the matching completion arrives.
const ST_CONFIGURE: u32 = 1;
const ST_SET_CONFIG: u32 = 2;
const ST_SET_INTERFACE: u32 = 3;
const ST_INIT_SEND: u32 = 4;
const ST_INIT_RECV: u32 = 5;
const ST_MAC_SEND: u32 = 6;
const ST_MAC_RECV: u32 = 7;
const ST_MAXFRAME_SEND: u32 = 8;
const ST_MAXFRAME_RECV: u32 = 9;
const ST_FILTER_SEND: u32 = 10;
const ST_FILTER_RECV: u32 = 11;
const ST_RUNNING: u32 = 12;
const ST_KEEPALIVE_SEND: u32 = 13;
const ST_KEEPALIVE_RECV: u32 = 14;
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
    ifaces: AtomicU32,    // comm | data<<8 | alt<<16 | cfg<<24
    endpoints: AtomicU32, // bulk_in | bulk_out<<8 | notif<<16
    mac: [AtomicU32; 2],
    have_mac: AtomicBool,
    max_frame: AtomicU32,
    request_id: AtomicU32,
    polls_left: AtomicU32,
    ticks: AtomicU32,
    keepalive_failures: AtomicU32,
    ifindex: AtomicU32,
    ctrl_buf: AtomicUsize,
    rx_buf: AtomicUsize,
    tx_buf: AtomicUsize,
    setup_urb: AtomicU64,
    rx_urb: AtomicU64,
    tx_urb: AtomicU64,
    notif_urb: AtomicU64,
    rx_dropped: AtomicU64,
    tx_dropped: AtomicU64,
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
            ifaces: AtomicU32::new(0),
            endpoints: AtomicU32::new(0),
            mac: [AtomicU32::new(0), AtomicU32::new(0)],
            have_mac: AtomicBool::new(false),
            max_frame: AtomicU32::new(MAX_FRAME as u32),
            request_id: AtomicU32::new(0),
            polls_left: AtomicU32::new(0),
            ticks: AtomicU32::new(0),
            keepalive_failures: AtomicU32::new(0),
            ifindex: AtomicU32::new(0),
            ctrl_buf: AtomicUsize::new(0),
            rx_buf: AtomicUsize::new(0),
            tx_buf: AtomicUsize::new(0),
            setup_urb: AtomicU64::new(0),
            rx_urb: AtomicU64::new(0),
            tx_urb: AtomicU64::new(0),
            notif_urb: AtomicU64::new(0),
            rx_dropped: AtomicU64::new(0),
            tx_dropped: AtomicU64::new(0),
        }
    }

    fn lock(&self) {
        lock_word(&self.busy);
    }
    fn unlock(&self) {
        unlock_word(&self.busy);
    }
    fn comm_iface(&self) -> u16 {
        (self.ifaces.load(Ordering::Relaxed) & 0xff) as u16
    }
    fn data_iface(&self) -> u16 {
        ((self.ifaces.load(Ordering::Relaxed) >> 8) & 0xff) as u16
    }
    fn data_alt(&self) -> u16 {
        ((self.ifaces.load(Ordering::Relaxed) >> 16) & 0xff) as u16
    }
    fn config_value(&self) -> u16 {
        (self.ifaces.load(Ordering::Relaxed) >> 24) as u16
    }
    fn bulk_in(&self) -> u8 {
        (self.endpoints.load(Ordering::Relaxed) & 0xff) as u8
    }
    fn bulk_out(&self) -> u8 {
        ((self.endpoints.load(Ordering::Relaxed) >> 8) & 0xff) as u8
    }
    fn notif_in(&self) -> u8 {
        ((self.endpoints.load(Ordering::Relaxed) >> 16) & 0xff) as u8
    }
    fn mac_bytes(&self) -> [u8; 6] {
        let lo = self.mac[0].load(Ordering::Relaxed).to_le_bytes();
        let hi = self.mac[1].load(Ordering::Relaxed).to_le_bytes();
        [lo[0], lo[1], lo[2], lo[3], hi[0], hi[1]]
    }
    fn set_mac(&self, mac: [u8; 6]) {
        self.mac[0].store(
            u32::from_le_bytes([mac[0], mac[1], mac[2], mac[3]]),
            Ordering::Relaxed,
        );
        self.mac[1].store(
            u32::from_le_bytes([mac[4], mac[5], 0, 0]),
            Ordering::Relaxed,
        );
        self.have_mac.store(true, Ordering::Release);
    }
}

static DEVICES: [Device; MAX_DEVICES] = [const { Device::new() }; MAX_DEVICES];
static NEXT_GENERATION: AtomicU64 = AtomicU64::new(1);

fn log(msg: &[u8]) {
    // SAFETY: `msg` is a live, readable byte slice for the call.
    unsafe {
        narf_printk(msg.as_ptr(), msg.len());
    }
}

fn cookie(dev: &Device, slot: usize, event: u64) -> u64 {
    (dev.generation.load(Ordering::Acquire) << 16) | ((slot as u64) << 8) | event
}

fn free_buffers(dev: &Device) {
    for (slot, size) in [
        (&dev.ctrl_buf, CTRL_BUF),
        (&dev.rx_buf, RX_BUF),
        (&dev.tx_buf, TX_BUF),
    ] {
        let ptr = slot.swap(0, Ordering::AcqRel);
        if ptr != 0 {
            // SAFETY: allocated by narf_kmalloc(size, 8) in probe,
            // freed exactly once (swap-to-zero owns it).
            unsafe { narf_kfree(ptr as *mut u8, size, 8) };
        }
    }
}

fn valid_station(mac: &[u8; 6]) -> bool {
    !mac.iter().all(|&b| b == 0) && !mac.iter().all(|&b| b == 0xFF) && mac[0] & 1 == 0
}

extern "C" fn probe_c(dev_token: u64, _reserved: u64) -> i32 {
    let mut cfg = core::mem::MaybeUninit::<[u8; CONFIG_BUF]>::uninit();
    let mut cfg_len = 0usize;
    // SAFETY: `cfg` writable for CONFIG_BUF bytes; `cfg_len` writable.
    let rc = unsafe {
        narf_usb_config_descriptor(dev_token, cfg.as_mut_ptr().cast(), CONFIG_BUF, &mut cfg_len)
    };
    if rc != 0 {
        return if rc == ENODEV { ENODEV } else { EINVAL };
    }
    // SAFETY: kernel initialised the first `cfg_len` bytes on success.
    let cfg =
        unsafe { core::slice::from_raw_parts(cfg.as_ptr().cast::<u8>(), cfg_len.min(CONFIG_BUF)) };
    let Some(f) = codec::parse_config(cfg) else {
        return ENODEV;
    };
    let Some((slot, dev)) = DEVICES.iter().enumerate().find(|(_, d)| {
        d.token
            .compare_exchange(0, dev_token, Ordering::AcqRel, Ordering::Acquire)
            .is_ok()
    }) else {
        return ENOSPC;
    };
    // Allocate only now, on an actual claim — never at registration.
    // SAFETY: plain allocation requests; null checked below.
    let (ctrl, rx, tx) = unsafe {
        (
            narf_kmalloc(CTRL_BUF, 8),
            narf_kmalloc(RX_BUF, 8),
            narf_kmalloc(TX_BUF, 8),
        )
    };
    if ctrl.is_null() || rx.is_null() || tx.is_null() {
        for (ptr, size) in [(ctrl, CTRL_BUF), (rx, RX_BUF), (tx, TX_BUF)] {
            if !ptr.is_null() {
                // SAFETY: just allocated above, not yet published.
                unsafe { narf_kfree(ptr, size, 8) };
            }
        }
        dev.token.store(0, Ordering::Release);
        return ENOSPC;
    }
    dev.ctrl_buf.store(ctrl as usize, Ordering::Release);
    dev.rx_buf.store(rx as usize, Ordering::Release);
    dev.tx_buf.store(tx as usize, Ordering::Release);
    dev.generation.store(
        NEXT_GENERATION.fetch_add(1, Ordering::Relaxed),
        Ordering::Release,
    );
    dev.ifaces.store(
        u32::from(f.comm_iface)
            | (u32::from(f.data_iface) << 8)
            | (u32::from(f.data_alt) << 16)
            | (u32::from(f.config_value) << 24),
        Ordering::Relaxed,
    );
    dev.endpoints.store(
        u32::from(f.bulk_in) | (u32::from(f.bulk_out) << 8) | (u32::from(f.notif_in) << 16),
        Ordering::Relaxed,
    );
    dev.have_mac.store(false, Ordering::Relaxed);
    dev.max_frame.store(MAX_FRAME as u32, Ordering::Relaxed);
    dev.request_id.store(0, Ordering::Relaxed);
    dev.ticks.store(0, Ordering::Relaxed);
    dev.keepalive_failures.store(0, Ordering::Relaxed);
    dev.ifindex.store(0, Ordering::Relaxed);
    dev.setup_urb.store(0, Ordering::Relaxed);
    dev.rx_urb.store(0, Ordering::Relaxed);
    dev.tx_urb.store(0, Ordering::Relaxed);
    dev.notif_urb.store(0, Ordering::Relaxed);
    dev.lock();
    let rc = submit_setup(dev, slot, ST_CONFIGURE);
    dev.unlock();
    if rc != 0 {
        dev.stage.store(ST_FAILED, Ordering::Release);
        free_buffers(dev);
        dev.token.store(0, Ordering::Release);
        return rc;
    }
    0
}

fn next_request_id(dev: &Device) -> u32 {
    dev.request_id.fetch_add(1, Ordering::Relaxed) + 1
}

/// Submit the request for `stage`. Control-exchange SEND stages
/// build their message into the ctrl buffer first.
fn submit_setup(dev: &Device, slot: usize, stage: u32) -> i32 {
    let token = dev.token.load(Ordering::Acquire);
    let mut urb = 0u64;
    if stage == ST_CONFIGURE {
        let endpoints = [dev.bulk_in(), dev.bulk_out(), dev.notif_in()];
        let count = if dev.notif_in() != 0 { 3 } else { 2 };
        // SAFETY: `endpoints[..count]` readable; `urb` writable.
        let rc = unsafe {
            narf_usb_configure(
                token,
                endpoints.as_ptr(),
                count,
                on_event as usize,
                cookie(dev, slot, EV_SETUP),
                &mut urb,
            )
        };
        if rc == 0 {
            dev.stage.store(stage, Ordering::Release);
            dev.setup_urb.store(urb, Ordering::Release);
        }
        return rc;
    }
    let comm = dev.comm_iface();
    let ctrl = dev.ctrl_buf.load(Ordering::Acquire) as *mut u8;
    // Build an encapsulated message into ctrl for SEND stages;
    // returns its length.
    let build_msg = |bytes: &[u8]| -> usize {
        if ctrl.is_null() || bytes.len() > CTRL_BUF {
            return 0;
        }
        // SAFETY: ctrl is CTRL_BUF writable bytes owned by the slot.
        unsafe { core::ptr::copy_nonoverlapping(bytes.as_ptr(), ctrl, bytes.len()) };
        bytes.len()
    };
    let (request_type, request, value, index, length, data_len): (u8, u8, u16, u16, u16, usize) =
        match stage {
            ST_SET_CONFIG => (0x00, 0x09, dev.config_value(), 0, 0, 0),
            ST_SET_INTERFACE => (0x01, 0x0B, dev.data_alt(), dev.data_iface(), 0, 0),
            ST_INIT_SEND => {
                let rid = next_request_id(dev);
                let msg = codec::encode_initialize_msg(rid, codec::HOST_MAX_TRANSFER_SIZE);
                let n = build_msg(&msg);
                (
                    codec::RT_HOST_TO_DEV_CLASS_IFACE,
                    codec::REQ_SEND_ENCAPSULATED_COMMAND,
                    0,
                    comm,
                    n as u16,
                    n,
                )
            }
            ST_MAC_SEND => {
                let rid = next_request_id(dev);
                let msg = codec::encode_query_msg(rid, codec::OID_802_3_CURRENT_ADDRESS);
                let n = build_msg(&msg);
                (
                    codec::RT_HOST_TO_DEV_CLASS_IFACE,
                    codec::REQ_SEND_ENCAPSULATED_COMMAND,
                    0,
                    comm,
                    n as u16,
                    n,
                )
            }
            ST_MAXFRAME_SEND => {
                let rid = next_request_id(dev);
                let msg = codec::encode_query_msg(rid, codec::OID_GEN_MAXIMUM_FRAME_SIZE);
                let n = build_msg(&msg);
                (
                    codec::RT_HOST_TO_DEV_CLASS_IFACE,
                    codec::REQ_SEND_ENCAPSULATED_COMMAND,
                    0,
                    comm,
                    n as u16,
                    n,
                )
            }
            ST_FILTER_SEND => {
                let rid = next_request_id(dev);
                let msg = codec::encode_set_u32_msg(
                    rid,
                    codec::OID_GEN_CURRENT_PACKET_FILTER,
                    codec::FILTER_NORMAL,
                );
                let n = build_msg(&msg);
                (
                    codec::RT_HOST_TO_DEV_CLASS_IFACE,
                    codec::REQ_SEND_ENCAPSULATED_COMMAND,
                    0,
                    comm,
                    n as u16,
                    n,
                )
            }
            ST_KEEPALIVE_SEND => {
                let rid = next_request_id(dev);
                let msg = codec::encode_keepalive_msg(rid);
                let n = build_msg(&msg);
                (
                    codec::RT_HOST_TO_DEV_CLASS_IFACE,
                    codec::REQ_SEND_ENCAPSULATED_COMMAND,
                    0,
                    comm,
                    n as u16,
                    n,
                )
            }
            // RECV stages poll the encapsulated response.
            ST_INIT_RECV | ST_MAC_RECV | ST_MAXFRAME_RECV | ST_FILTER_RECV | ST_KEEPALIVE_RECV => (
                codec::RT_DEV_TO_HOST_CLASS_IFACE,
                codec::REQ_GET_ENCAPSULATED_RESPONSE,
                0,
                comm,
                CTRL_BUF as u16,
                0,
            ),
            _ => return EINVAL,
        };
    if matches!(
        stage,
        ST_INIT_SEND | ST_MAC_SEND | ST_MAXFRAME_SEND | ST_FILTER_SEND | ST_KEEPALIVE_SEND
    ) && data_len == 0
    {
        return EINVAL;
    }
    let [v0, v1] = value.to_le_bytes();
    let [i0, i1] = index.to_le_bytes();
    let [l0, l1] = length.to_le_bytes();
    let setup = [request_type, request, v0, v1, i0, i1, l0, l1];
    let data_ptr = if data_len > 0 {
        ctrl as *const u8
    } else {
        core::ptr::null()
    };
    // SAFETY: `setup` 8 readable bytes; data names ctrl buffer or
    // is null/0; `urb` writable; callback mapped until unload.
    let rc = unsafe {
        narf_usb_control(
            token,
            setup.as_ptr(),
            data_ptr,
            data_len,
            on_event as usize,
            cookie(dev, slot, EV_SETUP),
            &mut urb,
        )
    };
    if rc == 0 {
        dev.stage.store(stage, Ordering::Release);
        dev.setup_urb.store(urb, Ordering::Release);
    }
    rc
}

fn fail(dev: &Device) {
    dev.stage.store(ST_FAILED, Ordering::Release);
    log(b"rndis_host: bring-up failed\n");
}

fn advisory(stage: u32) -> bool {
    matches!(
        stage,
        ST_SET_INTERFACE | ST_MAXFRAME_SEND | ST_MAXFRAME_RECV
    )
}

/// Advance after a completed stage. `resp` is the RECV payload.
fn advance(dev: &Device, slot: usize, stage: u32, resp: &[u8]) {
    let rid = dev.request_id.load(Ordering::Relaxed);
    let next = match stage {
        ST_CONFIGURE => ST_SET_CONFIG,
        ST_SET_CONFIG => {
            if dev.data_alt() > 0 {
                ST_SET_INTERFACE
            } else {
                ST_INIT_SEND
            }
        }
        ST_SET_INTERFACE => ST_INIT_SEND,
        ST_INIT_SEND => {
            dev.polls_left.store(MAX_RESPONSE_POLLS, Ordering::Relaxed);
            ST_INIT_RECV
        }
        ST_INIT_RECV => {
            if codec::decode_initialize_complete(resp, rid).is_none() {
                fail(dev);
                return;
            }
            ST_MAC_SEND
        }
        ST_MAC_SEND => {
            dev.polls_left.store(MAX_RESPONSE_POLLS, Ordering::Relaxed);
            ST_MAC_RECV
        }
        ST_MAC_RECV => {
            match codec::decode_query_complete(resp, rid) {
                Some(info) if info.len() >= 6 => {
                    let mac = [info[0], info[1], info[2], info[3], info[4], info[5]];
                    if !valid_station(&mac) {
                        fail(dev);
                        return;
                    }
                    dev.set_mac(mac);
                }
                _ => {
                    fail(dev);
                    return;
                }
            }
            ST_MAXFRAME_SEND
        }
        ST_MAXFRAME_SEND => {
            dev.polls_left.store(MAX_RESPONSE_POLLS, Ordering::Relaxed);
            ST_MAXFRAME_RECV
        }
        ST_MAXFRAME_RECV => {
            if let Some(info) = codec::decode_query_complete(resp, rid) {
                if let Some(v) = codec::u32le(info, 0) {
                    if v >= 64 {
                        dev.max_frame
                            .store(v.min(MAX_FRAME as u32), Ordering::Relaxed);
                    }
                }
            }
            ST_FILTER_SEND
        }
        ST_FILTER_SEND => {
            dev.polls_left.store(MAX_RESPONSE_POLLS, Ordering::Relaxed);
            ST_FILTER_RECV
        }
        ST_FILTER_RECV => {
            if !codec::decode_set_complete(resp, rid) {
                fail(dev);
                return;
            }
            publish(dev, slot);
            return;
        }
        ST_KEEPALIVE_SEND => {
            dev.polls_left.store(MAX_RESPONSE_POLLS, Ordering::Relaxed);
            ST_KEEPALIVE_RECV
        }
        ST_KEEPALIVE_RECV => {
            if codec::decode_keepalive_complete(resp, rid) {
                dev.keepalive_failures.store(0, Ordering::Relaxed);
            } else {
                dev.keepalive_failures.fetch_add(1, Ordering::Relaxed);
                log(b"rndis_host: keepalive failed (no reset recovery in module slice)\n");
            }
            dev.stage.store(ST_RUNNING, Ordering::Release);
            return;
        }
        _ => return,
    };
    if submit_setup(dev, slot, next) != 0 {
        if advisory(next) {
            // Skip the advisory exchange entirely.
            let after = if next == ST_SET_INTERFACE {
                ST_INIT_SEND
            } else {
                ST_FILTER_SEND
            };
            if submit_setup(dev, slot, after) != 0 {
                fail(dev);
            }
        } else if stage == ST_KEEPALIVE_SEND {
            dev.stage.store(ST_RUNNING, Ordering::Release);
        } else {
            fail(dev);
        }
    }
}

fn on_setup(dev: &Device, slot: usize) {
    let token = dev.token.load(Ordering::Acquire);
    let stage = dev.stage.load(Ordering::Acquire);
    if stage == ST_RUNNING || stage == ST_FAILED || stage == 0 {
        return;
    }
    let ctrl = dev.ctrl_buf.load(Ordering::Acquire) as *mut u8;
    let mut n = 0usize;
    // SAFETY: ctrl writable for CTRL_BUF bytes; `n` writable.
    let status = unsafe {
        narf_usb_poll(
            token,
            dev.setup_urb.load(Ordering::Acquire),
            ctrl,
            CTRL_BUF,
            &mut n,
        )
    };
    if status == EAGAIN {
        return;
    }
    let is_recv = matches!(
        stage,
        ST_INIT_RECV | ST_MAC_RECV | ST_MAXFRAME_RECV | ST_FILTER_RECV | ST_KEEPALIVE_RECV
    );
    if status != 0 {
        if advisory(stage) {
            advance(dev, slot, stage, &[]);
        } else if stage == ST_KEEPALIVE_SEND || stage == ST_KEEPALIVE_RECV {
            dev.keepalive_failures.fetch_add(1, Ordering::Relaxed);
            dev.stage.store(ST_RUNNING, Ordering::Release);
        } else {
            fail(dev);
        }
        return;
    }
    if is_recv {
        // SAFETY: poll initialised the first `n <= CTRL_BUF` bytes.
        let resp = if ctrl.is_null() {
            &[][..]
        } else {
            unsafe { core::slice::from_raw_parts(ctrl, n.min(CTRL_BUF)) }
        };
        // A response that is not our completion (unsolicited
        // INDICATE_STATUS, stale reply) is skipped within the poll
        // bound, built-in parity.
        let expected = match stage {
            ST_INIT_RECV => codec::CMPLT_INITIALIZE,
            ST_MAC_RECV | ST_MAXFRAME_RECV => codec::CMPLT_QUERY,
            ST_FILTER_RECV => codec::CMPLT_SET,
            _ => codec::CMPLT_KEEPALIVE,
        };
        let matches_expected = codec::message_prefix(resp).map(|(t, _)| t) == Some(expected)
            && codec::u32le(resp, 8) == Some(dev.request_id.load(Ordering::Relaxed));
        if !matches_expected {
            let left = dev.polls_left.load(Ordering::Relaxed);
            if left > 1 {
                dev.polls_left.store(left - 1, Ordering::Relaxed);
                if submit_setup(dev, slot, stage) == 0 {
                    return;
                }
            }
            if advisory(stage) {
                advance(dev, slot, stage, &[]);
            } else if stage == ST_KEEPALIVE_RECV {
                dev.keepalive_failures.fetch_add(1, Ordering::Relaxed);
                dev.stage.store(ST_RUNNING, Ordering::Release);
            } else {
                fail(dev);
            }
            return;
        }
        // Copy out: advance() may reuse ctrl for the next message.
        let mut copy = [0u8; 256];
        let take = resp.len().min(copy.len());
        copy[..take].copy_from_slice(&resp[..take]);
        advance(dev, slot, stage, &copy[..take]);
        return;
    }
    advance(dev, slot, stage, &[]);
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
    // SAFETY: `mac` six readable bytes; `ifindex` writable.
    let rc = unsafe {
        narf_usb_netif_register_with_context(token, mac.as_ptr(), net_tx as usize, &mut ifindex)
    };
    dev.lock();
    if dev.generation.load(Ordering::Acquire) != generation {
        return;
    }
    if rc != 0 {
        fail(dev);
        return;
    }
    dev.ifindex.store(ifindex, Ordering::Release);
    dev.stage.store(ST_RUNNING, Ordering::Release);
    log(b"rndis_host: module driver bound\n");
    submit_rx(dev, slot);
    if dev.notif_in() != 0 {
        submit_notif(dev, slot);
    }
    // 1 ms poller drives the 5 s keepalive.
    // SAFETY: callback mapped until unload; cookie generation-stamped.
    let _ =
        unsafe { narf_usb_spawn_poller(token, on_event as usize, cookie(dev, slot, EV_POLLER)) };
}

fn submit_rx(dev: &Device, slot: usize) {
    let mut urb = 0u64;
    // SAFETY: IN transfer, no data pointer; `urb` writable.
    let rc = unsafe {
        narf_usb_submit(
            dev.token.load(Ordering::Acquire),
            dev.bulk_in(),
            core::ptr::null(),
            RX_BUF,
            on_event as usize,
            cookie(dev, slot, EV_RX),
            &mut urb,
        )
    };
    dev.rx_urb
        .store(if rc == 0 { urb } else { 0 }, Ordering::Release);
}

fn submit_notif(dev: &Device, slot: usize) {
    let mut urb = 0u64;
    // SAFETY: IN transfer, no data pointer; `urb` writable.
    let rc = unsafe {
        narf_usb_submit(
            dev.token.load(Ordering::Acquire),
            dev.notif_in(),
            core::ptr::null(),
            64,
            on_event as usize,
            cookie(dev, slot, EV_NOTIF),
            &mut urb,
        )
    };
    dev.notif_urb
        .store(if rc == 0 { urb } else { 0 }, Ordering::Release);
}

fn on_rx(dev: &Device, slot: usize) {
    let token = dev.token.load(Ordering::Acquire);
    let urb = dev.rx_urb.load(Ordering::Acquire);
    if urb == 0 {
        return;
    }
    let rx = dev.rx_buf.load(Ordering::Acquire) as *mut u8;
    if rx.is_null() {
        return;
    }
    let mut n = 0usize;
    // SAFETY: rx writable for RX_BUF bytes; `n` writable.
    let status = unsafe { narf_usb_poll(token, urb, rx, RX_BUF, &mut n) };
    if status == EAGAIN {
        return;
    }
    dev.rx_urb.store(0, Ordering::Release);
    if status == ENODEV {
        return;
    }
    if status == 0 {
        // Collect spans, deliver with the slot lock dropped (RX can
        // synchronously trigger TX, which takes the same lock).
        let mut spans = [(0usize, 0usize); 16];
        let mut count = 0usize;
        // SAFETY: poll initialised the first `n <= RX_BUF` bytes.
        let buf = unsafe { core::slice::from_raw_parts(rx, n.min(RX_BUF)) };
        let base = buf.as_ptr() as usize;
        let (_delivered, dropped) = codec::for_each_packet(buf, &mut |frame| {
            if count < spans.len() {
                spans[count] = (frame.as_ptr() as usize - base, frame.len());
                count += 1;
            }
        });
        dev.rx_dropped.fetch_add(dropped as u64, Ordering::Relaxed);
        let ifindex = dev.ifindex.load(Ordering::Acquire);
        let generation = dev.generation.load(Ordering::Acquire);
        dev.unlock();
        for &(off, len) in spans.iter().take(count) {
            if dev.generation.load(Ordering::Acquire) != generation {
                break;
            }
            // SAFETY: span inside rx buffer (codec-checked);
            // generation rechecked per frame.
            unsafe {
                narf_usb_netif_rx(token, ifindex, rx.add(off), len);
            }
        }
        dev.lock();
        if dev.generation.load(Ordering::Acquire) != generation
            || dev.stage.load(Ordering::Acquire) == ST_FAILED
        {
            return;
        }
    }
    submit_rx(dev, slot);
}

fn on_notif(dev: &Device, slot: usize) {
    let token = dev.token.load(Ordering::Acquire);
    let urb = dev.notif_urb.load(Ordering::Acquire);
    if urb == 0 {
        return;
    }
    let mut packet = [0u8; 64];
    let mut n = 0usize;
    // SAFETY: `packet` writable for its length; `n` writable.
    let status = unsafe { narf_usb_poll(token, urb, packet.as_mut_ptr(), packet.len(), &mut n) };
    if status == EAGAIN {
        return;
    }
    dev.notif_urb.store(0, Ordering::Release);
    if status == ENODEV {
        return;
    }
    if status == 0 {
        // RESPONSE_AVAILABLE / NETWORK_CONNECTION drained; the USB
        // netif export has no carrier setter yet (remainder).
        let _ = codec::decode_notification(&packet[..n.min(packet.len())]);
    }
    if dev.stage.load(Ordering::Acquire) != ST_FAILED {
        submit_notif(dev, slot);
    }
}

fn on_tx_done(dev: &Device) {
    let urb = dev.tx_urb.load(Ordering::Acquire);
    if urb == 0 {
        return;
    }
    let mut n = 0usize;
    // SAFETY: OUT transfer, no data copied back; `n` writable.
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
}

fn on_poller(dev: &Device, slot: usize) -> i32 {
    if dev.stage.load(Ordering::Acquire) == ST_FAILED {
        return 1; // retire poller
    }
    if dev.stage.load(Ordering::Acquire) != ST_RUNNING {
        return 0; // keepalive exchange in flight; wait
    }
    let ticks = dev.ticks.fetch_add(1, Ordering::Relaxed) + 1;
    if ticks >= KEEPALIVE_TICKS {
        dev.ticks.store(0, Ordering::Relaxed);
        if submit_setup(dev, slot, ST_KEEPALIVE_SEND) != 0 {
            dev.keepalive_failures.fetch_add(1, Ordering::Relaxed);
        }
    }
    0
}

extern "C" fn net_tx(token: u64, frame: *const u8, len: usize) -> i32 {
    let Some((slot, dev)) = DEVICES
        .iter()
        .enumerate()
        .find(|(_, d)| d.token.load(Ordering::Acquire) == token && token != 0)
    else {
        return ENODEV;
    };
    if frame.is_null() || len == 0 || len > MAX_FRAME {
        return EINVAL;
    }
    dev.lock();
    let rc = (|| {
        let stage = dev.stage.load(Ordering::Acquire);
        if !(stage == ST_RUNNING || stage == ST_KEEPALIVE_SEND || stage == ST_KEEPALIVE_RECV)
            || dev.tx_urb.load(Ordering::Acquire) != 0
            || len > dev.max_frame.load(Ordering::Relaxed) as usize
        {
            dev.tx_dropped.fetch_add(1, Ordering::Relaxed);
            return EAGAIN;
        }
        let tx = dev.tx_buf.load(Ordering::Acquire) as *mut u8;
        if tx.is_null() {
            return ENODEV;
        }
        // SAFETY: `frame` names `len` readable bytes for the call.
        let frame = unsafe { core::slice::from_raw_parts(frame, len) };
        // SAFETY: tx writable for TX_BUF bytes, owned by this slot.
        let out = unsafe { core::slice::from_raw_parts_mut(tx, TX_BUF) };
        let Some(msg_len) = codec::build_packet_msg(frame, out) else {
            return EINVAL;
        };
        let mut urb = 0u64;
        // SAFETY: kernel copies before return; `urb` writable.
        let rc = unsafe {
            narf_usb_submit(
                token,
                dev.bulk_out(),
                tx,
                msg_len,
                on_event as usize,
                cookie(dev, slot, EV_TX),
                &mut urb,
            )
        };
        if rc == 0 {
            dev.tx_urb.store(urb, Ordering::Release);
        }
        rc
    })();
    dev.unlock();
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
        return ENODEV;
    }
    dev.lock();
    let mut rc = 0;
    if dev.generation.load(Ordering::Acquire) == generation {
        match cookie_value & 0xff {
            EV_SETUP => on_setup(dev, slot),
            EV_RX => on_rx(dev, slot),
            EV_TX => on_tx_done(dev),
            EV_NOTIF => on_notif(dev, slot),
            EV_POLLER => rc = on_poller(dev, slot),
            _ => {}
        }
    } else if cookie_value & 0xff == EV_POLLER {
        rc = 1;
    }
    dev.unlock();
    rc
}

pub fn register() {
    for (class, subclass, protocol) in codec::RNDIS_TRIPLES {
        // SAFETY: NAME is 'static; probe_c mapped until unload.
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
                class,
                subclass,
                protocol,
                probe_c as usize,
            )
        };
        if rc != 0 {
            log(b"rndis_host: match registration failed\n");
        }
    }
}

/// Unload: bump generations first, cancel URBs, free buffers.
/// Poller retires on its next tick via the generation check; the
/// kernel sweep withdraws net interfaces and matches.
pub fn exit() {
    for dev in &DEVICES {
        dev.generation.store(
            NEXT_GENERATION.fetch_add(1, Ordering::Relaxed),
            Ordering::Release,
        );
        dev.stage.store(ST_FAILED, Ordering::Release);
        let token = dev.token.swap(0, Ordering::AcqRel);
        if token != 0 {
            for urb in [
                dev.setup_urb.swap(0, Ordering::AcqRel),
                dev.rx_urb.swap(0, Ordering::AcqRel),
                dev.tx_urb.swap(0, Ordering::AcqRel),
                dev.notif_urb.swap(0, Ordering::AcqRel),
            ] {
                if urb != 0 {
                    // SAFETY: our own token/urb pair; errors ignored.
                    unsafe { narf_usb_cancel(token, urb) };
                }
            }
        }
        free_buffers(dev);
    }
}
