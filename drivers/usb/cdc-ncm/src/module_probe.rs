// SPDX-License-Identifier: GPL-2.0-or-later
// SPDX-FileCopyrightText: NARF contributors
// Linux kernel credits: see LICENSES.md.

//! Loadable CDC-NCM Ethernet driver over the USB datapath C-ABI.
//!
//! Per device, mirroring the built-in bind order
//! (`narf-drivers-usb::cdc_ncm::try_bind_ncm_already_addressed`):
//! configure endpoints, SET_CONFIGURATION, SET_INTERFACE to the
//! endpoint-bearing data alt setting, GET_NTB_PARAMETERS,
//! SET_NTB_FORMAT (NTB-16), SET_NTB_INPUT_SIZE, station address
//! (GET_NET_ADDRESS when offered, else the iMACAddress string —
//! never invented), SET_ETHERNET_PACKET_FILTER, then publish the
//! net interface and post bulk-IN + notification drains.
//!
//! Slice-1 scope, stated: NTB-16 only, no CRC mode, one datagram
//! per TX NTB, one TX in flight. The built-in driver additionally
//! negotiates NTB-32/CRC and batches; a device that does not offer
//! NTB-16 is refused here rather than half-driven. Nothing
//! allocates at registration: buffers are `narf_kmalloc`'d in probe
//! (only when a device is actually claimed) and freed on unload.
//!
//! Lifecycle identity: every completion cookie carries the slot's
//! monotonic generation, stamped at probe and bumped on unload;
//! stale-generation completions are dropped, never delivered into
//! a successor binding. The kernel sweep withdraws the net
//! interface when the USB context retires.

use core::sync::atomic::{AtomicBool, AtomicU32, AtomicU64, AtomicUsize, Ordering};

use crate::codec::{self, NcmFunction};

const NAME: &[u8] = b"cdc_ncm-module";
const MATCH_INT_CLASS: u16 = 1 << 1;
const MATCH_INT_SUBCLASS: u16 = 1 << 2;
/// The flag of `narf_register_usb_driver` for a driver whose device alone may
/// move its link into U1 or U2 (`disable_hub_initiated_lpm`).
const DRIVER_DISABLE_HUB_INITIATED_LPM: u16 = 1 << 6;

const EAGAIN: i32 = -11;
const ENODEV: i32 = -19;
const EINVAL: i32 = -22;
const ENOSPC: i32 = -28;

const MAX_DEVICES: usize = 4;
const CONFIG_BUF: usize = 1024;
const CTRL_BUF: usize = 64;
const RX_BUF: usize = 16 * 1024;
const TX_BUF: usize = 2048;
const MAX_FRAME: usize = 1518;

const EV_SETUP: u64 = 1;
const EV_RX: u64 = 2;
const EV_TX: u64 = 3;
const EV_NOTIF: u64 = 4;

const ST_CONFIGURE: u32 = 1;
const ST_SET_CONFIG: u32 = 2;
const ST_SET_INTERFACE: u32 = 3;
const ST_GET_PARAMS: u32 = 4;
const ST_SET_FORMAT: u32 = 5;
const ST_SET_INPUT_SIZE: u32 = 6;
const ST_GET_NET_ADDR: u32 = 7;
const ST_LANGID: u32 = 8;
const ST_MAC_STRING: u32 = 9;
const ST_PACKET_FILTER: u32 = 10;
const ST_RUNNING: u32 = 11;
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
    // Descriptor facts, packed: comm | data<<8 | alt<<16 | cfg<<24.
    ifaces: AtomicU32,
    // bulk_in | bulk_out<<8 | notif<<16 | caps<<24.
    endpoints: AtomicU32,
    mac_string_index: AtomicU32,
    max_segment: AtomicU32,
    langid: AtomicU32,
    mac: [AtomicU32; 2],
    have_mac: AtomicBool,
    params_ok: AtomicBool,
    ntb_in_max: AtomicU32,
    ifindex: AtomicU32,
    ctrl_buf: AtomicUsize,
    rx_buf: AtomicUsize,
    tx_buf: AtomicUsize,
    setup_urb: AtomicU64,
    rx_urb: AtomicU64,
    tx_urb: AtomicU64,
    notif_urb: AtomicU64,
    tx_sequence: AtomicU32,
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
            mac_string_index: AtomicU32::new(0),
            max_segment: AtomicU32::new(0),
            langid: AtomicU32::new(0x0409),
            mac: [AtomicU32::new(0), AtomicU32::new(0)],
            have_mac: AtomicBool::new(false),
            params_ok: AtomicBool::new(false),
            ntb_in_max: AtomicU32::new(0),
            ifindex: AtomicU32::new(0),
            ctrl_buf: AtomicUsize::new(0),
            rx_buf: AtomicUsize::new(0),
            tx_buf: AtomicUsize::new(0),
            setup_urb: AtomicU64::new(0),
            rx_urb: AtomicU64::new(0),
            tx_urb: AtomicU64::new(0),
            notif_urb: AtomicU64::new(0),
            tx_sequence: AtomicU32::new(0),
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
    fn data_alt(&self) -> u16 {
        ((self.ifaces.load(Ordering::Relaxed) >> 16) & 0xff) as u16
    }
    fn data_iface(&self) -> u16 {
        ((self.ifaces.load(Ordering::Relaxed) >> 8) & 0xff) as u16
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
    fn capabilities(&self) -> u8 {
        (self.endpoints.load(Ordering::Relaxed) >> 24) as u8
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
            // SAFETY: allocated by narf_kmalloc(size, 8) in probe and
            // freed exactly once (swap-to-zero owns it).
            unsafe { narf_kfree(ptr as *mut u8, size, 8) };
        }
    }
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
        u32::from(f.bulk_in)
            | (u32::from(f.bulk_out) << 8)
            | (u32::from(f.notif_in) << 16)
            | (u32::from(f.capabilities) << 24),
        Ordering::Relaxed,
    );
    dev.mac_string_index
        .store(u32::from(f.mac_string_index), Ordering::Relaxed);
    dev.max_segment.store(
        if f.max_segment_size == 0 {
            MAX_FRAME as u32
        } else {
            u32::from(f.max_segment_size).min(MAX_FRAME as u32)
        },
        Ordering::Relaxed,
    );
    dev.have_mac.store(false, Ordering::Relaxed);
    dev.params_ok.store(false, Ordering::Relaxed);
    dev.ifindex.store(0, Ordering::Relaxed);
    dev.setup_urb.store(0, Ordering::Relaxed);
    dev.rx_urb.store(0, Ordering::Relaxed);
    dev.tx_urb.store(0, Ordering::Relaxed);
    dev.notif_urb.store(0, Ordering::Relaxed);
    dev.tx_sequence.store(0, Ordering::Relaxed);
    let _ = f;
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

/// Next bring-up stage after `stage`, skipping steps this device
/// does not offer. `ST_RUNNING` means publish + start drains.
fn next_stage(dev: &Device, stage: u32) -> u32 {
    let caps = dev.capabilities();
    match stage {
        ST_CONFIGURE => ST_SET_CONFIG,
        ST_SET_CONFIG => {
            if dev.data_alt() > 0 {
                ST_SET_INTERFACE
            } else {
                ST_GET_PARAMS
            }
        }
        ST_SET_INTERFACE => ST_GET_PARAMS,
        ST_GET_PARAMS => {
            if dev.params_ok.load(Ordering::Acquire) {
                ST_SET_FORMAT
            } else if caps & 0x02 != 0 {
                ST_GET_NET_ADDR
            } else if dev.mac_string_index.load(Ordering::Relaxed) != 0 {
                ST_LANGID
            } else {
                ST_FAILED // no station-address source: never invent one
            }
        }
        ST_SET_FORMAT => ST_SET_INPUT_SIZE,
        ST_SET_INPUT_SIZE => {
            if caps & 0x02 != 0 {
                ST_GET_NET_ADDR
            } else if dev.mac_string_index.load(Ordering::Relaxed) != 0 {
                ST_LANGID
            } else {
                ST_FAILED
            }
        }
        ST_GET_NET_ADDR => {
            if dev.have_mac.load(Ordering::Acquire) {
                if caps & 0x01 != 0 {
                    ST_PACKET_FILTER
                } else {
                    ST_RUNNING
                }
            } else if dev.mac_string_index.load(Ordering::Relaxed) != 0 {
                ST_LANGID
            } else {
                ST_FAILED
            }
        }
        ST_LANGID => ST_MAC_STRING,
        ST_MAC_STRING => {
            if !dev.have_mac.load(Ordering::Acquire) {
                ST_FAILED
            } else if caps & 0x01 != 0 {
                ST_PACKET_FILTER
            } else {
                ST_RUNNING
            }
        }
        _ => ST_RUNNING,
    }
}

/// Stages whose failure is advisory (device keeps its defaults),
/// mirroring the built-in negotiation's tolerance.
fn advisory(stage: u32) -> bool {
    matches!(
        stage,
        ST_SET_INTERFACE
            | ST_GET_PARAMS
            | ST_SET_FORMAT
            | ST_SET_INPUT_SIZE
            | ST_GET_NET_ADDR
            | ST_LANGID
            | ST_PACKET_FILTER
    )
}

fn submit_setup(dev: &Device, slot: usize, stage: u32) -> i32 {
    let token = dev.token.load(Ordering::Acquire);
    let mut urb = 0u64;
    if stage == ST_CONFIGURE {
        let mut endpoints = [dev.bulk_in(), dev.bulk_out(), dev.notif_in()];
        let count = if dev.notif_in() != 0 { 3 } else { 2 };
        // SAFETY: `endpoints[..count]` readable; `urb` writable;
        // `on_event` mapped until unload retires the context.
        let rc = unsafe {
            narf_usb_configure(
                token,
                endpoints.as_mut_ptr(),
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
    let mut data_ptr: *const u8 = core::ptr::null();
    let mut data_len = 0usize;
    let (request_type, request, value, index, length): (u8, u8, u16, u16, u16) = match stage {
        ST_SET_CONFIG => (0x00, 0x09, dev.config_value(), 0, 0),
        ST_SET_INTERFACE => (0x01, 0x0B, dev.data_alt(), dev.data_iface(), 0),
        ST_GET_PARAMS => (
            0xA1,
            codec::REQ_GET_NTB_PARAMETERS,
            0,
            comm,
            codec::NtbParameters::WIRE_LEN as u16,
        ),
        // NTB-16 is format index 0; explicitly select it so a device
        // left in NTB-32 by a previous driver returns to the format
        // this datapath speaks.
        ST_SET_FORMAT => (0x21, codec::REQ_SET_NTB_FORMAT, 0, comm, 0),
        ST_SET_INPUT_SIZE => {
            let size = dev.ntb_in_max.load(Ordering::Relaxed).clamp(1, 4096);
            let ctrl = dev.ctrl_buf.load(Ordering::Acquire) as *mut u8;
            if ctrl.is_null() {
                return EINVAL;
            }
            // SAFETY: ctrl buffer is CTRL_BUF bytes, owned by slot.
            unsafe { core::ptr::copy_nonoverlapping(size.to_le_bytes().as_ptr(), ctrl, 4) };
            data_ptr = ctrl;
            data_len = 4;
            (0x21, codec::REQ_SET_NTB_INPUT_SIZE, 0, comm, 4)
        }
        ST_GET_NET_ADDR => (0xA1, codec::REQ_GET_NET_ADDRESS, 0, comm, 6),
        ST_LANGID => (0x80, 0x06, 0x0300, 0, 4),
        ST_MAC_STRING => (
            0x80,
            0x06,
            0x0300 | (dev.mac_string_index.load(Ordering::Relaxed) as u16),
            dev.langid.load(Ordering::Relaxed) as u16,
            64,
        ),
        ST_PACKET_FILTER => (
            0x21,
            codec::REQ_SET_PACKET_FILTER,
            codec::PACKET_FILTER_NORMAL,
            comm,
            0,
        ),
        _ => return EINVAL,
    };
    let [v0, v1] = value.to_le_bytes();
    let [i0, i1] = index.to_le_bytes();
    let [l0, l1] = length.to_le_bytes();
    let setup = [request_type, request, v0, v1, i0, i1, l0, l1];
    // SAFETY: `setup` 8 readable bytes; `data_ptr`/`data_len` name
    // the ctrl buffer or are null/0; `urb` writable.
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
    log(b"cdc_ncm: bring-up failed\n");
}

fn on_setup(dev: &Device, slot: usize) {
    let token = dev.token.load(Ordering::Acquire);
    let stage = dev.stage.load(Ordering::Acquire);
    if !(ST_CONFIGURE..ST_RUNNING).contains(&stage) {
        return;
    }
    let ctrl = dev.ctrl_buf.load(Ordering::Acquire) as *mut u8;
    let mut n = 0usize;
    // SAFETY: ctrl writable for CTRL_BUF bytes (or null-checked by
    // the export's argument validation); `n` writable.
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
    if status != 0 && !advisory(stage) {
        fail(dev);
        return;
    }
    if status == 0 && !ctrl.is_null() {
        // SAFETY: poll initialised the first `n <= CTRL_BUF` bytes.
        let data = unsafe { core::slice::from_raw_parts(ctrl, n.min(CTRL_BUF)) };
        match stage {
            ST_GET_PARAMS => {
                if let Some(p) = codec::NtbParameters::decode(data) {
                    if !p.supports_ntb16() {
                        fail(dev);
                        return;
                    }
                    dev.ntb_in_max.store(p.ntb_in_max_size, Ordering::Relaxed);
                    dev.params_ok.store(true, Ordering::Release);
                }
            }
            ST_GET_NET_ADDR => {
                if data.len() >= 6 {
                    let mac = [data[0], data[1], data[2], data[3], data[4], data[5]];
                    if codec::is_valid_station_address(&mac) {
                        dev.set_mac(mac);
                    }
                }
            }
            ST_LANGID => {
                if data.len() >= 4 {
                    dev.langid.store(
                        u32::from(u16::from_le_bytes([data[2], data[3]])),
                        Ordering::Relaxed,
                    );
                }
            }
            ST_MAC_STRING => {
                if let Some(mac) = codec::parse_mac_string_descriptor(data) {
                    dev.set_mac(mac);
                }
            }
            _ => {}
        }
    }
    let next = next_stage(dev, stage);
    if next == ST_FAILED {
        fail(dev);
        return;
    }
    if next == ST_RUNNING {
        publish(dev, slot);
        return;
    }
    if submit_setup(dev, slot, next) != 0 {
        if advisory(next) {
            // Advisory step could not even submit: skip it.
            let after = next_stage(dev, next);
            if after == ST_RUNNING {
                publish(dev, slot);
            } else if after == ST_FAILED || submit_setup(dev, slot, after) != 0 {
                fail(dev);
            }
        } else {
            fail(dev);
        }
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
    // SAFETY: `mac` six readable bytes; `ifindex` writable;
    // `net_tx` mapped until unload.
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
    log(b"cdc_ncm: module driver bound\n");
    submit_rx(dev, slot);
    if dev.notif_in() != 0 {
        submit_notif(dev, slot);
    }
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
        // Collect datagram spans first, then deliver with the slot
        // lock dropped: RX delivery can synchronously trigger TX
        // (ARP replies), and `net_tx` takes the same lock.
        let mut spans = [(0usize, 0usize); 16];
        let mut count = 0usize;
        // SAFETY: poll initialised the first `n <= RX_BUF` bytes.
        let ntb = unsafe { core::slice::from_raw_parts(rx, n.min(RX_BUF)) };
        let base = ntb.as_ptr() as usize;
        let (_delivered, dropped) = codec::for_each_datagram16(ntb, &mut |frame| {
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
            // SAFETY: span lies inside the rx buffer (codec-checked);
            // buffer stays allocated until unload, and unload bumps
            // the generation before freeing — recheck per frame.
            if dev.generation.load(Ordering::Acquire) != generation {
                break;
            }
            unsafe {
                narf_usb_netif_rx(token, ifindex, rx.add(off), len);
            }
        }
        dev.lock();
        if dev.generation.load(Ordering::Acquire) != generation
            || dev.stage.load(Ordering::Acquire) != ST_RUNNING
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
        // Link-state notifications are drained and counted; the USB
        // netif export has no carrier setter yet (remainder).
        let _ = codec::decode_notification(&packet[..n.min(packet.len())]);
    }
    if dev.stage.load(Ordering::Acquire) == ST_RUNNING {
        submit_notif(dev, slot);
    }
}

fn on_tx_done(dev: &Device, _slot: usize) {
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

/// Stack TX hook: one Ethernet frame, borrowed for the call.
/// Returns 0 when the NTB was submitted, negative errno on drop
/// (oversize, TX already in flight, not running).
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
        if dev.stage.load(Ordering::Acquire) != ST_RUNNING
            || dev.tx_urb.load(Ordering::Acquire) != 0
            || len > dev.max_segment.load(Ordering::Relaxed) as usize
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
        let sequence = dev.tx_sequence.fetch_add(1, Ordering::Relaxed) as u16;
        let Some(ntb_len) = codec::build_ntb16_single(sequence, frame, out) else {
            return EINVAL;
        };
        let mut urb = 0u64;
        // SAFETY: kernel copies `ntb_len` bytes before return;
        // `urb` writable; `on_event` mapped until unload.
        let rc = unsafe {
            narf_usb_submit(
                token,
                dev.bulk_out(),
                tx,
                ntb_len,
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
        return ENODEV; // stale generation: never act for a successor
    }
    dev.lock();
    // Revalidate under the lock: unload bumps generation first.
    if dev.generation.load(Ordering::Acquire) == generation {
        match cookie_value & 0xff {
            EV_SETUP => on_setup(dev, slot),
            EV_RX => on_rx(dev, slot),
            EV_TX => on_tx_done(dev, slot),
            EV_NOTIF => on_notif(dev, slot),
            _ => {}
        }
    }
    dev.unlock();
    0
}

pub fn register() {
    // SAFETY: NAME is 'static; probe_c stays mapped until unload
    // removes the match.
    let rc = unsafe {
        narf_register_usb_driver(
            NAME.as_ptr(),
            NAME.len(),
            MATCH_INT_CLASS | MATCH_INT_SUBCLASS | DRIVER_DISABLE_HUB_INITIATED_LPM,
            0,
            0,
            codec::USB_CLASS_CDC_COMM,
            codec::CDC_SUBCLASS_NCM,
            0,
            probe_c as usize,
        )
    };
    if rc != 0 {
        log(b"cdc_ncm: match registration failed\n");
    }
}

/// Unload: bump every generation first (in-flight completions and
/// TX hooks become stale), cancel posted URBs, free buffers. The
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

// Keep the descriptor-facts type named in docs reachable.
#[allow(dead_code)]
fn _facts(_: NcmFunction) {}
