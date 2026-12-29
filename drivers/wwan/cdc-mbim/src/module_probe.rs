// SPDX-License-Identifier: GPL-2.0-or-later
// SPDX-FileCopyrightText: NARF contributors
// Linux kernel credits: see LICENSES.md.

//! Loadable CDC-MBIM modem driver over the USB datapath C-ABI.
//!
//! The `.ko` half of this crate, shaped like `narf-drivers-usb-cp210x`'s:
//! fixed table of atomics, no allocator of its own (buffers are
//! `narf_kmalloc`'d at probe, never at registration), every transfer
//! through the `narf_usb_*` KSYMTAB exports, every step in a
//! completion callback in task context in the module's domain.
//!
//! Per device, mirroring the built-in `usb_mbim::bring_up` order:
//! configure endpoints → SET_CONFIGURATION → SET_INTERFACE (data
//! alt) → GET_NTB_PARAMETERS (advisory) → MBIM_OPEN →
//! CID_DEVICE_CAPS (advisory) → CID_CONNECT activate session 0
//! (default provisioned context, no APN — the module has no
//! userspace control port to take one from yet) →
//! CID_IP_CONFIGURATION_INFO → publish the netif
//! (`narf_usb_netif_register_with_context`), stamp the MBIM-reported
//! IPv4/gateway/MTU (`narf_usb_netif_set_ipv4`), keep one bulk-IN
//! NTB posted and one interrupt-IN notification posted.
//!
//! Datapath is the built-in bearer's: TX strips the Ethernet header
//! (IPv4/IPv6 ethertypes only, MBIM cannot do ARP), wraps the raw IP
//! packet in a session-signed NTB-16; RX demultiplexes IPS datagrams
//! and synthesizes the Ethernet header (dst = iface MAC, src = zero,
//! ethertype from the IP version nibble).
//!
//! Lifecycle identity: each claim stamps a monotonic generation;
//! completion cookies carry (slot, generation, event) and stale
//! generations are dropped, so a completion from a previous binding
//! of the same slot can never act on the new one. Unload stops
//! reposting, deactivates the session and closes MBIM (best-effort,
//! no completion), and frees the probe buffers; the kernel sweep
//! then retires the context and withdraws the netif.

use core::sync::atomic::{AtomicBool, AtomicU32, AtomicU64, AtomicUsize, Ordering};

use crate::codec;

const NAME: &[u8] = b"cdc_mbim-module";
const MATCH_INT_CLASS: u16 = 1 << 1;
const MATCH_INT_SUBCLASS: u16 = 1 << 2;
/// The flag of `narf_register_usb_driver` for a driver whose device alone may
/// move its link into U1 or U2 (`disable_hub_initiated_lpm`).
const DRIVER_DISABLE_HUB_INITIATED_LPM: u16 = 1 << 6;
const SESSION: u32 = 0;
const MAX_CONTROL_TRANSFER: u32 = 4096;
const MAX_DEVICES: usize = 4;
const CONFIG_BUF: usize = 1024;
const CTRL_BUF: usize = 4096;
const RX_BUF: usize = 16 * 1024;
const TX_BUF: usize = 2048;
const MAC: [u8; 6] = [0x02, 0x57, 0x57, 0x41, 0x4E, 0x00];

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
const ST_NTB_PARAMS: u32 = 4;
const ST_OPEN_SEND: u32 = 5;
const ST_OPEN_RECV: u32 = 6;
const ST_CAPS_SEND: u32 = 7;
const ST_CAPS_RECV: u32 = 8;
const ST_CONNECT_SEND: u32 = 9;
const ST_CONNECT_RECV: u32 = 10;
const ST_IPCFG_SEND: u32 = 11;
const ST_IPCFG_RECV: u32 = 12;
const ST_RUNNING: u32 = 13;
const ST_STOPPED: u32 = 14;
const ST_FAILED: u32 = 0xff;
/// CID_CONNECT ACTIVATING polls before giving up (built-in: 16).
const CONNECT_POLLS: u32 = 16;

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
    fn narf_usb_netif_set_ipv4(
        dev: u64,
        ifindex: u32,
        address: *const u8,
        gateway: *const u8,
        mtu: u32,
    ) -> i32;
}

struct Device {
    token: AtomicU64,
    generation: AtomicU64,
    busy: AtomicBool,
    stage: AtomicU32,
    tid: AtomicU32,
    connect_polls: AtomicU32,
    config_value: AtomicU32,
    comm_iface: AtomicU32,
    data_iface: AtomicU32,
    data_alt: AtomicU32,
    notify_ep: AtomicU32,
    bulk_in: AtomicU32,
    bulk_out: AtomicU32,
    ifindex: AtomicU32,
    sequence: AtomicU32,
    setup_urb: AtomicU64,
    rx_urb: AtomicU64,
    tx_urb: AtomicU64,
    notify_urb: AtomicU64,
    ctrl_buf: AtomicUsize,
    rx_buf: AtomicUsize,
    tx_buf: AtomicUsize,
    /// Where a received datagram gets its Ethernet header.
    frame_buf: AtomicUsize,
    opened: AtomicBool,
    connected: AtomicBool,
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
            tid: AtomicU32::new(0),
            connect_polls: AtomicU32::new(0),
            config_value: AtomicU32::new(0),
            comm_iface: AtomicU32::new(0),
            data_iface: AtomicU32::new(0),
            data_alt: AtomicU32::new(0),
            notify_ep: AtomicU32::new(0),
            bulk_in: AtomicU32::new(0),
            bulk_out: AtomicU32::new(0),
            ifindex: AtomicU32::new(0),
            sequence: AtomicU32::new(0),
            setup_urb: AtomicU64::new(0),
            rx_urb: AtomicU64::new(0),
            tx_urb: AtomicU64::new(0),
            notify_urb: AtomicU64::new(0),
            ctrl_buf: AtomicUsize::new(0),
            rx_buf: AtomicUsize::new(0),
            tx_buf: AtomicUsize::new(0),
            frame_buf: AtomicUsize::new(0),
            opened: AtomicBool::new(false),
            connected: AtomicBool::new(false),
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
    if p != 0 {
        // SAFETY: p came from alloc_buf(size) and is freed once (swap).
        unsafe { narf_kfree(p as *mut u8, size, 8) };
    }
}
fn buf_slice<'a>(ptr: &AtomicUsize, len: usize) -> Option<&'a mut [u8]> {
    let p = ptr.load(Ordering::Acquire);
    if p == 0 {
        return None;
    }
    // SAFETY: probe-allocated buffer of at least `len` bytes, owned by
    // this device and only touched under its lock (or in probe/exit).
    Some(unsafe { core::slice::from_raw_parts_mut(p as *mut u8, len) })
}

extern "C" fn probe_c(dev_token: u64, _reserved: u64) -> i32 {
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
    dev.rx_buf.store(alloc_buf(RX_BUF), Ordering::Release);
    dev.tx_buf.store(alloc_buf(TX_BUF), Ordering::Release);
    dev.frame_buf.store(alloc_buf(TX_BUF), Ordering::Release);
    if dev.ctrl_buf.load(Ordering::Acquire) == 0
        || dev.rx_buf.load(Ordering::Acquire) == 0
        || dev.tx_buf.load(Ordering::Acquire) == 0
        || dev.frame_buf.load(Ordering::Acquire) == 0
    {
        free_buf(&dev.ctrl_buf, CTRL_BUF);
        free_buf(&dev.rx_buf, RX_BUF);
        free_buf(&dev.tx_buf, TX_BUF);
        free_buf(&dev.frame_buf, TX_BUF);
        dev.token.store(0, Ordering::Release);
        return ENOMEM;
    }
    dev.generation.store(
        NEXT_GENERATION.fetch_add(1, Ordering::AcqRel),
        Ordering::Release,
    );
    dev.tid.store(0, Ordering::Relaxed);
    dev.connect_polls.store(0, Ordering::Relaxed);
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
    dev.ifindex.store(0, Ordering::Relaxed);
    dev.sequence.store(0, Ordering::Relaxed);
    dev.opened.store(false, Ordering::Relaxed);
    dev.connected.store(false, Ordering::Relaxed);
    dev.lock();
    let rc = submit_setup(dev, slot, ST_CONFIGURE);
    dev.unlock();
    if rc != 0 {
        dev.stage.store(0, Ordering::Release);
        free_buf(&dev.ctrl_buf, CTRL_BUF);
        free_buf(&dev.rx_buf, RX_BUF);
        free_buf(&dev.tx_buf, TX_BUF);
        free_buf(&dev.frame_buf, TX_BUF);
        dev.token.store(0, Ordering::Release);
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

/// Submit one control transfer. `data` is the OUT data stage (empty
/// for IN/no-data); `in_len` is wLength for IN requests.
fn control(
    dev: &Device,
    slot: usize,
    request_type: u8,
    request: u8,
    value: u16,
    index: u16,
    data: &[u8],
    in_len: u16,
) -> Result<u64, i32> {
    let token = dev.token.load(Ordering::Acquire);
    let length = if data.is_empty() {
        in_len
    } else {
        data.len() as u16
    };
    let setup = setup_packet(request_type, request, value, index, length);
    let data_ptr = if data.is_empty() {
        core::ptr::null()
    } else {
        data.as_ptr()
    };
    let mut urb = 0u64;
    // SAFETY: setup/data copied before return; urb writable; on_event
    // stays mapped until unload retires this context.
    let rc = unsafe {
        narf_usb_control(
            token,
            setup.as_ptr(),
            data_ptr,
            data.len(),
            on_event as usize,
            cookie(dev, slot, EV_SETUP),
            &mut urb,
        )
    };
    submitted(rc, urb)
}

fn next_tid(dev: &Device) -> u32 {
    dev.tid.fetch_add(1, Ordering::AcqRel) + 1
}

/// Build the control message for a send stage into ctrl_buf and
/// submit SEND_ENCAPSULATED_COMMAND.
fn submit_mbim_send(dev: &Device, slot: usize, stage: u32) -> Result<u64, i32> {
    let tid = next_tid(dev);
    let len = {
        let Some(buf) = buf_slice(&dev.ctrl_buf, CTRL_BUF) else {
            return Err(ENOMEM);
        };
        let built = match stage {
            ST_OPEN_SEND => codec::build_open(buf, tid, MAX_CONTROL_TRANSFER),
            ST_CAPS_SEND => {
                codec::build_command(buf, tid, codec::CID_DEVICE_CAPS, codec::COMMAND_QUERY, &[])
            }
            ST_CONNECT_SEND => {
                let info = if dev.connect_polls.load(Ordering::Acquire) == 0 {
                    codec::connect_set_info(SESSION)
                } else {
                    // Query form is 36 bytes; pad into the 60-byte shape
                    // is wrong on the wire, so build it separately below.
                    [0u8; 60]
                };
                if dev.connect_polls.load(Ordering::Acquire) == 0 {
                    codec::build_command(buf, tid, codec::CID_CONNECT, codec::COMMAND_SET, &info)
                } else {
                    let q = codec::connect_query_info(SESSION);
                    codec::build_command(buf, tid, codec::CID_CONNECT, codec::COMMAND_QUERY, &q)
                }
            }
            ST_IPCFG_SEND => codec::build_command(
                buf,
                tid,
                codec::CID_IP_CONFIGURATION_INFO,
                codec::COMMAND_QUERY,
                &SESSION.to_le_bytes(),
            ),
            _ => None,
        };
        built.ok_or(EINVAL)?
    };
    let data_ptr = dev.ctrl_buf.load(Ordering::Acquire) as *const u8;
    // SAFETY: ctrl_buf[..len] was just built; control copies it.
    let data = unsafe { core::slice::from_raw_parts(data_ptr, len) };
    control(
        dev,
        slot,
        0x21,
        codec::REQ_SEND_ENCAPSULATED_COMMAND,
        0,
        dev.comm_iface.load(Ordering::Relaxed) as u16,
        data,
        0,
    )
}

fn submit_setup(dev: &Device, slot: usize, stage: u32) -> i32 {
    let token = dev.token.load(Ordering::Acquire);
    let result = match stage {
        ST_CONFIGURE => {
            let endpoints = [
                dev.notify_ep.load(Ordering::Relaxed) as u8,
                dev.bulk_in.load(Ordering::Relaxed) as u8,
                dev.bulk_out.load(Ordering::Relaxed) as u8,
            ];
            let mut urb = 0u64;
            // SAFETY: endpoints readable; urb writable; callback mapped.
            let rc = unsafe {
                narf_usb_configure(
                    token,
                    endpoints.as_ptr(),
                    endpoints.len(),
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
            &[],
            0,
        ),
        ST_SET_INTERFACE => control(
            dev,
            slot,
            0x01,
            0x0B,
            dev.data_alt.load(Ordering::Relaxed) as u16,
            dev.data_iface.load(Ordering::Relaxed) as u16,
            &[],
            0,
        ),
        ST_NTB_PARAMS => control(
            dev,
            slot,
            0xA1,
            codec::REQ_GET_NTB_PARAMETERS,
            0,
            dev.comm_iface.load(Ordering::Relaxed) as u16,
            &[],
            28,
        ),
        ST_OPEN_SEND | ST_CAPS_SEND | ST_CONNECT_SEND | ST_IPCFG_SEND => {
            submit_mbim_send(dev, slot, stage)
        }
        ST_OPEN_RECV | ST_CAPS_RECV | ST_CONNECT_RECV | ST_IPCFG_RECV => control(
            dev,
            slot,
            0xA1,
            codec::REQ_GET_ENCAPSULATED_RESPONSE,
            0,
            dev.comm_iface.load(Ordering::Relaxed) as u16,
            &[],
            CTRL_BUF as u16,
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
    log_num(b"cdc_mbim: bring-up step ", u64::from(stage), b" failed\n");
}

fn advance(dev: &Device, slot: usize, next: u32) {
    // SET_INTERFACE is a no-op request when the data alt is 0 (the
    // built-in skips it too); skip straight to NTB parameters.
    let next = if next == ST_SET_INTERFACE && dev.data_alt.load(Ordering::Acquire) == 0 {
        ST_NTB_PARAMS
    } else {
        next
    };
    if submit_setup(dev, slot, next) != 0 {
        fail(dev, next);
    }
}

fn on_setup(dev: &Device, slot: usize) {
    let token = dev.token.load(Ordering::Acquire);
    let stage = dev.stage.load(Ordering::Acquire);
    if !(ST_CONFIGURE..ST_RUNNING).contains(&stage) {
        return;
    }
    let recv_stage = matches!(
        stage,
        ST_NTB_PARAMS | ST_OPEN_RECV | ST_CAPS_RECV | ST_CONNECT_RECV | ST_IPCFG_RECV
    );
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
    // Advisory stages never fail bring-up (built-in parity).
    if status != 0 {
        match stage {
            ST_NTB_PARAMS => return advance(dev, slot, ST_OPEN_SEND),
            ST_CAPS_SEND | ST_CAPS_RECV => return advance(dev, slot, ST_CONNECT_SEND),
            ST_IPCFG_SEND | ST_IPCFG_RECV => return publish(dev, slot, None),
            _ => return fail(dev, stage),
        }
    }
    match stage {
        ST_CONFIGURE => advance(dev, slot, ST_SET_CONFIG),
        ST_SET_CONFIG => advance(dev, slot, ST_SET_INTERFACE),
        ST_SET_INTERFACE => advance(dev, slot, ST_NTB_PARAMS),
        ST_NTB_PARAMS => advance(dev, slot, ST_OPEN_SEND),
        ST_OPEN_SEND => advance(dev, slot, ST_OPEN_RECV),
        ST_CAPS_SEND => advance(dev, slot, ST_CAPS_RECV),
        ST_CONNECT_SEND => advance(dev, slot, ST_CONNECT_RECV),
        ST_IPCFG_SEND => advance(dev, slot, ST_IPCFG_RECV),
        ST_OPEN_RECV | ST_CAPS_RECV | ST_CONNECT_RECV | ST_IPCFG_RECV => {
            on_mbim_response(dev, slot, stage, n.min(CTRL_BUF))
        }
        _ => {}
    }
}

fn on_mbim_response(dev: &Device, slot: usize, stage: u32, n: usize) {
    let Some(buf) = buf_slice(&dev.ctrl_buf, CTRL_BUF) else {
        fail(dev, stage);
        return;
    };
    let msg = &buf[..n];
    let Some(resp) = codec::parse_response(msg) else {
        // An indication can race a command answer; re-read once by
        // resubmitting the receive (bounded by the stage machine:
        // indications are finite and the notify drain is not armed
        // until running).
        if stage == ST_CAPS_RECV {
            return advance(dev, slot, ST_CONNECT_SEND);
        }
        return advance(dev, slot, stage);
    };
    if resp.msg_type == codec::MSG_INDICATE {
        return advance(dev, slot, stage);
    }
    match stage {
        ST_OPEN_RECV => {
            if resp.msg_type != codec::MSG_OPEN_DONE || resp.status != Some(0) {
                return fail(dev, stage);
            }
            dev.opened.store(true, Ordering::Release);
            advance(dev, slot, ST_CAPS_SEND);
        }
        ST_CAPS_RECV => advance(dev, slot, ST_CONNECT_SEND),
        ST_CONNECT_RECV => {
            let info = msg.get(resp.info_offset..resp.msg_len).unwrap_or(&[]);
            let state = codec::connect_activation_state(info);
            if resp.status != Some(0) {
                return fail(dev, stage);
            }
            match state {
                Some(codec::ACTIVATION_ACTIVATED) => {
                    dev.connected.store(true, Ordering::Release);
                    advance(dev, slot, ST_IPCFG_SEND);
                }
                Some(codec::ACTIVATION_ACTIVATING)
                    if dev.connect_polls.load(Ordering::Acquire) < CONNECT_POLLS =>
                {
                    dev.connect_polls.fetch_add(1, Ordering::AcqRel);
                    advance(dev, slot, ST_CONNECT_SEND);
                }
                _ => fail(dev, stage),
            }
        }
        ST_IPCFG_RECV => {
            let info = msg.get(resp.info_offset..resp.msg_len).unwrap_or(&[]);
            let cfg = if resp.status == Some(0) && codec::total_fragments(msg) == 1 {
                codec::parse_ipv4_config(info)
            } else {
                None
            };
            publish(dev, slot, cfg);
        }
        _ => {}
    }
}

fn publish(dev: &Device, slot: usize, cfg: Option<codec::Ipv4Config>) {
    let token = dev.token.load(Ordering::Acquire);
    let mut mac = MAC;
    mac[5] = slot as u8;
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
    if let (0, Some(cfg)) = (rc, cfg) {
        let gateway = cfg.gateway.unwrap_or([0, 0, 0, 0]);
        // SAFETY: address/gateway readable 4-byte arrays.
        unsafe {
            narf_usb_netif_set_ipv4(
                token,
                ifindex,
                cfg.address.as_ptr(),
                gateway.as_ptr(),
                cfg.mtu.unwrap_or(0),
            );
        }
    }
    dev.lock();
    if dev.generation.load(Ordering::Acquire) != generation {
        return;
    }
    if rc != 0 {
        fail(dev, ST_RUNNING);
        log(b"cdc_mbim: netif registration failed\n");
        return;
    }
    dev.ifindex.store(ifindex, Ordering::Release);
    dev.stage.store(ST_RUNNING, Ordering::Release);
    log_num(
        b"cdc_mbim: module driver bound ifindex ",
        u64::from(ifindex),
        b"\n",
    );
    submit_rx(dev, slot);
    submit_notify(dev, slot);
}

fn submit_rx(dev: &Device, slot: usize) {
    let mut urb = 0u64;
    // SAFETY: IN transfer; urb writable; callback mapped until unload.
    let rc = unsafe {
        narf_usb_submit(
            dev.token.load(Ordering::Acquire),
            dev.bulk_in.load(Ordering::Relaxed) as u8,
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
    if status == 0 && n > 0 {
        let ntb_len = n.min(RX_BUF);
        let mut datagrams = [(0u8, 0usize, 0usize); 8];
        let count = codec::ntb_datagrams(&buf[..ntb_len], &mut datagrams);
        if count == 0 {
            dev.drops.fetch_add(1, Ordering::Relaxed);
        }
        // Deliver with the slot lock dropped: the stack may answer a
        // datagram at once, and `tx_c` takes the same lock. The RX and
        // frame buffers stay ours meanwhile: no request has the first,
        // only this function uses the second, and only its end posts the
        // next request.
        let generation = dev.generation.load(Ordering::Acquire);
        dev.unlock();
        for &(session, off, len) in datagrams.iter().take(count) {
            if u32::from(session) != SESSION || len == 0 || len + 14 > TX_BUF {
                dev.drops.fetch_add(1, Ordering::Relaxed);
                continue;
            }
            let ethertype: [u8; 2] = match buf.get(off).map(|b| b & 0xF0) {
                Some(0x40) => [0x08, 0x00],
                Some(0x60) => [0x86, 0xDD],
                _ => {
                    dev.drops.fetch_add(1, Ordering::Relaxed);
                    continue;
                }
            };
            // Synthesize the Ethernet header.
            let Some(frame) = buf_slice(&dev.frame_buf, TX_BUF) else {
                continue;
            };
            let mut mac = MAC;
            mac[5] = slot as u8;
            frame[..6].copy_from_slice(&mac);
            frame[6..12].copy_from_slice(&[0u8; 6]);
            frame[12..14].copy_from_slice(&ethertype);
            // SAFETY: datagram range validated by ntb_datagrams.
            let src = unsafe { core::slice::from_raw_parts(buf.as_ptr().add(off), len) };
            frame[14..14 + len].copy_from_slice(src);
            // SAFETY: frame[..14+len] readable/writable for the call.
            let rc = unsafe {
                narf_usb_netif_rx(
                    token,
                    dev.ifindex.load(Ordering::Acquire),
                    frame.as_mut_ptr(),
                    14 + len,
                )
            };
            if rc == 0 {
                dev.rx_bytes.fetch_add(len as u64, Ordering::Relaxed);
            }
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
    // RESPONSE_AVAILABLE: drain one pending control message so the
    // function's queue cannot wedge; indications carry no state this
    // driver acts on beyond connect state, which the session already
    // established. The drain reuses the setup URB slot only when no
    // setup request is in flight (running stage).
    if status == 0 && n >= 2 && note[0] == 0xA1 && note[1] == codec::NOTIFY_RESPONSE_AVAILABLE {
        let _ = control(
            dev,
            slot,
            0xA1,
            codec::REQ_GET_ENCAPSULATED_RESPONSE,
            0,
            dev.comm_iface.load(Ordering::Relaxed) as u16,
            &[],
            CTRL_BUF as u16,
        )
        .map(|urb| dev.setup_urb.store(urb, Ordering::Release));
        // Its completion lands in EV_SETUP with stage==RUNNING and is
        // collected by on_event's running-stage drain below.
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

/// Netif TX: one Ethernet frame from the stack. One NTB in flight;
/// a frame arriving while TX is busy is dropped and counted (the
/// stack retransmits; queueing unbounded frames in a module is how
/// bufferbloat is born).
extern "C" fn tx_c(dev_token: u64, frame: *const u8, len: usize) -> i32 {
    let Some((slot, dev)) = DEVICES
        .iter()
        .enumerate()
        .find(|(_, d)| d.token.load(Ordering::Acquire) == dev_token)
    else {
        return ENODEV;
    };
    if frame.is_null() || len <= 14 || len - 14 + codec::NTB_OVERHEAD > TX_BUF {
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
    // SAFETY: stack promises len readable bytes for the call.
    let frame = unsafe { core::slice::from_raw_parts(frame, len) };
    let ethertype = u16::from_be_bytes([frame[12], frame[13]]);
    if ethertype != 0x0800 && ethertype != 0x86DD {
        dev.drops.fetch_add(1, Ordering::Relaxed);
        return 0; // ARP etc. cannot cross the bearer; drop quietly.
    }
    if dev.tx_urb.load(Ordering::Acquire) != 0 {
        dev.drops.fetch_add(1, Ordering::Relaxed);
        return EAGAIN;
    }
    let sequence = dev.sequence.fetch_add(1, Ordering::AcqRel) as u16;
    let Some(buf) = buf_slice(&dev.tx_buf, TX_BUF) else {
        return ENOMEM;
    };
    let Some(ntb_len) = codec::build_ntb(buf, sequence, SESSION as u8, &frame[14..]) else {
        return EINVAL;
    };
    let mut urb = 0u64;
    // SAFETY: buf[..ntb_len] copied before return; urb writable.
    let rc = unsafe {
        narf_usb_submit(
            dev.token.load(Ordering::Acquire),
            dev.bulk_out.load(Ordering::Relaxed) as u8,
            buf.as_ptr(),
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
        EV_SETUP => {
            if dev.stage.load(Ordering::Acquire) == ST_RUNNING {
                // Notification drain completion: collect and discard.
                let urb = dev.setup_urb.swap(0, Ordering::AcqRel);
                if urb != 0 {
                    let mut n = 0usize;
                    if let Some(buf) = buf_slice(&dev.ctrl_buf, CTRL_BUF) {
                        // SAFETY: buf writable; n writable.
                        unsafe {
                            narf_usb_poll(
                                dev.token.load(Ordering::Acquire),
                                urb,
                                buf.as_mut_ptr(),
                                CTRL_BUF,
                                &mut n,
                            );
                        }
                    }
                }
            } else {
                on_setup(dev, slot);
            }
        }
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
            codec::CDC_SUBCLASS_MBIM,
            0,
            probe_c as usize,
        )
    };
    if rc != 0 {
        log(b"cdc_mbim: match registration failed\n");
    }
}

/// Module unload: stop reposting, cancel posted requests, deactivate
/// + close (best-effort, submitted without completions — the kernel
/// sweep retires the context whether or not they finish), then free
/// the probe buffers. Generation is bumped so any completion already
/// queued is recognised as stale.
pub fn exit() {
    for (slot, dev) in DEVICES.iter().enumerate() {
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
            dev.rx_urb.swap(0, Ordering::AcqRel),
            dev.notify_urb.swap(0, Ordering::AcqRel),
            dev.tx_urb.swap(0, Ordering::AcqRel),
        ] {
            if urb != 0 {
                // SAFETY: this device's own request ids.
                unsafe { narf_usb_cancel(token, urb) };
            }
        }
        if dev.opened.load(Ordering::Acquire) {
            if dev.connected.load(Ordering::Acquire) {
                let tid = next_tid(dev);
                if let Some(buf) = buf_slice(&dev.ctrl_buf, CTRL_BUF) {
                    let info = codec::disconnect_set_info(SESSION);
                    if let Some(len) = codec::build_command(
                        buf,
                        tid,
                        codec::CID_CONNECT,
                        codec::COMMAND_SET,
                        &info,
                    ) {
                        let data_ptr = buf.as_ptr();
                        // SAFETY: buf[..len] built above; copied on submit.
                        let data = unsafe { core::slice::from_raw_parts(data_ptr, len) };
                        let _ = control_no_callback(dev, data);
                    }
                }
            }
            let tid = next_tid(dev);
            if let Some(buf) = buf_slice(&dev.ctrl_buf, CTRL_BUF) {
                if let Some(len) = codec::build_close(buf, tid) {
                    let data_ptr = buf.as_ptr();
                    // SAFETY: buf[..len] built above; copied on submit.
                    let data = unsafe { core::slice::from_raw_parts(data_ptr, len) };
                    let _ = control_no_callback(dev, data);
                }
            }
        }
        let _ = slot;
        dev.unlock();
        free_buf(&dev.ctrl_buf, CTRL_BUF);
        free_buf(&dev.rx_buf, RX_BUF);
        free_buf(&dev.tx_buf, TX_BUF);
        free_buf(&dev.frame_buf, TX_BUF);
        dev.token.store(0, Ordering::Release);
    }
}

/// SEND_ENCAPSULATED_COMMAND without a completion (unload path).
fn control_no_callback(dev: &Device, data: &[u8]) -> i32 {
    let setup = setup_packet(
        0x21,
        codec::REQ_SEND_ENCAPSULATED_COMMAND,
        0,
        dev.comm_iface.load(Ordering::Relaxed) as u16,
        data.len() as u16,
    );
    let mut urb = 0u64;
    // SAFETY: setup/data copied before return; urb writable; no callback.
    unsafe {
        narf_usb_control(
            dev.token.load(Ordering::Acquire),
            setup.as_ptr(),
            data.as_ptr(),
            data.len(),
            0,
            0,
            &mut urb,
        )
    }
}
