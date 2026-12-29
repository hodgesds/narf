// SPDX-License-Identifier: GPL-2.0-or-later
// SPDX-FileCopyrightText: NARF contributors
// Linux kernel credits: see LICENSES.md.

//! Loadable RTL8152-family ethernet driver over the USB
//! datapath C-ABI, shaped like the cdc-ecm module probe:
//! fixed table of atomics, buffers `narf_kmalloc`'d at probe
//! (never at registration), every transfer through the
//! `narf_usb_*` KSYMTAB exports.
//!
//! Bring-up is the built-in datapath subset on reset
//! defaults (see crate docs for the stated slice-1 scope):
//! configure endpoints → SET_CONFIGURATION → soft reset
//! (`PLA_CR` RST, self-clearing poll, 200 × 1 ms poller
//! ticks, proceed regardless — built-in parity) → chip
//! version (`PLA_TCR1`; generation from version, since a
//! module probe is not handed the PID) → station address
//! (`PLA_BACKUP`/`PLA_IDR` order by generation, never
//! invented) → multicast table open → RCR accept filters →
//! `PLA_RMS` → RX VLAN enable → CR receiver/transmitter
//! enable → publish netif, post bulk-IN and the interrupt
//! endpoint. If a report of that endpoint says that the link
//! changed (`intr_callback`), `PLA_PHYSTATUS` is read; link
//! state is tracked/logged, not published (no carrier setter
//! export for module netifs yet).
//!
//! Lifecycle identity: monotonic generation in every
//! completion/poller cookie; stale generations dropped.

use core::sync::atomic::{AtomicBool, AtomicU32, AtomicU64, AtomicUsize, Ordering};

use crate::codec::{self, RtlGen, RtlVersion};

const NAME: &[u8] = b"r8152-module";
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
const EV_TICK: u64 = 5;
const EV_LINK: u64 = 6;
const EV_INTR: u64 = 7;

const ST_CONFIGURE: u32 = 1;
const ST_SET_CONFIG: u32 = 2;
const ST_CR_RST: u32 = 3;
const ST_CR_POLL: u32 = 4;
const ST_CR_WAIT: u32 = 5;
const ST_TCR1: u32 = 6;
const ST_MAC0: u32 = 7;
const ST_MAC1: u32 = 8;
const ST_MAR0: u32 = 9;
const ST_MAR1: u32 = 10;
const ST_RCR_READ: u32 = 11;
const ST_RCR_WRITE: u32 = 12;
const ST_RMS: u32 = 13;
const ST_VLAN_READ: u32 = 14;
const ST_VLAN_WRITE: u32 = 15;
const ST_CR_READ: u32 = 16;
const ST_CR_WRITE: u32 = 17;
const ST_RUNNING: u32 = 18;
const ST_STOPPED: u32 = 19;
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
    intr_errors: AtomicU32,
    poll_tries: AtomicU32,
    config_value: AtomicU32,
    bulk_in: AtomicU32,
    bulk_out: AtomicU32,
    intr: AtomicU32,
    version: AtomicU32,
    fe: AtomicBool,
    mac: [AtomicU32; 2],
    ifindex: AtomicU32,
    link_byte: AtomicU32,
    scratch: AtomicU32,
    setup_urb: AtomicU64,
    link_urb: AtomicU64,
    intr_urb: AtomicU64,
    rx_urb: AtomicU64,
    tx_urb: AtomicU64,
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
            intr_errors: AtomicU32::new(0),
            poll_tries: AtomicU32::new(0),
            config_value: AtomicU32::new(0),
            bulk_in: AtomicU32::new(0),
            bulk_out: AtomicU32::new(0),
            intr: AtomicU32::new(0),
            version: AtomicU32::new(0),
            fe: AtomicBool::new(false),
            mac: [AtomicU32::new(0), AtomicU32::new(0)],
            ifindex: AtomicU32::new(0),
            link_byte: AtomicU32::new(0xFF),
            scratch: AtomicU32::new(0),
            setup_urb: AtomicU64::new(0),
            link_urb: AtomicU64::new(0),
            intr_urb: AtomicU64::new(0),
            rx_urb: AtomicU64::new(0),
            tx_urb: AtomicU64::new(0),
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
    fn rtl_version(&self) -> RtlVersion {
        // Stored as the raw TCR1 word; decode on use.
        codec::version_from_tcr1(self.version.load(Ordering::Acquire) as u16)
    }
    fn gen(&self) -> RtlGen {
        if self.fe.load(Ordering::Acquire) {
            RtlGen::Fe
        } else {
            RtlGen::GbE
        }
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
    free_buf(&dev.ctrl_buf, CTRL_BUF);
    free_buf(&dev.rx_buf, codec::RX_BUF_LEN);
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
    dev.ctrl_buf.store(alloc_buf(CTRL_BUF), Ordering::Release);
    dev.rx_buf
        .store(alloc_buf(codec::RX_BUF_LEN), Ordering::Release);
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
    dev.intr.store(u32::from(f.intr_ep), Ordering::Relaxed);
    dev.ifindex.store(0, Ordering::Relaxed);
    dev.link_byte.store(0xFF, Ordering::Relaxed);
    dev.intr_errors.store(0, Ordering::Relaxed);
    dev.poll_tries.store(0, Ordering::Relaxed);
    // 1 ms poller: reset poll pacing.
    // Under the lock: the poller may run on another CPU before the first
    // request is out, and a tick that finds stage 0 retires it.
    dev.lock();
    // SAFETY: on_event mapped until unload retires context.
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

fn control(
    dev: &Device,
    slot: usize,
    event: u64,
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
    // SAFETY: setup/data copied before return; urb writable.
    let rc = unsafe {
        narf_usb_control(
            dev.token.load(Ordering::Acquire),
            setup.as_ptr(),
            ptr,
            len,
            on_event as usize,
            cookie(dev, slot, event),
            &mut urb,
        )
    };
    if rc == 0 {
        Ok(urb)
    } else {
        Err(rc)
    }
}

/// OCP read of `len` bytes (4 or 8) at a 4-aligned PLA addr.
fn ocp_read(dev: &Device, slot: usize, addr: u16, len: u16) -> Result<u64, i32> {
    let (rt, req, value, index) = codec::ocp_read_setup(codec::MCU_TYPE_PLA, addr);
    control(dev, slot, EV_SETUP, rt, req, value, index, None, len)
}
fn ocp_write(dev: &Device, slot: usize, pack: (u8, u8, u16, u16, [u8; 4])) -> Result<u64, i32> {
    let (rt, req, value, index, data) = pack;
    control(dev, slot, EV_SETUP, rt, req, value, index, Some(&data), 0)
}

fn stage_in_len(stage: u32) -> u16 {
    match stage {
        ST_CR_POLL | ST_TCR1 | ST_RCR_READ | ST_VLAN_READ | ST_CR_READ => 4,
        ST_MAC0 | ST_MAC1 => 8,
        _ => 0,
    }
}

fn submit_setup(dev: &Device, slot: usize, stage: u32) -> i32 {
    let token = dev.token.load(Ordering::Acquire);
    let pla = codec::MCU_TYPE_PLA;
    let result = match stage {
        ST_CONFIGURE => {
            let endpoints = [
                dev.bulk_in.load(Ordering::Relaxed) as u8,
                dev.bulk_out.load(Ordering::Relaxed) as u8,
                dev.intr.load(Ordering::Relaxed) as u8,
            ];
            let mut urb = 0u64;
            // SAFETY: endpoints readable; urb writable.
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
            if rc == 0 {
                Ok(urb)
            } else {
                Err(rc)
            }
        }
        ST_SET_CONFIG => control(
            dev,
            slot,
            EV_SETUP,
            0x00,
            9,
            dev.config_value.load(Ordering::Relaxed) as u16,
            0,
            None,
            0,
        ),
        ST_CR_RST => ocp_write(
            dev,
            slot,
            codec::ocp_write_byte_pack(pla, codec::PLA_CR, codec::CR_RST),
        ),
        ST_CR_POLL | ST_CR_READ => ocp_read(dev, slot, codec::PLA_CR & !3, 4),
        ST_TCR1 => ocp_read(dev, slot, codec::PLA_TCR1 & !3, 4),
        ST_MAC0 => ocp_read(dev, slot, codec::station_address_order(dev.gen())[0], 8),
        ST_MAC1 => ocp_read(dev, slot, codec::station_address_order(dev.gen())[1], 8),
        ST_MAR0 => ocp_write(
            dev,
            slot,
            codec::ocp_write_dword_pack(pla, codec::PLA_MAR, 0xFFFF_FFFF),
        ),
        ST_MAR1 => ocp_write(
            dev,
            slot,
            codec::ocp_write_dword_pack(pla, codec::PLA_MAR + 4, 0xFFFF_FFFF),
        ),
        ST_RCR_READ => ocp_read(dev, slot, codec::PLA_RCR, 4),
        ST_RCR_WRITE => ocp_write(
            dev,
            slot,
            codec::ocp_write_dword_pack(
                pla,
                codec::PLA_RCR,
                codec::rcr_with_accept_filters(dev.scratch.load(Ordering::Relaxed)),
            ),
        ),
        ST_RMS => ocp_write(
            dev,
            slot,
            codec::ocp_write_word_pack(pla, codec::PLA_RMS, codec::rx_max_size(dev.gen())),
        ),
        ST_VLAN_READ => ocp_read(
            dev,
            slot,
            codec::rx_vlan_enable(dev.rtl_version()).0 & !3,
            4,
        ),
        ST_VLAN_WRITE => {
            let (addr, bits) = codec::rx_vlan_enable(dev.rtl_version());
            let cur = dev.scratch.load(Ordering::Relaxed) as u16;
            ocp_write(dev, slot, codec::ocp_write_word_pack(pla, addr, cur | bits))
        }
        ST_CR_WRITE => ocp_write(
            dev,
            slot,
            codec::ocp_write_byte_pack(
                pla,
                codec::PLA_CR,
                codec::cr_with_datapath_enabled(dev.scratch.load(Ordering::Relaxed) as u8),
            ),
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
    log_num(b"r8152: bring-up step ", u64::from(stage), b" failed\n");
}
fn advance(dev: &Device, slot: usize, next: u32) {
    if submit_setup(dev, slot, next) != 0 {
        fail(dev, next);
    }
}

fn ctrl_dword(dev: &Device) -> u32 {
    buf_slice(&dev.ctrl_buf, CTRL_BUF)
        .map(|b| u32::from_le_bytes([b[0], b[1], b[2], b[3]]))
        .unwrap_or(0)
}

fn on_tick(dev: &Device, slot: usize) -> i32 {
    match dev.stage.load(Ordering::Acquire) {
        ST_CR_WAIT => {
            // 1 ms between reset-poll reads (built-in yields
            // cooperatively the same way).
            advance(dev, slot, ST_CR_POLL);
            0
        }
        ST_RUNNING | ST_STOPPED | ST_FAILED | 0 => 1,
        _ => 0,
    }
}

fn submit_intr(dev: &Device, slot: usize) {
    let mut urb = 0u64;
    // SAFETY: IN transfer; urb writable; callback mapped.
    let rc = unsafe {
        narf_usb_submit(
            dev.token.load(Ordering::Acquire),
            dev.intr.load(Ordering::Relaxed) as u8,
            core::ptr::null(),
            codec::INTR_LEN,
            on_event as usize,
            cookie(dev, slot, EV_INTR),
            &mut urb,
        )
    };
    dev.intr_urb
        .store(if rc == 0 { urb } else { 0 }, Ordering::Release);
}

/// `intr_callback`.
fn on_intr(dev: &Device, slot: usize) {
    let urb = dev.intr_urb.load(Ordering::Acquire);
    if urb == 0 {
        return;
    }
    let mut report = [0u8; codec::INTR_LEN];
    let mut n = 0usize;
    // SAFETY: report writable for its length; n writable.
    let status = unsafe {
        narf_usb_poll(
            dev.token.load(Ordering::Acquire),
            urb,
            report.as_mut_ptr(),
            report.len(),
            &mut n,
        )
    };
    if status == EAGAIN {
        return;
    }
    dev.intr_urb.store(0, Ordering::Release);
    if status == ENODEV || dev.stage.load(Ordering::Acquire) != ST_RUNNING {
        return;
    }
    if status == 0 {
        dev.intr_errors.store(0, Ordering::Relaxed);
        let last = u8::try_from(dev.link_byte.load(Ordering::Acquire));
        let last = last.ok().filter(|&byte| byte != 0xFF);
        let report = &report[..n.min(codec::INTR_LEN)];
        if codec::link_changed(report, last) && dev.link_urb.load(Ordering::Acquire) == 0 {
            let (rt, req, value, index) =
                codec::ocp_read_setup(codec::MCU_TYPE_PLA, codec::PLA_PHYSTATUS & !3);
            if let Ok(urb) = control(dev, slot, EV_LINK, rt, req, value, index, None, 4) {
                dev.link_urb.store(urb, Ordering::Release);
            }
        }
    } else if dev.intr_errors.fetch_add(1, Ordering::Relaxed) + 1 >= codec::MAX_INTR_ERRORS {
        log(b"r8152: no more link reports\n");
        return;
    }
    submit_intr(dev, slot);
}

fn on_link(dev: &Device) {
    let urb = dev.link_urb.load(Ordering::Acquire);
    if urb == 0 {
        return;
    }
    let Some(buf) = buf_slice(&dev.ctrl_buf, CTRL_BUF) else {
        return;
    };
    let mut n = 0usize;
    // SAFETY: buf writable for CTRL_BUF; n writable.
    let status = unsafe {
        narf_usb_poll(
            dev.token.load(Ordering::Acquire),
            urb,
            buf.as_mut_ptr(),
            CTRL_BUF,
            &mut n,
        )
    };
    if status == EAGAIN {
        return;
    }
    dev.link_urb.store(0, Ordering::Release);
    if status != 0 || n < 4 {
        return;
    }
    let byte = buf[(codec::PLA_PHYSTATUS & 3) as usize];
    if dev.link_byte.swap(u32::from(byte), Ordering::AcqRel) != u32::from(byte) {
        let (carrier, speed, _full) = codec::decode_link_status(byte);
        log_num(
            b"r8152: link ",
            if carrier {
                speed.unwrap_or(0) as u64
            } else {
                0
            },
            b" Mbps\n",
        );
    }
}

fn on_setup(dev: &Device, slot: usize) {
    let token = dev.token.load(Ordering::Acquire);
    let stage = dev.stage.load(Ordering::Acquire);
    if !(ST_CONFIGURE..ST_RUNNING).contains(&stage) || stage == ST_CR_WAIT {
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
        return fail(dev, stage);
    }
    match stage {
        ST_CONFIGURE => advance(dev, slot, ST_SET_CONFIG),
        ST_SET_CONFIG => advance(dev, slot, ST_CR_RST),
        ST_CR_RST => {
            dev.poll_tries.store(0, Ordering::Release);
            advance(dev, slot, ST_CR_POLL);
        }
        ST_CR_POLL => {
            let cr = (ctrl_dword(dev) >> ((codec::PLA_CR & 3) * 8)) as u8;
            let tries = dev.poll_tries.fetch_add(1, Ordering::AcqRel) + 1;
            if cr & codec::CR_RST == 0 || tries >= 200 {
                // Proceed even if it never clears (built-in).
                advance(dev, slot, ST_TCR1);
            } else {
                dev.stage.store(ST_CR_WAIT, Ordering::Release);
            }
        }
        ST_TCR1 => {
            let word = (ctrl_dword(dev) >> ((codec::PLA_TCR1 & 2) * 8)) as u16;
            dev.version.store(u32::from(word), Ordering::Release);
            let version = codec::version_from_tcr1(word);
            dev.fe.store(
                codec::generation_for_version(version) == RtlGen::Fe,
                Ordering::Release,
            );
            advance(dev, slot, ST_MAC0);
        }
        ST_MAC0 | ST_MAC1 => {
            let raw = buf_slice(&dev.ctrl_buf, CTRL_BUF).map(|b| {
                let mut r = [0u8; 8];
                r.copy_from_slice(&b[..8]);
                r
            });
            match raw.and_then(|r| codec::mac_from_station_bytes(&r)) {
                Some(mac) => {
                    dev.mac[0].store(
                        u32::from_le_bytes([mac[0], mac[1], mac[2], mac[3]]),
                        Ordering::Release,
                    );
                    dev.mac[1].store(
                        u32::from_le_bytes([mac[4], mac[5], 0, 0]),
                        Ordering::Release,
                    );
                    advance(dev, slot, ST_MAR0);
                }
                None if stage == ST_MAC0 => advance(dev, slot, ST_MAC1),
                None => fail(dev, stage),
            }
        }
        ST_MAR0 => advance(dev, slot, ST_MAR1),
        ST_MAR1 => advance(dev, slot, ST_RCR_READ),
        ST_RCR_READ => {
            dev.scratch.store(ctrl_dword(dev), Ordering::Release);
            advance(dev, slot, ST_RCR_WRITE);
        }
        ST_RCR_WRITE => advance(dev, slot, ST_RMS),
        ST_RMS => advance(dev, slot, ST_VLAN_READ),
        ST_VLAN_READ => {
            let (addr, _) = codec::rx_vlan_enable(dev.rtl_version());
            let word = (ctrl_dword(dev) >> ((addr & 2) * 8)) as u16;
            dev.scratch.store(u32::from(word), Ordering::Release);
            advance(dev, slot, ST_VLAN_WRITE);
        }
        ST_VLAN_WRITE => advance(dev, slot, ST_CR_READ),
        ST_CR_READ => {
            let cr = (ctrl_dword(dev) >> ((codec::PLA_CR & 3) * 8)) as u8;
            dev.scratch.store(u32::from(cr), Ordering::Release);
            advance(dev, slot, ST_CR_WRITE);
        }
        ST_CR_WRITE => publish(dev, slot),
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
    // SAFETY: mac readable; ifindex writable; tx_c mapped.
    let rc = unsafe {
        narf_usb_netif_register_with_context(token, mac.as_ptr(), tx_c as usize, &mut ifindex)
    };
    dev.lock();
    if dev.generation.load(Ordering::Acquire) != generation {
        return;
    }
    if rc != 0 {
        fail(dev, ST_RUNNING);
        log(b"r8152: netif registration failed\n");
        return;
    }
    dev.ifindex.store(ifindex, Ordering::Release);
    dev.stage.store(ST_RUNNING, Ordering::Release);
    log_num(
        b"r8152: module driver bound ifindex ",
        u64::from(ifindex),
        b"\n",
    );
    submit_rx(dev, slot);
    submit_intr(dev, slot);
}

fn submit_rx(dev: &Device, slot: usize) {
    let mut urb = 0u64;
    // SAFETY: IN transfer; urb writable; callback mapped.
    let rc = unsafe {
        narf_usb_submit(
            dev.token.load(Ordering::Acquire),
            dev.bulk_in.load(Ordering::Relaxed) as u8,
            core::ptr::null(),
            codec::RX_BUF_LEN,
            on_event as usize,
            cookie(dev, slot, EV_RX),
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
    let Some(buf) = buf_slice(&dev.rx_buf, codec::RX_BUF_LEN) else {
        return;
    };
    let mut n = 0usize;
    // SAFETY: buf writable for RX_BUF_LEN; n writable.
    let status = unsafe { narf_usb_poll(token, urb, buf.as_mut_ptr(), codec::RX_BUF_LEN, &mut n) };
    if status == EAGAIN {
        return;
    }
    dev.rx_urb.store(0, Ordering::Release);
    if status == ENODEV {
        return;
    }
    if status == 0 && n > 0 && n <= codec::RX_BUF_LEN {
        let ifindex = dev.ifindex.load(Ordering::Acquire);
        let v2 = codec::uses_rx_desc_v2(dev.rtl_version());
        // Collect segments first: putting a VLAN tag back
        // overwrites the descriptor in front of its frame.
        let mut segs = [codec::RxSegment {
            offset: 0,
            len: 0,
            vlan_tag: None,
            csum: codec::RxCsumResult::NotChecked,
        }; 32];
        let mut count = 0usize;
        for seg in codec::RxWalk::new(&buf[..n], v2) {
            if count == segs.len() {
                dev.drops.fetch_add(1, Ordering::Relaxed);
                break;
            }
            segs[count] = seg;
            count += 1;
        }
        // Deliver with the slot lock dropped: the stack may answer
        // a frame at once, and `tx_c` takes the same lock. The RX
        // buffer stays ours meanwhile: no request has it, and only
        // the end of this function posts the next.
        let generation = dev.generation.load(Ordering::Acquire);
        dev.unlock();
        for seg in &segs[..count] {
            let frame = &buf[seg.offset..seg.offset + seg.len];
            if !codec::rx_segment_deliverable(seg.csum, frame) {
                dev.drops.fetch_add(1, Ordering::Relaxed);
                continue;
            }
            let span = match seg.vlan_tag {
                Some(tag) => codec::push_vlan_tag(buf, seg.offset, seg.len, tag)
                    .map(|start| (start, seg.len + 4)),
                None => Some((seg.offset, seg.len)),
            };
            let rc = match span {
                // SAFETY: the span lies inside buf[..n].
                Some((start, len)) => unsafe {
                    narf_usb_netif_rx(token, ifindex, buf.as_mut_ptr().add(start), len)
                },
                None => EINVAL,
            };
            if rc == 0 {
                dev.rx_bytes.fetch_add(seg.len as u64, Ordering::Relaxed);
            } else {
                dev.drops.fetch_add(1, Ordering::Relaxed);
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

/// Netif TX: plain descriptor + frame, padded (no offloads
/// are advertised to the stack in module form).
extern "C" fn tx_c(dev_token: u64, frame: *const u8, len: usize) -> i32 {
    let Some((slot, dev)) = DEVICES
        .iter()
        .enumerate()
        .find(|(_, d)| d.token.load(Ordering::Acquire) == dev_token)
    else {
        return ENODEV;
    };
    if frame.is_null() || len == 0 {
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
    let v2 = codec::uses_rx_desc_v2(dev.rtl_version());
    let Some(total) = codec::tx_segment_len(len, v2) else {
        return EINVAL;
    };
    if total > TX_BUF {
        return EINVAL;
    }
    let Some(buf) = buf_slice(&dev.tx_buf, TX_BUF) else {
        return ENOMEM;
    };
    let desc_len = if v2 { codec::TX_DESC_V2_LEN } else { 8 };
    if codec::tx_descriptor(len, v2, buf).is_none() {
        return EINVAL;
    }
    // SAFETY: stack promises len readable bytes for the call.
    let frame = unsafe { core::slice::from_raw_parts(frame, len) };
    buf[desc_len..desc_len + len].copy_from_slice(frame);
    for b in &mut buf[desc_len + len..total] {
        *b = 0;
    }
    let mut urb = 0u64;
    // SAFETY: buf copied before return; urb writable.
    let rc = unsafe {
        narf_usb_submit(
            dev.token.load(Ordering::Acquire),
            dev.bulk_out.load(Ordering::Relaxed) as u8,
            buf.as_ptr(),
            total,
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
        return ENODEV;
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
        EV_TICK => on_tick(dev, slot),
        EV_LINK => {
            on_link(dev);
            0
        }
        EV_INTR => {
            on_intr(dev, slot);
            0
        }
        _ => 0,
    };
    dev.unlock();
    rc
}

pub fn register() {
    for &(vendor, product) in codec::DEVICE_IDS {
        // SAFETY: NAME is 'static; probe_c mapped until
        // unload unregisters the matches.
        let rc = unsafe {
            narf_register_usb_driver(
                NAME.as_ptr(),
                NAME.len(),
                MATCH_VENDOR_PRODUCT | DRIVER_DISABLE_HUB_INITIATED_LPM,
                vendor,
                product,
                0,
                0,
                0,
                probe_c as usize,
            )
        };
        if rc != 0 {
            log(b"r8152: match registration failed\n");
        }
    }
}

/// Module unload: bump generation, cancel, free buffers.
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
            dev.link_urb.swap(0, Ordering::AcqRel),
            dev.intr_urb.swap(0, Ordering::AcqRel),
            dev.rx_urb.swap(0, Ordering::AcqRel),
            dev.tx_urb.swap(0, Ordering::AcqRel),
        ] {
            if urb != 0 {
                // SAFETY: this device's own request ids.
                unsafe { narf_usb_cancel(token, urb) };
            }
        }
        dev.unlock();
        free_buf(&dev.ctrl_buf, CTRL_BUF);
        free_buf(&dev.rx_buf, codec::RX_BUF_LEN);
        free_buf(&dev.tx_buf, TX_BUF);
        dev.stage.store(0, Ordering::Release);
        dev.token.store(0, Ordering::Release);
    }
}
