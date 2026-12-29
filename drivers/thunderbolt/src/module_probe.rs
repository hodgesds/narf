// SPDX-License-Identifier: GPL-2.0-or-later
// SPDX-FileCopyrightText: NARF contributors
// Linux kernel credits: see LICENSES.md.

//! Loadable USB4/Thunderbolt NHI driver over the PCI datapath C-ABI.
//!
//! The `.ko` half of this crate. Registration claims the USB4 class
//! (0c0340, as Linux `pci.c` binds NHIs including AMD Pink Sardine)
//! plus every Intel NHI device id in `codec::DEVICE_IDS`, through
//! `narf_register_pci_class_driver` / `narf_register_pci_driver`.
//!
//! Probe is the datapath slice, in the built-in CM's order and with
//! its stand-down rules intact:
//!
//! 1. `narf_pci_prepare_probe`, enable MEM decode, map BAR0, verify
//!    it covers the NHI register block, read `REG_CAPS`.
//! 2. Sample `REG_FW_STS` twice (5 ms apart, `icm.rs` settle rule):
//!    firmware-managed (ICM) or unsettled hosts are refused
//!    (`-ENODEV`) before any ring or `_OSC` act — the native CM
//!    never fights firmware for the fabric.
//! 3. Win native control via `narf_usb4_native_control` (the cached
//!    platform `_OSC` grant); no grant, no ring.
//! 4. Lazily allocate ring-0 DMA (descriptors + frame buffers) at
//!    probe only, pin it with `narf_dma_retain_on_teardown` before
//!    exposing addresses, enable bus mastering, mask ring
//!    interrupts, and start ring 0 exactly as built-in `Ring::start`
//!    (polled form: no MSI-X, descriptors carry no INTERRUPT bit).
//! 5. Issue the host-router SWITCH config read and spawn the 1 ms
//!    poller, which drains RX control packets (CRC-verified),
//!    completes the host-router read, ACKs plug/unplug events and
//!    error notifications the way `control.rs` does, and counts
//!    everything else. Topology/tunnel programming beyond ring 0
//!    remains the built-in CM's; this slice proves the module owns
//!    a live control channel without claiming tunnels it cannot yet
//!    program safely.
//!
//! System sleep (`narf_register_device_pm`): ring 0, the interrupts and
//! bus mastering stop before the bus puts the function into D3, as
//! `nhi_suspend_noirq` does through `tb_ctl_stop`, and start again on
//! resume, which reads the host router once more. The slice owns no
//! tunnels, so there are none to restore.
//!
//! Lifecycle identity: each claim stamps a monotonic generation in
//! the poller cookie; a stale generation retires itself. Unload
//! stops the rings, and only when hardware proves both enables
//! cleared does it clear DMA retention and free the buffers —
//! otherwise the DMA stays quarantined (retained) rather than
//! risking a wedged NHI writing into reallocated memory, the
//! built-in `Ring::drop` rule.

use core::sync::atomic::{AtomicBool, AtomicU32, AtomicU64, Ordering};

use crate::codec;

const NAME: &[u8] = b"usb4-nhi";
const MAX_DEVICES: usize = 4;
const DESC_BYTES: usize = 4096;
const BUF_BYTES: usize = 2 * codec::RING_COUNT * codec::FRAME_LEN;
const MEM_SPACE: u16 = 1 << 1;
const BUS_MASTER: u16 = 1 << 2;

const ENODEV: i32 = -19;
const EINVAL: i32 = -22;
const ENOSPC: i32 = -28;
const ENOMEM: i32 = -12;
const EIO: i32 = -5;
const EBUSY: i32 = -16;

/// `narf_register_device_pm` events.
const PM_SUSPEND: u32 = 1;
const PM_RESUME: u32 = 2;
const PM_SHUTDOWN: u32 = 3;

unsafe extern "C" {
    fn narf_monotonic_ns() -> u64;
    fn narf_preempt_disable();
    fn narf_preempt_enable();
    fn narf_printk(ptr: *const u8, len: usize) -> i32;
    fn narf_register_pci_driver(
        name: *const u8,
        name_len: usize,
        vendor: u16,
        device: u16,
        probe: usize,
    ) -> i32;
    fn narf_register_pci_class_driver(
        name: *const u8,
        name_len: usize,
        class: u8,
        subclass: u8,
        prog_if: u8,
        probe: usize,
    ) -> i32;
    fn narf_pci_prepare_probe(dev: u64) -> i32;
    fn narf_pci_enable(dev: u64, cmd_bits: u16) -> i32;
    fn narf_pci_command(dev: u64, clear: u16, set: u16, out_cmd: *mut u16) -> i32;
    fn narf_pci_identity(dev: u64, out: *mut u8, len: usize) -> i32;
    fn narf_bar_map(dev: u64, bar_idx: u8) -> u64;
    fn narf_bar_len(dev: u64, bar: u64, out_len: *mut u64) -> i32;
    fn narf_mmio_read32(dev: u64, bar: u64, off: u64, out: *mut u32) -> i32;
    fn narf_mmio_write32(dev: u64, bar: u64, off: u64, val: u32) -> i32;
    fn narf_dma_retain_on_teardown(dev: u64, retain: u32) -> i32;
    fn narf_dma_alloc(dev: u64, len: usize) -> u64;
    fn narf_dma_addr(dev: u64, dma: u64, off: u64, out: *mut u64) -> i32;
    fn narf_dma_write(dev: u64, dma: u64, off: u64, src: *const u8, len: usize) -> i32;
    fn narf_dma_read(dev: u64, dma: u64, off: u64, dst: *mut u8, len: usize) -> i32;
    fn narf_dma_free(dev: u64, dma: u64) -> i32;
    fn narf_usb4_native_control(dev: u64, out_mask: *mut u32) -> i32;
    fn narf_spawn_poller(dev: u64, callback: usize, cookie: u64) -> i32;
    fn narf_udelay(ns: u64) -> i32;
    fn narf_register_device_pm(dev: u64, callback: usize, cookie: u64) -> i32;
}

struct Device {
    token: AtomicU64,
    generation: AtomicU64,
    busy: AtomicBool,
    running: AtomicBool,
    /// The rings stand still for a system sleep, and the poller waits.
    asleep: AtomicBool,
    bar: AtomicU64,
    hops: AtomicU32,
    intel: AtomicBool,
    grant: AtomicU32,
    desc_dma: AtomicU64,
    buf_dma: AtomicU64,
    tx_head: AtomicU32,
    tx_tail: AtomicU32,
    rx_head: AtomicU32,
    rx_tail: AtomicU32,
    seq: AtomicU32,
    host_router_done: AtomicBool,
    rx_packets: AtomicU64,
    tx_packets: AtomicU64,
    events: AtomicU64,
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
            running: AtomicBool::new(false),
            asleep: AtomicBool::new(false),
            bar: AtomicU64::new(0),
            hops: AtomicU32::new(0),
            intel: AtomicBool::new(false),
            grant: AtomicU32::new(0),
            desc_dma: AtomicU64::new(0),
            buf_dma: AtomicU64::new(0),
            tx_head: AtomicU32::new(0),
            tx_tail: AtomicU32::new(0),
            rx_head: AtomicU32::new(0),
            rx_tail: AtomicU32::new(0),
            seq: AtomicU32::new(0),
            host_router_done: AtomicBool::new(false),
            rx_packets: AtomicU64::new(0),
            tx_packets: AtomicU64::new(0),
            events: AtomicU64::new(0),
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

fn read32(dev: &Device, off: u64) -> Option<u32> {
    let mut v = 0u32;
    // SAFETY: v writable; bar/off validated at probe.
    let rc = unsafe {
        narf_mmio_read32(
            dev.token.load(Ordering::Acquire),
            dev.bar.load(Ordering::Acquire),
            off,
            &mut v,
        )
    };
    (rc == 0).then_some(v)
}
fn write32(dev: &Device, off: u64, val: u32) {
    // SAFETY: bar/off validated at probe.
    unsafe {
        narf_mmio_write32(
            dev.token.load(Ordering::Acquire),
            dev.bar.load(Ordering::Acquire),
            off,
            val,
        );
    }
}
fn dma_addr(dev: &Device, dma: u64, off: u64) -> Option<u64> {
    let mut addr = 0u64;
    // SAFETY: addr writable.
    let rc = unsafe { narf_dma_addr(dev.token.load(Ordering::Acquire), dma, off, &mut addr) };
    (rc == 0).then_some(addr)
}

/// Write one descriptor (16 bytes: addr lo/hi, flags, reserved) —
/// flags last, as built-in `Ring::post`.
fn post(dev: &Device, rx: bool, index: usize, length: usize, kind: u8) -> bool {
    let token = dev.token.load(Ordering::Acquire);
    let buf_off = ((if rx { codec::RING_COUNT } else { 0 }) + index) * codec::FRAME_LEN;
    let Some(address) = dma_addr(dev, dev.buf_dma.load(Ordering::Acquire), buf_off as u64) else {
        return false;
    };
    let desc_off = ((if rx { codec::RING_COUNT } else { 0 }) + index) as u64 * 16;
    let mut desc = [0u8; 16];
    desc[0..4].copy_from_slice(&(address as u32).to_le_bytes());
    desc[4..8].copy_from_slice(&((address >> 32) as u32).to_le_bytes());
    // SAFETY: desc readable; range inside the descriptor allocation.
    let rc = unsafe {
        narf_dma_write(
            token,
            dev.desc_dma.load(Ordering::Acquire),
            desc_off,
            desc.as_ptr(),
            8,
        )
    };
    if rc != 0 {
        return false;
    }
    let flags = codec::desc_flags(rx, length, kind);
    // SAFETY: flags word inside the descriptor allocation.
    let rc = unsafe {
        narf_dma_write(
            token,
            dev.desc_dma.load(Ordering::Acquire),
            desc_off + 8,
            flags.to_le_bytes().as_ptr(),
            4,
        )
    };
    rc == 0
}

fn desc_flags(dev: &Device, rx: bool, index: usize) -> Option<u32> {
    let desc_off = ((if rx { codec::RING_COUNT } else { 0 }) + index) as u64 * 16 + 8;
    let mut raw = [0u8; 4];
    // SAFETY: raw writable; range inside the descriptor allocation.
    let rc = unsafe {
        narf_dma_read(
            dev.token.load(Ordering::Acquire),
            dev.desc_dma.load(Ordering::Acquire),
            desc_off,
            raw.as_mut_ptr(),
            4,
        )
    };
    (rc == 0).then(|| u32::from_le_bytes(raw))
}

/// Mask every ring interrupt (built-in `Ring::mask` +
/// `disable_interrupts`, polled form).
fn mask_interrupts(dev: &Device) {
    let hops = u64::from(dev.hops.load(Ordering::Acquire));
    let intel = dev.intel.load(Ordering::Acquire);
    for word in 0..(2 * hops).div_ceil(32) {
        write32(
            dev,
            if intel { 0x38200 } else { 0x38208 } + word * 4,
            if intel { 0 } else { u32::MAX },
        );
    }
    for word in 0..(3 * hops).div_ceil(32) {
        if intel {
            let _ = read32(dev, 0x37800 + word * 4);
        } else {
            write32(dev, 0x37808 + word * 4, u32::MAX);
        }
    }
}

/// Start ring 0 (built-in `Ring::start`, no IRQ route).
fn ring_start(dev: &Device) -> bool {
    mask_interrupts(dev);
    dev.tx_head.store(0, Ordering::Release);
    dev.tx_tail.store(0, Ordering::Release);
    dev.rx_head
        .store((codec::RING_COUNT - 1) as u32, Ordering::Release);
    dev.rx_tail.store(0, Ordering::Release);
    write32(dev, codec::REG_TX_OPT, 0);
    write32(dev, codec::REG_RX_OPT, 0);
    for (base, offset) in [
        (codec::REG_TX_BASE, 0u64),
        (codec::REG_RX_BASE, (codec::RING_COUNT * 16) as u64),
    ] {
        let Some(address) = dma_addr(dev, dev.desc_dma.load(Ordering::Acquire), offset) else {
            return false;
        };
        write32(dev, base, address as u32);
        write32(dev, base + 4, (address >> 32) as u32);
        write32(dev, base + 8, 0);
        write32(
            dev,
            base + 12,
            codec::RING_COUNT as u32
                | if base == codec::REG_RX_BASE {
                    (codec::FRAME_LEN as u32) << 16
                } else {
                    0
                },
        );
    }
    write32(dev, codec::REG_TX_OPT + 4, 0);
    write32(dev, codec::REG_RX_OPT + 4, 0xffff);
    for index in 0..codec::RING_COUNT - 1 {
        if !post(dev, true, index, 0, 0) {
            return false;
        }
    }
    write32(dev, codec::REG_TX_OPT, 3 << 30);
    write32(dev, codec::REG_RX_OPT, 3 << 30);
    write32(
        dev,
        codec::REG_RX_BASE + 8,
        dev.rx_head.load(Ordering::Acquire),
    );
    dev.running.store(true, Ordering::Release);
    true
}

/// Stop ring 0; true only when hardware proves both enables cleared
/// (built-in `Ring::stop`).
fn ring_stop(dev: &Device) -> bool {
    mask_interrupts(dev);
    write32(dev, codec::REG_TX_OPT, 0);
    write32(dev, codec::REG_RX_OPT, 0);
    let stopped = read32(dev, codec::REG_TX_OPT).is_some_and(|v| v & (1 << 31) == 0)
        && read32(dev, codec::REG_RX_OPT).is_some_and(|v| v & (1 << 31) == 0);
    if stopped {
        for base in [codec::REG_TX_BASE, codec::REG_RX_BASE] {
            for offset in [0u64, 4, 8, 12] {
                write32(dev, base + offset, 0);
            }
        }
        let _ = read32(dev, codec::REG_RX_BASE + 12);
    }
    dev.running.store(false, Ordering::Release);
    stopped
}

/// Send one control packet; false when the TX ring is full/stopped.
fn ring_send(dev: &Device, kind: u8, words: &[u32]) -> bool {
    if !dev.running.load(Ordering::Acquire) || kind > 15 {
        return false;
    }
    // Reap completed TX slots.
    loop {
        let tail = dev.tx_tail.load(Ordering::Acquire) as usize;
        if tail == dev.tx_head.load(Ordering::Acquire) as usize {
            break;
        }
        match desc_flags(dev, false, tail) {
            Some(flags) if flags & codec::DESC_COMPLETED != 0 => {
                dev.tx_tail
                    .store(((tail + 1) % codec::RING_COUNT) as u32, Ordering::Release);
            }
            _ => break,
        }
    }
    let head = dev.tx_head.load(Ordering::Acquire) as usize;
    let next = (head + 1) % codec::RING_COUNT;
    if next == dev.tx_tail.load(Ordering::Acquire) as usize {
        return false;
    }
    let mut frame = [0u8; codec::FRAME_LEN];
    let Some(len) = codec::encode_frame(words, &mut frame) else {
        return false;
    };
    // SAFETY: frame[..len] readable; range inside the buffer allocation.
    let rc = unsafe {
        narf_dma_write(
            dev.token.load(Ordering::Acquire),
            dev.buf_dma.load(Ordering::Acquire),
            (head * codec::FRAME_LEN) as u64,
            frame.as_ptr(),
            len,
        )
    };
    if rc != 0 || !post(dev, false, head, len, kind) {
        return false;
    }
    dev.tx_head.store(next as u32, Ordering::Release);
    write32(dev, codec::REG_TX_BASE + 8, (next as u32) << 16);
    dev.tx_packets.fetch_add(1, Ordering::Relaxed);
    true
}

/// Drain completed RX packets (bounded batch, built-in
/// `poll_events` discipline).
fn drain_rx(dev: &Device) {
    for _ in 0..32 {
        if !dev.running.load(Ordering::Acquire) {
            return;
        }
        let tail = dev.rx_tail.load(Ordering::Acquire) as usize;
        let Some(flags) = desc_flags(dev, true, tail) else {
            return;
        };
        let Some((len, kind)) = codec::desc_completed(flags) else {
            return;
        };
        let valid = (4..=codec::FRAME_LEN).contains(&len) && len % 4 == 0;
        let mut frame = [0u8; codec::FRAME_LEN];
        if valid {
            // SAFETY: frame writable; range inside the buffer allocation.
            let rc = unsafe {
                narf_dma_read(
                    dev.token.load(Ordering::Acquire),
                    dev.buf_dma.load(Ordering::Acquire),
                    ((codec::RING_COUNT + tail) * codec::FRAME_LEN) as u64,
                    frame.as_mut_ptr(),
                    len,
                )
            };
            if rc != 0 {
                dev.drops.fetch_add(1, Ordering::Relaxed);
            } else {
                handle_packet(dev, kind, &frame[..len]);
            }
        } else {
            dev.drops.fetch_add(1, Ordering::Relaxed);
        }
        // Replenish the empty slot, then release the consumed one.
        let head = dev.rx_head.load(Ordering::Acquire) as usize;
        let _ = post(dev, true, head, 0, 0);
        dev.rx_head
            .store(((head + 1) % codec::RING_COUNT) as u32, Ordering::Release);
        dev.rx_tail
            .store(((tail + 1) % codec::RING_COUNT) as u32, Ordering::Release);
        write32(
            dev,
            codec::REG_RX_BASE + 8,
            dev.rx_head.load(Ordering::Acquire),
        );
    }
}

fn handle_packet(dev: &Device, kind: u8, bytes: &[u8]) {
    let Some(words) = codec::decode_frame_len(bytes) else {
        dev.drops.fetch_add(1, Ordering::Relaxed);
        return;
    };
    dev.rx_packets.fetch_add(1, Ordering::Relaxed);
    let seq = dev.seq.load(Ordering::Acquire) as u8;
    if codec::is_host_router_reply(kind, bytes, seq) {
        if !dev.host_router_done.swap(true, Ordering::AcqRel) {
            log_num(
                b"usb4-nhi: host router header ",
                u64::from(codec::frame_word(bytes, 3)),
                b"\n",
            );
        }
        return;
    }
    // Plug/unplug event (kind 5): ACK as control.rs does.
    if kind == 5 && words == 3 {
        let value = codec::frame_word(bytes, 2);
        let port = value & 63;
        let unplug = value & (1 << 31) != 0;
        let header = [
            codec::frame_word(bytes, 0) & 0x003F_FFFF,
            codec::frame_word(bytes, 1),
        ];
        let _ = ring_send(
            dev,
            3,
            &[
                header[0],
                header[1],
                7 | (port << 8) | ((if unplug { 3 } else { 2 }) << 30),
            ],
        );
        dev.events.fetch_add(1, Ordering::Relaxed);
        return;
    }
    // Error notification (kind 3, code >= 32): notify-ACK (kind 4).
    if kind == 3 && words == 3 && codec::frame_word(bytes, 2) & 255 >= 32 {
        let header = [
            codec::frame_word(bytes, 0) & 0x003F_FFFF,
            codec::frame_word(bytes, 1),
        ];
        let _ = ring_send(dev, 4, &header);
        dev.events.fetch_add(1, Ordering::Relaxed);
    }
}

extern "C" fn poller(cookie: u64) -> i32 {
    let slot = (cookie & 0xff) as usize;
    let generation = cookie >> 8;
    let Some(dev) = DEVICES.get(slot) else {
        return EINVAL;
    };
    if dev.token.load(Ordering::Acquire) == 0
        || dev.generation.load(Ordering::Acquire) != generation
    {
        return 1; // Retire: stale generation.
    }
    dev.lock();
    // In a sleep the registers do not answer.
    let asleep = dev.asleep.load(Ordering::Acquire);
    let running = dev.running.load(Ordering::Acquire);
    if running && !asleep {
        drain_rx(dev);
    }
    dev.unlock();
    // Retire with a stopped ring.
    i32::from(!running && !asleep)
}

/// Stop ring 0 and bus mastering (`tb_ctl_stop`, `nhi_shutdown`). `false`,
/// with bus mastering still on, when the ring did not stop.
fn quiet(dev: &Device) -> bool {
    if !ring_stop(dev) {
        return false;
    }
    let mut cmd = 0u16;
    // SAFETY: cmd writable; clearing BUS_MASTER on our device.
    unsafe { narf_pci_command(dev.token.load(Ordering::Acquire), BUS_MASTER, 0, &mut cmd) == 0 }
}

/// Bus mastering and ring 0 on again, and the host router read once more.
fn wake(dev: &Device) -> bool {
    let token = dev.token.load(Ordering::Acquire);
    // SAFETY: this module's live device token.
    if unsafe { narf_pci_enable(token, MEM_SPACE | BUS_MASTER) } != 0 || !ring_start(dev) {
        return false;
    }
    dev.host_router_done.store(false, Ordering::Release);
    if !ring_send(dev, 1, &codec::host_router_read_words(1, 4)) {
        log(b"usb4-nhi: host-router read could not be posted\n");
    }
    true
}

/// System sleep and shutdown of slot `cookie`.
extern "C" fn power(cookie: u64, event: u32, _arg: u32) -> i32 {
    let Some(dev) = usize::try_from(cookie).ok().and_then(|i| DEVICES.get(i)) else {
        return EINVAL;
    };
    dev.lock();
    let running = dev.running.load(Ordering::Acquire);
    let asleep = dev.asleep.load(Ordering::Acquire);
    let rc = match event {
        PM_SUSPEND if running => {
            if quiet(dev) {
                dev.asleep.store(true, Ordering::Release);
                0
            } else {
                // The system stays awake, and so does the ring.
                let _ = wake(dev);
                EBUSY
            }
        }
        PM_RESUME if asleep => {
            let up = wake(dev);
            dev.asleep.store(false, Ordering::Release);
            if up {
                0
            } else {
                EIO
            }
        }
        PM_SHUTDOWN if running => {
            let _ = quiet(dev);
            0
        }
        _ => 0,
    };
    dev.unlock();
    rc
}

fn release(dev: &Device, stopped: bool) {
    let token = dev.token.load(Ordering::Acquire);
    if stopped {
        // SAFETY: hardware proved the rings stopped; no DMA in flight.
        unsafe {
            narf_dma_retain_on_teardown(token, 0);
            let desc = dev.desc_dma.swap(0, Ordering::AcqRel);
            if desc != 0 {
                narf_dma_free(token, desc);
            }
            let buf = dev.buf_dma.swap(0, Ordering::AcqRel);
            if buf != 0 {
                narf_dma_free(token, buf);
            }
        }
    }
    // Not stopped: retention stays set and the allocations are
    // quarantined with the kernel context, never freed under a
    // possibly-live NHI.
}

extern "C" fn probe_c(dev_token: u64, _reserved: u64) -> i32 {
    let Some((slot, dev)) = DEVICES.iter().enumerate().find(|(_, d)| {
        d.token
            .compare_exchange(0, dev_token, Ordering::AcqRel, Ordering::Acquire)
            .is_ok()
    }) else {
        return ENOSPC;
    };
    let rc = probe_locked(dev, slot, dev_token);
    if rc != 0 {
        dev.running.store(false, Ordering::Release);
        dev.token.store(0, Ordering::Release);
    }
    rc
}

fn probe_locked(dev: &Device, slot: usize, dev_token: u64) -> i32 {
    // SAFETY: fresh probe token, no concurrent setup for this slot.
    if unsafe { narf_pci_prepare_probe(dev_token) } != 0 {
        return EIO;
    }
    // SAFETY: this module's live device token.
    if unsafe { narf_pci_enable(dev_token, MEM_SPACE) } != 0 {
        return EIO;
    }
    // SAFETY: BAR0 is the NHI register block (Linux nhi_probe).
    let bar = unsafe { narf_bar_map(dev_token, 0) };
    if bar == 0 {
        return ENODEV;
    }
    dev.bar.store(bar, Ordering::Release);
    let mut bar_len = 0u64;
    // SAFETY: bar_len writable.
    if unsafe { narf_bar_len(dev_token, bar, &mut bar_len) } != 0 || bar_len < codec::MIN_BAR_LEN {
        return ENODEV;
    }
    let mut identity = [0u8; 16];
    // SAFETY: identity writable for 16 bytes.
    if unsafe { narf_pci_identity(dev_token, identity.as_mut_ptr(), identity.len()) } != 0 {
        return ENODEV;
    }
    let vendor = u16::from_le_bytes([identity[0], identity[1]]);
    dev.intel
        .store(vendor == codec::INTEL_VENDOR, Ordering::Release);
    let Some(caps) = read32(dev, codec::REG_CAPS).and_then(codec::decode_caps) else {
        return ENODEV;
    };
    dev.hops.store(u32::from(caps.hops), Ordering::Release);
    // ICM stand-down before any native act (icm.rs settle rule).
    let first = read32(dev, codec::REG_FW_STS);
    // SAFETY: plain delay export.
    unsafe { narf_udelay(5_000_000) };
    let second = read32(dev, codec::REG_FW_STS);
    if codec::classify_fw(first, second) != codec::CmMode::Native {
        log(b"usb4-nhi: firmware-managed or unsettled NHI; standing down\n");
        return ENODEV;
    }
    let mut grant = 0u32;
    // SAFETY: grant writable; task context.
    if unsafe { narf_usb4_native_control(dev_token, &mut grant) } != 0 || grant == 0 {
        log(b"usb4-nhi: firmware did not grant native USB4 control\n");
        return ENODEV;
    }
    dev.grant.store(grant, Ordering::Release);
    // Lazy DMA: allocated only for a claimed, native, granted NHI.
    // SAFETY: retain before exposing any ring address.
    if unsafe { narf_dma_retain_on_teardown(dev_token, 1) } != 0 {
        return EIO;
    }
    // SAFETY: allocation requests for this device.
    let desc = unsafe { narf_dma_alloc(dev_token, DESC_BYTES) };
    // SAFETY: same.
    let buf = unsafe { narf_dma_alloc(dev_token, BUF_BYTES) };
    if desc == 0 || buf == 0 {
        dev.desc_dma.store(desc, Ordering::Release);
        dev.buf_dma.store(buf, Ordering::Release);
        release(dev, true);
        return ENOMEM;
    }
    dev.desc_dma.store(desc, Ordering::Release);
    dev.buf_dma.store(buf, Ordering::Release);
    // SAFETY: this module's live device token.
    if unsafe { narf_pci_enable(dev_token, MEM_SPACE | BUS_MASTER) } != 0 {
        release(dev, true);
        return EIO;
    }
    dev.generation.store(
        NEXT_GENERATION.fetch_add(1, Ordering::AcqRel),
        Ordering::Release,
    );
    dev.seq.store(1, Ordering::Release);
    dev.host_router_done.store(false, Ordering::Release);
    dev.lock();
    let started = ring_start(dev);
    let sent = started && ring_send(dev, 1, &codec::host_router_read_words(1, 4));
    dev.unlock();
    if !started {
        let stopped = ring_stop(dev);
        release(dev, stopped);
        return EIO;
    }
    if !sent {
        log(b"usb4-nhi: host-router read could not be posted\n");
    }
    let cookie = (dev.generation.load(Ordering::Acquire) << 8) | slot as u64;
    // SAFETY: poller stays mapped until unload retires the context.
    if unsafe { narf_spawn_poller(dev_token, poller as usize, cookie) } != 0 {
        let stopped = ring_stop(dev);
        release(dev, stopped);
        return EIO;
    }
    // SAFETY: `power` has the callback signature and stays mapped until
    // unload retires the context.
    if unsafe { narf_register_device_pm(dev_token, power as usize, slot as u64) } != 0 {
        log(b"usb4-nhi: no system sleep callbacks\n");
    }
    log_num(
        b"usb4-nhi: module ring 0 running, hops ",
        u64::from(caps.hops),
        b"\n",
    );
    0
}

pub fn register() {
    // Class match first (AMD + any USB4 NHI), then Intel ids at
    // full specificity, mirroring register_pci_driver_thunderbolt.
    // SAFETY: NAME is 'static; probe_c stays mapped until unload.
    let rc = unsafe {
        narf_register_pci_class_driver(NAME.as_ptr(), NAME.len(), 0x0c, 3, 0x40, probe_c as usize)
    };
    if rc != 0 {
        log(b"usb4-nhi: class match registration failed\n");
    }
    for device in codec::DEVICE_IDS
        .into_iter()
        .chain([codec::DEVICE_ID_BARLOW_40G])
    {
        // SAFETY: NAME is 'static; probe_c stays mapped until unload.
        let rc = unsafe {
            narf_register_pci_driver(
                NAME.as_ptr(),
                NAME.len(),
                codec::INTEL_VENDOR,
                device,
                probe_c as usize,
            )
        };
        if rc != 0 {
            log_num(
                b"usb4-nhi: match registration failed for device ",
                u64::from(device),
                b"\n",
            );
        }
    }
}

/// Module unload: bump generations (pollers retire), stop rings,
/// clear bus mastering, and free DMA only on proven stop.
pub fn exit() {
    for dev in DEVICES.iter() {
        let token = dev.token.load(Ordering::Acquire);
        if token == 0 {
            continue;
        }
        dev.generation.store(
            NEXT_GENERATION.fetch_add(1, Ordering::AcqRel),
            Ordering::Release,
        );
        dev.lock();
        let stopped = if dev.running.load(Ordering::Acquire) {
            ring_stop(dev)
        } else {
            true
        };
        dev.unlock();
        let mut cmd = 0u16;
        // SAFETY: cmd writable; clearing BUS_MASTER on our device.
        unsafe { narf_pci_command(token, BUS_MASTER, 0, &mut cmd) };
        release(dev, stopped);
        dev.token.store(0, Ordering::Release);
    }
}
