// SPDX-License-Identifier: GPL-2.0-only
// SPDX-FileCopyrightText: NARF contributors
// Copyright (C) 2013-2019 Advanced Micro Devices, Inc.
// Linux sources for portions of this file:
// - drivers/crypto/ccp/sp-pci.c (GPL-2.0-only)
//   Derived work from Linux: https://github.com/torvalds/linux/blob/v7.3-rc4/drivers/crypto/ccp/sp-pci.c
//   Original authors: Tom Lendacky, Gary R Hook (Advanced Micro Devices, Inc.)
// - drivers/crypto/ccp/ccp-dev.c (GPL-2.0-only)
//   Derived work from Linux: https://github.com/torvalds/linux/blob/v7.3-rc4/drivers/crypto/ccp/ccp-dev.c
//   Original authors: Tom Lendacky, Gary R Hook (Advanced Micro Devices, Inc.)
// - drivers/crypto/ccp/ccp-dmaengine.c (GPL-2.0-only)
//   Derived work from Linux: https://github.com/torvalds/linux/blob/v7.3-rc4/drivers/crypto/ccp/ccp-dmaengine.c
//   Original authors: Gary R Hook (Advanced Micro Devices, Inc.)
// NARF references: drivers/crypto/ccp/src/ccp.rs (the built-in probe this
// binding mirrors), drivers/net/e1000/src/module_probe.rs (the module
// binding pattern).
// Linux kernel credits: see LICENSES.md.
// Modified for NARF. Attribution updated 2026-12-16.

//! The CCP as a loadable module: the PCI probe, the per-device state
//! and the callbacks the kernel's crypto API, hwrng core and DMA engine
//! core reach the engine through.
//!
//! - probe (`sp_pci_probe` → `ccp5_init`): PCI identity → v5 variant,
//!   memory space + bus mastering with INTx off, BAR2 of at least the
//!   CCP register span, [`Engine::init`] over the PCI / BAR / DMA
//!   exports, the memcpy self-test, then the registrations: the
//!   algorithms once for the module (Linux registers them once and
//!   spreads requests over every CCP; here any live CCP serves them,
//!   round-robin), the TRNG as `ccp-<n>-rng` and, when the self-test
//!   passed, the passthrough engine as a one-channel memcpy device
//!   named after the PCI address (`ccp_dmaengine_register`);
//! - remove / shutdown / module exit (`sp_pci_remove` →
//!   `ccp5_destroy`): the device stops taking requests, its
//!   registrations go (the algorithms with the last device), running
//!   requests drain, the queues halt, and only then are the DMA
//!   buffers released. A device whose queues did not stop keeps its
//!   buffers retained past teardown rather than freeing memory the
//!   hardware may still write;
//! - system sleep (`sp_pci_suspend`, `sp_pci_resume`): the running
//!   requests finish, new ones are refused, and resume programs the
//!   queues again. A function with a PSP and no CCP binds for its
//!   sleep alone.
//!
//! All state is fixed-size: [`MAX_DEVICES`] slots, each holding one
//! [`Engine`] in place. No allocator, no futures: every request runs to
//! completion inside the kernel's call, as the module crypto ABI
//! requires. Completion is polled (the module crypto and DMA engine
//! ABIs are synchronous, so a completion vector would only wake the
//! thread already polling).
//!
//! Linux's `ccp` module parameters (`aes_disable`, `sha_disable`, …)
//! have no counterpart: the module ABI has no parameter export a
//! driver uses yet.

use core::cell::UnsafeCell;
use core::mem::MaybeUninit;
use core::sync::atomic::{AtomicBool, AtomicU32, AtomicU64, AtomicUsize, Ordering};

use crate::algs::{self, crypto_abi, dma_abi, ALGS};
use crate::amd_ccp::{variant_for, CCP_BAR, CCP_PCI_TABLE, CCP_REG_SPAN, PSP_PCI_TABLE};
use crate::engine::{DmaRegion, Engine, InitError, Platform, ACQUIRE_TIMEOUT_NS, CMD_TIMEOUT_NS};

/// CCPs one module instance binds.
pub const MAX_DEVICES: usize = 4;
/// The algorithms' priority (`CCP_CRA_PRIORITY`, the crypto API's
/// offload level).
pub const PRIORITY: u32 = 300;
/// Driver-name suffix (`<alg>-ccp`).
pub const SUFFIX: &str = "ccp";
/// The PCI match name.
pub const MATCH_NAME: &str = "ccp-module";

const AMD_VENDOR: u16 = 0x1022;
const PCI_CMD_MEM_SPACE: u16 = 1 << 1;
const PCI_CMD_BUS_MASTER: u16 = 1 << 2;
const PCI_CMD_INTX_DISABLE: u16 = 1 << 10;
const IDENTITY_LEN: usize = 16;
const DMA_ADDR_BITS: u32 = 48;

const EIO: i32 = -5;
const ENOMEM: i32 = -12;
const EBUSY: i32 = -16;
const ENODEV: i32 = -19;
const EINVAL: i32 = -22;
const ENOSPC: i32 = -28;

unsafe extern "C" {
    fn narf_register_pci_driver(
        name: *const u8,
        name_len: usize,
        vendor: u16,
        device: u16,
        probe: usize,
    ) -> i32;
    fn narf_printk(ptr: *const u8, len: usize) -> i32;
    fn narf_pci_enable(dev: u64, cmd_bits: u16) -> i32;
    fn narf_pci_identity(dev: u64, out: *mut u8, len: usize) -> i32;
    fn narf_bar_map(dev: u64, bar_idx: u8) -> u64;
    fn narf_bar_len(dev: u64, bar: u64, out_len: *mut u64) -> i32;
    fn narf_mmio_read32(dev: u64, bar: u64, off: u64, out: *mut u32) -> i32;
    fn narf_mmio_write32(dev: u64, bar: u64, off: u64, value: u32) -> i32;
    fn narf_dma_alloc_mapped(
        dev: u64,
        len: usize,
        addr_bits: u32,
        out_cpu: *mut usize,
        out_bus: *mut u64,
        out_len: *mut usize,
    ) -> u64;
    fn narf_dma_free(dev: u64, dma: u64) -> i32;
    fn narf_dma_retain_on_teardown(dev: u64, retain: u32) -> i32;
    fn narf_udelay(ns: u64) -> i32;
    fn narf_monotonic_ns() -> u64;
    fn narf_pci_register_remove(dev: u64, callback: usize, cookie: u64) -> i32;
    fn narf_pci_register_shutdown(dev: u64, callback: usize, cookie: u64) -> i32;
    fn narf_register_device_pm(dev: u64, callback: usize, cookie: u64) -> i32;
    fn narf_crypto_register_alg(
        version: u32,
        desc: *const u8,
        desc_len: usize,
        callback: usize,
        cookie: u64,
        out_handle: *mut u64,
    ) -> i32;
    fn narf_crypto_unregister_alg(handle: u64) -> i32;
    fn narf_hwrng_register(
        version: u32,
        name: *const u8,
        name_len: usize,
        quality: u32,
        callback: usize,
        cookie: u64,
    ) -> i32;
    fn narf_hwrng_unregister(name: *const u8, name_len: usize) -> i32;
    #[allow(clippy::too_many_arguments)]
    fn narf_dmaengine_register_memcpy(
        version: u32,
        dev: u64,
        name: *const u8,
        name_len: usize,
        channels: u32,
        max_segment: u64,
        callback: usize,
        cookie: u64,
        out_handle: *mut u64,
    ) -> i32;
    fn narf_dmaengine_unregister(handle: u64) -> i32;
}

// ── Host interface over the exports ─────────────────────────────────

/// BAR2 and DMA memory of one bound CCP, through the kernel.
#[derive(Copy, Clone, Debug)]
pub struct KabiPlatform {
    dev: u64,
    bar: u64,
}

impl Platform for KabiPlatform {
    fn read32(&self, off: u32) -> u32 {
        let mut v = 0u32;
        // SAFETY: `dev`/`bar` are this module's own binding; the kernel
        // checks ownership and bounds and fails a gone device.
        match unsafe { narf_mmio_read32(self.dev, self.bar, u64::from(off), &mut v) } {
            0 => v,
            _ => u32::MAX,
        }
    }

    fn write32(&self, off: u32, val: u32) {
        // SAFETY: as for `read32`.
        let _ = unsafe { narf_mmio_write32(self.dev, self.bar, u64::from(off), val) };
    }

    fn dma_alloc(&self, len: usize) -> Option<DmaRegion> {
        let (mut cpu, mut bus, mut got) = (0usize, 0u64, 0usize);
        // SAFETY: the three outputs are writable locals.
        let handle = unsafe {
            narf_dma_alloc_mapped(self.dev, len, DMA_ADDR_BITS, &mut cpu, &mut bus, &mut got)
        };
        (handle != 0 && cpu != 0).then_some(DmaRegion {
            cpu: cpu as *mut u8,
            bus,
            len: got,
            handle,
        })
    }

    fn dma_free(&self, region: DmaRegion) {
        // SAFETY: `region.handle` came from `dma_alloc` on this device;
        // the engine no longer touches the mapping.
        let _ = unsafe { narf_dma_free(self.dev, region.handle) };
    }

    fn now_ns(&self) -> u64 {
        // SAFETY: no arguments.
        unsafe { narf_monotonic_ns() }
    }

    fn delay_ns(&self, ns: u64) {
        // SAFETY: bounded busy-wait export.
        let _ = unsafe { narf_udelay(ns.clamp(1, 1_000_000_000)) };
    }
}

fn log(parts: &[&[u8]]) {
    let mut line = Line::new();
    for p in parts {
        line.push(p);
    }
    line.push(b"\n");
    let s = line.as_bytes();
    // SAFETY: `s` is a live buffer for the call.
    let _ = unsafe { narf_printk(s.as_ptr(), s.len()) };
}

/// A short text line built without an allocator.
struct Line {
    buf: [u8; 160],
    len: usize,
}

impl Line {
    const fn new() -> Self {
        Self {
            buf: [0; 160],
            len: 0,
        }
    }

    fn push(&mut self, s: &[u8]) {
        let n = s.len().min(self.buf.len() - self.len);
        self.buf[self.len..self.len + n].copy_from_slice(&s[..n]);
        self.len += n;
    }

    fn dec(&mut self, mut v: u64) {
        let mut d = [0u8; 20];
        let mut i = d.len();
        loop {
            i -= 1;
            d[i] = b'0' + (v % 10) as u8;
            v /= 10;
            if v == 0 {
                break;
            }
        }
        self.push(&d[i..]);
    }

    fn hex2(&mut self, v: u8) {
        const H: &[u8; 16] = b"0123456789abcdef";
        self.push(&[H[usize::from(v >> 4)], H[usize::from(v & 15)]]);
    }

    fn as_bytes(&self) -> &[u8] {
        &self.buf[..self.len]
    }
}

// ── Per-device state ────────────────────────────────────────────────

const FREE: u32 = 0;
const PROBING: u32 = 1;
const LIVE: u32 = 2;
const STOPPING: u32 = 3;
/// Stopped without its queues halting: the slot keeps its buffers
/// (retained past teardown) and is never reused.
const DEAD: u32 = 4;

struct Slot {
    token: AtomicU64,
    state: AtomicU32,
    /// Requests inside the engine.
    active: AtomicU32,
    /// `ccp-<ordinal>-rng`; 0 when no TRNG is registered.
    rng_ordinal: AtomicU32,
    /// The memcpy channel's registration handle; 0 when none.
    dma_handle: AtomicU64,
    /// Written once in `PROBING` by the probe that owns the slot, read
    /// in `LIVE` / `STOPPING`.
    eng: UnsafeCell<MaybeUninit<Engine<KabiPlatform>>>,
}

// SAFETY: `eng` is written only by the probe holding the slot in
// PROBING (token CAS) and released only by the teardown holding it in
// STOPPING with no request inside; everything else is atomics.
unsafe impl Sync for Slot {}

impl Slot {
    const fn new() -> Self {
        Self {
            token: AtomicU64::new(0),
            state: AtomicU32::new(FREE),
            active: AtomicU32::new(0),
            rng_ordinal: AtomicU32::new(0),
            dma_handle: AtomicU64::new(0),
            eng: UnsafeCell::new(MaybeUninit::uninit()),
        }
    }

    /// The engine.
    ///
    /// # Safety
    /// The slot is LIVE or STOPPING (the engine is initialised), and
    /// the caller is counted in `active` or is the teardown.
    unsafe fn engine(&self) -> &Engine<KabiPlatform> {
        // SAFETY: initialised per the contract; shared access only.
        unsafe { (*self.eng.get()).assume_init_ref() }
    }
}

static SLOTS: [Slot; MAX_DEVICES] = [const { Slot::new() }; MAX_DEVICES];
/// Linux `ccp_unit_ordinal`: every probed CCP gets the next number.
static ORDINAL: AtomicU32 = AtomicU32::new(0);
/// Round-robin start for requests.
static NEXT: AtomicUsize = AtomicUsize::new(0);
/// The algorithms are registered.
static ALGS_UP: AtomicBool = AtomicBool::new(false);
/// Registration handles, one per [`ALGS`] entry; 0 when not registered.
static ALG_HANDLES: [AtomicU64; ALGS.len()] = [const { AtomicU64::new(0) }; ALGS.len()];

fn reserve(token: u64) -> Result<usize, i32> {
    if token == 0 {
        return Err(EINVAL);
    }
    if SLOTS
        .iter()
        .any(|s| s.token.load(Ordering::Acquire) == token)
    {
        return Err(EBUSY);
    }
    for (i, s) in SLOTS.iter().enumerate() {
        if s.state
            .compare_exchange(FREE, PROBING, Ordering::AcqRel, Ordering::Acquire)
            .is_ok()
        {
            s.token.store(token, Ordering::Release);
            return Ok(i);
        }
    }
    Err(ENOSPC)
}

fn unreserve(i: usize) {
    SLOTS[i].token.store(0, Ordering::Release);
    SLOTS[i].state.store(FREE, Ordering::Release);
}

/// Run `f` on the engine of slot `i` if it is live.
fn with_slot<R>(i: usize, f: impl FnOnce(&Engine<KabiPlatform>) -> R) -> Option<R> {
    let s = SLOTS.get(i)?;
    s.active.fetch_add(1, Ordering::SeqCst);
    let r = if s.state.load(Ordering::SeqCst) == LIVE {
        // SAFETY: LIVE, and counted in `active` so teardown waits.
        Some(f(unsafe { s.engine() }))
    } else {
        None
    };
    s.active.fetch_sub(1, Ordering::SeqCst);
    r
}

/// Run `f` on any live engine, round-robin.
fn with_any<R>(f: impl FnOnce(&Engine<KabiPlatform>) -> R) -> Option<R> {
    let start = NEXT.fetch_add(1, Ordering::Relaxed);
    let mut f = Some(f);
    for k in 0..MAX_DEVICES {
        let i = (start + k) % MAX_DEVICES;
        if SLOTS[i].state.load(Ordering::Acquire) != LIVE {
            continue;
        }
        let r = with_slot(i, |e| f.take().map(|f| f(e)));
        if let Some(Some(r)) = r {
            return Some(r);
        }
    }
    None
}

fn any_live() -> bool {
    SLOTS
        .iter()
        .any(|s| s.state.load(Ordering::Acquire) == LIVE)
}

// ── Callbacks ───────────────────────────────────────────────────────

extern "C" fn alg_c(
    cookie: u64,
    op: u32,
    req: *const u8,
    req_len: usize,
    reply: *mut u8,
    reply_cap: usize,
    out_len: *mut usize,
) -> i32 {
    if !out_len.is_null() {
        // SAFETY: the kernel passes a writable usize.
        unsafe { out_len.write(0) };
    }
    with_any(|e| {
        // SAFETY: the kernel's call follows the `AlgCallback` contract.
        unsafe { algs::alg_callback(e, cookie, op, req, req_len, reply, reply_cap, out_len) }
    })
    .unwrap_or(ENODEV)
}

extern "C" fn rng_c(cookie: u64, buf: *mut u8, len: usize, _wait: u32) -> i64 {
    // ccp_trng_read does not wait either.
    with_slot(cookie as usize, |e| {
        // SAFETY: the kernel's call follows the `RngCallback` contract.
        unsafe { algs::rng_callback(e, buf, len) }
    })
    .unwrap_or(i64::from(ENODEV))
}

extern "C" fn memcpy_c(cookie: u64, ch: u32, dst: u64, src: u64, len: u64) -> i32 {
    with_slot(cookie as usize, |e| {
        algs::memcpy_callback(e, ch, dst, src, len)
    })
    .unwrap_or(ENODEV)
}

extern "C" fn remove_c(cookie: u64) -> i32 {
    if let Some(i) = usize::try_from(cookie).ok().filter(|&i| i < MAX_DEVICES) {
        teardown(i);
    }
    0
}

extern "C" fn shutdown_c(cookie: u64, _state: u32) -> i32 {
    // sp_pci_shutdown: quiesce the engine so no DMA outlives the kernel.
    remove_c(cookie)
}

/// `narf_register_device_pm` events.
const PM_SUSPEND: u32 = 1;
const PM_RESUME: u32 = 2;

/// `sp_pci_suspend` and `sp_pci_resume` of a function with a CCP.
extern "C" fn power_c(cookie: u64, event: u32, _arg: u32) -> i32 {
    let done = with_slot(cookie as usize, |e| match event {
        PM_SUSPEND => e.suspend(),
        PM_RESUME => {
            e.resume();
            true
        }
        // `shutdown_c` stops the engine.
        _ => true,
    });
    if done == Some(false) {
        EBUSY
    } else {
        0
    }
}

/// The same of a function with a PSP alone: `sp_suspend` has no work, and the
/// bus puts the function into D3.
extern "C" fn power_psp_c(_cookie: u64, _event: u32, _arg: u32) -> i32 {
    0
}

// Signature checks against the shared ABI.
const _: crypto_abi::AlgCallback = alg_c;
const _: crypto_abi::RngCallback = rng_c;
const _: dma_abi::MemcpyCallback = memcpy_c;

// ── Registration ────────────────────────────────────────────────────

/// Register every algorithm once; returns how many the kernel took.
fn register_algs() -> usize {
    if ALGS_UP.swap(true, Ordering::AcqRel) {
        return 0;
    }
    let mut ok = 0;
    for (i, spec) in ALGS.iter().enumerate() {
        let Some(d) = algs::desc(spec, SUFFIX, PRIORITY) else {
            continue;
        };
        let mut handle = 0u64;
        // SAFETY: `d` is a live `AlgDescV2` for the call; `alg_c` has the
        // `AlgCallback` signature and lives as long as the module.
        let rc = unsafe {
            narf_crypto_register_alg(
                crypto_abi::VERSION_2,
                (&d as *const crypto_abi::AlgDescV2).cast(),
                core::mem::size_of::<crypto_abi::AlgDescV2>(),
                alg_c as usize,
                i as u64,
                &mut handle,
            )
        };
        if rc == 0 {
            ALG_HANDLES[i].store(handle, Ordering::Release);
            ok += 1;
        }
    }
    ok
}

fn unregister_algs() {
    if !ALGS_UP.swap(false, Ordering::AcqRel) {
        return;
    }
    for h in &ALG_HANDLES {
        let handle = h.swap(0, Ordering::AcqRel);
        if handle != 0 {
            // SAFETY: a handle this module registered.
            let _ = unsafe { narf_crypto_unregister_alg(handle) };
        }
    }
}

/// `ccp-<n>-rng`.
fn rng_name(ordinal: u32) -> Line {
    let mut l = Line::new();
    l.push(b"ccp-");
    l.dec(u64::from(ordinal));
    l.push(b"-rng");
    l
}

fn register_rng(i: usize, ordinal: u32) -> bool {
    let name = rng_name(ordinal);
    let n = name.as_bytes();
    // SAFETY: `n` is live for the call; `rng_c` has the `RngCallback`
    // signature.
    let rc = unsafe {
        narf_hwrng_register(
            crypto_abi::VERSION,
            n.as_ptr(),
            n.len(),
            0,
            rng_c as usize,
            i as u64,
        )
    };
    if rc == 0 {
        SLOTS[i].rng_ordinal.store(ordinal, Ordering::Release);
    }
    rc == 0
}

/// `ccp-bb:dd.f`, as the built-in driver names the device.
fn dma_name(id: &[u8; IDENTITY_LEN]) -> Line {
    let mut l = Line::new();
    l.push(b"ccp-");
    l.hex2(id[14]);
    l.push(b":");
    l.hex2(id[15] >> 3);
    l.push(b".");
    l.dec(u64::from(id[15] & 7));
    l
}

fn register_dma(i: usize, dev: u64, id: &[u8; IDENTITY_LEN]) -> bool {
    let name = dma_name(id);
    let n = name.as_bytes();
    let mut handle = 0u64;
    // SAFETY: `n` is live for the call; `memcpy_c` has the
    // `MemcpyCallback` signature.
    let rc = unsafe {
        narf_dmaengine_register_memcpy(
            dma_abi::VERSION,
            dev,
            n.as_ptr(),
            n.len(),
            1,
            u64::from(u32::MAX),
            memcpy_c as usize,
            i as u64,
            &mut handle,
        )
    };
    if rc == 0 {
        SLOTS[i].dma_handle.store(handle, Ordering::Release);
    }
    rc == 0
}

// ── Probe ───────────────────────────────────────────────────────────

extern "C" fn probe_c(dev: u64, _reserved: u64) -> i32 {
    let mut id = [0u8; IDENTITY_LEN];
    // SAFETY: `id` is a writable buffer of the length passed.
    if unsafe { narf_pci_identity(dev, id.as_mut_ptr(), id.len()) } != 0 {
        return ENODEV;
    }
    let vendor = u16::from_le_bytes([id[0], id[1]]);
    let device = u16::from_le_bytes([id[2], id[3]]);
    if vendor != AMD_VENDOR {
        return ENODEV;
    }
    if PSP_PCI_TABLE.contains(&(vendor, device)) {
        // SAFETY: `power_psp_c` has the callback signature and lives as long
        // as the module; `dev` is the token this probe was called with.
        return unsafe { narf_register_device_pm(dev, power_psp_c as usize, 0) };
    }
    let Some(variant) = variant_for(device) else {
        return ENODEV;
    };
    // ccp_alloc_struct numbers every CCP, usable or not.
    let ordinal = ORDINAL.fetch_add(1, Ordering::Relaxed) + 1;
    let i = match reserve(dev) {
        Ok(i) => i,
        Err(e) => return e,
    };
    let rc = bring_up(i, dev, &id, variant, ordinal);
    if rc != 0 {
        unreserve(i);
    }
    rc
}

fn bring_up(
    i: usize,
    dev: u64,
    id: &[u8; IDENTITY_LEN],
    variant: crate::amd_ccp::Variant,
    ordinal: u32,
) -> i32 {
    let name = dma_name(id);
    let cmd = PCI_CMD_MEM_SPACE | PCI_CMD_BUS_MASTER | PCI_CMD_INTX_DISABLE;
    // SAFETY: `dev` is the token this probe was called with.
    if unsafe { narf_pci_enable(dev, cmd) } != 0 {
        return EIO;
    }
    // SAFETY: BAR2 belongs to `dev`; mapping it has no side effect.
    let bar = unsafe { narf_bar_map(dev, CCP_BAR) };
    if bar == 0 {
        return EIO;
    }
    let mut len = 0u64;
    // SAFETY: `len` is a writable local.
    if unsafe { narf_bar_len(dev, bar, &mut len) } != 0 || len < CCP_REG_SPAN {
        return ENODEV;
    }
    let eng = match Engine::init(KabiPlatform { dev, bar }, variant) {
        Ok(e) => e,
        Err(e) => {
            let why: &[u8] = match e {
                InitError::NoAccess => b"unable to access the CCP; firmware may be blocking it",
                InitError::NoQueues => b"CCP not usable (no queues)",
                InitError::NoLsb => b"CCP not usable (no LSB region)",
                InitError::NoMemory => b"CCP not usable (no DMA memory)",
            };
            log(&[b"  ", name.as_bytes(), b": ", why]);
            return if e == InitError::NoMemory {
                ENOMEM
            } else {
                ENODEV
            };
        }
    };
    let s = &SLOTS[i];
    // SAFETY: the slot is PROBING and owned by this probe; nothing
    // reads `eng` before the LIVE store below.
    unsafe { (*s.eng.get()).write(eng) };
    // The queues point at the engine's buffers from here on: keep them
    // past a teardown that finds the hardware still running.
    // SAFETY: own device.
    let _ = unsafe { narf_dma_retain_on_teardown(dev, 1) };
    // SAFETY: just written, and still exclusively ours.
    let e = unsafe { s.engine() };
    let dma_ok = e.memcpy_selftest();
    let queues = e.queue_count();
    s.state.store(LIVE, Ordering::SeqCst);

    // SAFETY: `remove_c` / `shutdown_c` have the kernel's callback
    // signatures and live as long as the module.
    unsafe {
        let _ = narf_pci_register_remove(dev, remove_c as usize, i as u64);
        let _ = narf_pci_register_shutdown(dev, shutdown_c as usize, i as u64);
        let _ = narf_register_device_pm(dev, power_c as usize, i as u64);
    }
    let algs = register_algs();
    let rng = register_rng(i, ordinal);
    let dma = dma_ok && register_dma(i, dev, id);

    let mut l = Line::new();
    l.push(b"  ");
    l.push(name.as_bytes());
    l.push(match variant {
        crate::amd_ccp::Variant::V5a => b": CCP V5a (module), ",
        crate::amd_ccp::Variant::V5b => b": CCP V5b (module), ",
    });
    l.dec(queues as u64);
    l.push(b" queues, polled, ");
    l.dec(algs as u64);
    l.push(b" algorithms queued for self-test, dma memcpy ");
    l.push(if dma { b"on" } else { b"off" });
    l.push(b", hwrng ");
    if rng {
        l.push(rng_name(ordinal).as_bytes());
    } else {
        l.push(b"off");
    }
    log(&[l.as_bytes()]);
    0
}

// ── Teardown ────────────────────────────────────────────────────────

/// Stop slot `i` (`sp_pci_remove` → `ccp5_destroy`).
fn teardown(i: usize) {
    let s = &SLOTS[i];
    if s.state
        .compare_exchange(LIVE, STOPPING, Ordering::SeqCst, Ordering::SeqCst)
        .is_err()
    {
        return;
    }
    let dev = s.token.load(Ordering::Acquire);
    // Registrations first, so nothing new is routed here.
    let ordinal = s.rng_ordinal.swap(0, Ordering::AcqRel);
    if ordinal != 0 {
        let name = rng_name(ordinal);
        let n = name.as_bytes();
        // SAFETY: `n` is live for the call.
        let _ = unsafe { narf_hwrng_unregister(n.as_ptr(), n.len()) };
    }
    let dma = s.dma_handle.swap(0, Ordering::AcqRel);
    if dma != 0 {
        // SAFETY: a handle this module registered.
        let _ = unsafe { narf_dmaengine_unregister(dma) };
    }
    if !any_live() {
        unregister_algs();
    }
    // SAFETY: STOPPING keeps the engine initialised; teardown only
    // shares it with the requests draining below.
    let e = unsafe { s.engine() };
    // Requests already inside finish (each command is bounded).
    let deadline = e
        .platform()
        .now_ns()
        .saturating_add(ACQUIRE_TIMEOUT_NS + 2 * CMD_TIMEOUT_NS);
    while s.active.load(Ordering::SeqCst) != 0 && e.platform().now_ns() < deadline {
        e.platform().delay_ns(10_000);
    }
    let drained = s.active.load(Ordering::SeqCst) == 0;
    if drained && e.stop() {
        // SAFETY: no request is inside and `stop` holds every queue:
        // the engine is ours alone.
        unsafe { (*s.eng.get()).assume_init_mut() }.release();
        // SAFETY: own device; its queues are halted.
        let _ = unsafe { narf_dma_retain_on_teardown(dev, 0) };
        unreserve(i);
    } else {
        // A request still inside or a queue that would not stop: keep
        // the buffers (retained past teardown) and the slot, since the
        // hardware may still write them.
        s.state.store(DEAD, Ordering::Release);
    }
}

/// Register the PCI match entries for every v5 CCP and for the PSPs without
/// one (`sp_pci_table`).
pub fn register() -> i32 {
    // Not the built-in driver's "ccp": the bus keys matches by name and
    // id, so a shared name would replace the built-in rows on load and
    // take its bound devices with them on unload.
    const NAME: &[u8] = MATCH_NAME.as_bytes();
    for &(vendor, device) in CCP_PCI_TABLE.iter().chain(PSP_PCI_TABLE) {
        // SAFETY: `NAME` is 'static; `probe_c` has the `ModuleProbeFn`
        // signature and lives as long as the module.
        let rc = unsafe {
            narf_register_pci_driver(NAME.as_ptr(), NAME.len(), vendor, device, probe_c as usize)
        };
        if rc != 0 {
            // All rows or none (`pci_register_driver`): a failed init
            // makes the loader withdraw the rows already registered.
            return rc;
        }
    }
    0
}

/// Module exit: stop every bound CCP, then drop whatever registration
/// is left (the unload sweep would too).
pub fn exit() {
    for i in 0..MAX_DEVICES {
        teardown(i);
    }
    unregister_algs();
}
