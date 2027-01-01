// SPDX-License-Identifier: GPL-2.0-or-later
// SPDX-FileCopyrightText: NARF contributors
// Linux kernel credits: see LICENSES.md.

//! Loadable-module registration + datapath path for e1000.
//!
//! This is the proof that a `.ko` can *drive* real hardware through the device
//! datapath C-ABI, not merely register. When a matching device is probed, the
//! kernel installs a per-device context (cap + BAR/DMA handles) and calls
//! [`probe_c`], which — using only KSYMTAB exports — enables the device, maps
//! BAR0, resets the controller, installs copy-mode DMA rings, registers an
//! Ethernet interface, and drives RX/TX from task-context IRQ/poller callbacks
//! in the operator-selected isolation domain.
//!
//! A module build links ONLY these KSYMTAB imports — no kernel crates — so the
//! `.ko`'s undefined-symbol set stays within the exported ABI (cargo narf's `nm -u`
//! gate enforces it).
//!
//! A system sleep stops the port and arms the wake-up filters as the built-in
//! driver does (`e1000_wol.rs`); resume resets the controller and builds the
//! rings again (`__e1000_shutdown`, `e1000_resume`).

use core::sync::atomic::{AtomicBool, AtomicU32, AtomicU64, Ordering};

use crate::sleep;
use crate::wake::{self, WakeOnLan};

/// Wake-on-LAN of a classic 8254x, as the built-in driver has it.
#[path = "e1000_wol.rs"]
mod wol;

/// Intel.
const E1000_VENDOR: u16 = 0x8086;
/// 82540EM — QEMU's default e1000.
const E1000_DEV_82540EM: u16 = 0x100E;
/// Boards of the built-in driver that `wol` treats in a way of their own.
const E1000_DEV_82544GC: u16 = 0x100C;
const E1000_DEV_82545EM: u16 = 0x100F;

// e1000 register offsets and legacy descriptor bits. This deliberately mirrors
// the built-in driver's minimal 82540 path without importing its Rust ABI.
const E1000_CTRL: u64 = 0x0000;
const E1000_STATUS: u64 = 0x0008;
const E1000_ICR: u64 = 0x00C0;
const E1000_IMS: u64 = 0x00D0;
const E1000_IMC: u64 = 0x00D8;
const E1000_RCTL: u64 = 0x0100;
const E1000_TCTL: u64 = 0x0400;
const E1000_RDBAL: u64 = 0x2800;
const E1000_RDBAH: u64 = 0x2804;
const E1000_RDLEN: u64 = 0x2808;
const E1000_RDH: u64 = 0x2810;
const E1000_RDT: u64 = 0x2818;
const E1000_TDBAL: u64 = 0x3800;
const E1000_TDBAH: u64 = 0x3804;
const E1000_TDLEN: u64 = 0x3808;
const E1000_TDH: u64 = 0x3810;
const E1000_TDT: u64 = 0x3818;
const E1000_RAL0: u64 = 0x5400;
const E1000_RAH0: u64 = 0x5404;

// The names of the built-in driver, for `wol`.
use self::{E1000_CTRL as REG_CTRL, E1000_RCTL as REG_RCTL, E1000_STATUS as REG_STATUS};

const RAH_AV: u32 = 1 << 31;

const CTRL_SLU: u32 = 1 << 6;
const CTRL_RST: u32 = 1 << 26;
const TCTL_EN: u32 = 1 << 1;
const TCTL_PSP: u32 = 1 << 3;
const RCTL_EN: u32 = 1 << 1;
const RCTL_UPE: u32 = 1 << 3;
const RCTL_MPE: u32 = 1 << 4;
const RCTL_BAM: u32 = 1 << 15;
const RCTL_SECRC: u32 = 1 << 26;
/// The receive word without its enable bit: this datapath takes every frame.
const RCTL_CONFIG: u32 = RCTL_UPE | RCTL_MPE | RCTL_BAM | RCTL_SECRC;
const RXD_STAT_DD: u8 = 1 << 0;
const RXD_STAT_EOP: u8 = 1 << 1;
const TXD_CMD_EOP: u8 = 1 << 0;
const TXD_CMD_IFCS: u8 = 1 << 1;
const TXD_CMD_RS: u8 = 1 << 3;
const TXD_STAT_DD: u8 = 1 << 0;
const IMS_DEFAULT: u32 = (1 << 7) | (1 << 6) | (1 << 4) | (1 << 2) | (1 << 0);

const TX_RING_LEN: usize = 8;
const RX_RING_LEN: usize = 256;
const DMA_BUF_LEN: usize = 2048;
const DESC_LEN: usize = 16;

// Module builds have no allocator: retain up to 32 independent device states.
// Slots are never recycled while module text is live, including failed probes,
// so an old callback cannot resolve to a replacement device's DMA buffers.
const MAX_DEVICES: usize = 32;

struct DeviceState {
    dev_token: AtomicU64,
    bar0: AtomicU64,
    tx_ring: AtomicU64,
    rx_ring: AtomicU64,
    ifindex: AtomicU32,
    tx_tail: AtomicU32,
    rx_head: AtomicU32,
    tx_busy: AtomicBool,
    /// Held by the one `datapath_poll` running RX or a controller reset.
    rx_busy: AtomicBool,
    ready: AtomicBool,
    /// A TX descriptor never completed: the next `datapath_poll` resets
    /// the controller and rebuilds the rings (Linux `e1000_tx_timeout`
    /// scheduling `e1000_reset_task`).
    reset_pending: AtomicBool,
    /// MSI-X vector bound and IMS armed at probe; a reset re-arms it.
    irq_armed: AtomicBool,
    /// Receive address the probe read back after reset, restored after a
    /// recovery reset (Linux `e1000_init_hw` -> `e1000_init_rx_addrs`).
    ral: AtomicU32,
    rah: AtomicU32,
    /// Between the suspend and the resume of a system sleep.
    asleep: AtomicBool,
    /// `device_can_wakeup`, the filters that the EEPROM asks for
    /// (`eeprom_wol`) and the ones to arm (`wol`).
    can_wake: AtomicBool,
    eeprom_wol: AtomicU32,
    wufc: AtomicU32,
    tx_bufs: [AtomicU64; TX_RING_LEN],
    tx_addrs: [AtomicU64; TX_RING_LEN],
    rx_bufs: [AtomicU64; RX_RING_LEN],
    rx_addrs: [AtomicU64; RX_RING_LEN],
}

impl DeviceState {
    const fn new() -> Self {
        Self {
            dev_token: AtomicU64::new(0),
            bar0: AtomicU64::new(0),
            tx_ring: AtomicU64::new(0),
            rx_ring: AtomicU64::new(0),
            ifindex: AtomicU32::new(0),
            tx_tail: AtomicU32::new(0),
            rx_head: AtomicU32::new(0),
            tx_busy: AtomicBool::new(false),
            rx_busy: AtomicBool::new(false),
            ready: AtomicBool::new(false),
            reset_pending: AtomicBool::new(false),
            irq_armed: AtomicBool::new(false),
            ral: AtomicU32::new(0),
            rah: AtomicU32::new(0),
            asleep: AtomicBool::new(false),
            can_wake: AtomicBool::new(false),
            eeprom_wol: AtomicU32::new(0),
            wufc: AtomicU32::new(0),
            tx_bufs: [const { AtomicU64::new(0) }; TX_RING_LEN],
            tx_addrs: [const { AtomicU64::new(0) }; TX_RING_LEN],
            rx_bufs: [const { AtomicU64::new(0) }; RX_RING_LEN],
            rx_addrs: [const { AtomicU64::new(0) }; RX_RING_LEN],
        }
    }
}

static DEVICES: [DeviceState; MAX_DEVICES] = [const { DeviceState::new() }; MAX_DEVICES];

fn device_state(token: u64) -> Option<&'static DeviceState> {
    if token == 0 {
        return None;
    }
    DEVICES
        .iter()
        .find(|state| state.dev_token.load(Ordering::Acquire) == token)
}

fn reserve_device(token: u64) -> Result<&'static DeviceState, i32> {
    if token == 0 {
        return Err(-22);
    }
    for state in &DEVICES {
        match state
            .dev_token
            .compare_exchange(0, token, Ordering::AcqRel, Ordering::Acquire)
        {
            Ok(_) => return Ok(state),
            Err(existing) if existing == token => return Err(-16),
            Err(_) => {}
        }
    }
    Err(-28) // ENOSPC, without disturbing any bound device.
}

// PCI command-register bits.
const PCI_CMD_MEM_SPACE: u16 = 1 << 1;
const PCI_CMD_BUS_MASTER: u16 = 1 << 2;

unsafe extern "C" {
    /// KSYMTAB export (`modules/src/kabi.rs`). `probe` is a `ModuleProbeFn`
    /// address: `extern "C" fn(dev_token: u64, reserved: u64) -> i32`.
    fn narf_register_pci_driver(
        name: *const u8,
        name_len: usize,
        vendor: u16,
        device: u16,
        probe: usize,
    ) -> i32;
    fn narf_printk(ptr: *const u8, len: usize) -> i32;
    fn narf_pci_enable(dev: u64, cmd_bits: u16) -> i32;
    fn narf_bar_map(dev: u64, bar_idx: u8) -> u64;
    fn narf_mmio_read32(dev: u64, bar: u64, off: u64, out: *mut u32) -> i32;
    fn narf_mmio_write32(dev: u64, bar: u64, off: u64, value: u32) -> i32;
    fn narf_mmio_wait32(
        dev: u64,
        bar: u64,
        off: u64,
        mask: u32,
        expected: u32,
        timeout_ns: u64,
    ) -> i32;
    fn narf_dma_alloc(dev: u64, len: usize) -> u64;
    fn narf_dma_addr(dev: u64, dma: u64, off: u64, out: *mut u64) -> i32;
    fn narf_dma_write(dev: u64, dma: u64, off: u64, src: *const u8, len: usize) -> i32;
    fn narf_dma_read(dev: u64, dma: u64, off: u64, dst: *mut u8, len: usize) -> i32;
    fn narf_dma_wait8(dev: u64, dma: u64, off: u64, mask: u8, expected: u8, timeout_ns: u64)
        -> i32;
    fn narf_dma_free(dev: u64, dma: u64) -> i32;
    fn narf_msix_enable(dev: u64) -> i32;
    fn narf_msix_claim(dev: u64, out_vector: *mut u16) -> i32;
    fn narf_irq_set_handler(dev: u64, vector: u16, callback: usize, cookie: u64) -> i32;
    fn narf_spawn_poller(dev: u64, callback: usize, cookie: u64) -> i32;
    fn narf_netif_register_with_context(
        dev: u64,
        mac: *const u8,
        tx_callback: usize,
        out_ifindex: *mut u32,
    ) -> i32;
    fn narf_netif_unregister(dev: u64, ifindex: u32) -> i32;
    fn narf_netif_rx(dev: u64, ifindex: u32, frame: *mut u8, len: usize) -> i32;
    fn narf_dma_retain_on_teardown(dev: u64, retain: u32) -> i32;
}

fn log(msg: &str) {
    // SAFETY: `msg` is a live `&str` for the call's duration.
    unsafe {
        let _ = narf_printk(msg.as_ptr(), msg.len());
    }
}

fn mmio_read(dev: u64, bar: u64, off: u64) -> Result<u32, i32> {
    let mut value = 0u32;
    // SAFETY: callers use register offsets from the e1000 BAR0 map; the kernel
    // validates the opaque context and BAR bounds.
    let rc = unsafe { narf_mmio_read32(dev, bar, off, &mut value) };
    if rc == 0 {
        Ok(value)
    } else {
        Err(rc)
    }
}

fn mmio_write(dev: u64, bar: u64, off: u64, value: u32) -> Result<(), i32> {
    // SAFETY: same BAR ownership/bounds contract as `mmio_read`.
    let rc = unsafe { narf_mmio_write32(dev, bar, off, value) };
    if rc == 0 {
        Ok(())
    } else {
        Err(rc)
    }
}

fn dma_address(dev: u64, handle: u64) -> Result<u64, i32> {
    let mut address = 0u64;
    // SAFETY: `handle` was allocated for `dev`; output is a writable local.
    let rc = unsafe { narf_dma_addr(dev, handle, 0, &mut address) };
    if rc == 0 && address != 0 {
        Ok(address)
    } else {
        Err(if rc == 0 { -5 } else { rc })
    }
}

fn rx_descriptor(address: u64) -> [u8; DESC_LEN] {
    let mut desc = [0u8; DESC_LEN];
    desc[..8].copy_from_slice(&address.to_le_bytes());
    desc
}

fn tx_descriptor(address: u64, len: usize) -> [u8; DESC_LEN] {
    let mut desc = [0u8; DESC_LEN];
    desc[..8].copy_from_slice(&address.to_le_bytes());
    desc[8..10].copy_from_slice(&(len as u16).to_le_bytes());
    desc[11] = TXD_CMD_EOP | TXD_CMD_IFCS | TXD_CMD_RS;
    desc
}

fn init_dma_rings(state: &DeviceState, dev: u64, bar: u64) -> Result<(), i32> {
    // e1000 requires TDLEN/RDLEN to be 128-byte multiples. A page-sized
    // allocation keeps both rings naturally aligned and leaves growth room.
    // SAFETY: allocations are retained by the device context until teardown.
    let tx_ring = unsafe { narf_dma_alloc(dev, 4096) };
    // SAFETY: same.
    let rx_ring = unsafe { narf_dma_alloc(dev, 4096) };
    if tx_ring == 0 || rx_ring == 0 {
        return Err(-12);
    }
    let tx_ring_addr = dma_address(dev, tx_ring)?;
    let rx_ring_addr = dma_address(dev, rx_ring)?;

    for slot in 0..TX_RING_LEN {
        // SAFETY: one persistent buffer per descriptor slot.
        let buffer = unsafe { narf_dma_alloc(dev, DMA_BUF_LEN) };
        if buffer == 0 {
            return Err(-12);
        }
        let address = dma_address(dev, buffer)?;
        state.tx_bufs[slot].store(buffer, Ordering::Relaxed);
        state.tx_addrs[slot].store(address, Ordering::Relaxed);
    }

    for slot in 0..RX_RING_LEN {
        // SAFETY: one persistent receive buffer per descriptor slot.
        let buffer = unsafe { narf_dma_alloc(dev, DMA_BUF_LEN) };
        if buffer == 0 {
            return Err(-12);
        }
        let address = dma_address(dev, buffer)?;
        let desc = rx_descriptor(address);
        // SAFETY: the descriptor range lies inside the 4-KiB ring allocation.
        if unsafe {
            narf_dma_write(
                dev,
                rx_ring,
                (slot * DESC_LEN) as u64,
                desc.as_ptr(),
                desc.len(),
            )
        } != 0
        {
            return Err(-5);
        }
        state.rx_bufs[slot].store(buffer, Ordering::Relaxed);
        state.rx_addrs[slot].store(address, Ordering::Relaxed);
    }

    program_rings(dev, bar, tx_ring_addr, rx_ring_addr)?;

    state.tx_ring.store(tx_ring, Ordering::Relaxed);
    state.rx_ring.store(rx_ring, Ordering::Relaxed);
    state.tx_tail.store(0, Ordering::Relaxed);
    state.rx_head.store(0, Ordering::Relaxed);
    Ok(())
}

/// Point the controller at the rings from slot 0 and enable both units
/// (Linux `e1000_configure_tx`, `e1000_setup_rctl`, `e1000_configure_rx`).
/// Shared by probe and the TX-timeout reset so both program the same rings.
fn program_rings(dev: u64, bar: u64, tx_ring_addr: u64, rx_ring_addr: u64) -> Result<(), i32> {
    mmio_write(dev, bar, E1000_TDBAL, tx_ring_addr as u32)?;
    mmio_write(dev, bar, E1000_TDBAH, (tx_ring_addr >> 32) as u32)?;
    mmio_write(dev, bar, E1000_TDLEN, (TX_RING_LEN * DESC_LEN) as u32)?;
    mmio_write(dev, bar, E1000_TDH, 0)?;
    mmio_write(dev, bar, E1000_TDT, 0)?;
    mmio_write(dev, bar, E1000_TCTL, TCTL_EN | TCTL_PSP)?;

    mmio_write(dev, bar, E1000_RDBAL, rx_ring_addr as u32)?;
    mmio_write(dev, bar, E1000_RDBAH, (rx_ring_addr >> 32) as u32)?;
    mmio_write(dev, bar, E1000_RDLEN, (RX_RING_LEN * DESC_LEN) as u32)?;
    mmio_write(dev, bar, E1000_RDH, 0)?;
    mmio_write(dev, bar, E1000_RDT, (RX_RING_LEN - 1) as u32)?;
    mmio_write(dev, bar, E1000_RCTL, RCTL_EN | RCTL_CONFIG)
}

/// Recover from a TX descriptor that never completed (Linux
/// `e1000_tx_timeout` -> `e1000_reset_task` -> `e1000_reinit_locked`:
/// `e1000_down` stops both units and cleans the rings, `e1000_reset`
/// resets the MAC, `e1000_up` reconfigures and refills them). Runs from
/// `datapath_poll` with both `tx_busy` and `rx_busy` held, so no TX post or
/// RX walk touches a ring while it is rebuilt. The persistent DMA buffers
/// are kept; only descriptors, registers and cursors start over.
fn reset_controller(state: &DeviceState, dev: u64, bar: u64) -> Result<(), i32> {
    let tx_ring = state.tx_ring.load(Ordering::Acquire);
    let rx_ring = state.rx_ring.load(Ordering::Acquire);
    if tx_ring == 0 || rx_ring == 0 {
        return Err(-19);
    }
    let tx_ring_addr = dma_address(dev, tx_ring)?;
    let rx_ring_addr = dma_address(dev, rx_ring)?;

    // Stop both units and give in-flight DMA its drain window before the
    // reset, as `exit` does.
    quiesce_device(dev, bar)?;
    mmio_write(dev, bar, E1000_CTRL, CTRL_RST)?;
    // SAFETY: CTRL.RST is the documented self-clearing reset bit.
    let rc = unsafe { narf_mmio_wait32(dev, bar, E1000_CTRL, CTRL_RST, 0, 100_000_000) };
    if rc != 0 {
        return Err(-110);
    }
    mmio_write(dev, bar, E1000_IMC, u32::MAX)?;
    let _ = mmio_read(dev, bar, E1000_ICR);
    mmio_write(dev, bar, E1000_RAL0, state.ral.load(Ordering::Relaxed))?;
    mmio_write(
        dev,
        bar,
        E1000_RAH0,
        state.rah.load(Ordering::Relaxed) | RAH_AV,
    )?;

    // Clean the TX ring: no descriptor (and no stale DD) survives.
    let empty = [0u8; DESC_LEN];
    for slot in 0..TX_RING_LEN {
        // SAFETY: the descriptor range lies inside the 4-KiB ring allocation.
        if unsafe {
            narf_dma_write(
                dev,
                tx_ring,
                (slot * DESC_LEN) as u64,
                empty.as_ptr(),
                DESC_LEN,
            )
        } != 0
        {
            return Err(-5);
        }
    }
    // Re-arm every RX descriptor with its slot's persistent buffer.
    for (slot, address) in state.rx_addrs.iter().enumerate() {
        let desc = rx_descriptor(address.load(Ordering::Relaxed));
        // SAFETY: the descriptor range lies inside the 4-KiB ring allocation.
        if unsafe {
            narf_dma_write(
                dev,
                rx_ring,
                (slot * DESC_LEN) as u64,
                desc.as_ptr(),
                DESC_LEN,
            )
        } != 0
        {
            return Err(-5);
        }
    }
    state.tx_tail.store(0, Ordering::Relaxed);
    state.rx_head.store(0, Ordering::Relaxed);
    program_rings(dev, bar, tx_ring_addr, rx_ring_addr)?;

    let ctrl = mmio_read(dev, bar, E1000_CTRL)?;
    mmio_write(dev, bar, E1000_CTRL, ctrl | CTRL_SLU)?;
    if state.irq_armed.load(Ordering::Acquire) {
        mmio_write(dev, bar, E1000_IMS, IMS_DEFAULT)?;
    }
    Ok(())
}

/// Run a pending TX-timeout reset if both datapath owners can be claimed;
/// otherwise leave it pending for the next poll. The device stays not-ready
/// (TX refused, RX not walked) until a reset succeeds. A failed reset
/// returns its errno, which retires the periodic poller: the controller
/// did not come back, as when Linux `e1000_reinit_locked` fails.
fn service_reset(state: &DeviceState, dev: u64, bar: u64) -> i32 {
    if state
        .tx_busy
        .compare_exchange(false, true, Ordering::AcqRel, Ordering::Acquire)
        .is_err()
    {
        return 0;
    }
    let rc = match reset_controller(state, dev, bar) {
        Ok(()) => {
            state.reset_pending.store(false, Ordering::Release);
            state.ready.store(true, Ordering::Release);
            log("e1000(.ko): TX timeout, controller reset and rings rebuilt\n");
            0
        }
        Err(errno) => {
            state.reset_pending.store(false, Ordering::Release);
            log("e1000(.ko): TX timeout reset failed; datapath stays down\n");
            errno
        }
    };
    state.tx_busy.store(false, Ordering::Release);
    rc
}

fn transmit_frame(state: &DeviceState, frame: &[u8]) -> i32 {
    if frame.is_empty() || frame.len() > 1518 || !state.ready.load(Ordering::Acquire) {
        return -90; // -EMSGSIZE / not ready
    }
    if state
        .tx_busy
        .compare_exchange(false, true, Ordering::AcqRel, Ordering::Acquire)
        .is_err()
    {
        return -11; // -EAGAIN
    }
    // Re-check under `tx_busy`: a timeout, a reset or a system sleep may have
    // closed the datapath after the unlocked check above.
    if state.asleep.load(Ordering::Acquire) {
        state.tx_busy.store(false, Ordering::Release);
        return -100; // -ENETDOWN
    }
    if !state.ready.load(Ordering::Acquire) {
        state.tx_busy.store(false, Ordering::Release);
        return -90;
    }
    let rc = transmit_frame_locked(state, frame);
    state.tx_busy.store(false, Ordering::Release);
    rc
}

fn transmit_frame_locked(state: &DeviceState, frame: &[u8]) -> i32 {
    let dev = state.dev_token.load(Ordering::Acquire);
    let bar = state.bar0.load(Ordering::Acquire);
    let ring = state.tx_ring.load(Ordering::Acquire);
    let tail = state.tx_tail.load(Ordering::Relaxed) as usize % TX_RING_LEN;
    let buffer = state.tx_bufs[tail].load(Ordering::Relaxed);
    let address = state.tx_addrs[tail].load(Ordering::Relaxed);
    if dev == 0 || bar == 0 || ring == 0 || buffer == 0 || address == 0 {
        return -19;
    }
    // SAFETY: frame is borrowed for this callback; the DMA destination is the
    // persistent buffer assigned to `tail`.
    if unsafe { narf_dma_write(dev, buffer, 0, frame.as_ptr(), frame.len()) } != 0 {
        return -5;
    }
    let desc = tx_descriptor(address, frame.len());
    let desc_off = (tail * DESC_LEN) as u64;
    // SAFETY: `tail` is bounded by the ring length.
    if unsafe { narf_dma_write(dev, ring, desc_off, desc.as_ptr(), desc.len()) } != 0 {
        return -5;
    }
    let next = ((tail + 1) % TX_RING_LEN) as u32;
    if mmio_write(dev, bar, E1000_TDT, next).is_err() {
        return -5;
    }
    // SAFETY: byte 12 is the device-owned legacy TX descriptor status. The
    // kernel bridge supplies the responsive, deadline-bounded wait loop.
    let waited = unsafe {
        narf_dma_wait8(
            dev,
            ring,
            desc_off + 12,
            TXD_STAT_DD,
            TXD_STAT_DD,
            250_000_000,
        )
    };
    if waited != 0 {
        // The device holds a descriptor it never completed: close the
        // datapath and hand recovery to the next `datapath_poll`, which
        // resets the controller (Linux `e1000_tx_timeout` schedules
        // `e1000_reset_task` instead of giving up on the interface).
        // Flag before closing: a poll that sees the datapath closed then
        // also sees the reset it owes, rather than retiring the poller.
        state.reset_pending.store(true, Ordering::Release);
        state.ready.store(false, Ordering::Release);
        return waited;
    }
    state.tx_tail.store(next, Ordering::Release);
    0
}

extern "C" fn net_tx(dev_token: u64, frame: *const u8, len: usize) -> i32 {
    if frame.is_null() {
        return -22;
    }
    let Some(state) = device_state(dev_token) else {
        return -19;
    };
    // SAFETY: the kernel net bridge borrows exactly `len` readable bytes for
    // this synchronous callback and retains ownership.
    transmit_frame(state, unsafe { core::slice::from_raw_parts(frame, len) })
}

fn poll_receive(state: &DeviceState, dev: u64, bar: u64) -> i32 {
    let ring = state.rx_ring.load(Ordering::Acquire);
    let ifindex = state.ifindex.load(Ordering::Acquire);
    if ring == 0 || ifindex == 0 {
        return -19;
    }
    // DMA initializes exactly the prefix handed to the network stack. Avoid
    // clearing all 2 KiB here: compiler lowering would otherwise require a
    // `memset` relocation from module text.
    let mut frame = core::mem::MaybeUninit::<[u8; DMA_BUF_LEN]>::uninit();
    let frame_ptr = frame.as_mut_ptr().cast::<u8>();
    for _ in 0..RX_RING_LEN {
        let head = state.rx_head.load(Ordering::Relaxed) as usize % RX_RING_LEN;
        // DD first, as one byte load. The 16-byte copy below is a `memcpy`
        // whose load order is unspecified; taken while the device may still
        // be completing the slot it can pair a fresh DD with the armed
        // slot's length. Copy the descriptor only once DD says it is whole
        // (Linux: DD test, `dma_rmb()`, then the rest).
        let mut status = 0u8;
        // SAFETY: byte 12 of the descriptor slot is inside the retained
        // ring; `status` is one writable byte.
        if unsafe { narf_dma_read(dev, ring, (head * DESC_LEN + 12) as u64, &mut status, 1) } != 0 {
            return -5;
        }
        if status & RXD_STAT_DD == 0 {
            break;
        }
        let mut desc = [0u8; DESC_LEN];
        // SAFETY: descriptor slot is inside the retained ring.
        if unsafe {
            narf_dma_read(
                dev,
                ring,
                (head * DESC_LEN) as u64,
                desc.as_mut_ptr(),
                desc.len(),
            )
        } != 0
        {
            return -5;
        }
        if desc[12] & RXD_STAT_DD == 0 {
            break;
        }
        let len = u16::from_le_bytes([desc[8], desc[9]]) as usize;
        let complete = desc[12] & RXD_STAT_EOP != 0 && desc[13] == 0;
        let buffer = state.rx_bufs[head].load(Ordering::Relaxed);
        if complete && (14..=DMA_BUF_LEN).contains(&len) {
            // SAFETY: `len` is bounded by the persistent RX buffer size.
            if unsafe { narf_dma_read(dev, buffer, 0, frame_ptr, len) } != 0 {
                return -5;
            }
            // SAFETY: `frame[..len]` is writable for this synchronous stack
            // delivery and the registered ifindex belongs to `dev`.
            if unsafe { narf_netif_rx(dev, ifindex, frame_ptr, len) } != 0 {
                return -5;
            }
        }

        let address = state.rx_addrs[head].load(Ordering::Relaxed);
        let fresh = rx_descriptor(address);
        // SAFETY: re-arm the descriptor only after the frame was consumed.
        if unsafe {
            narf_dma_write(
                dev,
                ring,
                (head * DESC_LEN) as u64,
                fresh.as_ptr(),
                fresh.len(),
            )
        } != 0
        {
            return -5;
        }
        if mmio_write(dev, bar, E1000_RDT, head as u32).is_err() {
            return -5;
        }
        state
            .rx_head
            .store(((head + 1) % RX_RING_LEN) as u32, Ordering::Release);
    }
    0
}

extern "C" fn datapath_poll(dev_token: u64) -> i32 {
    let Some(state) = device_state(dev_token) else {
        return -19;
    };
    if state.dev_token.load(Ordering::Acquire) != dev_token {
        return -19;
    }
    // IRQ delivery and the periodic fallback share this callback; one walks
    // the RX ring (or resets the controller) at a time.
    if state
        .rx_busy
        .compare_exchange(false, true, Ordering::AcqRel, Ordering::Acquire)
        .is_err()
    {
        return 0;
    }
    let rc = datapath_poll_locked(state, dev_token);
    state.rx_busy.store(false, Ordering::Release);
    rc
}

fn datapath_poll_locked(state: &DeviceState, dev_token: u64) -> i32 {
    if state.asleep.load(Ordering::Acquire) {
        // The poller stays for after the sleep. The registers stay alone.
        return 0;
    }
    let bar = state.bar0.load(Ordering::Acquire);
    if state.reset_pending.load(Ordering::Acquire) {
        let rc = service_reset(state, dev_token, bar);
        if rc != 0 {
            return rc;
        }
    }
    if !state.ready.load(Ordering::Acquire) {
        // A non-zero return retires the poller. While a reset is owed
        // (still pending because TX held `tx_busy`) keep it alive.
        return if state.reset_pending.load(Ordering::Acquire) {
            0
        } else {
            -19
        };
    }
    // ICR is read-to-clear. IRQ delivery and periodic fallback share this
    // callback, so acknowledging here is safe for both modes.
    let _ = mmio_read(dev_token, bar, E1000_ICR);
    poll_receive(state, dev_token, bar)
}

/// C-ABI probe thunk. Brings the 82540 up through opaque kernel handles and
/// registers the copy-mode interface. A bogus token fails closed.
extern "C" fn probe_c(dev_token: u64, _reserved: u64) -> i32 {
    let state = match reserve_device(dev_token) {
        Ok(state) => state,
        Err(errno) => return errno,
    };
    // SAFETY: C-ABI kernel export; `dev_token` is the call-gated handle this
    // probe was invoked with.
    if unsafe { narf_pci_enable(dev_token, PCI_CMD_MEM_SPACE | PCI_CMD_BUS_MASTER) } != 0 {
        return -5; // -EIO
    }
    // SAFETY: C-ABI kernel export; BAR 0 belongs to `dev_token`.
    let bar0 = unsafe { narf_bar_map(dev_token, 0) };
    if bar0 == 0 {
        return -5;
    }

    // Quiesce/reset through the kernel's responsive MMIO wait primitive. The
    // module never spins directly on a hardware register.
    if mmio_write(dev_token, bar0, E1000_IMC, u32::MAX).is_err() {
        return -5;
    }
    let _ = mmio_read(dev_token, bar0, E1000_ICR);
    if mmio_write(dev_token, bar0, E1000_CTRL, CTRL_RST).is_err() {
        return -5;
    }
    // SAFETY: CTRL.RST is the documented self-clearing reset bit.
    if unsafe { narf_mmio_wait32(dev_token, bar0, E1000_CTRL, CTRL_RST, 0, 100_000_000) } != 0 {
        return -110;
    }
    if mmio_write(dev_token, bar0, E1000_IMC, u32::MAX).is_err() {
        return -5;
    }
    let _ = mmio_read(dev_token, bar0, E1000_ICR);

    let _status = match mmio_read(dev_token, bar0, E1000_STATUS) {
        Ok(value) if value != u32::MAX => value,
        _ => return -5,
    };
    let ral = match mmio_read(dev_token, bar0, E1000_RAL0) {
        Ok(value) => value,
        Err(errno) => return errno,
    };
    let rah = match mmio_read(dev_token, bar0, E1000_RAH0) {
        Ok(value) => value,
        Err(errno) => return errno,
    };
    if ral == 0 && (rah & 0xFFFF) == 0 {
        return -5;
    }
    state.ral.store(ral, Ordering::Relaxed);
    state.rah.store(rah, Ordering::Relaxed);
    let mac = [
        ral as u8,
        (ral >> 8) as u8,
        (ral >> 16) as u8,
        (ral >> 24) as u8,
        rah as u8,
        (rah >> 8) as u8,
    ];

    // Keep the Stage-2 stale-handle/range proof as a regression guard before
    // allocating the persistent rings.
    const PATTERN: [u8; 16] = [
        0x10, 0x32, 0x54, 0x76, 0x98, 0xBA, 0xDC, 0xFE, 0xEF, 0xCD, 0xAB, 0x89, 0x67, 0x45, 0x23,
        0x01,
    ];
    // SAFETY: C-ABI kernel export; `dev_token` belongs to this callback and
    // the requested allocation is non-zero and bounded by the kernel.
    let scratch = unsafe { narf_dma_alloc(dev_token, 64) };
    if scratch == 0 {
        return -12; // -ENOMEM
    }
    // SAFETY: `PATTERN` is readable for the duration of the call; the kernel
    // validates handle ownership and `[0, PATTERN.len())` before copying.
    if unsafe { narf_dma_write(dev_token, scratch, 0, PATTERN.as_ptr(), PATTERN.len()) } != 0 {
        return -5;
    }
    let mut observed = [0u8; PATTERN.len()];
    // SAFETY: `observed` is writable for the call; source bounds and handle
    // ownership are checked by the kernel.
    if unsafe { narf_dma_read(dev_token, scratch, 0, observed.as_mut_ptr(), observed.len()) } != 0
        || observed != PATTERN
    {
        return -5;
    }
    // A range whose end overflows must be rejected before copying.
    // SAFETY: `PATTERN` is readable; the deliberately invalid destination
    // offset exercises the kernel's checked range arithmetic.
    if unsafe {
        narf_dma_write(
            dev_token,
            scratch,
            u64::MAX - 7,
            PATTERN.as_ptr(),
            PATTERN.len(),
        )
    } == 0
    {
        return -5;
    }
    let mut dma_addr = 0u64;
    // SAFETY: `dma_addr` is writable and offset zero is inside the live DMA
    // allocation. The returned value is for device programming only.
    if unsafe { narf_dma_addr(dev_token, scratch, 0, &mut dma_addr) } != 0 || dma_addr == 0 {
        return -5;
    }
    // SAFETY: `scratch` is live and belongs to this device context.
    if unsafe { narf_dma_free(dev_token, scratch) } != 0 {
        return -5;
    }
    // A freed handle must fail closed.
    // SAFETY: the output pointer is valid; the stale handle is intentionally
    // supplied to test rejection and must not be dereferenced by the kernel.
    if unsafe { narf_dma_addr(dev_token, scratch, 0, &mut dma_addr) } == 0 {
        return -5;
    }

    init_wake(state, dev_token, bar0);
    if let Err(errno) = init_dma_rings(state, dev_token, bar0) {
        return errno;
    }
    // Retain the DMA rings across teardown until exit proves the device
    // quiesced: the igc protocol (`narf_dma_retain_on_teardown(dev, 1)` in
    // probe, `(dev, 0)` in exit). Without this, a failed drain at unload
    // would free buffers a still-mastering device can write.
    // SAFETY: C-ABI kernel export; `dev_token` is this probe's live context.
    if unsafe { narf_dma_retain_on_teardown(dev_token, 1) } != 0 {
        return -5;
    }
    // Allocating the persistent rings must not make the freed scratch handle
    // valid again. Opaque handles are monotonic for one device-context
    // lifetime, so stale module state cannot alias a newer DMA allocation.
    // SAFETY: the output pointer is writable; `scratch` was freed above and
    // must remain rejected even after subsequent allocations.
    if unsafe { narf_dma_addr(dev_token, scratch, 0, &mut dma_addr) } == 0 {
        return -5;
    }
    let ctrl = match mmio_read(dev_token, bar0, E1000_CTRL) {
        Ok(value) => value,
        Err(errno) => return errno,
    };
    if mmio_write(dev_token, bar0, E1000_CTRL, ctrl | CTRL_SLU).is_err() {
        return -5;
    }

    state.dev_token.store(dev_token, Ordering::Relaxed);
    state.bar0.store(bar0, Ordering::Relaxed);
    state.ready.store(true, Ordering::Release);

    let mut ifindex = 0u32;
    // SAFETY: `mac` and `ifindex` are live locals and `net_tx` remains mapped
    // until the context is torn down before module unmap.
    if unsafe {
        narf_netif_register_with_context(dev_token, mac.as_ptr(), net_tx as usize, &mut ifindex)
    } != 0
        || ifindex == 0
    {
        return -5;
    }
    state.ifindex.store(ifindex, Ordering::Release);

    // Stage-3 IRQ path. QEMU's legacy 82540EM model commonly has no MSI-X
    // capability, so `-EOPNOTSUPP` is an expected fallback to the periodic
    // poller. If MSI-X exists, claim a kernel vector and attach the module
    // callback; the actual NIC interrupt-mask programming arrives with the
    // Stage-4 descriptor rings.
    // SAFETY: `dev_token` is the live context passed by the kernel trampoline.
    let msix = unsafe { narf_msix_enable(dev_token) };
    if msix == 0 {
        let mut vector = 0u16;
        // SAFETY: `vector` is writable for the duration of the call.
        if unsafe { narf_msix_claim(dev_token, &mut vector) } != 0 {
            return -5;
        }
        // SAFETY: `datapath_poll` has the required C ABI and remains mapped
        // for the lifetime of this module-owned device context.
        if unsafe { narf_irq_set_handler(dev_token, vector, datapath_poll as usize, dev_token) }
            != 0
        {
            return -5;
        }
        if mmio_write(dev_token, bar0, E1000_IMS, IMS_DEFAULT).is_err() {
            return -5;
        }
        state.irq_armed.store(true, Ordering::Release);
    } else if msix != -95 {
        return msix;
    }

    // Always keep a low-rate periodic pump: it is the fallback on legacy
    // 82540EM and closes missed-edge/interrupt-masking gaps on MSI-X devices.
    // SAFETY: `datapath_poll` is valid module text until teardown.
    if unsafe { narf_spawn_poller(dev_token, datapath_poll as usize, dev_token) } != 0 {
        return -5;
    }

    if let Err(errno) = sleep::register(dev_token, system_sleep) {
        return errno;
    }
    if wake::offer(dev_token, ifindex, state, ethtool).is_err() {
        log("e1000(.ko): no ethtool operations; wake on LAN keeps its default\n");
    }

    log("e1000(.ko): DMA rings + copy-mode netif live in selected frame\n");
    0
}

/// The registers of one 82540EM, as `wol` drives them. A register that cannot be
/// read has every bit set, as one of a device that is gone.
#[derive(Debug)]
struct Bank {
    dev: u64,
    bar: u64,
}

impl wol::Registers for Bank {
    fn read32(&self, offset: u64) -> u32 {
        mmio_read(self.dev, self.bar, offset).unwrap_or(u32::MAX)
    }
    fn write32(&self, offset: u64, value: u32) {
        let _ = mmio_write(self.dev, self.bar, offset, value);
    }
    fn delay_us(&self, us: u64) {
        // SAFETY: mask 0 with expected 1 never matches, so this is a delay
        // through the kernel's responsive wait primitive.
        let _ = unsafe {
            narf_mmio_wait32(
                self.dev,
                self.bar,
                E1000_STATUS,
                0,
                1,
                us.saturating_mul(1_000),
            )
        };
    }
}

fn classic(dev: u64, bar: u64) -> wol::Classic<Bank> {
    wol::Classic {
        regs: Bank { dev, bar },
        did: E1000_DEV_82540EM,
    }
}

/// The Wake-on-LAN half of `e1000_probe`: the magic packet wakes when the
/// EEPROM says so.
fn init_wake(state: &DeviceState, dev: u64, bar: u64) {
    let eeprom_wol = classic(dev, bar).eeprom_wol();
    // A function that has no PME refuses the flag.
    let can_wake = wake::set_wakeup_enable(dev, false);
    state.can_wake.store(can_wake, Ordering::Release);
    state.eeprom_wol.store(eeprom_wol, Ordering::Release);
    state.wufc.store(eeprom_wol, Ordering::Release);
}

/// `e1000_get_wol` and `e1000_set_wol`.
impl WakeOnLan for DeviceState {
    fn wol(&self) -> (u32, u32) {
        let nic = classic(
            self.dev_token.load(Ordering::Acquire),
            self.bar0.load(Ordering::Acquire),
        );
        nic.wol(
            self.eeprom_wol.load(Ordering::Acquire),
            self.can_wake.load(Ordering::Acquire),
            self.wufc.load(Ordering::Acquire),
        )
    }

    fn set_wol(&self, wolopts: u32) -> Result<bool, i32> {
        let (supported, _) = self.wol();
        if supported == 0 || !self.can_wake.load(Ordering::Acquire) {
            return if wolopts == 0 { Ok(false) } else { Err(-95) };
        }
        if wolopts & !supported != 0 {
            return Err(-95);
        }
        self.wufc.store(wol::filters(wolopts), Ordering::Release);
        Ok(wolopts != 0)
    }
}

extern "C" fn ethtool(
    token: u64,
    op: u32,
    request: *const u8,
    request_len: usize,
    reply: *mut u8,
    reply_cap: usize,
    reply_len: *mut usize,
) -> i32 {
    let Some(state) = device_state(token) else {
        return -19;
    };
    if state.asleep.load(Ordering::Acquire) {
        return -16;
    }
    let call = wake::Call {
        op,
        request,
        request_len,
        reply,
        reply_cap,
        reply_len,
    };
    // SAFETY: the arguments of this very callback.
    unsafe { wake::answer(token, state, &call) }
}

/// The callback of a system sleep.
extern "C" fn system_sleep(token: u64, event: u32, _arg: u32) -> i32 {
    let Some(state) = device_state(token) else {
        return -19;
    };
    let bar = state.bar0.load(Ordering::Acquire);
    match event {
        sleep::SUSPEND => suspend(state, token, bar),
        sleep::RESUME => resume(state, token, bar),
        _ => 0,
    }
}

/// `__e1000_shutdown`: stop the port and arm the wake-up filters.
fn suspend(state: &DeviceState, dev: u64, bar: u64) -> i32 {
    // No pass starts from here on; wait for those that run.
    state.asleep.store(true, Ordering::Release);
    let (Some(_tx), Some(_rx)) = (sleep::claim(&state.tx_busy), sleep::claim(&state.rx_busy))
    else {
        return sleep::AGAIN;
    };
    if !state.ready.load(Ordering::Acquire) && !state.reset_pending.load(Ordering::Acquire) {
        // A port that is down has nothing to stop.
        state.asleep.store(false, Ordering::Release);
        return 0;
    }
    if let Err(errno) = quiesce_device(dev, bar) {
        log("e1000(.ko): the port did not stop for a sleep\n");
        let _ = wake_up(state, dev, bar);
        return errno;
    }
    let wufc = if state.can_wake.load(Ordering::Acquire) {
        state.wufc.load(Ordering::Acquire)
    } else {
        0
    };
    classic(dev, bar).suspend(wufc, RCTL_CONFIG);
    // As in Linux, the last word is ethtool's, not that of sysfs.
    wake::set_wakeup_enable(dev, wufc != 0);
    0
}

/// `e1000_resume`.
fn resume(state: &DeviceState, dev: u64, bar: u64) -> i32 {
    if !state.asleep.load(Ordering::Acquire) {
        return 0;
    }
    match wake_up(state, dev, bar) {
        Ok(()) => 0,
        Err(errno) => errno,
    }
}

/// Reset the controller, build the rings again as after a transmit timeout and
/// let the passes run. A port that does not start stays down.
fn wake_up(state: &DeviceState, dev: u64, bar: u64) -> Result<(), i32> {
    let started = reset_controller(state, dev, bar);
    if started.is_ok() {
        classic(dev, bar).resume();
    } else {
        log("e1000(.ko): no restart after a sleep; interface down\n");
        let _ = quiesce_device(dev, bar);
    }
    state.reset_pending.store(false, Ordering::Release);
    state.ready.store(started.is_ok(), Ordering::Release);
    state.asleep.store(false, Ordering::Release);
    started
}

/// Register e1000's primary match through the kernel ABI.
pub fn register() {
    const NAME: &[u8] = b"e1000-82540em";
    // SAFETY: `NAME` is a 'static byte string; `probe_c` is a valid
    // `extern "C"` function for the module's lifetime.
    unsafe {
        narf_register_pci_driver(
            NAME.as_ptr(),
            NAME.len(),
            E1000_VENDOR,
            E1000_DEV_82540EM,
            probe_c as usize,
        );
    }
}

/// Stop one 82540EM: mask interrupts and clear the RX/TX enable bits, then
/// give in-flight DMA a bounded window to drain. Mirrors igc's
/// `hardware::quiesce` shape; the 82540 has no master-idle status bit, so
/// the drain is a 1 ms deadline wait on a condition that cannot become true
/// (the responsive-wait idiom igc's `ModuleRegisters::delay` uses), never a
/// spin on a hardware register. `Err` when an enable-bit clear did not go
/// through, so the caller keeps the DMA retained instead of freeing it.
fn quiesce_device(dev: u64, bar: u64) -> Result<(), i32> {
    mmio_write(dev, bar, E1000_IMC, u32::MAX)?;
    let _ = mmio_read(dev, bar, E1000_ICR);
    let rctl = mmio_read(dev, bar, E1000_RCTL)?;
    mmio_write(dev, bar, E1000_RCTL, rctl & !RCTL_EN)?;
    let tctl = mmio_read(dev, bar, E1000_TCTL)?;
    mmio_write(dev, bar, E1000_TCTL, tctl & !TCTL_EN)?;
    // SAFETY: mask 0 with expected 1 never matches; this is a bounded 1 ms
    // drain window through the kernel's responsive wait primitive.
    let _ = unsafe { narf_mmio_wait32(dev, bar, E1000_STATUS, 0, 1, 1_000_000) };
    Ok(())
}

/// The kernel stops callbacks before exit. For each bound device: drop the
/// kernel's TX bridge into this module first, quiesce the hardware, and
/// only then release the DMA-retain the probe set — mirroring igc's exit
/// (`drivers/net/igc/src/module_probe.rs:732`). A failed quiesce leaves
/// the registry-held DMA allocations retained (quarantined) even after
/// module text/context destruction, exactly as igc's exit does.
///
/// Called by the macro-generated 'narf_module_exit' ('exit:' hook).
pub fn exit() {
    for state in &DEVICES {
        state.ready.store(false, Ordering::Release);
        let dev = state.dev_token.load(Ordering::Acquire);
        let bar = state.bar0.load(Ordering::Acquire);
        let ifindex = state.ifindex.load(Ordering::Acquire);
        if dev == 0 || bar == 0 {
            continue;
        }
        // No new frame reaches module text while the hardware is quiesced.
        // SAFETY: `dev`/`ifindex` are this module's own bound device and
        // interface; the kernel validates ownership. Errors are ignored:
        // the unload sweep unregisters whatever remains.
        if ifindex != 0 {
            let _ = unsafe { narf_netif_unregister(dev, ifindex) };
        }
        if quiesce_device(dev, bar).is_ok() {
            // SAFETY: the controller is quiesced, so no outstanding master
            // transaction can touch the retained DMA buffers.
            let _ = unsafe { narf_dma_retain_on_teardown(dev, 0) };
        }
    }
}

#[cfg(test)]
#[path = "module_tests.rs"]
mod tests;
