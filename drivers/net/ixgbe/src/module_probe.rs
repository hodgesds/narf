// SPDX-License-Identifier: GPL-2.0-or-later
// SPDX-FileCopyrightText: NARF contributors
// Linux driver family: drivers/net/ethernet/intel/ixgbe/. See LICENSES.md.

//! Loadable-module datapath for the 82599 and X540 (ixgbe).
//!
//! When a matching function is probed, the kernel installs a per-device
//! context (cap + BAR/DMA handles) and calls [`probe_c`]. Using only
//! KSYMTAB exports, the probe follows the built-in bring-up in `ixgbe.rs`
//! (itself Linux `ixgbe_probe` → `ixgbe_open` order):
//!
//! 1. mask every cause, then the shared MAC reset
//!    (`link::reset_mac_with`: Linux `ixgbe_stop_adapter_generic` +
//!    `ixgbe_reset_hw_82599` / `ixgbe_reset_hw_X540`);
//! 2. the permanent MAC from RAR0 (Linux `ixgbe_get_mac_addr_generic`),
//!    the NVM probe facts (`link::probe_info`), CTRL_EXT.DRV_LOAD
//!    (`ixgbe_get_hw_control`);
//! 3. the MAC-wide datapath bits (`link::init_datapath`), MAXFRS for a
//!    1500-byte MTU (`ixgbe_set_rx_buffer_len`), one TX and one RX queue
//!    of advanced descriptors in copy mode (`ixgbe_configure_tx_ring`,
//!    `ixgbe_configure_rx_ring`), FCTRL, and RXEN with the 82599
//!    security-block bracket (`link::enable_rx_dma`);
//! 4. one MSI-X vector carrying queue 0 and the "other" causes, with
//!    Linux's auto-clear/auto-mask setup (`ixgbe_configure_msix`,
//!    `ixgbe_setup_gpie`), or the periodic poller alone when the function
//!    has no MSI-X; and the Ethernet interface.
//!
//! The link service (`link::irq_step`, `service_step`, `check_link`,
//! `fc::on_link_change`: SFP+ identification and setup, multispeed fiber,
//! the X540 copper PHY, flow control) runs every 250 ms from the poller,
//! and at once from the vector when a link cause is pending, exactly as
//! the built-in `ixgbe_link_task` drives it.
//!
//! Datapath rules carried over from the igc/e1000 module fixes:
//!
//! - the vector callback and the poller both clean RX; an `rx_busy` claim
//!   serializes them, so one descriptor is never consumed twice;
//! - a TX completion timeout flushes and reprograms the TX ring
//!   (Linux `ixgbe_tx_timeout` resets, it never retires the device);
//! - RX checks DD, then EOP and the frame-error bits
//!   (`IXGBE_RXDADV_ERR_FRAME_ERR_MASK`, as `ixgbe_cleanup_headers`), and
//!   drops a frame that spans descriptors;
//! - MAXFRS, SRRCTL.BSIZEPKT and the 2-KiB receive buffers derive from one
//!   MTU, the way `mtu::mtu_transition` derives them for the built-in path.
//!
//! A system sleep stops the queues and resets the MAC as `ixgbe_down` does
//! (`link::stop_queues`). Then `pm::set_wake` arms the filters that ethtool chose
//! (`ixgbe_set_wol`), and `pm::suspend_link` turns off the optics and
//! the PHY of a port that does not wake; resume resets the MAC and runs the program of the probe
//! again with empty rings (`ixgbe_resume`).
//!
//! A module build links ONLY KSYMTAB imports — no kernel crates — so the
//! `.ko`'s undefined-symbol set stays within the exported ABI (cargo narf's
//! `nm -u` gate enforces it).

use core::cell::UnsafeCell;
use core::sync::atomic::{AtomicBool, AtomicU32, AtomicU64, Ordering};

use super::module_hw::{
    self as hw, fc, link, narf_scheduler, narf_time, pm, queues, wol, FCTRL_BAM, FCTRL_MPE,
    FCTRL_UPE, REG_FCTRL, SRRCTL_DESCTYPE_ADV_ONEBUF,
};
use crate::sleep;
use crate::wake::{self, WakeOnLan};
use queues::RegBank;

/// Intel.
const INTEL_VENDOR: u16 = 0x8086;

// ── Ring geometry ──────────────────────────────────────────────────

const TX_RING_LEN: usize = 64;
const RX_RING_LEN: usize = 256;
/// Advanced descriptors are 16 bytes; TDLEN/RDLEN must be multiples of
/// 128 bytes. One page per ring keeps both naturally aligned.
const DESC_LEN: usize = 16;
const RING_BYTES: usize = 4096;
const DMA_BUF_LEN: usize = 2048;

const _: () = assert!(TX_RING_LEN * DESC_LEN <= RING_BYTES);
const _: () = assert!(RX_RING_LEN * DESC_LEN <= RING_BYTES);
// `%`, not `is_multiple_of`: that is stable only since 1.87 (MSRV 1.85).
const _: () = assert!((TX_RING_LEN * DESC_LEN) % 128 == 0);
const _: () = assert!((RX_RING_LEN * DESC_LEN) % 128 == 0);

// ── MTU program (the formulas of `ixgbe/mtu.rs`, for the module MTU) ──

/// The module runs the standard MTU only.
const MTU: u32 = 1500;
/// Untagged wire frame: MTU + Ethernet header + FCS (Linux `max_frame`
/// in `ixgbe_set_rx_buffer_len`). Programmed into MAXFRS.MFS.
const FRAME_LEN: u32 = MTU + 18;
/// Receive frame with one VLAN tag left inline (the module does not strip
/// tags): the buffer must hold it.
const RX_FRAME_LEN: u32 = MTU + 22;
/// SRRCTL.BSIZEPKT, 1 KiB units.
const SRRCTL_BSIZE: u32 = RX_FRAME_LEN.div_ceil(1024);
/// MAXFRS word: MFS in bits 31:16.
const MAXFRS_VALUE: u32 = FRAME_LEN << 16;

// The device writes at most BSIZEPKT bytes into one buffer; that must fit
// the buffer, and must hold the largest frame MAXFRS admits.
const _: () = assert!((SRRCTL_BSIZE as usize) * 1024 <= DMA_BUF_LEN);
const _: () = assert!(RX_FRAME_LEN <= SRRCTL_BSIZE * 1024);

/// Largest frame the stack may hand to TX (no FCS; one VLAN tag).
const TX_FRAME_MAX: usize = FRAME_LEN as usize;
/// Linux `ixgbe_xmit_frame_ring` pads to 17 bytes: the smallest PAYLEN
/// the descriptor accepts.
const TX_FRAME_MIN: usize = 17;
static TX_ZERO_PAD: [u8; TX_FRAME_MIN] = [0; TX_FRAME_MIN];

/// Smallest frame handed to the stack: one Ethernet header.
const RX_FRAME_MIN: usize = 14;

// ── Registers (Linux ixgbe_type.h) not already in the shared files ──

const REG_EIAC: u64 = 0x00810;
const REG_EIMS_EX0: u64 = 0x00AA0;
const REG_EIMC_EX0: u64 = 0x00AB0;
const REG_EIMC_EX1: u64 = 0x00AB4;
const REG_MAXFRS: u64 = 0x04268;
const REG_RAL0: u64 = 0x0A200;
const REG_RAH0: u64 = 0x0A204;

const CTRL_EXT_NS_DIS: u32 = 1 << 16;
const CTRL_EXT_DRV_LOAD: u32 = 1 << 28;
const TXDCTL_ENABLE: u32 = 1 << 25;
const RXDCTL_VME: u32 = 1 << 30;

/// Queue 0's cause bit (EICR/EIMS/EIAC bit 0 = MSI-X entry 0).
const QUEUE0_CAUSE: u32 = 1 << 0;
/// EITR for a queue vector (Linux `IXGBE_20K_ITR`).
const QUEUE_EITR: u32 = 200;

// Advanced TX data descriptor (82599 §7.2.3.2.4, Linux `ixgbe_tx_cmd_type`).
const ADVTXD_DTYP_DATA: u32 = 0x3 << 20;
const ADVTXD_DCMD_EOP: u32 = 1 << 24;
const ADVTXD_DCMD_IFCS: u32 = 1 << 25;
const ADVTXD_DCMD_RS: u32 = 1 << 27;
const ADVTXD_DCMD_DEXT: u32 = 1 << 29;
const ADVTXD_PAYLEN_SHIFT: u32 = 14;
const ADVTXD_STAT_DD: u8 = 1 << 0;
/// Byte offset of the write-back status (olinfo_status) in a TX descriptor.
const TXD_STATUS_OFF: usize = 12;

// Advanced RX write-back (82599 §7.1.6.2): status/error at bytes 8..12,
// length at 12..14.
const RXD_WB_OFF: usize = 8;
const RXD_STAT_DD: u32 = 1 << 0;
const RXD_STAT_EOP: u32 = 1 << 1;
/// `IXGBE_RXDADV_ERR_FRAME_ERR_MASK`: CE | LE | PE | OSE | USE.
const RXD_ERR_FRAME_MASK: u32 = 0x0100_0000 | 0x0200_0000 | 0x0800_0000 | 0x1000_0000 | 0x2000_0000;

/// TX completion budget per frame (copy mode waits synchronously).
const TX_TIMEOUT_NS: u64 = 250_000_000;
/// Link service period (`link::SERVICE_TICK_MS`).
const LINK_TICK_NS: u64 = link::SERVICE_TICK_MS as u64 * 1_000_000;

// PCI command-register bits.
const PCI_CMD_MEM_SPACE: u16 = 1 << 1;
const PCI_CMD_BUS_MASTER: u16 = 1 << 2;

// Retain up to 32 independent device states in static slots.
// Slots are never recycled while module text is live, including failed probes,
// so an old callback cannot resolve to a replacement device's DMA buffers.
const MAX_DEVICES: usize = 32;

/// Link-service state of one port: the shared code's `MacInfo` /
/// `LinkState`, plus what was last published to the stack.
struct LinkCtx {
    info: link::MacInfo,
    state: link::LinkState,
    published: Option<(bool, u32)>,
    /// RAL0 and RAH0, for the resume.
    rar0: (u32, u32),
}

/// One port's [`LinkCtx`], touched only by the holder of
/// [`DeviceState::link_busy`].
struct LinkCell(UnsafeCell<Option<LinkCtx>>);

// SAFETY: every access to the inner value goes through
// `DeviceState::with_link`, which holds the `link_busy` claim (an
// acquire/release compare-exchange) for the whole access, so no two
// contexts ever reach the value at once.
unsafe impl Sync for LinkCell {}

struct DeviceState {
    dev_token: AtomicU64,
    bar0: AtomicU64,
    tx_ring: AtomicU64,
    tx_ring_addr: AtomicU64,
    rx_ring: AtomicU64,
    ifindex: AtomicU32,
    tx_tail: AtomicU32,
    rx_head: AtomicU32,
    /// Serializes `net_tx` callers (and TX ring recovery).
    tx_busy: AtomicBool,
    /// Serializes RX cleaning between the vector callback and the poller.
    rx_busy: AtomicBool,
    /// Inside a frame that spans descriptors: drop through its EOP.
    rx_discard: AtomicBool,
    /// Serializes the link service (and owns [`DeviceState::link`]).
    link_busy: AtomicBool,
    /// Monotonic time of the next periodic link pass.
    next_link_ns: AtomicU64,
    /// Last carrier state published; TX refuses frames while it is down.
    carrier: AtomicBool,
    msix: AtomicBool,
    ready: AtomicBool,
    /// Between the suspend and the resume of a system sleep.
    asleep: AtomicBool,
    /// `ixgbe_wol_supported`, and the `WAKE_*` options that are armed.
    wol_supported: AtomicBool,
    wolopts: AtomicU32,
    link: LinkCell,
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
            tx_ring_addr: AtomicU64::new(0),
            rx_ring: AtomicU64::new(0),
            ifindex: AtomicU32::new(0),
            tx_tail: AtomicU32::new(0),
            rx_head: AtomicU32::new(0),
            tx_busy: AtomicBool::new(false),
            rx_busy: AtomicBool::new(false),
            rx_discard: AtomicBool::new(false),
            link_busy: AtomicBool::new(false),
            next_link_ns: AtomicU64::new(0),
            carrier: AtomicBool::new(false),
            msix: AtomicBool::new(false),
            ready: AtomicBool::new(false),
            asleep: AtomicBool::new(false),
            wol_supported: AtomicBool::new(false),
            wolopts: AtomicU32::new(0),
            link: LinkCell(UnsafeCell::new(None)),
            tx_bufs: [const { AtomicU64::new(0) }; TX_RING_LEN],
            tx_addrs: [const { AtomicU64::new(0) }; TX_RING_LEN],
            rx_bufs: [const { AtomicU64::new(0) }; RX_RING_LEN],
            rx_addrs: [const { AtomicU64::new(0) }; RX_RING_LEN],
        }
    }

    /// Run `f` on the port's link context under the `link_busy` claim.
    /// `None` when another context holds the claim (or there is no link
    /// context yet): the caller skips this pass.
    fn with_link<R>(&self, f: impl FnOnce(&mut LinkCtx) -> R) -> Option<R> {
        if self
            .link_busy
            .compare_exchange(false, true, Ordering::AcqRel, Ordering::Acquire)
            .is_err()
        {
            return None;
        }
        // SAFETY: the successful compare-exchange above is the exclusive
        // claim on `link`; it is released only after `f` returns, so this
        // is the only live reference.
        let slot = unsafe { &mut *self.link.0.get() };
        let out = slot.as_mut().map(f);
        self.link_busy.store(false, Ordering::Release);
        out
    }

    /// Install the link context (probe, before any callback can run).
    fn set_link(&self, ctx: LinkCtx) -> bool {
        if self
            .link_busy
            .compare_exchange(false, true, Ordering::AcqRel, Ordering::Acquire)
            .is_err()
        {
            return false;
        }
        // SAFETY: exclusive `link_busy` claim, as in `with_link`.
        unsafe { *self.link.0.get() = Some(ctx) };
        self.link_busy.store(false, Ordering::Release);
        true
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

unsafe extern "C" {
    fn narf_dma_retain_on_teardown(dev: u64, retain: u32) -> i32;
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
    fn narf_pci_prepare_probe(dev: u64) -> i32;
    fn narf_pci_identity(dev: u64, out: *mut u8, len: usize) -> i32;
    fn narf_pci_config_read32(dev: u64, offset: u16, out: *mut u32) -> i32;
    fn narf_pci_enable(dev: u64, cmd_bits: u16) -> i32;
    fn narf_bar_map(dev: u64, bar_idx: u8) -> u64;
    fn narf_mmio_read32(dev: u64, bar: u64, off: u64, out: *mut u32) -> i32;
    fn narf_mmio_write32(dev: u64, bar: u64, off: u64, value: u32) -> i32;
    fn narf_dma_alloc(dev: u64, len: usize) -> u64;
    fn narf_dma_addr(dev: u64, dma: u64, off: u64, out: *mut u64) -> i32;
    fn narf_dma_write(dev: u64, dma: u64, off: u64, src: *const u8, len: usize) -> i32;
    fn narf_dma_read(dev: u64, dma: u64, off: u64, dst: *mut u8, len: usize) -> i32;
    fn narf_dma_wait8(dev: u64, dma: u64, off: u64, mask: u8, expected: u8, timeout_ns: u64)
        -> i32;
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
    fn narf_netif_set_link_info(
        dev: u64,
        ifindex: u32,
        carrier: u32,
        speed_mbps: u32,
        duplex: u32,
    ) -> i32;
}

fn log(msg: &str) {
    // SAFETY: `msg` is a live `&str` for the call's duration.
    unsafe {
        let _ = narf_printk(msg.as_ptr(), msg.len());
    }
}

fn mmio_read(dev: u64, bar: u64, off: u64) -> Result<u32, i32> {
    let mut value = 0u32;
    // SAFETY: callers use register offsets from the ixgbe BAR0 map; the
    // kernel validates the opaque context and BAR bounds.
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

fn dma_write(dev: u64, handle: u64, off: usize, bytes: &[u8]) -> Result<(), i32> {
    // SAFETY: `bytes` is readable for the call; the kernel checks the
    // handle's ownership and the destination range before copying.
    if unsafe { narf_dma_write(dev, handle, off as u64, bytes.as_ptr(), bytes.len()) } == 0 {
        Ok(())
    } else {
        Err(-5)
    }
}

/// BAR0 as the shared code's [`RegBank`]. A failed read returns all-ones,
/// what a function that stopped answering reads back.
#[derive(Copy, Clone, Debug)]
struct Bar0 {
    dev: u64,
    bar: u64,
}

impl RegBank for Bar0 {
    fn read32(&self, offset: u64) -> u32 {
        mmio_read(self.dev, self.bar, offset).unwrap_or(u32::MAX)
    }
    fn write32(&mut self, offset: u64, value: u32) {
        let _ = mmio_write(self.dev, self.bar, offset, value);
    }
}

/// PCIe config reads for the reset's transaction-pending wait (the
/// built-in `BusPciCfg`, over `narf_pci_config_read32`).
#[derive(Debug)]
struct KabiPciCfg {
    dev: u64,
}

impl link::PciCfg for KabiPciCfg {
    fn read16(&mut self, offset: u16) -> Option<u16> {
        let mut dword = 0u32;
        // SAFETY: `dword` is writable for the call; the kernel bounds the
        // offset to the function's device-dependent config space.
        if unsafe { narf_pci_config_read32(self.dev, offset & !3, &mut dword) } != 0
            || dword == u32::MAX
        {
            // Unreadable or surprise-removed: nothing left to wait for.
            return None;
        }
        Some((dword >> (u32::from(offset & 2) * 8)) as u16)
    }
}

fn rx_descriptor(address: u64) -> [u8; DESC_LEN] {
    // Advanced read format: packet buffer, then a zero header buffer
    // (whose bit 0 is the write-back DD position, so re-arming clears DD).
    let mut desc = [0u8; DESC_LEN];
    desc[..8].copy_from_slice(&address.to_le_bytes());
    desc
}

fn tx_descriptor(address: u64, len: usize) -> [u8; DESC_LEN] {
    let len = len as u32;
    let cmd_type_len = len
        | ADVTXD_DTYP_DATA
        | ADVTXD_DCMD_DEXT
        | ADVTXD_DCMD_RS
        | ADVTXD_DCMD_IFCS
        | ADVTXD_DCMD_EOP;
    let olinfo_status = len << ADVTXD_PAYLEN_SHIFT;
    let mut desc = [0u8; DESC_LEN];
    desc[..8].copy_from_slice(&address.to_le_bytes());
    desc[8..12].copy_from_slice(&cmd_type_len.to_le_bytes());
    desc[12..].copy_from_slice(&olinfo_status.to_le_bytes());
    desc
}

/// What one RX write-back says about its buffer.
#[derive(Copy, Clone, Debug, PartialEq, Eq)]
enum RxVerdict {
    /// A whole, error-free frame of this many bytes.
    Deliver(usize),
    /// Not the end of the frame: this buffer and the rest of the frame are
    /// dropped.
    Continue,
    /// The end of a bad frame (error bits, bad length, or the tail of a
    /// frame that spanned descriptors).
    Drop,
}

/// Linux `ixgbe_is_non_eop` + `ixgbe_cleanup_headers` for the copy path:
/// one buffer per frame, so a frame without EOP in its first buffer is
/// already larger than the buffer and is dropped whole.
fn rx_verdict(status_error: u32, len: usize, discarding: bool) -> RxVerdict {
    if status_error & RXD_STAT_EOP == 0 {
        return RxVerdict::Continue;
    }
    if discarding
        || status_error & RXD_ERR_FRAME_MASK != 0
        || !(RX_FRAME_MIN..=DMA_BUF_LEN).contains(&len)
    {
        return RxVerdict::Drop;
    }
    RxVerdict::Deliver(len)
}

/// Program TX queue 0 empty and enable it (Linux `ixgbe_configure_tx_ring`:
/// TXDCTL cleared, base/length, head = tail = 0, then ENABLE and a wait for
/// it to latch). The built-in `program_tx_queue` waits 100 ms; so does this.
fn program_tx_ring(bank: &mut Bar0, ring_addr: u64) -> bool {
    let Some(txq) = queues::tx_queue_regs(0) else {
        return false;
    };
    bank.write32(txq.txdctl, 0);
    let _ = bank.read32(link::REG_STATUS);
    bank.write32(txq.tdbal, ring_addr as u32);
    bank.write32(txq.tdbah, (ring_addr >> 32) as u32);
    bank.write32(txq.tdlen, (TX_RING_LEN * DESC_LEN) as u32);
    bank.write32(txq.tdh, 0);
    bank.write32(txq.tdt, 0);
    bank.write32(txq.txdctl, TXDCTL_ENABLE);
    let regs = *bank;
    narf_scheduler::responsive_spin_until(
        || regs.read32(txq.txdctl) & TXDCTL_ENABLE != 0,
        narf_time::Deadline::after_ms(100),
    )
}

/// Bring a TX ring whose completion timed out back empty: flush and
/// disable the queue (Linux `ixgbe_disable_tx`: SWFLSH, wait for ENABLE to
/// drop), then reprogram it. True when the queue is enabled again.
fn recover_tx_ring(bank: &mut Bar0, ring_addr: u64) -> bool {
    let Some(txq) = queues::tx_queue_regs(0) else {
        return false;
    };
    bank.write32(txq.txdctl, link::TXDCTL_SWFLSH);
    let regs = *bank;
    let _ = narf_scheduler::responsive_spin_until(
        || regs.read32(txq.txdctl) & TXDCTL_ENABLE == 0,
        narf_time::Deadline::after_ms(10),
    );
    program_tx_ring(bank, ring_addr)
}

/// Allocate the rings and their copy buffers, then pin them before the
/// device learns any address.
fn alloc_rings(state: &DeviceState, dev: u64) -> Result<(), i32> {
    // SAFETY: allocations are retained by the device context until teardown.
    let tx_ring = unsafe { narf_dma_alloc(dev, RING_BYTES) };
    // SAFETY: same.
    let rx_ring = unsafe { narf_dma_alloc(dev, RING_BYTES) };
    if tx_ring == 0 || rx_ring == 0 {
        return Err(-12);
    }
    let tx_ring_addr = dma_address(dev, tx_ring)?;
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
        state.rx_bufs[slot].store(buffer, Ordering::Relaxed);
        state.rx_addrs[slot].store(address, Ordering::Relaxed);
    }
    // SAFETY: allocations belong to this context; retention precedes DMA.
    if unsafe { narf_dma_retain_on_teardown(dev, 1) } != 0 {
        return Err(-5);
    }
    state.tx_ring.store(tx_ring, Ordering::Relaxed);
    state.tx_ring_addr.store(tx_ring_addr, Ordering::Relaxed);
    state.rx_ring.store(rx_ring, Ordering::Relaxed);
    empty_rings(state, dev)
}

/// Give every receive buffer to the device and set the cursors to 0. The
/// device is stopped.
fn empty_rings(state: &DeviceState, dev: u64) -> Result<(), i32> {
    let rx_ring = state.rx_ring.load(Ordering::Relaxed);
    for slot in 0..RX_RING_LEN {
        let address = state.rx_addrs[slot].load(Ordering::Relaxed);
        dma_write(dev, rx_ring, slot * DESC_LEN, &rx_descriptor(address))?;
    }
    state.tx_tail.store(0, Ordering::Relaxed);
    state.rx_head.store(0, Ordering::Relaxed);
    state.rx_discard.store(false, Ordering::Relaxed);
    Ok(())
}

/// The datapath part of `ixgbe_configure` for one TX and one RX queue,
/// in the order Linux and the built-in bring-up use.
fn configure_datapath(
    state: &DeviceState,
    bank: &mut Bar0,
    kind: link::MacKind,
) -> Result<(), i32> {
    let dev = bank.dev;
    let rx_ring = state.rx_ring.load(Ordering::Relaxed);
    let rx_ring_addr = dma_address(dev, rx_ring)?;
    let tx_ring_addr = state.tx_ring_addr.load(Ordering::Relaxed);

    // `ixgbe_setup_rdrxctl`, HLREG0.JUMBOEN, DMATXCTL.TE.
    link::init_datapath(bank);
    // `ixgbe_set_rx_buffer_len`: the frame limit before any ring.
    bank.write32(REG_MAXFRS, MAXFRS_VALUE);

    // Every programmed ring and buffer is retained: let the device master.
    // SAFETY: the ABI verifies the Command readback before returning 0.
    if unsafe { narf_pci_enable(dev, PCI_CMD_BUS_MASTER) } != 0 {
        return Err(-5);
    }

    // `ixgbe_configure_tx_ring`. The built-in path does not fail probe on
    // a late enable latch either.
    let _ = program_tx_ring(bank, tx_ring_addr);

    // `ixgbe_configure_rx_ring`: base/length, head/tail, SRRCTL (one buffer
    // of BSIZEPKT KiB, advanced descriptors), VLAN stripping off so tags stay
    // in the frame the stack sees, then the enable and the tail.
    let Some(rxq) = queues::rx_queue_regs(0) else {
        return Err(-5);
    };
    bank.write32(rxq.rdbal, rx_ring_addr as u32);
    bank.write32(rxq.rdbah, (rx_ring_addr >> 32) as u32);
    bank.write32(rxq.rdlen, (RX_RING_LEN * DESC_LEN) as u32);
    bank.write32(rxq.rdh, 0);
    bank.write32(rxq.rdt, 0);
    bank.write32(rxq.srrctl, SRRCTL_BSIZE | SRRCTL_DESCTYPE_ADV_ONEBUF);
    bank.clear_bits(rxq.rxdctl, RXDCTL_VME);
    let _ = link::enable_rx_queue(bank, &rxq, (RX_RING_LEN - 1) as u32);

    // Promiscuous with broadcast, as the built-in bring-up.
    bank.write32(REG_FCTRL, FCTRL_BAM | FCTRL_UPE | FCTRL_MPE);
    link::enable_rx_dma(bank, &mut link::BusyDelay, kind);
    Ok(())
}

fn transmit_frame(state: &DeviceState, frame: &[u8]) -> i32 {
    if frame.is_empty() || frame.len() > TX_FRAME_MAX {
        return -90; // -EMSGSIZE
    }
    if !state.ready.load(Ordering::Acquire) {
        return -19;
    }
    if !state.carrier.load(Ordering::Acquire) {
        // Linux stops the queue while the carrier is off; a frame posted
        // now would only time out.
        return -100; // -ENETDOWN
    }
    if state
        .tx_busy
        .compare_exchange(false, true, Ordering::AcqRel, Ordering::Acquire)
        .is_err()
    {
        return -11; // -EAGAIN
    }
    let rc = if state.asleep.load(Ordering::Acquire) {
        -100
    } else {
        transmit_frame_locked(state, frame)
    };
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
    if dma_write(dev, buffer, 0, frame).is_err() {
        return -5;
    }
    let wire_len = frame.len().max(TX_FRAME_MIN);
    if wire_len > frame.len()
        && dma_write(
            dev,
            buffer,
            frame.len(),
            &TX_ZERO_PAD[..wire_len - frame.len()],
        )
        .is_err()
    {
        return -5;
    }
    let desc_off = tail * DESC_LEN;
    if dma_write(dev, ring, desc_off, &tx_descriptor(address, wire_len)).is_err() {
        return -5;
    }
    let next = ((tail + 1) % TX_RING_LEN) as u32;
    let mut bank = Bar0 { dev, bar };
    let Some(txq) = queues::tx_queue_regs(0) else {
        return -5;
    };
    bank.write32(txq.tdt, next);
    // SAFETY: byte 12 is the device-owned write-back status of the
    // descriptor just posted, inside the retained ring. The kernel bridge
    // supplies the responsive, deadline-bounded wait loop.
    let waited = unsafe {
        narf_dma_wait8(
            dev,
            ring,
            (desc_off + TXD_STATUS_OFF) as u64,
            ADVTXD_STAT_DD,
            ADVTXD_STAT_DD,
            TX_TIMEOUT_NS,
        )
    };
    if waited != 0 {
        // Linux `ixgbe_tx_timeout` schedules a reset; it never retires the
        // device. Flush and reprogram the ring empty so the next frame
        // starts clean and RX keeps running. If the queue does not come
        // back, keep the tail so the next timeout retries the recovery.
        log("ixgbe(.ko): TX completion timeout, resetting the TX ring\n");
        let ring_addr = state.tx_ring_addr.load(Ordering::Relaxed);
        if recover_tx_ring(&mut bank, ring_addr) {
            state.tx_tail.store(0, Ordering::Release);
        }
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

/// Clean RX queue 0. The caller holds `rx_busy`.
fn poll_receive(state: &DeviceState, bank: &mut Bar0) -> i32 {
    let dev = bank.dev;
    let ring = state.rx_ring.load(Ordering::Acquire);
    let ifindex = state.ifindex.load(Ordering::Acquire);
    let Some(rxq) = queues::rx_queue_regs(0) else {
        return -5;
    };
    if ring == 0 || ifindex == 0 {
        return 0;
    }
    // DMA initializes exactly the prefix handed to the network stack. Avoid
    // clearing all 2 KiB here: the copy is bounded by the write-back length.
    let mut frame = core::mem::MaybeUninit::<[u8; DMA_BUF_LEN]>::uninit();
    let frame_ptr = frame.as_mut_ptr().cast::<u8>();
    for _ in 0..RX_RING_LEN {
        let head = state.rx_head.load(Ordering::Relaxed) as usize % RX_RING_LEN;
        let wb_off = (head * DESC_LEN + RXD_WB_OFF) as u64;
        // DD first, as one byte load (Linux tests DD, `dma_rmb()`, then reads
        // the rest): the 8-byte copy below has no defined load order, so taken
        // while the device still completes the slot it could pair a fresh DD
        // with the armed slot's length.
        let mut dd = 0u8;
        // SAFETY: byte 8 of the descriptor slot is inside the retained ring;
        // `dd` is one writable byte.
        if unsafe { narf_dma_read(dev, ring, wb_off, &mut dd, 1) } != 0 {
            return -5;
        }
        if u32::from(dd) & RXD_STAT_DD == 0 {
            break;
        }
        let mut wb = [0u8; 8];
        // SAFETY: bytes 8..16 of the descriptor slot are inside the retained
        // ring; `wb` is writable for the call.
        if unsafe { narf_dma_read(dev, ring, wb_off, wb.as_mut_ptr(), wb.len()) } != 0 {
            return -5;
        }
        let status_error = u32::from_le_bytes([wb[0], wb[1], wb[2], wb[3]]);
        if status_error & RXD_STAT_DD == 0 {
            break;
        }
        let len = usize::from(u16::from_le_bytes([wb[4], wb[5]]));
        let discarding = state.rx_discard.load(Ordering::Relaxed);
        match rx_verdict(status_error, len, discarding) {
            RxVerdict::Deliver(len) => {
                let buffer = state.rx_bufs[head].load(Ordering::Relaxed);
                // SAFETY: `len` is bounded by the persistent RX buffer size and
                // `frame` has room for it.
                if unsafe { narf_dma_read(dev, buffer, 0, frame_ptr, len) } != 0 {
                    return -5;
                }
                // SAFETY: `frame[..len]` was just written and stays writable
                // for this synchronous delivery; `ifindex` belongs to `dev`.
                if unsafe { narf_netif_rx(dev, ifindex, frame_ptr, len) } != 0 {
                    return -5;
                }
                state.rx_discard.store(false, Ordering::Relaxed);
            }
            RxVerdict::Continue => state.rx_discard.store(true, Ordering::Relaxed),
            RxVerdict::Drop => state.rx_discard.store(false, Ordering::Relaxed),
        }

        let address = state.rx_addrs[head].load(Ordering::Relaxed);
        // Re-arm the descriptor only after its frame was consumed.
        if dma_write(dev, ring, head * DESC_LEN, &rx_descriptor(address)).is_err() {
            return -5;
        }
        bank.write32(rxq.rdt, head as u32);
        state
            .rx_head
            .store(((head + 1) % RX_RING_LEN) as u32, Ordering::Release);
    }
    0
}

/// Link speed for the stack (Mbit/s; 0 unknown).
fn speed_mbps(speed: u32) -> u32 {
    match speed {
        link::SPEED_10GB_FULL => 10_000,
        link::SPEED_1GB_FULL => 1_000,
        link::SPEED_100_FULL => 100,
        _ => 0,
    }
}

fn publish_link(state: &DeviceState, dev: u64, up: bool, speed: u32) {
    let ifindex = state.ifindex.load(Ordering::Acquire);
    state.carrier.store(up, Ordering::Release);
    if ifindex == 0 {
        return;
    }
    let (carrier, mbps, duplex) = if up {
        (1, speed_mbps(speed), 2)
    } else {
        (0, 0, 0)
    };
    // SAFETY: pointer-free KSYMTAB call; the kernel validates the device
    // and interface ownership.
    let _ = unsafe { narf_netif_set_link_info(dev, ifindex, carrier, mbps, duplex) };
}

fn log_link_event(event: link::LinkEvent) {
    log(match event {
        link::LinkEvent::SfpDetected(_) => "ixgbe(.ko): SFP+/QSFP+ module detected\n",
        link::LinkEvent::SfpRemoved => "ixgbe(.ko): SFP+/QSFP+ module removed\n",
        link::LinkEvent::SfpUnsupported(_) => {
            "ixgbe(.ko): unsupported SFP+/QSFP+ module, link left down\n"
        }
        link::LinkEvent::SetupFailed(_) => "ixgbe(.ko): link setup failed, retrying\n",
    });
}

/// One pass of the built-in `ixgbe_link_task` body: acknowledge the link
/// causes, act on them, run the SFP/link-config service, sample the link,
/// re-arm LSC, apply flow control on a link-up, re-unmask the causes, and
/// publish a change. Runs under the `link_busy` claim.
fn link_pass(state: &DeviceState, bank: &mut Bar0, ctx: &mut LinkCtx) {
    let now = hw::monotonic_ns();
    state
        .next_link_ns
        .store(now.saturating_add(LINK_TICK_NS), Ordering::Relaxed);
    let msix = state.msix.load(Ordering::Relaxed);
    let mut d = link::BusyDelay;
    let LinkCtx {
        info,
        state: ls,
        published,
        rar0: _,
    } = ctx;
    ls.tick = (now / LINK_TICK_NS) as u32;
    let eicr = link::ack_other_causes(bank);
    let irq = link::run_sync(link::irq_step(bank, &mut d, info, ls, eicr, msix));
    let event = link::run_sync(link::service_step(bank, &mut d, info, ls, false));
    let (up, speed) = link::run_sync(link::check_link(bank, &mut d, info));
    ls.link_up = up;
    ls.link_speed = speed;
    link::finish_link_update(bank, ls, msix);
    let env = fc::FcEnv {
        mtu: MTU,
        num_tc: 1,
        num_rx: 1,
        sriov: false,
        pfc: false,
    };
    let short_pb = fc::on_link_change(bank, &mut d, info, ls, &env);
    if msix {
        bank.write32(hw::REG_EIMS, link::other_cause_mask(info, ls));
    }
    if let Some(event) = event {
        log_link_event(event);
    }
    if short_pb {
        log("ixgbe(.ko): ");
        log(fc::PB_HEADROOM_MSG);
        log("\n");
    }
    if irq.overheated {
        log("ixgbe(.ko): ");
        log(link::OVERHEAT_MSG);
        log("\n");
    }
    if irq.reset_requested {
        // The built-in driver re-runs its whole bring-up here
        // (`Ixgbe::recover`); the module reports it and keeps running.
        log("ixgbe(.ko): ");
        log(link::ECC_RESET_MSG);
        log(" (module: reload the driver to reset)\n");
    }
    if *published != Some((up, speed)) {
        *published = Some((up, speed));
        publish_link(state, bank.dev, up, speed);
    }
}

/// Shared body of the vector callback and the poller.
fn service(dev_token: u64, from_irq: bool) -> i32 {
    let Some(state) = device_state(dev_token) else {
        return -19;
    };
    if !state.ready.load(Ordering::Acquire) || state.asleep.load(Ordering::Acquire) {
        // Probe still running, exit began, or a system sleep: keep the pump,
        // do nothing.
        return 0;
    }
    let mut bank = Bar0 {
        dev: dev_token,
        bar: state.bar0.load(Ordering::Acquire),
    };
    let mut rc = 0;
    if state
        .rx_busy
        .compare_exchange(false, true, Ordering::AcqRel, Ordering::Acquire)
        .is_ok()
    {
        if !state.asleep.load(Ordering::Acquire) {
            rc = poll_receive(state, &mut bank);
        }
        state.rx_busy.store(false, Ordering::Release);
    }
    let due = hw::monotonic_ns() >= state.next_link_ns.load(Ordering::Relaxed)
        || (from_irq && bank.read32(link::REG_EICS) & link::EICR_LINK_CAUSES != 0);
    if due {
        let _ = state.with_link(|ctx| {
            if !state.asleep.load(Ordering::Acquire) {
                link_pass(state, &mut bank, ctx);
            }
        });
    }
    if state.msix.load(Ordering::Relaxed) && !state.asleep.load(Ordering::Acquire) {
        // EIAM auto-masked queue 0 when the vector fired
        // (`ixgbe_irq_enable_queues` after the clean).
        bank.write32(REG_EIMS_EX0, QUEUE0_CAUSE);
    }
    rc
}

extern "C" fn datapath_irq(dev_token: u64) -> i32 {
    service(dev_token, true)
}

extern "C" fn datapath_poll(dev_token: u64) -> i32 {
    service(dev_token, false)
}

/// C-ABI probe thunk. Brings the 82599/X540 up through opaque kernel handles
/// and registers the copy-mode interface. A bogus token fails closed.
extern "C" fn probe_c(dev_token: u64, _reserved: u64) -> i32 {
    let state = match reserve_device(dev_token) {
        Ok(state) => state,
        Err(errno) => return errno,
    };
    match probe_device(state, dev_token) {
        Ok(()) => {
            log("ixgbe(.ko): DMA rings + copy-mode netif live in selected frame\n");
            0
        }
        Err(errno) => {
            log("ixgbe(.ko): probe failed\n");
            errno
        }
    }
}

/// Mask every interrupt cause (Linux `ixgbe_irq_disable` for 82599/X540).
fn mask_all(bank: &mut Bar0) {
    bank.write32(hw::REG_EIMC, 0xFFFF_FFFF);
    bank.write32(REG_EIMC_EX0, 0xFFFF_FFFF);
    bank.write32(REG_EIMC_EX1, 0xFFFF_FFFF);
    let _ = bank.read32(hw::REG_EICR);
}

/// RAR0 holds the NVM's address after reset (Linux
/// `ixgbe_get_mac_addr_generic`); a zero or multicast one fails the probe,
/// as `ixgbe_probe`'s `is_valid_ether_addr` check does.
fn read_mac(bank: &Bar0) -> Option<[u8; 6]> {
    let ral = bank.read32(REG_RAL0);
    let rah = bank.read32(REG_RAH0);
    let mac = [
        ral as u8,
        (ral >> 8) as u8,
        (ral >> 16) as u8,
        (ral >> 24) as u8,
        rah as u8,
        (rah >> 8) as u8,
    ];
    if mac == [0; 6] || mac[0] & 1 != 0 {
        return None;
    }
    Some(mac)
}

fn probe_device(state: &'static DeviceState, dev: u64) -> Result<(), i32> {
    // SAFETY: C-ABI kernel export; `dev` is the call-gated handle this probe
    // was invoked with.
    if unsafe { narf_pci_prepare_probe(dev) } != 0 {
        return Err(-5);
    }
    let mut id = [0u8; 16];
    // SAFETY: `id` is 16 writable bytes, the record's documented size.
    if unsafe { narf_pci_identity(dev, id.as_mut_ptr(), id.len()) } != 0 {
        return Err(-19);
    }
    let vendor = u16::from_le_bytes([id[0], id[1]]);
    let did = u16::from_le_bytes([id[2], id[3]]);
    let subsystem = u16::from_le_bytes([id[6], id[7]]);
    let function = id[15] & 7;
    if vendor != INTEL_VENDOR
        || !hw::MODULE_DEV_IDS.contains(&did)
        || link::mac_kind(did) == link::MacKind::Other
    {
        return Err(-19);
    }
    // SAFETY: C-ABI kernel export; BAR 0 belongs to `dev`.
    let bar = unsafe { narf_bar_map(dev, 0) };
    if bar == 0 {
        return Err(-5);
    }
    // SAFETY: BAR sizing/mapping completed with decode and mastering parked.
    if unsafe { narf_pci_enable(dev, PCI_CMD_MEM_SPACE) } != 0 {
        return Err(-5);
    }
    state.bar0.store(bar, Ordering::Release);
    let mut bank = Bar0 { dev, bar };
    if bank.read32(link::REG_STATUS) == u32::MAX {
        return Err(-5);
    }

    // Reset (built-in `bring_up_with_config` steps 1-3): the shared
    // `ixgbe_reset_hw_*` sequence, port number = PCI function.
    mask_all(&mut bank);
    let mut info = link::MacInfo::new(did, function);
    let args = link::ResetArgs {
        reset_if_overtemp: true,
        ..link::ResetArgs::default()
    };
    if link::run_sync(link::reset_mac_with(
        &mut bank,
        &mut link::BusyDelay,
        &mut KabiPciCfg { dev },
        &mut info,
        args,
    ))
    .is_err()
    {
        log("ixgbe(.ko): MAC reset failed\n");
        return Err(-5);
    }
    mask_all(&mut bank);

    let Some(mac) = read_mac(&bank) else {
        log("ixgbe(.ko): invalid MAC address in RAR0\n");
        return Err(-5);
    };
    let device_caps = link::eeprom_read(
        &mut bank,
        &mut link::BusyDelay,
        wol::EEPROM_DEVICE_CAPS_WORD,
    )
    .ok();
    link::probe_info(&mut bank, &mut link::BusyDelay, &mut info, device_caps);
    // `ixgbe_probe`: a port that can wake does so by the magic packet until
    // ethtool says otherwise, and keeps its link mode across resets.
    let board = device_caps.map_or_else(wol::WolBoardCap::default, |word| {
        wol::WolBoardCap::from_device_caps(word, function)
    });
    info.wol_enabled = wol::wol_allowed(did, subsystem, function, board);
    state
        .wol_supported
        .store(info.wol_enabled, Ordering::Release);
    if info.wol_enabled {
        state.wolopts.store(wake::WAKE_MAGIC, Ordering::Release);
    }
    // Linux `ixgbe_get_hw_control` (+ the no-snoop disable the built-in sets).
    bank.set_bits(hw::REG_CTRL_EXT, CTRL_EXT_DRV_LOAD | CTRL_EXT_NS_DIS);

    let links = bank.read32(hw::REG_LINKS);
    let mut link_state = link::LinkState::new(&info);
    link_state.link_up = links & hw::LINKS_UP != 0;
    link_state.link_speed = link::links_speed(links);
    let (seed_up, seed_speed) = (link_state.link_up, link_state.link_speed);
    let kind = info.kind;
    if !state.set_link(LinkCtx {
        info,
        state: link_state,
        published: None,
        rar0: (bank.read32(REG_RAL0), bank.read32(REG_RAH0)),
    }) {
        return Err(-16);
    }

    alloc_rings(state, dev)?;
    configure_datapath(state, &mut bank, kind)?;

    // One MSI-X vector (entry 0) for queue 0 and the other causes. Without
    // MSI-X the poller alone services the port.
    // SAFETY: `dev` is the live context passed by the kernel trampoline.
    let msix = unsafe { narf_msix_enable(dev) };
    if msix == 0 {
        let mut vector = 0u16;
        // SAFETY: `vector` is writable for the duration of the call.
        if unsafe { narf_msix_claim(dev, &mut vector) } != 0 {
            return Err(-5);
        }
        // SAFETY: `datapath_irq` has the required C ABI and remains mapped
        // for the lifetime of this module-owned device context.
        if unsafe { narf_irq_set_handler(dev, vector, datapath_irq as usize, dev) } != 0 {
            return Err(-5);
        }
        state.msix.store(true, Ordering::Release);
    } else if msix != -95 {
        return Err(msix);
    }

    let mut ifindex = 0u32;
    // SAFETY: `mac` and `ifindex` are live locals and `net_tx` remains mapped
    // until the context is torn down before module unmap.
    if unsafe { narf_netif_register_with_context(dev, mac.as_ptr(), net_tx as usize, &mut ifindex) }
        != 0
        || ifindex == 0
    {
        return Err(-5);
    }
    state.ifindex.store(ifindex, Ordering::Release);
    publish_link(state, dev, seed_up, seed_speed);
    state
        .next_link_ns
        .store(hw::monotonic_ns(), Ordering::Relaxed);
    state.ready.store(true, Ordering::Release);

    if state
        .with_link(|ctx| {
            ctx.published = Some((seed_up, seed_speed));
            arm_interrupts(state, &mut bank, ctx);
        })
        .is_none()
    {
        return Err(-16);
    }
    sleep::register(dev, system_sleep)?;
    if wake::offer(dev, ifindex, state, ethtool).is_err() {
        // The interface is of use without them.
        log("ixgbe(.ko): no Wake-on-LAN operations\n");
    }

    // Always keep the periodic pump: it runs the 250-ms link service, is the
    // only datapath without MSI-X, and closes missed-edge gaps with it.
    // SAFETY: `datapath_poll` is valid module text until teardown.
    if unsafe { narf_spawn_poller(dev, datapath_poll as usize, dev) } != 0 {
        return Err(-5);
    }
    Ok(())
}

/// `ixgbe_configure_msix`, `ixgbe_setup_gpie` and `ixgbe_irq_enable`: queue 0
/// on entry 0, auto-cleared; GPIE, misc routing, auto-mask, the other causes;
/// then queue 0.
fn arm_interrupts(state: &DeviceState, bank: &mut Bar0, ctx: &LinkCtx) {
    let msix = state.msix.load(Ordering::Acquire);
    if msix {
        let _ = queues::route_queue_vector(bank, 0, 0);
        bank.write32(REG_EIAC, QUEUE0_CAUSE);
    }
    link::arm_other_causes(bank, &ctx.info, &ctx.state, msix);
    if msix {
        // The vector also carries queue 0: throttle it at the queue rate
        // (`IXGBE_20K_ITR`), not the 1950 the other-cause vector gets.
        bank.write32(link::REG_EITR0, QUEUE_EITR);
        bank.write32(REG_EIMS_EX0, QUEUE0_CAUSE);
    }
}

/// `ixgbe_get_wol` and `ixgbe_set_wol`.
impl WakeOnLan for DeviceState {
    fn wol(&self) -> (u32, u32) {
        if self.wol_supported.load(Ordering::Acquire) {
            (wol::WAKE_MODES, self.wolopts.load(Ordering::Acquire))
        } else {
            (0, 0)
        }
    }

    fn set_wol(&self, wolopts: u32) -> Result<bool, i32> {
        let filters = wol::WolConfig::from_wolopts(wolopts).ok_or(-95)?;
        if !self.wol_supported.load(Ordering::Acquire) {
            return if wolopts == 0 { Ok(false) } else { Err(-95) };
        }
        self.wolopts.store(wolopts, Ordering::Release);
        Ok(filters.wufc_word() != 0)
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
    let mut bank = Bar0 {
        dev: token,
        bar: state.bar0.load(Ordering::Acquire),
    };
    match event {
        sleep::SUSPEND => suspend(state, &mut bank),
        sleep::RESUME => resume(state, &mut bank),
        _ => 0,
    }
}

/// `__ixgbe_shutdown`: stop the port, arm the wake-up filters and give the
/// function back to the firmware.
fn suspend(state: &DeviceState, bank: &mut Bar0) -> i32 {
    if !state.ready.load(Ordering::Acquire) {
        // A port that did not come up has nothing to stop.
        return 0;
    }
    // No pass starts from here on; wait for those that run.
    state.asleep.store(true, Ordering::Release);
    let (Some(_tx), Some(_rx)) = (sleep::claim(&state.tx_busy), sleep::claim(&state.rx_busy))
    else {
        return sleep::AGAIN;
    };
    let stopped = state.with_link(|ctx| {
        let filters = wol::WolConfig::from_wolopts(state.wolopts.load(Ordering::Acquire))
            .filter(|filters| filters.wufc_word() != 0);
        ctx.info.wol_enabled = filters.is_some();
        // Without SR-IOV or RSS the port has one queue each way.
        let queues = queues::QueueConfig::single();
        let dev = bank.dev;
        link::run_sync(link::stop_queues(
            &mut *bank,
            &mut link::BusyDelay,
            &mut KabiPciCfg { dev },
            &queues,
        ));
        // As in Linux, a reset that fails stops no sleep: the resume resets
        // again.
        if reset_mac(bank, ctx).is_err() {
            log("ixgbe(.ko): no reset for the sleep\n");
        }
        pm::set_wake(bank, filters);
        link::run_sync(pm::suspend_link(
            &mut *bank,
            &mut link::BusyDelay,
            &ctx.info,
            &mut ctx.state,
            filters.is_some(),
        ));
        bank.clear_bits(hw::REG_CTRL_EXT, CTRL_EXT_DRV_LOAD);
        ctx.published = None;
    });
    if stopped.is_none() {
        return sleep::AGAIN;
    }
    publish_link(state, bank.dev, false, 0);
    0
}

/// `ixgbe_resume`: reset the MAC, then the program of the probe with empty
/// rings. The link service brings the link up again.
fn resume(state: &DeviceState, bank: &mut Bar0) -> i32 {
    if !state.asleep.load(Ordering::Acquire) {
        return 0;
    }
    let Some(started) = state.with_link(|ctx| restart(state, bank, ctx)) else {
        return sleep::AGAIN;
    };
    let rc = match started {
        Ok(()) => {
            state
                .next_link_ns
                .store(hw::monotonic_ns(), Ordering::Relaxed);
            0
        }
        Err(errno) => {
            log("ixgbe(.ko): no restart after a sleep; interface down\n");
            mask_all(bank);
            state.ready.store(false, Ordering::Release);
            errno
        }
    };
    state.asleep.store(false, Ordering::Release);
    rc
}

fn restart(state: &DeviceState, bank: &mut Bar0, ctx: &mut LinkCtx) -> Result<(), i32> {
    wol::WolConfig::disarm(bank);
    mask_all(bank);
    reset_mac(bank, ctx)?;
    bank.set_bits(hw::REG_CTRL_EXT, CTRL_EXT_DRV_LOAD | CTRL_EXT_NS_DIS);
    empty_rings(state, bank.dev)?;
    configure_datapath(state, bank, ctx.info.kind)?;
    ctx.state.relink(&ctx.info);
    arm_interrupts(state, bank, ctx);
    if bank.read32(link::REG_STATUS) == u32::MAX {
        return Err(-5);
    }
    Ok(())
}

/// Reset the MAC of a port that ran, mask it and give it its address back
/// (`ixgbe_reset`).
fn reset_mac(bank: &mut Bar0, ctx: &mut LinkCtx) -> Result<(), i32> {
    let dev = bank.dev;
    let args = link::ResetArgs {
        multispeed: ctx.state.sfp.is_some_and(|module| module.multispeed),
        phy: ctx.state.phy,
        reset_if_overtemp: false,
    };
    let reset = link::run_sync(link::reset_mac_with(
        &mut *bank,
        &mut link::BusyDelay,
        &mut KabiPciCfg { dev },
        &mut ctx.info,
        args,
    ));
    mask_all(bank);
    // `ixgbe_set_rar_generic`.
    bank.write32(REG_RAL0, ctx.rar0.0);
    bank.write32(REG_RAH0, ctx.rar0.1);
    reset.map_err(|_| -5)
}

/// Register the 82599/X540 matches through the kernel ABI. X550, X550EM
/// and E610 stay built-in only (see the crate docs).
pub fn register() {
    for &id in hw::MODULE_DEV_IDS {
        // SAFETY: static name, static C ABI callback; kernel scopes every token.
        unsafe {
            narf_register_pci_driver(b"ixgbe".as_ptr(), 5, INTEL_VENDOR, id, probe_c as usize);
        }
    }
}

/// Stop one port (Linux `ixgbe_down` + `ixgbe_release_hw_control`): mask,
/// reset the MAC — which stops RX, flushes every queue and disables PCIe
/// mastering before CTRL.RST — and hand the port back to firmware. True
/// when the reset completed, i.e. no DMA can still be in flight.
fn quiesce(state: &DeviceState, bank: &mut Bar0) -> bool {
    mask_all(bank);
    let dev = bank.dev;
    let reset = state.with_link(|ctx| {
        link::run_sync(link::reset_mac_with(
            &mut *bank,
            &mut link::BusyDelay,
            &mut KabiPciCfg { dev },
            &mut ctx.info,
            link::ResetArgs::default(),
        ))
        .is_ok()
    });
    bank.clear_bits(hw::REG_CTRL_EXT, CTRL_EXT_DRV_LOAD);
    reset == Some(true)
}

/// The kernel stops callbacks before exit. A port whose reset fails keeps
/// its DMA allocations quarantined even after module text/context
/// destruction. Called by the macro-generated `narf_module_exit`.
pub fn exit() {
    for state in &DEVICES {
        state.ready.store(false, Ordering::Release);
        let dev = state.dev_token.load(Ordering::Acquire);
        let bar = state.bar0.load(Ordering::Acquire);
        if dev == 0 || bar == 0 {
            continue;
        }
        let ifindex = state.ifindex.swap(0, Ordering::AcqRel);
        if ifindex != 0 {
            // SAFETY: `ifindex` was registered on `dev` by this module; the
            // kernel validates ownership.
            let _ = unsafe { narf_netif_unregister(dev, ifindex) };
        }
        state.carrier.store(false, Ordering::Release);
        if quiesce(state, &mut Bar0 { dev, bar }) {
            // SAFETY: the MAC reset disabled PCIe mastering and completed;
            // the device can no longer reach any buffer.
            let _ = unsafe { narf_dma_retain_on_teardown(dev, 0) };
        }
    }
}

#[cfg(test)]
#[path = "module_tests.rs"]
mod tests;
