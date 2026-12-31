// SPDX-License-Identifier: GPL-2.0-or-later
// SPDX-FileCopyrightText: NARF contributors
// Linux driver family: drivers/net/ethernet/realtek/. See LICENSES.md.

//! RTL8139 loadable-module datapath over the device KABI.
//!
//! Re-implements the Linux 8139too sequences (`rtl8139_init_board`,
//! `rtl8139_hw_start`, `rtl8139_start_xmit`, `rtl8139_tx_interrupt`,
//! `rtl8139_rx`, `rtl8139_rx_err`, `rtl8139_interrupt`,
//! `rtl8139_tx_timeout_task`, `rtl8139_close`) on the shared wired-NIC module
//! platform:
//!
//! * the 64 KiB RX ring and the four TX bounce buffers are allocated below
//!   4 GiB, since `RxBuf` and `TxAddr0..3` are 32-bit registers;
//! * the receiver runs without `RxCfgWrap` (Linux `RX_BUF_IDX == 3`), so a
//!   frame that crosses the end of the ring continues at its start and is
//!   copied modulo the ring size (Linux `wrap_copy`);
//! * a bad RX header restarts the receiver and the read offset together
//!   (Linux `rtl8139_rx_err`);
//! * runt TX frames are padded to `ETH_ZLEN` with zeroes, never with stale
//!   bytes of an earlier frame;
//! * RX cleaning is serialized between the INTx callback and the poller by
//!   one gate held across the whole budgeted pass (Linux `tp->rx_lock`
//!   around `rtl8139_rx`), while the per-frame ring cursor has its own lock
//!   for the stack's nested synchronous drain.

use crate::platform::{self, ffi, network, time::Deadline, BusDevice, DmaBuffer, Lock, MmioRegion};
#[cfg(not(feature = "builtin"))]
use alloc::sync::Arc as TcbArc;
use alloc::vec::Vec;
use core::sync::atomic::{fence, AtomicBool, AtomicU32, AtomicU8, Ordering};
#[cfg(feature = "builtin")]
use narf_lib::tcb_arena::TcbArc;

const NAME: &[u8] = b"rtl8139";

/// Linux `rtl8139_pci_tbl` vendor/device pairs. The table's three
/// any-vendor subsystem matches cannot be expressed through
/// `narf_register_pci_driver`, which matches vendor and device only.
const PCI_IDS: &[(u16, u16)] = &[
    (0x10ec, 0x8139),
    (0x10ec, 0x8138),
    (0x1113, 0x1211),
    (0x1500, 0x1360),
    (0x4033, 0x1360),
    (0x1186, 0x1300),
    (0x1186, 0x1340),
    (0x13d1, 0xab06),
    (0x1259, 0xa117),
    (0x1259, 0xa11e),
    (0x14ea, 0xab06),
    (0x14ea, 0xab07),
    (0x11db, 0x1234),
    (0x1432, 0x9130),
    (0x02ac, 0x1012),
    (0x018a, 0x0106),
    (0x126c, 0x1211),
    (0x1743, 0x8139),
    (0x021b, 0x8139),
    (0x16ec, 0xab06),
];

/// BAR1 is the memory-mapped register window (BAR0 is the same registers
/// in I/O space), as Linux `rtl8139_init_board` with `use_io == false`.
const BAR_MMIO: u8 = 1;
/// Linux `RTL_MIN_IO_SIZE`.
const MIN_MMIO_LEN: u64 = 0x80;

// Registers (Linux 8139too `enum RTL8139_registers`).
const REG_MAC0: u64 = 0x00;
const REG_MAR0: u64 = 0x08;
const REG_TX_STATUS0: u64 = 0x10;
const REG_TX_ADDR0: u64 = 0x20;
const REG_RX_BUF: u64 = 0x30;
const REG_CHIP_CMD: u64 = 0x37;
const REG_RX_BUF_PTR: u64 = 0x38;
const REG_INTR_MASK: u64 = 0x3c;
const REG_INTR_STATUS: u64 = 0x3e;
const REG_TX_CONFIG: u64 = 0x40;
const REG_RX_CONFIG: u64 = 0x44;
const REG_RX_MISSED: u64 = 0x4c;
const REG_CFG9346: u64 = 0x50;
const REG_CONFIG1: u64 = 0x52;
const REG_MEDIA_STATUS: u64 = 0x58;
const REG_CONFIG3: u64 = 0x59;
const REG_CONFIG4: u64 = 0x5a;
const REG_HLT_CLK: u64 = 0x5b;
const REG_MULTI_INTR: u64 = 0x5c;
const REG_BASIC_MODE_CTRL: u64 = 0x62;
const REG_NWAY_ADVERT: u64 = 0x66;
const REG_NWAY_LPAR: u64 = 0x68;

// ChipCmd bits.
const CMD_RESET: u8 = 0x10;
const CMD_RX_ENB: u8 = 0x08;
const CMD_TX_ENB: u8 = 0x04;
const RX_BUF_EMPTY: u8 = 0x01;

// IntrStatus / IntrMask bits.
const PCI_ERR: u16 = 0x8000;
const PCS_TIMEOUT: u16 = 0x4000;
const RX_FIFO_OVER: u16 = 0x40;
const RX_UNDERRUN: u16 = 0x20;
const RX_OVERFLOW: u16 = 0x10;
const TX_ERR: u16 = 0x08;
const TX_OK: u16 = 0x04;
const RX_ERR: u16 = 0x02;
const RX_OK: u16 = 0x01;
const RX_ACK_BITS: u16 = RX_FIFO_OVER | RX_OVERFLOW | RX_OK;
/// Linux `rtl8139_intr_mask`.
const INTR_MASK: u16 = PCI_ERR
    | PCS_TIMEOUT
    | RX_UNDERRUN
    | RX_OVERFLOW
    | RX_FIFO_OVER
    | TX_ERR
    | TX_OK
    | RX_ERR
    | RX_OK;
/// Linux `rtl8139_norx_intr_mask`: RX left to the poll pass.
const NORX_INTR_MASK: u16 = PCI_ERR | PCS_TIMEOUT | RX_UNDERRUN | TX_ERR | TX_OK | RX_ERR;

// TxStatus bits.
const TX_STAT_OK: u32 = 0x8000;
const TX_UNDERRUN: u32 = 0x4000;
const TX_OUT_OF_WINDOW: u32 = 0x2000_0000;
const TX_ABORTED: u32 = 0x4000_0000;

// TxConfig: Linux `rtl8139_tx_config` = TxIFG96 | TX_DMA_BURST 6 | TX_RETRY 8.
const TX_CONFIG: u32 = (3 << 24) | (6 << 8) | (8 << 4);
const TX_CLEAR_ABT: u32 = 1;
const HW_REVID_MASK: u32 = hw_revid(1, 1, 1, 1, 1, 1, 1);

// RxConfig: Linux `rtl8139_rx_config` for `RX_BUF_IDX == 3` (64 KiB ring,
// RX_FIFO_THRESH 7, RX_DMA_BURST 7, *no* RxCfgWrap) plus the
// `__set_rx_mode` accept bits for IFF_ALLMULTI: broadcast, our own unicast
// address and every multicast (the module ABI carries no RX filter list).
const ACCEPT_MY_PHYS: u32 = 0x02;
const ACCEPT_MULTICAST: u32 = 0x04;
const ACCEPT_BROADCAST: u32 = 0x08;
const RX_CFG_WRAP: u32 = 0x80;
const RX_CFG_RCV_64K: u32 = 3 << 11;
const RX_CONFIG: u32 =
    RX_CFG_RCV_64K | (7 << 13) | (7 << 8) | ACCEPT_BROADCAST | ACCEPT_MY_PHYS | ACCEPT_MULTICAST;
const _: () = assert!(RX_CONFIG & RX_CFG_WRAP == 0);

const CFG9346_UNLOCK: u8 = 0xc0;
const CFG9346_LOCK: u8 = 0x00;
const CONFIG1_SLEEP: u8 = 0x02;
const CONFIG1_PWRDN: u8 = 0x01;
const CONFIG3_MAGIC: u8 = 0x20;
const CONFIG4_LWPTN: u8 = 0x04;
const MULTI_INTR_CLEAR: u16 = 0xf000;

// MediaStatus / MII bits.
const MSR_LINKB: u8 = 0x04;
const MSR_SPEED_10: u8 = 0x08;
const BMCR_ANENABLE: u16 = 0x1000;
const BMCR_FULLDPLX: u16 = 0x0100;
const LPA_100FULL: u16 = 0x0100;
const LPA_100HALF: u16 = 0x0080;
const LPA_10FULL: u16 = 0x0040;

// PCI command bits the module may change (`narf_pci_command`).
const PCI_COMMAND_MASTER: u16 = 0x0004;
const PCI_COMMAND_INTX_DISABLE: u16 = 0x0400;

/// Linux `RX_BUF_LEN` for `RX_BUF_IDX == 3`.
const RX_BUF_LEN: usize = 64 * 1024;
/// The ring plus Linux's 16-byte `RX_BUF_PAD`, with a further guard so no
/// chip write past the nominal end can land outside the allocation.
const RX_RING_BYTES: usize = RX_BUF_LEN + 16 + 2048;
const NUM_TX_DESC: usize = 4;
/// Linux `MAX_ETH_FRAME_SIZE` (= `TX_BUF_SIZE`).
const MAX_ETH_FRAME_SIZE: usize = 1792;
const TX_BUF_STRIDE: usize = 2048;
const ETH_ZLEN: usize = 60;
const ETH_HLEN: usize = 14;
/// Linux `tp->tx_flag` start: `(TX_FIFO_THRESH << 11) & 0x003f0000`.
const TX_FLAG_INIT: u32 = (256 << 11) & 0x003f_0000;
const TX_FLAG_STEP: u32 = 0x0002_0000;
const TX_FLAG_MAX: u32 = 0x0030_0000;
/// Linux `TX_TIMEOUT` (6 * HZ).
const TX_TIMEOUT_MS: u64 = 6_000;
/// Linux `fifo_copy_timeout`: two jiffies, 20 ms at HZ = 100.
const FIFO_COPY_TIMEOUT_MS: u64 = 20;
/// RX header length while the chip still copies a frame from its FIFO.
const RX_EARLY_SIZE: usize = 0xfff0;
const RX_STATUS_OK: u32 = 0x0001;
/// Frames handed to the stack per poll or interrupt pass (NAPI weight).
const RX_BUDGET: usize = 64;
/// Linux `rtl8139_chip_reset`: 1000 polls 10 us apart.
const RESET_TIMEOUT_MS: u64 = 10;

const RUNNING: u8 = 0;
const FAILED: u8 = 1;
const STOPPED: u8 = 2;
const SUSPENDED: u8 = 3;

const fn hw_revid(b30: u32, b29: u32, b28: u32, b27: u32, b26: u32, b23: u32, b22: u32) -> u32 {
    (b30 << 30) | (b29 << 29) | (b28 << 28) | (b27 << 27) | (b26 << 26) | (b23 << 23) | (b22 << 22)
}

const HAS_HLT_CLK: u8 = 1;
const HAS_LWAKE: u8 = 2;
/// Linux `rtl_chip_info[]`, in its order: `TxConfig` revision, flags.
const CHIPS: &[(u32, u8)] = &[
    (hw_revid(1, 0, 0, 0, 0, 0, 0), HAS_HLT_CLK), // RTL-8139
    (hw_revid(1, 1, 0, 0, 0, 0, 0), HAS_HLT_CLK), // RTL-8139 rev K
    (hw_revid(1, 1, 1, 0, 0, 0, 0), HAS_HLT_CLK), // RTL-8139A
    (hw_revid(1, 1, 1, 0, 0, 1, 0), HAS_HLT_CLK), // RTL-8139A rev G
    (hw_revid(1, 1, 1, 1, 0, 0, 0), HAS_LWAKE),   // RTL-8139B
    (hw_revid(1, 1, 1, 1, 1, 0, 0), HAS_LWAKE),   // RTL-8130
    (hw_revid(1, 1, 1, 0, 1, 0, 0), HAS_LWAKE),   // RTL-8139C
    (hw_revid(1, 1, 1, 1, 0, 1, 0), HAS_LWAKE),   // RTL-8100
    (hw_revid(1, 1, 1, 0, 1, 0, 1), HAS_HLT_CLK | HAS_LWAKE), // RTL-8100B/8139D
    (hw_revid(1, 1, 1, 0, 1, 1, 1), HAS_LWAKE),   // RTL-8101
];
/// Linux `CH_8139B`: the first chip with Config3/Config4 wake bits.
const CH_8139B: usize = 4;

struct RxCursor {
    /// Linux `tp->cur_rx`, kept modulo the ring size.
    cur: usize,
    /// Linux `tp->fifo_copy_timeout`.
    fifo_copy_deadline: Option<Deadline>,
}

struct TxRing {
    /// Linux `tp->cur_tx` / `tp->dirty_tx`.
    cur: usize,
    dirty: usize,
    /// Linux `tp->tx_flag`: early-TX threshold, raised on FIFO underrun.
    flag: u32,
    /// Bytes the stack handed over for each in-flight slot.
    len: [usize; NUM_TX_DESC],
    /// Watchdog deadline of each in-flight slot.
    deadline: [Option<Deadline>; NUM_TX_DESC],
}

enum Rx {
    Frame(usize),
    Empty,
    Reset,
}

enum Clean {
    Done,
    More,
    Busy,
}

struct Gate<'a>(&'a AtomicBool);
impl<'a> Gate<'a> {
    fn enter(flag: &'a AtomicBool) -> Option<Self> {
        flag.compare_exchange(false, true, Ordering::AcqRel, Ordering::Acquire)
            .ok()
            .map(|_| Self(flag))
    }
}
impl Drop for Gate<'_> {
    fn drop(&mut self) {
        self.0.store(false, Ordering::Release);
    }
}

struct Rtl8139 {
    device: BusDevice,
    mmio: MmioRegion,
    rx_ring: DmaBuffer,
    tx_bufs: DmaBuffer,
    rx_bus: u32,
    tx_bus: u32,
    mac: [u8; 6],
    chipset: usize,
    rx: Lock<RxCursor>,
    tx: Lock<TxRing>,
    /// One budgeted RX pass at a time (interrupt callback or poller).
    rx_cleaning: AtomicBool,
    /// One TX completion walk at a time, so batches reach the stack in order.
    reaping: AtomicBool,
    /// The interrupt callback left RX interrupts masked for the poller.
    rx_irq_off: AtomicBool,
    /// An INTx line is bound and the chip's IntrMask is live.
    intx: AtomicBool,
    state: AtomicU8,
    rx_errors: AtomicU32,
    tx_errors: AtomicU32,
}

static DEVICES: Lock<Vec<TcbArc<Rtl8139>>> = Lock::new(Vec::new());

fn lookup(token: u64) -> Option<TcbArc<Rtl8139>> {
    DEVICES
        .lock()
        .iter()
        .find(|nic| nic.device.token == token)
        .cloned()
}

/// Count one event; `Some(count)` on the 1st, 2nd, 4th, 8th... so failure
/// logs stay bounded.
fn log_event(counter: &AtomicU32) -> Option<u32> {
    let count = counter.fetch_add(1, Ordering::Relaxed).wrapping_add(1);
    count.is_power_of_two().then_some(count)
}

/// Linux `rtl8139_chip_reset`.
fn chip_reset(mmio: &MmioRegion) -> Result<(), i32> {
    // SAFETY: ChipCmd is the 8-bit command register of this BAR.
    unsafe { mmio.write8(REG_CHIP_CMD, CMD_RESET) };
    let done = platform::scheduler::responsive_spin_until(
        // SAFETY: as above; the reset bit self-clears.
        || unsafe { mmio.read8(REG_CHIP_CMD) } & CMD_RESET == 0,
        Deadline::after_ms(RESET_TIMEOUT_MS),
    );
    if done && !mmio.failed() {
        Ok(())
    } else {
        Err(-5)
    }
}

/// Linux `rtl8139_init_board` after the BAR is mapped: wake old chips,
/// reject a dead function, identify the chip and take it out of the
/// wake-on-LAN states the BIOS may have left, then soft-reset it.
fn init_board(mmio: &MmioRegion) -> Result<usize, i32> {
    // SAFETY: every offset below names a register of the documented width
    // in this function's own MMIO BAR.
    unsafe {
        mmio.write8(REG_HLT_CLK, b'R');
        let tx_config = mmio.read32(REG_TX_CONFIG);
        if tx_config == u32::MAX || mmio.failed() {
            return Err(-5);
        }
        let version = tx_config & HW_REVID_MASK;
        // Unknown revisions are treated as the original RTL-8139.
        let chipset = CHIPS
            .iter()
            .position(|&(revid, _)| revid == version)
            .unwrap_or(0);
        if chipset >= CH_8139B {
            // Linux's Config1 PM-enable rewrite stores the unchanged value
            // back, so only the LWPTN clear has an effect on hardware.
            if CHIPS[chipset].1 & HAS_LWAKE != 0 {
                let config4 = mmio.read8(REG_CONFIG4);
                if config4 & CONFIG4_LWPTN != 0 {
                    mmio.write8(REG_CFG9346, CFG9346_UNLOCK);
                    mmio.write8(REG_CONFIG4, config4 & !CONFIG4_LWPTN);
                    mmio.write8(REG_CFG9346, CFG9346_LOCK);
                }
            }
        } else {
            let config1 = mmio.read8(REG_CONFIG1);
            mmio.write8(REG_CONFIG1, config1 & !(CONFIG1_SLEEP | CONFIG1_PWRDN));
        }
        chip_reset(mmio)?;
        Ok(chipset)
    }
}

impl Rtl8139 {
    fn state(&self) -> u8 {
        self.state.load(Ordering::Acquire)
    }

    fn running(&self) -> bool {
        self.state() == RUNNING
    }

    /// Linux `rtl8139_hw_start`, with the ring reset of
    /// `rtl8139_init_ring` / `rtl8139_tx_clear`. Callers hold both ring
    /// locks, so no TX post or RX read can interleave with the reset.
    fn hw_start(&self, rx: &mut RxCursor, tx: &mut TxRing) -> Result<(), i32> {
        let mmio = &self.mmio;
        if CHIPS[self.chipset].1 & HAS_HLT_CLK != 0 {
            // SAFETY: HltClk is an 8-bit register of this BAR.
            unsafe { mmio.write8(REG_HLT_CLK, b'R') };
        }
        chip_reset(mmio)?;
        rx.cur = 0;
        rx.fifo_copy_deadline = None;
        tx.cur = 0;
        tx.dirty = 0;
        tx.flag = TX_FLAG_INIT;
        tx.len = [0; NUM_TX_DESC];
        tx.deadline = [None; NUM_TX_DESC];
        let mac = self.mac;
        // SAFETY: every offset below names a register of the documented
        // width; the ring and buffer bus addresses are this device's own
        // 32-bit DMA mappings, live for the device's lifetime.
        unsafe {
            mmio.write8(REG_CFG9346, CFG9346_UNLOCK);
            let _ = mmio.read8(REG_CFG9346);
            mmio.write32(
                REG_MAC0,
                u32::from_le_bytes([mac[0], mac[1], mac[2], mac[3]]),
            );
            let _ = mmio.read32(REG_MAC0);
            mmio.write32(
                REG_MAC0 + 4,
                u32::from(u16::from_le_bytes([mac[4], mac[5]])),
            );
            let _ = mmio.read32(REG_MAC0 + 4);
            mmio.write32(REG_RX_BUF, self.rx_bus);
            let _ = mmio.read32(REG_RX_BUF);
            // Linux: Tx/Rx must be enabled before the thresholds are set.
            mmio.write8(REG_CHIP_CMD, CMD_RX_ENB | CMD_TX_ENB);
            mmio.write32(REG_RX_CONFIG, RX_CONFIG);
            mmio.write32(REG_TX_CONFIG, TX_CONFIG);
            if self.chipset >= CH_8139B {
                // No magic-packet scanning behind the stack's back.
                let config3 = mmio.read8(REG_CONFIG3);
                mmio.write8(REG_CONFIG3, config3 & !CONFIG3_MAGIC);
            }
            mmio.write8(REG_CFG9346, CFG9346_LOCK);
            for i in 0..NUM_TX_DESC {
                let reg = REG_TX_ADDR0 + 4 * i as u64;
                mmio.write32(reg, self.tx_bus + (i * TX_BUF_STRIDE) as u32);
                let _ = mmio.read32(reg);
            }
            mmio.write32(REG_RX_MISSED, 0);
            // `__set_rx_mode` for IFF_ALLMULTI: open multicast hash filter.
            mmio.write32(REG_MAR0, u32::MAX);
            let _ = mmio.read32(REG_MAR0);
            mmio.write32(REG_MAR0 + 4, u32::MAX);
            let _ = mmio.read32(REG_MAR0 + 4);
            // No early-RX interrupts.
            let multi = mmio.read16(REG_MULTI_INTR);
            mmio.write16(REG_MULTI_INTR, multi & MULTI_INTR_CLEAR);
            let cmd = mmio.read8(REG_CHIP_CMD);
            if cmd & (CMD_RX_ENB | CMD_TX_ENB) != CMD_RX_ENB | CMD_TX_ENB {
                mmio.write8(REG_CHIP_CMD, CMD_RX_ENB | CMD_TX_ENB);
            }
        }
        self.rx_irq_off.store(false, Ordering::Release);
        let mask = if self.intx.load(Ordering::Acquire) {
            INTR_MASK
        } else {
            0
        };
        // SAFETY: IntrMask is a 16-bit register of this BAR.
        unsafe { mmio.write16(REG_INTR_MASK, mask) };
        if mmio.failed() {
            Err(-5)
        } else {
            Ok(())
        }
    }

    /// Stop TX/RX DMA and interrupts (Linux `rtl8139_close`).
    fn stop_chip(&self) {
        // SAFETY: IntrMask and ChipCmd are registers of this BAR.
        unsafe {
            self.mmio.write16(REG_INTR_MASK, 0);
            self.mmio.write8(REG_CHIP_CMD, 0);
            let _ = self.mmio.read8(REG_CHIP_CMD);
        }
    }

    fn fail(&self, why: &str) {
        if self.state.swap(FAILED, Ordering::AcqRel) == RUNNING {
            narf_module_rt::printkln!("rtl8139: {why}; interface down, DMA retained");
            self.stop_chip();
        }
    }

    /// Linux `rtl8139_isr_ack`.
    fn isr_ack(&self) {
        // SAFETY: IntrStatus is the 16-bit write-one-to-clear register.
        unsafe {
            let status = self.mmio.read16(REG_INTR_STATUS) & RX_ACK_BITS;
            if status != 0 {
                if status & (RX_FIFO_OVER | RX_OVERFLOW) != 0 {
                    self.rx_errors.fetch_add(1, Ordering::Relaxed);
                }
                self.mmio.write16(REG_INTR_STATUS, RX_ACK_BITS);
                let _ = self.mmio.read16(REG_INTR_STATUS);
            }
        }
    }

    /// Linux `rtl8139_rx_err`: restart the receiver and the read offset
    /// together. Toggling RxEnb (and the RxConfig write) returns the chip's
    /// write pointer to the ring start, so RxBuf, the read cursor and CAPR
    /// are re-established with it.
    fn rx_err(&self, rx: &mut RxCursor, status: u32) {
        if let Some(count) = log_event(&self.rx_errors) {
            narf_module_rt::printkln!(
                "rtl8139: RX header {status:#010x} at {:#06x}; receiver reset (errors={count})",
                rx.cur
            );
        }
        // SAFETY: ChipCmd, RxConfig, RxBuf and CAPR are registers of this
        // BAR; RxBuf gets this device's own 32-bit ring mapping.
        unsafe {
            let cmd = self.mmio.read8(REG_CHIP_CMD);
            self.mmio
                .write8(REG_CHIP_CMD, cmd & !(CMD_RX_ENB | RX_BUF_EMPTY));
            self.mmio.write8(REG_CHIP_CMD, CMD_RX_ENB | CMD_TX_ENB);
            self.mmio.write32(REG_RX_CONFIG, RX_CONFIG);
            self.mmio.write32(REG_RX_BUF, self.rx_bus);
            self.mmio.write16(REG_RX_BUF_PTR, 0u16.wrapping_sub(16));
            let _ = self.mmio.read16(REG_RX_BUF_PTR);
        }
        rx.cur = 0;
        rx.fifo_copy_deadline = None;
    }

    /// Linux `wrap_copy`: the receiver runs without RxCfgWrap, so a frame
    /// that reaches the end of the 64 KiB ring continues at its start.
    fn wrap_copy(&self, offset: usize, out: &mut [u8]) {
        let offset = offset % RX_BUF_LEN;
        let first = out.len().min(RX_BUF_LEN - offset);
        // SAFETY: `offset < RX_BUF_LEN` and `first <= RX_BUF_LEN - offset`
        // keep the first copy inside the ring; the wrapped remainder starts
        // at offset 0 and is at most MAX_ETH_FRAME_SIZE bytes. `out` is a
        // distinct local buffer of `out.len()` bytes.
        unsafe {
            core::ptr::copy_nonoverlapping(
                self.rx_ring.cpu_ptr_at::<u8>(offset as u64),
                out.as_mut_ptr(),
                first,
            );
            core::ptr::copy_nonoverlapping(
                self.rx_ring.cpu_ptr_at::<u8>(0),
                out.as_mut_ptr().add(first),
                out.len() - first,
            );
        }
    }

    /// One step of Linux `rtl8139_rx`: copy the next frame out of the ring
    /// and release its space. `may_reset` is false on the stack's nested
    /// drain, which must not restart hardware; the bad header then waits
    /// for the next poll or interrupt pass.
    fn take_frame(&self, out: &mut [u8; MAX_ETH_FRAME_SIZE], may_reset: bool) -> Rx {
        let mut rx = self.rx.lock();
        if !self.running() {
            return Rx::Empty;
        }
        // SAFETY: ChipCmd is an 8-bit register of this BAR.
        let cmd = unsafe { self.mmio.read8(REG_CHIP_CMD) };
        if self.mmio.failed() {
            return Rx::Empty;
        }
        if cmd & RX_BUF_EMPTY != 0 {
            self.isr_ack();
            return Rx::Empty;
        }
        let offset = rx.cur % RX_BUF_LEN;
        // Order the header read after the chip's buffer-empty report.
        fence(Ordering::Acquire);
        // SAFETY: `offset` is 4-byte aligned and below RX_BUF_LEN, so the
        // header lies inside the ring allocation; the chip owns its writes,
        // hence the volatile read.
        let status = u32::from_le(unsafe {
            core::ptr::read_volatile(self.rx_ring.cpu_ptr_at::<u32>(offset as u64))
        });
        let mut size = (status >> 16) as usize;
        if size == RX_EARLY_SIZE {
            let pending = rx.fifo_copy_deadline;
            match pending {
                None => {
                    rx.fifo_copy_deadline = Some(Deadline::after_ms(FIFO_COPY_TIMEOUT_MS));
                    self.isr_ack();
                    return Rx::Empty;
                }
                Some(deadline) if !deadline.expired() || !may_reset => {
                    self.isr_ack();
                    return Rx::Empty;
                }
                // Hung FIFO: fall through to the receiver reset.
                Some(_) => size = 0,
            }
        }
        if !(8..=MAX_ETH_FRAME_SIZE + 4).contains(&size) || status & RX_STATUS_OK == 0 {
            if !may_reset {
                return Rx::Empty;
            }
            self.rx_err(&mut rx, status);
            return Rx::Reset;
        }
        rx.fifo_copy_deadline = None;
        // The four-byte CRC trails the frame.
        let len = size - 4;
        self.wrap_copy(offset + 4, &mut out[..len]);
        rx.cur = ((rx.cur + size + 4 + 3) & !3) % RX_BUF_LEN;
        // SAFETY: CAPR is the 16-bit read-pointer register of this BAR.
        unsafe {
            self.mmio
                .write16(REG_RX_BUF_PTR, (rx.cur as u16).wrapping_sub(16))
        };
        self.isr_ack();
        Rx::Frame(len)
    }

    /// Deliver one frame; true when the ring made progress.
    fn receive_one(&self, may_reset: bool) -> bool {
        let mut frame = [0u8; MAX_ETH_FRAME_SIZE];
        match self.take_frame(&mut frame, may_reset) {
            Rx::Frame(len) => {
                if len >= ETH_HLEN {
                    // Outside the cursor lock: the stack may re-enter
                    // `drain_rx` from a synchronous wait.
                    network::deliver(self.device.token, &mut frame[..len]);
                } else {
                    self.rx_errors.fetch_add(1, Ordering::Relaxed);
                }
                true
            }
            Rx::Empty | Rx::Reset => false,
        }
    }

    /// Linux `rtl8139_poll`'s `rtl8139_rx` pass under `tp->rx_lock`.
    fn clean_rx(&self, budget: usize) -> Clean {
        let Some(_cleaning) = Gate::enter(&self.rx_cleaning) else {
            return Clean::Busy;
        };
        for _ in 0..budget {
            if !self.receive_one(true) {
                return Clean::Done;
            }
        }
        Clean::More
    }

    /// Linux `rtl8139_tx_interrupt`, followed by the ordered completion
    /// report outside the TX lock.
    fn reap_tx(&self) -> Result<(), i32> {
        let Some(_reaping) = Gate::enter(&self.reaping) else {
            return Ok(());
        };
        let (mut packets, mut bytes) = (0u32, 0u64);
        {
            let mut tx = self.tx.lock();
            while tx.dirty != tx.cur {
                let entry = tx.dirty % NUM_TX_DESC;
                // SAFETY: TxStatus0..3 are 32-bit registers of this BAR.
                let status = unsafe { self.mmio.read32(REG_TX_STATUS0 + 4 * entry as u64) };
                if self.mmio.failed() || status & (TX_STAT_OK | TX_UNDERRUN | TX_ABORTED) == 0 {
                    break;
                }
                if status & (TX_OUT_OF_WINDOW | TX_ABORTED) != 0 {
                    if let Some(count) = log_event(&self.tx_errors) {
                        narf_module_rt::printkln!(
                            "rtl8139: TX error, status {status:#010x} (errors={count})"
                        );
                    }
                    if status & TX_ABORTED != 0 {
                        // Linux writes TxClearAbt alone; keep the IFG, DMA
                        // burst and retry fields of the running config.
                        // SAFETY: TxConfig / IntrStatus of this BAR.
                        unsafe {
                            self.mmio.write32(REG_TX_CONFIG, TX_CONFIG | TX_CLEAR_ABT);
                            self.mmio.write16(REG_INTR_STATUS, TX_ERR);
                        }
                    }
                } else if status & TX_UNDERRUN != 0 && tx.flag < TX_FLAG_MAX {
                    // Raise the early-TX threshold by 64 bytes.
                    tx.flag += TX_FLAG_STEP;
                }
                packets += 1;
                bytes += tx.len[entry] as u64;
                tx.deadline[entry] = None;
                tx.dirty = tx.dirty.wrapping_add(1);
            }
        }
        if packets != 0 {
            network::tx_complete(self.device.token, packets, bytes)?;
        }
        Ok(())
    }

    fn tx_stalled(&self) -> bool {
        let tx = self.tx.lock();
        tx.dirty != tx.cur
            && tx.deadline[tx.dirty % NUM_TX_DESC].is_some_and(|deadline| deadline.expired())
    }

    /// Linux `rtl8139_tx_timeout_task`: with admissions closed and both
    /// cleaners excluded, rebuild the chip and the rings from scratch.
    /// Returns false once the device has failed.
    fn recover(&self) -> bool {
        let token = self.device.token;
        let (Some(_reaping), Some(_cleaning)) =
            (Gate::enter(&self.reaping), Gate::enter(&self.rx_cleaning))
        else {
            // A cleaner is mid-pass; retry on the next poll.
            return true;
        };
        if network::tx_quiesce(token).is_err() {
            self.fail("TX quiesce failed");
            return false;
        }
        // SAFETY: IntrMask is a 16-bit register of this BAR.
        unsafe { self.mmio.write16(REG_INTR_MASK, 0) };
        let restarted = {
            let mut rx = self.rx.lock();
            let mut tx = self.tx.lock();
            self.running() && self.hw_start(&mut rx, &mut tx).is_ok()
        };
        if network::tx_reset(token, restarted).is_err() || !restarted {
            self.fail("TX timeout recovery failed");
            return false;
        }
        narf_module_rt::printkln!("rtl8139: TX timeout; chip reset and rings rebuilt");
        true
    }

    /// Linux `rtl8139_interrupt`, run in task context by the bound INTx
    /// line; the RX part is the NAPI pass Linux schedules from it.
    fn interrupt(&self) -> i32 {
        if self.state() == SUSPENDED {
            // Of another function on the line: this one's are masked.
            // SAFETY: this module bound the device's INTx line in probe.
            return i32::from(unsafe { ffi::narf_pci_intx_unmask(self.device.token) } != 0);
        }
        if !self.running() {
            return 1;
        }
        // SAFETY: IntrStatus is the 16-bit status register of this BAR.
        let status = unsafe { self.mmio.read16(REG_INTR_STATUS) };
        if self.mmio.failed() || status == u16::MAX {
            self.fail("interrupt status unreadable");
            return 1;
        }
        if status & INTR_MASK != 0 {
            let ack = status & !(RX_ACK_BITS | TX_ERR);
            if ack != 0 {
                // SAFETY: write-one-to-clear of the bits just read.
                unsafe { self.mmio.write16(REG_INTR_STATUS, ack) };
            }
            if status & (PCI_ERR | PCS_TIMEOUT | RX_UNDERRUN | RX_ERR) != 0 {
                // Linux `rtl8139_weird_interrupt`: restart the missed-frame
                // counter; carrier changes are read from MediaStatus by
                // every poll.
                // SAFETY: RxMissed is a 32-bit register of this BAR.
                unsafe { self.mmio.write32(REG_RX_MISSED, 0) };
                if let Some(count) = log_event(&self.rx_errors) {
                    narf_module_rt::printkln!(
                        "rtl8139: abnormal interrupt {status:#06x} (errors={count})"
                    );
                }
            }
            if status & (TX_OK | TX_ERR) != 0 {
                if self.reap_tx().is_err() {
                    self.fail("TX completion rejected");
                    return 1;
                }
                if status & TX_ERR != 0 {
                    // SAFETY: write-one-to-clear of TxErr.
                    unsafe { self.mmio.write16(REG_INTR_STATUS, TX_ERR) };
                }
            }
            if status & RX_ACK_BITS != 0 {
                match self.clean_rx(RX_BUDGET) {
                    Clean::Done => self.restore_rx_irq(),
                    Clean::More | Clean::Busy => {
                        // Leave the rest to the poller; it unmasks RX once
                        // the ring is drained. Mask first, flag second, so
                        // the poller can never miss the flag for a mask.
                        // SAFETY: IntrMask is a 16-bit register of this BAR.
                        unsafe { self.mmio.write16(REG_INTR_MASK, NORX_INTR_MASK) };
                        self.rx_irq_off.store(true, Ordering::Release);
                    }
                }
            }
        }
        // SAFETY: this module bound the device's INTx line in probe.
        if unsafe { ffi::narf_pci_intx_unmask(self.device.token) } != 0 {
            narf_module_rt::printkln!("rtl8139: INTx unmask failed; polling");
            self.intx.store(false, Ordering::Release);
            // SAFETY: IntrMask is a 16-bit register of this BAR.
            unsafe { self.mmio.write16(REG_INTR_MASK, 0) };
            return 1;
        }
        0
    }

    fn restore_rx_irq(&self) {
        if self.rx_irq_off.swap(false, Ordering::AcqRel)
            && self.intx.load(Ordering::Acquire)
            && self.running()
        {
            // SAFETY: IntrMask is a 16-bit register of this BAR.
            unsafe { self.mmio.write16(REG_INTR_MASK, INTR_MASK) };
        }
    }

    /// Bind the function's INTx line; without one the poller does all work.
    fn bind_intx(&self) {
        let token = self.device.token;
        let mut vector = 0u16;
        // SAFETY: `irq` has the KABI callback signature and stays mapped
        // until device teardown; the output is a live local.
        let rc = unsafe {
            ffi::narf_pci_intx_bind(token, irq as *const () as usize, token, &mut vector)
        };
        if rc != 0 {
            narf_module_rt::printkln!("rtl8139: INTx unavailable ({rc}); polling");
            return;
        }
        let mut command = 0;
        // SAFETY: live output; the KABI checks device authority.
        let rc = unsafe { ffi::narf_pci_command(token, PCI_COMMAND_INTX_DISABLE, 0, &mut command) };
        if rc != 0 || command & PCI_COMMAND_INTX_DISABLE != 0 {
            // SAFETY: releases the line bound just above.
            let _ = unsafe { ffi::narf_pci_intx_release(token) };
            narf_module_rt::printkln!("rtl8139: INTx enable failed ({rc}); polling");
            return;
        }
        self.intx.store(true, Ordering::Release);
        if self.running() {
            // SAFETY: IntrMask is a 16-bit register of this BAR.
            unsafe { self.mmio.write16(REG_INTR_MASK, INTR_MASK) };
        }
        narf_module_rt::printkln!("rtl8139: INTx vector {vector}, interrupt-driven");
    }

    /// Module unload: stop the chip, drop the line, prove bus mastering
    /// off, and only then let the kernel free the DMA mappings.
    fn shutdown(&self) {
        let token = self.device.token;
        {
            // Both cursors held: no post or ring read is mid-flight.
            let _rx = self.rx.lock();
            let _tx = self.tx.lock();
            self.state.store(STOPPED, Ordering::Release);
            self.stop_chip();
            // SAFETY: RxMissed is a 32-bit register of this BAR.
            unsafe { self.mmio.write32(REG_RX_MISSED, 0) };
        }
        if self.intx.swap(false, Ordering::AcqRel) {
            // SAFETY: the line was bound by this module in probe.
            let _ = unsafe { ffi::narf_pci_intx_release(token) };
        }
        let mut command = PCI_COMMAND_MASTER;
        // SAFETY: live output; the KABI checks device authority.
        let rc = unsafe { ffi::narf_pci_command(token, PCI_COMMAND_MASTER, 0, &mut command) };
        // SAFETY: ChipCmd is an 8-bit register of this BAR.
        let cmd = unsafe { self.mmio.read8(REG_CHIP_CMD) };
        if rc == 0
            && command & PCI_COMMAND_MASTER == 0
            && cmd & (CMD_RX_ENB | CMD_TX_ENB) == 0
            && !self.mmio.failed()
        {
            // SAFETY: DMA engines and bus mastering are off, so nothing
            // can still reach the ring or the TX buffers.
            let _ = unsafe { ffi::narf_dma_retain_on_teardown(token, 0) };
        }
    }
}

impl network::Nic for Rtl8139 {
    /// Linux `rtl8139_start_xmit`.
    fn transmit(&self, frame: &[u8]) -> Result<(), i32> {
        let len = frame.len();
        if len >= MAX_ETH_FRAME_SIZE {
            return Err(-90);
        }
        let mut tx = self.tx.lock();
        if !self.running() {
            return Err(-5);
        }
        if tx.cur.wrapping_sub(tx.dirty) >= NUM_TX_DESC {
            return Err(-11);
        }
        let entry = tx.cur % NUM_TX_DESC;
        let buffer = self
            .tx_bufs
            .cpu_mut_ptr_at::<u8>((entry * TX_BUF_STRIDE) as u64);
        // SAFETY: each slot owns TX_BUF_STRIDE bytes of the TX mapping and
        // `len < MAX_ETH_FRAME_SIZE <= TX_BUF_STRIDE`; the chip does not
        // read a slot until its TxStatus write below.
        unsafe {
            core::ptr::copy_nonoverlapping(frame.as_ptr(), buffer, len);
            if len < ETH_ZLEN {
                // Runt frames go out padded with zeroes, not with the tail
                // of whatever this slot carried before.
                core::ptr::write_bytes(buffer.add(len), 0, ETH_ZLEN - len);
            }
        }
        // The frame bytes must be visible before the chip is told to fetch.
        fence(Ordering::SeqCst);
        let reg = REG_TX_STATUS0 + 4 * entry as u64;
        // SAFETY: TxStatus0..3 are 32-bit registers of this BAR; writing the
        // size with OWN clear hands the slot to the chip.
        unsafe {
            self.mmio.write32(reg, tx.flag | len.max(ETH_ZLEN) as u32);
            let _ = self.mmio.read32(reg);
        }
        if self.mmio.failed() {
            return Err(-5);
        }
        tx.len[entry] = len;
        tx.deadline[entry] = Some(Deadline::after_ms(TX_TIMEOUT_MS));
        tx.cur = tx.cur.wrapping_add(1);
        Ok(())
    }

    fn tx_ring_len(&self) -> Option<u32> {
        // The KABI keeps one slot of `ring_len` free; the chip's four
        // TxStatus slots need no such gap, so all four may be in flight.
        Some(NUM_TX_DESC as u32 + 1)
    }

    fn poll(&self) {
        self.poll_budget();
    }

    fn poll_budget(&self) -> bool {
        if !self.running() {
            return false;
        }
        if !self.intx.load(Ordering::Acquire) {
            // Polled mode: the acknowledgement `rtl8139_interrupt` does,
            // minus the RX bits that `rtl8139_rx` acknowledges itself.
            // SAFETY: IntrStatus is the 16-bit status register of this BAR.
            unsafe {
                let status = self.mmio.read16(REG_INTR_STATUS);
                let ack = status & !RX_ACK_BITS;
                if status != u16::MAX && ack != 0 {
                    self.mmio.write16(REG_INTR_STATUS, ack);
                }
            }
        }
        if self.reap_tx().is_err() {
            self.fail("TX completion rejected");
            return false;
        }
        let more = match self.clean_rx(RX_BUDGET) {
            Clean::Done => {
                self.restore_rx_irq();
                false
            }
            Clean::More => true,
            // The interrupt callback is cleaning; it or the next poll ends.
            Clean::Busy => false,
        };
        if self.tx_stalled() && self.link_up() {
            narf_module_rt::printkln!("rtl8139: transmit timed out");
            if !self.recover() {
                return false;
            }
        }
        more
    }

    fn drain_rx(&self) -> bool {
        if !self.running() {
            return false;
        }
        if self.reap_tx().is_err() {
            self.fail("TX completion rejected");
            return false;
        }
        self.receive_one(false)
    }

    fn link_up(&self) -> bool {
        if !self.running() {
            return false;
        }
        // SAFETY: MediaStatus is an 8-bit register of this BAR.
        let msr = unsafe { self.mmio.read8(REG_MEDIA_STATUS) };
        !self.mmio.failed() && msr & MSR_LINKB == 0
    }

    fn link_details(&self) -> (u32, u32) {
        if !self.link_up() {
            return (0, 0);
        }
        // SAFETY: MediaStatus and the internal PHY's BMCR / ANAR / ANLPAR
        // shadows are registers of this BAR.
        let (msr, bmcr, advert, lpar) = unsafe {
            (
                self.mmio.read8(REG_MEDIA_STATUS),
                self.mmio.read16(REG_BASIC_MODE_CTRL),
                self.mmio.read16(REG_NWAY_ADVERT),
                self.mmio.read16(REG_NWAY_LPAR),
            )
        };
        let speed = if msr & MSR_SPEED_10 != 0 { 10 } else { 100 };
        // Linux `mii_ethtool_get_link_ksettings` / `mii_nway_result`.
        let common = advert & lpar;
        let full = if bmcr & BMCR_ANENABLE != 0 && lpar != 0 {
            // Best common mode: 100FD, then 100HD, then 10FD, else 10HD.
            match common & (LPA_100FULL | LPA_100HALF | LPA_10FULL) {
                mode if mode & LPA_100FULL != 0 => true,
                mode if mode & LPA_100HALF != 0 => false,
                mode => mode != 0,
            }
        } else {
            bmcr & BMCR_FULLDPLX != 0
        };
        (speed, if full { 2 } else { 1 })
    }

    fn failed(&self) -> bool {
        !matches!(self.state(), RUNNING | SUSPENDED) || self.mmio.failed()
    }

    fn sleeps(&self) -> bool {
        true
    }

    /// `rtl8139_suspend`.
    fn suspend(&self) {
        // Both cursors held: no post or ring read is mid-flight.
        let _rx = self.rx.lock();
        let _tx = self.tx.lock();
        self.state.store(SUSPENDED, Ordering::Release);
        self.stop_chip();
        // SAFETY: RxMissed is a 32-bit register of this BAR.
        unsafe { self.mmio.write32(REG_RX_MISSED, 0) };
    }

    /// `rtl8139_resume`: empty rings and the whole chip programmed again.
    fn resume(&self) -> Result<(), i32> {
        let mut rx = self.rx.lock();
        let mut tx = self.tx.lock();
        let started = self.hw_start(&mut rx, &mut tx);
        let state = if started.is_ok() { RUNNING } else { FAILED };
        self.state.store(state, Ordering::Release);
        if started.is_err() {
            self.stop_chip();
            narf_module_rt::printkln!("rtl8139: no restart after a sleep; interface down");
        }
        started
    }
}

extern "C" fn irq(token: u64) -> i32 {
    match lookup(token) {
        Some(nic) => nic.interrupt(),
        None => 1,
    }
}

extern "C" fn probe(token: u64, _reserved: u64) -> i32 {
    match bring_up(token) {
        Ok(()) => 0,
        Err(error) => error,
    }
}

fn bring_up(token: u64) -> Result<(), i32> {
    let device = BusDevice::from_token(token)?;
    if !PCI_IDS.contains(&(device.vendor, device.device)) {
        return Err(-19);
    }
    device.prepare()?;
    device.enable()?;
    // SAFETY: this probe owns the device context and its BAR grant.
    let mmio = unsafe { platform::map_bar(&device, BAR_MMIO) }.map_err(|()| -5)?;
    if platform::mmio_len(&mmio).is_none_or(|len| len < MIN_MMIO_LEN) {
        return Err(-19);
    }
    let chipset = init_board(&mmio)?;
    let mut mac = [0u8; 6];
    for (i, byte) in mac.iter_mut().enumerate() {
        // SAFETY: IDR0..5 are byte registers loaded from the EEPROM.
        *byte = unsafe { mmio.read8(REG_MAC0 + i as u64) };
    }
    if mmio.failed() || mac == [0; 6] || mac == [0xff; 6] || mac[0] & 1 != 0 {
        return Err(-5);
    }
    // RxBuf and TxAddr0..3 are 32-bit: keep every mapping below 4 GiB.
    let rx_ring = platform::alloc_dma_masked(&device, RX_RING_BYTES, 32).map_err(|()| -12)?;
    let tx_bufs =
        platform::alloc_dma_masked(&device, NUM_TX_DESC * TX_BUF_STRIDE, 32).map_err(|()| -12)?;
    let rx_bus = u32::try_from(rx_ring.dma_addr().raw()).map_err(|_| -5)?;
    let tx_bus = u32::try_from(tx_bufs.dma_addr().raw()).map_err(|_| -5)?;
    let nic = TcbArc::new(Rtl8139 {
        device,
        mmio,
        rx_ring,
        tx_bufs,
        rx_bus,
        tx_bus,
        mac,
        chipset,
        rx: Lock::new(RxCursor {
            cur: 0,
            fifo_copy_deadline: None,
        }),
        tx: Lock::new(TxRing {
            cur: 0,
            dirty: 0,
            flag: TX_FLAG_INIT,
            len: [0; NUM_TX_DESC],
            deadline: [None; NUM_TX_DESC],
        }),
        rx_cleaning: AtomicBool::new(false),
        reaping: AtomicBool::new(false),
        rx_irq_off: AtomicBool::new(false),
        intx: AtomicBool::new(false),
        state: AtomicU8::new(RUNNING),
        rx_errors: AtomicU32::new(0),
        tx_errors: AtomicU32::new(0),
    });
    let started = {
        let mut rx = nic.rx.lock();
        let mut tx = nic.tx.lock();
        nic.hw_start(&mut rx, &mut tx)
    };
    if let Err(error) = started {
        nic.fail("chip start failed");
        return Err(error);
    }
    DEVICES.lock().push(nic.clone());
    if let Err(error) = network::publish(device, mac, nic.clone()) {
        nic.fail("interface registration failed");
        DEVICES.lock().retain(|other| !TcbArc::ptr_eq(other, &nic));
        return Err(error);
    }
    nic.bind_intx();
    narf_module_rt::printkln!(
        "rtl8139: {:04x}:{:04x} chip {chipset}, MAC {:02x}:{:02x}:{:02x}:{:02x}:{:02x}:{:02x}",
        device.vendor,
        device.device,
        mac[0],
        mac[1],
        mac[2],
        mac[3],
        mac[4],
        mac[5]
    );
    Ok(())
}

/// Register every Linux `rtl8139_pci_tbl` vendor/device pair.
pub fn register() -> i32 {
    for &(vendor, device) in PCI_IDS {
        // SAFETY: static match name and callback; the kernel owns the match
        // lifetime and removes it before the module text is unmapped.
        let rc = unsafe {
            ffi::narf_register_pci_driver(
                NAME.as_ptr(),
                NAME.len(),
                vendor,
                device,
                probe as *const () as usize,
            )
        };
        if rc != 0 {
            return rc;
        }
    }
    0
}

/// Called by the macro-generated `narf_module_exit`.
pub fn exit() {
    let devices = core::mem::take(&mut *DEVICES.lock());
    for nic in devices {
        nic.shutdown();
    }
}
