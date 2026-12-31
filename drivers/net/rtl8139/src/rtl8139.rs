// SPDX-License-Identifier: GPL-2.0-or-later
// SPDX-FileCopyrightText: NARF contributors
// Linux kernel credits: see LICENSES.md#linux-kernel-credits.
// Modified 2026-12-26: requester-scoped DMA and CPU/device address separation.

//! Realtek RTL8139 — clean-room.
//!
//! Spec: Realtek **"RTL8139D Series Programming Guide"** rev 1.4
//! (free PDF, realtek.com). The RTL8139 is the 10/100 Mbps PCI NIC
//! shipped in the late '90s / early 2000s; QEMU emulates it with
//! `-device rtl8139`. Stage cut: bring the chip out of reset,
//! read the MAC, install a 64 KiB RX ring + four 2 KiB TX buffers,
//! transmit a single Ethernet frame, drain RX into caller-supplied
//! storage.
//!
//! Register layout (BAR0, IO or MMIO — RTL8139 exposes both; we
//! use MMIO via BAR1):
//!
//! | offset | name      | width | description                   |
//! |--------|-----------|-------|-------------------------------|
//! | 0x00   | IDR0..5   | u8×6  | MAC address                   |
//! | 0x20   | TSAD0..3  | u32×4 | TX start address (DMA phys)   |
//! | 0x10   | TSD0..3   | u32×4 | TX status / size              |
//! | 0x30   | RBSTART   | u32   | RX buffer start (phys)        |
//! | 0x37   | CR        | u8    | Command Register              |
//! | 0x38   | CAPR      | u16   | Current Address of Packet Rd  |
//! | 0x3A   | CBR       | u16   | Current Buffer Address        |
//! | 0x3C   | IMR       | u16   | Interrupt Mask Register       |
//! | 0x3E   | ISR       | u16   | Interrupt Status Register     |
//! | 0x40   | TCR       | u32   | TX Configuration Register     |
//! | 0x44   | RCR       | u32   | RX Configuration Register     |
//! | 0x52   | CONFIG1   | u8    | Configuration Register 1      |

use core::sync::atomic::{AtomicBool, AtomicU64, Ordering};

use narf_bus::{map_bar, BusDevice, BusDeviceCap, MmioRegion};
use narf_capabilities::{Cap, Write};
use narf_driver_macros::barrier::dma_wmb;
use narf_io::{alloc_coherent, DmaBuffer};
use narf_ipc::{channel, Consumer, Producer};
use narf_lib::id::DomainId;
use narf_lib::sync::IrqSafeSpinLock;
use narf_lib::tcb_arena::TcbArc;
use narf_net::{Frame, RX_RING_N, TX_RING_N};

// ── PCI device IDs ──────────────────────────────────────────────────

pub const RTL8139_VENDOR: u16 = 0x10EC;
pub const RTL8139_DEVICE: u16 = 0x8139;

// ── Register offsets ────────────────────────────────────────────────

const REG_IDR0: u64 = 0x00;
const REG_TSD0: u64 = 0x10;
const REG_TSAD0: u64 = 0x20;
const REG_RBSTART: u64 = 0x30;
const REG_CR: u64 = 0x37;
const REG_CAPR: u64 = 0x38;
const REG_IMR: u64 = 0x3C;
const REG_ISR: u64 = 0x3E;
const REG_TCR: u64 = 0x40;
const REG_RCR: u64 = 0x44;
const REG_RX_MISSED: u64 = 0x4C;
const REG_CFG9346: u64 = 0x50;
const REG_CONFIG1: u64 = 0x52;

// CR bits.
const CR_BUFE: u8 = 1 << 0; // Buffer Empty (RX)
const CR_TE: u8 = 1 << 2; // TX Enable
const CR_RE: u8 = 1 << 3; // RX Enable
const CR_RST: u8 = 1 << 4; // Software reset (self-clearing)

/// `Cfg9346_Unlock`: IDR0..5 take writes. `Cfg9346_Lock` is 0.
const CFG9346_UNLOCK: u8 = 0xC0;

// RCR bits.
const RCR_AAP: u32 = 1 << 0; // Accept All Packets
const RCR_APM: u32 = 1 << 1; // Accept Physical Match
const RCR_AM: u32 = 1 << 2; // Accept Multicast
const RCR_AB: u32 = 1 << 3; // Accept Broadcast
/// WRAP (bit 7): when set, the chip keeps writing a packet past the
/// ring end instead of wrapping to offset 0. The Programming Guide
/// marks it invalid in 64 KB mode — the chip always wraps there — so
/// Linux 8139too (`rtl8139_rx_config`, RX_BUF_IDX == 3) leaves
/// `RxNoWrap` out of the 64 KB config, and so do we.
const RCR_WRAP: u32 = 1 << 7;
#[allow(dead_code)] // TODO(narf): unused — reserved for a not-yet-wired path
const RCR_RBLEN_8K: u32 = 0; // bits[12:11] = 0 → 8 KB + 16 byte WRAP
const RCR_RBLEN_64K: u32 = 0b11 << 11; // bits[12:11] = 3 → 64 KB + 16

// TX descriptor / status bits (TSD).
const TSD_OWN: u32 = 1 << 13; // OWN — set by chip when done
const TSD_TOK: u32 = 1 << 15; // Transmit OK

// RX header (first 4 bytes of each packet in RX ring).
const RX_OK: u16 = 1 << 0;

/// RX configuration written at bring-up and rewritten by the RX
/// error reset: accept broadcast + physical match + multicast +
/// all-packets (promisc), 64 KB ring. No `RCR_WRAP`: it is invalid
/// in 64 KB mode (see its comment); `Rtl8139::rx` copies a packet
/// that wraps in two pieces.
const RX_CONFIG: u32 = RCR_AAP | RCR_APM | RCR_AM | RCR_AB | RCR_RBLEN_64K;

/// Largest RX header length (frame + 4-byte CRC) accepted: Linux
/// 8139too `MAX_ETH_FRAME_SIZE + 4` (1792 + 4). Anything longer means
/// the reader is lost in the ring.
const RX_MAX_LEN: u16 = 1792 + 4;
/// Smallest RX header length accepted (Linux `rx_size < 8` check).
const RX_MIN_LEN: u16 = 8;
/// RX header length the chip reports while it is still copying the
/// packet from its FIFO into the ring (early RX; Linux `0xfff0`).
const RX_EARLY_LEN: u16 = 0xFFF0;
/// How long a packet may sit in the early-RX state before the FIFO
/// is declared hung and the receiver reset (Linux
/// `fifo_copy_timeout`: two jiffies, 20 ms at HZ = 100).
const RX_FIFO_COPY_TIMEOUT_NS: u64 = 20_000_000;

// Ring length the chip cycles through in `RCR_RBLEN_64K` mode. In
// 64 KB mode WRAP is invalid: a packet that runs past this offset
// continues at offset 0, so the reader must copy it in two pieces
// (Linux 8139too `wrap_copy`).
const RX_BUF_LEN: usize = 65536;
// Allocation for the 64 KB ring, with the guide's 16 byte tail plus
// slack past it; the chip never writes packet data beyond
// `RX_BUF_LEN` in 64 KB mode, so the slack is defensive only.
const RX_RING_BYTES: usize = RX_BUF_LEN + 16 + 1500;
// 4 TX buffers × 2 KiB max packet.
const TX_BUF_COUNT: usize = 4;
const TX_BUF_BYTES: usize = 2048;
/// Minimum frame length without FCS (Linux `ETH_ZLEN`): runts are
/// zero-padded to this before transmit.
const ETH_ZLEN: usize = 60;

/// Coherent DMA mask: RBSTART and TSAD0..3 are 32-bit registers
/// with no high-dword companion, so the chip can only address the
/// low 4 GiB (Linux 8139too has no `dma_set_mask` call and relies
/// on the default 32-bit mask). Every buffer whose address the chip
/// is given must lie below it.
const RTL8139_DMA_MASK: u64 = 0xFFFF_FFFF;

/// TX watchdog timeout (Linux `dev->watchdog_timeo` is 5 s by
/// default, and e1000 / r8169 / tg3 use the same 5 s): a TX buffer
/// posted longer ago than this with no TOK is a wedged ring, not
/// congestion (issue #796).
const TX_TIMEOUT_NS: u64 = 5_000_000_000;

#[derive(Copy, Clone, Debug, PartialEq, Eq)]
pub enum Rtl8139Error {
    BarMapFailed,
    ResetTimeout,
    QueueTooSmall,
    /// No coherent DMA memory below `RTL8139_DMA_MASK` (4 GiB).
    NoMemory,
    /// All four TX buffers are owned by the chip.
    TxBusy,
    /// Catch-all.
    Other(&'static str),
}

/// Whether a TX status word marks its descriptor free for the host
/// to post into (issue #2251).
///
/// Guide/QEMU semantics (RTL8139 Programming Guide §1; QEMU
/// hw/net/rtl8139.c): OWN (bit 13) set means the *host* owns the
/// descriptor — the chip sets it when TX DMA completes, and reset
/// leaves TSD = 0x2000 (`TxHostOwns`) on all four descriptors. TOK
/// (bit 15) set means the previous frame transmitted OK, which is
/// also free. The only busy state is OWN clear *and* TOK clear:
/// the chip owns the descriptor and has not finished with it. In
/// particular TSD = 0 — what a zero-filled fake MMIO reads — is
/// busy, not free.
///
/// NOTE for the #796 watchdog lane: OWN=1 + TOK=0 is also the
/// never-posted idle state, so a watchdog reap signal must be TOK
/// set, not OWN alone.
fn tx_slot_free(tsd: u32) -> bool {
    tsd & TSD_OWN != 0 || tsd & TSD_TOK != 0
}

/// True when any posted TX buffer has waited longer than `timeout`
/// cycles for its TOK — the ring is wedged (r8169 `tx_stalled`
/// shape, per-slot so a later post cannot mask an older stuck
/// one). Factored pure so the fixture pins the decision the
/// watchdog uses (issue #796).
fn tx_stalled(posted_at: &[u64; TX_BUF_COUNT], now: u64, timeout: u64) -> bool {
    posted_at
        .iter()
        .any(|&posted| posted != 0 && now.saturating_sub(posted) > timeout)
}

/// Allocate a zeroed coherent DMA buffer the chip can address:
/// every byte lies at or below [`RTL8139_DMA_MASK`] (Linux
/// `dma_alloc_coherent` under the default 32-bit coherent mask).
/// No such memory is `NoMemory`, failing probe — the old plain
/// `alloc_coherent` could hand back a buffer above 4 GiB on a
/// machine with RAM there (the default zone is then `Normal`), and
/// the 32-bit register write silently truncated it, pointing the
/// chip's DMA at unrelated memory.
fn alloc_dma32(dma: &narf_io::DmaDevice, len: usize) -> Result<DmaBuffer, Rtl8139Error> {
    narf_io::dma_alloc_coherent(dma, len, DomainId::DRIVER_0).map_err(|_| Rtl8139Error::NoMemory)
}

/// Low 32 bits of a buffer's bus address for RBSTART / TSADn. The
/// buffer came from [`alloc_dma32`], so the high dword is zero and
/// nothing is truncated.
fn dma32_addr(buf: &DmaBuffer) -> u32 {
    let addr = buf.dma_addr().raw();
    debug_assert!(addr <= RTL8139_DMA_MASK, "rtl8139 DMA buffer above 4 GiB");
    addr as u32
}

/// Software reset (bring-up steps 1–2): power on + take out of
/// low-power mode (CONFIG1 = 0), then CR.RST and poll until it
/// self-clears. Shared by bring-up and watchdog recovery so both
/// run the same reset program.
fn software_reset(mmio: &MmioRegion) -> Result<(), Rtl8139Error> {
    // 1. Power on + take out of low-power mode (CONFIG1 = 0).
    // SAFETY: identity-mapped MMIO.
    unsafe {
        mmio.write8(REG_CONFIG1, 0);
    }

    // 2. Software reset — write CR.RST, poll until self-clears.
    // SAFETY: same.
    unsafe {
        mmio.write8(REG_CR, CR_RST);
    }
    // SAFETY: identity-mapped MMIO. responsive_spin_until ticks
    // sleep_pumps so FB cursor / serial drain stay alive. RTL8139
    // CR.RST self-clears within tens of microseconds typical;
    // 100 ms is the "real wedge" threshold.
    narf_scheduler::responsive_spin_until(
        // SAFETY: Valid MMIO bounds or trusted driver environment
        || unsafe { mmio.read8(REG_CR) } & CR_RST == 0,
        narf_time::Deadline::after_ms(100),
    );
    // SAFETY: same.
    let post = unsafe { mmio.read8(REG_CR) };
    if post & CR_RST != 0 {
        return Err(Rtl8139Error::ResetTimeout);
    }
    Ok(())
}

/// Program the station address and the RX/TX ring addresses + config
/// (bring-up steps 5–8): RX buffer start, TX descriptor bases, RX/TX config,
/// IRQ mask + status clear, RX + TX enable. Shared by bring-up
/// and watchdog recovery so both run the same program.
fn program_rings(
    mmio: &MmioRegion,
    mac: &[u8; 6],
    rx_ring: &DmaBuffer,
    tx_bufs: &[DmaBuffer; TX_BUF_COUNT],
) {
    // "Restore our idea of the MAC address" (`rtl8139_hw_start`).
    // SAFETY: identity-mapped MMIO.
    unsafe {
        mmio.write8(REG_CFG9346, CFG9346_UNLOCK);
        let low = u32::from_le_bytes([mac[0], mac[1], mac[2], mac[3]]);
        mmio.write32(REG_IDR0, low);
        let high = u16::from_le_bytes([mac[4], mac[5]]);
        mmio.write32(REG_IDR0 + 4, u32::from(high));
        mmio.write8(REG_CFG9346, 0);
    }

    // 5. Program RX buffer + TX descriptor base addresses.
    // SAFETY: identity-mapped MMIO.
    unsafe {
        mmio.write32(REG_RBSTART, dma32_addr(rx_ring));
        for (i, buf) in tx_bufs.iter().enumerate() {
            mmio.write32(REG_TSAD0 + (i as u64) * 4, dma32_addr(buf));
        }
    }

    // 6. RX configuration (see `RX_CONFIG`).
    // SAFETY: same.
    unsafe {
        mmio.write32(REG_RCR, RX_CONFIG);
        // TX configuration: leave at default (chip auto-tunes).
        mmio.write32(REG_TCR, 0);
    }

    // 7. Mask all IRQs (we poll); clear status by writing back.
    // SAFETY: same.
    unsafe {
        mmio.write16(REG_IMR, 0);
        let isr = mmio.read16(REG_ISR);
        mmio.write16(REG_ISR, isr);
    }

    // 8. Enable RX + TX.
    // SAFETY: same.
    unsafe {
        mmio.write8(REG_CR, CR_TE | CR_RE);
    }
}

/// Copy `out.len()` bytes out of the RX ring starting at ring offset
/// `start`, wrapping to offset 0 at `RX_BUF_LEN` — the chip's 64 KB
/// mode continues a packet at the ring start rather than past its
/// end (Linux 8139too `wrap_copy`).
fn rx_ring_copy(ring: &DmaBuffer, start: usize, out: &mut [u8]) {
    for (i, b) in out.iter_mut().enumerate() {
        let pos = (start + i) % RX_BUF_LEN;
        // SAFETY: `pos < RX_BUF_LEN <= RX_RING_BYTES`, inside the
        // ring allocation; identity-mapped coherent DMA memory the
        // chip writes, read volatile.
        *b = unsafe { core::ptr::read_volatile(ring.cpu_ptr_at::<u8>(pos as u64)) };
    }
}

/// Reset the receiver after a bad RX header (Linux 8139too
/// `rtl8139_rx_err`): toggle CR.RE off and back on, then rewrite the
/// RX config and ring start — toggling RE (and, in QEMU's model, the
/// RCR write) returns the chip's ring pointers to offset 0, so the
/// config the receiver runs with and the reader's offset must be
/// re-established together. CAPR is set to match a reader at offset
/// 0. The caller resets its read offset to 0.
fn rx_err_reset(mmio: &MmioRegion, rx_ring: &DmaBuffer) {
    // SAFETY: identity-mapped MMIO.
    unsafe {
        let cr = mmio.read8(REG_CR);
        mmio.write8(REG_CR, cr & !CR_RE);
        mmio.write8(REG_CR, cr | CR_TE | CR_RE);
        mmio.write32(REG_RCR, RX_CONFIG);
        mmio.write32(REG_RBSTART, (rx_ring.dma_addr().raw() & 0xFFFF_FFFF) as u32);
        mmio.write16(REG_CAPR, 0u16.wrapping_sub(0x10));
    }
}

pub struct Rtl8139 {
    mmio: MmioRegion,
    mac: [u8; 6],
    rx_ring: DmaBuffer,
    tx_bufs: [DmaBuffer; TX_BUF_COUNT],
    /// Read offset into the cyclic RX ring.
    rx_offset: IrqSafeSpinLock<usize>,
    /// Cycle-stamp at which the packet at the read offset was first
    /// seen still in early RX (`RX_EARLY_LEN`), `0` when none
    /// (Linux `fifo_copy_timeout`).
    rx_early_since: AtomicU64,
    /// Round-robin index for the next TX descriptor.
    tx_index: IrqSafeSpinLock<usize>,
    /// Cycle-stamp of the TX post occupying each TX buffer (`0` =
    /// nothing outstanding). `tx` stamps on post;
    /// `poll_tx_completions` clears on TOK reap; the watchdog ages
    /// the oldest stamp against `TX_TIMEOUT_NS` (issue #796).
    tx_posted_at: IrqSafeSpinLock<[u64; TX_BUF_COUNT]>,
    /// Set while [`Rtl8139::recover`] owns the reset sequence: a
    /// TX posted mid-reset would be silently dropped.
    recovering: AtomicBool,
    /// Set from [`Rtl8139::suspend`] to [`Rtl8139::resume`]: the function
    /// may be in D3, so nothing else touches a register.
    suspended: AtomicBool,
    /// Keeps the receive pump off the device while `suspend`, `resume` and
    /// the like reprogram it, on whatever CPUs the two run.
    poll_gate: narf_net::napi::PollGate,
    /// TX stalls the watchdog counted (Linux `tx_timeout_count`).
    tx_timeouts: AtomicU64,
    /// Controller resets performed by [`Rtl8139::recover`].
    tx_resets: AtomicU64,
    pub ready: bool,
    /// PCI address of the function this instance drives. Probe
    /// refuses a second bind of the same address (issue #1631): two
    /// `Rtl8139`s for one chip would drive one set of rings.
    pub addr: narf_bus::BusAddr,
    /// Interface name `publish_netdev_with_context` assigned this
    /// instance (`eth%d`). Per-instance (i40e/igc pattern): the old
    /// module-level `RTL8139_IFNAME` static could only name one NIC.
    ifname: crate::publish::IfName,

    // IPC integration
    pub rx_ipc_ring: IrqSafeSpinLock<Option<Consumer<Frame, RX_RING_N>>>,
    pub tx_ipc_ring: IrqSafeSpinLock<Option<Producer<Frame, TX_RING_N>>>,
}

// SAFETY: `Rtl8139` is only `!Send` because of the raw MMIO/DMA pointers in
// `MmioRegion`/`DmaBuffer`; those regions are owned solely by this instance
// and stay valid for its lifetime, so the value can be moved across CPUs.
unsafe impl Send for Rtl8139 {}
// SAFETY: the mutable cyclic-ring/TX cursors (`rx_offset`, `tx_index`) and the
// IPC rings are each guarded by an `IrqSafeSpinLock`; the remaining fields are
// only written during bring-up and read-only afterwards, so shared `&Rtl8139`
// access from multiple CPUs/IRQ contexts is data-race free.
unsafe impl Sync for Rtl8139 {}

impl core::fmt::Debug for Rtl8139 {
    fn fmt(&self, f: &mut core::fmt::Formatter<'_>) -> core::fmt::Result {
        f.debug_struct("Rtl8139")
            .field("mac", &self.mac)
            .field("ready", &self.ready)
            .finish_non_exhaustive()
    }
}

impl Rtl8139 {
    /// Bring up the controller.
    ///
    /// # Safety
    /// Caller owns BAR1 (MMIO) exclusively.
    pub unsafe fn bring_up(
        device: &BusDevice,
        _cap: &Cap<BusDeviceCap, Write>,
        _rx_cons: Consumer<Frame, RX_RING_N>,
        _tx_prod: Producer<Frame, TX_RING_N>,
    ) -> Result<TcbArc<Self>, Rtl8139Error> {
        let dma_device = narf_bus::dma::configure_masked(device, RTL8139_DMA_MASK)
            .map_err(|_| Rtl8139Error::NoMemory)?;

        // SAFETY: caller-asserted. RTL8139 advertises both BAR0
        // (IO) and BAR1 (MMIO); MMIO is more portable + cross-arch
        // friendly.
        // SAFETY: Valid MMIO bounds or trusted driver environment
        let mmio = unsafe { map_bar(device, 1) }.map_err(|_| Rtl8139Error::BarMapFailed)?;

        // Bring-up steps 1–2: power on + software reset (see
        // `software_reset`; shared with watchdog recovery).
        software_reset(&mmio)?;

        // 3. Read MAC from IDR0..5.
        let mut mac = [0u8; 6];
        for (i, b) in mac.iter_mut().enumerate() {
            // SAFETY: `mmio` is the BAR mapping established above; `REG_IDR0 +
            // i` (i in 0..6) addresses the 6 ID-register bytes inside that BAR.
            // SAFETY: Valid MMIO bounds or trusted driver environment
            *b = unsafe { mmio.read8(REG_IDR0 + i as u64) };
        }

        // 4. Allocate RX + TX buffers below 4 GiB (RBSTART / TSADn
        //    are 32-bit; see `alloc_dma32`, which zero-fills). No
        //    such memory fails probe rather than truncating.
        let rx_ring = alloc_dma32(&dma_device, RX_RING_BYTES)?;
        let tx_bufs: [DmaBuffer; TX_BUF_COUNT] = [
            alloc_dma32(&dma_device, TX_BUF_BYTES)?,
            alloc_dma32(&dma_device, TX_BUF_BYTES)?,
            alloc_dma32(&dma_device, TX_BUF_BYTES)?,
            alloc_dma32(&dma_device, TX_BUF_BYTES)?,
        ];

        // Bring-up steps 5–8: ring addresses + config + IRQ mask
        // + RX/TX enable (see `program_rings`; shared with
        // watchdog recovery).
        program_rings(&mmio, &mac, &rx_ring, &tx_bufs);

        let (_rx_prod, rx_cons) = channel::<Frame, RX_RING_N>();
        let (tx_prod, _tx_cons) = channel::<Frame, TX_RING_N>();

        let rtl = TcbArc::new(Self {
            mmio,
            mac,
            rx_ring,
            tx_bufs,
            rx_offset: IrqSafeSpinLock::new(0),
            rx_early_since: AtomicU64::new(0),
            tx_index: IrqSafeSpinLock::new(0),
            tx_posted_at: IrqSafeSpinLock::new([0; TX_BUF_COUNT]),
            recovering: AtomicBool::new(false),
            suspended: AtomicBool::new(false),
            poll_gate: narf_net::napi::PollGate::new(),
            tx_timeouts: AtomicU64::new(0),
            tx_resets: AtomicU64::new(0),
            ready: true,
            addr: device.addr,
            ifname: crate::publish::IfName::new(),
            rx_ipc_ring: IrqSafeSpinLock::new(Some(rx_cons)),
            tx_ipc_ring: IrqSafeSpinLock::new(Some(tx_prod)),
        });

        // Return the `Arc` directly, matching the other families:
        // the old `Arc::try_unwrap` tail happened to succeed here
        // only because this driver spawns its pumps in `probe`,
        // so no clone existed at unwrap time — but the trap is
        // the same, and any future move of the pump spawn into
        // `bring_up` would have made probe always fail (see
        // rtl8125/rtl8126, issue #1631).
        Ok(rtl)
    }

    pub fn mac(&self) -> [u8; 6] {
        self.mac
    }

    /// Transmit a single Ethernet frame on a free TX buffer. Polls
    /// the OWN bit. Frame length must be ≤ `TX_BUF_BYTES`; a runt
    /// is zero-padded to `ETH_ZLEN` (60) in the buffer before the
    /// chip is handed the padded length.
    pub fn tx(&self, frame: &[u8]) -> Result<(), Rtl8139Error> {
        if frame.is_empty() || frame.len() > TX_BUF_BYTES {
            return Err(Rtl8139Error::QueueTooSmall);
        }
        if self.recovering.load(Ordering::Acquire) {
            return Err(Rtl8139Error::Other("rtl8139 TX recovery in progress"));
        }
        let mut idx_lock = self.tx_index.lock();
        // Under the lock, which `suspend` takes to wait for a post.
        if self.suspended.load(Ordering::SeqCst) {
            return Err(Rtl8139Error::Other("rtl8139 is suspended"));
        }
        let idx = *idx_lock;
        // Wait for this slot to be free. Per the Programming Guide
        // §1 and QEMU's rtl8139 model, OWN=1 means the *host* owns
        // the descriptor: the chip sets OWN when TX DMA completes,
        // and reset leaves every TSD at 0x2000 (TxHostOwns), so a
        // fresh slot is free immediately. Writing the TSD clears
        // OWN — the chip claims the slot — and sets TOK once the
        // frame is on the wire. responsive_spin_until ticks
        // sleep_pumps. 250 ms wall-clock budget covers a worst-case
        // retried TX at the slowest link. (Issue #2251: the old
        // predicate had this backwards, polling `OWN == 0`, so
        // tx() timed out as TxBusy on every slot after reset and
        // the doorbell write below was unreachable.)
        let free = narf_scheduler::responsive_spin_until(
            || {
                // SAFETY: identity-mapped MMIO.
                let tsd = unsafe { self.mmio.read32(REG_TSD0 + (idx as u64) * 4) };
                tx_slot_free(tsd)
            },
            narf_time::Deadline::after_ms(250),
        );
        if !free {
            return Err(Rtl8139Error::TxBusy);
        }
        // Pad runts to ETH_ZLEN (60) bytes — the chip adds the 4-byte
        // FCS. The pad must be zeros: the buffer still holds the
        // previous frame sent from it, and handing the chip a 60-byte
        // length over a shorter frame would put those stale bytes on
        // the wire (Linux 8139too `rtl8139_start_xmit` memsets the
        // buffer to ETH_ZLEN for a runt).
        let len = frame.len().max(ETH_ZLEN);
        // SAFETY: identity-mapped DMA; `len <= TX_BUF_BYTES` (checked
        // above, and ETH_ZLEN < TX_BUF_BYTES).
        unsafe {
            for i in 0..len {
                let b = frame.get(i).copied().unwrap_or(0);
                core::ptr::write_volatile(self.tx_bufs[idx].cpu_mut_ptr_at::<u8>(i as u64), b);
            }
        }
        // TSD: bits[12:0] = packet size. Writing this clears OWN
        // (chip claim).
        dma_wmb();
        // SAFETY: identity-mapped MMIO.
        unsafe {
            self.mmio.write32(REG_TSD0 + (idx as u64) * 4, len as u32);
        }
        // Stamp the post time once the chip owns the slot: the
        // watchdog ages the buffer from here (issue #796).
        self.tx_posted_at.lock()[idx] = narf_time::now_cycles();
        *idx_lock = (idx + 1) % TX_BUF_COUNT;
        Ok(())
    }

    /// Reap TX buffers the chip reports complete: TOK set means
    /// the previous frame transmitted OK, so the buffer's post
    /// time is void and the watchdog must not age it. TOK — not
    /// OWN — is the reap signal: OWN=1 + TOK=0 is also the
    /// never-posted idle state after reset, so reaping on OWN
    /// would clear a stamp the buffer never earned (issue #796;
    /// see `tx_slot_free`).
    pub fn poll_tx_completions(&self) {
        let mut posted = self.tx_posted_at.lock();
        for i in 0..TX_BUF_COUNT {
            // SAFETY: identity-mapped MMIO.
            let tsd = unsafe { self.mmio.read32(REG_TSD0 + (i as u64) * 4) };
            if tsd & TSD_TOK != 0 {
                posted[i] = 0;
            }
        }
    }

    /// TX stall recoveries (Linux `tx_timeout_count`).
    pub fn tx_timeouts(&self) -> u64 {
        self.tx_timeouts.load(Ordering::Relaxed)
    }

    /// Controller resets performed by [`Rtl8139::recover`].
    pub fn tx_resets(&self) -> u64 {
        self.tx_resets.load(Ordering::Relaxed)
    }

    /// One watchdog pass, synchronously (the fixture): the core
    /// watchdog's check, then `ndo_tx_timeout` if it fired. Returns
    /// true when recovery fired and succeeded.
    fn check_tx_watchdog_at(&self, now: u64) -> bool {
        use narf_net::watchdog::NetdevWatchdog;
        if !self.tx_timed_out(now) {
            return false;
        }
        self.tx_timeouts.fetch_add(1, Ordering::Relaxed);
        self.recover().is_ok()
    }

    /// TX-timeout recovery (Linux `rtl8139_tx_timeout` shape):
    /// software-reset the chip and reprogram the rings and config
    /// from the bring-up values. The TX cursors reset —
    /// descriptors posted before the reset will never complete. A
    /// reset that never self-clears reports `ResetTimeout` and
    /// leaves the device stopped; a concurrent recovery reports
    /// `Other` without touching the device. The reset leaves every
    /// TSD at 0x2000 (OWN set, TOK clear), so the next post finds
    /// its slot free at once.
    pub fn recover(&self) -> Result<(), Rtl8139Error> {
        if self.recovering.swap(true, Ordering::SeqCst) {
            return Err(Rtl8139Error::Other(
                "rtl8139 TX recovery already in progress",
            ));
        }
        if self.suspended.load(Ordering::SeqCst) {
            self.recovering.store(false, Ordering::SeqCst);
            return Err(Rtl8139Error::Other("rtl8139 is suspended"));
        }
        // `rtl8139_tx_timeout_task` begins with `napi_disable`.
        let _stopped = self.poll_gate.stop();
        let result = self.recover_inner();
        self.recovering.store(false, Ordering::SeqCst);
        if result.is_ok() {
            self.tx_resets.fetch_add(1, Ordering::Relaxed);
        }
        result
    }

    fn recover_inner(&self) -> Result<(), Rtl8139Error> {
        // 1. Software reset (bring-up steps 1–2). A reset that
        // never self-clears leaves the device stopped — the cursors
        // stay put so a retry sees the pre-reset state.
        software_reset(&self.mmio)?;
        // 2. Reprogram the rings + config from the bring-up values
        // (bring-up steps 5–8): the reset clears the descriptor
        // base addresses and the RX/TX enables.
        program_rings(&self.mmio, &self.mac, &self.rx_ring, &self.tx_bufs);
        // 3. Reset the software cursors now that the rings are
        // fresh: posted buffers will never complete, so their slots
        // are free and their post times are void.
        *self.tx_index.lock() = 0;
        *self.rx_offset.lock() = 0;
        self.rx_early_since.store(0, Ordering::Relaxed);
        self.tx_posted_at.lock().fill(0);
        Ok(())
    }

    /// `rtl8139_suspend`: detach from the stack, then mask the interrupts and
    /// stop the transmitter and the receiver. The bus puts the function into
    /// D3 afterwards. A second call does nothing.
    pub fn suspend(&self) {
        if self.suspended.swap(true, Ordering::SeqCst) {
            return;
        }
        let _stopped = self.poll_gate.stop();
        // A recovery or a post that began before the flag was up.
        let _ = narf_scheduler::responsive_spin_until(
            || !self.recovering.load(Ordering::SeqCst),
            narf_time::Deadline::after_ms(200),
        );
        drop(self.tx_index.lock());
        // SAFETY: identity-mapped MMIO.
        unsafe {
            self.mmio.write16(REG_IMR, 0);
            self.mmio.write8(REG_CR, 0);
            self.mmio.write32(REG_RX_MISSED, 0);
        }
        crate::publish::publish_link(self.ifname(), crate::publish::LinkSample::DOWN);
    }

    /// `rtl8139_resume`: empty rings and the whole chip programmed again
    /// (`rtl8139_init_ring`, `rtl8139_hw_start`), since its registers may be
    /// gone. A chip that does not come out of its reset stays suspended.
    pub fn resume(&self) -> Result<(), Rtl8139Error> {
        if !self.suspended.load(Ordering::SeqCst) {
            return Ok(());
        }
        let _stopped = self.poll_gate.stop();
        self.recover_inner()?;
        self.suspended.store(false, Ordering::SeqCst);
        crate::publish::publish_link(
            self.ifname(),
            crate::publish::LinkSample::carrier_only(self.link_up()),
        );
        Ok(())
    }

    /// Drain one frame from the RX ring into `out`. Returns the
    /// number of bytes copied (excluding the 4-byte RX header +
    /// the trailing 4-byte FCS the chip strips for us when
    /// configured), or 0 if the ring is empty, the next packet is
    /// still being copied in (early RX), or a bad header reset the
    /// receiver.
    pub fn rx(&self, out: &mut [u8]) -> usize {
        self.rx_at(out, narf_time::now_cycles())
    }

    /// [`Rtl8139::rx`] at cycle time `now` (the early-RX timeout
    /// clock), so the fixture can age a stuck FIFO copy.
    fn rx_at(&self, out: &mut [u8], now: u64) -> usize {
        if self.suspended.load(Ordering::SeqCst) {
            return 0;
        }
        // SAFETY: identity-mapped MMIO.
        let cr = unsafe { self.mmio.read8(REG_CR) };
        if cr & CR_BUFE != 0 {
            return 0;
        }

        let mut off_lock = self.rx_offset.lock();
        let off = *off_lock;
        // Each packet starts with a 4-byte header:
        //   +0 u16 status | +2 u16 length (incl. CRC)
        // `off` is 4-byte aligned and below `RX_BUF_LEN`, so the
        // header never straddles the ring end; only the payload can.
        // SAFETY: identity-mapped DMA.
        let status =
            unsafe { core::ptr::read_volatile(self.rx_ring.cpu_ptr_at::<u16>(off as u64)) };
        // SAFETY: same.
        let len =
            unsafe { core::ptr::read_volatile(self.rx_ring.cpu_ptr_at::<u16>((off + 2) as u64)) };
        // Early RX: the chip is still copying this packet from its
        // FIFO. Leave it for the next poll; a copy that never
        // finishes is a hung FIFO and resets the receiver (Linux
        // `rtl8139_rx`: `rx_size == 0xfff0`, `fifo_copy_timeout`).
        if len == RX_EARLY_LEN {
            let since = self.rx_early_since.load(Ordering::Relaxed);
            if since == 0 {
                self.rx_early_since.store(now.max(1), Ordering::Relaxed);
                return 0;
            }
            let timeout = narf_time::ns_to_cycles(RX_FIFO_COPY_TIMEOUT_NS);
            if now.saturating_sub(since) <= timeout {
                return 0;
            }
            self.rx_early_since.store(0, Ordering::Relaxed);
            rx_err_reset(&self.mmio, &self.rx_ring);
            *off_lock = 0;
            return 0;
        }
        self.rx_early_since.store(0, Ordering::Relaxed);
        if status & RX_OK == 0 || !(RX_MIN_LEN..=RX_MAX_LEN).contains(&len) {
            // Lost in the ring or a receive error: reset the
            // receiver and restart reading at offset 0 (Linux
            // `rtl8139_rx_err`).
            rx_err_reset(&self.mmio, &self.rx_ring);
            *off_lock = 0;
            return 0;
        }
        // Copy frame (excluding the 4-byte trailing CRC). In 64 KB
        // mode a packet that runs past the ring end continues at
        // offset 0 (Linux `wrap_copy`).
        let frame_len = (len as usize).saturating_sub(4);
        let copy = frame_len.min(out.len());
        rx_ring_copy(&self.rx_ring, off + 4, &mut out[..copy]);
        // Advance: header (4) + payload (len) rounded up to 4 bytes.
        let advance = ((4 + len as usize) + 3) & !3;
        let new_off = (off + advance) % RX_BUF_LEN;
        *off_lock = new_off;
        // CAPR is read by chip - 0x10 (per RTL programming guide).
        // SAFETY: identity-mapped MMIO.
        unsafe {
            self.mmio
                .write16(REG_CAPR, (new_off as u16).wrapping_sub(0x10));
        }
        copy
    }

    pub fn link_up(&self) -> bool {
        if self.suspended.load(Ordering::SeqCst) {
            return false;
        }
        // MSR (Media Status Register) at 0x58, bit 2 = LINK_DOWN
        // (0 = link up, 1 = link down).
        // SAFETY: identity-mapped MMIO.
        let msr = unsafe { self.mmio.read8(0x58) };
        msr & (1 << 2) == 0
    }
}

/// The core transmit watchdog's view of the device (`dev_watchdog` +
/// `rtl8139_tx_timeout` → the reset task, issue #796).
impl narf_net::watchdog::NetdevWatchdog for Rtl8139 {
    /// A TX buffer waited past `TX_TIMEOUT_NS` with carrier up and
    /// no recovery in progress. The TOK reap runs first, so a frame
    /// the chip finished since the last TX never reads as a stall.
    /// `link_up` is a single MSR read — no wait — so it is safe in
    /// the timer callback.
    fn tx_timed_out(&self, now: u64) -> bool {
        if self.recovering.load(Ordering::Acquire) {
            return false;
        }
        if !self.link_up() {
            return false;
        }
        self.poll_tx_completions();
        let timeout = narf_time::ns_to_cycles(TX_TIMEOUT_NS);
        tx_stalled(&self.tx_posted_at.lock(), now, timeout)
    }

    /// Count the timeout and reset the transmit path (task context).
    fn tx_timeout(&self) {
        self.tx_timeouts.fetch_add(1, Ordering::Relaxed);
        let _ = self.recover();
    }
}

// ── HwNic adapter ───────────────────────────────────────────────────

/// One probed port, as the net stack sees it.
///
/// This owns its `TcbArc<Rtl8139>` rather than looking the controller up
/// in a module-level static. That is what makes multiple ports work:
/// `Interface::rx_ring` / `tx_ring` return references borrowed from
/// `&self`, so an interface with no storage of its own has to hand
/// back a `static` — and every instance would then share one pair of
/// rings, with the second port's frames landing in the first port's
/// queue (i40e's `I40eNicIface` pattern).
#[derive(Debug)]
pub struct Rtl8139Nic {
    /// This port's controller; the rings are borrowed out of it.
    nic: TcbArc<Rtl8139>,
    /// Pre-publish fallback name, used by [`narf_net::Interface::name`]
    /// before probe publishes the dynamic `eth%d` name.
    name: &'static str,
}

impl narf_net::Interface for Rtl8139Nic {
    fn name(&self) -> &str {
        // The dynamic `eth%d` name once published (issue #784); the
        // family name before probe gets that far.
        let n = self.nic.ifname();
        if n.is_empty() {
            self.name
        } else {
            n
        }
    }
    fn mac(&self) -> [u8; 6] {
        self.nic.mac
    }
    fn mtu(&self) -> u32 {
        1500
    }
    fn link_up(&self) -> bool {
        self.nic.link_up()
    }
    fn rx_ring(&self) -> &IrqSafeSpinLock<Option<Consumer<Frame, RX_RING_N>>> {
        // Ring consumer attached: enable the RX mirror (e1000's
        // `rx_mirror_enabled` moment), keyed by this port's own
        // published name.
        crate::publish::note_rx_mirror_attached(self.nic.ifname());
        &self.nic.rx_ipc_ring
    }
    fn tx_ring(&self) -> &IrqSafeSpinLock<Option<Producer<Frame, TX_RING_N>>> {
        &self.nic.tx_ipc_ring
    }
}

impl crate::HwNic for Rtl8139Nic {
    fn name(&self) -> &'static str {
        let n = self.nic.ifname();
        if n.is_empty() {
            self.name
        } else {
            n
        }
    }
    fn mac(&self) -> [u8; 6] {
        self.nic.mac
    }
    fn mtu(&self) -> u32 {
        1500
    }
    fn link_up(&self) -> bool {
        self.nic.link_up()
    }
    fn model(&self) -> crate::NicModel {
        crate::NicModel::RealtekRtl8139
    }
    fn caps(&self) -> crate::NicCaps {
        crate::NicCaps::NONE
    }
    fn ring_capacity(&self) -> usize {
        TX_BUF_COUNT
    }
    fn rx_ring(&self) -> &IrqSafeSpinLock<Option<Consumer<Frame, RX_RING_N>>> {
        <Self as narf_net::Interface>::rx_ring(self)
    }
    fn tx_ring(&self) -> &IrqSafeSpinLock<Option<Producer<Frame, TX_RING_N>>> {
        <Self as narf_net::Interface>::tx_ring(self)
    }
}

/// Number of probed controllers (issue #1631).
pub fn instance_count() -> usize {
    CONTROLLERS.lock().len()
}

/// `true` once at least one controller has been probed.
pub fn is_probed() -> bool {
    !CONTROLLERS.lock().is_empty()
}

/// The probed controller at `index`, if it exists. The index is the
/// cookie probe assigned (see `CONTROLLERS`); it is stable for the
/// kernel lifetime because the vec never shrinks.
pub fn controller(index: usize) -> Option<TcbArc<Rtl8139>> {
    CONTROLLERS.lock().get(index).cloned()
}

/// Test-side accessor: run `f` against the probed controller at
/// `index` (i40e shape).
pub fn with_controller<R>(index: usize, f: impl FnOnce(&Rtl8139) -> R) -> Option<R> {
    CONTROLLERS.lock().get(index).map(|a| f(a))
}

impl narf_power::device_pm::DevicePmOps for Rtl8139 {
    fn suspend(&self) -> Result<(), narf_power::device_pm::DevicePmError> {
        self.suspend();
        Ok(())
    }
    fn resume(&self) -> Result<(), narf_power::device_pm::DevicePmError> {
        self.resume()
            .map_err(|_| narf_power::device_pm::DevicePmError::DriverError)
    }
}

impl Rtl8139 {
    /// This instance's published interface name (`eth%d`), or `""`
    /// before probe publishes it. Per-instance state (i40e/igc
    /// pattern); the pumps and the registry adapter read the name
    /// off the device they serve, never a module-level static.
    pub fn ifname(&self) -> &'static str {
        self.ifname.get()
    }
}

// ── Driver-match registration ────────────────────────────────────────

/// Every probed controller, by probe order. The index is the cookie
/// the kernel-side stack's send path resolves through
/// [`rtl8139_send_frame`] — the i40e `CONTROLLERS` pattern, so a
/// second RTL8139 on the same machine probes, binds, and carries
/// traffic instead of being dropped by a singleton slot (issue
/// #1631). The vec never shrinks, so a live controller's cookie
/// stays valid for the kernel lifetime.
static CONTROLLERS: IrqSafeSpinLock<alloc::vec::Vec<TcbArc<Rtl8139>>> =
    IrqSafeSpinLock::new(alloc::vec::Vec::new());

/// `SendCtxFn` registered with `narf_net::iface` at probe time. Routes
/// the kernel-side TCP stack's outbound frames through `Rtl8139::tx`;
/// the cookie is the controller's index in `CONTROLLERS`. The `Arc`
/// is cloned out rather than holding the IRQ-masking `CONTROLLERS`
/// lock across `tx` (same reasoning as e1000's send path).
fn rtl8139_send_frame(cookie: u64, frame: &[u8], _meta: narf_net::TxMeta) -> Result<(), ()> {
    let ctrl = controller(cookie as usize).ok_or(())?;
    ctrl.tx(frame).map_err(|_| ())
}

pub fn probe(device: BusDevice, cap: Cap<BusDeviceCap, Write>) -> Result<(), narf_bus::ProbeError> {
    if CONTROLLERS.lock().iter().any(|c| c.addr == device.addr) {
        return Ok(());
    }
    // Attach the requester before permitting PCI DMA; constructors
    // retain this same domain for initial rings and later refills.
    narf_bus::pci::prepare_memory_probe(&cap, &device)
        .map_err(|_| narf_bus::ProbeError::BadDevice)?;
    narf_bus::dma::configure_masked(&device, RTL8139_DMA_MASK)
        .map_err(|_| narf_bus::ProbeError::BadDevice)?;
    narf_bus::pci::set_command(
        &cap,
        &device,
        narf_bus::pci::cmd::MEM_SPACE
            | narf_bus::pci::cmd::BUS_MASTER
            | narf_bus::pci::cmd::INTX_DISABLE,
    )
    .map_err(|_| narf_bus::ProbeError::BadDevice)?;

    let (rx_prod, rx_cons) = channel::<Frame, RX_RING_N>();
    let (tx_prod, tx_cons) = channel::<Frame, TX_RING_N>();

    // SAFETY: caller-authority.
    let dev = match unsafe { Rtl8139::bring_up(&device, &cap, rx_cons, tx_prod) } {
        Ok(d) => d,
        Err(_) => return Err(narf_bus::ProbeError::BadDevice),
    };

    // Retain before any ring DMA address reaches the device; the
    // index is this instance's send-path cookie (see `CONTROLLERS`).
    let index = {
        let mut g = CONTROLLERS.lock();
        g.push(dev.clone());
        g.len() - 1
    };

    narf_drivers::record_bound(narf_drivers::BoundDriver {
        name: alloc::string::String::from("rtl8139"),
        kind: narf_drivers::BoundKind::Net,
        pci_vid: Some(RTL8139_VENDOR),
        pci_did: Some(RTL8139_DEVICE),
        domain: narf_drivers::BoundKind::Net.default_domain(),
    });

    // Publish to the kernel-side stack (issue #784): a dynamic `eth%d`
    // name + carrier metadata via the shared helper, keyed by the
    // `CONTROLLERS` index so each port's send path resolves to its
    // own NIC (i40e pattern). `link_up()` is a live MSR read on this
    // family, so the initial sample is current, and the polled RX
    // pump keeps it current (issue #791). The frame-ring
    // registration below stays.
    let name = crate::publish::publish_netdev_with_context(
        dev.mac,
        index as u64,
        rtl8139_send_frame,
        crate::publish::LinkSample::carrier_only(dev.link_up()),
    );
    dev.ifname.set(name);
    narf_power::device_pm::register_device_pm_ops(dev.ifname(), dev.clone());

    // Stage-4 registry (cap-gated)
    let auth = match narf_net::trusted_net_authority() {
        Some(a) => a.derive().ok(),
        None => None,
    };
    if let Some(auth) = auth {
        let _ = narf_net::registry().register(
            &auth,
            Rtl8139Nic {
                nic: dev.clone(),
                name: "rtl8139",
            },
        );
    }

    // Spawn pumps
    spawn_pumps(dev, rx_prod, tx_cons);

    Ok(())
}

fn spawn_pumps(
    device: TcbArc<Rtl8139>,
    rx_prod: Producer<Frame, RX_RING_N>,
    tx_cons: Consumer<Frame, TX_RING_N>,
) {
    let d1 = device.clone();
    // The chip is polled, without an interrupt that would name a CPU.
    narf_scheduler::spawn_with_spec(
        async move {
            rtl8139_rx_pump(d1, rx_prod).await;
        },
        narf_net::napi::polled_pump_spec(),
    );

    // `dev_watchdog` (issue #796): a timer every `watchdog_timeo`
    // (5 s) that queues the reset when a transmit is stuck; it
    // stops with the device.
    let weak: narf_lib::tcb_arena::TcbWeak<dyn narf_net::watchdog::NetdevWatchdog> =
        narf_lib::tcb_arena::TcbArc::downgrade(&device) as _;
    narf_net::watchdog::DevWatchdog::start_for_device(weak, TX_TIMEOUT_NS);

    let d2 = device;
    narf_scheduler::spawn(async move {
        rtl8139_tx_pump(d2, tx_cons).await;
    });
}

async fn rtl8139_rx_pump(device: TcbArc<Rtl8139>, mut rx_prod: Producer<Frame, RX_RING_N>) {
    let mut buf = [0u8; 2048];
    // Carrier refresh (issue #791): the datapath is polled, so this
    // pump is the family's link observer; `link_up()` is a live MSR
    // read, and a transition republishes the iface metadata.
    let mut last_up = device.link_up();
    loop {
        let up = device.link_up();
        if up != last_up {
            last_up = up;
            crate::publish::publish_link(
                device.ifname(),
                crate::publish::LinkSample::carrier_only(up),
            );
        }
        // Not while `recover` reprograms the ring that this reads.
        let n = match device.poll_gate.enter() {
            Some(_pass) => device.rx(&mut buf),
            None => 0,
        };
        if n > 0 {
            let dma_buf =
                narf_io::alloc_staging(n, DomainId::DRIVER_0).expect("Frame alloc failed");
            let mut frame = Frame::new(dma_buf, n as u32);
            frame.payload_mut().copy_from_slice(&buf[..n]);
            // RX fan-out (issue #784), e1000's `dispatch_rx_frame`
            // shape via the shared helper: an attached ring consumer
            // gets a pristine pre-dispatch copy; the original goes to
            // the kernel stack in place. The mirror is non-blocking —
            // a full/closed ring drops its copy, never the stack's
            // packet.
            let name = device.ifname();
            crate::publish::dispatch_rx(
                name,
                &mut frame,
                crate::publish::rx_mirror_attached(name),
                |mirror| {
                    let _ = rx_prod.try_send(mirror);
                },
            );
        }
        narf_scheduler::yield_now().await;
    }
}

async fn rtl8139_tx_pump(device: TcbArc<Rtl8139>, mut tx_cons: Consumer<Frame, TX_RING_N>) {
    while let Ok(frame) = tx_cons.recv().await {
        let _ = device.tx(frame.payload());
    }
}

pub fn register_pci_driver() {
    narf_bus::register_pci_driver(narf_bus::PciMatch {
        name: "rtl8139",
        kind: narf_bus::MatchKind::VendorDevice {
            vendor: RTL8139_VENDOR,
            device: RTL8139_DEVICE,
        },
        probe,
    });
}

// ── Tests ───────────────────────────────────────────────────────────

mod tests {
    use core::sync::atomic::{AtomicBool, AtomicU64, Ordering};

    use narf_kernel_test::{kernel_test_in, TestResult};

    use super::*;

    /// TX free-slot predicate (issue #2251). The fixture models the
    /// TSD values real silicon / QEMU produce, not a zero-filled
    /// fake: reset leaves TSD = 0x2000 (OWN set, TOK clear), a
    /// completed TX leaves TOK|OWN, and an in-flight descriptor
    /// reads its size with neither bit set. A zero-filled fake
    /// (TSD = 0) is busy — the old inverted predicate treated it as
    /// free, which is why the inversion survived coverage that
    /// only ever saw zeroed registers.
    fn smoke_rtl8139_tx_slot_free_reset_and_post_tx() -> TestResult {
        // Reset: TxHostOwns on every descriptor — free at once.
        if !tx_slot_free(TSD_OWN) {
            return TestResult::Fail("reset TSD (OWN set) not free");
        }
        // Post-TX: TOK|OWN — free for the next frame.
        if !tx_slot_free(TSD_TOK | TSD_OWN) {
            return TestResult::Fail("post-TX TSD (TOK|OWN) not free");
        }
        // TOK alone is also a completed TX.
        if !tx_slot_free(TSD_TOK) {
            return TestResult::Fail("TOK-only TSD not free");
        }
        // In-flight: chip owns the descriptor (size latched, no
        // status bits) — busy.
        if tx_slot_free(64) {
            return TestResult::Fail("in-flight TSD (size only) reported free");
        }
        // Zero-filled fake MMIO: OWN clear and TOK clear — busy,
        // not free (the old predicate returned free here).
        if tx_slot_free(0) {
            return TestResult::Fail("zero TSD reported free");
        }
        TestResult::Pass
    }
    kernel_test_in!(
        "drivers/net/rtl8139",
        smoke_rtl8139_tx_slot_free_reset_and_post_tx
    );

    fn smoke_rtl8139_tx_stall_detection() -> TestResult {
        // Pure watchdog decision (issue #796): the fixture pins
        // the boundary `tx_timed_out` uses, without a device.
        let timeout = narf_time::ns_to_cycles(TX_TIMEOUT_NS);
        let mut posted = [0u64; TX_BUF_COUNT];
        if tx_stalled(&posted, 1_000_000, timeout) {
            return TestResult::Fail("rtl8139 idle TX ring reported stalled");
        }
        let now = 10_000_000u64;
        posted[0] = now;
        if tx_stalled(&posted, now + timeout, timeout) {
            return TestResult::Fail("rtl8139 TX stall fired at exactly the timeout");
        }
        if !tx_stalled(&posted, now + timeout + 1, timeout) {
            return TestResult::Fail("rtl8139 TX stall did not fire past the timeout");
        }
        // A second, later post does not mask the older stuck one...
        posted[1] = now + 100;
        if !tx_stalled(&posted, now + timeout + 1, timeout) {
            return TestResult::Fail("rtl8139 later TX post masked the stuck buffer");
        }
        // ...and a TOK reap clears the stall once nothing aged
        // remains.
        posted[0] = 0;
        if tx_stalled(&posted, now + timeout + 1, timeout) {
            return TestResult::Fail("rtl8139 TX stall survived the TOK reap");
        }
        posted[1] = 0;
        if tx_stalled(&posted, now + timeout + 1, timeout) {
            return TestResult::Fail("rtl8139 empty TX ring reported stalled");
        }
        TestResult::Pass
    }
    kernel_test_in!("drivers/net/rtl8139", smoke_rtl8139_tx_stall_detection);

    /// The RX ring and TX buffers bring-up allocates must sit wholly
    /// below 4 GiB: RBSTART / TSADn are 32-bit, and the old plain
    /// `alloc_coherent` could return a buffer above 4 GiB on a
    /// machine with RAM there, which the register write truncated.
    fn smoke_rtl8139_dma_buffers_below_4g() -> TestResult {
        for len in [RX_RING_BYTES, TX_BUF_BYTES] {
            let buf = match alloc_dma32(&narf_io::DmaDevice::coherent(), len) {
                Ok(b) => b,
                Err(_) => return TestResult::Fail("rtl8139 32-bit DMA allocation failed"),
            };
            let start = buf.dma_addr().raw();
            let last = start + (buf.len() as u64 - 1);
            if buf.len() < len {
                return TestResult::Fail("rtl8139 DMA buffer shorter than requested");
            }
            if last > RTL8139_DMA_MASK {
                return TestResult::Fail("rtl8139 DMA buffer extends above 4 GiB");
            }
            if u64::from(dma32_addr(&buf)) != start {
                return TestResult::Fail("rtl8139 DMA register value truncated the address");
            }
        }
        TestResult::Pass
    }
    kernel_test_in!("drivers/net/rtl8139", smoke_rtl8139_dma_buffers_below_4g);

    /// Fake RTL8139 for the TX-timeout fixture: a 4 KiB MMIO
    /// backing page (registers top out at MSR 0x58) plus a
    /// sleep-pump that emulates the two hardware behaviours
    /// recovery depends on — CR.RST self-clear (Programming Guide
    /// §1) and TX completion (TOK) once the test arms it. Built
    /// from the spec (register offsets, reset semantics), never
    /// from the implementation's constants.
    static FIXTURE_MMIO: AtomicU64 = AtomicU64::new(0);
    static FIXTURE_COMPLETE_TX: AtomicBool = AtomicBool::new(false);
    static FIXTURE_PUMP_REGISTERED: AtomicBool = AtomicBool::new(false);

    fn fixture_pump() {
        let base = FIXTURE_MMIO.load(Ordering::Acquire);
        if base == 0 {
            return;
        }
        // SAFETY: fixture-owned fake MMIO; base is published by the
        // fixture and cleared on drop. The backing page is 4 KiB,
        // so every register offset below is in bounds.
        unsafe {
            // CR.RST self-clear: the reset also leaves every TSD at
            // 0x2000 (TxHostOwns), so the next post finds its slot
            // free at once.
            let cr = core::ptr::read_volatile((base + super::REG_CR) as *const u8);
            if cr & super::CR_RST != 0 {
                core::ptr::write_volatile((base + super::REG_CR) as *mut u8, cr & !super::CR_RST);
                for i in 0..super::TX_BUF_COUNT {
                    core::ptr::write_volatile(
                        (base + super::REG_TSD0 + (i as u64) * 4) as *mut u32,
                        super::TSD_OWN,
                    );
                }
            }
            if FIXTURE_COMPLETE_TX.load(Ordering::Acquire) {
                // The chip finished every posted frame: a size-only
                // TSD (chip owns it, no status bits) gains TOK|OWN.
                for i in 0..super::TX_BUF_COUNT {
                    let tsd = core::ptr::read_volatile(
                        (base + super::REG_TSD0 + (i as u64) * 4) as *const u32,
                    );
                    if tsd & (super::TSD_OWN | super::TSD_TOK) == 0 {
                        core::ptr::write_volatile(
                            (base + super::REG_TSD0 + (i as u64) * 4) as *mut u32,
                            tsd | super::TSD_OWN | super::TSD_TOK,
                        );
                    }
                }
            }
        }
    }

    struct TxTimeoutFixture {
        device: Rtl8139,
        _mmio_mem: DmaBuffer,
    }

    impl TxTimeoutFixture {
        fn new() -> Self {
            // 4 KiB fake BAR1.
            let mut mem = alloc_coherent(4096, DomainId::DRIVER_0).unwrap();
            mem.as_mut_slice().fill(0);
            let csr = MmioRegion {
                phys: mem.phys_addr(),
                virt: mem.as_mut_ptr() as u64,
                len: mem.len() as u64,
                kind: narf_bus::BarKind::Mmio32 {
                    prefetchable: false,
                },
            };
            FIXTURE_MMIO.store(csr.virt, Ordering::Release);
            if !FIXTURE_PUMP_REGISTERED.swap(true, Ordering::AcqRel) {
                narf_scheduler::sleep_pumps::register_device_model(fixture_pump);
            }
            // Reset state: every TSD reads 0x2000 (TxHostOwns), so
            // the first post finds its slot free at once.
            for i in 0..TX_BUF_COUNT {
                // SAFETY: fixture-owned fake MMIO.
                unsafe {
                    csr.write32(REG_TSD0 + (i as u64) * 4, TSD_OWN);
                }
            }
            // Rings below 4 GiB, as bring-up allocates them:
            // recovery reprograms RBSTART / TSADn from these.
            let rx_ring = alloc_dma32(&narf_io::DmaDevice::coherent(), RX_RING_BYTES).unwrap();
            let tx_bufs: [DmaBuffer; TX_BUF_COUNT] = [
                alloc_dma32(&narf_io::DmaDevice::coherent(), TX_BUF_BYTES).unwrap(),
                alloc_dma32(&narf_io::DmaDevice::coherent(), TX_BUF_BYTES).unwrap(),
                alloc_dma32(&narf_io::DmaDevice::coherent(), TX_BUF_BYTES).unwrap(),
                alloc_dma32(&narf_io::DmaDevice::coherent(), TX_BUF_BYTES).unwrap(),
            ];
            let (_rx_prod, rx_cons) = channel::<Frame, RX_RING_N>();
            let (tx_prod, _tx_cons) = channel::<Frame, TX_RING_N>();
            let device = Rtl8139 {
                mmio: csr,
                mac: [0x02, 0x00, 0x00, 0x00, 0x00, 0x01],
                rx_ring,
                tx_bufs,
                rx_offset: IrqSafeSpinLock::new(0),
                rx_early_since: AtomicU64::new(0),
                tx_index: IrqSafeSpinLock::new(0),
                tx_posted_at: IrqSafeSpinLock::new([0; TX_BUF_COUNT]),
                recovering: AtomicBool::new(false),
                suspended: AtomicBool::new(false),
                poll_gate: narf_net::napi::PollGate::new(),
                tx_timeouts: AtomicU64::new(0),
                tx_resets: AtomicU64::new(0),
                ready: true,
                addr: narf_bus::BusAddr::Pcie(narf_bus::PcieAddr::new(0, 0, 0, 0)),
                ifname: crate::publish::IfName::new(),
                rx_ipc_ring: IrqSafeSpinLock::new(Some(rx_cons)),
                tx_ipc_ring: IrqSafeSpinLock::new(Some(tx_prod)),
            };
            Self {
                device,
                _mmio_mem: mem,
            }
        }
    }

    impl Drop for TxTimeoutFixture {
        fn drop(&mut self) {
            FIXTURE_COMPLETE_TX.store(false, Ordering::Release);
            FIXTURE_MMIO.store(0, Ordering::Release);
        }
    }

    fn smoke_rtl8139_tx_timeout_recovery_fixture() -> TestResult {
        let fixture = TxTimeoutFixture::new();
        let device = &fixture.device;
        let frame = [0xAAu8; 64];
        // 1. Stall: post one frame; the fake chip never completes it.
        if device.tx(&frame).is_err() {
            return TestResult::Fail("rtl8139 TX post failed on a fresh ring");
        }
        let timeout = narf_time::ns_to_cycles(TX_TIMEOUT_NS);
        let posted = device.tx_posted_at.lock()[0];
        if posted == 0 {
            return TestResult::Fail("rtl8139 TX post did not stamp a post time");
        }
        // 2. The watchdog does not fire inside the grace period...
        if device.check_tx_watchdog_at(posted + timeout) {
            return TestResult::Fail("rtl8139 watchdog fired at exactly the timeout");
        }
        if device.tx_resets() != 0 || device.tx_timeouts() != 0 {
            return TestResult::Fail("rtl8139 watchdog counted a recovery it did not fire");
        }
        // ...but fires past it, resets the controller, and the ring
        // comes back.
        if !device.check_tx_watchdog_at(posted + timeout + 1) {
            return TestResult::Fail("rtl8139 watchdog did not fire past the timeout");
        }
        if device.tx_timeouts() != 1 || device.tx_resets() != 1 {
            return TestResult::Fail("rtl8139 watchdog recovery was not counted");
        }
        // SAFETY: fixture-owned fake MMIO.
        unsafe {
            if device.mmio.read8(super::REG_CR) & (super::CR_TE | super::CR_RE) == 0 {
                return TestResult::Fail("rtl8139 recovery left TX/RX disabled");
            }
        }
        if device.tx_posted_at.lock().iter().any(|&t| t != 0) {
            return TestResult::Fail("rtl8139 TX stall survived the recovery");
        }
        // 3. Traffic resumes: with the fake chip completing
        // descriptors again, a fresh post completes (TOK set) and
        // the watchdog stays quiet on the live ring.
        FIXTURE_COMPLETE_TX.store(true, Ordering::Release);
        if device.tx(&frame).is_err() {
            return TestResult::Fail("rtl8139 TX did not resume after recovery");
        }
        // Drive the completion pump so the TSD reports TOK before
        // the grace check reads it.
        fixture_pump();
        let posted2 = device.tx_posted_at.lock()[0];
        if posted2 == 0 {
            return TestResult::Fail("rtl8139 resumed TX post did not stamp a post time");
        }
        if device.check_tx_watchdog_at(posted2 + timeout) {
            return TestResult::Fail("rtl8139 watchdog re-fired on a live ring");
        }
        TestResult::Pass
    }
    kernel_test_in!(
        "drivers/net/rtl8139",
        smoke_rtl8139_tx_timeout_recovery_fixture
    );

    /// `rtl8139_suspend` and `rtl8139_resume`: the chip is quiet between the
    /// two, whatever the pumps and the watchdog do, and comes back with its
    /// rings, configuration and address although its registers were lost.
    fn smoke_rtl8139_sleeps_and_programs_the_chip_again() -> TestResult {
        let fixture = TxTimeoutFixture::new();
        let device = &fixture.device;
        let frame = [0xAAu8; 64];
        program_rings(&device.mmio, &device.mac, &device.rx_ring, &device.tx_bufs);
        if device.tx(&frame).is_err() || !device.link_up() {
            return TestResult::Fail("rtl8139 fixture does not run");
        }
        *device.rx_offset.lock() = 0x400;
        // SAFETY: fixture-owned fake MMIO.
        unsafe {
            device.mmio.write16(REG_IMR, 0xFFFF);
            device.mmio.write32(REG_RX_MISSED, 7);
        }
        device.suspend();
        // SAFETY: as above.
        let quiet = unsafe {
            device.mmio.read8(REG_CR) == 0
                && device.mmio.read16(REG_IMR) == 0
                && device.mmio.read32(REG_RX_MISSED) == 0
        };
        if !quiet {
            return TestResult::Fail("rtl8139 suspend left the chip running");
        }
        let late = device.tx_posted_at.lock()[0] + 2 * narf_time::ns_to_cycles(TX_TIMEOUT_NS);
        let mut out = [0u8; 64];
        if device.tx(&frame).is_ok()
            || device.rx(&mut out) != 0
            || device.link_up()
            || device.recover().is_ok()
            || device.check_tx_watchdog_at(late)
        {
            return TestResult::Fail("rtl8139 worked while it was suspended");
        }
        // SAFETY: as above.
        unsafe {
            if device.mmio.read8(REG_CR) != 0 {
                return TestResult::Fail("rtl8139 was started while it was suspended");
            }
            // D3 took the registers.
            for at in (0..0x60).step_by(4) {
                device.mmio.write32(at, 0);
            }
        }
        if device.resume().is_err() {
            return TestResult::Fail("rtl8139 did not resume");
        }
        let mut mac = [0u8; 6];
        for (i, b) in mac.iter_mut().enumerate() {
            // SAFETY: as above.
            *b = unsafe { device.mmio.read8(REG_IDR0 + i as u64) };
        }
        if mac != device.mac {
            return TestResult::Fail("rtl8139 lost its address over the sleep");
        }
        // SAFETY: as above.
        let programmed = unsafe {
            device.mmio.read8(REG_CR) == CR_TE | CR_RE
                && device.mmio.read32(REG_RCR) == RX_CONFIG
                && device.mmio.read32(REG_RBSTART) == dma32_addr(&device.rx_ring)
                && device.mmio.read32(REG_TSAD0 + 12) == dma32_addr(&device.tx_bufs[3])
        };
        if !programmed || *device.rx_offset.lock() != 0 || *device.tx_index.lock() != 0 {
            return TestResult::Fail("rtl8139 resume left the chip or the rings unprogrammed");
        }
        if device.tx(&frame).is_err() || !device.link_up() {
            return TestResult::Fail("rtl8139 does not run after the sleep");
        }
        TestResult::Pass
    }
    kernel_test_in!(
        "drivers/net/rtl8139",
        smoke_rtl8139_sleeps_and_programs_the_chip_again
    );

    /// A runt is padded to ETH_ZLEN with zeros, not with whatever the
    /// TX buffer held from its previous frame (Linux 8139too
    /// `rtl8139_start_xmit` memset): the old path copied only the
    /// frame bytes and handed the chip a 60-byte length.
    fn smoke_rtl8139_tx_runt_pad_is_zeroed() -> TestResult {
        let fixture = TxTimeoutFixture::new();
        let device = &fixture.device;
        // Stale bytes from an earlier, longer frame in buffer 0.
        // SAFETY: fixture-owned TX buffer, TX_BUF_BYTES long.
        unsafe {
            for i in 0..TX_BUF_BYTES {
                core::ptr::write_volatile(device.tx_bufs[0].cpu_mut_ptr_at::<u8>(i as u64), 0xAA);
            }
        }
        let runt = [0x55u8; 20];
        if device.tx(&runt).is_err() {
            return TestResult::Fail("rtl8139 runt TX post failed on a fresh ring");
        }
        // SAFETY: fixture-owned fake MMIO.
        let tsd = unsafe { device.mmio.read32(REG_TSD0) };
        if tsd & 0x1FFF != ETH_ZLEN as u32 {
            return TestResult::Fail("rtl8139 runt not padded to ETH_ZLEN");
        }
        for i in 0..ETH_ZLEN {
            // SAFETY: fixture-owned TX buffer.
            let b =
                unsafe { core::ptr::read_volatile(device.tx_bufs[0].cpu_ptr_at::<u8>(i as u64)) };
            let want = if i < runt.len() { 0x55 } else { 0 };
            if b != want {
                return TestResult::Fail("rtl8139 runt pad carries stale buffer bytes");
            }
        }
        TestResult::Pass
    }
    kernel_test_in!("drivers/net/rtl8139", smoke_rtl8139_tx_runt_pad_is_zeroed);

    /// Write an RX header (`status`, `len`) at ring offset `off`.
    fn put_rx_header(device: &Rtl8139, off: usize, status: u16, len: u16) {
        // SAFETY: fixture-owned ring; `off + 4` is inside it.
        unsafe {
            core::ptr::write_volatile(device.rx_ring.cpu_mut_ptr_at::<u16>(off as u64), status);
            core::ptr::write_volatile(device.rx_ring.cpu_mut_ptr_at::<u16>((off + 2) as u64), len);
        }
    }

    /// Scribble RCR / RBSTART / CAPR so the error reset has to
    /// rewrite them, and mark RX enabled.
    fn scribble_rx_regs(device: &Rtl8139) {
        // SAFETY: fixture-owned fake MMIO.
        unsafe {
            device.mmio.write32(REG_RCR, 0);
            device.mmio.write32(REG_RBSTART, 0);
            device.mmio.write16(REG_CAPR, 0x1234);
            device.mmio.write8(REG_CR, CR_TE | CR_RE);
        }
    }

    /// The RX config, ring start and CAPR the error reset must
    /// leave behind, with TX and RX enabled.
    fn rx_regs_reset(device: &Rtl8139) -> bool {
        let ring = (device.rx_ring.dma_addr().raw() & 0xFFFF_FFFF) as u32;
        // SAFETY: fixture-owned fake MMIO.
        unsafe {
            device.mmio.read32(REG_RCR) == RX_CONFIG
                && device.mmio.read32(REG_RBSTART) == ring
                && device.mmio.read16(REG_CAPR) == 0xFFF0
                && device.mmio.read8(REG_CR) & (CR_TE | CR_RE) == CR_TE | CR_RE
        }
    }

    /// RX error reset (Linux 8139too `rtl8139_rx_err`): a bad header
    /// must restart the receiver with its config and ring start
    /// rewritten and the read offset at 0 — the old path only
    /// toggled CR.RE, leaving the chip and the reader out of step.
    /// Also pins the accepted length range (8..=1796) and the
    /// early-RX (0xFFF0) wait-then-reset rule.
    fn smoke_rtl8139_rx_err_resets_receiver() -> TestResult {
        let fixture = TxTimeoutFixture::new();
        let device = &fixture.device;
        let mut out = [0u8; 2048];

        // 1. Bad status (RX_OK clear) mid-ring.
        scribble_rx_regs(device);
        put_rx_header(device, 0x400, 0, 64);
        *device.rx_offset.lock() = 0x400;
        if device.rx_at(&mut out, 1_000) != 0 {
            return TestResult::Fail("rtl8139 delivered a frame with RX_OK clear");
        }
        if *device.rx_offset.lock() != 0 || !rx_regs_reset(device) {
            return TestResult::Fail("rtl8139 RX error did not rewrite RCR/RBSTART/CAPR");
        }

        // 2. Impossible length (lost in the ring).
        scribble_rx_regs(device);
        put_rx_header(device, 0x800, RX_OK, RX_MAX_LEN + 1);
        *device.rx_offset.lock() = 0x800;
        if device.rx_at(&mut out, 1_000) != 0
            || *device.rx_offset.lock() != 0
            || !rx_regs_reset(device)
        {
            return TestResult::Fail("rtl8139 oversized RX header did not reset the receiver");
        }

        // 3. A long but legal frame (1600 + CRC) is delivered.
        put_rx_header(device, 0, RX_OK, 1604);
        *device.rx_offset.lock() = 0;
        if device.rx_at(&mut out, 1_000) != 1600 {
            return TestResult::Fail("rtl8139 dropped a frame within MAX_ETH_FRAME_SIZE");
        }

        // 4. Early RX: wait without resetting, then reset once the
        // FIFO copy has hung past the timeout.
        scribble_rx_regs(device);
        put_rx_header(device, 0xC00, 0, RX_EARLY_LEN);
        *device.rx_offset.lock() = 0xC00;
        let t0 = 10_000u64;
        let timeout = narf_time::ns_to_cycles(RX_FIFO_COPY_TIMEOUT_NS);
        if device.rx_at(&mut out, t0) != 0 || device.rx_at(&mut out, t0 + timeout) != 0 {
            return TestResult::Fail("rtl8139 early-RX packet was delivered");
        }
        // SAFETY: fixture-owned fake MMIO.
        let rcr = unsafe { device.mmio.read32(REG_RCR) };
        if *device.rx_offset.lock() != 0xC00 || rcr != 0 {
            return TestResult::Fail("rtl8139 reset the receiver during an early-RX copy");
        }
        if device.rx_at(&mut out, t0 + timeout + 1) != 0
            || *device.rx_offset.lock() != 0
            || !rx_regs_reset(device)
        {
            return TestResult::Fail("rtl8139 hung early-RX FIFO did not reset the receiver");
        }
        TestResult::Pass
    }
    kernel_test_in!("drivers/net/rtl8139", smoke_rtl8139_rx_err_resets_receiver);

    /// RX in 64 KB ring mode (Linux 8139too `wrap_copy`): WRAP is
    /// invalid there, so the chip continues a packet that runs past
    /// offset 65536 at offset 0. The ring config must not set WRAP,
    /// and `rx` must reassemble the two pieces — the old linear copy
    /// read the bytes past 65536 instead, corrupting the frame.
    fn smoke_rtl8139_rx_wraps_at_ring_end() -> TestResult {
        let fixture = TxTimeoutFixture::new();
        let device = &fixture.device;
        program_rings(&device.mmio, &device.mac, &device.rx_ring, &device.tx_bufs);
        // SAFETY: fixture-owned fake MMIO.
        let rcr = unsafe { device.mmio.read32(REG_RCR) };
        if rcr & RCR_WRAP != 0 {
            return TestResult::Fail("rtl8139 64 KB ring config sets the invalid WRAP bit");
        }
        if rcr & RCR_RBLEN_64K != RCR_RBLEN_64K {
            return TestResult::Fail("rtl8139 ring config lost the 64 KB length");
        }
        // A 64-byte frame (+4 CRC) whose header sits 16 bytes before
        // the ring end: 12 payload bytes fit, the rest are at 0.
        let off = RX_BUF_LEN - 16;
        let frame_len = 64usize;
        let rx_len = (frame_len + 4) as u16;
        let byte = |i: usize| (i as u8).wrapping_mul(7).wrapping_add(1);
        // SAFETY: fixture-owned ring; every offset is inside the
        // allocation. The slack past `RX_BUF_LEN` gets a poison
        // pattern a linear read would pick up.
        unsafe {
            let ring = &device.rx_ring;
            for i in RX_BUF_LEN..RX_RING_BYTES {
                core::ptr::write_volatile(ring.cpu_mut_ptr_at::<u8>(i as u64), 0xEE);
            }
            core::ptr::write_volatile(ring.cpu_mut_ptr_at::<u16>(off as u64), RX_OK);
            core::ptr::write_volatile(ring.cpu_mut_ptr_at::<u16>((off + 2) as u64), rx_len);
            for i in 0..frame_len + 4 {
                let pos = (off + 4 + i) % RX_BUF_LEN;
                core::ptr::write_volatile(ring.cpu_mut_ptr_at::<u8>(pos as u64), byte(i));
            }
        }
        *device.rx_offset.lock() = off;
        // CR reads 0 in the fake: BUFE clear, a packet is waiting.
        let mut out = [0u8; 2048];
        let n = device.rx(&mut out);
        if n != frame_len {
            return TestResult::Fail("rtl8139 wrapped RX frame length wrong");
        }
        if (0..frame_len).any(|i| out[i] != byte(i)) {
            return TestResult::Fail("rtl8139 RX frame straddling the ring end corrupted");
        }
        // Next packet: header (4) + 68 rounded to 4, modulo 64 KB.
        let next = (off + 72) % RX_BUF_LEN;
        if *device.rx_offset.lock() != next {
            return TestResult::Fail("rtl8139 RX offset did not wrap to the ring start");
        }
        // SAFETY: fixture-owned fake MMIO.
        let capr = unsafe { device.mmio.read16(REG_CAPR) };
        if capr != (next as u16).wrapping_sub(0x10) {
            return TestResult::Fail("rtl8139 CAPR not advanced past the wrapped frame");
        }
        TestResult::Pass
    }
    kernel_test_in!("drivers/net/rtl8139", smoke_rtl8139_rx_wraps_at_ring_end);
}
