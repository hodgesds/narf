// SPDX-License-Identifier: GPL-2.0-or-later
// SPDX-FileCopyrightText: NARF contributors
// Linux driver family: drivers/net/ethernet/intel/igb/. See LICENSES.md.

//! igb loadable-module datapath over the device KABI.
//!
//! A single-queue port of the built-in bring-up ([`crate`]'s builtin
//! `igb::Igb::bring_up`) onto the shared module platform: queue 0 with
//! advanced one-buffer RX descriptors and advanced data TX descriptors,
//! one MSI-X vector covering RX, TX and "other" causes (polling when MSI-X is
//! unavailable), and the kernel's queued-TX contract (transmit only enqueues;
//! completions are reported in FIFO order from the poller or the RX drain).
//!
//! Linux reference, `drivers/net/ethernet/intel/igb/`:
//! * reset: `e1000_82575.c` `igb_reset_hw_82575` / `igb_reset_hw_82580`,
//!   `e1000_mac.c` `igb_disable_pcie_master`;
//! * rings: `igb_main.c` `igb_configure_tx_ring`, `igb_configure_rx_ring`,
//!   `igb_setup_rctl`, `igb_setup_srrctl`, `igb_alloc_rx_buffers`;
//! * interrupts: `igb_configure_msix` (single shared vector);
//! * datapath: `igb_clean_tx_irq` (including its hang check),
//!   `igb_clean_rx_irq` (frame-error drop, non-EOP handling);
//! * system sleep: `__igb_shutdown`, `igb_resume`, `igb_set_wol`, with the
//!   programs of `sleep.rs` and `igb/nvm.rs`, which the built-in driver runs
//!   too.
//!
//! Deliberate choices for the module path:
//! * `CTRL.VME` is cleared: no VLAN tag is stripped, so tagged frames reach
//!   the stack unchanged and no RX path has to reinsert a tag.
//! * RX cleaning is serialized between the poller and the kernel's RX drain
//!   by `rx_busy`; delivery to the stack happens after that claim is
//!   released, so a synchronous nested drain can make progress.
//! * A TX hang recovers the TX ring (queue disable, ring reset, re-enable),
//!   escalating to a full MAC re-initialisation; the device is only marked
//!   failed if both fail.

use crate::platform::{
    self, alloc_dma, ffi, map_bar, network, scheduler, time::Deadline, BusDevice, DmaBuffer,
    MmioRegion,
};
use crate::sleep::{
    self, WolFilters, RCTL_BAM, RCTL_EN, RCTL_LPE, RCTL_MPE, RCTL_SECRC, RCTL_UPE, REG_CTRL,
    REG_EIMC, REG_IMC, REG_RCTL, REG_RXDCTL0, REG_TCTL, REG_TXDCTL0, TCTL_PSP,
};
use alloc::sync::Arc as TcbArc;
use alloc::{sync::Arc, vec::Vec};
use core::sync::atomic::{fence, AtomicBool, AtomicU32, AtomicU8, AtomicUsize, Ordering};

const VENDOR: u16 = 0x8086;

/// The built-in id table (`igb::SUPPORTED_DEVICE_IDS`) with its match names.
const DEVICES: [(u16, &[u8]); 10] = [
    (0x1533, b"igb-i210-copper"),
    (0x1536, b"igb-i210-fiber"),
    (0x1537, b"igb-i210-serdes"),
    (0x1538, b"igb-i210-sgmii"),
    (0x157B, b"igb-i210-copper-flashless"),
    (0x157C, b"igb-i210-serdes-flashless"),
    (0x1539, b"igb-i211-copper"),
    (sleep::IGB_82576, b"igb-82576"),
    (sleep::IGB_82576_NS, b"igb-82576-ns"),
    (sleep::IGB_I350_COPPER, b"igb-i350-copper"),
];

// Registers (Linux e1000_regs.h). Queue 0 uses the legacy 0x2800/0x3800
// aliases, exactly as the built-in driver does.
const REG_STATUS: u64 = 0x0008;
const REG_EECD: u64 = 0x0010;
const REG_VET: u64 = 0x0038;
const REG_ICR: u64 = 0x00C0;
const REG_IMS: u64 = 0x00D0;
const REG_GPIE: u64 = 0x1514;
const REG_EIMS: u64 = 0x1524;
const REG_EIAC: u64 = 0x152C;
const REG_EIAM: u64 = 0x1530;
const REG_EITR0: u64 = 0x1680;
const REG_IVAR0: u64 = 0x1700;
const REG_IVAR_MISC: u64 = 0x1740;
const REG_RDBAL: u64 = 0x2800;
const REG_RDBAH: u64 = 0x2804;
const REG_RDLEN: u64 = 0x2808;
const REG_SRRCTL: u64 = 0x280C;
const REG_RDH: u64 = 0x2810;
const REG_RDT: u64 = 0x2818;
const REG_TDBAL: u64 = 0x3800;
const REG_TDBAH: u64 = 0x3804;
const REG_TDLEN: u64 = 0x3808;
const REG_TDH: u64 = 0x3810;
const REG_TDT: u64 = 0x3818;
const REG_RLPML: u64 = 0x5004;
const REG_RAL0: u64 = 0x5400;
const REG_RAH0: u64 = 0x5404;

// Bits (Linux e1000_defines.h).
const CTRL_FD: u32 = 1;
const CTRL_GIO_MASTER_DISABLE: u32 = 1 << 2;
const CTRL_SLU: u32 = 1 << 6;
const CTRL_SPEED_1000: u32 = 0b10 << 8;
const CTRL_FRCSPD: u32 = 1 << 11;
const CTRL_FRCDPLX: u32 = 1 << 12;
const CTRL_RST: u32 = 1 << 26;
const CTRL_VME: u32 = 1 << 30;
const STATUS_FD: u32 = 1;
const STATUS_LU: u32 = 1 << 1;
const STATUS_SPEED_MASK: u32 = 0b11 << 6;
const STATUS_SPEED_100: u32 = 0b01 << 6;
const STATUS_GIO_MASTER_ENABLE: u32 = 1 << 19;
const EECD_AUTO_RD: u32 = 1 << 9;
const TCTL_EN: u32 = 1 << 1;
const TCTL_CT_MASK: u32 = 0xFF << 4;
const TCTL_CT_DEFAULT: u32 = 15 << 4;
const TCTL_RTLC: u32 = 1 << 24;
const QUEUE_ENABLE: u32 = 1 << 25;
const SRRCTL_BSIZEPKT_MASK: u32 = 0x7F;
const SRRCTL_DESCTYPE_MASK: u32 = 0x0E00_0000;
const SRRCTL_DESCTYPE_ADV_ONEBUF: u32 = 1 << 25;
const VET_8021Q: u32 = 0x8100;
const RAH_AV: u32 = 1 << 31;
const GPIE_NSICR: u32 = 1;
const GPIE_MULTIPLE_MSIX: u32 = 1 << 4;
const GPIE_EIAME: u32 = 1 << 30;
const GPIE_PBA: u32 = 1 << 31;
const IVAR_VALID: u32 = 0x80;
/// `IGB_START_ITR` (648 x 256 ns) with `E1000_EITR_CNT_IGNR`.
const EITR_START: u32 = 648 | (1 << 31);
/// TXDW | LSC | RXSEQ | RXDMT0 | RXT0, as the built-in driver programs.
const IMS_DEFAULT: u32 = 1 | (1 << 2) | (1 << 3) | (1 << 4) | (1 << 7);
/// MSI-X table entry 0 in EIMS/EIMC/EIAC/EIAM.
const VECTOR0: u32 = 1;

// Advanced descriptors (Linux e1000_82575.h / e1000_defines.h).
const ADVTXD_DTYP_DATA: u32 = 0x0030_0000;
const ADVTXD_DCMD_DEXT: u32 = 1 << 29;
const ADVTXD_DCMD_RS: u32 = 1 << 27;
const ADVTXD_DCMD_IFCS: u32 = 1 << 25;
const ADVTXD_DCMD_EOP: u32 = 1 << 24;
const ADVTXD_PAYLEN_SHIFT: u32 = 14;
const TXD_STAT_DD: u32 = 1;
const RXD_STAT_DD: u32 = 1;
const RXD_STAT_EOP: u32 = 1 << 1;
/// `E1000_RXDEXT_ERR_FRAME_ERR_MASK`: CE | SE | SEQ | CXE | RXE.
const RXDEXT_ERR_FRAME_ERR_MASK: u32 = 0x9700_0000;

const TX_RING_LEN: usize = 256;
const RX_RING_LEN: usize = 256;
const DESC_LEN: usize = 16;
const RING_BYTES: usize = TX_RING_LEN * DESC_LEN;
const BUF_LEN: usize = 2048;
const BUFS_PER_PAGE: usize = 4096 / BUF_LEN;
/// `ETH_FRAME_LEN + VLAN_HLEN + ETH_FCS_LEN`: Linux's RLPML for MTU 1500.
const MAX_RX_FRAME: u32 = 1522;
const RX_BUDGET: usize = 64;
/// Linux igb's TX hang check fires after `tx_timeout_factor * HZ` (1 s
/// minimum); the built-in driver and the kernel watchdog use 5 s.
const TX_TIMEOUT_NS: u64 = 5_000_000_000;
const ENABLE_TIMEOUT_MS: u64 = 100;

const STATE_RUNNING: u8 = 0;
const STATE_FAILED: u8 = 1;
const STATE_SUSPENDED: u8 = 2;

/// Queue-0 RX/TX causes on vector 0 (82576 and 82580+ share this layout
/// for queue 0: RX in byte 0, TX in byte 1).
const fn ivar0_vector0() -> u32 {
    IVAR_VALID | (IVAR_VALID << 8)
}

/// "Other" causes (LSC and friends) on vector 0.
const fn ivar_misc_vector0() -> u32 {
    IVAR_VALID << 8
}

fn read32(mmio: &MmioRegion, reg: u64) -> u32 {
    // SAFETY: every caller passes one of the 32-bit igb registers above.
    unsafe { mmio.read32(reg) }
}

fn write32(mmio: &MmioRegion, reg: u64, value: u32) {
    // SAFETY: every caller passes one of the 32-bit igb registers above.
    unsafe { mmio.write32(reg, value) }
}

fn wait_for(mmio: &MmioRegion, ms: u64, mut done: impl FnMut(&MmioRegion) -> bool) -> bool {
    scheduler::responsive_spin_until(|| mmio.failed() || done(mmio), Deadline::after_ms(ms))
        && !mmio.failed()
}

/// Stop both DMA engines and drain PCIe mastering (Linux
/// `igb_disable_pcie_master`). `true` only once the controller reports
/// that no master request is outstanding.
fn quiesce(mmio: &MmioRegion) -> bool {
    write32(mmio, REG_IMC, !0);
    write32(mmio, REG_EIMC, !0);
    write32(mmio, REG_RCTL, read32(mmio, REG_RCTL) & !RCTL_EN);
    write32(mmio, REG_TXDCTL0, read32(mmio, REG_TXDCTL0) & !QUEUE_ENABLE);
    write32(mmio, REG_RXDCTL0, read32(mmio, REG_RXDCTL0) & !QUEUE_ENABLE);
    write32(mmio, REG_TCTL, read32(mmio, REG_TCTL) & !TCTL_EN);
    let _ = read32(mmio, REG_STATUS);
    write32(
        mmio,
        REG_CTRL,
        read32(mmio, REG_CTRL) | CTRL_GIO_MASTER_DISABLE,
    );
    wait_for(mmio, 100, |m| {
        read32(m, REG_STATUS) & STATUS_GIO_MASTER_ENABLE == 0
    })
}

/// Global MAC reset (Linux `igb_reset_hw_82575`): quiesce, settle, assert
/// `CTRL.RST`, wait for it to self-clear and for the NVM auto-read (which
/// reloads RAL0/RAH0), then mask and acknowledge every interrupt cause.
fn reset_mac(mmio: &MmioRegion) -> Result<(), i32> {
    // A master that does not drain is not fatal here: the reset below is
    // the recovery Linux applies in that case as well.
    let _ = quiesce(mmio);
    let _ = scheduler::responsive_spin_until(|| false, Deadline::after_ms(10));
    write32(mmio, REG_CTRL, read32(mmio, REG_CTRL) | CTRL_RST);
    if !wait_for(mmio, 100, |m| read32(m, REG_CTRL) & CTRL_RST == 0) {
        return Err(-110);
    }
    // Linux `igb_get_auto_rd_done`: best-effort, as in Linux, since a
    // part without an NVM never reports it; the MAC check catches a
    // receive address that was not loaded.
    let _ = wait_for(mmio, 10, |m| read32(m, REG_EECD) & EECD_AUTO_RD != 0);
    write32(mmio, REG_IMC, !0);
    write32(mmio, REG_EIMC, !0);
    let _ = read32(mmio, REG_ICR);
    Ok(())
}

/// BAR0 for the programs that this build shares with the built-in driver.
struct Bank<'a>(&'a MmioRegion);

impl sleep::RegBank for Bank<'_> {
    fn read32(&self, offset: u64) -> u32 {
        read32(self.0, offset)
    }
    fn write32(&self, offset: u64, value: u32) {
        write32(self.0, offset, value);
    }
    fn wait(&self, us: u64, mut ready: impl FnMut() -> bool) -> bool {
        scheduler::responsive_spin_until(|| self.0.failed() || ready(), Deadline::after_us(us))
            && !self.0.failed()
    }
}

fn read_mac(mmio: &MmioRegion) -> [u8; 6] {
    let ral = read32(mmio, REG_RAL0).to_le_bytes();
    let rah = read32(mmio, REG_RAH0).to_le_bytes();
    [ral[0], ral[1], ral[2], ral[3], rah[0], rah[1]]
}

fn mac_valid(mac: &[u8; 6]) -> bool {
    *mac != [0; 6] && *mac != [0xFF; 6] && mac[0] & 1 == 0
}

/// One RX outcome; delivery happens after the RX claim is released.
enum Rx {
    Empty,
    Busy,
    Dropped,
    Frame(usize),
}

struct TxRing {
    next_to_use: usize,
    next_to_clean: usize,
    len: [u16; TX_RING_LEN],
    /// Clock of the last completion, or of the post that made the ring
    /// non-empty: the start of the current wait for progress.
    progress_ns: u64,
}

impl TxRing {
    const fn new() -> Self {
        Self {
            next_to_use: 0,
            next_to_clean: 0,
            len: [0; TX_RING_LEN],
            progress_ns: 0,
        }
    }

    fn in_flight(&self) -> usize {
        (self.next_to_use + TX_RING_LEN - self.next_to_clean) % TX_RING_LEN
    }
}

struct Claim<'a>(&'a AtomicBool);

impl Drop for Claim<'_> {
    fn drop(&mut self) {
        self.0.store(false, Ordering::Release);
    }
}

fn claim(flag: &AtomicBool) -> Option<Claim<'_>> {
    flag.compare_exchange(false, true, Ordering::AcqRel, Ordering::Acquire)
        .ok()
        .map(|_| Claim(flag))
}

struct Igb {
    device: BusDevice,
    mmio: MmioRegion,
    mac: [u8; 6],
    irq: Option<u16>,
    tx_ring: DmaBuffer,
    rx_ring: DmaBuffer,
    tx_bufs: Vec<DmaBuffer>,
    rx_bufs: Vec<DmaBuffer>,
    tx: platform::Lock<TxRing>,
    /// Serializes TX reclaim, its FIFO completion report and recovery.
    tx_clean: AtomicBool,
    /// Serializes RX cleaning between the poller and the kernel's drain.
    rx_busy: AtomicBool,
    rx_head: AtomicUsize,
    rx_discard: AtomicBool,
    status: AtomicU32,
    state: AtomicU8,
    /// `IGB_FLAG_WOL_SUPPORTED`.
    wol_supported: bool,
    /// `adapter->wol`, a `WUFC` word.
    wol: AtomicU32,
}

impl Igb {
    fn token(&self) -> u64 {
        self.device.token
    }

    fn rd(&self, reg: u64) -> u32 {
        read32(&self.mmio, reg)
    }

    fn wr(&self, reg: u64, value: u32) {
        write32(&self.mmio, reg, value);
    }

    fn running(&self) -> bool {
        self.state.load(Ordering::Acquire) == STATE_RUNNING && !self.mmio.failed()
    }

    fn fail(&self) {
        self.state.store(STATE_FAILED, Ordering::Release);
        self.wr(REG_IMC, !0);
        self.wr(REG_EIMC, !0);
    }

    fn buf_addr(bufs: &[DmaBuffer], slot: usize) -> u64 {
        let off = ((slot % BUFS_PER_PAGE) * BUF_LEN) as u64;
        bufs[slot / BUFS_PER_PAGE].dma_addr_at(off).raw()
    }

    fn buf_ptr(bufs: &[DmaBuffer], slot: usize) -> *mut u8 {
        let off = ((slot % BUFS_PER_PAGE) * BUF_LEN) as u64;
        bufs[slot / BUFS_PER_PAGE].cpu_mut_ptr_at::<u8>(off)
    }

    fn desc(ring: &DmaBuffer, slot: usize, qword: usize) -> *mut u64 {
        ring.cpu_mut_ptr_at::<u64>((slot * DESC_LEN + qword * 8) as u64)
    }

    fn write_desc(ring: &DmaBuffer, slot: usize, lower: u64, upper: u64) {
        // SAFETY: `slot` is below the ring length, so both qwords lie in the
        // live, 16-byte aligned coherent descriptor ring this device owns.
        unsafe {
            core::ptr::write_volatile(Self::desc(ring, slot, 0), lower.to_le());
            core::ptr::write_volatile(Self::desc(ring, slot, 1), upper.to_le());
        }
    }

    fn read_upper(ring: &DmaBuffer, slot: usize) -> u64 {
        // SAFETY: as in `write_desc`; one aligned load, so DD comes with the
        // length the device wrote with it (Linux `igb_clean_rx_irq`).
        u64::from_le(unsafe { core::ptr::read_volatile(Self::desc(ring, slot, 1)) })
    }

    fn arm_rx(&self, slot: usize) {
        Self::write_desc(&self.rx_ring, slot, Self::buf_addr(&self.rx_bufs, slot), 0);
    }

    fn tx_done(&self, slot: usize) -> bool {
        (Self::read_upper(&self.tx_ring, slot) >> 32) as u32 & TXD_STAT_DD != 0
    }

    fn rx_ready(&self) -> bool {
        let slot = self.rx_head.load(Ordering::Acquire);
        Self::read_upper(&self.rx_ring, slot) as u32 & RXD_STAT_DD != 0
    }

    fn enable_queue(&self, reg: u64) -> bool {
        self.wr(reg, self.rd(reg) | QUEUE_ENABLE);
        wait_for(&self.mmio, ENABLE_TIMEOUT_MS, |m| {
            read32(m, reg) & QUEUE_ENABLE != 0
        })
    }

    fn disable_queue(&self, reg: u64) -> bool {
        self.wr(reg, self.rd(reg) & !QUEUE_ENABLE);
        wait_for(&self.mmio, ENABLE_TIMEOUT_MS, |m| {
            read32(m, reg) & QUEUE_ENABLE == 0
        })
    }

    /// Program the TX ring at its base with empty cursors (Linux
    /// `igb_configure_tx_ring`). The queue must be disabled.
    fn configure_tx(&self, tx: &mut TxRing) -> bool {
        for slot in 0..TX_RING_LEN {
            Self::write_desc(&self.tx_ring, slot, 0, 0);
        }
        let base = self.tx_ring.dma_addr().raw();
        self.wr(REG_TXDCTL0, self.rd(REG_TXDCTL0) & !QUEUE_ENABLE);
        self.wr(REG_TDBAL, base as u32);
        self.wr(REG_TDBAH, (base >> 32) as u32);
        self.wr(REG_TDLEN, RING_BYTES as u32);
        self.wr(REG_TDH, 0);
        self.wr(REG_TDT, 0);
        *tx = TxRing::new();
        tx.progress_ns = narf_module_rt::time::now_ns();
        fence(Ordering::SeqCst);
        self.enable_queue(REG_TXDCTL0)
    }

    /// Program link, address filter, both rings and the interrupt block
    /// after a MAC reset. Mirrors the built-in bring-up order, with the RX
    /// tail bumped only after the queue reports enabled (82576 datasheet
    /// receive initialisation; Linux `igb_alloc_rx_buffers`).
    fn configure(&self) -> Result<(), i32> {
        // Link: the built-in forced-1000FD + autoneg restart sequence.
        // VME stays clear: nothing on this path reinserts a stripped tag.
        let ctrl = self.rd(REG_CTRL) & !(CTRL_VME | CTRL_GIO_MASTER_DISABLE);
        self.wr(
            REG_CTRL,
            ctrl | CTRL_SLU | CTRL_FD | CTRL_SPEED_1000 | CTRL_FRCSPD | CTRL_FRCDPLX,
        );
        // Fiber/SerDes parts have no MDIO PHY; like the built-in driver
        // this kick is best-effort.
        sleep::phy_write(
            &Bank(&self.mmio),
            sleep::PHY_BMCR,
            sleep::PHY_BMCR_ANENABLE | sleep::PHY_BMCR_ANRESTART,
        );
        let _ = wait_for(&self.mmio, 50, |m| read32(m, REG_STATUS) & STATUS_LU != 0);

        // Receive address 0 (Linux `igb_rar_set`).
        let [m0, m1, m2, m3, m4, m5] = self.mac;
        self.wr(REG_RAL0, u32::from_le_bytes([m0, m1, m2, m3]));
        self.wr(REG_RAH0, u32::from_le_bytes([m4, m5, 0, 0]) | RAH_AV);

        // Transmit (Linux `igb_configure_tx_ring` + `igb_setup_tctl`).
        if !self.configure_tx(&mut self.tx.lock()) {
            return Err(-110);
        }
        let tctl = self.rd(REG_TCTL) & !TCTL_CT_MASK;
        self.wr(
            REG_TCTL,
            tctl | TCTL_PSP | TCTL_RTLC | TCTL_CT_DEFAULT | TCTL_EN,
        );

        // Receive (Linux `igb_configure_rx_ring` + `igb_setup_rctl`).
        self.wr(REG_RXDCTL0, self.rd(REG_RXDCTL0) & !QUEUE_ENABLE);
        for slot in 0..RX_RING_LEN {
            self.arm_rx(slot);
        }
        let base = self.rx_ring.dma_addr().raw();
        self.wr(REG_RDBAL, base as u32);
        self.wr(REG_RDBAH, (base >> 32) as u32);
        self.wr(REG_RDLEN, (RX_RING_LEN * DESC_LEN) as u32);
        self.wr(REG_RDH, 0);
        self.wr(REG_RDT, 0);
        let srrctl = self.rd(REG_SRRCTL) & !(SRRCTL_BSIZEPKT_MASK | SRRCTL_DESCTYPE_MASK);
        self.wr(
            REG_SRRCTL,
            srrctl | (BUF_LEN as u32 >> 10) | SRRCTL_DESCTYPE_ADV_ONEBUF,
        );
        self.wr(REG_RLPML, MAX_RX_FRAME);
        self.wr(REG_VET, VET_8021Q);
        self.rx_head.store(0, Ordering::Release);
        self.rx_discard.store(false, Ordering::Release);
        fence(Ordering::SeqCst);
        if !self.enable_queue(REG_RXDCTL0) {
            return Err(-110);
        }
        self.wr(REG_RDT, (RX_RING_LEN - 1) as u32);
        // LPE with RLPML as the acceptance limit, as Linux `igb_setup_rctl`
        // programs it; BSIZE stays at the 2 KiB reset encoding.
        self.wr(
            REG_RCTL,
            RCTL_EN | RCTL_BAM | RCTL_UPE | RCTL_MPE | RCTL_SECRC | RCTL_LPE,
        );

        // One MSI-X vector for everything (Linux `igb_configure_msix` with
        // a single q_vector). EIAM auto-masks the vector when it fires, so
        // the hard-IRQ stub needs no device write. EIMS stays clear here:
        // the poller's rearm unmasks the vector once it is registered.
        if self.irq.is_some() {
            self.wr(
                REG_GPIE,
                GPIE_NSICR | GPIE_MULTIPLE_MSIX | GPIE_EIAME | GPIE_PBA,
            );
            self.wr(REG_IVAR0, ivar0_vector0());
            self.wr(REG_IVAR_MISC, ivar_misc_vector0());
            self.wr(REG_EITR0, EITR_START);
            self.wr(REG_EIAC, VECTOR0);
            self.wr(REG_EIAM, VECTOR0);
            self.wr(REG_IMS, IMS_DEFAULT);
        }
        self.status.store(self.rd(REG_STATUS), Ordering::Release);
        if self.mmio.failed() {
            Err(-5)
        } else {
            Ok(())
        }
    }

    /// Take the next completed RX descriptor, copy its frame into `out`
    /// and hand the slot back to the device.
    fn receive_one(&self, out: &mut [u8; BUF_LEN]) -> Rx {
        let Some(_rx) = claim(&self.rx_busy) else {
            return Rx::Busy;
        };
        if !self.running() {
            return Rx::Empty;
        }
        let slot = self.rx_head.load(Ordering::Acquire);
        let upper = Self::read_upper(&self.rx_ring, slot);
        let status = upper as u32;
        if status & RXD_STAT_DD == 0 {
            return Rx::Empty;
        }
        // Order the payload reads after the DD observation (dma_rmb).
        fence(Ordering::Acquire);
        let len = usize::from((upper >> 32) as u16);
        let eop = status & RXD_STAT_EOP != 0;
        // A frame spanning descriptors cannot happen with RLPML below the
        // buffer size; if one does, drop it whole (through its EOP).
        let discarding = self.rx_discard.swap(!eop, Ordering::AcqRel);
        let good = eop
            && !discarding
            && status & RXDEXT_ERR_FRAME_ERR_MASK == 0
            && (14..=BUF_LEN).contains(&len);
        if good {
            // SAFETY: the device completed this slot (DD) and does not own
            // it again until the tail moves past it below; the buffer is
            // `BUF_LEN` bytes inside its live coherent page.
            unsafe {
                core::ptr::copy_nonoverlapping(
                    Self::buf_ptr(&self.rx_bufs, slot),
                    out.as_mut_ptr(),
                    len,
                );
            }
        }
        // The write-back clobbered the buffer address: re-arm from the
        // driver's own table, then return the slot (Linux
        // `igb_alloc_rx_buffers` tail update).
        self.arm_rx(slot);
        self.rx_head
            .store((slot + 1) % RX_RING_LEN, Ordering::Release);
        fence(Ordering::SeqCst);
        self.wr(REG_RDT, slot as u32);
        if good {
            Rx::Frame(len)
        } else {
            Rx::Dropped
        }
    }

    /// Reclaim completed TX descriptors and report them to the kernel in
    /// FIFO order, outside the ring lock. Caller holds `tx_clean`.
    /// `Ok(true)` reports a hang (Linux `igb_clean_tx_irq` hang check).
    fn reclaim_tx(&self) -> Result<bool, i32> {
        let (packets, bytes, hung) = {
            let mut tx = self.tx.lock();
            let (mut packets, mut bytes) = (0u32, 0u64);
            while tx.next_to_clean != tx.next_to_use && self.tx_done(tx.next_to_clean) {
                bytes += u64::from(tx.len[tx.next_to_clean]);
                packets += 1;
                tx.next_to_clean = (tx.next_to_clean + 1) % TX_RING_LEN;
            }
            let now = narf_module_rt::time::now_ns();
            if packets != 0 {
                tx.progress_ns = now;
            }
            let hung = tx.in_flight() != 0 && now.saturating_sub(tx.progress_ns) > TX_TIMEOUT_NS;
            (packets, bytes, hung)
        };
        if packets != 0 {
            network::tx_complete(self.token(), packets, bytes)?;
        }
        Ok(hung)
    }

    /// Reset just the TX ring: disable queue 0, rewind it, re-enable it.
    /// Caller holds `tx_clean` and the kernel has quiesced admissions.
    fn recover_tx_ring(&self) -> bool {
        let mut tx = self.tx.lock();
        self.disable_queue(REG_TXDCTL0) && self.configure_tx(&mut tx)
    }

    /// Full MAC re-initialisation (Linux `igb_reinit_locked`). Caller holds
    /// `tx_clean` and the kernel has quiesced admissions; RX is taken too.
    fn reinit(&self) -> bool {
        let deadline = Deadline::after_ms(100);
        let rx = loop {
            if let Some(rx) = claim(&self.rx_busy) {
                break rx;
            }
            if deadline.expired() {
                return false;
            }
            core::hint::spin_loop();
        };
        let ok = reset_mac(&self.mmio).is_ok() && self.configure().is_ok();
        drop(rx);
        ok
    }

    fn recover_tx_hang(&self) -> bool {
        narf_module_rt::printkln!("igb(.ko): TX hang; resetting the TX ring");
        if network::tx_quiesce(self.token()).is_err() {
            self.fail();
            return false;
        }
        let recovered = self.recover_tx_ring() || {
            narf_module_rt::printkln!("igb(.ko): TX ring reset failed; reinitialising the MAC");
            self.reinit()
        };
        if network::tx_reset(self.token(), recovered).is_err() || !recovered {
            narf_module_rt::printkln!("igb(.ko): recovery failed; interface down, DMA retained");
            self.fail();
            return false;
        }
        true
    }

    fn tx_pending_done(&self) -> bool {
        let tx = self.tx.lock();
        tx.next_to_clean != tx.next_to_use && self.tx_done(tx.next_to_clean)
    }
}

impl network::Nic for Igb {
    fn transmit(&self, frame: &[u8]) -> Result<(), i32> {
        if !(14..=BUF_LEN).contains(&frame.len()) {
            return Err(-22);
        }
        if !self.running() {
            return Err(-5);
        }
        let mut tx = self.tx.lock();
        if tx.in_flight() >= TX_RING_LEN - 1 {
            return Err(-11);
        }
        let slot = tx.next_to_use;
        // SAFETY: `slot` is free (between clean and use), so neither the
        // device nor another sender touches its `BUF_LEN`-byte buffer.
        unsafe {
            core::ptr::copy_nonoverlapping(
                frame.as_ptr(),
                Self::buf_ptr(&self.tx_bufs, slot),
                frame.len(),
            );
        }
        let len = frame.len() as u32;
        let cmd_type_len = len
            | ADVTXD_DTYP_DATA
            | ADVTXD_DCMD_DEXT
            | ADVTXD_DCMD_RS
            | ADVTXD_DCMD_IFCS
            | ADVTXD_DCMD_EOP;
        let olinfo = len << ADVTXD_PAYLEN_SHIFT;
        Self::write_desc(
            &self.tx_ring,
            slot,
            Self::buf_addr(&self.tx_bufs, slot),
            u64::from(cmd_type_len) | (u64::from(olinfo) << 32),
        );
        if tx.in_flight() == 0 {
            tx.progress_ns = narf_module_rt::time::now_ns();
        }
        tx.len[slot] = len as u16;
        tx.next_to_use = (slot + 1) % TX_RING_LEN;
        // Descriptor and payload before the doorbell (wmb).
        fence(Ordering::SeqCst);
        self.wr(REG_TDT, tx.next_to_use as u32);
        Ok(())
    }

    fn tx_ring_len(&self) -> Option<u32> {
        Some(TX_RING_LEN as u32)
    }

    fn poll(&self) {
        let _ = self.poll_budget();
    }

    fn poll_budget(&self) -> bool {
        if !self.running() {
            return false;
        }
        // GPIE.NSICR: reading ICR acknowledges the legacy/"other" causes.
        let _ = self.rd(REG_ICR);
        self.status.store(self.rd(REG_STATUS), Ordering::Release);
        if let Some(_clean) = claim(&self.tx_clean) {
            match self.reclaim_tx() {
                Ok(false) => {}
                Ok(true) => {
                    if !self.recover_tx_hang() {
                        return false;
                    }
                }
                Err(error) => {
                    narf_module_rt::printkln!("igb(.ko): TX completion rejected ({error})");
                    let _ = network::tx_quiesce(self.token());
                    let _ = network::tx_reset(self.token(), false);
                    self.fail();
                    return false;
                }
            }
        }
        let mut frame = [0u8; BUF_LEN];
        for _ in 0..RX_BUDGET {
            match self.receive_one(&mut frame) {
                Rx::Empty => return false,
                Rx::Busy => return true,
                Rx::Dropped => {}
                Rx::Frame(len) => network::deliver(self.token(), &mut frame[..len]),
            }
        }
        true
    }

    fn drain_rx(&self) -> bool {
        if !self.running() {
            return false;
        }
        // Completion is short and nonblocking; a concurrent poll or
        // recovery owns `tx_clean` and does it instead.
        if let Some(_clean) = claim(&self.tx_clean) {
            if self.reclaim_tx().is_err() {
                let _ = network::tx_quiesce(self.token());
                let _ = network::tx_reset(self.token(), false);
                self.fail();
                return false;
            }
        }
        let mut frame = [0u8; BUF_LEN];
        match self.receive_one(&mut frame) {
            Rx::Empty | Rx::Busy => false,
            Rx::Dropped => true,
            Rx::Frame(len) => {
                network::deliver(self.token(), &mut frame[..len]);
                true
            }
        }
    }

    fn irq_vector(&self) -> Option<u16> {
        self.irq
    }

    fn mask_irq(&self) {
        if self.irq.is_some() {
            self.wr(REG_EIMC, VECTOR0);
        }
    }

    fn rearm_irq(&self) -> bool {
        if self.irq.is_none() || !self.running() {
            return false;
        }
        self.wr(REG_EIMS, VECTOR0);
        // Work that landed while masked: poll again rather than wait.
        self.rx_ready() || self.tx_pending_done()
    }

    fn link_up(&self) -> bool {
        self.running() && self.status.load(Ordering::Acquire) & STATUS_LU != 0
    }

    fn link_details(&self) -> (u32, u32) {
        let status = self.status.load(Ordering::Acquire);
        if !self.link_up() {
            return (0, 0);
        }
        let speed = match status & STATUS_SPEED_MASK {
            0 => 10,
            STATUS_SPEED_100 => 100,
            _ => 1000,
        };
        (speed, if status & STATUS_FD != 0 { 2 } else { 1 })
    }

    fn failed(&self) -> bool {
        self.state.load(Ordering::Acquire) == STATE_FAILED || self.mmio.failed()
    }

    fn sleeps(&self) -> bool {
        true
    }

    /// Linux `__igb_shutdown`.
    fn suspend(&self) {
        let link_up = self.rd(REG_STATUS) & STATUS_LU != 0;
        self.state.store(STATE_SUSPENDED, Ordering::Release);
        // A master that does not drain loses its access with the bus's D3.
        let _ = quiesce(&self.mmio);
        let filters = WolFilters::from_wufc(self.wol.load(Ordering::Acquire));
        let program = sleep::wol_suspend_program(filters, link_up, false);
        sleep::suspend_plan(&Bank(&self.mmio), &program, 0);
    }

    /// Linux `igb_resume`: the reset and the whole program of the probe, with
    /// empty rings.
    fn resume(&self) -> Result<(), i32> {
        self.wr(sleep::REG_WUS, sleep::wus_clear_word());
        self.wr(sleep::REG_WUC, 0);
        self.wr(sleep::REG_WUFC, 0);
        if let Err(error) = reset_mac(&self.mmio).and_then(|()| self.configure()) {
            narf_module_rt::printkln!("igb(.ko): no restart after a sleep ({error})");
            self.fail();
            let _ = quiesce(&self.mmio);
            return Err(error);
        }
        self.state.store(STATE_RUNNING, Ordering::Release);
        if self.irq.is_some() {
            self.wr(REG_EIMS, VECTOR0);
        }
        Ok(())
    }

    fn wake_on_lan(&self) -> Option<&dyn platform::wake::WakeOnLan> {
        Some(self)
    }
}

impl platform::wake::WakeOnLan for Igb {
    /// Linux `igb_get_wol`.
    fn wol(&self) -> (u32, u32) {
        if self.wol_supported {
            let armed = WolFilters::from_wufc(self.wol.load(Ordering::Acquire));
            (WolFilters::ALL_WOLOPTS, armed.wolopts())
        } else {
            (0, 0)
        }
    }

    /// Linux `igb_set_wol`.
    fn set_wol(&self, wolopts: u32) -> Result<bool, i32> {
        let filters = WolFilters::from_wolopts(wolopts).ok_or(-95)?;
        if !self.wol_supported {
            return if wolopts == 0 { Ok(false) } else { Err(-95) };
        }
        self.wol.store(filters.to_wufc(), Ordering::Release);
        Ok(wolopts != 0)
    }
}

/// Probed controllers, for the exit quiesce.
static CONTROLLERS: platform::Lock<Vec<TcbArc<Igb>>> = platform::Lock::new(Vec::new());

fn alloc_pages(device: &BusDevice, count: usize) -> Result<Vec<DmaBuffer>, i32> {
    let mut pages = Vec::new();
    pages.try_reserve_exact(count).map_err(|_| -12)?;
    for _ in 0..count {
        pages.push(alloc_dma(device, BUFS_PER_PAGE * BUF_LEN).map_err(|_| -12)?);
    }
    Ok(pages)
}

fn claim_vector(token: u64) -> Result<u16, i32> {
    let mut vector = 0;
    // SAFETY: live device token from this probe and a writable local.
    // The NIC's interrupt causes are all masked until `configure`.
    unsafe {
        platform::result(ffi::narf_msix_enable(token))?;
        platform::result(ffi::narf_msix_claim(token, &mut vector))?;
    }
    Ok(vector)
}

fn bring_up(token: u64) -> Result<(), i32> {
    let device = BusDevice::from_token(token)?;
    if device.vendor != VENDOR || !DEVICES.iter().any(|(id, _)| *id == device.device) {
        return Err(-19);
    }
    device.prepare()?;
    // SAFETY: this probe owns the device context and its BAR grant.
    let mmio = unsafe { map_bar(&device, 0) }.map_err(|()| -5)?;
    // Memory decode only: no bus mastering until the MAC is reset.
    let mut command = 0;
    // SAFETY: live device token and writable local output.
    platform::result(unsafe { ffi::narf_pci_command(token, 0, 0x0402, &mut command) })?;
    if command & 0x2 == 0 {
        return Err(-5);
    }
    reset_mac(&mmio)?;
    let mac = read_mac(&mmio);
    if !mac_valid(&mac) {
        narf_module_rt::printkln!("igb(.ko): no valid MAC address in RAL0/RAH0");
        return Err(-5);
    }
    let mut id = [0u8; 16];
    // SAFETY: live device token and a writable record of this size.
    platform::result(unsafe { ffi::narf_pci_identity(token, id.as_mut_ptr(), id.len()) })?;
    let half = |at: usize| u16::from_le_bytes([id[at], id[at + 1]]);
    // A function that has no PME refuses the flag.
    let can_wake = platform::wake::set_wakeup_enable(token, false);
    let board = crate::nvm::wol_board(
        &Bank(&mmio),
        device.device,
        id[15] & 7,
        (half(4), half(6)),
        can_wake,
    );
    let tx_ring = alloc_dma(&device, RING_BYTES).map_err(|()| -12)?;
    let rx_ring = alloc_dma(&device, RX_RING_LEN * DESC_LEN).map_err(|()| -12)?;
    let tx_bufs = alloc_pages(&device, TX_RING_LEN / BUFS_PER_PAGE)?;
    let rx_bufs = alloc_pages(&device, RX_RING_LEN / BUFS_PER_PAGE)?;
    let irq = match claim_vector(token) {
        Ok(vector) => Some(vector),
        Err(error) => {
            narf_module_rt::printkln!("igb(.ko): MSI-X unavailable ({error}); polling");
            None
        }
    };
    let igb = TcbArc::new(Igb {
        device,
        mmio,
        mac,
        irq,
        tx_ring,
        rx_ring,
        tx_bufs,
        rx_bufs,
        tx: platform::Lock::new(TxRing::new()),
        tx_clean: AtomicBool::new(false),
        rx_busy: AtomicBool::new(false),
        rx_head: AtomicUsize::new(0),
        rx_discard: AtomicBool::new(false),
        status: AtomicU32::new(0),
        state: AtomicU8::new(STATE_RUNNING),
        wol_supported: board.supported,
        wol: AtomicU32::new(if board.magic {
            WolFilters::magic_only().to_wufc()
        } else {
            0
        }),
    });
    let published = device
        .enable()
        .and_then(|()| igb.configure())
        .and_then(|()| network::publish(device, mac, igb.clone()));
    if let Err(error) = published {
        igb.fail();
        let _ = quiesce(&igb.mmio);
        return Err(error);
    }
    // `igb_probe` sets the flag also where no filter is armed at first.
    platform::wake::set_wakeup_enable(token, board.supported);
    CONTROLLERS.lock().push(igb);
    let [m0, m1, m2, m3, m4, m5] = mac;
    narf_module_rt::printkln!(
        "igb(.ko): {:04x} up, mac {m0:02x}:{m1:02x}:{m2:02x}:{m3:02x}:{m4:02x}:{m5:02x}, {}",
        device.device,
        if irq.is_some() { "MSI-X" } else { "polled" }
    );
    Ok(())
}

extern "C" fn probe(token: u64, _reserved: u64) -> i32 {
    match bring_up(token) {
        Ok(()) => 0,
        Err(error) => error,
    }
}

pub fn register() -> i32 {
    for (id, name) in DEVICES {
        // SAFETY: static match name and callback; the kernel owns the match.
        let rc = unsafe {
            ffi::narf_register_pci_driver(
                name.as_ptr(),
                name.len(),
                VENDOR,
                id,
                probe as *const () as usize,
            )
        };
        if rc != 0 {
            return rc;
        }
    }
    0
}

/// `exit:` hook. The kernel has stopped this module's callbacks. Release
/// the DMA mappings only for a controller whose PCIe master drained and
/// whose bus mastering is off; anything else stays quarantined.
pub fn exit() {
    let controllers = core::mem::take(&mut *CONTROLLERS.lock());
    for igb in controllers {
        igb.fail();
        if !quiesce(&igb.mmio) {
            continue;
        }
        let mut command = 0;
        // SAFETY: live device token and writable local output.
        let cleared = unsafe { ffi::narf_pci_command(igb.token(), 0x4, 0, &mut command) } == 0
            && command & 0x4 == 0;
        if cleared {
            // SAFETY: the controller acknowledged that no master request
            // is outstanding and can no longer start one.
            let _ = unsafe { ffi::narf_dma_retain_on_teardown(igb.token(), 0) };
        }
    }
}
