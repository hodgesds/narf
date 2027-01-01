// SPDX-License-Identifier: GPL-2.0-or-later
// SPDX-FileCopyrightText: NARF contributors
// Linux driver family: drivers/net/ethernet/intel/i40e/. See LICENSES.md.

//! i40e loadable-module datapath over the device KABI.
//!
//! A single-queue-pair port of the built-in bring-up (`i40e::Hardware::
//! bring_up` / `initialize`) onto the shared module platform. The admin
//! queue, PF reset and the VSI/HMC plumbing live in [`crate::module_hw`];
//! this file owns the LAN queue pair, the interrupt wiring, the datapath and
//! recovery.
//!
//! Linux reference, `drivers/net/ethernet/intel/i40e/`:
//! * probe order: `i40e_main.c` `i40e_probe` (`i40e_clear_hw`,
//!   `i40e_pf_reset`, `i40e_init_adminq`, `i40e_aq_send_driver_version`,
//!   `i40e_clear_pxe_mode`, `i40e_init_lan_hmc` / `i40e_configure_lan_hmc`,
//!   MAC read, `i40e_setup_pf_switch`, `i40e_vsi_open`);
//! * HMC: `i40e_lan_hmc.c` (direct-mode SD, `i40e_set_lan_tx_queue_context`,
//!   `i40e_set_lan_rx_queue_context`);
//! * rings: `i40e_configure_tx_ring`, `i40e_configure_rx_ring`,
//!   `i40e_pre_tx_queue_cfg`, `i40e_control_wait_tx_q` /
//!   `i40e_control_wait_rx_q`;
//! * interrupts: `i40e_configure_msi_and_legacy` and
//!   `i40e_enable_misc_int_causes` (queue pair 0 and the admin/fatal causes
//!   on vector 0), `i40e_irq_dynamic_enable_icr0`;
//! * datapath: `i40e_txrx.c` `i40e_tx_map` (one data descriptor with
//!   `EOP | RS | ICRC`), `i40e_clean_tx_irq` (head write-back),
//!   `i40e_clean_rx_irq` (DD/EOF, RXE drop), the `I40E_MIN_TX_LEN` pad of
//!   `i40e_xmit_frame_ring`;
//! * link: `i40e_handle_link_event` / `i40e_aq_get_link_info` with LSE;
//! * recovery: `i40e_tx_timeout` (queue reset, then PF reset) and the
//!   fatal `ICR0` causes (`i40e_do_reset(PF)` + `i40e_rebuild`);
//! * system sleep: `i40e_io_suspend` (`i40e_enable_mc_magic_wake`,
//!   `i40e_prep_for_reset`, the PFPM words) and `i40e_io_resume`
//!   (`i40e_reset_and_rebuild`), with `i40e_get_wol` / `i40e_set_wol`.
//!
//! Deliberate choices for the module path:
//! * one queue pair (PF queue 0) mapped as TC0 of the main VSI, RSS hashing
//!   off (`PFQF_HENA` = 0), a fixed 1500-byte MTU (RX `rxmax` 1522, 2 KiB
//!   buffers), VLAN tags left in the frame bytes (as the built-in driver);
//! * one MSI-X vector (table entry 0) for both queues and the admin/fatal
//!   causes, polling when MSI-X is unavailable;
//! * the kernel's queued-TX contract: transmit only posts, completions are
//!   reported in FIFO order from the poller or the RX drain;
//! * RX cleaning is serialized between the IRQ-driven poller and the
//!   kernel's RX drain by `rx_busy`; delivery happens after that claim is
//!   released, so a synchronous nested drain can make progress;
//! * frames shorter than `I40E_MIN_TX_LEN` (17) are zero-padded;
//! * a TX timeout (no head progress for 5 s, or an impossible head) resets
//!   the TX queue, escalating to a PF rebuild; a fatal `ICR0` cause or a
//!   stalled admin queue rebuilds the PF; the device is only marked failed
//!   when the rebuild fails.

use crate::module_hw::{
    self, clear_hw, decode_qalloc, dma_barrier, hmc, irq, pf_reset, reg_gllan_txpre_qdis,
    reg_qrx_ena, reg_qrx_tail, reg_qtx_ctl, reg_qtx_ena, reg_qtx_head, reg_qtx_tail, vsi, wait_ms,
    wol, Hardware, I40eError, LinkInfo, QENA_REQ, QENA_STAT, TXPRE_QDIS_CLEAR_QDIS,
    TXPRE_QDIS_QINDX_MASK, TXPRE_QDIS_SET_QDIS,
};
use crate::platform::{
    self, alloc_dma, ffi, map_bar, mmio_len, network, BusDevice, DmaBuffer, MmioRegion,
};
use alloc::{sync::Arc, vec::Vec};
use core::sync::atomic::{
    AtomicBool, AtomicU16, AtomicU32, AtomicU64, AtomicU8, AtomicUsize, Ordering,
};

const VENDOR: u16 = 0x8086;

/// The built-in id table (`i40e::SUPPORTED_DEVICE_IDS`) with the built-in
/// match names (`i40e::name_for`).
const DEVICES: [(u16, &[u8]); 27] = [
    (0x0CF8, b"i40e"),
    (0x0D58, b"i40e-xxv710"),
    (0x0DD2, b"i40e"),
    (0x0DDA, b"i40e-x722"),
    (0x101F, b"i40e"),
    (0x104E, b"i40e"),
    (0x104F, b"i40e"),
    (0x1572, b"i40e-x710-sfp"),
    (0x1574, b"i40e-qemu"),
    (0x1580, b"i40e-xl710-kx"),
    (0x1581, b"i40e-xl710-kx"),
    (0x1583, b"i40e-xl710-qsfp"),
    (0x1584, b"i40e-xl710-qsfp"),
    (0x1585, b"i40e-xl710-qsfp"),
    (0x1586, b"i40e-x710-baset"),
    (0x1587, b"i40e-xl710-kr2"),
    (0x1588, b"i40e-xl710-kr2"),
    (0x1589, b"i40e-x710-baset"),
    (0x158A, b"i40e-xxv710"),
    (0x158B, b"i40e-xxv710"),
    (0x15FF, b"i40e-x710-baset"),
    (0x37CE, b"i40e-x722"),
    (0x37CF, b"i40e-x722"),
    (0x37D0, b"i40e-x722"),
    (0x37D1, b"i40e-x722"),
    (0x37D2, b"i40e-x722"),
    (0x37D3, b"i40e-x722"),
];

/// Highest register this driver touches is `PFQF_HENA(1)`; the built-in
/// driver checks the same bound (`rss::CSR_END`).
const CSR_END: u64 = 0x0024_5984;
/// `I40E_PFQF_HENA(0)` / `(1)`: RSS hash enables, 128 bytes apart.
const REG_PFQF_HENA0: u64 = 0x0024_5900;
const REG_PFQF_HENA1: u64 = 0x0024_5980;
/// `I40E_PFINT_STAT_CTL0`.
const REG_PFINT_STAT_CTL0: u64 = 0x0003_8400;

/// `PFINT_ICR0` / `_ENA` causes (Linux `i40e_register.h`): the admin queue,
/// and the fatal causes the built-in driver recovers from by reset
/// (`ECC_ERR`, `MAL_DETECT`, `GRST`, `PCI_EXCEPTION`, `HMC_ERR`).
const ICR0_ADMINQ: u32 = 1 << 30;
const ICR0_FATAL: u32 = (1 << 16) | (1 << 19) | (1 << 20) | (1 << 21) | (1 << 26);
/// `PFINT_DYN_CTL0`: `ITR_INDX` = none, `INTENA` clear (mask) or set with
/// `CLEARPBA` (Linux `i40e_irq_dynamic_disable_icr0` / `_enable_icr0`).
const DYN_CTL0_MASK: u32 = (irq::ITR_IDX_NONE as u32) << 3;
const DYN_CTL0_ARM: u32 = 1 | (1 << 1) | DYN_CTL0_MASK;

/// `QTX_CTL.PFVF_Q` = PF queue, and the PF index field at bits 5:2.
const QTX_CTL_PF_QUEUE: u32 = 0x2;
const QTX_CTL_PF_INDX_SHIFT: u32 = 2;
const QTX_CTL_PF_INDX_MASK: u32 = 0xF;

// Descriptors (Linux `i40e_type.h`).
const TXD_DTYPE_DATA: u64 = 0;
const TXD_CMD_SHIFT: u32 = 4;
const TXD_CMD_EOP: u64 = 1;
const TXD_CMD_RS: u64 = 1 << 1;
const TXD_CMD_ICRC: u64 = 1 << 2;
const TXD_BUF_SZ_SHIFT: u32 = 34;
const RXD_STATUS_DD: u64 = 1;
const RXD_STATUS_EOF: u64 = 1 << 1;
const RXD_ERROR_SHIFT: u32 = 19;
/// `RXE`, `RECIPE` and `HBO`, the errors the built-in driver drops on.
const RXD_ERROR_DROP: u64 = 0x07;
const RXD_LENGTH_SHIFT: u32 = 38;
const RXD_LENGTH_MASK: u64 = 0x3FFF;

/// PF-relative queue pair driven by this module.
const QUEUE: u16 = 0;
/// Ring lengths: a multiple of 32, as the queue contexts require.
const TX_RING_LEN: usize = 256;
const RX_RING_LEN: usize = 256;
const DESC_LEN: usize = 16;
/// TX head write-back word, right after the TX ring (Linux places it at
/// the end of the descriptor memory).
const TX_HEAD_WB: usize = TX_RING_LEN * DESC_LEN;
const BUF_LEN: usize = 2048;
const BUFS_PER_PAGE: usize = 4096 / BUF_LEN;
/// Largest frame the RX context accepts: the built-in `RX_MAX_FRAME`
/// for the fixed 1500-byte MTU.
const RX_MAX_FRAME: u64 = 1522;
/// `I40E_MIN_TX_LEN`: shorter frames hang the TX unit.
const MIN_TX_LEN: usize = 17;
/// Context base/buffer units (`I40E_RXQ_CTX_DBUFF_SHIFT`, 128-byte base).
const CTX_UNIT: u64 = 128;
const RX_BUDGET: usize = 64;
/// `I40E_AQ_WORK_LIMIT`-style bound on events drained per poll.
const ARQ_BUDGET: usize = 32;
/// The netdev watchdog interval Linux uses for `i40e_tx_timeout`.
const TX_TIMEOUT_NS: u64 = 5_000_000_000;
/// Periodic link refresh, besides link-status events.
const LINK_REFRESH_NS: u64 = 1_000_000_000;
/// QENA handshake budget, as the built-in `QUEUE_ENA_TIMEOUT_MS`.
const QUEUE_TIMEOUT_MS: u64 = 60;
/// MAC filter flags: exact match, any VLAN.
const MACVLAN_FLAGS: u16 = vsi::MACVLAN_ADD_PERFECT_MATCH | vsi::MACVLAN_ADD_IGNORE_VLAN;
/// `LIBIE_AQ_RC_EEXIST`.
const AQ_RC_EEXIST: u16 = 13;

const STATE_RUNNING: u8 = 0;
const STATE_FAILED: u8 = 1;
const STATE_SUSPENDED: u8 = 2;
/// Link word: bit 31 = up, low bits = Mb/s.
const LINK_UP: u32 = 1 << 31;

fn mac_valid(mac: &[u8; 6]) -> bool {
    *mac != [0; 6] && *mac != [0xFF; 6] && mac[0] & 1 == 0
}

fn mac_to_u64(mac: [u8; 6]) -> u64 {
    let [a, b, c, d, e, f] = mac;
    u64::from_le_bytes([a, b, c, d, e, f, 0, 0])
}

fn u64_to_mac(value: u64) -> [u8; 6] {
    let [a, b, c, d, e, f, _, _] = value.to_le_bytes();
    [a, b, c, d, e, f]
}

/// Pack a queue context from `(field, value)` pairs of a shared table.
fn pack<const N: usize>(table: &'static [hmc::CtxField], fields: &[(&str, u64)]) -> [u8; N] {
    let mut ctx = [0u8; N];
    for &(name, value) in fields {
        if let Some(field) = hmc::ctx_field(table, name) {
            hmc::write_ctx_field(&mut ctx, field, value);
        }
    }
    ctx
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
    /// Frame length as the kernel handed it (before any pad).
    len: [u16; TX_RING_LEN],
    /// Clock of the last completion, or of the post that made the ring
    /// non-empty: the start of the current wait for progress.
    progress_ns: u64,
}

impl TxRing {
    fn new() -> Self {
        Self {
            next_to_use: 0,
            next_to_clean: 0,
            len: [0; TX_RING_LEN],
            progress_ns: narf_module_rt::time::now_ns(),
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

struct I40e {
    device: BusDevice,
    mmio: Arc<MmioRegion>,
    revision: u8,
    pf_id: u8,
    /// Absolute index of PF queue 0 (`PFLAN_QALLOC.FIRSTQ`).
    base_queue: u16,
    irq: Option<u16>,
    /// Admin queue and VSI state: probe, the poller's control work and
    /// recovery, and exit, one at a time.
    hw: platform::Lock<Hardware>,
    /// Direct-mode HMC backing page (LAN TX and RX contexts).
    hmc: DmaBuffer,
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
    /// `qs_handle[0]` of the main VSI: the TX context's `rdylist`.
    rdylist: AtomicU16,
    /// Port MAC (0 until the first read).
    mac: AtomicU64,
    link: AtomicU32,
    next_link_check_ns: AtomicU64,
    /// A fatal cause or a stalled admin queue awaits a PF rebuild.
    reset_pending: AtomicBool,
    state: AtomicU8,
    /// Number of the PF's port, a bit of the NVM's word on Wake-on-LAN.
    port: u8,
    wol: platform::Lock<wol::WolState>,
}

impl I40e {
    fn token(&self) -> u64 {
        self.device.token
    }

    fn rd(&self, reg: u64) -> u32 {
        // SAFETY: every caller passes a 32-bit i40e register below
        // `CSR_END`, which probe checked against the BAR length.
        unsafe { self.mmio.read32(reg) }
    }

    fn wr(&self, reg: u64, value: u32) {
        // SAFETY: as in `rd`.
        unsafe { self.mmio.write32(reg, value) }
    }

    fn running(&self) -> bool {
        self.state.load(Ordering::Acquire) == STATE_RUNNING && !self.mmio.failed()
    }

    fn fail(&self) {
        self.halt(STATE_FAILED);
    }

    /// Leave the running state and mask every interrupt.
    fn halt(&self, state: u8) {
        self.state.store(state, Ordering::Release);
        self.wr(irq::REG_PFINT_ICR0_ENA, 0);
        self.wr(irq::REG_PFINT_DYN_CTL0, DYN_CTL0_MASK);
    }

    fn mac(&self) -> [u8; 6] {
        u64_to_mac(self.mac.load(Ordering::Acquire))
    }

    fn store_link(&self, link: LinkInfo) {
        let word = if link.up {
            LINK_UP | (link.speed_mbps & !LINK_UP)
        } else {
            0
        };
        self.link.store(word, Ordering::Release);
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
        // SAFETY: `slot` is below the ring length, so both qwords lie in
        // the live, page-aligned coherent descriptor ring this PF owns.
        unsafe {
            core::ptr::write_volatile(Self::desc(ring, slot, 0), lower.to_le());
            core::ptr::write_volatile(Self::desc(ring, slot, 1), upper.to_le());
        }
    }

    fn read_upper(ring: &DmaBuffer, slot: usize) -> u64 {
        // SAFETY: as in `write_desc`; one aligned load, so DD comes with
        // the length the device wrote with it (Linux `i40e_clean_rx_irq`).
        u64::from_le(unsafe { core::ptr::read_volatile(Self::desc(ring, slot, 1)) })
    }

    fn tx_head(&self) -> usize {
        // SAFETY: the head write-back word is 4-byte aligned inside the
        // live TX ring allocation, past the descriptors.
        let head =
            unsafe { core::ptr::read_volatile(self.tx_ring.cpu_ptr_at::<u32>(TX_HEAD_WB as u64)) };
        u32::from_le(head) as usize
    }

    fn arm_rx(&self, slot: usize) {
        Self::write_desc(&self.rx_ring, slot, Self::buf_addr(&self.rx_bufs, slot), 0);
    }

    fn rx_ready(&self) -> bool {
        let slot = self.rx_head.load(Ordering::Acquire);
        Self::read_upper(&self.rx_ring, slot) & RXD_STATUS_DD != 0
    }

    fn tx_pending_done(&self) -> bool {
        let tx = self.tx.lock();
        tx.in_flight() != 0 && self.tx_head() != tx.next_to_clean
    }

    // ── LAN HMC (Linux i40e_init_lan_hmc / i40e_configure_lan_hmc) ────

    /// Size the LAN object classes for one TX and one RX queue, check the
    /// object sizes the packing tables were written for, publish the
    /// backing page as direct segment descriptor 0 and place both classes.
    fn configure_hmc(&self) -> Result<(), I40eError> {
        let lanqmax = self.rd(hmc::REG_GLHMC_LANQMAX);
        if lanqmax == u32::MAX || lanqmax == 0 {
            return Err(I40eError::HmcUnavailable);
        }
        let tx_size = 1u64 << (self.rd(hmc::REG_GLHMC_LANTXOBJSZ) & 0x3F);
        let rx_size = 1u64 << (self.rd(hmc::REG_GLHMC_LANRXOBJSZ) & 0x3F);
        if tx_size != hmc::OBJ_SIZE_TXQ || rx_size != hmc::OBJ_SIZE_RXQ {
            return Err(I40eError::HmcUnexpectedObjectSize);
        }
        // SAFETY: the backing page is a live 4 KiB coherent allocation that
        // the device does not use until the SD below is published.
        unsafe { core::ptr::write_bytes(self.hmc.cpu_mut_ptr_at::<u8>(0), 0, 4096) };
        dma_barrier();
        let bus = self.hmc.dma_addr().raw();
        if bus % hmc::PD_BP_BUF_ALIGNMENT != 0 {
            return Err(I40eError::NoMemory);
        }
        // `I40E_SET_PF_SD_ENTRY` for SD 0, direct mode.
        self.wr(hmc::REG_PFHMC_SDDATAHIGH, (bus >> 32) as u32);
        self.wr(
            hmc::REG_PFHMC_SDDATALOW,
            (bus as u32)
                | (hmc::MAX_BP_COUNT << hmc::SDDATALOW_PMSDBPCOUNT_SHIFT)
                | (1 << hmc::SDDATALOW_PMSDTYPE_SHIFT)
                | hmc::SDDATALOW_PMSDVALID,
        );
        self.wr(hmc::REG_PFHMC_SDCMD, hmc::SDCMD_PMSDWR);
        let f = self.pf_id;
        self.wr(hmc::reg_glhmc_lantxbase(f), hmc::fpm_base_to_reg(0));
        self.wr(hmc::reg_glhmc_lantxcnt(f), 1);
        self.wr(
            hmc::reg_glhmc_lanrxbase(f),
            hmc::fpm_base_to_reg(Self::rx_ctx_offset()),
        );
        self.wr(hmc::reg_glhmc_lanrxcnt(f), 1);
        self.wr(hmc::reg_glhmc_fcoeddpbase(f), 0);
        self.wr(hmc::reg_glhmc_fcoeddpcnt(f), 0);
        self.wr(hmc::reg_glhmc_fcoefbase(f), 0);
        self.wr(hmc::reg_glhmc_fcoefcnt(f), 0);
        Ok(())
    }

    /// FPM offset of the RX context class: after one TX object, aligned.
    const fn rx_ctx_offset() -> u64 {
        hmc::align_l2obj_base(hmc::OBJ_SIZE_TXQ)
    }

    fn write_hmc(&self, offset: u64, ctx: &[u8]) {
        debug_assert!(offset as usize + ctx.len() <= 4096);
        // SAFETY: `offset + ctx.len()` stays inside the 4 KiB backing page
        // (TX context at 0, RX context at 512, `l2fpm_size` 1 KiB).
        unsafe {
            core::ptr::copy_nonoverlapping(
                ctx.as_ptr(),
                self.hmc.cpu_mut_ptr_at::<u8>(offset),
                ctx.len(),
            );
        }
        dma_barrier();
    }

    /// `i40e_configure_tx_ring`: an empty ring, its context (with
    /// head write-back after the ring and `rdylist` = the VSI's TC0 queue
    /// set) and the PF association. The queue must be disabled.
    fn configure_tx(&self, tx: &mut TxRing, rdylist: u16) {
        for slot in 0..TX_RING_LEN {
            Self::write_desc(&self.tx_ring, slot, 0, 0);
        }
        // SAFETY: the head word lies inside the live TX ring allocation.
        unsafe {
            core::ptr::write_volatile(self.tx_ring.cpu_mut_ptr_at::<u32>(TX_HEAD_WB as u64), 0)
        };
        let ring = self.tx_ring.dma_addr().raw();
        let ctx: [u8; hmc::OBJ_SIZE_TXQ as usize] = pack(
            hmc::TXQ_CTX_FIELDS,
            &[
                ("new_context", 1),
                ("base", ring / CTX_UNIT),
                ("qlen", TX_RING_LEN as u64),
                ("head_wb_ena", 1),
                ("head_wb_addr", ring + TX_HEAD_WB as u64),
                ("rdylist", u64::from(rdylist)),
                ("rdylist_act", 0),
            ],
        );
        self.write_hmc(0, &ctx);
        self.wr(
            reg_qtx_ctl(QUEUE),
            QTX_CTL_PF_QUEUE
                | ((u32::from(self.pf_id) & QTX_CTL_PF_INDX_MASK) << QTX_CTL_PF_INDX_SHIFT),
        );
        self.wr(reg_qtx_tail(QUEUE), 0);
        *tx = TxRing::new();
    }

    /// `i40e_configure_rx_ring`: every slot armed with its buffer and the
    /// RX context (2 KiB data buffers, CRC strip, `rxmax`, no header split,
    /// 16-byte descriptors). The queue must be disabled.
    fn configure_rx(&self) {
        for slot in 0..RX_RING_LEN {
            self.arm_rx(slot);
        }
        let ring = self.rx_ring.dma_addr().raw();
        let ctx: [u8; hmc::OBJ_SIZE_RXQ as usize] = pack(
            hmc::RXQ_CTX_FIELDS,
            &[
                ("base", ring / CTX_UNIT),
                ("qlen", RX_RING_LEN as u64),
                ("dbuff", BUF_LEN as u64 / CTX_UNIT),
                ("crcstrip", 1),
                ("l2tsel", 1),
                ("rxmax", RX_MAX_FRAME),
                ("lrxqthresh", 1),
                ("prefena", 1),
            ],
        );
        self.write_hmc(Self::rx_ctx_offset(), &ctx);
        self.wr(reg_qrx_tail(QUEUE), 0);
        self.rx_head.store(0, Ordering::Release);
        self.rx_discard.store(false, Ordering::Release);
    }

    /// `i40e_configure_msi_and_legacy` + `i40e_enable_misc_int_causes`:
    /// queue pair 0 chained on vector 0 (RX then TX), the admin and fatal
    /// causes enabled, the vector itself left masked for the poller's rearm.
    fn configure_irq(&self) {
        self.wr(irq::REG_PFINT_DYN_CTL0, DYN_CTL0_MASK);
        self.wr(irq::REG_PFINT_ICR0_ENA, 0);
        let _ = self.rd(irq::REG_PFINT_ICR0);
        self.wr(
            irq::reg_pfint_itr0(irq::ITR_IDX_RX),
            irq::itr_reg_value(irq::ITR_20K),
        );
        self.wr(
            irq::reg_pfint_itr0(irq::ITR_IDX_TX),
            irq::itr_reg_value(irq::ITR_20K),
        );
        self.wr(REG_PFINT_STAT_CTL0, 0);
        self.wr(
            irq::REG_PFINT_LNKLST0,
            irq::lnklst_value(u32::from(QUEUE), irq::QueueType::Rx),
        );
        self.wr(
            irq::reg_qint_rqctl(QUEUE),
            irq::qint_ctl_value(0, irq::ITR_IDX_RX, u32::from(QUEUE), irq::QueueType::Tx),
        );
        self.wr(
            irq::reg_qint_tqctl(QUEUE),
            irq::qint_ctl_value(
                0,
                irq::ITR_IDX_TX,
                irq::QUEUE_END_OF_LIST,
                irq::QueueType::Rx,
            ),
        );
        self.wr(irq::REG_PFINT_ICR0_ENA, ICR0_ADMINQ | ICR0_FATAL);
    }

    /// `i40e_pre_tx_queue_cfg`: announce a TX enable or disable to the TX
    /// unit, by absolute queue number.
    fn pre_tx_queue_cfg(&self, enable: bool) {
        let abs = u32::from(self.base_queue) + u32::from(QUEUE);
        let reg = reg_gllan_txpre_qdis(abs / 128);
        let mut val = self.rd(reg) & !TXPRE_QDIS_QINDX_MASK;
        val |= abs % 128;
        val |= if enable {
            TXPRE_QDIS_CLEAR_QDIS
        } else {
            TXPRE_QDIS_SET_QDIS
        };
        self.wr(reg, val);
    }

    /// Request `enable` on a `QTX_ENA` / `QRX_ENA` register and wait for
    /// `QENA_STAT` to follow, after any change already in flight settled
    /// (Linux `i40e_control_tx_q` / `i40e_control_rx_q` + the wait).
    fn set_queue(&self, reg: u64, enable: bool) -> bool {
        let _ = wait_ms(&self.mmio, QUEUE_TIMEOUT_MS, || {
            let v = self.rd(reg);
            (v & QENA_REQ != 0) == (v & QENA_STAT != 0)
        });
        let v = self.rd(reg);
        self.wr(reg, if enable { v | QENA_REQ } else { v & !QENA_REQ });
        wait_ms(&self.mmio, QUEUE_TIMEOUT_MS, || {
            (self.rd(reg) & QENA_STAT != 0) == enable
        })
    }

    fn enable_queues(&self) -> Result<(), I40eError> {
        dma_barrier();
        self.pre_tx_queue_cfg(true);
        self.wr(reg_qtx_head(QUEUE), 0);
        if !self.set_queue(reg_qtx_ena(QUEUE), true) {
            return Err(I40eError::TxQueueEnableTimeout);
        }
        if !self.set_queue(reg_qrx_ena(QUEUE), true) {
            return Err(I40eError::RxQueueEnableTimeout);
        }
        // Hand the device the RX ring less the slot that keeps a full ring
        // distinguishable from an empty one.
        self.wr(reg_qrx_tail(QUEUE), (RX_RING_LEN - 1) as u32);
        Ok(())
    }

    /// Disable RX, then TX (with the pre-disable notice); `true` once both
    /// report stopped.
    fn disable_queues(&self) -> bool {
        let rx = self.set_queue(reg_qrx_ena(QUEUE), false);
        self.pre_tx_queue_cfg(false);
        module_hw::delay_us(10);
        let tx = self.set_queue(reg_qtx_ena(QUEUE), false);
        rx && tx
    }

    /// `i40e_clear_hw` + `i40e_pf_reset`: stop every PF queue and
    /// interrupt, then reset the PF (waiting out a global reset).
    fn reset(&self) -> Result<(), I40eError> {
        clear_hw(&self.mmio);
        pf_reset(&self.mmio, self.revision)
    }

    /// Everything after a PF reset, in Linux probe order (the built-in
    /// `initialize`): admin queue, driver version, PXE release, LAN HMC,
    /// MAC, main VSI, queue contexts, interrupt wiring, queue enables, MAC
    /// filters, link restart and the first link read.
    fn initialize(&self, hw: &mut Hardware) -> Result<module_hw::FirmwareVersion, I40eError> {
        let fw = hw.init_aq()?;
        // Firmware tolerates this failing on some NVM revisions.
        let _ = hw.aq_send_driver_version();
        hw.aq_clear_pxe_mode()?;
        self.configure_hmc()?;
        let mac = hw.aq_read_mac_address()?;
        if !mac_valid(&mac) {
            return Err(I40eError::BadMacAddress);
        }
        let known = self.mac.load(Ordering::Acquire);
        if known != 0 && known != mac_to_u64(mac) {
            return Err(I40eError::BadMacAddress);
        }
        self.mac.store(mac_to_u64(mac), Ordering::Release);
        hw.mac = mac;
        let rdylist = hw.configure_main_vsi()?;
        self.rdylist.store(rdylist, Ordering::Release);
        // No RSS: every flow stays on queue 0 (TC0 maps one queue).
        self.wr(REG_PFQF_HENA0, 0);
        self.wr(REG_PFQF_HENA1, 0);
        self.configure_tx(&mut self.tx.lock(), rdylist);
        self.configure_rx();
        self.configure_irq();
        self.enable_queues()?;
        // Without these the VSI drops everything: our own address, plus
        // broadcast for ARP. A filter that survived the reset is fine.
        for address in [mac, vsi::BROADCAST_MAC] {
            match hw.aq_add_macvlan(hw.vsi_seid, address, MACVLAN_FLAGS) {
                Ok(()) | Err(I40eError::AdminQueue(AQ_RC_EEXIST)) => {}
                Err(error) => return Err(error),
            }
        }
        // An empty cage accepts this and keeps the link down.
        let _ = hw.aq_set_link_restart_an(true);
        self.store_link(hw.aq_get_link_status()?);
        self.next_link_check_ns.store(
            narf_module_rt::time::now_ns() + LINK_REFRESH_NS,
            Ordering::Release,
        );
        if self.mmio.failed() {
            return Err(I40eError::Mmio);
        }
        Ok(fw)
    }

    /// Admin-queue work for one poll: drain firmware events and refresh
    /// the link on a link-status event (re-arming LSE) or once a second.
    fn service_aq(&self, adminq: bool) {
        let hw = self.hw.lock();
        let mut link_event = false;
        if adminq || hw.arq_pending() {
            for _ in 0..ARQ_BUDGET {
                let Some(event) = hw.clean_arq() else {
                    break;
                };
                link_event |= event.opcode == module_hw::AqOpcode::GetLinkStatus as u16;
            }
        }
        let now = narf_module_rt::time::now_ns();
        if !link_event && now < self.next_link_check_ns.load(Ordering::Acquire) {
            return;
        }
        self.next_link_check_ns
            .store(now + LINK_REFRESH_NS, Ordering::Release);
        match hw.aq_get_link_status() {
            Ok(link) => self.store_link(link),
            Err(I40eError::AdminQueueTimeout) => {
                narf_module_rt::printkln!("i40e(.ko): admin queue stalled; rebuilding the PF");
                self.reset_pending.store(true, Ordering::Release);
            }
            Err(_) => {}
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
        let qw1 = Self::read_upper(&self.rx_ring, slot);
        if qw1 & RXD_STATUS_DD == 0 {
            return Rx::Empty;
        }
        // Order the payload reads after the DD observation (dma_rmb).
        dma_barrier();
        let len = ((qw1 >> RXD_LENGTH_SHIFT) & RXD_LENGTH_MASK) as usize;
        let eof = qw1 & RXD_STATUS_EOF != 0;
        let errors = (qw1 >> RXD_ERROR_SHIFT) & 0xFF;
        // A frame spanning descriptors cannot happen with `rxmax` below
        // the buffer size; if one does, drop it whole (through its EOF).
        let discarding = self.rx_discard.swap(!eof, Ordering::AcqRel);
        let good =
            eof && !discarding && errors & RXD_ERROR_DROP == 0 && (14..=BUF_LEN).contains(&len);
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
        // The write-back replaced the buffer address: re-arm from the
        // driver's own table, then return the slot.
        self.arm_rx(slot);
        self.rx_head
            .store((slot + 1) % RX_RING_LEN, Ordering::Release);
        dma_barrier();
        self.wr(reg_qrx_tail(QUEUE), slot as u32);
        if good {
            Rx::Frame(len)
        } else {
            Rx::Dropped
        }
    }

    /// Reclaim descriptors the head write-back reports done and report
    /// them to the kernel in FIFO order, outside the ring lock. Caller
    /// holds `tx_clean`. `Ok(true)` reports a hang or an impossible head.
    fn reclaim_tx(&self) -> Result<bool, i32> {
        let (packets, bytes, hung) = {
            let mut tx = self.tx.lock();
            let head = self.tx_head();
            dma_barrier();
            let done = (head + TX_RING_LEN - tx.next_to_clean) % TX_RING_LEN;
            if head >= TX_RING_LEN || done > tx.in_flight() {
                (0, 0, true)
            } else {
                let mut bytes = 0u64;
                for _ in 0..done {
                    bytes += u64::from(tx.len[tx.next_to_clean]);
                    tx.next_to_clean = (tx.next_to_clean + 1) % TX_RING_LEN;
                }
                let now = narf_module_rt::time::now_ns();
                if done != 0 {
                    tx.progress_ns = now;
                }
                let hung =
                    tx.in_flight() != 0 && now.saturating_sub(tx.progress_ns) > TX_TIMEOUT_NS;
                (done as u32, bytes, hung)
            }
        };
        if packets != 0 {
            network::tx_complete(self.token(), packets, bytes)?;
        }
        Ok(hung)
    }

    /// PF rebuild (`i40e_do_reset(PF)` + `i40e_rebuild`): reset, then the
    /// whole bring-up again over the same DMA. Caller holds `tx_clean` and
    /// the kernel has quiesced admissions; RX is taken too.
    fn reinit(&self) -> bool {
        let deadline = crate::platform::time::Deadline::after_ms(100);
        let rx = loop {
            if let Some(rx) = claim(&self.rx_busy) {
                break rx;
            }
            if deadline.expired() {
                return false;
            }
            core::hint::spin_loop();
        };
        let mut hw = self.hw.lock();
        let result = self.reset().and_then(|()| self.initialize(&mut hw));
        drop(hw);
        drop(rx);
        match result {
            Ok(_) => true,
            Err(error) => {
                narf_module_rt::printkln!("i40e(.ko): PF rebuild failed ({error:?})");
                false
            }
        }
    }

    /// TX-only recovery (the first level of Linux `i40e_tx_timeout`):
    /// stop the TX queue, rewrite its context over an empty ring and start
    /// it again. Caller holds `tx_clean` and the kernel has quiesced
    /// admissions.
    fn recover_tx_ring(&self) -> bool {
        let mut tx = self.tx.lock();
        self.pre_tx_queue_cfg(false);
        module_hw::delay_us(10);
        if !self.set_queue(reg_qtx_ena(QUEUE), false) {
            return false;
        }
        self.configure_tx(&mut tx, self.rdylist.load(Ordering::Acquire));
        dma_barrier();
        self.pre_tx_queue_cfg(true);
        self.wr(reg_qtx_head(QUEUE), 0);
        self.set_queue(reg_qtx_ena(QUEUE), true)
    }

    /// Quiesce TX admissions, recover and reopen TX: a TX timeout first
    /// tries the TX ring alone, anything else (and a failed ring reset)
    /// rebuilds the PF. The device is marked failed only if the rebuild
    /// fails too. Caller holds `tx_clean`.
    fn recover(&self, tx_timeout: bool) -> bool {
        if tx_timeout {
            narf_module_rt::printkln!("i40e(.ko): TX timeout; resetting the TX queue");
        } else {
            narf_module_rt::printkln!(
                "i40e(.ko): fatal cause or stalled admin queue; resetting the PF"
            );
        }
        if network::tx_quiesce(self.token()).is_err() {
            self.fail();
            return false;
        }
        let recovered = (tx_timeout && self.recover_tx_ring()) || {
            if tx_timeout {
                narf_module_rt::printkln!("i40e(.ko): TX queue reset failed; resetting the PF");
            }
            self.reinit()
        };
        if network::tx_reset(self.token(), recovered).is_err() || !recovered {
            narf_module_rt::printkln!("i40e(.ko): recovery failed; interface down, DMA retained");
            self.fail();
            return false;
        }
        true
    }

    /// Mask and stop everything this PF does (exit and failed probe), then
    /// reset it. `true` only when the reset completed.
    fn shutdown(&self, hw: &Hardware) -> bool {
        let stopped = self.tear_down(hw, STATE_FAILED);
        let reset = self.reset().is_ok();
        stopped && reset && !self.mmio.failed()
    }

    /// `i40e_prep_for_reset`: interrupts, queues, the admin queue and the HMC
    /// segment. `true` once the queues report stopped.
    fn tear_down(&self, hw: &Hardware, state: u8) -> bool {
        self.halt(state);
        let stopped = self.disable_queues();
        hw.shutdown_aq();
        // `i40e_shutdown_lan_hmc`: invalidate SD 0.
        self.wr(hmc::REG_PFHMC_SDDATAHIGH, 0);
        self.wr(hmc::REG_PFHMC_SDDATALOW, 0);
        self.wr(hmc::REG_PFHMC_SDCMD, hmc::SDCMD_PMSDWR);
        stopped
    }
}

impl network::Nic for I40e {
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
        let wire_len = frame.len().max(MIN_TX_LEN);
        // SAFETY: `slot` is free (between clean and use), so neither the
        // device nor another sender touches its `BUF_LEN`-byte buffer, and
        // `wire_len <= BUF_LEN`.
        unsafe {
            let buf = Self::buf_ptr(&self.tx_bufs, slot);
            core::ptr::copy_nonoverlapping(frame.as_ptr(), buf, frame.len());
            // `I40E_MIN_TX_LEN` pad (Linux `skb_put_padto`).
            core::ptr::write_bytes(buf.add(frame.len()), 0, wire_len - frame.len());
        }
        let cmd = TXD_CMD_EOP | TXD_CMD_RS | TXD_CMD_ICRC;
        let qw1 = TXD_DTYPE_DATA | (cmd << TXD_CMD_SHIFT) | ((wire_len as u64) << TXD_BUF_SZ_SHIFT);
        Self::write_desc(
            &self.tx_ring,
            slot,
            Self::buf_addr(&self.tx_bufs, slot),
            qw1,
        );
        if tx.in_flight() == 0 {
            tx.progress_ns = narf_module_rt::time::now_ns();
        }
        tx.len[slot] = frame.len() as u16;
        tx.next_to_use = (slot + 1) % TX_RING_LEN;
        // Descriptor and payload before the doorbell (wmb).
        dma_barrier();
        self.wr(reg_qtx_tail(QUEUE), tx.next_to_use as u32);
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
        // Read-to-clear: every cause latched since the last poll.
        let icr0 = self.rd(irq::REG_PFINT_ICR0);
        if icr0 & ICR0_FATAL != 0 {
            self.reset_pending.store(true, Ordering::Release);
        }
        if !self.reset_pending.load(Ordering::Acquire) {
            self.service_aq(icr0 & ICR0_ADMINQ != 0);
        }
        if let Some(_clean) = claim(&self.tx_clean) {
            if self.reset_pending.swap(false, Ordering::AcqRel) {
                return self.recover(false) && self.running();
            }
            match self.reclaim_tx() {
                Ok(false) => {}
                Ok(true) => return self.recover(true) && self.running(),
                Err(error) => {
                    narf_module_rt::printkln!("i40e(.ko): TX completion rejected ({error})");
                    let _ = network::tx_quiesce(self.token());
                    let _ = network::tx_reset(self.token(), false);
                    self.fail();
                    return false;
                }
            }
        } else if self.reset_pending.load(Ordering::Acquire) {
            // The RX drain owns `tx_clean` for a moment; retry soon.
            return true;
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
        // recovery owns `tx_clean` and does it instead. A hang is left to
        // the poller, which owns recovery.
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
            self.wr(irq::REG_PFINT_DYN_CTL0, DYN_CTL0_MASK);
        }
    }

    fn rearm_irq(&self) -> bool {
        if self.irq.is_none() || !self.running() {
            return false;
        }
        self.wr(irq::REG_PFINT_DYN_CTL0, DYN_CTL0_ARM);
        // Work that landed while masked: poll again rather than wait.
        self.rx_ready() || self.tx_pending_done() || self.hw.lock().arq_pending()
    }

    fn link_up(&self) -> bool {
        self.running() && self.link.load(Ordering::Acquire) & LINK_UP != 0
    }

    fn link_details(&self) -> (u32, u32) {
        if !self.link_up() {
            return (0, 0);
        }
        // The 700 series links full duplex only.
        (self.link.load(Ordering::Acquire) & !LINK_UP, 2)
    }

    fn failed(&self) -> bool {
        self.state.load(Ordering::Acquire) == STATE_FAILED || self.mmio.failed()
    }

    fn sleeps(&self) -> bool {
        true
    }

    /// `i40e_io_suspend`.
    fn suspend(&self) {
        let hw = self.hw.lock();
        let wol = *self.wol.lock();
        if wol.enabled && wol.board.mc_magic_wake {
            hw.enable_mc_magic_wake();
        }
        if !self.tear_down(&hw, STATE_SUSPENDED) {
            narf_module_rt::printkln!("i40e(.ko): a queue did not stop for the sleep");
        }
        hw.set_wol_pfpm(wol.enabled);
    }

    /// `i40e_io_resume`: the PF reset and rebuild, with empty rings.
    fn resume(&self) -> Result<(), i32> {
        if !self.reinit() {
            narf_module_rt::printkln!("i40e(.ko): no restart after a sleep; interface down");
            self.fail();
            return Err(-5);
        }
        self.hw.lock().set_wol_pfpm(false);
        self.reset_pending.store(false, Ordering::Release);
        self.state.store(STATE_RUNNING, Ordering::Release);
        if self.irq.is_some() {
            self.wr(irq::REG_PFINT_DYN_CTL0, DYN_CTL0_ARM);
        }
        Ok(())
    }

    fn wake_on_lan(&self) -> Option<&dyn platform::wake::WakeOnLan> {
        Some(self)
    }
}

impl platform::wake::WakeOnLan for I40e {
    /// `i40e_get_wol`.
    fn wol(&self) -> (u32, u32) {
        let state = self.wol.lock();
        (
            wol::wol_supported_opts(&state.board, self.port),
            wol::wol_opts(&state.board, self.port, state.enabled),
        )
    }

    /// `i40e_set_wol`.
    fn set_wol(&self, wolopts: u32) -> Result<bool, i32> {
        let mut state = self.wol.lock();
        state.enabled = wol::set_wol(&state.board, self.port, wolopts).map_err(|_| -95)?;
        Ok(state.enabled)
    }
}

/// Probed PFs, for the exit quiesce.
static CONTROLLERS: platform::Lock<Vec<Arc<I40e>>> = platform::Lock::new(Vec::new());

fn alloc_pages(device: &BusDevice, count: usize) -> Result<Vec<DmaBuffer>, i32> {
    let mut pages = Vec::new();
    pages.try_reserve_exact(count).map_err(|_| -12)?;
    for _ in 0..count {
        pages.push(alloc_dma(device, BUFS_PER_PAGE * BUF_LEN).map_err(|()| -12)?);
    }
    Ok(pages)
}

fn claim_vector(token: u64) -> Result<u16, i32> {
    let mut vector = 0;
    // SAFETY: live device token from this probe and a writable local. The
    // vector is masked at the NIC (`DYN_CTL0`) until the poller rearms it.
    unsafe {
        platform::result(ffi::narf_msix_enable(token))?;
        platform::result(ffi::narf_msix_claim(token, &mut vector))?;
    }
    Ok(vector)
}

fn revision(token: u64) -> Result<u8, i32> {
    let mut id = [0u8; 16];
    // SAFETY: the KABI validates the token and writes this local record.
    platform::result(unsafe { ffi::narf_pci_identity(token, id.as_mut_ptr(), id.len()) })?;
    Ok(id[8])
}

fn bring_up(token: u64) -> Result<(), i32> {
    let device = BusDevice::from_token(token)?;
    if device.vendor != VENDOR || !DEVICES.iter().any(|(id, _)| *id == device.device) {
        return Err(-19);
    }
    device.prepare()?;
    let revision = revision(token)?;
    // SAFETY: this probe owns the device context and its BAR grant.
    let mmio = Arc::new(unsafe { map_bar(&device, 0) }.map_err(|()| -5)?);
    match mmio_len(&mmio) {
        Some(len) if len >= CSR_END => {}
        _ => {
            narf_module_rt::printkln!("i40e(.ko): BAR0 does not cover the CSR space");
            return Err(I40eError::BarTooSmall.errno());
        }
    }
    // Memory decode only: no bus mastering until the PF is reset.
    let mut command = 0;
    // SAFETY: live device token and writable local output.
    platform::result(unsafe { ffi::narf_pci_command(token, 0, 0x0402, &mut command) })?;
    if command & 0x2 == 0 {
        return Err(-5);
    }
    clear_hw(&mmio);
    pf_reset(&mmio, revision).map_err(I40eError::errno)?;
    // SAFETY: four plain identity registers of the mapped CSR window,
    // below `CSR_END`.
    let (capsup, func_rid, qalloc, portnum) = unsafe {
        (
            mmio.read32(module_hw::REG_GLPCI_CAPSUP),
            mmio.read32(module_hw::REG_PF_FUNC_RID),
            mmio.read32(module_hw::REG_PFLAN_QALLOC),
            mmio.read32(module_hw::REG_PFGEN_PORTNUM),
        )
    };
    // With ARI the function number is the whole low byte of the RID.
    let pf_id = if capsup & module_hw::GLPCI_CAPSUP_ARI_EN != 0 {
        func_rid as u8
    } else {
        (func_rid & 0x7) as u8
    };
    let (base_queue, last_queue) = decode_qalloc(qalloc);
    if qalloc & (1 << 31) == 0 || last_queue < base_queue {
        return Err(I40eError::NoQueuesAllocated.errno());
    }
    let hw = Hardware::alloc(&device, mmio.clone(), pf_id).map_err(I40eError::errno)?;
    let hmc = alloc_dma(&device, 4096).map_err(|()| -12)?;
    let tx_ring = alloc_dma(&device, TX_HEAD_WB + 64).map_err(|()| -12)?;
    let rx_ring = alloc_dma(&device, RX_RING_LEN * DESC_LEN).map_err(|()| -12)?;
    // Queue context bases count 128-byte units.
    if tx_ring.dma_addr().raw() % CTX_UNIT != 0 || rx_ring.dma_addr().raw() % CTX_UNIT != 0 {
        return Err(-12);
    }
    let tx_bufs = alloc_pages(&device, TX_RING_LEN / BUFS_PER_PAGE)?;
    let rx_bufs = alloc_pages(&device, RX_RING_LEN / BUFS_PER_PAGE)?;
    let irq = match claim_vector(token) {
        Ok(vector) => Some(vector),
        Err(error) => {
            narf_module_rt::printkln!("i40e(.ko): MSI-X unavailable ({error}); polling");
            None
        }
    };
    let nic = Arc::new(I40e {
        device,
        mmio,
        revision,
        pf_id,
        base_queue,
        irq,
        hw: platform::Lock::new(hw),
        hmc,
        tx_ring,
        rx_ring,
        tx_bufs,
        rx_bufs,
        tx: platform::Lock::new(TxRing::new()),
        tx_clean: AtomicBool::new(false),
        rx_busy: AtomicBool::new(false),
        rx_head: AtomicUsize::new(0),
        rx_discard: AtomicBool::new(false),
        rdylist: AtomicU16::new(0),
        mac: AtomicU64::new(0),
        link: AtomicU32::new(0),
        next_link_check_ns: AtomicU64::new(0),
        reset_pending: AtomicBool::new(false),
        state: AtomicU8::new(STATE_RUNNING),
        port: (portnum & 0x3) as u8,
        wol: platform::Lock::new(wol::WolState::default()),
    });
    let initialized = device.enable().and_then(|()| {
        let mut hw = nic.hw.lock();
        let fw = nic.initialize(&mut hw).map_err(|error| {
            narf_module_rt::printkln!("i40e(.ko): bring-up failed ({error:?})");
            error.errno()
        })?;
        // `i40e_probe`: a port that can wake does so until ethtool says no.
        let board = hw.wol_board();
        *nic.wol.lock() = wol::WolState {
            enabled: wol::wol_supported(&board, nic.port),
            board,
        };
        Ok(fw)
    });
    let published =
        initialized.and_then(|fw| network::publish(device, nic.mac(), nic.clone()).map(|()| fw));
    let fw = match published {
        Ok(fw) => fw,
        Err(error) => {
            let hw = nic.hw.lock();
            let _ = nic.shutdown(&hw);
            return Err(error);
        }
    };
    CONTROLLERS.lock().push(nic.clone());
    let [m0, m1, m2, m3, m4, m5] = nic.mac();
    narf_module_rt::printkln!(
        "i40e(.ko): {:04x} pf {} up, fw {}.{} api {}.{}, mac {m0:02x}:{m1:02x}:{m2:02x}:{m3:02x}:{m4:02x}:{m5:02x}, {}",
        device.device,
        pf_id,
        fw.fw_major,
        fw.fw_minor,
        fw.api_major,
        fw.api_minor,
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
/// the DMA mappings only for a PF whose queues stopped, whose admin queue
/// and HMC were torn down, whose PF reset completed and whose bus
/// mastering is off; anything else stays quarantined.
pub fn exit() {
    let controllers = core::mem::take(&mut *CONTROLLERS.lock());
    for nic in controllers {
        let quiesced = {
            let hw = nic.hw.lock();
            nic.shutdown(&hw)
        };
        if !quiesced {
            continue;
        }
        let mut command = 0;
        // SAFETY: live device token and writable local output.
        let cleared = unsafe { ffi::narf_pci_command(nic.token(), 0x4, 0, &mut command) } == 0
            && command & 0x4 == 0;
        if cleared {
            // SAFETY: the PF reset stopped every queue and the admin queue,
            // and the function can no longer master the bus.
            let _ = unsafe { ffi::narf_dma_retain_on_teardown(nic.token(), 0) };
        }
    }
}
