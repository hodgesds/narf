// SPDX-License-Identifier: GPL-2.0-or-later
// SPDX-FileCopyrightText: NARF contributors
// Linux driver family: drivers/net/ethernet/aquantia/atlantic/. See LICENSES.md.
// Modified 2026-12-26: requester-scoped DMA and CPU/device address separation.

//! The NIC state machine — Linux `atlantic/aq_nic.c`.
//!
//! [`AqNic`] is `struct aq_nic_s`: the board's `aq_hw_ops`, the
//! `AQ_NIC_FLAG_*` word, and — behind one lock — the hardware state
//! ([`AqHw`], which carries `aq_nic_cfg_s`), the vectors and rings, and
//! the control fields (`packet_filter`, `power_state`, `link_status`,
//! `mc_list`, `active_vlans`, `msix_entry_mask`, `irqvecs`, PTP,
//! MACsec, RX filters). Every function of `aq_nic.c` is here under its
//! Linux name, with Linux's control flow and error paths:
//!
//! ```text
//! probe:  aq_nic_cfg_start → aq_nic_ndev_init → aq_nic_ndev_register
//!                                                 └ aq_nic_hw_prepare (hw_soft_reset + hw_prepare)
//! open:   aq_nic_init (hw_reset, hw_init, rings) → aq_nic_start
//!                                                 └ service timer, polling timer | IRQs
//! service: aq_nic_service_task → aq_nic_update_link_status (carrier, FC, PTP, MACsec)
//! close:  aq_nic_stop → aq_nic_deinit
//! power:  aq_nic_set_power, aq_nic_shutdown
//! ```
//!
//! ## Locking (NARF)
//!
//! Linux serialises control paths with rtnl / `fwreq_mutex` and lets
//! NAPI touch rings without them. Here one IRQ-safe lock covers the
//! hardware state and rings ([`AqNic::lock`]); it is held only for
//! register / ring work, never across an `.await`, and every
//! stack-facing call (carrier publication, RX delivery) runs after it is
//! released. While the lock is held the CPU's sleep pumps run without a
//! nested executor step (`sleep_pumps::block_nested`), so a firmware
//! poll inside the lock cannot re-enter a task that wants the lock.
//!
//! ## Timers (NARF)
//!
//! `service_timer` + `service_task` are one async task that runs
//! `aq_nic_service_task` immediately and then every
//! `AQ_CFG_SERVICE_TIMER_INTERVAL`; `polling_timer` (only without an
//! interrupt, `cfg.is_polling`) is one async task that runs `aq_vec_isr`
//! on every vector each `AQ_CFG_POLLING_TIMER_INTERVAL`. Stop bumps a
//! generation counter the tasks check under the lock — the
//! `timer_delete_sync` / `cancel_work_sync` fence.
//!
//! ## Interrupts (NARF)
//!
//! `aq_pci_probe` allocates MSI-X, else MSI, else the INTx line
//! (`pci_alloc_irq_vectors`); `aq_nic_start` requests one vector per
//! ring vector plus the link-state vector. A requested vector is a task
//! waiting on its IDT vector; `aq_vec_isr` (`napi_schedule`) wakes the
//! vector's NAPI poll task, which polls `NAPI_POLL_WEIGHT` per pass,
//! yielding between passes, until a pass ends under budget
//! (`napi_complete_done`) and re-enables the vector.

#![allow(dead_code)]

use alloc::boxed::Box;
use alloc::sync::Arc;
use alloc::vec::Vec;
use core::sync::atomic::{AtomicU32, Ordering};

use narf_driver_runtime::Lock as IrqSafeSpinLock;
use narf_lib::sync::IrqSafeSpinLockGuard;

// The kernel services, through the OS facade (`crate::os`).
use crate::os::{
    narf_bus, narf_driver_runtime, narf_interrupts, narf_lib, narf_net, narf_scheduler, narf_time,
};

use crate::aq_phy::HW_ATL_PHY_ID_MAX;
use crate::filters::AqHwRxFltrs;
use crate::hw::{
    netif_f, AqHw, AqHwLinkStatus, AqNicCfg, AqResult, AqRxFilterType, AqStats, AqTcMode, FwOp,
    HwOp, HwOps, NicError, AQ_CFG_FC_MODE, AQ_CFG_IRQ_MASK, AQ_CFG_IS_AUTONEG_DEF,
    AQ_CFG_IS_LRO_DEF, AQ_CFG_IS_POLLING_DEF, AQ_CFG_IS_RSS_DEF, AQ_CFG_MTU_DEF,
    AQ_CFG_NUM_RSS_QUEUES_DEF, AQ_CFG_RSS_BASE_CPU_NUM_DEF, AQ_CFG_RSS_INDIRECTION_TABLE_MAX,
    AQ_CFG_RXDS_DEF, AQ_CFG_RX_PAGEORDER, AQ_CFG_SKB_FRAGS_MAX, AQ_CFG_SPEED_MSK, AQ_CFG_TCS,
    AQ_CFG_TCS_DEF, AQ_CFG_TXDS_DEF, AQ_CFG_TX_FRAME_MAX, AQ_CFG_VECS_DEF, AQ_CFG_WOL_MODES,
    AQ_HW_FLAG_ERR_UNPLUG, AQ_HW_IRQ_INTX, AQ_HW_LOOPBACK_DMA_NET, AQ_HW_LOOPBACK_DMA_SYS,
    AQ_HW_LOOPBACK_PHYEXT_SYS, AQ_HW_LOOPBACK_PHYINT_SYS, AQ_HW_LOOPBACK_PKT_SYS, AQ_HW_MC_MAX,
    AQ_HW_MEDIA_DETECT_CNT, AQ_HW_MEDIA_TYPE_FIBRE, AQ_HW_MEDIA_TYPE_TP, AQ_HW_POWER_STATE_D0,
    AQ_HW_PTP_IRQS, AQ_HW_PTP_TC, AQ_HW_QUEUES, AQ_HW_SERVICE_IRQS, AQ_NIC_FC_RX, AQ_NIC_FC_TX,
    AQ_NIC_FLAGS_IS_NOT_READY, AQ_NIC_FLAG_ERR_UNPLUG, AQ_NIC_FLAG_STARTED, AQ_NIC_LINK_DOWN,
    AQ_NIC_QUIRK_BAD_PTP, AQ_NIC_RATE_100M, AQ_NIC_RATE_100M_HALF, AQ_NIC_RATE_10G,
    AQ_NIC_RATE_10M, AQ_NIC_RATE_10M_HALF, AQ_NIC_RATE_1G, AQ_NIC_RATE_1G_HALF, AQ_NIC_RATE_2G5,
    AQ_NIC_RATE_5G, AQ_RX_FIRST_LOC_FETHERT, AQ_RX_FIRST_LOC_FL3L4, AQ_RX_LAST_LOC_FETHERT,
    AQ_RX_LAST_LOC_FL3L4, ATL_HW_CHIP_ANTIGUA, ATL_HW_CHIP_ATLANTIC, ETH_HLEN, IFF_ALLMULTI,
    IFF_MULTICAST, IFF_PROMISC,
};
use crate::macsec::AqMacsecCfg;
use crate::netdev::{AqNdev, AqNdevCfg};
use crate::pci::{AqBoardRevision, AqPciDev};
use crate::ptp::{AqPtp, AqPtpState};
use crate::ring::AqRxFrame;
use crate::vec::{AqVec, TxRingRef, AQ_VEC_TX_ID};
use narf_lib::tcb_arena::TcbArc;

/// NAPI budget of one `aq_vec_poll` pass (`NAPI_POLL_WEIGHT`).
pub const AQ_NAPI_BUDGET: i32 = 64;

/// The attached XDP program as the driver holds it (`struct bpf_prog *`):
/// `xdp_has_frags()` is `prog->aux->xdp_has_frags`. RX rings keep the one
/// they were allocated with (`rx_ring->xdp_prog`).
pub type AqXdpProg = Arc<dyn narf_net::bypass::classifier::XdpProgram>;

/// `self->mc_list`.
#[derive(Clone, Debug)]
pub struct AqMcList {
    pub count: u32,
    pub ar: [[u8; 6]; AQ_HW_MC_MAX],
}

impl Default for AqMcList {
    fn default() -> Self {
        Self {
            count: 0,
            ar: [[0; 6]; AQ_HW_MC_MAX],
        }
    }
}

/// The locked part of `struct aq_nic_s`.
pub struct AqNicInner {
    /// `aq_hw` (with `aq_nic_cfg`).
    pub hw: AqHw,
    /// `aq_hw_ops`.
    pub aq_hw_ops: &'static dyn HwOps,
    /// `aq_vec[]`; `len()` is `aq_vecs`.
    pub aq_vec: Vec<AqVec>,
    /// `aq_ring_tx[]` (vector, tc) of each hardware TX queue.
    pub aq_ring_tx: [TxRingRef; AQ_HW_QUEUES],
    pub packet_filter: u32,
    pub power_state: u32,
    pub port: u8,
    pub link_status: AqHwLinkStatus,
    pub mc_list: AqMcList,
    /// `active_vlans[BITS_TO_LONGS(VLAN_N_VID)]`.
    pub active_vlans: [u64; 64],
    pub msix_entry_mask: u32,
    pub irqvecs: u32,
    pub msg_enable: u32,
    /// The `net_device` fields the driver programs.
    pub ndev: AqNdevCfg,
    /// `aq_ptp` (lane ptp).
    pub aq_ptp: Option<Box<AqPtp>>,
    /// `macsec_cfg` (lane macsec).
    pub macsec_cfg: Option<Box<AqMacsecCfg>>,
    /// `aq_hw_rx_fltrs` (lane filt).
    pub aq_hw_rx_fltrs: AqHwRxFltrs,
    /// `xdp_prog`: the attached XDP program, set by `ndo_bpf`
    /// (`netdev::aq_xdp_setup`); rings take it when they are allocated.
    pub xdp_prog: Option<AqXdpProg>,
    /// `self->ndev`'s name for the `netdev_*` messages: the same slot as
    /// [`AqNdev::ifname`] (shared, so it reads the published name).
    pub ifname: Arc<crate::publish::IfName>,
    /// TX watchdog snapshots, one per TX ring seen with pending TX.
    pub tx_watch: Vec<AqTxWatch>,
    /// Watchdog close/open resets performed (deliberate Linux
    /// deviation: atlantic has no `ndo_tx_timeout`).
    pub watchdog_resets: u64,
}

/// One TX ring's watchdog snapshot: the progress triple and when it
/// last changed.
#[derive(Copy, Clone, Debug, PartialEq, Eq)]
pub struct AqTxWatch {
    pub ring: u32,
    pub sw_head: u32,
    pub hw_head: u32,
    pub sw_tail: u32,
    pub since_ms: u64,
    pub warned: bool,
}

/// What the TX watchdog decided for one ring this service pass.
#[derive(Copy, Clone, Debug, PartialEq, Eq)]
pub enum AqTxWatchAction {
    None,
    /// Stuck with pending TX: log + `napi_schedule` the vector.
    Warn,
    /// Still stuck the interval after the warning: close/open reset.
    Reset,
}

/// One watchdog step for a TX ring (pure; fake-clock fixture): pending
/// TX is `sw_tail != sw_head`; any movement of the
/// `(sw_head, hw_head, sw_tail)` triple is progress and re-arms the
/// timer; unchanged pending TX for `timeout_ms` warns once, and the
/// next unchanged pass resets. Returns the new snapshot (`None` when
/// nothing is pending) and the action.
pub fn aq_tx_watch_step(
    prev: Option<AqTxWatch>,
    ring: u32,
    sw_head: u32,
    hw_head: u32,
    sw_tail: u32,
    now_ms: u64,
    timeout_ms: u64,
) -> (Option<AqTxWatch>, AqTxWatchAction) {
    if sw_tail == sw_head {
        return (None, AqTxWatchAction::None);
    }
    let cur = AqTxWatch {
        ring,
        sw_head,
        hw_head,
        sw_tail,
        since_ms: now_ms,
        warned: false,
    };
    let Some(prev) = prev.filter(|p| p.ring == ring) else {
        return (Some(cur), AqTxWatchAction::None);
    };
    if (prev.sw_head, prev.hw_head, prev.sw_tail) != (sw_head, hw_head, sw_tail) {
        return (Some(cur), AqTxWatchAction::None);
    }
    if prev.warned {
        return (Some(prev), AqTxWatchAction::Reset);
    }
    if now_ms.saturating_sub(prev.since_ms) >= timeout_ms {
        return (
            Some(AqTxWatch {
                warned: true,
                ..prev
            }),
            AqTxWatchAction::Warn,
        );
    }
    (Some(prev), AqTxWatchAction::None)
}

impl core::fmt::Debug for AqNicInner {
    fn fmt(&self, f: &mut core::fmt::Formatter<'_>) -> core::fmt::Result {
        f.debug_struct("AqNicInner")
            .field("hw", &self.hw)
            .field("ops", &self.aq_hw_ops.name())
            .field("aq_vecs", &self.aq_vec.len())
            .field("link_status", &self.link_status)
            .finish_non_exhaustive()
    }
}

/// The lock guard of [`AqNic::lock`]: the NIC lock plus a
/// `sleep_pumps::block_nested` window (the lock drops first).
pub struct NicGuard<'a> {
    g: IrqSafeSpinLockGuard<'a, AqNicInner>,
    _nb: narf_scheduler::sleep_pumps::NestedBlock,
}

impl core::fmt::Debug for NicGuard<'_> {
    fn fmt(&self, f: &mut core::fmt::Formatter<'_>) -> core::fmt::Result {
        f.debug_struct("NicGuard").finish_non_exhaustive()
    }
}

impl core::ops::Deref for NicGuard<'_> {
    type Target = AqNicInner;
    fn deref(&self) -> &AqNicInner {
        &self.g
    }
}

impl core::ops::DerefMut for NicGuard<'_> {
    fn deref_mut(&mut self) -> &mut AqNicInner {
        &mut self.g
    }
}

/// What `aq_nic_update_link_status` decided about the carrier
/// (applied after the lock is released).
#[derive(Copy, Clone, Debug, PartialEq, Eq)]
pub enum CarrierEvent {
    None,
    /// `netif_carrier_on` + `netif_tx_wake_all_queues`.
    On,
    /// `netif_carrier_off` + `netif_tx_disable`.
    Off,
}

/// `struct aq_nic_s`.
pub struct AqNic {
    /// `atomic_t flags` (`AQ_NIC_FLAG_*`, `AQ_NIC_LINK_DOWN`, …).
    pub flags: AtomicU32,
    /// `aq_hw_ops` (also in [`AqNicInner::aq_hw_ops`]).
    pub aq_hw_ops: &'static dyn HwOps,
    /// The `hw_atl_boards[]` entry this function matched.
    pub board: &'static AqBoardRevision,
    inner: IrqSafeSpinLock<AqNicInner>,
    /// The `net_device` (name, carrier, queues, IPC rings).
    pub ndev: AqNdev,
    /// `pdev` (`None` for fixture-built NICs).
    pub pdev: Option<AqPciDev>,
    /// Service-timer generation (stop bumps it).
    service_gen: AtomicU32,
    /// Polling-timer generation (stop bumps it).
    poll_gen: AtomicU32,
    /// Whether `aq_nic_start` arms the timers as tasks (fixtures turn
    /// this off and tick `aq_nic_service_task` / the poll by hand).
    timers: core::sync::atomic::AtomicBool,
    /// `IFF_UP` as the stack last requested it (the admin open/stop
    /// target, `netdev.rs`).
    pub(crate) admin_up: core::sync::atomic::AtomicBool,
    /// An admin transition waits for the admin worker.
    pub(crate) admin_pending: core::sync::atomic::AtomicBool,
    /// The admin worker task is scheduled or running.
    pub(crate) admin_busy: core::sync::atomic::AtomicBool,
    /// `rtnl_lock` for this device's control paths ([`AqNic::rtnl_lock`]).
    rtnl: core::sync::atomic::AtomicBool,
    /// `aq_pci_remove` ran (or probe failed): the controller-table slot
    /// stays, but the function is no longer bound.
    pub(crate) removed: core::sync::atomic::AtomicBool,
}

/// [`AqNic::rtnl_lock`]'s guard.
pub struct RtnlGuard<'a>(&'a core::sync::atomic::AtomicBool);

impl core::fmt::Debug for RtnlGuard<'_> {
    fn fmt(&self, f: &mut core::fmt::Formatter<'_>) -> core::fmt::Result {
        f.debug_struct("RtnlGuard").finish_non_exhaustive()
    }
}

impl Drop for RtnlGuard<'_> {
    fn drop(&mut self) {
        self.0.store(false, Ordering::Release);
    }
}

// SAFETY: every mutable field is an atomic or lives behind an IRQ-safe
// lock; the register window is `Send + Sync` (`AqMmio`) and the DMA
// buffers are only touched under the NIC lock.
unsafe impl Send for AqNic {}
// SAFETY: see `Send`.
unsafe impl Sync for AqNic {}

impl core::fmt::Debug for AqNic {
    fn fmt(&self, f: &mut core::fmt::Formatter<'_>) -> core::fmt::Result {
        f.debug_struct("AqNic")
            .field("board", &self.board.name)
            .field("ops", &self.aq_hw_ops.name())
            .field("flags", &self.flags.load(Ordering::Relaxed))
            .field("ifname", &self.ndev.ifname.get())
            .finish_non_exhaustive()
    }
}

/// `is_valid_ether_addr`: not multicast, not all-zero.
pub const fn is_valid_ether_addr(a: &[u8; 6]) -> bool {
    (a[0] & 1) == 0 && (a[0] | a[1] | a[2] | a[3] | a[4] | a[5]) != 0
}

/// `aq_nic_is_valid_ether_addr`: some engineering samples carry a
/// partially populated MAC (zero OUI), which is still invalid.
pub const fn aq_nic_is_valid_ether_addr(a: &[u8; 6]) -> bool {
    !(a[0] == 0 && a[1] == 0 && a[2] == 0)
}

/// `eth_hw_addr_random` / `eth_random_addr`: a locally administered
/// unicast address from the cycle counter.
pub fn eth_random_addr() -> [u8; 6] {
    let t = narf_time::now_cycles();
    let x = t.wrapping_mul(0x9E37_79B9_7F4A_7C15).rotate_left(17) ^ (t >> 7);
    let b = x.to_le_bytes();
    [(b[0] & 0xFE) | 0x02, b[1], b[2], b[3], b[4], b[5]]
}

// ── ethtool link settings (aq_nic_{get,set}_link_ksettings) ─────────

/// `ethtool_link_ksettings` link-mode bits the driver reports
/// (`ETHTOOL_LINK_MODE_*` names; NARF-local bit values).
pub mod link_mode {
    pub const T10000_FULL: u64 = 1 << 0;
    pub const T5000_FULL: u64 = 1 << 1;
    pub const T2500_FULL: u64 = 1 << 2;
    pub const T1000_FULL: u64 = 1 << 3;
    pub const T1000_HALF: u64 = 1 << 4;
    pub const T100_FULL: u64 = 1 << 5;
    pub const T100_HALF: u64 = 1 << 6;
    pub const T10_FULL: u64 = 1 << 7;
    pub const T10_HALF: u64 = 1 << 8;
    pub const PAUSE: u64 = 1 << 9;
    pub const ASYM_PAUSE: u64 = 1 << 10;
    pub const AUTONEG: u64 = 1 << 11;
    pub const TP: u64 = 1 << 12;
    pub const FIBRE: u64 = 1 << 13;
}

/// `PORT_TP` / `PORT_FIBRE`.
#[derive(Copy, Clone, Debug, PartialEq, Eq)]
pub enum AqPort {
    Tp,
    Fibre,
}

/// `DUPLEX_*`.
#[derive(Copy, Clone, Debug, PartialEq, Eq)]
pub enum AqDuplex {
    Half,
    Full,
    Unknown,
}

/// The `ethtool_link_ksettings` fields `aq_nic_get_link_ksettings`
/// fills and `aq_nic_set_link_ksettings` reads.
#[derive(Copy, Clone, Debug, PartialEq, Eq)]
pub struct AqLinkKsettings {
    pub port: AqPort,
    pub duplex: AqDuplex,
    pub autoneg: bool,
    /// Requested speed (`SPEED_*`, Mbit/s) for `set`.
    pub speed: u32,
    pub supported: u64,
    pub advertising: u64,
    pub lp_advertising: u64,
}

/// `AQ_NIC_RATE_*` → link-mode bits, in the order
/// `aq_nic_get_link_ksettings` tests them.
const RATE_MODES: [(u32, u64); 9] = [
    (AQ_NIC_RATE_10G, link_mode::T10000_FULL),
    (AQ_NIC_RATE_5G, link_mode::T5000_FULL),
    (AQ_NIC_RATE_2G5, link_mode::T2500_FULL),
    (AQ_NIC_RATE_1G, link_mode::T1000_FULL),
    (AQ_NIC_RATE_1G_HALF, link_mode::T1000_HALF),
    (AQ_NIC_RATE_100M, link_mode::T100_FULL),
    (AQ_NIC_RATE_100M_HALF, link_mode::T100_HALF),
    (AQ_NIC_RATE_10M, link_mode::T10_FULL),
    (AQ_NIC_RATE_10M_HALF, link_mode::T10_HALF),
];

fn rate_modes(msk: u32) -> u64 {
    RATE_MODES
        .iter()
        .filter(|(r, _)| msk & r != 0)
        .fold(0, |a, (_, m)| a | m)
}

/// `aq_nic_rss_init`'s default key.
const AQ_RSS_KEY: [u8; 40] = [
    0x1e, 0xad, 0x71, 0x87, 0x65, 0xfc, 0x26, 0x7d, 0x0d, 0x45, 0x67, 0x74, 0xcd, 0x06, 0x1a, 0x18,
    0xb6, 0xc1, 0xf0, 0xc7, 0xbb, 0x18, 0xbe, 0xf8, 0x19, 0x13, 0x4b, 0xa9, 0xd0, 0x3e, 0xfe, 0x70,
    0x25, 0x03, 0xab, 0x50, 0x6a, 0x8b, 0x82, 0x0c,
];

impl AqNicInner {
    /// The zeroed `aq_nic_s` `alloc_etherdev_mq` hands Linux.
    pub fn new(hw: AqHw, aq_hw_ops: &'static dyn HwOps, irqvecs: u32) -> Self {
        Self {
            hw,
            aq_hw_ops,
            aq_vec: Vec::new(),
            aq_ring_tx: [None; AQ_HW_QUEUES],
            packet_filter: 0,
            power_state: AQ_HW_POWER_STATE_D0,
            port: 0,
            link_status: AqHwLinkStatus::default(),
            mc_list: AqMcList::default(),
            active_vlans: [0; 64],
            msix_entry_mask: 0,
            irqvecs,
            msg_enable: 0,
            // `alloc_etherdev_mq` → `ether_setup`: IFF_BROADCAST | IFF_MULTICAST.
            ndev: AqNdevCfg {
                flags: crate::hw::IFF_BROADCAST | IFF_MULTICAST,
                ..AqNdevCfg::default()
            },
            aq_ptp: None,
            macsec_cfg: None,
            aq_hw_rx_fltrs: AqHwRxFltrs::default(),
            xdp_prog: None,
            ifname: Arc::new(crate::publish::IfName::new()),
            tx_watch: Vec::new(),
            watchdog_resets: 0,
        }
    }

    /// `netdev_name(self->ndev)` for `netdev_info` / `netdev_warn` /
    /// `netdev_err` (`""` before `register_netdev` published a name).
    pub fn ndev_name(&self) -> &'static str {
        self.ifname.get()
    }

    /// `aq_nic_get_cfg`.
    pub fn aq_nic_get_cfg(&self) -> &AqNicCfg {
        &self.hw.cfg
    }

    /// `aq_vecs`.
    pub fn aq_vecs(&self) -> u32 {
        self.aq_vec.len() as u32
    }

    /// TX watchdog + poll-error escalation for one service pass
    /// (deliberate Linux deviation: atlantic has no `ndo_tx_timeout`,
    /// so a lost completion IRQ left TX dead until down/up). Returns
    /// the vectors to `napi_schedule` (stuck TX ring or poll-error
    /// retry), the stuck ring indices to log, and whether to reset
    /// (close/open) now. Link down: pending TX is expected, so the
    /// snapshots clear and nothing resets.
    pub fn aq_watchdog_check(
        &mut self,
        now_ms: u64,
    ) -> (Vec<Arc<crate::vec::AqNapi>>, Vec<u32>, bool) {
        let mut schedule = Vec::new();
        let mut warned = Vec::new();
        let mut reset = false;
        if self.link_status.mbps == 0 {
            self.tx_watch.clear();
            return (schedule, warned, false);
        }
        let timeout = u64::from(crate::hw::AQ_CFG_SERVICE_TIMER_INTERVAL);
        let mut next_watch = Vec::new();
        for v in self.aq_vec.iter() {
            if v.poll_errors >= 3 {
                reset = true;
            } else if v.poll_errors > 0 {
                schedule.push(v.napi.clone());
            }
            for ring in v.tx.iter() {
                let prev = self.tx_watch.iter().find(|w| w.ring == ring.idx).copied();
                let (state, action) = aq_tx_watch_step(
                    prev,
                    ring.idx,
                    ring.sw_head,
                    ring.hw_head,
                    ring.sw_tail,
                    now_ms,
                    timeout,
                );
                if let Some(s) = state {
                    next_watch.push(s);
                }
                match action {
                    AqTxWatchAction::None => {}
                    AqTxWatchAction::Warn => {
                        warned.push(ring.idx);
                        schedule.push(v.napi.clone());
                    }
                    AqTxWatchAction::Reset => {
                        warned.push(ring.idx);
                        reset = true;
                    }
                }
            }
        }
        self.tx_watch = next_watch;
        (schedule, warned, reset)
    }

    /// `aq_nic_rss_init`: the default key and an indirection table
    /// spreading over `num_rss_queues` (a power of two).
    pub fn aq_nic_rss_init(&mut self, num_rss_queues: u32) {
        let rss = &mut self.hw.cfg.aq_rss;
        rss.hash_secret_key_size = AQ_RSS_KEY.len() as u16;
        for (i, w) in rss.hash_secret_key.iter_mut().enumerate() {
            let k = &AQ_RSS_KEY[i * 4..i * 4 + 4];
            *w = u32::from_le_bytes([k[0], k[1], k[2], k[3]]);
        }
        rss.indirection_table_size = AQ_CFG_RSS_INDIRECTION_TABLE_MAX as u16;
        for i in (0..rss.indirection_table_size as usize).rev() {
            rss.indirection_table[i] = (i as u32 & num_rss_queues.wrapping_sub(1)) as u8;
        }
    }

    /// `aq_nic_cfg_update_num_vecs`: vectors from the caps, the CPU
    /// count and the allocated IRQ vectors (minus the service and PTP
    /// vectors), rounded down to a power of two; Antigua with more than
    /// two TCs caps at 4; `tc_mode` from the vector count; RSS queues.
    pub fn aq_nic_cfg_update_num_vecs(&mut self, online_cpus: u32) {
        let irqvecs = self.irqvecs;
        let antigua = self.hw.is_chip_feature(ATL_HW_CHIP_ANTIGUA);
        let cfg = &mut self.hw.cfg;
        cfg.vecs = core::cmp::min(cfg.aq_hw_caps.vecs, AQ_CFG_VECS_DEF);
        cfg.vecs = core::cmp::min(cfg.vecs, online_cpus);
        if irqvecs > AQ_HW_SERVICE_IRQS + AQ_HW_PTP_IRQS {
            cfg.vecs = core::cmp::min(cfg.vecs, irqvecs - AQ_HW_SERVICE_IRQS - AQ_HW_PTP_IRQS);
        } else if irqvecs > AQ_HW_PTP_IRQS {
            cfg.vecs = core::cmp::min(cfg.vecs, irqvecs - AQ_HW_PTP_IRQS);
        } else {
            cfg.vecs = 1;
        }
        // rounddown_pow_of_two (vecs >= 1 here).
        cfg.vecs = 1u32 << (31 - cfg.vecs.max(1).leading_zeros());
        if antigua && cfg.tcs > 2 {
            cfg.vecs = core::cmp::min(cfg.vecs, 4);
        }
        cfg.tc_mode = if cfg.vecs <= 4 {
            AqTcMode::Tcs8
        } else {
            AqTcMode::Tcs4
        };
        cfg.num_rss_queues = core::cmp::min(cfg.vecs, AQ_CFG_NUM_RSS_QUEUES_DEF);
        let n = cfg.num_rss_queues;
        self.aq_nic_rss_init(n);
    }

    /// `aq_nic_cfg_start`: Linux defaults, vectors / TC mode, IRQ type,
    /// RSS on only with several MSI(-X) vectors, the link vector, the
    /// link-speed mask restricted to the caps, features, VLAN offload
    /// flags and the default prio → TC map.
    pub fn aq_nic_cfg_start(
        &mut self,
        irq_type: u32,
        online_cpus: u32,
        itr: (u32, u16, u16),
        irq_wired: bool,
    ) {
        {
            let cfg = &mut self.hw.cfg;
            cfg.tcs = AQ_CFG_TCS_DEF as u8;
            cfg.is_polling = AQ_CFG_IS_POLLING_DEF != 0;
            cfg.itr = itr.0;
            cfg.tx_itr = itr.1;
            cfg.rx_itr = itr.2;
            cfg.rxpageorder = AQ_CFG_RX_PAGEORDER;
            cfg.is_rss = AQ_CFG_IS_RSS_DEF != 0;
            cfg.aq_rss.base_cpu_number = AQ_CFG_RSS_BASE_CPU_NUM_DEF as u16;
            cfg.fc.req = AQ_CFG_FC_MODE;
            cfg.wol = AQ_CFG_WOL_MODES;
            cfg.mtu = AQ_CFG_MTU_DEF;
            cfg.link_speed_msk = AQ_CFG_SPEED_MSK;
            cfg.is_autoneg = AQ_CFG_IS_AUTONEG_DEF != 0;
            cfg.is_lro = AQ_CFG_IS_LRO_DEF != 0;
            cfg.is_ptp = true;
            // Descriptors.
            cfg.rxds = core::cmp::min(cfg.aq_hw_caps.rxds_max, AQ_CFG_RXDS_DEF);
            cfg.txds = core::cmp::min(cfg.aq_hw_caps.txds_max, AQ_CFG_TXDS_DEF);
        }
        self.aq_nic_cfg_update_num_vecs(online_cpus);
        let irqvecs = self.irqvecs;
        let cfg = &mut self.hw.cfg;
        cfg.irq_type = irq_type;
        if cfg.irq_type == AQ_HW_IRQ_INTX || cfg.aq_hw_caps.vecs == 1 || cfg.vecs == 1 {
            cfg.is_rss = false;
            cfg.vecs = 1;
        }
        // Enough vectors for a link-status IRQ? Otherwise the slower
        // service task observes the link.
        cfg.link_irq_vec =
            if AQ_HW_SERVICE_IRQS > 0 && irqvecs > AQ_HW_PTP_IRQS + AQ_HW_SERVICE_IRQS {
                cfg.vecs
            } else {
                0
            };
        cfg.link_speed_msk &= cfg.aq_hw_caps.link_speed_msk as u32;
        cfg.features = cfg.aq_hw_caps.hw_features;
        cfg.is_vlan_rx_strip = cfg.features & netif_f::HW_VLAN_CTAG_RX != 0;
        cfg.is_vlan_tx_insert = cfg.features & netif_f::HW_VLAN_CTAG_TX != 0;
        cfg.is_vlan_force_promisc = true;
        for i in 0..cfg.prio_tc_map.len() {
            cfg.prio_tc_map[i] = (u32::from(cfg.tcs) * i as u32 / 8) as u8;
        }

        // NARF: with no IRQ vector wired at probe the datapath runs in
        // Linux's polling mode.
        if !irq_wired {
            self.hw.cfg.is_polling = true;
        }
    }

    /// `aq_nic_ndev_init`: features, MTU (`cfg.mtu - ETH_HLEN`), max MTU
    /// (`caps.mtu - ETH_FCS_LEN - ETH_HLEN`), message level, and
    /// `xdp_features` (basic, redirect, `ndo_xdp_xmit`, multi-buffer RX and
    /// multi-buffer `ndo_xdp_xmit`).
    pub fn aq_nic_ndev_init(&mut self) {
        let caps = self.hw.caps();
        let cfg_mtu = self.hw.cfg.mtu;
        let n = &mut self.ndev;
        n.hw_features |= caps.hw_features;
        n.features = self.hw.cfg.features;
        n.vlan_features |= netif_f::HW_CSUM
            | netif_f::RXCSUM
            | netif_f::RXHASH
            | netif_f::SG
            | netif_f::LRO
            | netif_f::TSO
            | netif_f::TSO6;
        n.gso_partial_features = netif_f::GSO_UDP_L4;
        n.priv_flags = caps.hw_priv_flags;
        self.msg_enable = crate::netdev::NETIF_MSG_DRV | crate::netdev::NETIF_MSG_LINK;
        self.ndev.mtu = cfg_mtu - ETH_HLEN;
        self.ndev.max_mtu = caps.mtu - crate::hw::ETH_FCS_LEN - ETH_HLEN;
        {
            use narf_net::bypass::classifier::{
                NETDEV_XDP_ACT_BASIC, NETDEV_XDP_ACT_NDO_XMIT, NETDEV_XDP_ACT_NDO_XMIT_SG,
                NETDEV_XDP_ACT_REDIRECT, NETDEV_XDP_ACT_RX_SG,
            };
            self.ndev.xdp_features = NETDEV_XDP_ACT_BASIC
                | NETDEV_XDP_ACT_REDIRECT
                | NETDEV_XDP_ACT_NDO_XMIT
                | NETDEV_XDP_ACT_RX_SG
                | NETDEV_XDP_ACT_NDO_XMIT_SG;
        }
    }

    /// `aq_nic_hw_prepare`: `hw_soft_reset`, then `hw_prepare` (which
    /// binds the firmware ops).
    pub fn aq_nic_hw_prepare(&mut self) -> AqResult {
        let ops = self.aq_hw_ops;
        ops.hw_soft_reset(&mut self.hw)?;
        ops.hw_prepare(&mut self.hw)?;
        Ok(())
    }

    /// `aq_nic_update_interrupt_moderation_settings`.
    pub fn aq_nic_update_interrupt_moderation_settings(&mut self) -> AqResult {
        let ops = self.aq_hw_ops;
        ops.hw_interrupt_moderation_set(&mut self.hw)
    }

    /// `aq_nic_set_downshift`: `-EOPNOTSUPP` without the firmware op,
    /// `-EINVAL` above 15.
    pub fn aq_nic_set_downshift(&mut self, val: i32) -> AqResult {
        let fw = self.hw.fw()?;
        if !fw.supports(FwOp::SetDownshift) {
            return Err(NicError::NotSupported);
        }
        if val > 15 {
            narf_net::netdev_err!(self.ndev_name(), "downshift counter should be <= 15");
            return Err(NicError::Invalid);
        }
        self.hw.cfg.downshift_counter = val;
        fw.set_downshift(&mut self.hw, val as u32)
    }

    /// `aq_nic_set_media_detect`: only 0 or `AQ_HW_MEDIA_DETECT_CNT`.
    pub fn aq_nic_set_media_detect(&mut self, val: i32) -> AqResult {
        let fw = self.hw.fw()?;
        if !fw.supports(FwOp::SetMediaDetect) {
            return Err(NicError::NotSupported);
        }
        if val > 0 && val != AQ_HW_MEDIA_DETECT_CNT as i32 {
            narf_net::netdev_err!(
                self.ndev_name(),
                "EDPD on this device could have only fixed value of {}",
                AQ_HW_MEDIA_DETECT_CNT
            );
            return Err(NicError::Invalid);
        }
        let r = fw.set_media_detect(&mut self.hw, val != 0);
        if r.is_ok() {
            self.hw.cfg.is_media_detect = val != 0;
        }
        r
    }

    /// `aq_nic_set_loopback`: the three MAC loopbacks and two PHY
    /// loopbacks from `cfg.priv_flags`.
    pub fn aq_nic_set_loopback(&mut self) -> AqResult {
        let ops = self.aq_hw_ops;
        let fw = self.hw.fw()?;
        if !ops.supports(HwOp::SetLoopback) || !fw.supports(FwOp::SetPhyloopback) {
            return Err(NicError::NotSupported);
        }
        let pf = self.hw.cfg.priv_flags;
        let on = |b: u32| pf & (1 << b) != 0;
        let _ = ops.hw_set_loopback(
            &mut self.hw,
            AQ_HW_LOOPBACK_DMA_SYS,
            on(AQ_HW_LOOPBACK_DMA_SYS),
        );
        let _ = ops.hw_set_loopback(
            &mut self.hw,
            AQ_HW_LOOPBACK_PKT_SYS,
            on(AQ_HW_LOOPBACK_PKT_SYS),
        );
        let _ = ops.hw_set_loopback(
            &mut self.hw,
            AQ_HW_LOOPBACK_DMA_NET,
            on(AQ_HW_LOOPBACK_DMA_NET),
        );
        let _ = fw.set_phyloopback(
            &mut self.hw,
            AQ_HW_LOOPBACK_PHYINT_SYS,
            on(AQ_HW_LOOPBACK_PHYINT_SYS),
        );
        let _ = fw.set_phyloopback(
            &mut self.hw,
            AQ_HW_LOOPBACK_PHYEXT_SYS,
            on(AQ_HW_LOOPBACK_PHYEXT_SYS),
        );
        Ok(())
    }

    /// `aq_nic_update_link_status`: refresh the firmware link status
    /// and negotiated flow control; on a speed change re-tune interrupt
    /// moderation, re-arm PTP and push FC to the RX block; then decide
    /// the carrier (`flags`: `AQ_NIC_FLAG_STARTED` / `AQ_NIC_LINK_DOWN`;
    /// MACsec enable + TC rate limits on carrier up).
    pub fn aq_nic_update_link_status(
        &mut self,
        flags: &AtomicU32,
        carrier_ok: bool,
    ) -> AqResult<CarrierEvent> {
        let fw = self.hw.fw()?;
        fw.update_link_status(&mut self.hw)?;
        let mut fc = 0;
        if fw.supports(FwOp::GetFlowControl) {
            fc = fw.get_flow_control(&mut self.hw).unwrap_or(0);
        }
        self.hw.cfg.fc.cur = fc;

        let ops = self.aq_hw_ops;
        if self.link_status.mbps != self.hw.aq_link_status.mbps {
            narf_net::netdev_info!(
                self.ndev_name(),
                "{}: link change old {} new {}",
                crate::hw::AQ_CFG_DRV_NAME,
                self.link_status.mbps,
                self.hw.aq_link_status.mbps
            );
            let _ = self.aq_nic_update_interrupt_moderation_settings();
            if self.aq_ptp.is_some() {
                // AQC113 TSG needs >= 100 Mbit/s full duplex.
                let good = self.hw.aq_link_status.mbps >= 100 && self.hw.aq_link_status.full_duplex;
                let mbps = self.hw.aq_link_status.mbps;
                crate::ptp::aq_ptp_clock_init(
                    self,
                    if good {
                        AqPtpState::LinkUp
                    } else {
                        AqPtpState::NoLink
                    },
                );
                crate::ptp::aq_ptp_tm_offset_set(self, mbps);
                let _ = crate::ptp::aq_ptp_link_change(self);
            }
            // The RX block's flow control follows every link event.
            if ops.supports(HwOp::SetFc) {
                let _ = ops.hw_set_fc(&mut self.hw, fc, 0);
            }
        }

        self.link_status = self.hw.aq_link_status;
        let mut ev = CarrierEvent::None;
        if !carrier_ok && self.link_status.mbps != 0 {
            flags.fetch_or(AQ_NIC_FLAG_STARTED, Ordering::AcqRel);
            flags.fetch_and(!AQ_NIC_LINK_DOWN, Ordering::AcqRel);
            ev = CarrierEvent::On;
            let _ = crate::macsec::aq_macsec_enable(self);
            if ops.supports(HwOp::TcRateLimitSet) {
                let _ = ops.hw_tc_rate_limit_set(&mut self.hw);
            }
        }
        if carrier_ok && self.link_status.mbps == 0 {
            ev = CarrierEvent::Off;
            flags.fetch_or(AQ_NIC_LINK_DOWN, Ordering::AcqRel);
        }
        Ok(ev)
    }

    /// `aq_nic_update_ndev_stats`'s source: the backend's counters.
    pub fn aq_nic_hw_stats(&mut self) -> Option<AqStats> {
        let ops = self.aq_hw_ops;
        ops.hw_get_hw_stats(&mut self.hw)
    }

    /// `aq_nic_set_packet_filter`.
    pub fn aq_nic_set_packet_filter(&mut self, flags: u32) -> AqResult {
        let ops = self.aq_hw_ops;
        ops.hw_packet_filter_set(&mut self.hw, flags)?;
        self.packet_filter = flags;
        Ok(())
    }

    /// `aq_nic_set_multicast_list`: unicast addresses first (promisc
    /// beyond `AQ_HW_MULTICAST_ADDRESS_MAX`), then multicast (allmulti
    /// beyond the same total), program the list, then the packet
    /// filter. The address lists come from [`AqNdevCfg`].
    pub fn aq_nic_set_multicast_list(&mut self) -> AqResult {
        let mut packet_filter = self.ndev.flags;
        let mut i = 0usize;
        self.mc_list.count = 0;
        if self.ndev.uc.len() > AQ_HW_MC_MAX {
            packet_filter |= IFF_PROMISC;
        } else {
            for a in self.ndev.uc.iter() {
                self.mc_list.ar[i] = *a;
                i += 1;
            }
        }
        self.hw.cfg.is_mc_list_enabled = packet_filter & IFF_MULTICAST != 0;
        if self.hw.cfg.is_mc_list_enabled {
            if i + self.ndev.mc.len() > AQ_HW_MC_MAX {
                packet_filter |= IFF_ALLMULTI;
            } else {
                for a in self.ndev.mc.iter() {
                    self.mc_list.ar[i] = *a;
                    i += 1;
                }
            }
        }
        if i > 0 && i <= AQ_HW_MC_MAX {
            self.mc_list.count = i as u32;
            let ops = self.aq_hw_ops;
            let ar = self.mc_list.ar;
            ops.hw_multicast_list_set(&mut self.hw, &ar, i as u32)?;
        }
        self.aq_nic_set_packet_filter(packet_filter)
    }

    /// `aq_nic_set_mtu`: the frame size (`new_mtu + ETH_HLEN`) goes to
    /// the config; the datapath picks it up on the next init.
    pub fn aq_nic_set_mtu(&mut self, new_mtu: u32) -> AqResult {
        self.hw.cfg.mtu = new_mtu;
        Ok(())
    }

    /// `aq_nic_set_mac`.
    pub fn aq_nic_set_mac(&mut self) -> AqResult {
        let ops = self.aq_hw_ops;
        let mac = self.ndev.dev_addr;
        ops.hw_set_mac_address(&mut self.hw, &mac)
    }

    /// `aq_nic_get_link_speed`.
    pub fn aq_nic_get_link_speed(&self) -> u32 {
        self.link_status.mbps
    }

    /// `aq_nic_get_regs`.
    pub fn aq_nic_get_regs(&mut self, regs: &mut [u32]) -> AqResult {
        let ops = self.aq_hw_ops;
        if !ops.supports(HwOp::GetRegs) {
            return Err(NicError::NotSupported);
        }
        let caps = *self.hw.caps();
        ops.hw_get_regs(&mut self.hw, &caps, regs)
    }

    /// `aq_nic_get_regs_count`.
    pub fn aq_nic_get_regs_count(&self) -> u32 {
        if !self.aq_hw_ops.supports(HwOp::GetRegs) {
            return 0;
        }
        self.hw.caps().mac_regs_count
    }

    /// `aq_nic_get_fw_version`.
    pub fn aq_nic_get_fw_version(&mut self) -> u32 {
        let ops = self.aq_hw_ops;
        ops.hw_get_fw_version(&mut self.hw)
    }

    /// `aq_nic_get_stats`: refresh the firmware counters, then the
    /// `aq_ethtool_stat_names` block followed by the per-TC, per-vector
    /// software ring counters.
    pub fn aq_nic_get_stats(&mut self, data: &mut Vec<u64>) {
        if let Ok(fw) = self.hw.fw() {
            if fw.supports(FwOp::UpdateStats) {
                let _ = fw.update_stats(&mut self.hw);
            }
        }
        let Some(s) = self.aq_nic_hw_stats() else {
            return;
        };
        data.extend_from_slice(&[
            s.uprc + s.mprc + s.bprc,
            s.uprc,
            s.mprc,
            s.bprc,
            s.erpt,
            s.uptc + s.mptc + s.bptc,
            s.uptc,
            s.mptc,
            s.bptc,
            s.ubrc,
            s.ubtc,
            s.mbrc,
            s.mbtc,
            s.bbrc,
            s.bbtc,
            if s.brc != 0 {
                s.brc
            } else {
                s.ubrc + s.mbrc + s.bbrc
            },
            if s.btc != 0 {
                s.btc
            } else {
                s.ubtc + s.mbtc + s.bbtc
            },
            s.dma_pkt_rc,
            s.dma_pkt_tc,
            s.dma_oct_rc,
            s.dma_oct_tc,
            s.dpc,
        ]);
        for tc in 0..u32::from(self.hw.cfg.tcs) {
            for v in self.aq_vec.iter() {
                v.get_sw_stats(tc, data);
            }
        }
    }

    /// `aq_nic_get_link_ksettings`.
    pub fn aq_nic_get_link_ksettings(&self) -> AqLinkKsettings {
        let caps = self.hw.caps();
        let cfg = &self.hw.cfg;
        let fibre = caps.media_type == AQ_HW_MEDIA_TYPE_FIBRE;
        let duplex = if self.link_status.mbps != 0 {
            if self.link_status.full_duplex {
                AqDuplex::Full
            } else {
                AqDuplex::Half
            }
        } else {
            AqDuplex::Unknown
        };
        let media = if fibre {
            link_mode::FIBRE
        } else {
            link_mode::TP
        };
        let mut supported = rate_modes(caps.link_speed_msk as u32);
        if caps.flow_control {
            supported |= link_mode::PAUSE | link_mode::ASYM_PAUSE;
        }
        supported |= link_mode::AUTONEG | media;
        let mut advertising = 0;
        if cfg.is_autoneg {
            advertising |= link_mode::AUTONEG;
        }
        advertising |= rate_modes(cfg.link_speed_msk);
        if cfg.fc.cur & AQ_NIC_FC_RX != 0 {
            advertising |= link_mode::PAUSE;
        }
        // Asym is when either RX or TX, but not both.
        if (cfg.fc.cur & AQ_NIC_FC_TX != 0) ^ (cfg.fc.cur & AQ_NIC_FC_RX != 0) {
            advertising |= link_mode::ASYM_PAUSE;
        }
        advertising |= media;
        let lp = &self.hw.aq_link_status;
        let mut lp_advertising = rate_modes(lp.lp_link_speed_msk);
        if lp.lp_flow_control & AQ_NIC_FC_RX != 0 {
            lp_advertising |= link_mode::PAUSE;
        }
        if (lp.lp_flow_control & AQ_NIC_FC_TX != 0) ^ (lp.lp_flow_control & AQ_NIC_FC_RX != 0) {
            lp_advertising |= link_mode::ASYM_PAUSE;
        }
        AqLinkKsettings {
            port: if fibre { AqPort::Fibre } else { AqPort::Tp },
            duplex,
            autoneg: cfg.is_autoneg,
            speed: self.link_status.mbps,
            supported,
            advertising,
            lp_advertising,
        }
    }

    /// `aq_nic_set_link_ksettings`: autoneg advertises every caps rate;
    /// a forced speed maps to one `AQ_NIC_RATE_*` (half duplex above
    /// 1G is `-EINVAL`, an unknown or unsupported speed `-1`), then the
    /// firmware `set_link_speed`.
    pub fn aq_nic_set_link_ksettings(&mut self, cmd: &AqLinkKsettings) -> AqResult {
        let fduplex = cmd.duplex == AqDuplex::Full;
        let speed = cmd.speed;
        if !fduplex && speed > 1000 {
            return Err(NicError::Invalid);
        }
        let caps_msk = self.hw.caps().link_speed_msk as u32;
        let rate;
        if cmd.autoneg {
            rate = caps_msk;
            self.hw.cfg.is_autoneg = true;
        } else {
            rate = match speed {
                10 => {
                    if fduplex {
                        AQ_NIC_RATE_10M
                    } else {
                        AQ_NIC_RATE_10M_HALF
                    }
                }
                100 => {
                    if fduplex {
                        AQ_NIC_RATE_100M
                    } else {
                        AQ_NIC_RATE_100M_HALF
                    }
                }
                1000 => {
                    if fduplex {
                        AQ_NIC_RATE_1G
                    } else {
                        AQ_NIC_RATE_1G_HALF
                    }
                }
                2500 => AQ_NIC_RATE_2G5,
                5000 => AQ_NIC_RATE_5G,
                10000 => AQ_NIC_RATE_10G,
                _ => return Err(NicError::Perm),
            };
            if caps_msk & rate == 0 {
                return Err(NicError::Perm);
            }
            self.hw.cfg.is_autoneg = false;
        }
        let fw = self.hw.fw()?;
        fw.set_link_speed(&mut self.hw, rate)?;
        self.hw.cfg.link_speed_msk = rate;
        Ok(())
    }

    /// `aq_nic_reserve_filter`: ethertype filters are taken from the top
    /// of `[FETHERT]`, L3/L4 filters from the top of `[FL3L4]`.
    pub fn aq_nic_reserve_filter(&mut self, type_: AqRxFilterType) -> u8 {
        let f = &mut self.aq_hw_rx_fltrs;
        match type_ {
            AqRxFilterType::Ethertype => {
                let loc = AQ_RX_LAST_LOC_FETHERT
                    - AQ_RX_FIRST_LOC_FETHERT
                    - u32::from(f.fet_reserved_count);
                f.fet_reserved_count += 1;
                loc as u8
            }
            AqRxFilterType::L3l4 => {
                let fltr_cnt = AQ_RX_LAST_LOC_FL3L4 - AQ_RX_FIRST_LOC_FL3L4;
                let n_bit = fltr_cnt - u32::from(f.fl3l4.reserved_count);
                f.fl3l4.active_ipv4 |= 1u8.wrapping_shl(n_bit);
                f.fl3l4.reserved_count += 1;
                n_bit as u8
            }
            AqRxFilterType::Vlan => 0xFF,
        }
    }

    /// `aq_nic_release_filter`.
    pub fn aq_nic_release_filter(&mut self, type_: AqRxFilterType, location: u32) {
        let f = &mut self.aq_hw_rx_fltrs;
        match type_ {
            AqRxFilterType::Ethertype => {
                f.fet_reserved_count = f.fet_reserved_count.wrapping_sub(1)
            }
            AqRxFilterType::L3l4 => {
                f.fl3l4.reserved_count = f.fl3l4.reserved_count.wrapping_sub(1);
                f.fl3l4.active_ipv4 &= !1u8.wrapping_shl(location);
            }
            AqRxFilterType::Vlan => {}
        }
    }

    /// `aq_nic_setup_tc_max_rate`: below 10 Mbit/s → 10.
    pub fn aq_nic_setup_tc_max_rate(&mut self, tc: u32, max_rate: u32) -> AqResult {
        if tc as usize >= AQ_CFG_TCS {
            return Err(NicError::Invalid);
        }
        self.hw.cfg.tc_max_rate[tc as usize] = if max_rate != 0 && max_rate < 10 {
            narf_net::netdev_warn!(
                self.ndev_name(),
                "Setting {} to the minimum usable value of {}Mbps.",
                "max rate",
                10
            );
            10
        } else {
            max_rate
        };
        Ok(())
    }

    /// `aq_nic_setup_tc_min_rate`: `tc_min_rate_msk` bit, below 20 → 20.
    pub fn aq_nic_setup_tc_min_rate(&mut self, tc: u32, min_rate: u32) -> AqResult {
        if tc as usize >= AQ_CFG_TCS {
            return Err(NicError::Invalid);
        }
        let cfg = &mut self.hw.cfg;
        if min_rate != 0 {
            cfg.tc_min_rate_msk |= 1 << tc;
        } else {
            cfg.tc_min_rate_msk &= !(1 << tc);
        }
        cfg.tc_min_rate[tc as usize] = if min_rate != 0 && min_rate < 20 {
            narf_net::netdev_warn!(
                self.ifname.get(),
                "Setting {} to the minimum usable value of {}Mbps.",
                "min rate",
                20
            );
            20
        } else {
            min_rate
        };
        Ok(())
    }

    /// `aq_nic_free_vectors`.
    pub fn aq_nic_free_vectors(&mut self) {
        for v in self.aq_vec.iter_mut() {
            v.ring_free();
        }
        self.aq_vec.clear();
        self.aq_ring_tx = [None; AQ_HW_QUEUES];
    }

    /// `aq_nic_realloc_vectors`.
    pub fn aq_nic_realloc_vectors(&mut self) -> AqResult {
        self.aq_nic_free_vectors();
        let cfg = self.hw.cfg.clone();
        for i in 0..cfg.vecs {
            self.aq_vec.push(AqVec::alloc(i, &cfg));
        }
        Ok(())
    }

    /// Run `aq_vec_poll` on vector `idx` (`None`: every vector), the
    /// `aq_vec_isr` → NAPI step. Frames land in `out`.
    pub fn aq_nic_poll(&mut self, idx: Option<usize>, out: &mut Vec<AqRxFrame>) -> AqResult {
        let ops = self.aq_hw_ops;
        let xdp = crate::netdev::aq_xdp_locking_key();
        let Self { aq_vec, hw, .. } = self;
        for (i, v) in aq_vec.iter_mut().enumerate() {
            if idx.is_some_and(|x| x != i) {
                continue;
            }
            v.poll(ops, hw, AQ_NAPI_BUDGET, xdp, out);
        }
        Ok(())
    }
}

impl AqNic {
    /// A NIC for `board` over `hw` (`aq_pci_probe` after
    /// `aq_pci_probe_get_hw_by_id` and the `aq_hw_s` allocation).
    pub fn new(
        board: &'static AqBoardRevision,
        hw: AqHw,
        pdev: Option<AqPciDev>,
        irqvecs: u32,
    ) -> Self {
        let ndev = AqNdev::new();
        let mut inner = AqNicInner::new(hw, board.ops, irqvecs);
        inner.ifname = ndev.ifname.clone();
        Self {
            flags: AtomicU32::new(0),
            aq_hw_ops: board.ops,
            board,
            inner: IrqSafeSpinLock::new(inner),
            ndev,
            pdev,
            service_gen: AtomicU32::new(0),
            poll_gen: AtomicU32::new(0),
            timers: core::sync::atomic::AtomicBool::new(true),
            admin_up: core::sync::atomic::AtomicBool::new(false),
            admin_pending: core::sync::atomic::AtomicBool::new(false),
            admin_busy: core::sync::atomic::AtomicBool::new(false),
            rtnl: core::sync::atomic::AtomicBool::new(false),
            removed: core::sync::atomic::AtomicBool::new(false),
        }
    }

    /// `rtnl_lock()`, per device: the admin open/stop worker, the TC
    /// change, the PM callbacks, shutdown and remove serialise on it, as
    /// Linux runs `ndo_open` / `ndo_stop`, `ndo_setup_tc`,
    /// `aq_suspend_common` / `atl_resume_common` and `aq_nic_shutdown`
    /// under rtnl. Held across hardware bring-up (never across an
    /// `.await`); a waiter runs the sleep pumps. The NIC lock nests
    /// inside it.
    pub fn rtnl_lock(&self) -> RtnlGuard<'_> {
        while self
            .rtnl
            .compare_exchange(false, true, Ordering::AcqRel, Ordering::Acquire)
            .is_err()
        {
            narf_scheduler::sleep_pumps::run();
            core::hint::spin_loop();
        }
        RtnlGuard(&self.rtnl)
    }

    /// [`AqNic::rtnl_lock`], giving up after `ms` (the PM callbacks: a
    /// lock holder parked by the suspend fan-out must not hang it).
    pub fn rtnl_lock_timeout(&self, ms: u64) -> Option<RtnlGuard<'_>> {
        let try_lock = || {
            self.rtnl
                .compare_exchange(false, true, Ordering::AcqRel, Ordering::Acquire)
                .is_ok()
        };
        if try_lock()
            || narf_scheduler::responsive_spin_until(try_lock, narf_time::Deadline::after_ms(ms))
        {
            Some(RtnlGuard(&self.rtnl))
        } else {
            None
        }
    }

    /// Whether timer / admin work runs as tasks (off for fixtures).
    pub(crate) fn tasks_enabled(&self) -> bool {
        self.timers.load(Ordering::Acquire)
    }

    /// Take the NIC lock (see the module header).
    pub fn lock(&self) -> NicGuard<'_> {
        let nb = narf_scheduler::sleep_pumps::block_nested();
        NicGuard {
            g: self.inner.lock(),
            _nb: nb,
        }
    }

    /// `aq_utils_obj_test(&self->flags, mask)`.
    pub fn flags_test(&self, mask: u32) -> bool {
        self.flags.load(Ordering::Acquire) & mask != 0
    }

    /// `aq_utils_obj_set`.
    pub fn flags_set(&self, mask: u32) {
        self.flags.fetch_or(mask, Ordering::AcqRel);
    }

    /// `aq_utils_obj_clear`.
    pub fn flags_clear(&self, mask: u32) {
        self.flags.fetch_and(!mask, Ordering::AcqRel);
    }

    /// Propagate a latched surprise unplug from `hw.flags`
    /// (`AQ_HW_FLAG_ERR_UNPLUG`, set by an all-ones register read) to
    /// the NIC-side flags the consumers read (`AQ_NIC_FLAGS_IS_NOT_READY`
    /// in the service task, `is_live` in the controller table): the two
    /// flag words are separate atomics and nothing set the NIC-side bit,
    /// so carrier/TX stayed live on a gone device. Also marks the link
    /// down. `true` once unplugged (latched; never clears).
    pub fn sync_unplug(&self, inner: &AqNicInner) -> bool {
        if !inner.hw.flags_test(AQ_HW_FLAG_ERR_UNPLUG) {
            return self.flags_test(AQ_NIC_FLAG_ERR_UNPLUG);
        }
        self.flags_set(AQ_NIC_FLAG_ERR_UNPLUG | AQ_NIC_LINK_DOWN);
        true
    }

    /// `aq_nic_cfg_start` with the PCI function's IRQ type and the
    /// online CPU count (`num_online_cpus`).
    pub fn aq_nic_cfg_start(&self) {
        let irq_type = crate::pci::aq_pci_func_get_irq_type(self);
        let cpus = narf_lib::smp::online_count().max(1);
        let itr = crate::pci::aq_itr_params();
        let wired = crate::pci::irq_vectors_wired(self);
        self.lock().aq_nic_cfg_start(irq_type, cpus, itr, wired);
    }

    /// `aq_nic_ndev_init`.
    pub fn aq_nic_ndev_init(&self) {
        self.lock().aq_nic_ndev_init();
    }

    /// `aq_nic_ndev_register`: prepare the hardware, MACsec init, the
    /// permanent MAC (random when invalid), allocate `cfg.vecs`
    /// vectors, carrier off + TX disabled, `register_netdev`.
    pub fn aq_nic_ndev_register(self: &TcbArc<Self>) -> AqResult {
        if let Err(e) = self.aq_nic_ndev_prepare() {
            crate::macsec::aq_macsec_free(&mut self.lock());
            return Err(e);
        }
        crate::netdev::netif_carrier_off(self);
        crate::netdev::netif_tx_disable(self);
        let r = crate::netdev::register_netdev(self);
        if r.is_err() {
            crate::macsec::aq_macsec_free(&mut self.lock());
        } else {
            // ndev->macsec_ops (set by aq_macsec_init in Linux; NARF's
            // offload registry is keyed by the registered interface).
            crate::macsec::aq_macsec_register_ops(self);
        }
        r
    }

    /// The hardware half of `aq_nic_ndev_register` (everything before
    /// `netif_carrier_off` / `register_netdev`).
    pub fn aq_nic_ndev_prepare(&self) -> AqResult {
        // platform_get_ethdev_address (a side-effect-free Devicetree read,
        // done before the NIC lock).
        let fwnode_mac = crate::pci::platform_get_ethdev_address(self);
        {
            let mut g = self.lock();
            g.aq_nic_hw_prepare()?;
            // Linux ignores aq_macsec_init's result here.
            let _ = crate::macsec::aq_macsec_init(&mut g);
            let mac = match fwnode_mac {
                Some(addr) => addr,
                None => {
                    // If DT has none or an invalid one, ask device for MAC
                    // address.
                    let fw = g.hw.fw()?;
                    let addr = fw.get_mac_permanent(&mut g.hw)?;
                    if is_valid_ether_addr(&addr) && aq_nic_is_valid_ether_addr(&addr) {
                        addr
                    } else {
                        narf_net::netdev_warn!(g.ndev_name(), "MAC is invalid, will use random.");
                        eth_random_addr()
                    }
                }
            };
            g.ndev.dev_addr = mac;
            g.ndev.perm_addr = mac;
            let cfg = g.hw.cfg.clone();
            g.aq_vec.clear();
            for i in 0..cfg.vecs {
                g.aq_vec.push(AqVec::alloc(i, &cfg));
            }
            Ok(())
        }
    }

    /// `aq_nic_init`: D0, `hw_reset`, restore downshift / media detect,
    /// `hw_init` with the netdev MAC, the Atlantic TP PHY scan (+ the
    /// bad-PTP quirk), per-vector ring alloc + init, PTP init, carrier
    /// off. (The PTP state keeps a handle on the NIC — Linux's
    /// `container_of` from the PHC and the poll work — hence `Arc`.)
    pub fn aq_nic_init(self: &TcbArc<Self>) -> AqResult {
        {
            let mut g = self.lock();
            g.power_state = AQ_HW_POWER_STATE_D0;
            let ops = g.aq_hw_ops;
            ops.hw_reset(&mut g.hw)?;
            let ds = g.hw.cfg.downshift_counter;
            let _ = g.aq_nic_set_downshift(ds);
            let md = if g.hw.cfg.is_media_detect {
                AQ_HW_MEDIA_DETECT_CNT as i32
            } else {
                0
            };
            let _ = g.aq_nic_set_media_detect(md);
            let mac = g.ndev.dev_addr;
            ops.hw_init(&mut g.hw, &mac)?;

            if g.hw.is_chip_feature(ATL_HW_CHIP_ATLANTIC)
                && g.hw.caps().media_type == AQ_HW_MEDIA_TYPE_TP
            {
                g.hw.phy_id = HW_ATL_PHY_ID_MAX;
                let _ = crate::aq_phy::aq_phy_init(&mut g.hw);
                // Disable PTP where it is known to break the datapath.
                if g.hw.caps().quirks & AQ_NIC_QUIRK_BAD_PTP != 0
                    && g.hw.phy_id != HW_ATL_PHY_ID_MAX
                {
                    crate::aq_phy::aq_phy_disable_ptp(&mut g.hw);
                }
            }

            let cfg = g.hw.cfg.clone();
            // aq_ring_rx_alloc: `self->xdp_prog = aq_nic->xdp_prog`.
            let xdp_prog = g.xdp_prog.clone();
            let inner = &mut *g;
            let AqNicInner {
                aq_vec,
                aq_ring_tx,
                hw,
                ..
            } = inner;
            for (i, v) in aq_vec.iter_mut().enumerate() {
                v.ring_alloc_xdp(i as u32, &cfg, aq_ring_tx, xdp_prog.clone())?;
                // Linux ignores aq_vec_init's result here; NARF
                // propagates it: a vector whose rings did not initialise
                // must not come up with a dead RX path.
                v.init(ops, hw)?;
            }

            if g.hw.cfg.is_ptp {
                let irqvecs = g.irqvecs;
                // `irqvecs > AQ_HW_PTP_IRQS ? irqvecs - AQ_HW_PTP_IRQS : 0`
                let ptp_isr_vec = irqvecs.saturating_sub(AQ_HW_PTP_IRQS);
                crate::ptp::aq_ptp_init(&mut g, ptp_isr_vec, TcbArc::downgrade(self))?;
                crate::ptp::aq_ptp_ring_alloc(&mut g)?;
                crate::ptp::aq_ptp_ring_init(&mut g)?;
            }
        }
        crate::netdev::netif_carrier_off(self);
        Ok(())
    }

    /// `aq_nic_start`: multicast list + packet filter, start every
    /// vector, re-apply RX rules and VLAN filters, PTP ring start,
    /// loopback, `hw_start`, interrupt moderation; the service timer
    /// (first pass immediately); then either the polling timer or the
    /// per-vector IRQs (+ PTP and link IRQs, `hw_irq_enable`); real TX/RX
    /// queue counts per TC; TX queues on.
    pub fn aq_nic_start(self: &TcbArc<Self>) -> AqResult {
        let (is_polling, link_irq_vec, aq_vecs, tcs) = {
            let mut g = self.lock();
            let ops = g.aq_hw_ops;
            let ar = g.mc_list.ar;
            let count = g.mc_list.count;
            ops.hw_multicast_list_set(&mut g.hw, &ar, count)?;
            let pf = g.packet_filter;
            ops.hw_packet_filter_set(&mut g.hw, pf)?;
            {
                let AqNicInner { aq_vec, hw, .. } = &mut *g;
                for v in aq_vec.iter_mut() {
                    v.start(ops, hw)?;
                }
            }
            crate::filters::aq_reapply_rxnfc_all_rules(&mut g)?;
            crate::filters::aq_filters_vlans_update(&mut g)?;
            crate::ptp::aq_ptp_ring_start(&mut g)?;
            let _ = g.aq_nic_set_loopback();
            ops.hw_start(&mut g.hw)?;
            g.aq_nic_update_interrupt_moderation_settings()?;
            let cfg = &g.hw.cfg;
            (
                cfg.is_polling,
                cfg.link_irq_vec,
                g.aq_vecs(),
                u32::from(cfg.tcs),
            )
        };

        // napi_enable ran in aq_vec_start / aq_ptp_ring_start: each NAPI
        // instance's poll task (net_rx_action) serves that generation.
        self.aq_napi_start();

        // INIT_WORK + timer_setup + aq_nic_service_timer_cb().
        self.service_timer_start();

        if is_polling {
            self.polling_timer_start();
        } else {
            for i in 0..aq_vecs {
                let affinity = self
                    .lock()
                    .aq_vec
                    .get(i as usize)
                    .map(|v| v.affinity_mask());
                crate::pci::aq_pci_func_alloc_irq(
                    self,
                    i,
                    self.ifname(),
                    crate::pci::AqIrqHandler::Vec(i),
                    affinity,
                )?;
            }
            crate::ptp::aq_ptp_irq_alloc(self)?;
            if link_irq_vec != 0 {
                // request_threaded_irq(..., aq_linkstate_threaded_isr, ...)
                crate::pci::request_irq(self, link_irq_vec, crate::pci::AqIrqHandler::LinkState)?;
                self.lock().msix_entry_mask |= 1 << link_irq_vec;
            }
            let mut g = self.lock();
            let ops = g.aq_hw_ops;
            ops.hw_irq_enable(&mut g.hw, u64::from(AQ_CFG_IRQ_MASK))?;
        }

        {
            let mut g = self.lock();
            g.ndev.real_num_tx_queues = aq_vecs * tcs;
            g.ndev.real_num_rx_queues = aq_vecs * tcs;
            for i in 0..tcs as usize {
                if let Some(q) = g.ndev.tc_queue.get_mut(i) {
                    *q = (aq_vecs as u16, (aq_vecs as usize * i) as u16);
                }
            }
        }
        crate::netdev::netif_tx_start_all_queues(self);
        Ok(())
    }

    /// `aq_nic_stop`: TX off + carrier off, cancel the service timer,
    /// mask interrupts, stop polling (or free the IRQs), stop every
    /// vector and the PTP ring, `hw_stop`.
    pub fn aq_nic_stop(&self) -> AqResult {
        crate::netdev::netif_tx_disable(self);
        // timer_delete_sync + cancel_work_sync: the bump is checked
        // under the lock, and carrier changes after it are dropped.
        self.service_gen.fetch_add(1, Ordering::AcqRel);
        crate::netdev::netif_carrier_off(self);

        let napis: Vec<Arc<crate::vec::AqNapi>> = {
            let mut g = self.lock();
            let ops = g.aq_hw_ops;
            let _ = ops.hw_irq_disable(&mut g.hw, u64::from(AQ_CFG_IRQ_MASK));
            if g.hw.cfg.is_polling {
                self.poll_gen.fetch_add(1, Ordering::AcqRel);
            } else {
                crate::pci::aq_pci_func_free_irqs(self, &mut g);
            }
            crate::ptp::aq_ptp_irq_free(self, &g);
            let AqNicInner { aq_vec, hw, .. } = &mut *g;
            for v in aq_vec.iter_mut() {
                v.stop(ops, hw);
            }
            aq_vec.iter().map(|v| v.napi.clone()).collect()
        };
        // aq_vec_stop's napi_disable waits for a poll in flight; that pass
        // takes the NIC lock, so the wait runs without it. napi_hash_del.
        for napi in &napis {
            napi.napi_disable_sync();
            narf_net::netdev_genl::napi_del(napi.napi_id.swap(0, Ordering::AcqRel));
        }
        let ptp = {
            let mut g = self.lock();
            crate::ptp::aq_ptp_ring_stop(&mut g);
            g.aq_ptp.as_ref().map(|p| p.napi.clone())
        };
        if let Some(napi) = ptp {
            napi.napi_disable_sync();
            narf_net::netdev_genl::napi_del(napi.napi_id.swap(0, Ordering::AcqRel));
        }
        let mut g = self.lock();
        let ops = g.aq_hw_ops;
        ops.hw_stop(&mut g.hw)
    }

    /// `aq_nic_set_power`: tell the firmware the power state (and the
    /// MAC for WoL) when leaving D0 or when WoL is armed.
    pub fn aq_nic_set_power(&self) {
        let mut g = self.lock();
        if g.power_state != AQ_HW_POWER_STATE_D0 || g.hw.cfg.wol != 0 {
            if let Ok(fw) = g.hw.fw() {
                if fw.supports(FwOp::SetPower) {
                    let (ps, mac) = (g.power_state, g.ndev.dev_addr);
                    let _ = fw.set_power(&mut g.hw, ps, &mac);
                }
            }
        }
    }

    /// `aq_nic_deinit`: per-vector deinit + ring free, PTP teardown,
    /// then — when the device is still present and `link_down` — the
    /// firmware `deinit`.
    pub fn aq_nic_deinit(&self, link_down: bool) {
        let present = crate::pci::pci_device_is_present(self);
        let mut g = self.lock();
        for v in g.aq_vec.iter_mut() {
            v.deinit();
            v.ring_free();
        }
        g.aq_ring_tx = [None; AQ_HW_QUEUES];
        crate::ptp::aq_ptp_unregister(&mut g);
        crate::ptp::aq_ptp_ring_deinit(&mut g);
        crate::ptp::aq_ptp_ring_free(&mut g);
        crate::ptp::aq_ptp_free(&mut g);
        if present && link_down {
            if let Ok(fw) = g.hw.fw() {
                if fw.supports(FwOp::Deinit) {
                    let _ = fw.deinit(&mut g.hw);
                }
            }
        }
    }

    /// `aq_nic_free_vectors`.
    pub fn aq_nic_free_vectors(&self) {
        self.lock().aq_nic_free_vectors();
    }

    /// `aq_nic_shutdown`, under rtnl: detach, stop when running (a
    /// failed stop ends it there), deinit (link down unless WoL), set
    /// power. Returns nothing, as in Linux. rtnl is waited for at most
    /// a second: a holder the power-off parked must not keep the device
    /// from being quiesced.
    pub fn aq_nic_shutdown(&self) {
        let _rtnl = self.rtnl_lock_timeout(1000);
        crate::netdev::netif_device_detach(self);
        if crate::netdev::netif_running(self) && self.aq_nic_stop().is_err() {
            return;
        }
        let wol = self.lock().hw.cfg.wol;
        self.aq_nic_deinit(wol == 0);
        self.aq_nic_set_power();
    }

    // ── service timer / task ────────────────────────────────────────

    fn service_timer_start(self: &TcbArc<Self>) {
        let gen = self.service_gen.fetch_add(1, Ordering::AcqRel) + 1;
        if !self.timers.load(Ordering::Acquire) {
            return;
        }
        let nic = self.clone();
        narf_scheduler::spawn(async move {
            aq_nic_service_timer(nic, gen).await;
        });
    }

    /// `aq_nic_service_task` for generation `gen`: PTP service, the TX
    /// watchdog, then (when ready) link status, MACsec work, firmware
    /// statistics and the netdev counters. Returns `false` once the
    /// timer was deleted, the device was surprise-unplugged, or a
    /// watchdog reset restarted the device (which arms a fresh
    /// service generation).
    pub fn aq_nic_service_task(self: &TcbArc<Self>, gen: u32) -> bool {
        let (ev, unplugged, schedule, warned, reset) = {
            let mut g = self.lock();
            if self.service_gen.load(Ordering::Acquire) != gen {
                return false;
            }
            // Surprise unplug: propagate the hw latch, drop the carrier
            // (which stops TX) and stop the service timer — no further
            // PTP/watchdog/link/MACsec/firmware-mailbox work on a gone
            // device.
            if self.sync_unplug(&g) {
                (CarrierEvent::Off, true, Vec::new(), Vec::new(), false)
            } else {
                crate::ptp::aq_ptp_service_task(&mut g);
                if self.flags_test(AQ_NIC_FLAGS_IS_NOT_READY) {
                    return true;
                }
                let now_ms = narf_time::monotonic_ns() / 1_000_000;
                let (schedule, warned, reset) = g.aq_watchdog_check(now_ms);
                if reset {
                    (CarrierEvent::None, false, schedule, warned, true)
                } else {
                    let carrier_ok = crate::netdev::netif_carrier_ok(self);
                    // The link-status mailbox read may itself have
                    // latched the unplug; then no MACsec/firmware work
                    // follows.
                    let (ev, unplugged) = match g.aq_nic_update_link_status(&self.flags, carrier_ok)
                    {
                        Ok(ev) => (ev, false),
                        Err(_) if self.sync_unplug(&g) => (CarrierEvent::Off, true),
                        Err(_) => return true,
                    };
                    if !unplugged {
                        crate::macsec::aq_macsec_work(&mut g);
                        if let Ok(fw) = g.hw.fw() {
                            if fw.supports(FwOp::UpdateStats) {
                                let _ = fw.update_stats(&mut g.hw);
                            }
                        }
                        if let Some(s) = g.aq_nic_hw_stats() {
                            crate::netdev::aq_nic_update_ndev_stats(self, &s);
                        }
                    }
                    (ev, unplugged, schedule, warned, false)
                }
            }
        };
        for ring in &warned {
            narf_net::netdev_warn!(
                self.ifname(),
                "TX watchdog: ring {} stuck with pending TX{}",
                ring,
                if reset { ", resetting" } else { "" }
            );
        }
        for napi in &schedule {
            napi.napi_schedule();
        }
        if reset {
            // Close/open under rtnl, as an admin down/up would; the
            // stop bumps the service generation, so this timer ends
            // and the reopened device arms a fresh one.
            let _rtnl = self.rtnl_lock();
            if crate::netdev::netif_running(self) {
                let _ = crate::netdev::aq_ndev_close(self);
                let _ = crate::netdev::aq_ndev_open(self);
            }
            let mut g = self.lock();
            g.watchdog_resets += 1;
            g.tx_watch.clear();
            for v in g.aq_vec.iter_mut() {
                v.poll_errors = 0;
            }
            return false;
        }
        crate::netdev::apply_carrier_event(self, ev, || {
            self.service_gen.load(Ordering::Acquire) == gen
        });
        // `false` ends the service timer: an unplugged function never
        // comes back under this NIC object (remove/re-probe owns it).
        !unplugged
    }

    /// `aq_linkstate_threaded_isr`: `aq_nic_update_link_status` from the
    /// link vector (refresh + apply the carrier), then re-enable the link
    /// vector.
    pub fn aq_linkstate_threaded_isr(&self) {
        let ev = {
            let mut g = self.lock();
            if self.sync_unplug(&g) {
                // Gone: carrier off, and do not re-enable the link IRQ.
                CarrierEvent::Off
            } else {
                let carrier_ok = crate::netdev::netif_carrier_ok(self);
                let ev = g
                    .aq_nic_update_link_status(&self.flags, carrier_ok)
                    .unwrap_or(CarrierEvent::None);
                if self.sync_unplug(&g) {
                    CarrierEvent::Off
                } else {
                    let ops = g.aq_hw_ops;
                    let v = g.hw.cfg.link_irq_vec;
                    let _ = ops.hw_irq_enable(&mut g.hw, 1u64 << v);
                    ev
                }
            }
        };
        crate::netdev::apply_carrier_event(self, ev, || true);
    }

    // ── polling timer ───────────────────────────────────────────────

    fn polling_timer_start(self: &TcbArc<Self>) {
        let gen = self.poll_gen.fetch_add(1, Ordering::AcqRel) + 1;
        if !self.timers.load(Ordering::Acquire) {
            return;
        }
        let nic = self.clone();
        narf_scheduler::spawn(async move {
            aq_nic_polling_timer(nic, gen).await;
        });
    }

    /// `aq_nic_polling_timer_cb` for generation `gen`: `aq_vec_isr` on
    /// every vector (`napi_schedule`; the vector's poll task polls).
    /// `false` once the timer was deleted.
    pub async fn aq_nic_polling_timer_cb(&self, gen: u32) -> bool {
        let aq_vecs = self.lock().aq_vecs();
        for i in 0..aq_vecs {
            if self.poll_gen.load(Ordering::Acquire) != gen {
                return false;
            }
            crate::vec::aq_vec_isr(self, i).await;
        }
        self.poll_gen.load(Ordering::Acquire) == gen
    }

    /// One NAPI pass of vector `idx`: `aq_vec_poll` with
    /// `NAPI_POLL_WEIGHT` under the lock, then the frames go to the
    /// stack (`napi_gro_receive`) with the lock released. `true` when the
    /// pass used its whole budget, so NAPI polls again.
    pub fn aq_vec_napi_poll(&self, idx: usize) -> bool {
        self.aq_vec_napi_poll_work(idx) >= AQ_NAPI_BUDGET
    }

    /// Start the poll task of every enabled NAPI instance — the vectors'
    /// and the PTP one ([`crate::vec::aq_napi_poll_task`]). Fixtures without
    /// tasks poll by hand.
    fn aq_napi_start(self: &TcbArc<Self>) {
        if !self.tasks_enabled() {
            return;
        }
        let (vecs, ptp) = {
            let g = self.lock();
            let vecs: Vec<_> = g
                .aq_vec
                .iter()
                .map(|v| (v.napi.clone(), v.napi.generation(), v.aq_ring_param.cpu))
                .collect();
            (vecs, crate::ptp::aq_ptp_napi(&g))
        };
        let ifname = self.ifname();
        let online = narf_lib::smp::online_count().max(1);
        for (i, (napi, gen, cpu)) in vecs.into_iter().enumerate() {
            // napi_enable → napi_hash_add: the instance's napi_id.
            napi.napi_id
                .store(narf_net::netdev_genl::napi_add(ifname), Ordering::Release);
            // NAPI polls on the CPU that took the vector's interrupt: where
            // the interrupt core placed it (`aq_pci_func_alloc_irq` only
            // hints `aq_ring_param.cpu`). Polled (no vector), on
            // `aq_ring_param.cpu` when it is online.
            let cpu = self
                .pdev
                .as_ref()
                .and_then(|p| p.pci_irq_vector(i as u32))
                .and_then(narf_interrupts::affinity::irq_effective_cpu)
                .map_or(if cpu < online { cpu } else { 0 }, |c| c as u32);
            let nic = self.clone();
            let n = napi.clone();
            let deferral = narf_net::napi::rx_deferral_spec(cpu);
            let has_deferral = deferral.is_some();
            narf_scheduler::spawn_with_spec(
                async move {
                    crate::vec::aq_napi_poll_task(n, gen, has_deferral, || {
                        nic.aq_vec_napi_poll_work(i)
                    })
                    .await;
                },
                narf_net::napi::rx_pump_spec(cpu),
            );
            if let Some(spec) = deferral {
                let nic = self.clone();
                narf_scheduler::spawn_with_spec(
                    async move {
                        crate::vec::aq_napi_deferral_task(napi, gen, || {
                            nic.aq_vec_napi_poll_work(i)
                        })
                        .await;
                    },
                    spec,
                );
            }
        }
        if let Some((napi, gen, vector)) = ptp {
            // aq_ptp_ring_start's napi_enable → napi_hash_add.
            napi.napi_id
                .store(narf_net::netdev_genl::napi_add(ifname), Ordering::Release);
            let nic = self.clone();
            let n = napi.clone();
            // On the CPU of the PTP vector, which `aq_ptp_irq_alloc` requires.
            let cpu = self
                .pdev
                .as_ref()
                .and_then(|p| p.pci_irq_vector(vector))
                .and_then(narf_interrupts::affinity::irq_effective_cpu)
                .map_or(0, |c| c as u32);
            let deferral = narf_net::napi::rx_deferral_spec(cpu);
            let has_deferral = deferral.is_some();
            narf_scheduler::spawn_with_spec(
                async move {
                    crate::vec::aq_napi_poll_task(n, gen, has_deferral, || {
                        crate::ptp::aq_ptp_napi_poll_work(&nic)
                    })
                    .await;
                },
                narf_net::napi::rx_pump_spec(cpu),
            );
            if let Some(spec) = deferral {
                let nic = self.clone();
                narf_scheduler::spawn_with_spec(
                    async move {
                        crate::vec::aq_napi_deferral_task(napi, gen, || {
                            crate::ptp::aq_ptp_napi_poll_work(&nic)
                        })
                        .await;
                    },
                    spec,
                );
            }
        }
    }

    /// [`AqNic::aq_vec_napi_poll`]'s `work_done`. The XDP receive path runs
    /// each verdict inside the clean loop under the NIC lock; what it queued
    /// (redirects for `xdp_do_flush`, the ring consumers' copies) goes out
    /// once the lock is released, before the stack gets the pass's skbs.
    pub fn aq_vec_napi_poll_work(&self, idx: usize) -> i32 {
        let mut frames = Vec::new();
        // aq_xdp_locking_key: the XDP receive path while any Atlantic
        // device has a program.
        let xdp = crate::netdev::aq_xdp_locking_key();
        let mut xout = crate::ring::AqXdpOut::default();
        let (mirror_all, mirror_queues) = if xdp {
            crate::netdev::aq_ndev_mirror_mask(self)
        } else {
            (false, 0)
        };
        let iface = self.ndev.ifname.get();
        let pass = {
            let mut g = self.lock();
            let ops = g.aq_hw_ops;
            let AqNicInner { aq_vec, hw, .. } = &mut *g;
            let Some(v) = aq_vec.get_mut(idx) else {
                return 0;
            };
            let mut env = crate::vec::AqXdpEnv {
                iface,
                mirror_all,
                mirror_queues,
                out: &mut xout,
            };
            v.poll_clean(ops, hw, AQ_NAPI_BUDGET, xdp, &mut frames, Some(&mut env))
        };
        // TX: the queues the clean woke, and senders whose bytes completed.
        crate::netdev::aq_ndev_tx_wakeups(self, idx);
        // Linux runs xdp_do_flush and napi_gro_receive inside the clean,
        // before the refill: the stack gets the frames (and lets go of their
        // pages) first, so the refill reuses what it freed.
        crate::netdev::aq_ndev_xdp_finish(self, xout);
        crate::netdev::aq_ndev_rx(self, frames);
        let mut g = self.lock();
        let ops = g.aq_hw_ops;
        let AqNicInner { aq_vec, hw, .. } = &mut *g;
        match aq_vec.get_mut(idx) {
            Some(v) => v.poll_refill(ops, hw, AQ_NAPI_BUDGET, pass),
            None => pass.work_done,
        }
    }

    // ── TX ──────────────────────────────────────────────────────────

    /// `aq_nic_xmit`: the ring for `queue_mapping` (`vec = q % vecs`,
    /// `tc = q / vecs`); a frame needing more than `AQ_CFG_SKB_FRAGS_MAX`
    /// descriptors is dropped (`NETDEV_TX_OK`); update the queue state
    /// (`aq_ring_update_queue_state`, which may stop the ring's
    /// `netdev_queue`); busy while the DMA_NET loopback is on or the
    /// queue is stopped; map the frame (an owned frame in place, a lent
    /// one copied) and `hw_ring_tx_xmit`. `Err(TxRingFull)` is
    /// `NETDEV_TX_BUSY`; a request the frame contract does not allow
    /// (a VLAN tag with insertion off, SCTP CRC) is refused. The skb is
    /// consumed on every path, as in Linux.
    pub fn aq_nic_xmit(
        &self,
        skb: AqSkb<'_>,
        meta: &narf_net::TxMeta,
        queue_mapping: u32,
    ) -> AqResult {
        self.aq_nic_xmit_skb(skb, meta, queue_mapping)
            .map_err(|(e, _)| e)
    }

    /// [`Self::aq_nic_xmit`] handing the skb back with `NETDEV_TX_BUSY`
    /// (`Err((TxRingFull, Some(skb)))`), so the qdisc can requeue it
    /// (`dev_requeue_skb`): a missing ring, the DMA_NET loopback, a stopped
    /// queue, or a map that failed.
    // NETDEV_TX_BUSY hands the skb back by value for the qdisc's requeue
    // (`dev_requeue_skb`); boxing it would allocate on the busy path.
    #[allow(clippy::result_large_err)]
    pub fn aq_nic_xmit_skb<'a>(
        &self,
        skb: AqSkb<'a>,
        meta: &narf_net::TxMeta,
        queue_mapping: u32,
    ) -> Result<(), (NicError, Option<AqSkb<'a>>)> {
        let frame = skb.bytes();
        if frame.is_empty() {
            return Err((NicError::FrameTooLong, None));
        }
        let mut g = self.lock();
        if self.sync_unplug(&g) {
            // TX-stop on a gone device: drop, do not requeue.
            return Err((NicError::Unplugged, None));
        }
        let cfg = &g.hw.cfg;
        if meta.vlan_tag.is_some() && !cfg.is_vlan_tx_insert {
            return Err((NicError::Invalid, None));
        }
        if meta.csum_l4 == Some(narf_net::L4CsumKind::Sctp) {
            return Err((NicError::NotSupported, None));
        }
        let vecs = cfg.vecs.max(1);
        let vec = queue_mapping % vecs;
        let tc = queue_mapping / vecs;
        let idx = cfg.tcvec2ring(tc, vec) as usize;
        // skb_shinfo(skb)->nr_frags + 1.
        let frags = aq_tx_chunks(frame.len());
        let loopback_dma_net = cfg.priv_flags & (1 << AQ_HW_LOOPBACK_DMA_NET) != 0;
        let cfg = cfg.clone();
        let Some((v, t)) = g.aq_ring_tx.get(idx).copied().flatten() else {
            return Err((NicError::TxRingFull, Some(skb)));
        };
        if frags > AQ_CFG_SKB_FRAGS_MAX {
            // dev_kfree_skb_any: dropped, reported sent.
            return Ok(());
        }
        let ops = g.aq_hw_ops;
        let AqNicInner { aq_vec, hw, .. } = &mut *g;
        let Some(ring) = aq_vec
            .get_mut(v as usize)
            .and_then(|v| v.tx.get_mut(t as usize))
        else {
            return Err((NicError::TxRingFull, Some(skb)));
        };
        ring.update_queue_state();
        if loopback_dma_net {
            return Err((NicError::TxRingFull, Some(skb)));
        }
        // Above status update may stop the queue. Check this.
        if ring.queue_stopped() {
            return Err((NicError::TxRingFull, Some(skb)));
        }
        let tstamp = skb.tx_tstamp().cloned();
        let mapped = aq_nic_map_skb_from(&cfg, ring, skb, meta);
        // skb_tx_timestamp(skb), whatever the map did.
        if let Some(t) = tstamp {
            t.skb_tx_timestamp();
        }
        let frags = match mapped {
            Ok(frags) => frags,
            Err(skb) => return Err((NicError::TxRingFull, Some(skb))),
        };
        if frags == 0 {
            return Err((NicError::TxRingFull, None));
        }
        let _ = AQ_VEC_TX_ID;
        ops.hw_ring_tx_xmit(hw, ring, frags).map_err(|e| (e, None))
    }

    /// `aq_nic_xmit_xdpf(aq_nic, tx_ring, xdpf)` for an `ndo_xdp_xmit`
    /// frame on the TX ring with hardware index `ring_idx`, under the NIC
    /// lock (`__netif_tx_lock`): busy beyond `AQ_CFG_SKB_FRAGS_MAX`
    /// descriptors (head + frags) or on a stopped queue, else
    /// `aq_nic_map_xdp` (the frame is another device's, so NARF copies it
    /// into one coherent buffer, keeping Linux's descriptor split: the head,
    /// then each frag in `AQ_CFG_TX_FRAME_MAX` pieces) + `hw_ring_tx_xmit`,
    /// whose own result is not `NETDEV_TX_BUSY` and so counts as sent.
    pub fn aq_nic_xmit_xdpf(
        &self,
        ring_idx: u32,
        xdpf: &narf_net::bypass::classifier::XdpFrame<'_>,
    ) -> AqResult {
        let frags = 1 + xdpf.frags().len() as u32;
        if frags > AQ_CFG_SKB_FRAGS_MAX || xdpf.is_empty() {
            return Err(NicError::TxRingFull);
        }
        let mut g = self.lock();
        let Some((v, t)) = g.aq_ring_tx.get(ring_idx as usize).copied().flatten() else {
            return Err(NicError::TxRingFull);
        };
        let ops = g.aq_hw_ops;
        let AqNicInner { aq_vec, hw, .. } = &mut *g;
        let Some(ring) = aq_vec
            .get_mut(v as usize)
            .and_then(|v| v.tx.get_mut(t as usize))
        else {
            return Err(NicError::TxRingFull);
        };
        ring.update_queue_state();
        // Above status update may stop the queue. Check this.
        if ring.queue_stopped() {
            return Err(NicError::TxRingFull);
        }
        let bytes = xdpf.to_vec();
        let Some(buf) = aq_tx_copy(ring.dma.as_ref(), &bytes) else {
            return Err(NicError::TxRingFull);
        };
        let base = buf.dma_addr().raw();
        let mut segs = [(0u64, 0u32); 1 + narf_net::bypass::xdp_buff::XDP_MAX_FRAGS];
        segs[0] = (base, xdpf.data.len() as u32);
        let mut off = xdpf.data.len() as u64;
        for (seg, f) in segs[1..].iter_mut().zip(xdpf.frags()) {
            *seg = (base + off, f.len() as u32);
            off += f.len() as u64;
        }
        let frags = aq_nic_map_xdp(
            ring,
            &segs[..frags as usize],
            crate::ring::AqTxData::Xdpf(buf),
            bytes.len() as u32,
        );
        if frags == 0 {
            return Err(NicError::TxRingFull);
        }
        let _ = ops.hw_ring_tx_xmit(hw, ring, frags);
        Ok(())
    }

    /// `aq_nic_xmit_xdpf(aq_nic, tx_ring, xdpf)` for a frame handed over
    /// (`ndo_xdp_xmit` of an `xdp_frame` another device converted): busy
    /// beyond `AQ_CFG_SKB_FRAGS_MAX` descriptors or on a stopped queue
    /// (`aq_ring_update_queue_state` first), else `aq_nic_map_xdp` over the
    /// destination's mapped storage (foreign/CPU-only input is copied) and
    /// `hw_ring_tx_xmit`. The TX ring holds the frame until
    /// `aq_ring_tx_clean` returns it (`xdp_return_frame_rx_napi`); a busy
    /// frame comes back to the caller.
    pub fn aq_nic_xmit_xdpf_frame(
        &self,
        ring_idx: u32,
        xdpf: narf_net::bypass::classifier::XdpFrameBuf,
    ) -> Result<(), narf_net::bypass::classifier::XdpFrameBuf> {
        #[cfg(feature = "builtin")]
        let xdpf = {
            use narf_net::bypass::classifier::{XdpFrameBuf, XdpFrameSeg, XdpMemType};
            let dma = crate::ring::ring_dev(&self.lock().hw.cfg).clone();
            let prefix = xdpf.headroom as usize + narf_net::bypass::xdp_buff::XDP_FRAME_SIZE;
            let Some(bytes) = prefix.checked_add(xdpf.len()) else {
                return Err(xdpf);
            };
            let Ok(mut buffer) = dma.alloc_coherent(bytes, narf_driver_runtime::DomainId::DRIVER_0)
            else {
                return Err(xdpf);
            };
            let metadata = xdpf.meta();
            buffer.as_mut_slice()[prefix - metadata.len()..prefix].copy_from_slice(metadata);
            let view = xdpf.view();
            let mut at = prefix;
            for part in core::iter::once(view.data).chain(view.frags().iter().copied()) {
                buffer.as_mut_slice()[at..at + part.len()].copy_from_slice(part);
                at += part.len();
            }
            let data = XdpFrameSeg {
                cpu: buffer.cpu_mut_ptr_at::<u8>(prefix as u64) as usize,
                dma: buffer.dma_addr_at(prefix as u64).raw(),
                len: xdpf.len() as u32,
            };
            // SAFETY: fresh owned buffer contains the initialized headroom,
            // metadata and every payload byte; it lives through TX completion.
            unsafe {
                XdpFrameBuf::from_clone(
                    data,
                    xdpf.headroom,
                    xdpf.metasize,
                    buffer.len() as u32,
                    XdpMemType::PageOrder0,
                    xdpf.dev_rx,
                    alloc::boxed::Box::new(buffer),
                )
            }
        };
        let frags = 1 + xdpf.frag_segs().len() as u32;
        if frags > AQ_CFG_SKB_FRAGS_MAX || xdpf.is_empty() {
            return Err(xdpf);
        }
        let mut g = self.lock();
        let Some((v, t)) = g.aq_ring_tx.get(ring_idx as usize).copied().flatten() else {
            return Err(xdpf);
        };
        let ops = g.aq_hw_ops;
        let AqNicInner { aq_vec, hw, .. } = &mut *g;
        let Some(ring) = aq_vec
            .get_mut(v as usize)
            .and_then(|v| v.tx.get_mut(t as usize))
        else {
            return Err(xdpf);
        };
        ring.update_queue_state();
        // Above status update may stop the queue. Check this.
        if ring.queue_stopped() {
            return Err(xdpf);
        }
        let mut segs = [(0u64, 0u32); 1 + narf_net::bypass::xdp_buff::XDP_MAX_FRAGS];
        for (seg, f) in segs
            .iter_mut()
            .zip(core::iter::once(xdpf.data_seg()).chain(xdpf.frag_segs().iter().copied()))
        {
            *seg = (f.dma, f.len);
        }
        let total = xdpf.len() as u32;
        let n = aq_nic_map_xdp(
            ring,
            &segs[..frags as usize],
            crate::ring::AqTxData::XdpFrame(xdpf),
            total,
        );
        if n == 0 {
            return Ok(());
        }
        let _ = ops.hw_ring_tx_xmit(hw, ring, n);
        Ok(())
    }

    /// `aq_xdp_xmit` for frames handed over: each on the TC-0 ring of
    /// vector `cpu % vecs` ([`Self::aq_nic_xmit_xdpf_frame`]); a busy frame
    /// is returned (dropped) here. Returns `num_frames - drop`, as Linux
    /// does (whose caller then frees the *last* `drop` frames — here the
    /// driver already gave back exactly the ones it did not take).
    pub fn aq_xdp_xmit_frames(
        &self,
        frames: Vec<narf_net::bypass::classifier::XdpFrameBuf>,
    ) -> u32 {
        let cpu = narf_lib::percpu::current_cpu() as u32;
        let idx = {
            let g = self.lock();
            let cfg = &g.hw.cfg;
            cfg.tcvec2ring(0, cpu % cfg.vecs.max(1))
        };
        let n = frames.len() as u32;
        let mut drop = 0u32;
        for f in frames {
            if let Err(busy) = self.aq_nic_xmit_xdpf_frame(idx, f) {
                busy.xdp_return_frame();
                drop += 1;
            }
        }
        n - drop
    }

    /// `aq_xdp_xmit` (`ndo_xdp_xmit`, reached through the bypass
    /// classifier's `xdp_do_flush`): every frame on the TC-0 ring of
    /// vector `cpu % vecs`; returns the frames taken (those not
    /// `NETDEV_TX_BUSY`).
    pub fn aq_xdp_xmit(&self, frames: &[narf_net::bypass::classifier::XdpFrame<'_>]) -> u32 {
        let cpu = narf_lib::percpu::current_cpu() as u32;
        let idx = {
            let g = self.lock();
            let cfg = &g.hw.cfg;
            cfg.tcvec2ring(0, cpu % cfg.vecs.max(1))
        };
        let mut drop = 0u32;
        for f in frames {
            if self.aq_nic_xmit_xdpf(idx, f).is_err() {
                drop += 1;
            }
        }
        frames.len() as u32 - drop
    }

    // ── fixture accessors ───────────────────────────────────────────

    /// Run `f` on vector 0's tc-0 TX (`tx = true`) or RX ring.
    pub(crate) fn with_ring0<R>(
        &self,
        tx: bool,
        f: impl FnOnce(&mut crate::ring::AqRing) -> R,
    ) -> Option<R> {
        let mut g = self.lock();
        let v = g.aq_vec.get_mut(0)?;
        let r = if tx {
            v.tx.get_mut(0)?
        } else {
            v.rx.get_mut(0)?
        };
        Some(f(r))
    }

    /// The PCI address this controller was probed at.
    pub(crate) fn pci_addr(&self) -> Option<narf_bus::BusAddr> {
        self.pdev.as_ref().map(|p| p.device.addr)
    }

    /// The published interface name (`""` before registration).
    pub fn ifname(&self) -> &'static str {
        self.ndev.ifname.get()
    }

    // ── mqprio ──────────────────────────────────────────────────────

    /// `aq_nic_setup_tc_mqprio` (under rtnl, as `ndo_setup_tc` runs): nothing
    /// to do for the current TC count or a delete while QoS is off;
    /// otherwise `dev_close` a running device, set `tcs` (0 → 1), the
    /// prio → TC map (given, or the default `tcs * i / 8`), `is_qos`,
    /// `is_ptp` (PTP needs `tcs <= AQ_HW_PTP_TC`; "PTP is auto disabled
    /// due to requested TC count"), `netdev_set_num_tc`, recompute the
    /// vectors (reallocating when the count changed; a failure returns
    /// with the device closed) and `dev_open` it again.
    pub fn aq_nic_setup_tc_mqprio(
        self: &TcbArc<Self>,
        tcs: u32,
        prio_tc_map: Option<[u8; 8]>,
    ) -> AqResult {
        {
            let g = self.lock();
            // If already the same configuration or disable request (tcs
            // is 0) and we already is disabled.
            if tcs == u32::from(g.hw.cfg.tcs) || (tcs == 0 && !g.hw.cfg.is_qos) {
                return Ok(());
            }
        }
        let _rtnl = self.rtnl_lock();
        let ndev_running = crate::netdev::netif_running(self);
        if ndev_running {
            crate::netdev::dev_close(self);
        }
        {
            let mut g = self.lock();
            let prev_vecs = g.hw.cfg.vecs;
            let cfg = &mut g.hw.cfg;
            cfg.tcs = tcs as u8;
            if cfg.tcs == 0 {
                cfg.tcs = 1;
            }
            match prio_tc_map {
                Some(m) => cfg.prio_tc_map = m,
                None => {
                    for i in 0..cfg.prio_tc_map.len() {
                        cfg.prio_tc_map[i] = (u32::from(cfg.tcs) * i as u32 / 8) as u8;
                    }
                }
            }
            cfg.is_qos = tcs != 0;
            cfg.is_ptp = u32::from(cfg.tcs) <= AQ_HW_PTP_TC;
            if !cfg.is_ptp {
                narf_net::netdev_warn!(
                    g.ndev_name(),
                    "{}",
                    "PTP is auto disabled due to requested TC count."
                );
            }
            // netdev_set_num_tc.
            g.ndev.num_tc = g.hw.cfg.tcs;
            // Changing the number of TCs might change the number of vectors.
            let cpus = narf_lib::smp::online_count().max(1);
            g.aq_nic_cfg_update_num_vecs(cpus);
            if prev_vecs != g.hw.cfg.vecs {
                g.aq_nic_realloc_vectors()?;
            }
        }
        if ndev_running {
            crate::netdev::dev_open(self)?;
        }
        Ok(())
    }

    /// Fixtures: do not spawn the timer tasks on start.
    pub(crate) fn disable_timer_tasks(&self) {
        self.timers.store(false, Ordering::Release);
    }

    /// Whether timer / work tasks may be spawned (fixtures turn this
    /// off; lane ptp's poll-sync work honours it too).
    pub(crate) fn timer_tasks_enabled(&self) -> bool {
        self.timers.load(Ordering::Acquire)
    }

    /// The current generation of the service timer (tests).
    pub fn service_generation(&self) -> u32 {
        self.service_gen.load(Ordering::Acquire)
    }

    /// The current generation of the polling timer (tests).
    pub fn polling_generation(&self) -> u32 {
        self.poll_gen.load(Ordering::Acquire)
    }
}

/// `aq_nic_service_timer_cb` + `aq_nic_service_task`: run now, then
/// every `AQ_CFG_SERVICE_TIMER_INTERVAL` until stopped.
async fn aq_nic_service_timer(nic: TcbArc<AqNic>, gen: u32) {
    loop {
        if !nic.aq_nic_service_task(gen) {
            return;
        }
        narf_time::sleep_ms(u64::from(crate::hw::AQ_CFG_SERVICE_TIMER_INTERVAL)).await;
    }
}

/// `polling_timer`: armed `AQ_CFG_POLLING_TIMER_INTERVAL` after start,
/// then `aq_nic_polling_timer_cb` + re-arm every interval until stopped.
async fn aq_nic_polling_timer(nic: TcbArc<AqNic>, gen: u32) {
    loop {
        narf_time::sleep_ms(u64::from(crate::hw::AQ_CFG_POLLING_TIMER_INTERVAL)).await;
        if !nic.aq_nic_polling_timer_cb(gen).await {
            return;
        }
    }
}

// ── aq_nic_map_skb / aq_nic_map_xdp ─────────────────────────────────

/// What `aq_nic_map_skb` reads off the skb: `skb->protocol` (the outer
/// ethertype), `ip_hdr(skb)->version`, the L4 protocol
/// (`ip_hdr()->protocol` / `ipv6_hdr()->nexthdr`),
/// `skb_network_header_len` and `tcp_hdrlen`.
#[derive(Copy, Clone, Debug, Default, PartialEq, Eq)]
pub struct AqSkbInfo {
    pub protocol: u16,
    /// `skb_network_header(skb) - skb_mac_header(skb)` (`len_l2`): 14,
    /// plus 4 per inline 802.1Q / 802.1ad tag.
    pub network_offset: u8,
    pub ipver: u8,
    pub l4proto: u8,
    pub network_header_len: u8,
    pub tcp_hdrlen: u8,
}

/// `ETH_P_IP`, `ETH_P_IPV6`, `ETH_P_8021Q`, `ETH_P_8021AD`.
pub const ETH_P_IP: u16 = 0x0800;
pub const ETH_P_IPV6: u16 = 0x86DD;
pub const ETH_P_8021Q: u16 = 0x8100;
pub const ETH_P_8021AD: u16 = 0x88A8;
/// `IPPROTO_TCP` / `IPPROTO_UDP`.
pub const IPPROTO_TCP: u8 = 6;
pub const IPPROTO_UDP: u8 = 17;

/// Parse the headers `aq_nic_map_skb` reads. The network header sits
/// after the Ethernet header (and an inline 802.1Q / 802.1ad tag).
pub fn aq_skb_info(frame: &[u8]) -> AqSkbInfo {
    let mut info = AqSkbInfo {
        network_offset: ETH_HLEN as u8,
        ..AqSkbInfo::default()
    };
    if frame.len() < 14 {
        return info;
    }
    info.protocol = u16::from_be_bytes([frame[12], frame[13]]);
    let mut nh = 14usize;
    let mut proto = info.protocol;
    while matches!(proto, ETH_P_8021Q | ETH_P_8021AD) {
        let Some(tagged) = frame.get(nh + 2..nh + 4) else {
            break;
        };
        proto = u16::from_be_bytes([tagged[0], tagged[1]]);
        nh += 4;
    }
    info.network_offset = nh as u8;
    let Some(&v) = frame.get(nh) else {
        return info;
    };
    info.ipver = v >> 4;
    match info.ipver {
        4 => {
            info.network_header_len = (v & 0xF) * 4;
            info.l4proto = frame.get(nh + 9).copied().unwrap_or(0);
        }
        6 => {
            info.network_header_len = 40;
            info.l4proto = frame.get(nh + 6).copied().unwrap_or(0);
        }
        _ => return info,
    }
    let th = nh + usize::from(info.network_header_len);
    if let Some(&doff) = frame.get(th + 12) {
        info.tcp_hdrlen = (doff >> 4) * 4;
    }
    info
}

/// The data descriptors a linear frame of `len` bytes needs: the head
/// and the rest in `AQ_CFG_TX_FRAME_MAX` pieces (`nr_frags + 1`).
pub fn aq_tx_chunks(len: usize) -> u32 {
    let max = AQ_CFG_TX_FRAME_MAX as usize;
    core::cmp::max(1, len.div_ceil(max)) as u32
}

/// The skb `aq_nic_xmit` / `aq_nic_map_skb` map: an owned frame (the
/// owned-frame send hook, `try_xmit`), whose DMA buffer is mapped in
/// place, or a frame the copy send hook lends, which is copied.
#[derive(Debug)]
pub enum AqSkb<'a> {
    Lent(&'a [u8]),
    Owned(narf_lib::tcb_arena::TcbBox<narf_net::Frame>),
}

impl AqSkb<'_> {
    /// `skb->data` .. `skb->len`.
    pub fn bytes(&self) -> &[u8] {
        match self {
            AqSkb::Lent(b) => b,
            AqSkb::Owned(f) => f.payload(),
        }
    }

    /// The sender's timestamp request (`SKBTX_HW_TSTAMP` /
    /// `SKBTX_SW_TSTAMP` with the skb's lifetime); a lent frame has none.
    pub fn tx_tstamp(&self) -> Option<&alloc::sync::Arc<narf_net::raw_sock::TxTstamp>> {
        match self {
            AqSkb::Lent(_) => None,
            AqSkb::Owned(f) => f.tx_tstamp(),
        }
    }

    /// `SKBTX_HW_TSTAMP`: the stack's hardware TX timestamp request
    /// (`TxTiming::timestamp_cookie`); a lent frame carries none.
    pub fn timestamp_cookie(&self) -> Option<u64> {
        match self {
            AqSkb::Lent(_) => None,
            AqSkb::Owned(f) => f.tx_timing().timestamp_cookie,
        }
    }

    /// `skb->priority`: what the sending socket set (`SO_PRIORITY`,
    /// carried as `TxTiming::queue`), else 0.
    pub fn priority(&self) -> u32 {
        match self {
            AqSkb::Lent(_) => 0,
            AqSkb::Owned(f) => f.tx_timing().queue.map_or(0, u32::from),
        }
    }
}

/// `dma_map_single(aq_nic_get_dev(aq_nic), ..)`: NARF copies the lent
/// frame into a coherent buffer of the ring's device
/// (`dma_alloc_coherent`: its coherent mask, its pool when not coherent;
/// a fixture ring without a device takes plain coherent memory).
fn aq_tx_copy(
    dev: Option<&crate::os::narf_io::DmaDevice>,
    frame: &[u8],
) -> Option<narf_driver_runtime::DmaBuffer> {
    let len = frame.len().max(1);
    let buf = match dev {
        Some(dev) => crate::os::narf_io::dma_alloc_coherent(
            dev,
            len,
            narf_driver_runtime::DomainId::DRIVER_0,
        )
        .ok()?,
        None => crate::os::narf_io::dma_alloc_coherent(
            &crate::os::narf_io::DmaDevice::coherent(),
            len,
            narf_driver_runtime::DomainId::DRIVER_0,
        )
        .ok()?,
    };
    // SAFETY: `buf` is a fresh coherent buffer of at least `frame.len()`
    // bytes nobody else references yet.
    unsafe {
        core::ptr::copy_nonoverlapping(frame.as_ptr(), buf.cpu_mut_ptr::<u8>(), frame.len());
    }
    core::sync::atomic::compiler_fence(Ordering::SeqCst);
    Some(buf)
}

/// Fill the data descriptors of a copied packet from slot `dx` on: the
/// head (`len_pkt`, SOP) and the `AQ_CFG_TX_FRAME_MAX` pieces after it,
/// then point the first buffer at the EOP and hold the packet there.
/// Returns the descriptors used and the first data slot.
fn aq_map_data(
    ring: &mut crate::ring::AqRing,
    dx: u32,
    buf: narf_driver_runtime::DmaBuffer,
    len: usize,
    xdp: bool,
) -> (u32, u32) {
    let base = buf.dma_addr().raw();
    let data = if xdp {
        crate::ring::AqTxData::Xdpf(buf)
    } else {
        crate::ring::AqTxData::Skb(buf)
    };
    aq_map_data_at(ring, dx, base, data, len)
}

/// [`aq_map_data`] for a packet of `len` bytes at DMA address `base`,
/// held on its EOP as `data`.
fn aq_map_data_at(
    ring: &mut crate::ring::AqRing,
    mut dx: u32,
    base: u64,
    data: crate::ring::AqTxData,
    len: usize,
) -> (u32, u32) {
    let max = AQ_CFG_TX_FRAME_MAX as usize;
    let head = len.min(max);
    let first = dx;
    {
        let b = &mut ring.buff_ring[dx as usize];
        b.len = head as u16;
        b.pa = base;
        b.len_pkt = len as u32;
        b.is_sop = true;
        b.is_mapped = true;
    }
    let mut ret = 1u32;
    let mut off = head;
    while off < len {
        let buff_size = (len - off).min(max);
        dx = ring.next_dx(dx);
        let b = &mut ring.buff_ring[dx as usize];
        b.clear_flags();
        b.len = buff_size as u16;
        b.pa = base + off as u64;
        b.is_mapped = true;
        b.eop_index = 0xFFFF;
        off += buff_size;
        ret += 1;
    }
    ring.buff_ring[first as usize].eop_index = dx as u16;
    ring.buff_ring[dx as usize].is_eop = true;
    ring.set_tx_buf(
        dx,
        crate::ring::AqTxBuf {
            data,
            len: len as u32,
        },
    );
    (ret, first)
}

/// `aq_nic_map_skb`: fill `buff_ring` from `sw_tail` for one frame — a
/// context buffer first when the frame needs LSO (`TxMeta::tso_mss`:
/// MSS, L2/L3/L4 lengths, TCP or UDP, IPv6) or a VLAN tag
/// (`cfg.is_vlan_tx_insert` and `TxMeta::vlan_tag`), then the data
/// buffers (SOP with `len_pkt`, checksum requests for a
/// `CHECKSUM_PARTIAL` frame, the rest split at `AQ_CFG_TX_FRAME_MAX`),
/// the first data buffer pointing at the EOP that holds the packet.
/// Returns the descriptor count, 0 on failure (a GSO frame that is
/// neither TCP nor UDP, or no DMA buffer).
pub fn aq_nic_map_skb(
    cfg: &AqNicCfg,
    ring: &mut crate::ring::AqRing,
    frame: &[u8],
    meta: &narf_net::TxMeta,
) -> u32 {
    aq_nic_map_skb_from(cfg, ring, AqSkb::Lent(frame), meta).unwrap_or(0)
}

/// [`aq_nic_map_skb`] for either skb shape: a lent frame is copied
/// (`dma_map_single` of a NARF copy), an owned frame is mapped where its
/// payload lies in its DMA buffer and held on the EOP until the clean.
/// A frame that could not be mapped (Linux's 0) comes back as `Err` so the
/// caller can requeue it (`NETDEV_TX_BUSY`).
// NETDEV_TX_BUSY hands the skb back by value for the qdisc's requeue
// (`dev_requeue_skb`); boxing it would allocate on the busy path.
#[allow(clippy::result_large_err)]
pub(crate) fn aq_nic_map_skb_from<'a>(
    cfg: &AqNicCfg,
    ring: &mut crate::ring::AqRing,
    skb: AqSkb<'a>,
    meta: &narf_net::TxMeta,
) -> Result<u32, AqSkb<'a>> {
    let frame = skb.bytes();
    let len = frame.len();
    let info = aq_skb_info(frame);
    let mut ret = 0u32;
    let mut dx = ring.sw_tail;
    ring.buff_ring[dx as usize].clear_flags();
    let mut need_context_tag = false;
    if let Some(mss) = meta.tso_mss {
        let b = &mut ring.buff_ring[dx as usize];
        b.mss = u32::from(mss);
        if info.l4proto == IPPROTO_TCP {
            b.is_gso_tcp = true;
            b.len_l4 = info.tcp_hdrlen;
        } else if info.l4proto == IPPROTO_UDP {
            b.is_gso_udp = true;
            b.len_l4 = 8; // sizeof(struct udphdr)
        } else {
            // WARN_ONCE(true, "Bad GSO mode").
            return Err(skb);
        }
        b.len_pkt = frame.len() as u32;
        b.len_l2 = info.network_offset;
        b.len_l3 = info.network_header_len;
        b.eop_index = 0xFFFF;
        b.is_ipv6 = info.ipver == 6;
        need_context_tag = true;
    }
    if cfg.is_vlan_tx_insert {
        if let Some(tag) = meta.vlan_tag {
            let b = &mut ring.buff_ring[dx as usize];
            b.vlan_tx_tag = tag;
            b.len_pkt = frame.len() as u32;
            b.is_vlan = true;
            need_context_tag = true;
        }
    }
    if need_context_tag {
        dx = ring.next_dx(dx);
        ring.buff_ring[dx as usize].clear_flags();
        ret += 1;
    }
    // dma_map_single(skb->data): the owned frame's own buffer, or a copy
    // of the lent one.
    let (base, data) = match skb {
        AqSkb::Lent(bytes) => {
            let Some(buf) = aq_tx_copy(ring.dma.as_ref(), bytes) else {
                return Err(AqSkb::Lent(bytes));
            };
            (buf.dma_addr().raw(), crate::ring::AqTxData::Skb(buf))
        }
        AqSkb::Owned(f) => (
            f.buf().dma_addr().raw() + u64::from(f.offset()),
            crate::ring::AqTxData::Frame(f.into_inner()),
        ),
    };
    // CHECKSUM_PARTIAL: an L4 checksum request (TSO implies one).
    let partial = meta.csum_l4.is_some() || meta.tso_mss.is_some();
    if partial {
        let b = &mut ring.buff_ring[dx as usize];
        b.is_ip_cso = info.ipver == 4;
        b.is_tcp_cso = info.l4proto == IPPROTO_TCP;
        b.is_udp_cso = info.l4proto == IPPROTO_UDP;
    }
    let (n, _first) = aq_map_data_at(ring, dx, base, data, len);
    // The SKBTX_IN_PROGRESS tail (enable_ptp + hw_get_clk_sel on the
    // PTP ring → buff->request_ts, clk_sel, ptp_ts_deadline) is applied
    // by aq_ptp_xmit, the only path that sets SKBTX_IN_PROGRESS.
    Ok(ret + n)
}

/// `aq_nic_map_xdp`: from `sw_tail`, the head segment (`xdpf->data`,
/// `xdpf->len`; SOP with `len_pkt` = the whole frame) and each frag split at
/// `AQ_CFG_TX_FRAME_MAX`, the first descriptor pointing at the EOP that holds
/// the `xdpf` (`hold`, `total` bytes). `segs` are `(dma address, length)`.
/// Returns the descriptor count.
pub fn aq_nic_map_xdp(
    ring: &mut crate::ring::AqRing,
    segs: &[(u64, u32)],
    hold: crate::ring::AqTxData,
    total: u32,
) -> u32 {
    let Some(&(head_pa, head_len)) = segs.first() else {
        return 0;
    };
    let mut dx = ring.sw_tail;
    let first = dx;
    {
        let b = &mut ring.buff_ring[dx as usize];
        b.clear_flags();
        b.len = head_len as u16;
        b.pa = head_pa;
        b.len_pkt = total;
        b.is_sop = true;
        b.is_mapped = true;
    }
    let mut ret = 1u32;
    let max = AQ_CFG_TX_FRAME_MAX;
    for &(pa, len) in &segs[1..] {
        let mut frag_len = len;
        let mut buff_offset = 0u32;
        while frag_len != 0 {
            let buff_size = frag_len.min(max);
            dx = ring.next_dx(dx);
            let b = &mut ring.buff_ring[dx as usize];
            b.clear_flags();
            b.len = buff_size as u16;
            b.pa = pa + u64::from(buff_offset);
            b.is_mapped = true;
            b.eop_index = 0xFFFF;
            frag_len -= buff_size;
            buff_offset += buff_size;
            ret += 1;
        }
    }
    ring.buff_ring[first as usize].eop_index = dx as u16;
    ring.buff_ring[dx as usize].is_eop = true;
    ring.set_tx_buf(
        dx,
        crate::ring::AqTxBuf {
            data: hold,
            len: total,
        },
    );
    ret
}

/// `aq_nic_xmit_xdpf(aq_nic, tx_ring, xdpf)` for an `XDP_TX` verdict, under
/// the NIC lock the RX clean holds: busy beyond `AQ_CFG_SKB_FRAGS_MAX`
/// descriptors or on a stopped queue (`aq_ring_update_queue_state`
/// first); else `aq_nic_map_xdp` over the RX pages themselves — the frame's
/// head window and frags, no copy — and `hw_ring_tx_xmit` (its result is not
/// `NETDEV_TX_BUSY`). The TX ring holds the frame's page references until
/// `aq_ring_tx_clean` (`xdp_return_frame_rx_napi`).
pub(crate) fn aq_nic_xmit_xdpf_ring(
    ops: &dyn HwOps,
    hw: &mut AqHw,
    ring: &mut crate::ring::AqRing,
    frame: AqRxFrame,
) -> AqResult {
    let frags = 1 + frame.frags.len() as u32;
    if frags > AQ_CFG_SKB_FRAGS_MAX {
        return Err(NicError::TxRingFull);
    }
    ring.update_queue_state();
    // Above status update may stop the queue. Check this.
    if ring.queue_stopped() {
        return Err(NicError::TxRingFull);
    }
    let mut segs = [(0u64, 0u32); 1 + narf_net::bypass::xdp_buff::XDP_MAX_FRAGS];
    for (seg, f) in segs
        .iter_mut()
        .zip(core::iter::once(&frame.head).chain(frame.frags.iter()))
    {
        *seg = (f.page.daddr() + u64::from(f.off), f.len);
    }
    let total = frame.len() as u32;
    let n = aq_nic_map_xdp(
        ring,
        &segs[..frags as usize],
        crate::ring::AqTxData::XdpPage(frame),
        total,
    );
    if n == 0 {
        return Err(NicError::TxRingFull);
    }
    let _ = ops.hw_ring_tx_xmit(hw, ring, n);
    Ok(())
}
