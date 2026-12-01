//! The network-device surface — Linux `atlantic/aq_main.c` (the
//! `ndo_*` ops) over NARF's `narf_net` interface registry.
//!
//! [`AqNdev`] is the part of `struct net_device` the stack and the
//! datapath share (name, carrier, running, TX queue state, the IPC frame
//! rings, `ndev->stats`); [`AqNdevCfg`] is the part the driver programs
//! (addresses, MTU, features, rx-mode flags and address lists, TC
//! queues) and lives under the NIC lock. [`AqNetIf`] is the registry
//! adapter (`narf_net::Interface`, `HwNic`, `DeviceControl`).
//!
//! NARF maps Linux's ndo surface as follows: `register_netdev` →
//! `publish_netdev_with_context` + registry registration + device
//! control; `ndo_open` runs at probe (NARF Ethernet interfaces are up
//! on publication — the `OpenStopTarget` admin hook is lane life's);
//! `ndo_start_xmit` is the kernel stack's send hook and the IPC TX
//! ring's pump; `ndo_set_rx_mode` / `ndo_set_mac_address` /
//! `ndo_change_mtu` arrive through `DeviceControl::configure`.

#![allow(dead_code)]

use alloc::sync::Arc;
use alloc::vec::Vec;
use core::sync::atomic::{AtomicBool, AtomicUsize, Ordering};

use narf_driver_runtime::{alloc_coherent, DomainId, Lock as IrqSafeSpinLock};
use narf_ipc::{channel, Consumer, Producer};
use narf_net::{Frame, TxMeta, RX_RING_N, TX_RING_N};

use crate::hw::{
    netif_f, AqResult, AqStats, NicError, AQ_CFG_RX_FRAME_MAX, AQ_NIC_PTP_DPATH_UP, ETH_FCS_LEN,
    ETH_HLEN, IFF_ALLMULTI, IFF_PROMISC,
};
use crate::nic::{AqNic, CarrierEvent};
use crate::ring::AqRxFrame;

/// `NETIF_MSG_DRV` / `NETIF_MSG_LINK`.
pub const NETIF_MSG_DRV: u32 = 0x0001;
pub const NETIF_MSG_LINK: u32 = 0x0004;

/// The `net_device` fields the driver programs.
#[derive(Clone, Debug, Default)]
pub struct AqNdevCfg {
    pub dev_addr: [u8; 6],
    pub perm_addr: [u8; 6],
    pub mtu: u32,
    pub max_mtu: u32,
    pub features: u64,
    pub hw_features: u64,
    pub vlan_features: u64,
    pub gso_partial_features: u64,
    pub priv_flags: u32,
    /// `IFF_*` rx-mode flags.
    pub flags: u32,
    /// `netdev_for_each_uc_addr`.
    pub uc: Vec<[u8; 6]>,
    /// `netdev_for_each_mc_addr`.
    pub mc: Vec<[u8; 6]>,
    pub num_tc: u8,
    pub real_num_tx_queues: u32,
    pub real_num_rx_queues: u32,
    /// `netdev_set_tc_queue(tc, count, offset)`.
    pub tc_queue: [(u16, u16); 8],
}

/// `ndev->stats` (`aq_nic_update_ndev_stats`).
#[derive(Copy, Clone, Debug, Default, PartialEq, Eq)]
pub struct AqNdevStats {
    pub rx_packets: u64,
    pub rx_bytes: u64,
    pub rx_errors: u64,
    pub rx_dropped: u64,
    pub tx_packets: u64,
    pub tx_bytes: u64,
    pub tx_errors: u64,
    pub multicast: u64,
}

/// The shared part of `struct net_device`.
pub struct AqNdev {
    /// The published `eth%d` name.
    pub ifname: crate::publish::IfName,
    /// `netif_carrier_ok`; the lock also serialises publication.
    carrier: IrqSafeSpinLock<bool>,
    /// `netif_running`.
    running: AtomicBool,
    /// `netif_tx_*` queue state.
    tx_enabled: AtomicBool,
    /// `netif_device_present` (`netif_device_detach` clears it).
    present: AtomicBool,
    /// `reg_state == NETREG_REGISTERED`.
    registered: AtomicBool,
    /// The send-path cookie (index in the PCI controller table).
    pub cookie: AtomicUsize,
    /// The registry's RX ring (consumer half).
    pub rx_ipc_ring: IrqSafeSpinLock<Option<Consumer<Frame, RX_RING_N>>>,
    /// The registry's TX ring (producer half).
    pub tx_ipc_ring: IrqSafeSpinLock<Option<Producer<Frame, TX_RING_N>>>,
    rx_mirror: IrqSafeSpinLock<Option<Producer<Frame, RX_RING_N>>>,
    tx_pump: IrqSafeSpinLock<Option<Consumer<Frame, TX_RING_N>>>,
    /// `ndev->stats`.
    pub stats: IrqSafeSpinLock<AqNdevStats>,
}

impl core::fmt::Debug for AqNdev {
    fn fmt(&self, f: &mut core::fmt::Formatter<'_>) -> core::fmt::Result {
        f.debug_struct("AqNdev")
            .field("name", &self.ifname.get())
            .field("carrier", &*self.carrier.lock())
            .field("running", &self.running.load(Ordering::Relaxed))
            .finish_non_exhaustive()
    }
}

impl AqNdev {
    /// `alloc_etherdev_mq`: carrier off, not running, the IPC rings.
    pub fn new() -> Self {
        let (rx_prod, rx_cons) = channel::<Frame, RX_RING_N>();
        let (tx_prod, tx_cons) = channel::<Frame, TX_RING_N>();
        Self {
            ifname: crate::publish::IfName::new(),
            carrier: IrqSafeSpinLock::new(false),
            running: AtomicBool::new(false),
            tx_enabled: AtomicBool::new(false),
            present: AtomicBool::new(true),
            registered: AtomicBool::new(false),
            cookie: AtomicUsize::new(usize::MAX),
            rx_ipc_ring: IrqSafeSpinLock::new(Some(rx_cons)),
            tx_ipc_ring: IrqSafeSpinLock::new(Some(tx_prod)),
            rx_mirror: IrqSafeSpinLock::new(Some(rx_prod)),
            tx_pump: IrqSafeSpinLock::new(Some(tx_cons)),
            stats: IrqSafeSpinLock::new(AqNdevStats::default()),
        }
    }
}

impl Default for AqNdev {
    fn default() -> Self {
        Self::new()
    }
}

// ── netif_* state ───────────────────────────────────────────────────

/// The publication sample for the current link status.
pub fn link_sample(mbps: u32, full_duplex: bool) -> crate::publish::LinkSample {
    if mbps == 0 {
        return crate::publish::LinkSample::DOWN;
    }
    crate::publish::LinkSample::up(
        Some(mbps),
        Some(if full_duplex {
            narf_net::iface::LinkDuplex::Full
        } else {
            narf_net::iface::LinkDuplex::Half
        }),
    )
}

/// `netif_carrier_ok`.
pub fn netif_carrier_ok(nic: &AqNic) -> bool {
    *nic.ndev.carrier.lock()
}

fn publish(nic: &AqNic, sample: crate::publish::LinkSample) {
    let name = nic.ndev.ifname.get();
    if nic.ndev.registered.load(Ordering::Acquire) && !name.is_empty() {
        crate::publish::publish_link(name, sample);
    }
}

/// `netif_carrier_on` (publishes the link up with speed / duplex).
pub fn netif_carrier_on(nic: &AqNic) {
    // Lock order: the NIC lock is never taken under the carrier lock.
    let ls = nic.lock().link_status;
    let mut c = nic.ndev.carrier.lock();
    *c = true;
    publish(nic, link_sample(ls.mbps, ls.full_duplex));
}

/// `netif_carrier_off`.
pub fn netif_carrier_off(nic: &AqNic) {
    let mut c = nic.ndev.carrier.lock();
    if *c {
        *c = false;
        publish(nic, crate::publish::LinkSample::DOWN);
    }
}

/// Apply an `aq_nic_update_link_status` decision when `current()` still
/// holds (the service timer was not deleted meanwhile).
pub fn apply_carrier_event(nic: &AqNic, ev: CarrierEvent, current: impl Fn() -> bool) {
    match ev {
        CarrierEvent::None => {}
        CarrierEvent::On => {
            let ls = nic.lock().link_status;
            let mut c = nic.ndev.carrier.lock();
            if !current() {
                return;
            }
            *c = true;
            publish(nic, link_sample(ls.mbps, ls.full_duplex));
            drop(c);
            netif_tx_wake_all_queues(nic);
        }
        CarrierEvent::Off => {
            let mut c = nic.ndev.carrier.lock();
            if !current() {
                return;
            }
            *c = false;
            publish(nic, crate::publish::LinkSample::DOWN);
            drop(c);
            netif_tx_disable(nic);
        }
    }
}

/// `netif_tx_disable`.
pub fn netif_tx_disable(nic: &AqNic) {
    nic.ndev.tx_enabled.store(false, Ordering::Release);
}

/// `netif_tx_wake_all_queues`.
pub fn netif_tx_wake_all_queues(nic: &AqNic) {
    nic.ndev.tx_enabled.store(true, Ordering::Release);
}

/// `netif_tx_start_all_queues`.
pub fn netif_tx_start_all_queues(nic: &AqNic) {
    nic.ndev.tx_enabled.store(true, Ordering::Release);
}

/// `netif_running`.
pub fn netif_running(nic: &AqNic) -> bool {
    nic.ndev.running.load(Ordering::Acquire)
}

/// `netif_device_detach`.
pub fn netif_device_detach(nic: &AqNic) {
    nic.ndev.present.store(false, Ordering::Release);
    netif_tx_disable(nic);
}

/// `netif_device_attach`.
pub fn netif_device_attach(nic: &AqNic) {
    nic.ndev.present.store(true, Ordering::Release);
}

/// `netif_device_present`.
pub fn netif_device_present(nic: &AqNic) -> bool {
    nic.ndev.present.load(Ordering::Acquire)
}

/// `aq_nic_update_ndev_stats`.
pub fn aq_nic_update_ndev_stats(nic: &AqNic, s: &AqStats) {
    let mut st = nic.ndev.stats.lock();
    st.rx_packets = s.dma_pkt_rc;
    st.rx_bytes = s.dma_oct_rc;
    st.rx_errors = s.erpr;
    st.rx_dropped = s.dpc;
    st.tx_packets = s.dma_pkt_tc;
    st.tx_bytes = s.dma_oct_tc;
    st.tx_errors = s.erpt;
    st.multicast = s.mprc;
}

// ── registration ────────────────────────────────────────────────────

/// `register_netdev`: publish `eth%d` (carrier down) with the
/// controller's send cookie, register the stack adapter and the device
/// control hook, and start the IPC TX pump.
pub fn register_netdev(nic: &Arc<AqNic>) -> AqResult {
    let cookie = nic.ndev.cookie.load(Ordering::Acquire);
    if cookie == usize::MAX {
        return Err(NicError::Invalid);
    }
    let mac = nic.lock().ndev.dev_addr;
    let name = crate::publish::publish_netdev_with_context(
        mac,
        cookie as u64,
        aq_ndev_send_frame,
        crate::publish::LinkSample::DOWN,
    );
    nic.ndev.ifname.set(name);
    nic.ndev.registered.store(true, Ordering::Release);
    let auth = narf_net::trusted_net_authority().and_then(|a| a.derive().ok());
    if let Some(auth) = auth {
        let _ = narf_net::registry().register(&auth, AqNetIf { nic: nic.clone() });
    }
    let _ = narf_net::iface::set_device_control(
        nic.ndev.ifname.get(),
        Arc::new(AqNetIf { nic: nic.clone() }),
    );
    if let Some(tx_cons) = nic.ndev.tx_pump.lock().take() {
        let n = nic.clone();
        narf_scheduler::spawn(async move {
            aq_ndev_tx_pump(n, tx_cons).await;
        });
    }
    Ok(())
}

/// `unregister_netdev`: close a running device, publish the link
/// down, clear the RX-mirror note and unregister the name.
pub fn unregister_netdev(nic: &Arc<AqNic>) {
    if !nic.ndev.registered.load(Ordering::Acquire) {
        return;
    }
    if netif_running(nic) {
        let _ = aq_ndev_close(nic);
    }
    let name = nic.ndev.ifname.get();
    crate::publish::publish_link(name, crate::publish::LinkSample::DOWN);
    crate::publish::clear_rx_mirror_attached(name);
    let _ = narf_net::iface::unregister(name);
    nic.ndev.registered.store(false, Ordering::Release);
}

// ── ndo_* ───────────────────────────────────────────────────────────

/// `aq_ndev_open`: `aq_nic_init` + `aq_nic_start`; a failed start is
/// stopped, and any failure deinitialises with the link down.
pub fn aq_ndev_open(nic: &Arc<AqNic>) -> AqResult {
    let mut err = nic.aq_nic_init();
    if err.is_ok() {
        err = nic.aq_nic_start();
        if err.is_err() {
            let _ = nic.aq_nic_stop();
        }
    }
    if err.is_err() {
        nic.aq_nic_deinit(true);
        return err;
    }
    nic.ndev.running.store(true, Ordering::Release);
    Ok(())
}

/// `aq_ndev_close`: `aq_nic_stop` + `aq_nic_deinit(link down)`.
pub fn aq_ndev_close(nic: &Arc<AqNic>) -> AqResult {
    nic.ndev.running.store(false, Ordering::Release);
    let err = nic.aq_nic_stop();
    nic.aq_nic_deinit(true);
    err
}

/// Whether `frame` is a PTP event/general frame the hardware must
/// timestamp (`aq_ndev_start_xmit`: UDP 319/320 over IPv4/IPv6, or
/// ethertype `ETH_P_1588`).
pub fn is_ptp_frame(frame: &[u8]) -> bool {
    if frame.len() < 14 {
        return false;
    }
    let proto = u16::from_be_bytes([frame[12], frame[13]]);
    let udp_port_ok = |off: usize| {
        frame.len() >= off + 4 && {
            let dest = u16::from_be_bytes([frame[off + 2], frame[off + 3]]);
            dest == 319 || dest == 320
        }
    };
    match proto {
        0x88F7 => true,
        0x0800 if frame.len() >= 34 => {
            let ihl = usize::from(frame[14] & 0xF) * 4;
            frame[23] == 17 && udp_port_ok(14 + ihl)
        }
        0x86DD if frame.len() >= 58 => frame[20] == 17 && udp_port_ok(54),
        _ => false,
    }
}

/// `aq_ndev_start_xmit`: PTP frames go to the PTP ring while the PTP
/// datapath is up, everything else through `aq_nic_xmit`.
pub fn aq_ndev_start_xmit(nic: &AqNic, frame: &[u8], meta: &TxMeta) -> AqResult {
    if !nic.ndev.tx_enabled.load(Ordering::Acquire) || !netif_device_present(nic) {
        return Err(NicError::TxRingFull);
    }
    if nic.flags_test(AQ_NIC_PTP_DPATH_UP) && is_ptp_frame(frame) {
        // The copy send hook carries no `TxTiming`, so no frame here
        // asks for a hardware timestamp (`SKBTX_HW_TSTAMP`).
        return crate::ptp::aq_ptp_xmit(&mut nic.lock(), frame, None);
    }
    let queue_mapping = netdev_pick_tx(&nic.lock(), frame);
    nic.aq_nic_xmit(frame, meta, queue_mapping)
}

/// `netdev_pick_tx` → `skb_tx_hash` (Atlantic has no
/// `ndo_select_queue`): with TCs, the flow hash over priority 0's TC
/// queue range (`netdev_get_prio_tc_map`, `netdev_set_tc_queue`; all
/// real queues when that range is empty), else over every real TX
/// queue. The stack's flow hash (`narf_net::rss::tx_queue_for_frame`)
/// stands in for `skb_get_hash`.
pub fn netdev_pick_tx(g: &crate::nic::AqNicInner, frame: &[u8]) -> u32 {
    let n = &g.ndev;
    let (mut qoffset, mut qcount) = (0u32, n.real_num_tx_queues);
    if n.num_tc > 0 {
        let tc = usize::from(g.hw.cfg.prio_tc_map[0] & 0xF);
        let (count, offset) = n.tc_queue.get(tc).copied().unwrap_or((0, 0));
        qoffset = u32::from(offset);
        qcount = u32::from(count);
        if qcount == 0 {
            qoffset = 0;
            qcount = n.real_num_tx_queues;
        }
    }
    if qcount <= 1 {
        return qoffset;
    }
    qoffset + narf_net::rss::tx_queue_for_frame(frame, qcount as usize) as u32
}

/// `aq_ndev_hwtstamp_set` (lane ptp): `-EOPNOTSUPP` without PTP;
/// `tx_type` OFF / ON only and the PTPv2 filters only (`-ERANGE`
/// otherwise), every L2 / L4 / SYNC / DELAY_REQ variant coerced to
/// `HWTSTAMP_FILTER_PTP_V2_EVENT`; then `aq_ptp_hwtstamp_config_set`.
/// Returns the configuration in force.
pub fn aq_ndev_hwtstamp_set(
    nic: &AqNic,
    mut config: narf_net::nic::HwTstampConfig,
) -> AqResult<narf_net::nic::HwTstampConfig> {
    use narf_net::nic::{
        HWTSTAMP_FILTER_NONE, HWTSTAMP_FILTER_PTP_V2_DELAY_REQ, HWTSTAMP_FILTER_PTP_V2_EVENT,
        HWTSTAMP_FILTER_PTP_V2_L2_DELAY_REQ, HWTSTAMP_FILTER_PTP_V2_L2_EVENT,
        HWTSTAMP_FILTER_PTP_V2_L2_SYNC, HWTSTAMP_FILTER_PTP_V2_L4_DELAY_REQ,
        HWTSTAMP_FILTER_PTP_V2_L4_EVENT, HWTSTAMP_FILTER_PTP_V2_L4_SYNC,
        HWTSTAMP_FILTER_PTP_V2_SYNC, HWTSTAMP_TX_OFF, HWTSTAMP_TX_ON,
    };
    let mut g = nic.lock();
    if g.aq_ptp.is_none() {
        return Err(NicError::NotSupported);
    }

    match config.tx_type {
        HWTSTAMP_TX_OFF | HWTSTAMP_TX_ON => {}
        _ => return Err(NicError::Range),
    }

    match config.rx_filter {
        HWTSTAMP_FILTER_PTP_V2_L4_EVENT
        | HWTSTAMP_FILTER_PTP_V2_L4_SYNC
        | HWTSTAMP_FILTER_PTP_V2_L4_DELAY_REQ
        | HWTSTAMP_FILTER_PTP_V2_L2_EVENT
        | HWTSTAMP_FILTER_PTP_V2_L2_SYNC
        | HWTSTAMP_FILTER_PTP_V2_L2_DELAY_REQ
        | HWTSTAMP_FILTER_PTP_V2_SYNC
        | HWTSTAMP_FILTER_PTP_V2_DELAY_REQ => {
            config.rx_filter = HWTSTAMP_FILTER_PTP_V2_EVENT;
        }
        HWTSTAMP_FILTER_PTP_V2_EVENT | HWTSTAMP_FILTER_NONE => {}
        _ => return Err(NicError::Range),
    }

    crate::ptp::aq_ptp_hwtstamp_config_set(&mut g, &nic.flags, &config)?;
    Ok(config)
}

/// `aq_ndev_hwtstamp_get` (lane ptp): `-EOPNOTSUPP` without PTP.
pub fn aq_ndev_hwtstamp_get(nic: &AqNic) -> AqResult<narf_net::nic::HwTstampConfig> {
    let g = nic.lock();
    let Some(ptp) = g.aq_ptp.as_ref() else {
        return Err(NicError::NotSupported);
    };
    Ok(crate::ptp::aq_ptp_hwtstamp_config_get(ptp))
}

/// `aq_ndev_change_mtu`: the frame size (`new_mtu + ETH_HLEN`) to the
/// config, then `ndev->mtu`. (No XDP programs in NARF, so the
/// single-buffer XDP check never fires.)
pub fn aq_ndev_change_mtu(nic: &AqNic, new_mtu: u32) -> AqResult {
    let mut g = nic.lock();
    let _ = AQ_CFG_RX_FRAME_MAX + ETH_FCS_LEN;
    if new_mtu > g.ndev.max_mtu {
        return Err(NicError::Invalid);
    }
    g.aq_nic_set_mtu(new_mtu + ETH_HLEN)?;
    g.ndev.mtu = new_mtu;
    Ok(())
}

/// `aq_ndev_fix_features`: no LRO without RX checksum.
pub fn aq_ndev_fix_features(features: u64) -> u64 {
    if features & netif_f::RXCSUM == 0 {
        features & !netif_f::LRO
    } else {
        features
    }
}

/// `aq_ndev_set_features`: drop RX rules / VLAN filter offload when
/// those features go away, track LRO / VLAN strip / VLAN insert
/// (restarting a running device when they change), re-program RX
/// checksum offload on an RXCSUM change.
pub fn aq_ndev_set_features(nic: &Arc<AqNic>, features: u64) -> AqResult {
    let need_restart = {
        let mut g = nic.lock();
        let old = g.ndev.features;
        if features & netif_f::NTUPLE == 0 && old & netif_f::NTUPLE != 0 {
            crate::filters::aq_clear_rxnfc_all_rules(&mut g)?;
        }
        if features & netif_f::HW_VLAN_CTAG_FILTER == 0 && old & netif_f::HW_VLAN_CTAG_FILTER != 0 {
            crate::filters::aq_filters_vlan_offload_off(&mut g)?;
        }
        g.hw.cfg.features = features;
        let mut need_restart = false;
        if g.hw.caps().hw_features & netif_f::LRO != 0 {
            let is_lro = features & netif_f::LRO != 0;
            if g.hw.cfg.is_lro != is_lro {
                g.hw.cfg.is_lro = is_lro;
                need_restart = true;
            }
        }
        if (old ^ features) & netif_f::RXCSUM != 0 {
            let ops = g.aq_hw_ops;
            ops.hw_set_offload(&mut g.hw)?;
        }
        let strip = features & netif_f::HW_VLAN_CTAG_RX != 0;
        let insert = features & netif_f::HW_VLAN_CTAG_TX != 0;
        if g.hw.cfg.is_vlan_rx_strip != strip {
            g.hw.cfg.is_vlan_rx_strip = strip;
            need_restart = true;
        }
        if g.hw.cfg.is_vlan_tx_insert != insert {
            g.hw.cfg.is_vlan_tx_insert = insert;
            need_restart = true;
        }
        g.ndev.features = features;
        need_restart
    };
    if need_restart && netif_running(nic) {
        let _ = aq_ndev_close(nic);
        aq_ndev_open(nic)?;
    }
    Ok(())
}

/// `aq_ndev_set_mac_address`: `eth_mac_addr` (valid unicast only),
/// then `aq_nic_set_mac`.
pub fn aq_ndev_set_mac_address(nic: &AqNic, mac: [u8; 6]) -> AqResult {
    if !crate::nic::is_valid_ether_addr(&mac) {
        return Err(NicError::Other("address not valid"));
    }
    let mut g = nic.lock();
    g.ndev.dev_addr = mac;
    g.aq_nic_set_mac()
}

/// `aq_ndev_set_multicast_settings` (`ndo_set_rx_mode`).
pub fn aq_ndev_set_multicast_settings(nic: &AqNic) {
    let _ = nic.lock().aq_nic_set_multicast_list();
}

/// `aq_ndo_vlan_rx_add_vid` under the NIC lock (the body is
/// [`crate::filters::aq_ndo_vlan_rx_add_vid`]).
pub fn aq_ndo_vlan_rx_add_vid(nic: &AqNic, proto: u16, vid: u16) -> AqResult {
    crate::filters::aq_ndo_vlan_rx_add_vid(&mut nic.lock(), proto, vid)
}

/// `aq_ndo_vlan_rx_kill_vid` under the NIC lock (the body is
/// [`crate::filters::aq_ndo_vlan_rx_kill_vid`]).
pub fn aq_ndo_vlan_rx_kill_vid(nic: &AqNic, proto: u16, vid: u16) -> AqResult {
    crate::filters::aq_ndo_vlan_rx_kill_vid(&mut nic.lock(), proto, vid)
}

/// `aq_ndo_setup_tc` (`TC_SETUP_QDISC_MQPRIO`).
pub fn aq_ndo_setup_tc(nic: &Arc<AqNic>, num_tc: u32, prio_tc_map: Option<[u8; 8]>) -> AqResult {
    nic.aq_nic_setup_tc_mqprio(num_tc, prio_tc_map)
}

// ── datapath glue ───────────────────────────────────────────────────

/// The kernel stack's send hook; the cookie is the controller index.
fn aq_ndev_send_frame(cookie: u64, frame: &[u8], meta: TxMeta) -> Result<(), ()> {
    let nic = crate::pci::controller(cookie as usize).ok_or(())?;
    aq_ndev_start_xmit(&nic, frame, &meta).map_err(|_| ())
}

/// Insert a stripped 802.1Q tag back after the MAC addresses: the
/// stack's receive entry takes wire bytes, with no `skb->vlan_tci`.
fn vlan_reinsert(bytes: &[u8], tci: u16) -> Vec<u8> {
    let mut v = Vec::with_capacity(bytes.len() + 4);
    let split = bytes.len().min(12);
    v.extend_from_slice(&bytes[..split]);
    v.extend_from_slice(&0x8100u16.to_be_bytes());
    v.extend_from_slice(&tci.to_be_bytes());
    v.extend_from_slice(&bytes[split..]);
    v
}

/// The ring consumer's copy (NARF): a pristine frame with its metadata,
/// before the stack or an XDP program sees it.
fn aq_ndev_rx_mirror(nic: &AqNic, f: &AqRxFrame) {
    let bytes = f.to_vec();
    let Ok(dma_buf) = alloc_coherent(bytes.len().max(1), DomainId::DRIVER_0) else {
        return;
    };
    let mut frame = Frame::with_offset_on_queue(dma_buf, 0, bytes.len() as u32, f.queue);
    frame.payload_mut().copy_from_slice(&bytes);
    frame.set_rx_meta(f.meta);
    if let Some(p) = nic.ndev.rx_mirror.lock().as_mut() {
        let _ = p.try_send(frame);
    }
}

/// Run `body` over the frame's bytes: the page window itself for a
/// one-buffer frame, a linear copy for a chain.
fn with_frame_bytes<R>(f: &AqRxFrame, body: impl FnOnce(&mut [u8]) -> R) -> R {
    if f.is_linear() {
        // SAFETY: `f.head` holds a reference on the page covering this
        // window, so the ring does not repost it (see
        // `AqPage::bytes_mut`); nothing else aliases it.
        let bytes = unsafe { f.head.page.bytes_mut(f.head.off, f.head.len) };
        body(bytes)
    } else {
        let mut v = f.to_vec();
        body(&mut v)
    }
}

/// `napi_gro_receive`: the frame to the stack, a stripped tag back in
/// place; `native` after the driver ran XDP (the native handler does the
/// software claims without running XDP again).
fn aq_ndev_rx_stack(name: &str, bytes: &mut [u8], meta: &narf_net::RxMeta, native: bool) {
    let mut tagged;
    let bytes = match meta.vlan_tag {
        Some(tci) => {
            tagged = vlan_reinsert(bytes, tci);
            &mut tagged[..]
        }
        None => bytes,
    };
    if native {
        narf_net::iface::on_native_rx_timestamped(name, bytes, meta.timestamp_ns);
    } else {
        crate::publish::deliver_rx(name, bytes);
    }
}

/// Per-ring XDP counters gathered while frames are delivered.
#[derive(Copy, Clone, Debug, Default)]
struct AqXdpCounts {
    ring_idx: u32,
    pass: u64,
    drop: u64,
    tx: u64,
    redirect: u64,
    aborted: u64,
    errors: u64,
}

/// `aq_xdp_run_prog`: the attached program decides; PASS builds the skb
/// (VLAN tag, checksum, hash) for the stack, TX goes out the TX ring
/// with the RX ring's index (`aq_nic_xmit_xdpf`), REDIRECT out the
/// target device, DROP is counted, anything else (and a failed TX or
/// redirect) is ABORTED. NARF programs see the whole frame linear, so
/// a multi-buffer frame is never aborted for want of frags support.
fn aq_xdp_run_prog(nic: &AqNic, name: &str, f: &AqRxFrame, c: &mut AqXdpCounts) {
    use narf_net::bypass::classifier::{self, XdpAction};
    with_frame_bytes(f, |bytes| {
        let (act, len) = classifier::run_xdp(name, bytes);
        let n = len.min(bytes.len());
        let pkt = &mut bytes[..n];
        match act {
            XdpAction::Pass | XdpAction::RedirectCpu { .. } => {
                c.pass += 1;
                if f.cso_err {
                    c.errors += 1;
                }
                aq_ndev_rx_stack(name, pkt, &f.meta, true);
            }
            XdpAction::Tx => {
                if nic.aq_nic_xmit_xdpf(f.ring_idx, pkt).is_err() {
                    classifier::count_xdp_tx_drop();
                    c.aborted += 1;
                } else {
                    c.tx += 1;
                }
            }
            XdpAction::Redirect { ifindex } => {
                if narf_net::iface::send_on_ifindex(ifindex, pkt).is_err() {
                    classifier::count_xdp_tx_drop();
                    c.aborted += 1;
                } else {
                    c.redirect += 1;
                }
            }
            XdpAction::Broadcast => {
                let mut ports = [0u32; classifier::MAX_XDP_BROADCAST_PORTS];
                let (n, exclude) = classifier::take_xdp_broadcast(&mut ports);
                let ingress = if exclude {
                    narf_net::iface::ifindex_of(name)
                } else {
                    None
                };
                for &port in &ports[..n] {
                    if Some(port) != ingress && narf_net::iface::send_on_ifindex(port, pkt).is_err()
                    {
                        classifier::count_xdp_tx_drop();
                    }
                }
                c.redirect += 1;
            }
            XdpAction::Drop => c.drop += 1,
            XdpAction::Aborted => c.aborted += 1,
        }
    });
}

/// The frames one NAPI pass took off the rings, in order: the ring
/// consumer's copy when one is attached, then the XDP program for
/// frames the XDP path built, else the stack (`napi_gro_receive`). Each
/// frame releases its page references as it goes; the per-ring XDP
/// counters are added under one NIC lock at the end.
pub fn aq_ndev_rx(nic: &AqNic, frames: Vec<AqRxFrame>) {
    if frames.is_empty() {
        return;
    }
    let name = nic.ndev.ifname.get();
    let mirrored = crate::publish::rx_mirror_attached(name);
    let mut counts: Vec<AqXdpCounts> = Vec::new();
    for f in frames {
        if mirrored {
            aq_ndev_rx_mirror(nic, &f);
        }
        if f.xdp {
            let pos = match counts.iter().position(|c| c.ring_idx == f.ring_idx) {
                Some(p) => p,
                None => {
                    counts.push(AqXdpCounts {
                        ring_idx: f.ring_idx,
                        ..AqXdpCounts::default()
                    });
                    counts.len() - 1
                }
            };
            aq_xdp_run_prog(nic, name, &f, &mut counts[pos]);
        } else {
            with_frame_bytes(&f, |bytes| aq_ndev_rx_stack(name, bytes, &f.meta, false));
        }
    }
    if counts.is_empty() {
        return;
    }
    let mut g = nic.lock();
    for c in counts {
        for v in g.aq_vec.iter_mut() {
            for r in v.rx.iter_mut().filter(|r| r.idx == c.ring_idx) {
                let s = &mut r.stats.rx;
                s.xdp_pass += c.pass;
                s.xdp_drop += c.drop;
                s.xdp_tx += c.tx;
                s.xdp_redirect += c.redirect;
                s.xdp_aborted += c.aborted;
                s.errors += c.errors;
            }
        }
    }
}

/// The IPC TX ring's consumer: `ndo_start_xmit` for frames a ring
/// producer posted.
async fn aq_ndev_tx_pump(nic: Arc<AqNic>, mut tx_cons: Consumer<Frame, TX_RING_N>) {
    while let Ok(frame) = tx_cons.recv().await {
        if !nic.ndev.registered.load(Ordering::Acquire) {
            break;
        }
        let _ = aq_ndev_start_xmit(&nic, frame.payload(), &TxMeta::plain());
    }
}

// ── registry adapter ────────────────────────────────────────────────

/// The stack-facing adapter for one Atlantic port.
#[derive(Debug)]
pub struct AqNetIf {
    pub nic: Arc<AqNic>,
}

impl narf_net::Interface for AqNetIf {
    fn name(&self) -> &str {
        self.nic.ndev.ifname.get()
    }
    fn mac(&self) -> [u8; 6] {
        self.nic.lock().ndev.dev_addr
    }
    fn mtu(&self) -> u32 {
        self.nic.lock().ndev.mtu
    }
    fn link_up(&self) -> bool {
        netif_carrier_ok(&self.nic) && netif_device_present(&self.nic)
    }
    fn offloads(&self) -> narf_net::OffloadCapabilities {
        // Plain frames until lane data maps checksum / TSO / VLAN
        // context descriptors.
        narf_net::OffloadCapabilities {
            tx_checksum: false,
            rx_checksum: false,
            max_tso_bytes: 0,
            vlan_insert: false,
        }
    }
    fn rx_ring(&self) -> &IrqSafeSpinLock<Option<Consumer<Frame, RX_RING_N>>> {
        crate::publish::note_rx_mirror_attached(self.nic.ndev.ifname.get());
        &self.nic.ndev.rx_ipc_ring
    }
    fn tx_ring(&self) -> &IrqSafeSpinLock<Option<Producer<Frame, TX_RING_N>>> {
        &self.nic.ndev.tx_ipc_ring
    }
}

impl crate::HwNic for AqNetIf {
    fn name(&self) -> &'static str {
        self.nic.ndev.ifname.get()
    }
    fn mac(&self) -> [u8; 6] {
        self.nic.lock().ndev.dev_addr
    }
    fn mtu(&self) -> u32 {
        self.nic.lock().ndev.mtu
    }
    fn link_up(&self) -> bool {
        <Self as narf_net::Interface>::link_up(self)
    }
    fn model(&self) -> crate::NicModel {
        match self.nic.board.family {
            crate::pci::AqFamily::Atl2 => crate::NicModel::MarvellAqc113,
            crate::pci::AqFamily::Atl => crate::NicModel::MarvellAqc100,
        }
    }
    fn caps(&self) -> crate::NicCaps {
        crate::NicCaps::NONE
    }
    fn ring_capacity(&self) -> usize {
        self.nic.lock().hw.cfg.txds as usize
    }
    fn rx_ring(&self) -> &IrqSafeSpinLock<Option<Consumer<Frame, RX_RING_N>>> {
        <Self as narf_net::Interface>::rx_ring(self)
    }
    fn tx_ring(&self) -> &IrqSafeSpinLock<Option<Producer<Frame, TX_RING_N>>> {
        <Self as narf_net::Interface>::tx_ring(self)
    }
}

impl narf_net::iface::DeviceControl for AqNetIf {
    /// `ndo_set_mac_address` + `ndo_change_mtu` + `ndo_set_rx_mode`.
    fn configure(&self, config: &narf_net::iface::DeviceConfig) -> Result<(), i32> {
        let (mac, mtu) = {
            let g = self.nic.lock();
            (g.ndev.dev_addr, g.ndev.mtu)
        };
        if config.mac != mac {
            aq_ndev_set_mac_address(&self.nic, config.mac).map_err(NicError::errno)?;
        }
        if config.mtu != mtu {
            aq_ndev_change_mtu(&self.nic, config.mtu).map_err(NicError::errno)?;
        }
        {
            let mut g = self.nic.lock();
            // Only the rx-mode bits change; IFF_BROADCAST / IFF_MULTICAST
            // (`ether_setup`) and IFF_UP stay.
            let mut flags = g.ndev.flags & !(IFF_PROMISC | IFF_ALLMULTI);
            if config.promiscuous {
                flags |= IFF_PROMISC;
            }
            if config.all_multicast {
                flags |= IFF_ALLMULTI;
            }
            g.ndev.flags = flags;
            g.ndev.uc = config
                .addresses
                .iter()
                .filter(|a| a.unicast)
                .map(|a| a.addr)
                .collect();
            g.ndev.mc = config
                .addresses
                .iter()
                .filter(|a| !a.unicast)
                .map(|a| a.addr)
                .collect();
        }
        aq_ndev_set_multicast_settings(&self.nic);
        Ok(())
    }

    fn nic(&self) -> Option<&dyn narf_net::nic::NicControl> {
        Some(self)
    }
}
