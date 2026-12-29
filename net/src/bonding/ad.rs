// SPDX-License-Identifier: GPL-2.0-or-later
// SPDX-FileCopyrightText: NARF contributors
// Linux kernel credits: see LICENSES.md.

//! IEEE 802.3ad / 802.1AX link aggregation (`drivers/net/bonding/bond_3ad.c`):
//! the LACPDU codec, the receive, periodic, selection, mux, transmit and
//! churn machines, the choice of the active aggregator, and the marker
//! responder.
//!
//! Each slave is a port and lends the bond one aggregator. The machines run
//! every 100 ms ([`bond_3ad_state_machine_handler`]) and when a LACPDU comes
//! in, under `BondDev::state` where Linux takes `mode_lock`. What must not
//! happen under that lock (sending, carrier, the slave array) they leave in
//! [`Actions`], and the caller runs it once the lock is dropped.

use alloc::vec::Vec;
use narf_lib::tcb_arena::TcbArc;

use narf_lib::tcb_map::{TcbChunks, TcbMap};
use narf_scheduler::narf_time::timer::msecs_to_jiffies;

use super::main::{
    bond_peer_notify_reset, bond_set_carrier, bond_update_slave_arr, set_slave_active_flags,
    set_slave_inactive_flags, slave_state_notify, slaves_up, UpSet,
};
use super::{BondDev, BondParams, BondState, Slave, BOND_LINK_UP, BOND_MODE_8023AD};
use crate::iface::{self, DevUid, LinkDuplex};
use crate::pkt::ETH_HDR_LEN;
use crate::rtnl::rtnl_trylock;

/// `lacpdu_mcast_addr`: the Slow Protocols group.
pub(super) const LACPDU_MCAST_ADDR: [u8; 6] = [0x01, 0x80, 0xc2, 0, 0, 0x02];
/// `PKT_TYPE_LACPDU` (`ETH_P_SLOW`).
const ETH_P_SLOW: [u8; 2] = [0x88, 0x09];

/// One LACP information set (IEEE 802.3ad §43.4.2.2): the identity a port
/// advertises, or what it recorded of its partner (`struct port_params`).
#[derive(Copy, Clone, Debug, Default, PartialEq, Eq)]
pub struct LacpInfo {
    pub system_priority: u16,
    pub system: [u8; 6],
    pub key: u16,
    pub port_priority: u16,
    pub port: u16,
    /// State bits: activity/timeout/aggregation/sync/
    /// collecting/distributing/defaulted/expired.
    pub state: u8,
}

/// LACP state bits (802.3ad §43.4.2.2).
pub const LACP_STATE_ACTIVITY: u8 = 1 << 0;
pub const LACP_STATE_TIMEOUT: u8 = 1 << 1;
pub const LACP_STATE_AGGREGATION: u8 = 1 << 2;
pub const LACP_STATE_SYNC: u8 = 1 << 3;
pub const LACP_STATE_COLLECTING: u8 = 1 << 4;
pub const LACP_STATE_DISTRIBUTING: u8 = 1 << 5;
pub const LACP_STATE_DEFAULTED: u8 = 1 << 6;
pub const LACP_STATE_EXPIRED: u8 = 1 << 7;

/// `sizeof(struct lacpdu)`, and of `struct bond_marker`: subtype and
/// version, actor TLV (20), partner TLV (20), collector TLV (16),
/// terminator (2) and 50 reserved bytes.
pub const LACP_PDU_LEN: usize = 110;

fn lacp_write_info(out: &mut [u8], tlv_type: u8, info: &LacpInfo) {
    out[0] = tlv_type;
    out[1] = 20;
    out[2..4].copy_from_slice(&info.system_priority.to_be_bytes());
    out[4..10].copy_from_slice(&info.system);
    out[10..12].copy_from_slice(&info.key.to_be_bytes());
    out[12..14].copy_from_slice(&info.port_priority.to_be_bytes());
    out[14..16].copy_from_slice(&info.port.to_be_bytes());
    out[16] = info.state;
    out[17..20].fill(0);
}

fn lacp_read_info(tlv: &[u8]) -> LacpInfo {
    let be16 = |at: usize| u16::from_be_bytes([tlv[at], tlv[at + 1]]);
    LacpInfo {
        system_priority: be16(2),
        system: [tlv[4], tlv[5], tlv[6], tlv[7], tlv[8], tlv[9]],
        key: be16(10),
        port_priority: be16(12),
        port: be16(14),
        state: tlv[16],
    }
}

/// Encode an LACPDU (Slow Protocols subtype 1, version 1) with actor and
/// partner; the collector's maximum delay is 0 (`AD_COLLECTOR_MAX_DELAY`).
pub fn lacp_pdu_encode(actor: &LacpInfo, partner: &LacpInfo) -> [u8; LACP_PDU_LEN] {
    let mut out = [0u8; LACP_PDU_LEN];
    out[0] = AD_TYPE_LACPDU;
    out[1] = 1;
    lacp_write_info(&mut out[2..22], 1, actor);
    lacp_write_info(&mut out[22..42], 2, partner);
    out[42] = 3;
    out[43] = 16;
    out
}

/// Decode an LACPDU into actor and partner; `None` for another subtype or a
/// short one. The version, the TLV types and the reserved bytes are not
/// checked, as the standard demands of a receiver ("shall not validate") and
/// as Linux has it: a later version keeps these fields where they are.
pub fn lacp_pdu_decode(bytes: &[u8]) -> Option<(LacpInfo, LacpInfo)> {
    if bytes.len() < LACP_PDU_LEN || bytes[0] != AD_TYPE_LACPDU {
        return None;
    }
    Some((
        lacp_read_info(&bytes[2..22]),
        lacp_read_info(&bytes[22..42]),
    ))
}

// ── State ───────────────────────────────────────────────────────────────

/// `pdu_type_t`.
const AD_TYPE_LACPDU: u8 = 1;
const AD_TYPE_MARKER: u8 = 2;
/// `bond_marker_subtype_t`, in `tlv_type`, the third byte of a marker PDU.
const AD_MARKER_INFORMATION_SUBTYPE: u8 = 1;
const AD_MARKER_RESPONSE_SUBTYPE: u8 = 2;

/// `AD_TIMER_INTERVAL`, ms; the timers below count such ticks.
const AD_TIMER_INTERVAL: u64 = 100;
const TICKS_PER_SEC: u16 = 10;
/// `__ad_timer_to_ticks`.
const SHORT_TIMEOUT_TICKS: u16 = 3 * TICKS_PER_SEC;
const LONG_TIMEOUT_TICKS: u16 = 90 * TICKS_PER_SEC;
const FAST_PERIODIC_TICKS: u16 = TICKS_PER_SEC;
const SLOW_PERIODIC_TICKS: u16 = 30 * TICKS_PER_SEC;
const CHURN_DETECTION_TICKS: u16 = 60 * TICKS_PER_SEC;
const AGGREGATE_WAIT_TICKS: u16 = 2 * TICKS_PER_SEC;
/// `ad_ticks_per_sec / AD_MAX_TX_IN_SECOND`.
const TX_TICKS: u16 = TICKS_PER_SEC / 3;
/// `AD_AGGREGATOR_SELECTION_TIMER * ad_ticks_per_sec`.
const AGG_SELECTION_TICKS: u16 = 8 * TICKS_PER_SEC;

/// The port key: ten bits of the user, five of `ad_link_speed_type`, one for
/// full duplex.
const AD_DUPLEX_KEY_MASK: u16 = 0x1;
const AD_SPEED_KEY_MASK: u16 = 0x3e;
const AD_USER_KEY_MASK: u16 = 0xffc0;

/// `ad_link_speed_type` by value, in Mbit/s. No adapter reports 1.
const AD_LINK_SPEEDS: [u32; 20] = [
    0, 1, 10, 100, 1000, 2500, 5000, 10_000, 14_000, 20_000, 25_000, 40_000, 50_000, 56_000,
    80_000, 100_000, 200_000, 400_000, 800_000, 1_600_000,
];

/// `BOND_AD_*`, the values of `ad_select`; bandwidth is the rest.
const BOND_AD_STABLE: u8 = 0;
const BOND_AD_COUNT: u8 = 2;
const BOND_AD_PRIO: u8 = 3;

/// The administrative partner (`ad_initialize_port`'s template): what a port
/// takes for its partner while none answers.
const PARTNER_ADMIN: LacpInfo = LacpInfo {
    system_priority: 0xffff,
    system: [0; 6],
    key: 1,
    port_priority: 0xff,
    port: 1,
    state: 0,
};

/// `rx_states_t`.
#[derive(Clone, Copy, Debug, Default, PartialEq, Eq)]
enum RxState {
    #[default]
    Dummy,
    Initialize,
    PortDisabled,
    LacpDisabled,
    Expired,
    Defaulted,
    Current,
}

/// `periodic_states_t`.
#[derive(Clone, Copy, Debug, Default, PartialEq, Eq)]
enum PeriodicState {
    #[default]
    Dummy,
    Off,
    Fast,
    Slow,
    Tx,
}

/// `mux_states_t`.
#[derive(Clone, Copy, Debug, Default, PartialEq, Eq)]
enum MuxState {
    #[default]
    Dummy,
    Detached,
    Waiting,
    Attached,
    Collecting,
    Distributing,
    CollectingDistributing,
}

/// `churn_state_t`.
#[derive(Clone, Copy, Debug, Default, PartialEq, Eq)]
pub(super) enum ChurnState {
    #[default]
    Monitoring,
    Churned,
    NoChurn,
}

impl ChurnState {
    /// `bond_3ad_churn_desc`.
    pub(super) fn desc(self) -> &'static str {
        match self {
            Self::Monitoring => "monitoring",
            Self::Churned => "churned",
            Self::NoChurn => "none",
        }
    }
}

/// `struct bond_3ad_stats`, for a port and for the bond.
#[derive(Clone, Copy, Debug, Default)]
pub(super) struct AdStats {
    pub(super) lacpdu_rx: u64,
    pub(super) lacpdu_tx: u64,
    pub(super) lacpdu_unknown_rx: u64,
    pub(super) lacpdu_illegal_rx: u64,
    /// Markers received; the bond answers them and never sends its own.
    pub(super) marker_rx: u64,
    pub(super) marker_resp_rx: u64,
    pub(super) marker_resp_tx: u64,
    pub(super) marker_unknown_rx: u64,
}

/// `struct ad_bond_info`.
#[derive(Clone, Debug, Default)]
pub(super) struct AdBond {
    /// `system.sys_priority` and `system.sys_mac_addr`.
    pub(super) sys_priority: u16,
    pub(super) system: [u8; 6],
    pub(super) stats: AdStats,
    /// Ticks until the first choice of an aggregator.
    agg_select_timer: u16,
    /// The identifier given to the last aggregator.
    aggregator_identifier: u16,
    /// Counts ports joining an aggregator, see [`Port::joined`].
    joins: u32,
}

/// `struct port`. The flags of `sm_vars` are fields; `AD_PORT_STANDBY` is
/// never set in Linux, and `AD_PORT_MATCHED` only read where it is set.
#[derive(Clone, Debug, Default)]
pub(super) struct Port {
    /// The operational actor: `actor_port_number`, `actor_port_priority`,
    /// `actor_system`, `actor_system_priority`, `actor_oper_port_key` and
    /// `actor_oper_port_state`.
    pub(super) actor: LacpInfo,
    /// `partner_oper`.
    pub(super) partner: LacpInfo,
    actor_admin_port_key: u16,
    /// Need to transmit.
    ntt: bool,
    is_enabled: bool,
    begin: bool,
    lacp_enabled: bool,
    /// `AD_PORT_ACTOR_CHURN` and `AD_PORT_PARTNER_CHURN`, always set and
    /// cleared together.
    churned: bool,
    ready: bool,
    ready_n: bool,
    selected: bool,
    rx_state: RxState,
    rx_timer: u16,
    periodic_state: PeriodicState,
    periodic_timer: u16,
    mux_state: MuxState,
    mux_timer: u16,
    tx_timer: u16,
    churn_actor_timer: u16,
    churn_partner_timer: u16,
    pub(super) churn_actor_state: ChurnState,
    pub(super) churn_partner_state: ChurnState,
    pub(super) churn_actor_count: u32,
    pub(super) churn_partner_count: u32,
    /// The aggregator the port belongs to, by the slave that lends it.
    aggregator: Option<DevUid>,
    /// `lag_ports` is a list with the latest port first: the member with the
    /// highest number is its head.
    joined: u32,
    /// `lacpdu.actor_state`: the state last advertised.
    sent_state: u8,
}

/// `struct aggregator`. Its `lag_ports` are the ports that name it.
#[derive(Clone, Debug, Default)]
pub(super) struct Aggregator {
    pub(super) id: u16,
    is_individual: bool,
    actor_oper_key: u16,
    partner_system: [u8; 6],
    partner_system_priority: u16,
    partner_oper_key: u16,
    is_active: bool,
}

impl Aggregator {
    /// `ad_clear_agg`.
    fn clear(&mut self) {
        *self = Self {
            id: self.id,
            ..Self::default()
        };
    }

    /// `__agg_has_partner`.
    fn has_partner(&self) -> bool {
        self.partner_system != [0; 6]
    }
}

/// `struct ad_slave_info`; unused in other modes.
#[derive(Clone, Debug, Default)]
pub(super) struct AdSlave {
    pub(super) aggregator: Aggregator,
    pub(super) port: Port,
    pub(super) stats: AdStats,
    id: u16,
    pub(super) port_priority: u16,
}

/// `struct ad_info`.
#[derive(Clone, Copy, Debug)]
pub(super) struct AdInfo {
    pub(super) aggregator_id: u16,
    pub(super) ports: u16,
    pub(super) actor_key: u16,
    pub(super) partner_key: u16,
    pub(super) partner_system: [u8; 6],
}

/// What the machines want done once the state lock is dropped.
#[derive(Debug, Default)]
pub(super) struct Actions {
    /// Frames to send, each on its slave.
    frames: TcbChunks<(DevUid, Vec<u8>)>,
    /// `*update_slave_arr`.
    update_slave_arr: bool,
    /// `bond_3ad_set_carrier`.
    set_carrier: bool,
    /// `bond_peer_notify_work_rearm`.
    notify_peers: bool,
}

impl Actions {
    pub(super) fn run(self, bond: &BondDev) {
        for (uid, frame) in &self.frames {
            send(*uid, frame);
        }
        if self.update_slave_arr {
            bond_update_slave_arr(bond);
        }
        if self.set_carrier {
            bond_set_carrier(bond);
        }
        if self.notify_peers {
            bond_peer_notify_reset(bond);
        }
    }
}

/// `dev_queue_xmit` of a control frame on a slave's own device.
pub(super) fn send(uid: DevUid, frame: &[u8]) {
    let Some(dev) = iface::lookup_uid(uid).filter(|d| d.link_up) else {
        return;
    };
    let info = iface::TxSkbInfo {
        priority: crate::fq::TC_PRIO_CONTROL,
        ..iface::TxSkbInfo::default()
    };
    let _ = dev.xmit_meta_info(frame, crate::TxMeta::plain(), info);
}

/// A Slow Protocols frame. "source address is set to be the member's
/// PERMANENT address."
fn slow_frame(source: [u8; 6], pdu: &[u8]) -> Vec<u8> {
    let mut frame = Vec::with_capacity(ETH_HDR_LEN + pdu.len());
    frame.extend_from_slice(&LACPDU_MCAST_ADDR);
    frame.extend_from_slice(&source);
    frame.extend_from_slice(&ETH_P_SLOW);
    frame.extend_from_slice(pdu);
    frame
}

// ── Helpers over ports and aggregators ──────────────────────────────────

/// `lag_ports`: the ports of the aggregator slave number `agg` lends.
fn lag_ports(slaves: &[Slave], agg: usize) -> impl Iterator<Item = &Slave> + '_ {
    let owner = slaves[agg].uid;
    slaves
        .iter()
        .filter(move |sl| sl.ad.port.aggregator == Some(owner))
}

/// `__agg_active_ports`.
fn agg_active_ports(slaves: &[Slave], agg: usize) -> usize {
    lag_ports(slaves, agg)
        .filter(|sl| sl.ad.port.is_enabled)
        .count()
}

/// `__agg_usable_ports`.
fn agg_usable_ports(slaves: &[Slave], agg: usize) -> usize {
    let both = LACP_STATE_COLLECTING | LACP_STATE_DISTRIBUTING;
    lag_ports(slaves, agg)
        .filter(|sl| sl.ad.port.actor.state & both == both)
        .count()
}

/// `__get_link_speed`: the speed's number in the port key, 0 while the link
/// is down or its speed is none of the table's.
fn link_speed(slave: &Slave) -> u16 {
    if slave.link != BOND_LINK_UP {
        return 0;
    }
    let speed = slave.speed.unwrap_or(0);
    AD_LINK_SPEEDS
        .iter()
        .position(|s| *s == speed && speed != 1)
        .unwrap_or(0) as u16
}

/// What the ports of one aggregator amount to.
#[derive(Clone, Copy, Debug, Default)]
struct AggPorts {
    /// `num_of_ports`.
    ports: u32,
    /// `__agg_active_ports`.
    active: u32,
    /// `__agg_ports_priority`.
    priority: u32,
    /// `agg_device_up`: the device of one is up.
    up: bool,
    /// The first port of the list: its [`Port::joined`] and its speed.
    head: (u32, u32),
}

impl AggPorts {
    /// `__get_agg_bandwidth`: by the speed of the first port.
    fn bandwidth(&self) -> u32 {
        self.head.1.saturating_mul(self.active)
    }
}

/// The slave whose aggregator is the active one, if that has a port
/// (`__bond_3ad_get_active_agg_info` finds it through one).
pub(super) fn active_aggregator(slaves: &[Slave]) -> Option<usize> {
    let at = slaves.iter().position(|sl| sl.ad.aggregator.is_active)?;
    lag_ports(slaves, at).next().map(|_| at)
}

/// Whether a slave's port is one of aggregator `owner`, a slave's.
pub(super) fn is_port_of(slave: &Slave, owner: DevUid) -> bool {
    slave.ad.port.aggregator == Some(owner)
}

/// The identifier of the aggregator a slave's port belongs to.
pub(super) fn aggregator_id(slaves: &[Slave], slave: &Slave) -> Option<u16> {
    let owner = slave.ad.port.aggregator?;
    let owner = slaves.iter().find(|sl| sl.uid == owner)?;
    Some(owner.ad.aggregator.id)
}

/// `__bond_3ad_get_active_agg_info`.
pub(super) fn active_agg_info(slaves: &[Slave]) -> Option<AdInfo> {
    let at = active_aggregator(slaves)?;
    let agg = &slaves[at].ad.aggregator;
    Some(AdInfo {
        aggregator_id: agg.id,
        ports: agg_active_ports(slaves, at) as u16,
        actor_key: agg.actor_oper_key,
        partner_key: agg.partner_oper_key,
        partner_system: agg.partner_system,
    })
}

/// `bond_3ad_set_carrier`: whether the bond has carrier, by the active
/// aggregator's ports against `min_links`. With `lacp_strict` a port counts
/// only once it collects and distributes.
pub(super) fn has_carrier(s: &BondState) -> bool {
    let Some(active) = s.slaves.iter().position(|sl| sl.ad.aggregator.is_active) else {
        return false;
    };
    let ports = if s.params.lacp_strict != 0 {
        agg_usable_ports(&s.slaves, active)
    } else {
        agg_active_ports(&s.slaves, active)
    };
    ports as u64 >= u64::from(s.params.min_links)
}

/// Do `change` as with `BOND_SLAVE_NOTIFY_LATER`: remember that listeners
/// have not heard of a new role yet.
pub(super) fn notify_later(slave: &mut Slave, change: impl FnOnce(&mut Slave)) {
    let (backup, rx_disabled) = (slave.backup, slave.rx_disabled);
    let (pending, rx_pending) = (slave.should_notify, slave.should_notify_rx);
    change(slave);
    // A role that went back before anyone was told is no change.
    slave.should_notify = pending != (slave.backup != backup);
    slave.should_notify_rx = rx_pending || slave.rx_disabled != rx_disabled;
}

/// `ad_update_actor_keys`: the port's key by its speed and duplex. Only a
/// full duplex port takes part in LACP; another speed starts the machines
/// again. `reset` clears both parts, for a link that failed.
fn update_actor_keys(slave: &mut Slave, reset: bool) {
    let (speed, full) = if reset {
        (0, false)
    } else {
        // `__get_duplex`.
        let full = slave.link == BOND_LINK_UP && slave.duplex == Some(LinkDuplex::Full);
        (link_speed(slave), full)
    };
    let port = &mut slave.ad.port;
    let old = port.actor.key;
    port.actor_admin_port_key =
        (port.actor_admin_port_key & AD_USER_KEY_MASK) | (speed << 1) | u16::from(full);
    port.actor.key = port.actor_admin_port_key;
    if old != port.actor.key {
        port.lacp_enabled = full;
        if full && speed != 0 && (old & AD_SPEED_KEY_MASK) >> 1 != speed {
            port.begin = true;
        }
    }
}

// ── The machines of one port ────────────────────────────────────────────

/// `__record_default`.
fn record_default(port: &mut Port) {
    port.partner = PARTNER_ADMIN;
    port.actor.state |= LACP_STATE_DEFAULTED;
}

/// Whether two information sets name the same port, key and aggregability:
/// the comparison of `__update_selected` and `__update_default_selected`.
fn same_port(a: &LacpInfo, b: &LacpInfo) -> bool {
    let masked = |i: &LacpInfo| LacpInfo {
        state: i.state & LACP_STATE_AGGREGATION,
        ..*i
    };
    masked(a) == masked(b)
}

/// `ad_rx_machine`: one tick, or a received LACPDU (actor, partner).
fn rx_machine(pdu: Option<&(LacpInfo, LacpInfo)>, port: &mut Port) {
    let last = port.rx_state;
    if port.begin {
        port.rx_state = RxState::Initialize;
        port.churned = true;
    } else if !port.is_enabled {
        port.rx_state = RxState::PortDisabled;
    } else if pdu.is_some()
        && matches!(
            port.rx_state,
            RxState::Expired | RxState::Defaulted | RxState::Current
        )
    {
        if port.rx_state != RxState::Current {
            port.churned = true;
        }
        port.rx_timer = 0;
        port.rx_state = RxState::Current;
    } else if port.rx_timer == 1 {
        port.rx_timer = 0;
        port.rx_state = match last {
            RxState::Expired => RxState::Defaulted,
            RxState::Current => RxState::Expired,
            other => other,
        };
    } else {
        port.rx_timer = port.rx_timer.saturating_sub(1);
        if last == RxState::PortDisabled {
            port.rx_state = if port.lacp_enabled {
                RxState::Expired
            } else {
                RxState::LacpDisabled
            };
        }
    }
    if port.rx_state == last && pdu.is_none() {
        return;
    }
    match port.rx_state {
        RxState::Initialize => {
            port.lacp_enabled = port.actor.key & AD_DUPLEX_KEY_MASK != 0;
            port.selected = false;
            record_default(port);
            port.actor.state &= !LACP_STATE_EXPIRED;
            port.rx_state = RxState::PortDisabled;
            port.partner.state &= !LACP_STATE_SYNC;
        }
        RxState::PortDisabled => port.partner.state &= !LACP_STATE_SYNC,
        RxState::LacpDisabled => {
            port.selected = false;
            record_default(port);
            port.partner.state &= !LACP_STATE_AGGREGATION;
            port.actor.state &= !LACP_STATE_EXPIRED;
        }
        RxState::Expired => {
            port.partner.state &= !LACP_STATE_SYNC;
            port.partner.state |= LACP_STATE_TIMEOUT;
            port.rx_timer = SHORT_TIMEOUT_TICKS;
            port.actor.state |= LACP_STATE_EXPIRED;
            port.churned = true;
        }
        RxState::Defaulted => {
            // `__update_default_selected`.
            if !same_port(&PARTNER_ADMIN, &port.partner) {
                port.selected = false;
            }
            record_default(port);
            port.actor.state &= !LACP_STATE_EXPIRED;
        }
        RxState::Current => {
            if let Some((actor, partner)) = pdu {
                record_pdu(actor, partner, port);
            }
        }
        RxState::Dummy => {}
    }
}

/// `AD_RX_CURRENT`: take over what the partner says of itself (`actor`), and
/// answer when it has the wrong idea of this port (`partner`).
fn record_pdu(actor: &LacpInfo, partner: &LacpInfo, port: &mut Port) {
    // "An illegal loopback occurred on slave": our own LACPDU.
    if actor.system == port.actor.system {
        return;
    }
    // `__update_selected`.
    if !same_port(actor, &port.partner) {
        port.selected = false;
    }
    // `__update_ntt`.
    let told = LACP_STATE_ACTIVITY | LACP_STATE_TIMEOUT | LACP_STATE_SYNC | LACP_STATE_AGGREGATION;
    let known = |mask: u8| {
        let masked = |i: &LacpInfo| LacpInfo {
            state: i.state & mask,
            ..*i
        };
        masked(partner) == masked(&port.actor)
    };
    if !known(told) {
        port.ntt = true;
    }
    // `__choose_matched` and `__record_pdu`: the partner is in sync only
    // with a port it knows, or when it does not aggregate.
    let matched = known(LACP_STATE_AGGREGATION) || actor.state & LACP_STATE_AGGREGATION == 0;
    port.partner = *actor;
    if !matched {
        port.partner.state &= !LACP_STATE_SYNC;
    }
    port.actor.state &= !(LACP_STATE_DEFAULTED | LACP_STATE_EXPIRED);
    port.rx_timer = if port.actor.state & LACP_STATE_TIMEOUT != 0 {
        SHORT_TIMEOUT_TICKS
    } else {
        LONG_TIMEOUT_TICKS
    };
}

/// `ad_periodic_machine`: LACPDUs at the rate the partner asks for.
fn periodic_machine(port: &mut Port) {
    let last = port.periodic_state;
    let partner_fast = port.partner.state & LACP_STATE_TIMEOUT != 0;
    if port.begin
        || !port.lacp_enabled
        || !port.is_enabled
        || (port.actor.state | port.partner.state) & LACP_STATE_ACTIVITY == 0
    {
        port.periodic_state = PeriodicState::Off;
    } else if port.periodic_timer != 0 {
        port.periodic_timer -= 1;
        if port.periodic_timer == 0 {
            port.periodic_state = PeriodicState::Tx;
        } else if last == PeriodicState::Fast && !partner_fast {
            port.periodic_state = PeriodicState::Slow;
        } else if last == PeriodicState::Slow && partner_fast {
            port.periodic_timer = 0;
            port.periodic_state = PeriodicState::Tx;
        }
    } else {
        port.periodic_state = match last {
            PeriodicState::Off => PeriodicState::Fast,
            PeriodicState::Tx if partner_fast => PeriodicState::Fast,
            PeriodicState::Tx => PeriodicState::Slow,
            other => other,
        };
    }
    if port.periodic_state == last {
        return;
    }
    match port.periodic_state {
        PeriodicState::Off => port.periodic_timer = 0,
        // "decrement 1 tick we lost in the PERIODIC_TX cycle"
        PeriodicState::Fast => port.periodic_timer = FAST_PERIODIC_TICKS - 1,
        PeriodicState::Slow => port.periodic_timer = SLOW_PERIODIC_TICKS - 1,
        PeriodicState::Tx => port.ntt = true,
        PeriodicState::Dummy => {}
    }
}

/// One side of `ad_churn_machine`: 60 s after a restart, a side that is not
/// in sync churns.
fn churn(timer: &mut u16, state: &mut ChurnState, count: &mut u32, in_sync: bool) {
    if *timer == 0 {
        return;
    }
    *timer -= 1;
    if *timer != 0 || *state != ChurnState::Monitoring {
        return;
    }
    if in_sync {
        *state = ChurnState::NoChurn;
    } else {
        *count = count.wrapping_add(1);
        *state = ChurnState::Churned;
    }
}

/// `ad_churn_machine`.
fn churn_machine(port: &mut Port) {
    if core::mem::take(&mut port.churned) {
        port.churn_actor_state = ChurnState::Monitoring;
        port.churn_partner_state = ChurnState::Monitoring;
        port.churn_actor_timer = CHURN_DETECTION_TICKS;
        port.churn_partner_timer = CHURN_DETECTION_TICKS;
        return;
    }
    churn(
        &mut port.churn_actor_timer,
        &mut port.churn_actor_state,
        &mut port.churn_actor_count,
        port.actor.state & LACP_STATE_SYNC != 0,
    );
    churn(
        &mut port.churn_partner_timer,
        &mut port.churn_partner_state,
        &mut port.churn_partner_count,
        port.partner.state & LACP_STATE_SYNC != 0,
    );
}

// ── The machines that see the whole bond ────────────────────────────────

/// The bond's state while its machines run. Ports and aggregators go by the
/// number of their slave.
struct Machines<'a> {
    slaves: &'a mut [Slave],
    params: &'a BondParams,
    ad: &'a mut AdBond,
    /// Whether each slave's device is up.
    up: TcbChunks<bool>,
    /// `port->aggregator` of each slave: [`Port::aggregator`] as a number.
    member: TcbChunks<Option<usize>>,
    /// What [`Self::count_ports`] found for each aggregator.
    aggs: TcbChunks<AggPorts>,
    actions: &'a mut Actions,
}

impl<'a> Machines<'a> {
    /// `up` are the slaves whose device is up, looked up before the lock was
    /// taken.
    fn new(s: &'a mut BondState, up: &UpSet, actions: &'a mut Actions) -> Self {
        let BondState {
            slaves, params, ad, ..
        } = s;
        // In pieces, like the lists below: the state lock is held.
        let numbers: TcbMap<DevUid, usize> = slaves
            .iter()
            .enumerate()
            .map(|(at, sl)| (sl.uid, at))
            .collect();
        let number = |owner: DevUid| numbers.get(&owner).copied();
        let member = slaves
            .iter()
            .map(|sl| sl.ad.port.aggregator.and_then(number))
            .collect();
        Self {
            up: slaves.iter().map(|sl| up.has(sl.uid)).collect(),
            member,
            aggs: slaves.iter().map(|_| AggPorts::default()).collect(),
            slaves,
            params,
            ad,
            actions,
        }
    }

    /// Count the ports of every aggregator, in one pass over the slaves.
    fn count_ports(&mut self) {
        for agg in &mut self.aggs {
            *agg = AggPorts::default();
        }
        for (at, sl) in self.slaves.iter().enumerate() {
            let Some(agg) = self.member[at] else {
                continue;
            };
            let agg = &mut self.aggs[agg];
            let port = &sl.ad.port;
            agg.ports += 1;
            agg.up |= self.up[at];
            if port.is_enabled {
                agg.active += 1;
                let priority = u32::from(port.actor.port_priority);
                agg.priority = agg.priority.saturating_add(priority);
            }
            if agg.ports == 1 || port.joined > agg.head.0 {
                let speed = AD_LINK_SPEEDS[usize::from(link_speed(sl))];
                agg.head = (port.joined, speed);
            }
        }
    }

    /// Put port `at` on the list of aggregator `agg`, or on none.
    fn set_member(&mut self, at: usize, agg: Option<usize>) {
        let owner = agg.map(|agg| self.slaves[agg].uid);
        self.member[at] = agg;
        self.port(at).aggregator = owner;
    }

    fn port(&mut self, at: usize) -> &mut Port {
        &mut self.slaves[at].ad.port
    }

    fn agg(&mut self, at: usize) -> &mut Aggregator {
        &mut self.slaves[at].ad.aggregator
    }

    /// `bond_3ad_state_machine_handler`, the part under `mode_lock`.
    fn tick(&mut self) {
        if self.slaves.is_empty() {
            return;
        }
        // `bond_agg_timer_advance`.
        if self.ad.agg_select_timer != 0 {
            self.ad.agg_select_timer -= 1;
            if self.ad.agg_select_timer == 0 {
                self.agg_selection_logic();
            }
        }
        for at in 0..self.slaves.len() {
            rx_machine(None, self.port(at));
            periodic_machine(self.port(at));
            self.port_selection_logic(at);
            self.mux_machine(at);
            self.tx_machine(at);
            churn_machine(self.port(at));
            self.port(at).begin = false;
        }
    }

    /// `__port_rx_notify_pending`: with independent control a port says that
    /// it collects only once listeners know it.
    fn rx_notify_pending(&self, at: usize) -> bool {
        self.params.coupled_control == 0 && self.slaves[at].should_notify_rx
    }

    /// `__update_lacpdu_from_port` and `ad_lacpdu_send`.
    fn lacpdu_send(&mut self, at: usize) {
        let pending = self.rx_notify_pending(at);
        let slave = &mut self.slaves[at];
        let mut actor = slave.ad.port.actor;
        if pending {
            actor.state &= !LACP_STATE_COLLECTING;
        }
        slave.ad.port.sent_state = actor.state;
        slave.ad.stats.lacpdu_tx += 1;
        self.ad.stats.lacpdu_tx += 1;
        let pdu = lacp_pdu_encode(&actor, &slave.ad.port.partner);
        let frame = slow_frame(slave.perm_hwaddr, &pdu);
        self.actions.frames.push((slave.uid, frame));
    }

    /// `ad_tx_machine`: at most three LACPDUs a second.
    fn tx_machine(&mut self, at: usize) {
        let pending = self.rx_notify_pending(at);
        let port = self.port(at);
        // "Advertise Collecting if it was masked in the last LACPDU"
        if port.actor.state & !port.sent_state & LACP_STATE_COLLECTING != 0 && !pending {
            port.ntt = true;
        }
        port.tx_timer = port.tx_timer.saturating_sub(1);
        if port.tx_timer == 0 && port.ntt && port.lacp_enabled {
            port.ntt = false;
            port.tx_timer = TX_TICKS;
            self.lacpdu_send(at);
        }
    }

    /// `__set_agg_ports_ready(agg, __agg_ports_are_ready(agg))`.
    fn refresh_ready(&mut self, agg: Option<usize>) {
        let Some(agg) = agg else {
            return;
        };
        let on_list = |member: &Option<usize>| *member == Some(agg);
        let mut ready = true;
        for (sl, member) in self.slaves.iter().zip(&self.member) {
            ready &= !on_list(member) || sl.ad.port.ready_n;
        }
        for (sl, member) in self.slaves.iter_mut().zip(&self.member) {
            if on_list(member) {
                sl.ad.port.ready = ready;
            }
        }
    }

    /// `__enable_port`: collect and distribute, if the slave is up.
    fn enable_port(&mut self, at: usize) {
        let slave = &mut self.slaves[at];
        if slave.link == BOND_LINK_UP && self.up[at] {
            notify_later(slave, set_slave_active_flags);
        }
    }

    /// `__disable_port`.
    fn disable_port(&mut self, at: usize) {
        let params = self.params;
        notify_later(&mut self.slaves[at], |sl| {
            set_slave_inactive_flags(params, sl);
        });
    }

    /// `ad_enable_collecting`: receive, if the slave is up.
    fn enable_collecting(&mut self, at: usize) {
        let slave = &mut self.slaves[at];
        if slave.link == BOND_LINK_UP && self.up[at] {
            // `bond_set_slave_rx_enabled_flags`.
            notify_later(slave, |sl| {
                sl.inactive = false;
                sl.rx_disabled = false;
            });
        }
    }

    /// `ad_enable_collecting_distributing`, in the active aggregator.
    fn enable_collecting_distributing(&mut self, at: usize, active: bool) {
        if !active {
            return;
        }
        self.enable_port(at);
        self.actions.set_carrier = true;
        self.actions.update_slave_arr = true;
        // `ad_cond_set_peer_notif`.
        if self.params.broadcast_neighbor != 0 {
            self.actions.notify_peers = true;
        }
    }

    /// `ad_disable_collecting_distributing`, or `ad_disable_distributing`
    /// where the port goes on receiving: only in an aggregator whose partner
    /// answers.
    fn disable(&mut self, at: usize, agg: Option<usize>, receive: bool) {
        let answers = agg.is_some_and(|a| self.slaves[a].ad.aggregator.has_partner());
        if !answers {
            return;
        }
        if receive {
            // `bond_set_slave_tx_disabled_flags`.
            notify_later(&mut self.slaves[at], |sl| sl.backup = true);
        } else {
            self.disable_port(at);
        }
        self.actions.set_carrier = true;
        self.actions.update_slave_arr = true;
    }

    /// `ad_mux_machine`: attach the port to its aggregator, then let it
    /// collect and distribute as both ends agree.
    fn mux_machine(&mut self, at: usize) {
        let agg = self.member[at];
        let active = agg.is_some_and(|a| self.slaves[a].ad.aggregator.is_active);
        let coupled = self.params.coupled_control != 0;
        let select_timer = self.ad.agg_select_timer != 0;
        let slave_backup = self.slaves[at].backup;
        let slave_rx_disabled = self.slaves[at].rx_disabled;
        let port = self.port(at);
        let last = port.mux_state;
        let partner_sync = port.partner.state & LACP_STATE_SYNC != 0;
        let partner_collects = port.partner.state & LACP_STATE_COLLECTING != 0;
        let actor_sync = port.actor.state & LACP_STATE_SYNC != 0;
        // `__port_move_to_attached_state`.
        let detach = !port.selected || !partner_sync || !actor_sync;
        if port.begin {
            port.mux_state = MuxState::Detached;
        } else {
            match last {
                MuxState::Dummy => {}
                MuxState::Detached => {
                    if port.selected {
                        port.mux_state = MuxState::Waiting;
                    }
                }
                MuxState::Waiting => {
                    if !port.selected {
                        port.ready_n = false;
                        port.mux_state = MuxState::Detached;
                        self.refresh_ready(agg);
                    } else {
                        if port.mux_timer != 0 {
                            port.mux_timer -= 1;
                            if port.mux_timer == 0 {
                                port.ready_n = true;
                            }
                        }
                        self.refresh_ready(agg);
                        let port = self.port(at);
                        if port.ready && port.mux_timer == 0 {
                            port.mux_state = MuxState::Attached;
                        }
                    }
                }
                MuxState::Attached => {
                    if port.selected && partner_sync && !select_timer {
                        if active {
                            port.mux_state = if coupled {
                                MuxState::CollectingDistributing
                            } else {
                                MuxState::Collecting
                            };
                        }
                    } else if !port.selected {
                        port.ready_n = false;
                        port.mux_state = MuxState::Detached;
                        self.refresh_ready(agg);
                    } else if active {
                        port.actor.state |= LACP_STATE_SYNC;
                    }
                }
                MuxState::CollectingDistributing => {
                    if detach {
                        port.mux_state = MuxState::Attached;
                    } else if active && slave_backup {
                        // "make sure that a collecting distributing port in
                        // an active aggregator is enabled"
                        self.enable_port(at);
                        self.actions.update_slave_arr = true;
                    }
                }
                MuxState::Collecting => {
                    if detach {
                        port.mux_state = MuxState::Attached;
                    } else if partner_collects {
                        port.mux_state = MuxState::Distributing;
                    } else if active && slave_rx_disabled {
                        self.enable_collecting(at);
                        self.actions.update_slave_arr = true;
                    }
                }
                MuxState::Distributing => {
                    if detach || !partner_collects {
                        port.mux_state = MuxState::Collecting;
                    } else if active && slave_backup {
                        self.enable_port(at);
                        self.actions.update_slave_arr = true;
                    }
                }
            }
        }
        let port = self.port(at);
        if port.mux_state == last {
            return;
        }
        let transfer = LACP_STATE_COLLECTING | LACP_STATE_DISTRIBUTING;
        match port.mux_state {
            MuxState::Dummy => {}
            MuxState::Detached => {
                port.actor.state &= !(LACP_STATE_SYNC | transfer);
                port.ntt = true;
                self.disable(at, agg, false);
            }
            MuxState::Waiting => port.mux_timer = AGGREGATE_WAIT_TICKS,
            MuxState::Attached => {
                if active {
                    port.actor.state |= LACP_STATE_SYNC;
                } else {
                    port.actor.state &= !LACP_STATE_SYNC;
                }
                port.actor.state &= !transfer;
                port.ntt = true;
                self.disable(at, agg, false);
            }
            MuxState::CollectingDistributing => {
                port.actor.state |= LACP_STATE_SYNC | transfer;
                port.ntt = true;
                self.enable_collecting_distributing(at, active);
            }
            MuxState::Collecting => {
                port.actor.state |= LACP_STATE_SYNC | LACP_STATE_COLLECTING;
                port.actor.state &= !LACP_STATE_DISTRIBUTING;
                port.ntt = true;
                if active {
                    self.enable_collecting(at);
                }
                self.disable(at, agg, true);
            }
            MuxState::Distributing => {
                port.actor.state |= LACP_STATE_SYNC | LACP_STATE_DISTRIBUTING;
                self.enable_collecting_distributing(at, active);
            }
        }
    }

    /// `ad_port_selection_logic`: give a port that is not selected an
    /// aggregator, one of the same key and partner or a free one.
    fn port_selection_logic(&mut self, at: usize) {
        if self.port(at).selected {
            return;
        }
        if let Some(old) = self.member[at] {
            self.set_member(at, None);
            if !self.member.contains(&Some(old)) {
                self.agg(old).clear();
            }
        }
        self.count_ports();
        let (actor, partner) = (self.port(at).actor, self.port(at).partner);
        let mut free = None;
        let mut found = None;
        for candidate in 0..self.slaves.len() {
            if self.aggs[candidate].ports == 0 {
                free = free.or(Some(candidate));
                continue;
            }
            let agg = self.agg(candidate);
            if agg.actor_oper_key == actor.key
                && agg.partner_system == partner.system
                && agg.partner_system_priority == partner.system_priority
                && agg.partner_oper_key == partner.key
                && agg.has_partner()
                && !agg.is_individual
            {
                found = Some(candidate);
                break;
            }
        }
        if let (None, Some(free)) = (found, free) {
            let agg = self.agg(free);
            agg.is_individual = actor.key & AD_DUPLEX_KEY_MASK == 0;
            agg.actor_oper_key = actor.key;
            agg.partner_system = partner.system;
            agg.partner_system_priority = partner.system_priority;
            agg.partner_oper_key = partner.key;
        }
        // One aggregator per port: there is always a free one.
        let Some(agg) = found.or(free) else {
            return;
        };
        self.ad.joins = self.ad.joins.wrapping_add(1);
        let joined = self.ad.joins;
        self.set_member(at, Some(agg));
        let port = self.port(at);
        port.joined = joined;
        port.selected = true;
        self.refresh_ready(Some(agg));
        self.agg_selection_logic();
        if !self.agg(agg).is_active {
            self.port(at).actor.state &= !LACP_STATE_SYNC;
        }
    }

    /// `ad_agg_selection_test`: the better of two aggregators by
    /// `ad_select`; one with a partner before one without.
    fn agg_selection_test(&self, best: usize, curr: usize) -> usize {
        let slaves = &*self.slaves;
        let (b, c) = (&slaves[best].ad.aggregator, &slaves[curr].ad.aggregator);
        let (b_ports, c_ports) = (&self.aggs[best], &self.aggs[curr]);
        if b.is_individual != c.is_individual {
            return if b.is_individual { curr } else { best };
        }
        if b.has_partner() != c.has_partner() {
            return if c.has_partner() { curr } else { best };
        }
        let mode = self.params.ad_select;
        if mode == BOND_AD_PRIO && b_ports.priority != c_ports.priority {
            let better = c_ports.priority > b_ports.priority;
            return if better { curr } else { best };
        }
        if matches!(mode, BOND_AD_PRIO | BOND_AD_COUNT) && b_ports.active != c_ports.active {
            let better = c_ports.active > b_ports.active;
            return if better { curr } else { best };
        }
        if c_ports.bandwidth() > b_ports.bandwidth() {
            curr
        } else {
            best
        }
    }

    /// `ad_agg_selection_logic`: choose the one active aggregator. "stable"
    /// keeps it while it has ports and a partner; the other policies choose
    /// again each time.
    fn agg_selection_logic(&mut self) {
        self.count_ports();
        let active = self.slaves.iter().position(|sl| sl.ad.aggregator.is_active);
        let mut best = active.filter(|a| self.aggs[*a].up);
        for agg in 0..self.slaves.len() {
            self.agg(agg).is_active = false;
            if self.aggs[agg].active != 0 && self.aggs[agg].up {
                best = Some(best.map_or(agg, |b| self.agg_selection_test(b, agg)));
            }
        }
        if let (Some(new), Some(old)) = (best, active) {
            let (n, o) = (
                &self.slaves[new].ad.aggregator,
                &self.slaves[old].ad.aggregator,
            );
            let keep = new == old
                || (self.params.ad_select == BOND_AD_STABLE
                    && self.aggs[old].active != 0
                    && (o.has_partner() || !n.has_partner())
                    && (o.actor_oper_key != 0 || n.actor_oper_key == 0));
            if keep {
                self.agg(old).is_active = true;
                best = None;
            }
        }
        if let Some(best) = best {
            self.agg(best).is_active = true;
            if let Some(old) = active {
                for at in 0..self.slaves.len() {
                    if self.member[at] == Some(old) {
                        self.disable_port(at);
                    }
                }
            }
            self.actions.update_slave_arr = true;
        }
        // "if the selected aggregator is of join individuals (partner_system
        // is NULL), enable their ports"
        let active = self
            .slaves
            .iter()
            .position(|sl| sl.ad.aggregator.is_active && !sl.ad.aggregator.has_partner());
        if active.is_some() {
            for at in 0..self.slaves.len() {
                if self.member[at] == active {
                    self.enable_port(at);
                }
            }
            self.actions.update_slave_arr = true;
        }
        self.actions.set_carrier = true;
    }

    /// `bond_3ad_unbind_slave`: tell the partner, hand the ports of the
    /// slave's aggregator to another one, and take its port off its own.
    fn unbind(&mut self, at: usize) {
        self.port(at).actor.state &= !(LACP_STATE_SYNC
            | LACP_STATE_COLLECTING
            | LACP_STATE_DISTRIBUTING
            | LACP_STATE_AGGREGATION);
        self.lacpdu_send(at);
        self.count_ports();
        let own = self.member[at];
        // Whether an aggregator has ports beside this one.
        let others =
            |aggs: &TcbChunks<AggPorts>, agg: usize| aggs[agg].ports > u32::from(own == Some(agg));
        if others(&self.aggs, at) {
            // One without ports, or with this one only.
            let target = (0..self.slaves.len()).find(|agg| !others(&self.aggs, *agg));
            if let Some(new) = target {
                let mut select = false;
                if own == Some(new) {
                    select = self.agg(new).is_active;
                    self.set_member(at, None);
                }
                let moved = self.agg(at).clone();
                let id = self.agg(new).id;
                *self.agg(new) = Aggregator { id, ..moved };
                self.agg(at).clear();
                for port in 0..self.slaves.len() {
                    if self.member[port] == Some(at) {
                        self.set_member(port, Some(new));
                    }
                }
                if select {
                    self.agg_selection_logic();
                }
            }
        } else if own == Some(at) {
            let was_active = self.agg(at).is_active;
            self.set_member(at, None);
            self.agg(at).clear();
            if was_active {
                self.agg_selection_logic();
            }
        }
        if let Some(agg) = self.member[at] {
            self.set_member(at, None);
            self.count_ports();
            if self.aggs[agg].active == 0 {
                let was_active = self.agg(agg).is_active;
                if self.aggs[agg].ports == 0 {
                    self.agg(agg).clear();
                }
                if was_active {
                    self.agg_selection_logic();
                }
            }
        }
    }
}

// ── What the rest of the driver calls ───────────────────────────────────

/// The bond's system identity: `ad_actor_system`, else its own address.
fn set_system(s: &mut BondState, bond_mac: [u8; 6]) {
    s.ad.sys_priority = s.params.ad_actor_sys_prio;
    s.ad.system = if s.params.ad_actor_system == [0; 6] {
        bond_mac
    } else {
        s.params.ad_actor_system
    };
}

/// `__ad_actor_update_port`.
fn actor_update_port(ad: &AdBond, slave: &mut Slave) {
    let port = &mut slave.ad.port;
    port.actor.system = ad.system;
    port.actor.system_priority = ad.sys_priority;
    port.actor.port_priority = slave.ad.port_priority;
}

/// `bond_3ad_initialize` for the first slave, and `bond_3ad_bind_slave`.
/// `slave` is not on the list yet; `bond_mac` is the bond's address.
pub(super) fn bind_slave(s: &mut BondState, slave: &mut Slave, bond_mac: [u8; 6]) {
    let id = match s.slaves.last() {
        None => {
            s.ad.aggregator_identifier = 0;
            set_system(s, bond_mac);
            s.ad.agg_select_timer = AGG_SELECTION_TICKS;
            1
        }
        Some(prev) => prev.ad.id.wrapping_add(1),
    };
    let mut state = LACP_STATE_AGGREGATION;
    if s.params.lacp_active != 0 {
        state |= LACP_STATE_ACTIVITY;
    }
    if s.params.lacp_fast != 0 {
        state |= LACP_STATE_TIMEOUT;
    }
    s.ad.aggregator_identifier = s.ad.aggregator_identifier.wrapping_add(1);
    slave.ad.id = id;
    slave.ad.port_priority = PARTNER_ADMIN.port_priority;
    slave.ad.aggregator.id = s.ad.aggregator_identifier;
    slave.ad.port = Port {
        actor: LacpInfo {
            port: id,
            state,
            ..LacpInfo::default()
        },
        partner: PARTNER_ADMIN,
        actor_admin_port_key: s.params.ad_user_port_key << 6,
        is_enabled: true,
        begin: true,
        lacp_enabled: true,
        tx_timer: TX_TICKS,
        ..Port::default()
    };
    update_actor_keys(slave, false);
    actor_update_port(&s.ad, slave);
}

/// `bond_3ad_unbind_slave` for slave number `at`, which leaves the list next.
pub(super) fn unbind_slave(s: &mut BondState, at: usize, up: &UpSet, actions: &mut Actions) {
    Machines::new(s, up, actions).unbind(at);
}

/// `bond_3ad_adapter_speed_duplex_changed`.
pub(super) fn adapter_speed_duplex_changed(slave: &mut Slave) {
    update_actor_keys(slave, false);
}

/// `bond_3ad_handle_link_change` for each of `changes`: a slave's number, and
/// whether its link is up now. `up` are the slaves whose device is up.
pub(super) fn handle_link_changes(
    s: &mut BondState,
    changes: &TcbChunks<(usize, bool)>,
    up: &UpSet,
    actions: &mut Actions,
) {
    if changes.is_empty() {
        return;
    }
    let mut machines = Machines::new(s, up, actions);
    for (at, link_up) in changes {
        let slave = &mut machines.slaves[*at];
        slave.ad.port.is_enabled = *link_up;
        update_actor_keys(slave, !*link_up);
        machines.agg_selection_logic();
        machines.actions.update_slave_arr = true;
    }
}

/// `bond_3ad_initiate_agg_selection(bond, 1)` of `bond_open`.
pub(super) fn open(s: &mut BondState) {
    s.ad.agg_select_timer = 1;
}

/// `bond_3ad_update_lacp_rate` and `bond_3ad_update_lacp_active`: the option
/// goes into the ports' operational state.
pub(super) fn update_lacp_state(s: &mut BondState) {
    let (fast, active) = (s.params.lacp_fast != 0, s.params.lacp_active != 0);
    for sl in &mut s.slaves {
        let state = &mut sl.ad.port.actor.state;
        *state &= !(LACP_STATE_TIMEOUT | LACP_STATE_ACTIVITY);
        if fast {
            *state |= LACP_STATE_TIMEOUT;
        }
        if active {
            *state |= LACP_STATE_ACTIVITY;
        }
    }
}

/// `bond_3ad_update_ad_actor_settings`: a new system identity or priority
/// goes to the ports, and to the partner.
pub(super) fn update_ad_actor_settings(bond: &BondDev) {
    let bond_mac = bond.dev().map(|d| d.mac).unwrap_or_default();
    let mut guard = bond.state.lock();
    let s = &mut *guard;
    set_system(s, bond_mac);
    for sl in &mut s.slaves {
        actor_update_port(&s.ad, sl);
        sl.ad.port.ntt = true;
    }
}

/// `bond_3ad_state_machine_handler`: one tick of the machines. The next is
/// due after the returned jiffies; `None` when the bond is closed.
pub(super) fn bond_3ad_state_machine_handler(bond: &TcbArc<BondDev>) -> Option<u64> {
    let up = slaves_up(bond);
    let mut actions = Actions::default();
    let notify = {
        let mut s = bond.state.lock();
        if !s.open || s.params.mode != BOND_MODE_8023AD {
            return None;
        }
        Machines::new(&mut s, &up, &mut actions).tick();
        s.slaves
            .iter()
            .any(|sl| sl.should_notify || sl.should_notify_rx)
    };
    actions.run(bond);
    if notify {
        if let Some(_rtnl) = rtnl_trylock() {
            slave_state_notify(bond);
        }
    }
    Some(msecs_to_jiffies(AD_TIMER_INTERVAL).max(1))
}

/// `bond_3ad_lacpdu_recv` → `bond_3ad_rx_indication`: a frame `uid`
/// received on an open 802.3ad bond. Returns whether it was a LACPDU or a
/// marker PDU, which go no further.
pub(super) fn bond_3ad_lacpdu_recv(bond: &BondDev, uid: DevUid, frame: &[u8]) -> bool {
    if frame[12..14] != ETH_P_SLOW || frame[..6] != LACPDU_MCAST_ADDR {
        return false;
    }
    let pdu = &frame[ETH_HDR_LEN..];
    let response = {
        let mut guard = bond.state.lock();
        let s = &mut *guard;
        let Some(slave) = s.slaves.iter_mut().find(|sl| sl.uid == uid) else {
            return false;
        };
        let mut count = |counter: fn(&mut AdStats) -> &mut u64| {
            *counter(&mut slave.ad.stats) += 1;
            *counter(&mut s.ad.stats) += 1;
        };
        if pdu.len() < LACP_PDU_LEN {
            count(|st| &mut st.lacpdu_illegal_rx);
            return false;
        }
        match (pdu[0], pdu[2]) {
            (AD_TYPE_LACPDU, _) => {
                count(|st| &mut st.lacpdu_rx);
                let info = lacp_pdu_decode(pdu);
                rx_machine(info.as_ref(), &mut slave.ad.port);
                None
            }
            (AD_TYPE_MARKER, AD_MARKER_INFORMATION_SUBTYPE) => {
                // `ad_marker_info_received`: the same, as a response.
                count(|st| &mut st.marker_rx);
                count(|st| &mut st.marker_resp_tx);
                let mut marker = slow_frame(slave.perm_hwaddr, &pdu[..LACP_PDU_LEN]);
                marker[ETH_HDR_LEN + 2] = AD_MARKER_RESPONSE_SUBTYPE;
                Some(marker)
            }
            (AD_TYPE_MARKER, AD_MARKER_RESPONSE_SUBTYPE) => {
                count(|st| &mut st.marker_resp_rx);
                None
            }
            (AD_TYPE_MARKER, _) => {
                count(|st| &mut st.marker_unknown_rx);
                None
            }
            _ => {
                count(|st| &mut st.lacpdu_unknown_rx);
                return false;
            }
        }
    };
    if let Some(marker) = response {
        send(uid, &marker);
    }
    true
}

#[cfg(test)]
mod w2l5_lacp_tests {
    use super::*;

    #[test]
    fn lacp_pdu_round_trip_and_rejects() {
        let actor = LacpInfo {
            system_priority: 0x8000,
            system: [0x02, 0, 0, 0, 0, 1],
            key: 7,
            port_priority: 0x8000,
            port: 3,
            state: LACP_STATE_ACTIVITY | LACP_STATE_AGGREGATION | LACP_STATE_SYNC,
        };
        let partner = LacpInfo {
            system: [0x02, 0, 0, 0, 0, 2],
            port: 9,
            ..actor
        };
        let pdu = lacp_pdu_encode(&actor, &partner);
        assert_eq!(lacp_pdu_decode(&pdu), Some((actor, partner)));
        let mut other = pdu;
        other[0] = 2;
        assert!(lacp_pdu_decode(&other).is_none());
        // A receiver does not validate the version or the TLV types.
        other = pdu;
        other[1] = 2;
        other[22] = 1;
        assert_eq!(lacp_pdu_decode(&other), Some((actor, partner)));
        assert!(lacp_pdu_decode(&pdu[..LACP_PDU_LEN - 1]).is_none());
    }
}
