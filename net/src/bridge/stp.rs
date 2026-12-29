// SPDX-License-Identifier: GPL-2.0-or-later
// SPDX-FileCopyrightText: NARF contributors
// Linux kernel credits: see LICENSES.md.

//! The spanning tree protocol of a bridge (IEEE 802.1D-1998):
//! `net/bridge/br_stp.c`, `br_stp_if.c`, `br_stp_timer.c` and
//! `br_stp_bpdu.c`.
//!
//! [`Stp`] is the state machine: a bridge, the time and what is left to do.
//! Its functions run under the lock of the bridges, touch no device and take
//! no time of their own; the BPDUs, notifications and flushes they cause are
//! noted in [`Actions`] and carried out by [`with`] once the lock is dropped.
//! It also decides the states of the ports of a bridge without STP.
//!
//! A timer is a deadline in the bridge or port it belongs to, `None` when it
//! does not run. One kernel timer, armed for the earliest deadline of all
//! bridges, queues a work that runs those that are due ([`expire`]).
//!
//! Times are milliseconds, a jiffy with HZ = 1000.

use alloc::vec::Vec;

use narf_scheduler::narf_time::timer::{self, TimerList, TimerRef};
use narf_scheduler::workqueue::{self, WorkFn, WorkRef, WorkStruct};

use super::port::{BR_BPDU_GUARD, BR_ROOT_BLOCK};
use super::{
    l2_fdb, Bridge, Fdb, Mdb, Port, BRIDGES, BR_STATE_BLOCKING, BR_STATE_DISABLED,
    BR_STATE_FORWARDING, BR_STATE_LEARNING, BR_STATE_LISTENING, EBUSY, EINVAL,
};
use crate::iface::{self, DevUid};

const ERANGE: i32 = 34;
const ENETDOWN: i32 = 100;

/// `MESSAGE_AGE_INCR`.
const MESSAGE_AGE_INCR: u64 = 1000 / 256 + 1;
/// `BR_HOLD_TIME`.
const HOLD_TIME: u64 = 1000;
/// `BR_MIN_HELLO_TIME` and the other limits of br_private_stp.h.
const HELLO_TIMES: core::ops::RangeInclusive<u64> = 1_000..=10_000;
const FORWARD_DELAYS: core::ops::RangeInclusive<u64> = 2_000..=30_000;
const MAX_AGES: core::ops::RangeInclusive<u64> = 6_000..=40_000;
/// `BR_MIN_PATH_COST`, `BR_MAX_PATH_COST`.
const PATH_COSTS: core::ops::RangeInclusive<u32> = 1..=65535;
/// `BR_MAX_PORT_PRIORITY`.
const MAX_PORT_PRIORITY: u32 = 0xffff >> super::port::BR_PORT_BITS;

/// `br->group_addr` of a new bridge: where BPDUs go.
pub(super) const GROUP_ADDR: [u8; 6] = [0x01, 0x80, 0xc2, 0, 0, 0];
/// `LLC_SAP_BSPAN` twice, and an unnumbered information frame.
const LLC: [u8; 3] = [0x42, 0x42, 0x03];
/// `BPDU_TYPE_CONFIG`, `BPDU_TYPE_TCN` and the lengths of the two.
const BPDU_TYPE_CONFIG: u8 = 0;
const BPDU_TYPE_TCN: u8 = 0x80;
const CONFIG_LEN: usize = 35;
const TCN_LEN: usize = 4;
/// `TC_PRIO_CONTROL`.
const TC_PRIO_CONTROL: u32 = 7;

/// `bridge_id`: a priority, then an address; the lower one wins.
pub(super) type BridgeId = [u8; 8];

/// `max_age`, `hello_time` and `forward_delay`.
#[derive(Clone, Copy, Debug)]
pub(super) struct Times {
    pub(super) max_age: u64,
    pub(super) hello_time: u64,
    pub(super) forward_delay: u64,
}

/// `struct br_config_bpdu`.
#[derive(Clone, Copy, Debug)]
struct ConfigBpdu {
    topology_change: bool,
    topology_change_ack: bool,
    root: BridgeId,
    root_path_cost: u32,
    bridge_id: BridgeId,
    port_id: u16,
    message_age: u64,
    times: Times,
}

/// `br_set_ticks`: 1/256 s.
fn ticks(ms: u64) -> [u8; 2] {
    ((ms * 256 / 1000) as u16).to_be_bytes()
}

/// `br_get_ticks`.
fn from_ticks(hi: u8, lo: u8) -> u64 {
    (u64::from(u16::from_be_bytes([hi, lo])) * 1000).div_ceil(256)
}

impl ConfigBpdu {
    /// `br_send_config_bpdu`.
    fn encode(&self) -> Vec<u8> {
        let mut buf = Vec::with_capacity(CONFIG_LEN);
        buf.extend_from_slice(&[0, 0, 0, BPDU_TYPE_CONFIG]);
        buf.push(u8::from(self.topology_change) | (u8::from(self.topology_change_ack) << 7));
        buf.extend_from_slice(&self.root);
        buf.extend_from_slice(&self.root_path_cost.to_be_bytes());
        buf.extend_from_slice(&self.bridge_id);
        buf.extend_from_slice(&self.port_id.to_be_bytes());
        for time in [
            self.message_age,
            self.times.max_age,
            self.times.hello_time,
            self.times.forward_delay,
        ] {
            buf.extend_from_slice(&ticks(time));
        }
        buf
    }

    /// The configuration BPDU of `br_stp_rcv`.
    fn decode(buf: &[u8; CONFIG_LEN]) -> Self {
        let id = |at: usize| -> BridgeId {
            let mut id = [0; 8];
            id.copy_from_slice(&buf[at..at + 8]);
            id
        };
        Self {
            topology_change: buf[4] & 0x01 != 0,
            topology_change_ack: buf[4] & 0x80 != 0,
            root: id(5),
            root_path_cost: u32::from_be_bytes([buf[13], buf[14], buf[15], buf[16]]),
            bridge_id: id(17),
            port_id: u16::from_be_bytes([buf[25], buf[26]]),
            message_age: from_ticks(buf[27], buf[28]),
            times: Times {
                max_age: from_ticks(buf[29], buf[30]),
                hello_time: from_ticks(buf[31], buf[32]),
                forward_delay: from_ticks(buf[33], buf[34]),
            },
        }
    }
}

/// What the state machine leaves to be done without the lock.
#[derive(Debug, Default)]
pub(super) struct Actions {
    /// BPDUs, each with the port it leaves through, and the address they go to.
    bpdus: Vec<(DevUid, Vec<u8>)>,
    group: [u8; 6],
    /// `br_ifinfo_notify(RTM_NEWLINK, NULL, p)`: ports whose state changed.
    notify: Vec<DevUid>,
    /// `br_fdb_cleanup_by_dst` and `br_multicast_disable_port`: ports that
    /// were disabled.
    flush: Vec<DevUid>,
    /// `br_port_state_selection` was run, which ends with
    /// `br_multicast_enable_port` for each port that is not blocked.
    selected: bool,
    /// `mod_delayed_work` of `br->gc_work`: it is due then.
    gc_due: Option<u64>,
}

impl Actions {
    fn run(self, bridge: &str, fdb: &Fdb<DevUid>, mdb: &Mdb) {
        for port in self.flush {
            let gone = super::gone_from(bridge);
            fdb.retain(|e| e.is_static || e.dst != port, gone);
        }
        mdb.settle();
        sync_carrier(bridge);
        for (port, bpdu) in self.bpdus {
            send_bpdu(port, &self.group, &bpdu);
        }
        for port in self.notify {
            crate::netlink_route::bridge::ifinfo_notify(crate::netlink_route::RTM_NEWLINK, port);
        }
    }
}

/// `br_send_bpdu`.
fn send_bpdu(port: DevUid, group: &[u8; 6], bpdu: &[u8]) {
    let Some(dev) = iface::lookup_uid(port) else {
        return;
    };
    let len = LLC.len() + bpdu.len();
    let mut frame = Vec::with_capacity(crate::pkt::ETH_HDR_LEN + len);
    frame.extend_from_slice(group);
    frame.extend_from_slice(&dev.mac);
    frame.extend_from_slice(&(len as u16).to_be_bytes());
    frame.extend_from_slice(&LLC);
    frame.extend_from_slice(bpdu);
    let info = iface::TxSkbInfo {
        priority: TC_PRIO_CONTROL,
        ..iface::TxSkbInfo::default()
    };
    let _ = dev.xmit_meta_info(&frame, crate::TxMeta::plain(), info);
}

/// `netif_carrier_on` / `netif_carrier_off` of `br_port_state_selection`. It
/// is set without the lock: this ends only once what was set is still right.
fn sync_carrier(bridge: &str) {
    loop {
        let wanted = BRIDGES
            .lock()
            .iter()
            .find(|b| b.name == bridge)
            .map(|b| b.carrier);
        let (Some(wanted), Some(dev)) = (wanted, iface::lookup(bridge)) else {
            return;
        };
        if dev.carrier == wanted {
            return;
        }
        iface::set_link_metadata(bridge, wanted, None, None);
    }
}

/// Run `f` on the first bridge that `select` takes, with the lock held, and
/// then what it caused.
pub(super) fn with<R>(
    select: impl Fn(&Bridge) -> bool,
    f: impl FnOnce(&mut Stp<'_>) -> R,
) -> Option<R> {
    let mut out = Actions::default();
    let (result, name, fdb, mdb, next) = {
        let mut g = BRIDGES.lock();
        let br = g.iter_mut().find(|b| select(b))?;
        let result = f(&mut Stp {
            br: &mut *br,
            now: now_ms(),
            out: &mut out,
        });
        out.group = br.group_addr;
        br.mdb
            .sync(br.up, br.ports.iter(), &out.flush, out.selected);
        let next = br.next_deadline();
        (
            result,
            br.name.clone(),
            br.fdb.clone(),
            br.mdb.clone(),
            next,
        )
    };
    if let Some(deadline) = next {
        arm(deadline);
    }
    if let Some(due) = out.gc_due {
        crate::ipv6::timer::arm_at(due.saturating_mul(1_000_000));
    }
    out.run(&name, &fdb, &mdb);
    Some(result)
}

// ── Time ────────────────────────────────────────────────────────────────

/// How far tests moved the clock on.
#[cfg(any(test, feature = "kernel-test"))]
static SKEW: core::sync::atomic::AtomicU64 = core::sync::atomic::AtomicU64::new(0);

#[cfg(any(test, feature = "kernel-test"))]
fn skew() -> u64 {
    SKEW.load(core::sync::atomic::Ordering::Relaxed)
}

#[cfg(not(any(test, feature = "kernel-test")))]
fn skew() -> u64 {
    0
}

/// The clock of the timers.
pub(super) fn now_ms() -> u64 {
    l2_fdb::now_ms() + skew()
}

/// The kernel timer behind the timers of all bridges.
static TIMER: TimerList = TimerList::new(timer_fn, 0);
/// It sends frames and netlink messages, so not from the timer itself.
static WORK: WorkStruct = WorkStruct::new(WorkFn::Sync(work_fn));

fn timer_fn(_: TimerRef) {
    kick();
}

/// Have [`expire`] run soon, where nothing is locked.
pub(super) fn kick() {
    // SAFETY: the work is a static.
    unsafe { workqueue::queue_work(workqueue::system_highpri_wq(), &WORK) };
}

fn work_fn(_: WorkRef) {
    expire();
}

/// Let the timer expire at `deadline`, if it does not before.
pub(super) fn arm(deadline: u64) {
    let delay = timer::msecs_to_jiffies(deadline.saturating_sub(now_ms()));
    // SAFETY: the timer is a static.
    unsafe { timer::timer_reduce(&TIMER, timer::jiffies() + delay) };
}

/// Run the timers of every bridge that are due, and send the queries for
/// members that wait.
pub(super) fn expire() {
    let ids: Vec<u64> = narf_lib::sync::snapshot_pre_reserved(
        || BRIDGES.lock(),
        |bridges| bridges.len(),
        |bridges, ids| ids.extend(bridges.iter().map(|b| b.id)),
    );
    for id in ids {
        with(|b| b.id == id, |stp| stp.run_timers());
    }
    let groups: Vec<_> = BRIDGES
        .lock()
        .iter()
        .map(|b| (b.name.clone(), b.mdb.clone()))
        .collect();
    for (name, mdb) in groups {
        mdb.work(&name);
    }
}

/// Let `ms` pass, with the timers of that time (tests).
#[cfg(any(test, feature = "kernel-test"))]
pub(super) fn __run_for_test(ms: u64) {
    use core::sync::atomic::Ordering::Relaxed;
    let end = now_ms() + ms;
    loop {
        let next = BRIDGES
            .lock()
            .iter()
            .flat_map(|b| [b.next_deadline(), b.mdb.next()])
            .flatten()
            .min();
        let now = now_ms();
        let to = next.unwrap_or(end).min(end).max(now);
        SKEW.fetch_add(to - now, Relaxed);
        if next.is_none_or(|next| next > end) {
            return;
        }
        expire();
    }
}

/// `br_timer_value`: what is left of a timer, in USER_HZ.
pub(super) fn timer_value(timer: Option<u64>, now: u64) -> u64 {
    timer.map_or(0, |at| at.saturating_sub(now) / 10)
}

fn due(timer: &mut Option<u64>, now: u64) -> bool {
    timer.take_if(|at| *at <= now).is_some()
}

impl Bridge {
    /// When the next of its timers expires.
    fn next_deadline(&self) -> Option<u64> {
        let ports = self
            .ports
            .iter()
            .flat_map(|p| [p.message_age_timer, p.forward_delay_timer, p.hold_timer]);
        [self.hello_timer, self.tcn_timer, self.topology_change_timer]
            .into_iter()
            .chain(ports)
            .flatten()
            .min()
    }

    /// `br_is_root_bridge`.
    fn is_root(&self) -> bool {
        self.bridge_id == self.designated_root
    }

    /// `br_get_port(br, br->root_port)`.
    fn root_port(&self) -> Option<&Port> {
        self.ports.iter().find(|p| p.port_no == self.root_port)
    }

    /// `br_is_designated_port`.
    fn is_designated(&self, port: &Port) -> bool {
        port.designated_bridge == self.bridge_id && port.designated_port == port.port_id()
    }
}

// ── The state machine ───────────────────────────────────────────────────

/// A bridge, the time and what the functions of the state machine cause. A
/// port is named by its place in `br.ports`.
#[derive(Debug)]
pub(super) struct Stp<'a> {
    pub(super) br: &'a mut Bridge,
    now: u64,
    out: &'a mut Actions,
}

impl Stp<'_> {
    /// `mod_timer(timer, jiffies + delay)`: it does not expire before the next
    /// tick, whatever delay a BPDU gave.
    fn after(&self, delay: u64) -> Option<u64> {
        Some(self.now + delay.max(1))
    }

    /// The place of the port that is device `uid`.
    pub(super) fn port_of(&self, uid: DevUid) -> Option<usize> {
        self.br.ports.iter().position(|p| p.uid == uid)
    }

    fn notify(&mut self, at: usize) {
        let uid = self.br.ports[at].uid;
        if !self.out.notify.contains(&uid) {
            self.out.notify.push(uid);
        }
    }

    // ── br_stp.c ────────────────────────────────────────────────────────

    /// `br_should_become_root_port`, `root` being the best port so far.
    fn should_become_root_port(&self, at: usize, root: Option<usize>) -> bool {
        let p = &self.br.ports[at];
        if p.state == BR_STATE_DISABLED || self.br.is_designated(p) {
            return false;
        }
        if self.br.bridge_id <= p.designated_root {
            return false;
        }
        let rank = |p: &Port| {
            (
                p.designated_root,
                p.designated_cost.wrapping_add(p.path_cost),
                p.designated_bridge,
                p.designated_port,
                p.port_id(),
            )
        };
        root.is_none_or(|root| rank(p) < rank(&self.br.ports[root]))
    }

    /// `br_root_port_block`: "tried to become root port (blocked)". Without
    /// further superior BPDUs the port forwards again after a while.
    fn root_port_block(&mut self, at: usize) {
        self.br.ports[at].state = BR_STATE_LISTENING;
        self.notify(at);
        if self.br.times.forward_delay > 0 {
            self.br.ports[at].forward_delay_timer = self.after(self.br.times.forward_delay);
        }
    }

    /// `br_root_selection`.
    fn root_selection(&mut self) {
        let mut root = None;
        for at in 0..self.br.ports.len() {
            if !self.should_become_root_port(at, root) {
                continue;
            }
            if self.br.ports[at].has(BR_ROOT_BLOCK) {
                self.root_port_block(at);
            } else {
                root = Some(at);
            }
        }
        let br = &mut *self.br;
        match root {
            None => {
                br.root_port = 0;
                br.designated_root = br.bridge_id;
                br.root_path_cost = 0;
            }
            Some(at) => {
                let p = &br.ports[at];
                br.root_port = p.port_no;
                br.designated_root = p.designated_root;
                br.root_path_cost = p.designated_cost.wrapping_add(p.path_cost);
            }
        }
    }

    /// `br_become_root_bridge`.
    fn become_root_bridge(&mut self) {
        self.br.times = self.br.own_times;
        self.topology_change_detection();
        self.br.tcn_timer = None;
        if self.br.up {
            self.config_bpdu_generation();
            self.br.hello_timer = self.after(self.br.times.hello_time);
        }
    }

    /// `br_transmit_config`.
    fn transmit_config(&mut self, at: usize) {
        if self.br.ports[at].hold_timer.is_some() {
            self.br.ports[at].config_pending = true;
            return;
        }
        let br = &*self.br;
        let message_age = match br.root_port() {
            Some(root) if !br.is_root() => self
                .now
                .wrapping_sub(root.designated_age)
                .wrapping_add(MESSAGE_AGE_INCR),
            _ => 0,
        };
        if message_age >= br.times.max_age {
            return;
        }
        let p = &br.ports[at];
        let bpdu = ConfigBpdu {
            topology_change: br.topology_change,
            topology_change_ack: p.topology_change_ack,
            root: br.designated_root,
            root_path_cost: br.root_path_cost,
            bridge_id: br.bridge_id,
            port_id: p.port_id(),
            message_age,
            times: br.times,
        };
        // `br_send_config_bpdu`: only the kernel's STP sends.
        let stp = br.stp;
        let hold = self.after(HOLD_TIME);
        let p = &mut self.br.ports[at];
        p.topology_change_ack = false;
        p.config_pending = false;
        if stp {
            p.hold_timer = hold;
            self.out.bpdus.push((p.uid, bpdu.encode()));
        }
    }

    /// `br_record_config_information`.
    fn record_config_information(&mut self, at: usize, bpdu: &ConfigBpdu) {
        let left = bpdu.times.max_age.saturating_sub(bpdu.message_age);
        let timer = self.after(left);
        let now = self.now;
        let p = &mut self.br.ports[at];
        p.designated_root = bpdu.root;
        p.designated_cost = bpdu.root_path_cost;
        p.designated_bridge = bpdu.bridge_id;
        p.designated_port = bpdu.port_id;
        p.designated_age = now.wrapping_sub(bpdu.message_age);
        p.message_age_timer = timer;
    }

    /// `br_transmit_tcn`.
    fn transmit_tcn(&mut self) {
        let root = self.br.root_port().map(|p| p.uid);
        if let (Some(uid), true) = (root, self.br.stp) {
            let tcn: [u8; TCN_LEN] = [0, 0, 0, BPDU_TYPE_TCN];
            self.out.bpdus.push((uid, tcn.to_vec()));
        }
    }

    /// `br_should_become_designated_port`.
    fn should_become_designated_port(&self, at: usize) -> bool {
        let br = &*self.br;
        let p = &br.ports[at];
        br.is_designated(p)
            || p.designated_root != br.designated_root
            || (br.root_path_cost, br.bridge_id, p.port_id())
                < (p.designated_cost, p.designated_bridge, p.designated_port)
    }

    /// `br_supersedes_port_info`.
    fn supersedes_port_info(&self, at: usize, bpdu: &ConfigBpdu) -> bool {
        let p = &self.br.ports[at];
        let new = (bpdu.root, bpdu.root_path_cost, bpdu.bridge_id);
        let old = (p.designated_root, p.designated_cost, p.designated_bridge);
        new < old
            || (new == old
                && (bpdu.bridge_id != self.br.bridge_id || bpdu.port_id <= p.designated_port))
    }

    /// `br_topology_change_detection`.
    fn topology_change_detection(&mut self) {
        if !self.br.stp || !self.br.up {
            return;
        }
        let own = self.br.own_times;
        if self.br.is_root() {
            self.set_topology_change(true);
            self.br.topology_change_timer = self.after(own.forward_delay + own.max_age);
        } else if !self.br.topology_change_detected {
            self.transmit_tcn();
            self.br.tcn_timer = self.after(own.hello_time);
        }
        self.br.topology_change_detected = true;
    }

    /// `__br_set_topology_change`: addresses age faster while the topology
    /// changes.
    fn set_topology_change(&mut self, on: bool) {
        let br = &mut *self.br;
        if br.stp && br.topology_change != on {
            br.ageing_time = if on {
                2 * br.times.forward_delay
            } else {
                br.own_ageing_time
            };
        }
        br.topology_change = on;
    }

    /// `br_config_bpdu_generation`.
    fn config_bpdu_generation(&mut self) {
        for at in 0..self.br.ports.len() {
            let p = &self.br.ports[at];
            if p.state != BR_STATE_DISABLED && self.br.is_designated(p) {
                self.transmit_config(at);
            }
        }
    }

    /// `br_configuration_update`.
    fn configuration_update(&mut self) {
        self.root_selection();
        // `br_designated_port_selection`.
        for at in 0..self.br.ports.len() {
            if self.br.ports[at].state != BR_STATE_DISABLED
                && self.should_become_designated_port(at)
            {
                self.become_designated_port(at);
            }
        }
    }

    /// `br_become_designated_port`.
    fn become_designated_port(&mut self, at: usize) {
        let br = &mut *self.br;
        let p = &mut br.ports[at];
        p.designated_root = br.designated_root;
        p.designated_cost = br.root_path_cost;
        p.designated_bridge = br.bridge_id;
        p.designated_port = p.port_id();
    }

    /// `br_make_blocking`.
    fn make_blocking(&mut self, at: usize) {
        let state = self.br.ports[at].state;
        if matches!(state, BR_STATE_DISABLED | BR_STATE_BLOCKING) {
            return;
        }
        if matches!(state, BR_STATE_FORWARDING | BR_STATE_LEARNING) {
            self.topology_change_detection();
        }
        self.br.ports[at].state = BR_STATE_BLOCKING;
        self.notify(at);
        self.br.ports[at].forward_delay_timer = None;
    }

    /// `br_make_forwarding`.
    fn make_forwarding(&mut self, at: usize) {
        if self.br.ports[at].state != BR_STATE_BLOCKING {
            return;
        }
        let forward_delay = self.br.times.forward_delay;
        if !self.br.stp || forward_delay == 0 {
            self.br.ports[at].state = BR_STATE_FORWARDING;
            self.topology_change_detection();
            self.br.ports[at].forward_delay_timer = None;
        } else {
            self.br.ports[at].state = BR_STATE_LISTENING;
        }
        self.notify(at);
        if forward_delay != 0 {
            self.br.ports[at].forward_delay_timer = self.after(forward_delay);
        }
    }

    /// `br_port_state_selection`.
    fn port_state_selection(&mut self) {
        self.out.selected = true;
        for at in 0..self.br.ports.len() {
            let p = &self.br.ports[at];
            if p.state == BR_STATE_DISABLED {
                continue;
            }
            let root = p.port_no == self.br.root_port;
            let designated = !root && self.br.is_designated(p);
            let p = &mut self.br.ports[at];
            if designated {
                p.message_age_timer = None;
            } else {
                p.config_pending = false;
                p.topology_change_ack = false;
            }
            if root || designated {
                self.make_forwarding(at);
            } else {
                self.make_blocking(at);
            }
        }
        let mut ports = self.br.ports.iter();
        self.br.carrier = ports.any(|p| p.state == BR_STATE_FORWARDING);
    }

    /// `br_received_config_bpdu`.
    fn received_config_bpdu(&mut self, at: usize, bpdu: &ConfigBpdu) {
        let was_root = self.br.is_root();
        if self.supersedes_port_info(at, bpdu) {
            self.record_config_information(at, bpdu);
            self.configuration_update();
            self.port_state_selection();
            if !self.br.is_root() && was_root {
                self.br.hello_timer = None;
                if self.br.topology_change_detected {
                    self.br.topology_change_timer = None;
                    self.transmit_tcn();
                    self.br.tcn_timer = self.after(self.br.own_times.hello_time);
                }
            }
            if self.br.ports[at].port_no == self.br.root_port {
                // `br_record_config_timeout_values`.
                self.br.times = bpdu.times;
                self.set_topology_change(bpdu.topology_change);
                self.config_bpdu_generation();
                if bpdu.topology_change_ack {
                    // `br_topology_change_acknowledged`.
                    self.br.topology_change_detected = false;
                    self.br.tcn_timer = None;
                }
            }
        } else if self.br.is_designated(&self.br.ports[at]) {
            // `br_reply`.
            self.transmit_config(at);
        }
    }

    /// `br_received_tcn_bpdu`.
    fn received_tcn_bpdu(&mut self, at: usize) {
        if self.br.is_designated(&self.br.ports[at]) {
            self.topology_change_detection();
            // `br_topology_change_acknowledge`.
            self.br.ports[at].topology_change_ack = true;
            self.transmit_config(at);
        }
    }

    /// `br_set_hello_time`, in USER_HZ.
    pub(super) fn set_hello_time(&mut self, val: u32) -> Result<(), i32> {
        let time = u64::from(val) * 10;
        if !HELLO_TIMES.contains(&time) {
            return Err(ERANGE);
        }
        self.br.own_times.hello_time = time;
        if self.br.is_root() {
            self.br.times.hello_time = time;
        }
        Ok(())
    }

    /// `br_set_max_age`, in USER_HZ.
    pub(super) fn set_max_age(&mut self, val: u32) -> Result<(), i32> {
        let time = u64::from(val) * 10;
        if !MAX_AGES.contains(&time) {
            return Err(ERANGE);
        }
        self.br.own_times.max_age = time;
        if self.br.is_root() {
            self.br.times.max_age = time;
        }
        Ok(())
    }

    /// `br_set_ageing_time`, in USER_HZ.
    pub(super) fn set_ageing_time(&mut self, val: u32) {
        let time = u64::from(val) * 10;
        self.br.own_ageing_time = time;
        self.br.ageing_time = time;
        self.gc_after(0);
    }

    /// The bridge looks for old addresses in `ms` milliseconds (`br->gc_work`).
    fn gc_after(&mut self, ms: u64) {
        let due = l2_fdb::now_ms() + ms;
        self.br.gc_due = Some(due);
        self.out.gc_due = Some(due);
    }

    /// `br_set_forward_delay`, in USER_HZ: any value without STP.
    pub(super) fn set_forward_delay(&mut self, val: u32) -> Result<(), i32> {
        let time = u64::from(val) * 10;
        if self.br.stp && !FORWARD_DELAYS.contains(&time) {
            return Err(ERANGE);
        }
        self.apply_forward_delay(time);
        Ok(())
    }

    /// `__br_set_forward_delay`.
    fn apply_forward_delay(&mut self, time: u64) {
        self.br.own_times.forward_delay = time;
        if self.br.is_root() {
            self.br.times.forward_delay = time;
        }
    }

    // ── br_stp_if.c ─────────────────────────────────────────────────────

    /// `br_init_port`.
    fn init_port(&mut self, at: usize) {
        self.become_designated_port(at);
        let p = &mut self.br.ports[at];
        p.state = BR_STATE_BLOCKING;
        p.topology_change_ack = false;
        p.config_pending = false;
    }

    /// `new_nbp` and `list_add_rcu`: a port that is disabled so far.
    pub(super) fn add_port(&mut self, port: Port) {
        self.br.ports.push(port);
        let at = self.br.ports.len() - 1;
        self.init_port(at);
        self.br.ports[at].state = BR_STATE_DISABLED;
    }

    /// `br_stp_enable_bridge` of `ndo_open`; `usable` tells whether a device
    /// is up and has carrier. The device is up only once it was opened.
    pub(super) fn enable_bridge(&mut self, usable: impl Fn(DevUid) -> bool) {
        if self.br.stp {
            self.br.hello_timer = self.after(self.br.times.hello_time);
        }
        // HZ / 10.
        self.gc_after(100);
        self.config_bpdu_generation();
        for at in 0..self.br.ports.len() {
            if usable(self.br.ports[at].uid) {
                self.enable_port(at);
            }
        }
        self.br.up = true;
    }

    /// `br_stp_disable_bridge` of `ndo_stop`.
    pub(super) fn disable_bridge(&mut self) {
        for at in 0..self.br.ports.len() {
            if self.br.ports[at].state != BR_STATE_DISABLED {
                self.disable_port(at);
            }
        }
        self.set_topology_change(false);
        let br = &mut *self.br;
        br.topology_change_detected = false;
        br.hello_timer = None;
        br.topology_change_timer = None;
        br.tcn_timer = None;
        br.gc_due = None;
        br.up = false;
    }

    /// `br_stp_enable_port`.
    pub(super) fn enable_port(&mut self, at: usize) {
        self.init_port(at);
        self.port_state_selection();
        self.notify(at);
    }

    /// `br_stp_disable_port`.
    pub(super) fn disable_port(&mut self, at: usize) {
        let was_root = self.br.is_root();
        self.become_designated_port(at);
        let p = &mut self.br.ports[at];
        p.state = BR_STATE_DISABLED;
        p.topology_change_ack = false;
        p.config_pending = false;
        p.message_age_timer = None;
        p.forward_delay_timer = None;
        p.hold_timer = None;
        let uid = p.uid;
        self.notify(at);
        if !self.out.flush.contains(&uid) {
            self.out.flush.push(uid);
        }
        self.reconfigure(was_root);
    }

    /// The end of every change of the bridge or a port.
    fn reconfigure(&mut self, was_root: bool) {
        self.configuration_update();
        self.port_state_selection();
        if self.br.is_root() && !was_root {
            self.become_root_bridge();
        }
    }

    /// `br_stp_set_enabled`. NARF has no `/sbin/bridge-stp` to hand STP to, so
    /// it is always the kernel's.
    pub(super) fn set_enabled(&mut self, on: bool) {
        if on == self.br.stp {
            return;
        }
        if !on {
            // `br_stp_stop`: the timers go on, and what the ports were told
            // ends with their message age.
            self.br.stp = false;
            return;
        }
        // `br_stp_start`.
        let delay = self.br.own_times.forward_delay;
        let clamped = delay.clamp(*FORWARD_DELAYS.start(), *FORWARD_DELAYS.end());
        if delay != clamped {
            self.apply_forward_delay(clamped);
        }
        self.br.stp = true;
        if self.br.up {
            self.br.hello_timer = self.after(self.br.times.hello_time);
        }
        self.port_state_selection();
    }

    /// `br_stp_change_bridge_id`.
    pub(super) fn change_bridge_id(&mut self, addr: [u8; 6]) {
        let was_root = self.br.is_root();
        let br = &mut *self.br;
        let mut old = [0u8; 6];
        old.copy_from_slice(&br.bridge_id[2..]);
        br.bridge_id[2..].copy_from_slice(&addr);
        for p in &mut br.ports {
            for id in [&mut p.designated_bridge, &mut p.designated_root] {
                if id[2..] == old {
                    id[2..].copy_from_slice(&addr);
                }
            }
        }
        self.reconfigure(was_root);
    }

    /// `br_stp_recalculate_bridge_id`: the lowest address of the ports, for a
    /// bridge that was given none; `None` when it has that already. A bridge
    /// without ports has the zero address.
    pub(super) fn recalculate_bridge_id(
        &mut self,
        address: impl Fn(DevUid) -> Option<[u8; 6]>,
    ) -> Option<[u8; 6]> {
        let ports = self.br.ports.iter();
        let addr = ports.filter_map(|p| address(p.uid)).min();
        let addr = addr.unwrap_or([0; 6]);
        if self.br.bridge_id[2..] == addr {
            return None;
        }
        self.change_bridge_id(addr);
        Some(addr)
    }

    /// `br_stp_set_bridge_priority`.
    pub(super) fn set_bridge_priority(&mut self, priority: u16) {
        let was_root = self.br.is_root();
        let own = self.br.bridge_id;
        let br = &mut *self.br;
        br.bridge_id[..2].copy_from_slice(&priority.to_be_bytes());
        for p in &mut br.ports {
            let designated = p.designated_bridge == own && p.designated_port == p.port_id();
            if p.state != BR_STATE_DISABLED && designated {
                p.designated_bridge = br.bridge_id;
            }
        }
        self.reconfigure(was_root);
    }

    /// `br_stp_set_port_priority`.
    pub(super) fn set_port_priority(&mut self, at: usize, priority: u32) -> Result<(), i32> {
        if priority > MAX_PORT_PRIORITY {
            return Err(ERANGE);
        }
        let designated = self.br.is_designated(&self.br.ports[at]);
        let own = self.br.bridge_id;
        let p = &mut self.br.ports[at];
        p.priority = priority as u16;
        if designated {
            p.designated_port = p.port_id();
        }
        if p.designated_bridge == own && p.port_id() < p.designated_port {
            self.become_designated_port(at);
            self.port_state_selection();
        }
        Ok(())
    }

    /// `br_stp_set_path_cost`.
    pub(super) fn set_path_cost(&mut self, at: usize, cost: u32) -> Result<(), i32> {
        if !PATH_COSTS.contains(&cost) {
            return Err(ERANGE);
        }
        let p = &mut self.br.ports[at];
        p.admin_cost = true;
        p.path_cost = cost;
        self.configuration_update();
        self.port_state_selection();
        Ok(())
    }

    /// `br_set_port_state` (br_netlink.c) for a device that is `up` or also
    /// `usable`: -EINVAL for no state, -EBUSY while STP runs, -ENETDOWN for a
    /// port that is down.
    pub(super) fn set_port_state(
        &mut self,
        at: usize,
        state: u32,
        up: bool,
        usable: bool,
    ) -> Result<(), i32> {
        if state > u32::from(BR_STATE_BLOCKING) {
            return Err(EINVAL);
        }
        if self.br.stp {
            return Err(EBUSY);
        }
        let state = state as u8;
        if !up || (!usable && state != BR_STATE_DISABLED) {
            return Err(ENETDOWN);
        }
        self.br.ports[at].state = state;
        // Without STP this ends a blocking at once.
        self.port_state_selection();
        Ok(())
    }

    /// `br_port_carrier_check`, and NETDEV_UP and NETDEV_DOWN of
    /// `br_device_event`: the port is usable now, with a link of path cost
    /// `Some`, or it is not. "Don't care about up/down if bridge itself is
    /// down, because port state is checked when bridge is brought up."
    pub(super) fn carrier_check(&mut self, at: usize, cost: Option<u32>) {
        let p = &mut self.br.ports[at];
        if let Some(cost) = cost.filter(|_| !p.admin_cost) {
            p.path_cost = cost;
        }
        let disabled = p.state == BR_STATE_DISABLED;
        if !self.br.up {
            return;
        }
        match cost {
            Some(_) if disabled => self.enable_port(at),
            None if !disabled => self.disable_port(at),
            _ => {}
        }
    }

    // ── br_stp_bpdu.c ───────────────────────────────────────────────────

    /// `br_stp_rcv`: `frame` came to the bridge group address through a port.
    pub(super) fn receive(&mut self, at: usize, frame: &[u8]) {
        // `llc_rcv`: the length field ends the data.
        let Some((header, data)) = frame.split_at_checked(crate::pkt::ETH_HDR_LEN) else {
            return;
        };
        let len = usize::from(u16::from_be_bytes([header[12], header[13]]));
        let Some(buf) = data.get(..len).and_then(|data| data.strip_prefix(&LLC)) else {
            return;
        };
        if buf.len() < TCN_LEN || buf[..3] != [0; 3] {
            return;
        }
        if !self.br.stp || !self.br.up || self.br.ports[at].state == BR_STATE_DISABLED {
            return;
        }
        if self.br.ports[at].has(BR_BPDU_GUARD) {
            // "BPDU received on blocked port".
            self.disable_port(at);
            return;
        }
        match buf[3] {
            BPDU_TYPE_CONFIG => {
                let Some(buf) = buf.first_chunk::<CONFIG_LEN>() else {
                    return;
                };
                let bpdu = ConfigBpdu::decode(buf);
                if bpdu.message_age <= bpdu.times.max_age {
                    self.received_config_bpdu(at, &bpdu);
                }
            }
            BPDU_TYPE_TCN => self.received_tcn_bpdu(at),
            _ => {}
        }
    }

    // ── br_stp_timer.c ──────────────────────────────────────────────────

    /// Run the timers that are due, each once.
    fn run_timers(&mut self) {
        let now = self.now;
        // `br_hello_timer_expired`.
        if due(&mut self.br.hello_timer, now) && self.br.up {
            self.config_bpdu_generation();
            if self.br.stp {
                self.br.hello_timer = self.after(self.br.times.hello_time);
            }
        }
        // `br_tcn_timer_expired`.
        if due(&mut self.br.tcn_timer, now) && !self.br.is_root() && self.br.up {
            self.transmit_tcn();
            self.br.tcn_timer = self.after(self.br.own_times.hello_time);
        }
        // `br_topology_change_timer_expired`.
        if due(&mut self.br.topology_change_timer, now) {
            self.br.topology_change_detected = false;
            self.set_topology_change(false);
        }
        for at in 0..self.br.ports.len() {
            if due(&mut self.br.ports[at].message_age_timer, now) {
                self.message_age_timer_expired(at);
            }
            if due(&mut self.br.ports[at].forward_delay_timer, now) {
                self.forward_delay_timer_expired(at);
            }
            // `br_hold_timer_expired`.
            if due(&mut self.br.ports[at].hold_timer, now) && self.br.ports[at].config_pending {
                self.transmit_config(at);
            }
        }
    }

    /// `br_message_age_timer_expired`: "neighbor lost".
    fn message_age_timer_expired(&mut self, at: usize) {
        if self.br.ports[at].state == BR_STATE_DISABLED {
            return;
        }
        let was_root = self.br.is_root();
        self.become_designated_port(at);
        self.reconfigure(was_root);
    }

    /// `br_forward_delay_timer_expired`.
    fn forward_delay_timer_expired(&mut self, at: usize) {
        match self.br.ports[at].state {
            BR_STATE_LISTENING => {
                self.br.ports[at].state = BR_STATE_LEARNING;
                self.br.ports[at].forward_delay_timer = self.after(self.br.times.forward_delay);
            }
            BR_STATE_LEARNING => {
                self.br.ports[at].state = BR_STATE_FORWARDING;
                // `br_is_designated_for_some_port`.
                let own = self.br.bridge_id;
                let mut ports = self.br.ports.iter();
                if ports.any(|p| p.state != BR_STATE_DISABLED && p.designated_bridge == own) {
                    self.topology_change_detection();
                }
                self.br.carrier = true;
            }
            _ => {}
        }
        self.notify(at);
    }
}

#[cfg(any(test, feature = "kernel-test"))]
mod kernel_smoke {
    use alloc::collections::VecDeque;

    use narf_kernel_test::{kernel_test_in, TestResult};

    use super::super::port::BR_LEARNING;
    use super::*;

    const START: u64 = 1_000_000;

    fn result(run: Result<(), &'static str>) -> TestResult {
        match run {
            Ok(()) => TestResult::Pass,
            Err(e) => TestResult::Fail(e),
        }
    }

    /// A port of `bridge`, as device `number` with cost 100 gives it.
    fn port(bridge: &Bridge, number: u32) -> Port {
        Port {
            uid: DevUid::from_raw(number),
            name: narf_lib::tcb_arena::TcbString::copy_from_str(&alloc::format!("p{number}")),
            port_no: bridge.ports.len() as u16 + 1,
            state: BR_STATE_DISABLED,
            flags: BR_LEARNING,
            pvid: 1,
            path_cost: 100,
            admin_cost: false,
            priority: 32,
            designated_root: [0; 8],
            designated_cost: 0,
            designated_bridge: [0; 8],
            designated_port: 0,
            designated_age: 0,
            topology_change_ack: false,
            config_pending: false,
            message_age_timer: None,
            forward_delay_timer: None,
            hold_timer: None,
            rx: super::super::RxRefs::default(),
        }
    }

    /// Bridges with STP, whose ports are joined by wires.
    struct Net {
        bridges: Vec<Bridge>,
        /// The devices of the two ports of a wire; a port of bridge `n` is
        /// `10 * n + 1` or `10 * n + 2`.
        wires: Vec<(u32, u32)>,
        now: u64,
        sent: VecDeque<(u32, Vec<u8>)>,
    }

    impl Net {
        fn new(bridges: usize, wires: &[(u32, u32)]) -> Self {
            let mut net = Self {
                bridges: Vec::new(),
                wires: wires.to_vec(),
                now: START,
                sent: VecDeque::new(),
            };
            for n in 0..bridges {
                let mac = [0x02, 0, 0, 0, 0, n as u8 + 1];
                net.bridges.push(Bridge::new(n as u64, "br-stp-test", mac));
                net.on(n, |stp| {
                    for i in 1..=2 {
                        let port = port(stp.br, 10 * n as u32 + i);
                        stp.add_port(port);
                    }
                    stp.set_enabled(true);
                    stp.enable_bridge(|_| true);
                });
            }
            net
        }

        /// Run `f` on bridge `n`; its BPDUs go onto the wires.
        fn on(&mut self, n: usize, f: impl FnOnce(&mut Stp<'_>)) {
            let mut out = Actions::default();
            f(&mut Stp {
                br: &mut self.bridges[n],
                now: self.now,
                out: &mut out,
            });
            for (from, bpdu) in out.bpdus {
                let from = from.raw();
                let to = self.wires.iter().find_map(|(a, b)| {
                    if from == *a {
                        Some(*b)
                    } else if from == *b {
                        Some(*a)
                    } else {
                        None
                    }
                });
                if let Some(to) = to {
                    self.sent.push_back((to, bpdu));
                }
            }
        }

        /// Let `ms` pass.
        fn run(&mut self, ms: u64) -> Result<(), &'static str> {
            let end = self.now + ms;
            for _ in 0..100_000 {
                if let Some((to, bpdu)) = self.sent.pop_front() {
                    let mut frame = alloc::vec![0u8; 12];
                    frame.extend_from_slice(&(bpdu.len() as u16 + 3).to_be_bytes());
                    frame.extend_from_slice(&LLC);
                    frame.extend_from_slice(&bpdu);
                    self.on(to as usize / 10, |stp| {
                        if let Some(at) = stp.port_of(DevUid::from_raw(to)) {
                            stp.receive(at, &frame);
                        }
                    });
                    continue;
                }
                let next = self.bridges.iter().filter_map(Bridge::next_deadline).min();
                match next {
                    Some(next) if next <= end => self.now = self.now.max(next),
                    _ => {
                        self.now = end;
                        return Ok(());
                    }
                }
                for n in 0..self.bridges.len() {
                    self.on(n, |stp| stp.run_timers());
                }
            }
            Err("the bridges never come to rest")
        }

        /// The states of all ports, bridge by bridge.
        fn states(&self) -> Vec<u8> {
            let ports = self.bridges.iter().flat_map(|b| &b.ports);
            ports.map(|p| p.state).collect()
        }

        /// The number of each bridge's root port.
        fn root_ports(&self) -> Vec<u16> {
            self.bridges.iter().map(|b| b.root_port).collect()
        }

        fn ageing(&self) -> Vec<u64> {
            self.bridges.iter().map(|b| b.ageing_time).collect()
        }
    }

    /// Three bridges in a ring: one port blocks, and takes over when a wire of
    /// the ring is cut.
    fn smoke_stp_ring() -> TestResult {
        const F: u8 = BR_STATE_FORWARDING;
        const B: u8 = BR_STATE_BLOCKING;
        result((|| {
            // Bridge 0 is the root. Bridge 2 has a port to it and one to
            // bridge 1, whose identifier is lower, so the latter one blocks.
            let mut net = Net::new(3, &[(1, 11), (12, 21), (22, 2)]);
            if net.states() != [BR_STATE_LISTENING; 6] {
                return Err("a port does not begin listening");
            }
            net.run(14_999)?;
            if net.states().contains(&F) || net.states().contains(&BR_STATE_LEARNING) {
                return Err("a port learns before the forward delay");
            }
            net.run(1)?;
            let l = BR_STATE_LEARNING;
            if net.states() != [l, l, l, l, B, l] {
                return Err("wrong states after the forward delay");
            }
            net.run(15_000)?;
            if net.states() != [F, F, F, F, B, F] || net.root_ports() != [0, 1, 2] {
                return Err("the ring did not become a tree");
            }
            if net.bridges[2].root_path_cost != 100 || !net.bridges[2].carrier {
                return Err("wrong path cost or no carrier");
            }
            // The change of the topology is over 35 s after the last one.
            net.run(3_000)?;
            if net.ageing() != [30_000; 3] {
                return Err("addresses do not age faster while the topology changes");
            }
            net.run(37_000)?;
            if net.ageing() != [300_000; 3] || net.bridges[0].topology_change {
                return Err("the topology changes for ever");
            }
            // The wire between bridges 0 and 1 is cut.
            net.wires.remove(0);
            for (n, port) in [(0, 0), (1, 0)] {
                net.on(n, |stp| stp.carrier_check(port, None));
            }
            if net.bridges[1].root_port != 0 {
                return Err("a bridge without a way to the root is not its own");
            }
            // The blocked port waits for the age of what it heard last, then
            // twice for the forward delay.
            net.run(17_000)?;
            if net.states()[4] != B {
                return Err("the blocked port did not wait for the message age");
            }
            net.run(35_000)?;
            let d = BR_STATE_DISABLED;
            if net.states() != [d, F, d, F, F, F] || net.root_ports() != [0, 2, 2] {
                return Err("the blocked port did not take over");
            }
            if net.bridges[1].root_path_cost != 200 || !net.bridges[0].topology_change {
                return Err("wrong path cost, or the root was told nothing");
            }
            net.run(40_000)?;
            if net.ageing() != [300_000; 3] {
                return Err("the change was not acknowledged");
            }
            Ok(())
        })())
    }
    kernel_test_in!("net/bridge", smoke_stp_ring);

    /// The BPDU of a root bridge byte by byte, one a second at most, and what
    /// is no BPDU.
    fn smoke_stp_bpdu() -> TestResult {
        result((|| {
            let mut br = Bridge::new(0, "br-stp-test", [0x02, 0, 0, 0, 0, 1]);
            let mut out = Actions::default();
            let mut stp = Stp {
                br: &mut br,
                now: START,
                out: &mut out,
            };
            let port = port(stp.br, 1);
            stp.add_port(port);
            stp.set_enabled(true);
            stp.enable_bridge(|_| true);
            stp.now += 2_000;
            stp.run_timers();
            #[rustfmt::skip]
            let hello = [
                0, 0, 0, 0, 0,
                0x80, 0, 0x02, 0, 0, 0, 0, 1,
                0, 0, 0, 0,
                0x80, 0, 0x02, 0, 0, 0, 0, 1,
                0x80, 1,
                0, 0, 20, 0, 2, 0, 15, 0,
            ];
            if stp.out.bpdus.len() != 1 || stp.out.bpdus[0].1 != hello {
                return Err("wrong hello BPDU");
            }
            // An inferior one is answered, but not within the hold time.
            let mut frame = alloc::vec![0u8; 13];
            frame.push(38);
            frame.extend_from_slice(&LLC);
            frame.extend_from_slice(&hello);
            frame[14 + 3 + 5] = 0x90;
            for _ in 0..3 {
                stp.receive(0, &frame);
            }
            if stp.out.bpdus.len() != 1 || !stp.br.ports[0].config_pending {
                return Err("a BPDU was sent within the hold time");
            }
            stp.now += HOLD_TIME;
            stp.run_timers();
            if stp.out.bpdus.len() != 2 || stp.br.ports[0].config_pending {
                return Err("the answer that was held back is not sent");
            }
            // A better one that is too old, that is cut short, that has another
            // version, or that is longer than the frame.
            frame[14 + 3 + 5] = 0x10;
            frame[14 + 3 + 17] = 0x10;
            let mut old = frame.clone();
            old[14 + 3 + 27] = 21;
            let mut short = frame.clone();
            short[13] = 37;
            let mut version = frame.clone();
            version[14 + 3 + 2] = 2;
            let mut long = frame.clone();
            long[13] = 39;
            for frame in [&old, &short, &version, &long] {
                stp.receive(0, frame);
                if stp.br.root_port != 0 {
                    return Err("a BPDU that is not valid was taken");
                }
            }
            for len in 0..frame.len() {
                stp.receive(0, &frame[..len]);
            }
            if stp.br.root_port != 0 {
                return Err("a part of a BPDU was taken");
            }
            stp.receive(0, &frame);
            if stp.br.root_port != 1 {
                return Err("a better BPDU was not taken");
            }
            Ok(())
        })())
    }
    kernel_test_in!("net/bridge", smoke_stp_bpdu);
}
