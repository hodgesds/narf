// SPDX-License-Identifier: GPL-2.0-or-later
// SPDX-FileCopyrightText: NARF contributors
// Linux kernel credits: see LICENSES.md.

//! IEEE 802.1Q Multiple Registration Protocol applicant (Linux
//! `net/802/mrp.c`) and its MVRP application (`net/8021q/vlan_mvrp.c`).
//!
//! A real device carrying VLAN devices has one applicant
//! ([`mrp_init_applicant`] when its first VLAN device registers,
//! [`mrp_uninit_applicant`] when the last one goes): it joins the MVRP
//! group address, keeps the attributes declared on it (`app->mad`, ordered
//! as `mrp_attr_cmp`), and runs the applicant state machine of IEEE
//! 802.1Q-2011 10.7 on each event. The join timer (a random delay below
//! `mrp_join_time`, 200 ms) is the transmit opportunity: every attribute
//! sees `MRP_EVENT_TX` and the events it must announce are packed into
//! MRPDUs (`mrp_pdu_append_vecattr_event`: three events per byte, a new
//! VectorAttribute whenever the value does not follow the previous one),
//! sent to `01:80:c2:00:00:21` with EtherType `ETH_P_MVRP`. The periodic
//! timer (`mrp_periodic_time`, 1 s) raises `MRP_EVENT_PERIODIC`. Received
//! MRPDUs ([`mrp_rcv`]) drive the `R_*` events. Linux implements the
//! applicant only (no registrar), and so does this port.
//!
//! LINUX-GAP: an MRPDU is bounded by the device MTU; Linux's bound is the
//! tailroom of an `alloc_skb(mtu + LL_RESERVED_SPACE)` buffer, which the
//! allocator may round up.

extern crate alloc;

use alloc::collections::BTreeMap;
use alloc::sync::Arc;
use alloc::vec::Vec;
use core::sync::atomic::{AtomicBool, AtomicU64, Ordering};

use narf_lib::sync::IrqSafeSpinLock;
use narf_scheduler::narf_time::timer::{self, TimerList, TimerRef};

/// `MRP_MVRP_ADDRESS`.
pub const MRP_MVRP_ADDRESS: [u8; 6] = [0x01, 0x80, 0xc2, 0x00, 0x00, 0x21];
/// `ETH_P_MVRP`.
pub const ETH_P_MVRP: u16 = 0x88F5;
/// `MVRP_ATTR_VID`, `MVRP_ATTR_MAX`.
pub const MVRP_ATTR_VID: u8 = 1;
const MVRP_ATTR_MAX: u8 = 1;
/// `vlan_mrp_app.version`.
const MVRP_VERSION: u8 = 0;
/// `mrp_join_time` / `mrp_periodic_time` (module parameters, ms).
pub const MRP_JOIN_TIME_MS: u64 = 200;
pub const MRP_PERIODIC_TIME_MS: u64 = 1000;

/// `sizeof_field(struct sk_buff, cb)` and `sizeof(struct mrp_skb_cb)`
/// (two pointers): the longest attribute value is their difference.
const SKB_CB_LEN: usize = 48;
const MRP_SKB_CB_LEN: usize = 16;
/// `MRP_END_MARK`.
const MRP_END_MARK: u16 = 0;
/// `MRP_VECATTR_HDR_LEN_MASK` / `MRP_VECATTR_HDR_FLAG_LA` (host order).
const MRP_VECATTR_HDR_LEN_MASK: u16 = 0x1FFF;
const MRP_VECATTR_HDR_FLAG_LA: u16 = 0x2000;

/// `enum mrp_vecattr_event`.
pub const MRP_VECATTR_EVENT_NEW: u8 = 0;
pub const MRP_VECATTR_EVENT_JOIN_IN: u8 = 1;
pub const MRP_VECATTR_EVENT_IN: u8 = 2;
pub const MRP_VECATTR_EVENT_JOIN_MT: u8 = 3;
pub const MRP_VECATTR_EVENT_MT: u8 = 4;
pub const MRP_VECATTR_EVENT_LV: u8 = 5;
const MRP_VECATTR_EVENT_MAX: u8 = 6;

/// `enum mrp_applicant_state`.
pub const MRP_APPLICANT_INVALID: u8 = 0;
pub const MRP_APPLICANT_VO: u8 = 1;
pub const MRP_APPLICANT_VP: u8 = 2;
pub const MRP_APPLICANT_VN: u8 = 3;
pub const MRP_APPLICANT_AN: u8 = 4;
pub const MRP_APPLICANT_AA: u8 = 5;
pub const MRP_APPLICANT_QA: u8 = 6;
pub const MRP_APPLICANT_LA: u8 = 7;
pub const MRP_APPLICANT_AO: u8 = 8;
pub const MRP_APPLICANT_QO: u8 = 9;
pub const MRP_APPLICANT_AP: u8 = 10;
pub const MRP_APPLICANT_QP: u8 = 11;

/// `enum mrp_event`. Linux never raises `MRP_EVENT_NEW` or
/// `MRP_EVENT_REDECLARE` (an applicant only joins and leaves); the columns
/// stay.
#[allow(dead_code)]
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
#[repr(u8)]
enum MrpEvent {
    New = 0,
    Join,
    Lv,
    Tx,
    RNew,
    RJoinIn,
    RIn,
    RJoinMt,
    RMt,
    RLv,
    RLa,
    Redeclare,
    Periodic,
}

/// `enum mrp_tx_action`.
#[derive(Clone, Copy, PartialEq, Eq)]
// The names are Linux's `MRP_TX_ACTION_S_*` table entries.
#[allow(clippy::enum_variant_names)]
enum TxAction {
    SNew,
    SJoinIn,
    SJoinInOptional,
    SInOptional,
    SLv,
}

use MRP_APPLICANT_AA as AA;
use MRP_APPLICANT_AN as AN;
use MRP_APPLICANT_AO as AO;
use MRP_APPLICANT_AP as AP;
use MRP_APPLICANT_LA as LA;
use MRP_APPLICANT_QA as QA;
use MRP_APPLICANT_QO as QO;
use MRP_APPLICANT_QP as QP;
use MRP_APPLICANT_VN as VN;
use MRP_APPLICANT_VO as VO;
use MRP_APPLICANT_VP as VP;

/// `mrp_applicant_state_table[state][event]`, rows VO..QP, columns in
/// `enum mrp_event` order (NEW, JOIN, LV, TX, R_NEW, R_JOIN_IN, R_IN,
/// R_JOIN_MT, R_MT, R_LV, R_LA, REDECLARE, PERIODIC).
const STATE_TABLE: [[u8; 13]; 11] = [
    /* VO */ [VN, VP, VO, VO, VO, AO, VO, VO, VO, VO, VO, VO, VO],
    /* VP */ [VN, VP, VO, AA, VP, AP, VP, VP, VP, VP, VP, VP, VP],
    /* VN */ [VN, VN, LA, AN, VN, VN, VN, VN, VN, VN, VN, VN, VN],
    /* AN */ [AN, AN, LA, QA, AN, AN, AN, AN, AN, VN, VN, VN, AN],
    /* AA */ [VN, AA, LA, QA, AA, QA, AA, AA, AA, VP, VP, VP, AA],
    /* QA */ [VN, QA, LA, QA, QA, QA, QA, AA, AA, VP, VP, VP, AA],
    /* LA */ [VN, AA, LA, VO, LA, LA, LA, LA, LA, LA, LA, LA, LA],
    /* AO */ [VN, AP, AO, AO, AO, QO, AO, AO, AO, VO, VO, VO, AO],
    /* QO */ [VN, QP, QO, QO, QO, QO, QO, AO, AO, VO, VO, VO, QO],
    /* AP */ [VN, AP, AO, QA, AP, QP, AP, AP, AP, VP, VP, VP, AP],
    /* QP */ [VN, QP, QO, QP, QP, QP, QP, AP, AP, VP, VP, VP, AP],
];

/// `mrp_tx_action_table[state]`, VO..QP.
const TX_ACTION: [TxAction; 11] = [
    TxAction::SInOptional,
    TxAction::SJoinIn,
    TxAction::SNew,
    TxAction::SNew,
    TxAction::SJoinIn,
    TxAction::SJoinInOptional,
    TxAction::SLv,
    TxAction::SInOptional,
    TxAction::SInOptional,
    TxAction::SJoinIn,
    TxAction::SInOptional,
];

/// `struct mrp_attr`'s key: `mrp_attr_cmp` orders by type, then length,
/// then the value bytes, which is this tuple's order.
type AttrKey = (u8, u8, Vec<u8>);

/// The PDU being built (`app->pdu` and its `mrp_skb_cb`): the MRPDU from
/// its version byte; the Ethernet header goes on when it is queued.
#[derive(Debug)]
struct Pdu {
    buf: Vec<u8>,
    /// Room for the MRPDU (the device MTU).
    cap: usize,
    /// `mrp_cb(pdu)->mh`: offset of the current Message header.
    mh: Option<usize>,
    /// `mrp_cb(pdu)->vah`: offset of the current VectorAttribute header.
    vah: Option<usize>,
    /// `mrp_cb(pdu)->attrvalue`: the value the next event of the current
    /// Vector would describe.
    attrvalue: Vec<u8>,
}

impl Pdu {
    fn tailroom(&self) -> usize {
        self.cap.saturating_sub(self.buf.len())
    }
}

#[derive(Debug, Default)]
struct State {
    active: bool,
    /// `app->mad`.
    mad: BTreeMap<AttrKey, u8>,
    pdu: Option<Pdu>,
    /// `app->queue`: frames ready to send.
    queue: Vec<Vec<u8>>,
}

/// `struct mrp_applicant`. `repr(C)` with the join timer first: the timer
/// callbacks find the applicant from their `TimerRef`.
#[repr(C)]
struct MrpApplicant {
    join_timer: TimerList,
    periodic_timer: TimerList,
    ifindex: u32,
    /// `app->lock`.
    state: IrqSafeSpinLock<State>,
    /// Join timer runs (tests).
    joins: AtomicU64,
}

/// `dev->mrp_port->applicants[MRP_APPLICATION_MVRP]`, by real ifindex.
static PORTS: IrqSafeSpinLock<Vec<(u32, Arc<MrpApplicant>)>> = IrqSafeSpinLock::new(Vec::new());

fn applicant(ifindex: u32) -> Option<Arc<MrpApplicant>> {
    PORTS
        .lock()
        .iter()
        .find(|(i, _)| *i == ifindex)
        .map(|(_, a)| a.clone())
}

/// `get_random_u32_below(ceil)`.
fn random_below(ceil: u64) -> u64 {
    if ceil <= 1 {
        return 0;
    }
    let mut b = [0u8; 4];
    crate::ip_output::get_random_bytes(&mut b);
    (u64::from(u32::from_ne_bytes(b)) * ceil) >> 32
}

/// Tests drive the timers by hand ([`__join_timer_fire`]); while this is
/// off, nothing is armed.
static TIMERS: AtomicBool = AtomicBool::new(true);

/// Arm `t` at `expires`; a timer that was idle takes a reference on the
/// applicant, which its callback gives back.
fn arm(app: &Arc<MrpApplicant>, t: &TimerList, expires: u64) {
    if !TIMERS.load(Ordering::Acquire) {
        return;
    }
    // The reference comes first: the callback, which gives it back as
    // `mrp_uninit_applicant`'s shutdown does, may run before this function
    // goes on.
    let pending = Arc::into_raw(Arc::clone(app));
    // SAFETY: the timer lives in the `Arc` allocation, which the reference
    // a pending timer holds keeps alive.
    if unsafe { timer::mod_timer_checked(t, expires, false) } != 0 {
        // Pending already, with a reference of its own, or shut down.
        // SAFETY: from `Arc::into_raw` above; the timer did not take it.
        drop(unsafe { Arc::from_raw(pending) });
    }
}

/// `mrp_join_timer_arm`.
fn join_timer_arm(app: &Arc<MrpApplicant>) {
    let delay = random_below(timer::msecs_to_jiffies(MRP_JOIN_TIME_MS));
    arm(app, &app.join_timer, timer::jiffies() + delay);
}

/// `mrp_periodic_timer_arm`.
fn periodic_timer_arm(app: &Arc<MrpApplicant>) {
    arm(
        app,
        &app.periodic_timer,
        timer::jiffies() + timer::msecs_to_jiffies(MRP_PERIODIC_TIME_MS),
    );
}

/// `mrp_attrvalue_inc`: add 1 to the value as a big-endian number.
fn attrvalue_inc(v: &mut [u8]) {
    for b in v.iter_mut().rev() {
        *b = b.wrapping_add(1);
        if *b != 0 {
            break;
        }
    }
}

/// `mrp_pdu_init`.
fn pdu_init(ifindex: u32) -> Option<Pdu> {
    let mtu = crate::iface::lookup_ifindex(ifindex)?.mtu as usize;
    let mut buf = Vec::with_capacity(mtu);
    buf.push(MVRP_VERSION);
    Some(Pdu {
        buf,
        cap: mtu,
        mh: None,
        vah: None,
        attrvalue: Vec::new(),
    })
}

/// `mrp_pdu_append_end_mark`.
fn append_end_mark(pdu: &mut Pdu) -> Result<(), ()> {
    if pdu.tailroom() < 2 {
        return Err(());
    }
    pdu.buf.extend_from_slice(&MRP_END_MARK.to_be_bytes());
    Ok(())
}

/// `mrp_pdu_queue`: close the PDU (an EndMark after the last Message's
/// attribute list, one for the PDU), put the Ethernet header on
/// (`dev_hard_header(..., ETH_P_MVRP, group, dev->dev_addr)`) and queue it.
fn pdu_queue(ifindex: u32, st: &mut State) {
    let Some(mut pdu) = st.pdu.take() else {
        return;
    };
    if pdu.mh.is_some() {
        let _ = append_end_mark(&mut pdu);
    }
    let _ = append_end_mark(&mut pdu);
    let Some(dev) = crate::iface::lookup_ifindex(ifindex) else {
        return;
    };
    let mut frame = Vec::with_capacity(crate::pkt::ETH_HDR_LEN + pdu.buf.len());
    frame.extend_from_slice(&MRP_MVRP_ADDRESS);
    frame.extend_from_slice(&dev.mac);
    frame.extend_from_slice(&ETH_P_MVRP.to_be_bytes());
    frame.extend_from_slice(&pdu.buf);
    st.queue.push(frame);
}

/// `mrp_queue_xmit`: `dev_queue_xmit` each queued PDU on the real device.
fn queue_xmit(ifindex: u32, frames: Vec<Vec<u8>>) {
    let Some(dev) = crate::iface::lookup_ifindex(ifindex) else {
        return;
    };
    for frame in frames {
        let _ = dev.xmit(&frame);
    }
}

/// `mrp_pdu_append_msg_hdr`.
fn append_msg_hdr(pdu: &mut Pdu, attrtype: u8, attrlen: u8) -> Result<(), ()> {
    if pdu.mh.is_some() {
        append_end_mark(pdu)?;
        pdu.mh = None;
        pdu.vah = None;
    }
    if pdu.tailroom() < 2 {
        return Err(());
    }
    pdu.mh = Some(pdu.buf.len());
    pdu.buf.push(attrtype);
    pdu.buf.push(attrlen);
    Ok(())
}

/// `mrp_pdu_append_vecattr_hdr`.
fn append_vecattr_hdr(pdu: &mut Pdu, first: &[u8]) -> Result<(), ()> {
    if pdu.tailroom() < 2 + first.len() {
        return Err(());
    }
    pdu.vah = Some(pdu.buf.len());
    pdu.buf.extend_from_slice(&0u16.to_be_bytes());
    pdu.buf.extend_from_slice(first);
    pdu.attrvalue = first.to_vec();
    Ok(())
}

/// One try of `mrp_pdu_append_vecattr_event` on the PDU; `Err` is the
/// `goto queue`.
fn try_append_event(pdu: &mut Pdu, key: &AttrKey, vaevent: u8) -> Result<(), ()> {
    let (attrtype, attrlen, value) = key;
    let same_msg = pdu
        .mh
        .is_some_and(|mh| pdu.buf[mh] == *attrtype && pdu.buf[mh + 1] == *attrlen);
    if !same_msg {
        append_msg_hdr(pdu, *attrtype, *attrlen)?;
    }
    if pdu.vah.is_none() || pdu.attrvalue != *value {
        append_vecattr_hdr(pdu, value)?;
    }
    let vah = pdu.vah.ok_or(())?;
    let len = u16::from_be_bytes([pdu.buf[vah], pdu.buf[vah + 1]]);
    let pos = len % 3;
    // Three events to a byte; a new byte when the last one is full.
    if pos == 0 {
        if pdu.tailroom() < 1 {
            return Err(());
        }
        pdu.buf.push(0);
    }
    let last = pdu.buf.len() - 1;
    let max = MRP_VECATTR_EVENT_MAX;
    match pos {
        0 => pdu.buf[last] = vaevent * (max * max),
        1 => pdu.buf[last] += vaevent * max,
        _ => pdu.buf[last] += vaevent,
    }
    let len = len + 1;
    pdu.buf[vah..vah + 2].copy_from_slice(&len.to_be_bytes());
    attrvalue_inc(&mut pdu.attrvalue);
    Ok(())
}

/// `mrp_pdu_append_vecattr_event`.
fn append_vecattr_event(
    ifindex: u32,
    st: &mut State,
    key: &AttrKey,
    vaevent: u8,
) -> Result<(), ()> {
    loop {
        if st.pdu.is_none() {
            st.pdu = Some(pdu_init(ifindex).ok_or(())?);
        }
        let pdu = st.pdu.as_mut().ok_or(())?;
        if try_append_event(pdu, key, vaevent).is_ok() {
            return Ok(());
        }
        // A PDU too small for even one event would loop forever; Linux's
        // never is (an MTU below the headers cannot be configured).
        if pdu.mh.is_none() && pdu.buf.len() <= 1 {
            st.pdu = None;
            return Err(());
        }
        pdu_queue(ifindex, st);
    }
}

/// `mrp_attr_event`.
fn attr_event(ifindex: u32, st: &mut State, key: &AttrKey, event: MrpEvent) {
    let Some(&cur) = st.mad.get(key) else {
        return;
    };
    let Some(&next) = STATE_TABLE
        .get(usize::from(cur).wrapping_sub(1))
        .and_then(|row| row.get(event as usize))
    else {
        return;
    };
    if next == MRP_APPLICANT_INVALID {
        return;
    }
    if event == MrpEvent::Tx {
        // "When appending the attribute fails, don't update its state in
        // order to retry at the next TX event."
        match TX_ACTION[usize::from(cur) - 1] {
            TxAction::SJoinInOptional | TxAction::SInOptional => {}
            TxAction::SNew => {
                if append_vecattr_event(ifindex, st, key, MRP_VECATTR_EVENT_NEW).is_err() {
                    return;
                }
            }
            TxAction::SJoinIn => {
                if append_vecattr_event(ifindex, st, key, MRP_VECATTR_EVENT_JOIN_IN).is_err() {
                    return;
                }
            }
            TxAction::SLv => {
                if append_vecattr_event(ifindex, st, key, MRP_VECATTR_EVENT_LV).is_err() {
                    return;
                }
                // "As a pure applicant, sending a leave message implies
                // that the attribute was unregistered and can be
                // destroyed."
                st.mad.remove(key);
                return;
            }
        }
    }
    if let Some(s) = st.mad.get_mut(key) {
        *s = next;
    }
}

/// `mrp_mad_event`: `event` for every attribute, in tree order.
fn mad_event(ifindex: u32, st: &mut State, event: MrpEvent) {
    let keys: Vec<AttrKey> = st.mad.keys().cloned().collect();
    for key in keys {
        attr_event(ifindex, st, &key, event);
    }
}

/// `mrp_request_join`: declare `value` (`mrp_attr_create`, new attributes
/// start in VO) and run `MRP_EVENT_JOIN`.
pub fn mrp_request_join(ifindex: u32, value: &[u8], attrtype: u8) -> Result<(), i32> {
    let app = applicant(ifindex).ok_or(19)?;
    if MRP_SKB_CB_LEN + value.len() > SKB_CB_LEN {
        return Err(12);
    }
    let len = u8::try_from(value.len()).map_err(|_| 12)?;
    let key = (attrtype, len, value.to_vec());
    let mut st = app.state.lock();
    st.mad.entry(key.clone()).or_insert(MRP_APPLICANT_VO);
    attr_event(ifindex, &mut st, &key, MrpEvent::Join);
    Ok(())
}

/// `mrp_request_leave`: `MRP_EVENT_LV` for a declared `value`.
pub fn mrp_request_leave(ifindex: u32, value: &[u8], attrtype: u8) {
    let Some(app) = applicant(ifindex) else {
        return;
    };
    if MRP_SKB_CB_LEN + value.len() > SKB_CB_LEN {
        return;
    }
    let Ok(len) = u8::try_from(value.len()) else {
        return;
    };
    let key = (attrtype, len, value.to_vec());
    let mut st = app.state.lock();
    attr_event(ifindex, &mut st, &key, MrpEvent::Lv);
}

/// The join timer's work (`mrp_join_timer`): a transmit opportunity.
fn join_timer_run(app: &Arc<MrpApplicant>) {
    app.joins.fetch_add(1, Ordering::Relaxed);
    let frames = {
        let mut st = app.state.lock();
        mad_event(app.ifindex, &mut st, MrpEvent::Tx);
        pdu_queue(app.ifindex, &mut st);
        core::mem::take(&mut st.queue)
    };
    queue_xmit(app.ifindex, frames);
    if app.state.lock().active {
        join_timer_arm(app);
    }
}

/// `mrp_periodic_timer`.
fn periodic_timer_run(app: &Arc<MrpApplicant>) {
    let mut st = app.state.lock();
    if st.active {
        mad_event(app.ifindex, &mut st, MrpEvent::Periodic);
        pdu_queue(app.ifindex, &mut st);
        drop(st);
        periodic_timer_arm(app);
    }
}

fn join_timer_fn(r: TimerRef) {
    // SAFETY: `join_timer` is the first field of the repr(C) applicant;
    // the pending timer held this strong reference.
    let app = unsafe { Arc::from_raw(r.as_ptr() as *const MrpApplicant) };
    join_timer_run(&app);
}

fn periodic_timer_fn(r: TimerRef) {
    // SAFETY: `periodic_timer` is a field of the repr(C) applicant; step
    // back to it. The pending timer held this strong reference.
    let app = unsafe {
        let p = (r.as_ptr() as *const u8).sub(core::mem::offset_of!(MrpApplicant, periodic_timer));
        Arc::from_raw(p as *const MrpApplicant)
    };
    periodic_timer_run(&app);
}

/// `mrp_init_applicant(dev, &vlan_mrp_app)`: join the MVRP group address
/// (`dev_mc_add`), start both timers. -EEXIST when `ifindex` has one.
pub fn mrp_init_applicant(ifindex: u32) -> Result<(), i32> {
    if applicant(ifindex).is_some() {
        return Err(17);
    }
    let dev = crate::iface::lookup_ifindex(ifindex).ok_or(19)?;
    crate::iface::dev_hw_addr_add(dev.net_ns_id, ifindex, MRP_MVRP_ADDRESS, false)?;
    let app = Arc::new(MrpApplicant {
        join_timer: TimerList::new(join_timer_fn, 0),
        periodic_timer: TimerList::new(periodic_timer_fn, 0),
        ifindex,
        state: IrqSafeSpinLock::new(State {
            active: true,
            ..State::default()
        }),
        joins: AtomicU64::new(0),
    });
    PORTS.lock().push((ifindex, app.clone()));
    join_timer_arm(&app);
    periodic_timer_arm(&app);
    Ok(())
}

/// `mrp_uninit_applicant`: stop the timers, then one last transmit
/// opportunity flushes what is pending before every attribute goes; the
/// group address is left (`dev_mc_del`).
pub fn mrp_uninit_applicant(ifindex: u32) {
    let app = {
        let mut ports = PORTS.lock();
        let Some(i) = ports.iter().position(|(x, _)| *x == ifindex) else {
            return;
        };
        ports.remove(i).1
    };
    app.state.lock().active = false;
    for t in [&app.join_timer, &app.periodic_timer] {
        if timer::timer_shutdown_sync(t) {
            // The pending timer's reference.
            // SAFETY: taken by `arm` when this timer was armed.
            unsafe { Arc::decrement_strong_count(Arc::as_ptr(&app)) };
        }
    }
    let frames = {
        let mut st = app.state.lock();
        mad_event(ifindex, &mut st, MrpEvent::Tx);
        st.mad.clear();
        pdu_queue(ifindex, &mut st);
        core::mem::take(&mut st.queue)
    };
    queue_xmit(ifindex, frames);
    if let Some(dev) = crate::iface::lookup_ifindex(ifindex) {
        let _ = crate::iface::dev_hw_addr_del(dev.net_ns_id, ifindex, MRP_MVRP_ADDRESS, false);
    }
}

/// `mrp_pdu_parse_end_mark`: `true` (and past it) at an EndMark, or when
/// fewer than two bytes are left.
fn parse_end_mark(pdu: &[u8], off: &mut usize) -> bool {
    match pdu.get(*off..*off + 2) {
        None => true,
        Some(m) if u16::from_be_bytes([m[0], m[1]]) == MRP_END_MARK => {
            *off += 2;
            true
        }
        Some(_) => false,
    }
}

/// `mrp_pdu_parse_vecattr_event`.
fn parse_vecattr_event(ifindex: u32, st: &mut State, mh: (u8, u8), value: &[u8], vaevent: u8) {
    let event = match vaevent {
        MRP_VECATTR_EVENT_NEW => MrpEvent::RNew,
        MRP_VECATTR_EVENT_JOIN_IN => MrpEvent::RJoinIn,
        MRP_VECATTR_EVENT_IN => MrpEvent::RIn,
        MRP_VECATTR_EVENT_JOIN_MT => MrpEvent::RJoinMt,
        MRP_VECATTR_EVENT_MT => MrpEvent::RMt,
        MRP_VECATTR_EVENT_LV => MrpEvent::RLv,
        _ => return,
    };
    let key = (mh.0, mh.1, value.to_vec());
    attr_event(ifindex, st, &key, event);
}

/// `mrp_pdu_parse_vecattr`.
fn parse_vecattr(
    ifindex: u32,
    st: &mut State,
    pdu: &[u8],
    off: &mut usize,
    mh: (u8, u8),
) -> Result<(), ()> {
    let h = pdu.get(*off..*off + 2).ok_or(())?;
    let lenflags = u16::from_be_bytes([h[0], h[1]]);
    *off += 2;
    if lenflags & MRP_VECATTR_HDR_FLAG_LA != 0 {
        mad_event(ifindex, st, MrpEvent::RLa);
    }
    let mut valen = lenflags & MRP_VECATTR_HDR_LEN_MASK;
    // "If valen is 0, only a LeaveAllEvent is present."
    if valen == 0 {
        return Ok(());
    }
    let attrlen = usize::from(mh.1);
    // `sizeof(struct mrp_skb_cb) + attrlen > sizeof_field(struct sk_buff, cb)`.
    if MRP_SKB_CB_LEN + attrlen > SKB_CB_LEN {
        return Err(());
    }
    let mut value = pdu.get(*off..*off + attrlen).ok_or(())?.to_vec();
    *off += attrlen;
    let max = MRP_VECATTR_EVENT_MAX;
    while valen > 0 {
        let mut vaevents = *pdu.get(*off).ok_or(())?;
        *off += 1;
        let vaevent = vaevents / (max * max);
        if vaevent >= max {
            // "The byte is malformed; stop processing."
            return Err(());
        }
        parse_vecattr_event(ifindex, st, mh, &value, vaevent);
        valen -= 1;
        if valen == 0 {
            break;
        }
        attrvalue_inc(&mut value);
        vaevents %= max * max;
        parse_vecattr_event(ifindex, st, mh, &value, vaevents / max);
        valen -= 1;
        if valen == 0 {
            break;
        }
        attrvalue_inc(&mut value);
        vaevents %= max;
        parse_vecattr_event(ifindex, st, mh, &value, vaevents);
        valen -= 1;
        attrvalue_inc(&mut value);
    }
    Ok(())
}

/// `mrp_pdu_parse_msg`.
fn parse_msg(ifindex: u32, st: &mut State, pdu: &[u8], off: &mut usize) -> Result<(), ()> {
    let h = pdu.get(*off..*off + 2).ok_or(())?;
    let mh = (h[0], h[1]);
    *off += 2;
    if mh.0 == 0 || mh.0 > MVRP_ATTR_MAX || mh.1 == 0 {
        return Err(());
    }
    while pdu.len() > *off {
        if parse_end_mark(pdu, off) {
            break;
        }
        parse_vecattr(ifindex, st, pdu, off, mh)?;
    }
    Ok(())
}

/// `mrp_rcv` (the `ETH_P_MVRP` packet handler): an MRPDU received on
/// `dev`, from its network header. A frame unicast to another host is
/// dropped; a device without an applicant, or a PDU of another version,
/// is ignored.
pub fn mrp_rcv(dev: &crate::iface::NetIfaceSnapshot, pkt_type: u8, pdu: &[u8]) {
    if pkt_type == crate::raw_sock::PACKET_OTHERHOST {
        return;
    }
    let Some(app) = applicant(dev.ifindex) else {
        return;
    };
    let Some(&version) = pdu.first() else {
        return;
    };
    if version != MVRP_VERSION {
        return;
    }
    let mut off = 1;
    let mut st = app.state.lock();
    while pdu.len() > off {
        if parse_end_mark(pdu, &mut off) {
            break;
        }
        if parse_msg(dev.ifindex, &mut st, pdu, &mut off).is_err() {
            break;
        }
    }
}

/// The applicant state of `value` on `ifindex` (tests, diagnostics).
pub fn attr_state(ifindex: u32, value: &[u8], attrtype: u8) -> Option<u8> {
    let app = applicant(ifindex)?;
    let len = u8::try_from(value.len()).ok()?;
    let st = app.state.lock();
    st.mad.get(&(attrtype, len, value.to_vec())).copied()
}

/// Whether `ifindex` has an applicant.
pub fn has_applicant(ifindex: u32) -> bool {
    applicant(ifindex).is_some()
}

/// Run `ifindex`'s join timer now (tests drive the transmit opportunities
/// by hand instead of waiting up to `mrp_join_time`).
#[doc(hidden)]
pub fn __join_timer_fire(ifindex: u32) {
    if let Some(app) = applicant(ifindex) {
        join_timer_run(&app);
    }
}

/// Run `ifindex`'s periodic timer now (tests).
#[doc(hidden)]
pub fn __periodic_timer_fire(ifindex: u32) {
    if let Some(app) = applicant(ifindex) {
        periodic_timer_run(&app);
    }
}

/// Arm (`true`, the default) or stop arming the applicants' timers (tests
/// that fire them by hand).
#[doc(hidden)]
pub fn __set_timers(on: bool) {
    TIMERS.store(on, Ordering::Release);
}
