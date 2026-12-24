// SPDX-License-Identifier: GPL-2.0-or-later
// SPDX-FileCopyrightText: NARF contributors
// Linux kernel credits: see LICENSES.md.

//! IEEE 802.1D Generic Attribute Registration Protocol applicant (Linux
//! `net/802/garp.c`, with the STP/LLC receive glue of `net/802/stp.c` and
//! `net/llc/llc_input.c`) and its GVRP application
//! (`net/8021q/vlan_gvrp.c`).
//!
//! As [`super::mrp`], one applicant per real device carrying VLAN devices
//! ([`garp_init_applicant`] / [`garp_uninit_applicant`]): it joins the
//! GVRP group address, keeps the declared attributes (`app->gid`, ordered
//! as `garp_attr_cmp`) and runs the applicant state machine of IEEE
//! 802.1D-2004 12.8 (`garp_applicant_state_table`). The join timer (a
//! random delay below `garp_join_time`, 200 ms) is the transmit
//! opportunity (`GARP_EVENT_TRANSMIT_PDU`): JoinIn and LeaveEmpty
//! messages are packed into GARP PDUs (`garp_pdu_append_attr`) sent as
//! LLC UI frames (DSAP = SSAP = `LLC_SAP_BSPAN`) to `01:80:c2:00:00:21`
//! with an 802.3 length (`llc_mac_hdr_init`). Received GARP PDUs
//! ([`stp_llc_rcv`]) drive the `R_*` events. Applicant only, as Linux.
//!
//! LINUX-GAP: a PDU is bounded by the device MTU (Linux: the tailroom of
//! an `alloc_skb(mtu + LL_RESERVED_SPACE)` buffer, which the allocator may
//! round up); NARF has no LLC layer, so only the `LLC_SAP_BSPAN` UI path
//! `llc_rcv` → `stp_pdu_rcv` takes is ported.

extern crate alloc;

use alloc::collections::BTreeMap;
use alloc::sync::Arc;
use alloc::vec::Vec;
use core::sync::atomic::{AtomicBool, Ordering};

use narf_lib::sync::IrqSafeSpinLock;
use narf_scheduler::narf_time::timer::{self, TimerList, TimerRef};

/// `GARP_GVRP_ADDRESS`.
pub const GARP_GVRP_ADDRESS: [u8; 6] = [0x01, 0x80, 0xc2, 0x00, 0x00, 0x21];
/// `GVRP_ATTR_VID`, `GVRP_ATTR_MAX`.
pub const GVRP_ATTR_VID: u8 = 1;
const GVRP_ATTR_MAX: u8 = 1;
/// `garp_join_time` (module parameter, ms).
pub const GARP_JOIN_TIME_MS: u64 = 200;
/// `GARP_PROTOCOL_ID`, `GARP_END_MARK`.
const GARP_PROTOCOL_ID: u16 = 0x1;
const GARP_END_MARK: u8 = 0;
/// `LLC_SAP_BSPAN`, `LLC_PDU_TYPE_U` (an unnumbered UI command:
/// `llc_pdu_init_as_ui_cmd`), `sizeof(struct llc_pdu_un)`.
pub const LLC_SAP_BSPAN: u8 = 0x42;
const LLC_PDU_TYPE_U: u8 = 3;
const LLC_PDU_UN_LEN: usize = 3;
/// `GARP_ADDR_MIN` / `GARP_ADDR_MAX`: the last address byte of the GARP
/// applications (`stp_pdu_rcv`).
const GARP_ADDR_MIN: u8 = 0x20;
const GARP_ADDR_MAX: u8 = 0x2F;

/// `enum garp_attr_event`.
pub const GARP_LEAVE_ALL: u8 = 0;
pub const GARP_JOIN_EMPTY: u8 = 1;
pub const GARP_JOIN_IN: u8 = 2;
pub const GARP_LEAVE_EMPTY: u8 = 3;
pub const GARP_LEAVE_IN: u8 = 4;
pub const GARP_EMPTY: u8 = 5;

/// `enum garp_applicant_state`.
pub const GARP_APPLICANT_INVALID: u8 = 0;
pub const GARP_APPLICANT_VA: u8 = 1;
pub const GARP_APPLICANT_AA: u8 = 2;
pub const GARP_APPLICANT_QA: u8 = 3;
pub const GARP_APPLICANT_LA: u8 = 4;
pub const GARP_APPLICANT_VP: u8 = 5;
pub const GARP_APPLICANT_AP: u8 = 6;
pub const GARP_APPLICANT_QP: u8 = 7;
pub const GARP_APPLICANT_VO: u8 = 8;
pub const GARP_APPLICANT_AO: u8 = 9;
pub const GARP_APPLICANT_QO: u8 = 10;

/// `enum garp_event`. Linux never raises `GARP_EVENT_R_LEAVE_IN`
/// (`garp_pdu_parse_attr` has no `GARP_LEAVE_IN` case); the row stays.
#[allow(dead_code)]
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
#[repr(u8)]
enum GarpEvent {
    ReqJoin = 0,
    ReqLeave,
    RJoinIn,
    RJoinEmpty,
    REmpty,
    RLeaveIn,
    RLeaveEmpty,
    TransmitPdu,
}

/// `enum garp_action`.
#[derive(Clone, Copy, PartialEq, Eq)]
enum Action {
    None,
    SJoinIn,
    SLeaveEmpty,
}

use GARP_APPLICANT_AA as AA;
use GARP_APPLICANT_AO as AO;
use GARP_APPLICANT_AP as AP;
use GARP_APPLICANT_INVALID as XX;
use GARP_APPLICANT_LA as LA;
use GARP_APPLICANT_QA as QA;
use GARP_APPLICANT_QO as QO;
use GARP_APPLICANT_QP as QP;
use GARP_APPLICANT_VA as VA;
use GARP_APPLICANT_VO as VO;
use GARP_APPLICANT_VP as VP;

const N: Action = Action::None;
const J: Action = Action::SJoinIn;
const L: Action = Action::SLeaveEmpty;

/// `garp_applicant_state_table[state][event]` as `(state, action)`, rows
/// VA..QO, columns in `enum garp_event` order (REQ_JOIN, REQ_LEAVE,
/// R_JOIN_IN, R_JOIN_EMPTY, R_EMPTY, R_LEAVE_IN, R_LEAVE_EMPTY,
/// TRANSMIT_PDU).
const STATE_TABLE: [[(u8, Action); 8]; 10] = [
    /* VA */
    [
        (XX, N),
        (LA, N),
        (AA, N),
        (VA, N),
        (VA, N),
        (VA, N),
        (VP, N),
        (AA, J),
    ],
    /* AA */
    [
        (XX, N),
        (LA, N),
        (QA, N),
        (VA, N),
        (VA, N),
        (VA, N),
        (VP, N),
        (QA, J),
    ],
    /* QA */
    [
        (XX, N),
        (LA, N),
        (QA, N),
        (VA, N),
        (VA, N),
        (VP, N),
        (VP, N),
        (XX, N),
    ],
    /* LA */
    [
        (VA, N),
        (XX, N),
        (LA, N),
        (VO, N),
        (LA, N),
        (LA, N),
        (VO, N),
        (VO, L),
    ],
    /* VP */
    [
        (XX, N),
        (VO, N),
        (AP, N),
        (VP, N),
        (VP, N),
        (VP, N),
        (VP, N),
        (AA, J),
    ],
    /* AP */
    [
        (XX, N),
        (AO, N),
        (QP, N),
        (VP, N),
        (VP, N),
        (VP, N),
        (VP, N),
        (QA, J),
    ],
    /* QP */
    [
        (XX, N),
        (QO, N),
        (QP, N),
        (VP, N),
        (VP, N),
        (VP, N),
        (VP, N),
        (XX, N),
    ],
    /* VO */
    [
        (VP, N),
        (XX, N),
        (AO, N),
        (VO, N),
        (VO, N),
        (VO, N),
        (VO, N),
        (XX, N),
    ],
    /* AO */
    [
        (AP, N),
        (XX, N),
        (QO, N),
        (VO, N),
        (VO, N),
        (VO, N),
        (VO, N),
        (XX, N),
    ],
    /* QO */
    [
        (QP, N),
        (XX, N),
        (QO, N),
        (VO, N),
        (VO, N),
        (VO, N),
        (VO, N),
        (XX, N),
    ],
];

/// `struct garp_attr`'s key, in `garp_attr_cmp` order: type, data
/// length, data.
type AttrKey = (u8, u8, Vec<u8>);

/// The GARP PDU being built (`app->pdu`, `garp_cb(pdu)->cur_type`), from
/// its protocol id; the LLC and MAC headers go on when it is queued.
#[derive(Debug)]
struct Pdu {
    buf: Vec<u8>,
    cap: usize,
    cur_type: u8,
}

impl Pdu {
    fn tailroom(&self) -> usize {
        self.cap.saturating_sub(self.buf.len())
    }
}

#[derive(Debug, Default)]
struct State {
    /// `app->gid`.
    gid: BTreeMap<AttrKey, u8>,
    pdu: Option<Pdu>,
    queue: Vec<Vec<u8>>,
}

/// `struct garp_applicant`; the join timer first, as for MRP.
#[repr(C)]
struct GarpApplicant {
    join_timer: TimerList,
    ifindex: u32,
    /// `app->lock`.
    state: IrqSafeSpinLock<State>,
}

/// `dev->garp_port->applicants[GARP_APPLICATION_GVRP]`, by real ifindex.
static PORTS: IrqSafeSpinLock<Vec<(u32, Arc<GarpApplicant>)>> = IrqSafeSpinLock::new(Vec::new());

fn applicant(ifindex: u32) -> Option<Arc<GarpApplicant>> {
    PORTS
        .lock()
        .iter()
        .find(|(i, _)| *i == ifindex)
        .map(|(_, a)| a.clone())
}

/// Tests drive the join timer by hand ([`__join_timer_fire`]); while this
/// is off, nothing is armed.
static TIMERS: AtomicBool = AtomicBool::new(true);

/// `garp_join_timer_arm`; an idle timer takes a reference on the
/// applicant, which its callback gives back.
fn join_timer_arm(app: &Arc<GarpApplicant>) {
    if !TIMERS.load(Ordering::Acquire) {
        return;
    }
    let mut b = [0u8; 4];
    crate::ip_output::get_random_bytes(&mut b);
    let ceil = timer::msecs_to_jiffies(GARP_JOIN_TIME_MS);
    // `get_random_u32_below(ceil)`.
    let delay = (u64::from(u32::from_ne_bytes(b)) * ceil) >> 32;
    // The reference comes first: the callback, which gives it back as the
    // shutdown in `garp_uninit_applicant` does, may run before this function
    // goes on.
    let pending = Arc::into_raw(Arc::clone(app));
    // SAFETY: the timer lives in the `Arc` allocation, which the reference
    // a pending timer holds keeps alive.
    if unsafe { timer::mod_timer_checked(&app.join_timer, timer::jiffies() + delay, false) } != 0 {
        // Pending already, with a reference of its own, or shut down.
        // SAFETY: from `Arc::into_raw` above; the timer did not take it.
        drop(unsafe { Arc::from_raw(pending) });
    }
}

/// `garp_pdu_init`.
fn pdu_init(ifindex: u32) -> Option<Pdu> {
    let mtu = crate::iface::lookup_ifindex(ifindex)?.mtu as usize;
    // `skb_reserve(skb, LL_RESERVED_SPACE(dev) + LLC_RESERVE)`: the LLC
    // header comes out of the MTU.
    let cap = mtu.saturating_sub(LLC_PDU_UN_LEN);
    let mut buf = Vec::with_capacity(cap);
    buf.extend_from_slice(&GARP_PROTOCOL_ID.to_be_bytes());
    Some(Pdu {
        buf,
        cap,
        cur_type: 0,
    })
}

/// `garp_pdu_append_end_mark`.
fn append_end_mark(pdu: &mut Pdu) -> Result<(), ()> {
    if pdu.tailroom() < 1 {
        return Err(());
    }
    pdu.buf.push(GARP_END_MARK);
    Ok(())
}

/// `garp_pdu_queue`: two EndMarks, the LLC UI header
/// (`llc_pdu_header_init` + `llc_pdu_init_as_ui_cmd`) and the 802.3 MAC
/// header with the length of what follows (`llc_mac_hdr_init`).
fn pdu_queue(ifindex: u32, st: &mut State) {
    let Some(mut pdu) = st.pdu.take() else {
        return;
    };
    let _ = append_end_mark(&mut pdu);
    let _ = append_end_mark(&mut pdu);
    let Some(dev) = crate::iface::lookup_ifindex(ifindex) else {
        return;
    };
    let len = LLC_PDU_UN_LEN + pdu.buf.len();
    let mut frame = Vec::with_capacity(crate::pkt::ETH_HDR_LEN + len);
    frame.extend_from_slice(&GARP_GVRP_ADDRESS);
    frame.extend_from_slice(&dev.mac);
    frame.extend_from_slice(&(len as u16).to_be_bytes());
    frame.extend_from_slice(&[LLC_SAP_BSPAN, LLC_SAP_BSPAN, LLC_PDU_TYPE_U]);
    frame.extend_from_slice(&pdu.buf);
    st.queue.push(frame);
}

/// `garp_queue_xmit`.
fn queue_xmit(ifindex: u32, frames: Vec<Vec<u8>>) {
    let Some(dev) = crate::iface::lookup_ifindex(ifindex) else {
        return;
    };
    for frame in frames {
        let _ = dev.xmit(&frame);
    }
}

/// `garp_pdu_append_msg`.
fn append_msg(pdu: &mut Pdu, attrtype: u8) -> Result<(), ()> {
    if pdu.tailroom() < 1 {
        return Err(());
    }
    pdu.buf.push(attrtype);
    pdu.cur_type = attrtype;
    Ok(())
}

/// One try of `garp_pdu_append_attr`; `Err` is the `goto queue`.
fn try_append_attr(pdu: &mut Pdu, key: &AttrKey, event: u8) -> Result<(), ()> {
    let (attrtype, dlen, data) = key;
    if pdu.cur_type != *attrtype {
        if pdu.cur_type != 0 {
            append_end_mark(pdu)?;
        }
        append_msg(pdu, *attrtype)?;
    }
    let len = 2 + usize::from(*dlen);
    if pdu.tailroom() < len {
        return Err(());
    }
    pdu.buf.push(len as u8);
    pdu.buf.push(event);
    pdu.buf.extend_from_slice(data);
    Ok(())
}

/// `garp_pdu_append_attr`.
fn append_attr(ifindex: u32, st: &mut State, key: &AttrKey, event: u8) -> Result<(), ()> {
    loop {
        if st.pdu.is_none() {
            st.pdu = Some(pdu_init(ifindex).ok_or(())?);
        }
        let pdu = st.pdu.as_mut().ok_or(())?;
        if try_append_attr(pdu, key, event).is_ok() {
            return Ok(());
        }
        if pdu.cur_type == 0 && pdu.buf.len() <= 2 {
            st.pdu = None;
            return Err(());
        }
        pdu_queue(ifindex, st);
    }
}

/// `garp_attr_event`.
fn attr_event(ifindex: u32, st: &mut State, key: &AttrKey, event: GarpEvent) {
    let Some(&cur) = st.gid.get(key) else {
        return;
    };
    let Some(&(next, action)) = STATE_TABLE
        .get(usize::from(cur).wrapping_sub(1))
        .and_then(|row| row.get(event as usize))
    else {
        return;
    };
    if next == GARP_APPLICANT_INVALID {
        return;
    }
    match action {
        Action::None => {}
        Action::SJoinIn => {
            // "When appending the attribute fails, don't update state in
            // order to retry on next TRANSMIT_PDU event."
            if append_attr(ifindex, st, key, GARP_JOIN_IN).is_err() {
                return;
            }
        }
        Action::SLeaveEmpty => {
            let _ = append_attr(ifindex, st, key, GARP_LEAVE_EMPTY);
            // "As a pure applicant, sending a leave message implies that
            // the attribute was unregistered and can be destroyed."
            st.gid.remove(key);
            return;
        }
    }
    if let Some(s) = st.gid.get_mut(key) {
        *s = next;
    }
}

/// `garp_gid_event`.
fn gid_event(ifindex: u32, st: &mut State, event: GarpEvent) {
    let keys: Vec<AttrKey> = st.gid.keys().cloned().collect();
    for key in keys {
        attr_event(ifindex, st, &key, event);
    }
}

/// `garp_request_join` (`garp_attr_create`: new attributes start in VO).
pub fn garp_request_join(ifindex: u32, data: &[u8], attrtype: u8) -> Result<(), i32> {
    let app = applicant(ifindex).ok_or(19)?;
    let len = u8::try_from(data.len()).map_err(|_| 12)?;
    let key = (attrtype, len, data.to_vec());
    let mut st = app.state.lock();
    st.gid.entry(key.clone()).or_insert(GARP_APPLICANT_VO);
    attr_event(ifindex, &mut st, &key, GarpEvent::ReqJoin);
    Ok(())
}

/// `garp_request_leave`.
pub fn garp_request_leave(ifindex: u32, data: &[u8], attrtype: u8) {
    let Some(app) = applicant(ifindex) else {
        return;
    };
    let Ok(len) = u8::try_from(data.len()) else {
        return;
    };
    let key = (attrtype, len, data.to_vec());
    let mut st = app.state.lock();
    attr_event(ifindex, &mut st, &key, GarpEvent::ReqLeave);
}

/// The join timer's work (`garp_join_timer`); it always re-arms.
fn join_timer_run(app: &Arc<GarpApplicant>) {
    let frames = {
        let mut st = app.state.lock();
        gid_event(app.ifindex, &mut st, GarpEvent::TransmitPdu);
        pdu_queue(app.ifindex, &mut st);
        core::mem::take(&mut st.queue)
    };
    queue_xmit(app.ifindex, frames);
    join_timer_arm(app);
}

fn join_timer_fn(r: TimerRef) {
    // SAFETY: `join_timer` is the first field of the repr(C) applicant;
    // the pending timer held this strong reference.
    let app = unsafe { Arc::from_raw(r.as_ptr() as *const GarpApplicant) };
    join_timer_run(&app);
}

/// `garp_init_applicant(dev, &vlan_gvrp_app)`.
pub fn garp_init_applicant(ifindex: u32) -> Result<(), i32> {
    if applicant(ifindex).is_some() {
        return Err(17);
    }
    let dev = crate::iface::lookup_ifindex(ifindex).ok_or(19)?;
    crate::iface::dev_hw_addr_add(dev.net_ns_id, ifindex, GARP_GVRP_ADDRESS, false)?;
    let app = Arc::new(GarpApplicant {
        join_timer: TimerList::new(join_timer_fn, 0),
        ifindex,
        state: IrqSafeSpinLock::new(State::default()),
    });
    PORTS.lock().push((ifindex, app.clone()));
    join_timer_arm(&app);
    Ok(())
}

/// `garp_uninit_applicant`: stop the join timer, flush with a final
/// `GARP_EVENT_TRANSMIT_PDU`, forget every attribute, leave the group.
pub fn garp_uninit_applicant(ifindex: u32) {
    let app = {
        let mut ports = PORTS.lock();
        let Some(i) = ports.iter().position(|(x, _)| *x == ifindex) else {
            return;
        };
        ports.remove(i).1
    };
    if timer::timer_shutdown_sync(&app.join_timer) {
        // SAFETY: the pending timer's reference, taken by `join_timer_arm`.
        unsafe { Arc::decrement_strong_count(Arc::as_ptr(&app)) };
    }
    let frames = {
        let mut st = app.state.lock();
        gid_event(ifindex, &mut st, GarpEvent::TransmitPdu);
        st.gid.clear();
        pdu_queue(ifindex, &mut st);
        core::mem::take(&mut st.queue)
    };
    queue_xmit(ifindex, frames);
    if let Some(dev) = crate::iface::lookup_ifindex(ifindex) {
        let _ = crate::iface::dev_hw_addr_del(dev.net_ns_id, ifindex, GARP_GVRP_ADDRESS, false);
    }
}

/// `garp_pdu_parse_end_mark`: `true` (and past it) at an EndMark or the
/// end of the data.
fn parse_end_mark(pdu: &[u8], off: &mut usize) -> bool {
    match pdu.get(*off) {
        None => true,
        Some(&GARP_END_MARK) => {
            *off += 1;
            true
        }
        Some(_) => false,
    }
}

/// `garp_pdu_parse_attr`.
fn parse_attr(
    ifindex: u32,
    st: &mut State,
    pdu: &[u8],
    off: &mut usize,
    attrtype: u8,
) -> Result<(), ()> {
    let h = pdu.get(*off..*off + 2).ok_or(())?;
    let (len, ev) = (usize::from(h[0]), h[1]);
    if len < 2 {
        return Err(());
    }
    let data = pdu.get(*off + 2..*off + len).ok_or(())?;
    *off += len;
    if attrtype > GVRP_ATTR_MAX {
        return Ok(());
    }
    let event = match ev {
        GARP_LEAVE_ALL => {
            if !data.is_empty() {
                return Err(());
            }
            gid_event(ifindex, st, GarpEvent::RLeaveEmpty);
            return Ok(());
        }
        GARP_JOIN_EMPTY => GarpEvent::RJoinEmpty,
        GARP_JOIN_IN => GarpEvent::RJoinIn,
        GARP_LEAVE_EMPTY => GarpEvent::RLeaveEmpty,
        GARP_EMPTY => GarpEvent::REmpty,
        _ => return Ok(()),
    };
    if data.is_empty() {
        return Err(());
    }
    let key = (attrtype, data.len() as u8, data.to_vec());
    attr_event(ifindex, st, &key, event);
    Ok(())
}

/// `garp_pdu_parse_msg`.
fn parse_msg(ifindex: u32, st: &mut State, pdu: &[u8], off: &mut usize) -> Result<(), ()> {
    let attrtype = *pdu.get(*off).ok_or(())?;
    if attrtype == 0 {
        return Err(());
    }
    *off += 1;
    while pdu.len() > *off {
        parse_attr(ifindex, st, pdu, off, attrtype)?;
        if parse_end_mark(pdu, off) {
            break;
        }
    }
    Ok(())
}

/// `garp_pdu_rcv`: a GARP PDU (from its protocol id) for `ifindex`.
fn garp_pdu_rcv(ifindex: u32, pdu: &[u8]) {
    let Some(app) = applicant(ifindex) else {
        return;
    };
    match pdu.get(..2) {
        Some(p) if u16::from_be_bytes([p[0], p[1]]) == GARP_PROTOCOL_ID => {}
        _ => return,
    }
    let mut off = 2;
    let mut st = app.state.lock();
    while pdu.len() > off {
        if parse_msg(ifindex, &mut st, pdu, &mut off).is_err() {
            break;
        }
        if parse_end_mark(pdu, &mut off) {
            break;
        }
    }
}

/// `llc_rcv` → `stp_pdu_rcv` → `garp_pdu_rcv` for an 802.2 frame received
/// on `dev` (`skb->protocol == ETH_P_802_2`): `frame` from its MAC header,
/// `net_off` the LLC header's offset. Only the initial namespace has LLC;
/// a frame for another host is dropped; the frame is trimmed to its 802.3
/// length (`llc_fixup_skb`); the LLC header must be `LLC_SAP_BSPAN` UI on
/// both SAPs and the destination the GVRP application's address.
pub fn stp_llc_rcv(
    dev: &crate::iface::NetIfaceSnapshot,
    pkt_type: u8,
    frame: &[u8],
    net_off: usize,
) {
    if dev.net_ns_id != 0 || pkt_type == crate::raw_sock::PACKET_OTHERHOST {
        return;
    }
    let Some(llc) = frame.get(net_off..net_off + LLC_PDU_UN_LEN) else {
        return;
    };
    let (dsap, ssap, ctrl) = (llc[0], llc[1], llc[2]);
    // `llc_fixup_skb`: the 802.3 length bounds the LLC PDU.
    let Some(lf) = frame.get(net_off - 2..net_off) else {
        return;
    };
    let pdulen = usize::from(u16::from_be_bytes([lf[0], lf[1]]));
    let Some(data_size) = pdulen.checked_sub(LLC_PDU_UN_LEN) else {
        return;
    };
    let start = net_off + LLC_PDU_UN_LEN;
    let Some(data) = frame.get(start..start + data_size) else {
        return;
    };
    if dsap != LLC_SAP_BSPAN {
        return;
    }
    // `stp_pdu_rcv`.
    if ssap != LLC_SAP_BSPAN || ctrl != LLC_PDU_TYPE_U {
        return;
    }
    let dest = &frame[..6];
    if !(GARP_ADDR_MIN..=GARP_ADDR_MAX).contains(&dest[5]) || dest != GARP_GVRP_ADDRESS {
        return;
    }
    garp_pdu_rcv(dev.ifindex, data);
}

/// The applicant state of `data` on `ifindex` (tests, diagnostics).
pub fn attr_state(ifindex: u32, data: &[u8], attrtype: u8) -> Option<u8> {
    let app = applicant(ifindex)?;
    let len = u8::try_from(data.len()).ok()?;
    let st = app.state.lock();
    st.gid.get(&(attrtype, len, data.to_vec())).copied()
}

/// Whether `ifindex` has an applicant.
pub fn has_applicant(ifindex: u32) -> bool {
    applicant(ifindex).is_some()
}

/// Run `ifindex`'s join timer now (tests).
#[doc(hidden)]
pub fn __join_timer_fire(ifindex: u32) {
    if let Some(app) = applicant(ifindex) {
        join_timer_run(&app);
    }
}

/// Arm (`true`, the default) or stop arming the join timers (tests).
#[doc(hidden)]
pub fn __set_timers(on: bool) {
    TIMERS.store(on, Ordering::Release);
}
