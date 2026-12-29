// SPDX-License-Identifier: GPL-2.0-or-later
// SPDX-FileCopyrightText: NARF contributors
// Related Linux source (v7.1-rc5): net/netlink/af_netlink.c (netlink_dump,
// netlink_dump_done, __netlink_dump_start), include/net/netlink.h
// (nl_dump_check_consistent), include/linux/netlink.h (struct
// netlink_callback)
// Linux kernel credits: see LICENSES.md.

//! Netlink dumps: listings that are made as they are read, a datagram at a
//! time. Between two datagrams a dump keeps its place in the table and nothing
//! of the table, so that it takes no more memory than its reader has room for.

use alloc::boxed::Box;
use alloc::vec::Vec;

use crate::netlink_route::link_ops::LinkNets;

const NLMSG_HDRLEN: usize = 16;
const NLMSG_DONE: u16 = 3;
const NLM_F_MULTI: u16 = 2;
const NLM_F_DUMP_INTR: u16 = 0x10;
const NLM_F_ACK_TLVS: u16 = 0x200;
const NLMSGERR_ATTR_MSG: u16 = 1;
const NLMSGERR_ATTR_OFFS: u16 = 2;

/// What [`Skb::put`] says of a message for which no room is left. A walk that
/// returns it goes on in the next datagram.
pub const EMSGSIZE: i32 = 90;

/// `sizeof(struct skb_shared_info)`.
const SHINFO: usize = 320;
/// `NLMSG_GOODSIZE`: how large the datagrams are for a reader with small
/// buffers.
pub const GOODSIZE: usize = 4096 - SHINFO;
/// `SKB_WITH_OVERHEAD(32768)`: how large they are at most, whatever the reader
/// has room for.
pub const LARGE: usize = 32768 - SHINFO;

/// The parts of `struct netlink_ext_ack` that a dump reports: `_msg` and
/// `bad_attr`, the latter as its offset from the request's `nlmsghdr`.
#[derive(Debug, Default)]
pub struct ExtAck {
    pub msg: Option<&'static str>,
    pub bad_attr: Option<usize>,
}

impl ExtAck {
    /// `NL_SET_ERR_MSG`.
    pub fn set(&mut self, msg: &'static str) {
        self.msg = Some(msg);
    }

    /// `NL_SET_ERR_MSG_ATTR` / `NL_SET_ERR_MSG_ATTR_POL`.
    // LINUX-GAP: NL_SET_ERR_MSG_ATTR_POL also records the policy, which Linux
    // reports as a nested NLMSGERR_ATTR_POLICY (netlink_policy_dump_write_attr);
    // NARF reports the message and NLMSGERR_ATTR_OFFS only.
    pub(crate) fn set_attr(&mut self, msg: &'static str, attr_off: usize) {
        self.msg = Some(msg);
        self.bad_attr = Some(attr_off);
    }
}

/// The task that reads a dump, and its socket.
pub trait Reader {
    /// `cond_resched`. A walk calls it now and then, without a lock.
    fn cond_resched(&self);

    /// The namespaces that the socket has names for.
    fn nets(&self) -> Option<&dyn LinkNets>;
}

/// The part of `struct netlink_callback` that all dumps have.
#[derive(Debug, Default)]
pub struct Callback {
    /// The generation of what is listed, 0 where there is none.
    pub seq: u32,
    prev_seq: u32,
    /// Flags of `NLMSG_DONE`.
    pub answer_flags: u16,
    /// What the pass that ends the dump has to say to a socket with
    /// `NETLINK_EXT_ACK`.
    pub extack: ExtAck,
}

impl Callback {
    /// `nl_dump_check_consistent`: `NLM_F_DUMP_INTR` for the message that goes
    /// out now, if what is listed has changed since the one before it.
    pub fn check_consistent(&mut self) -> u16 {
        let changed = self.prev_seq != 0 && self.seq != self.prev_seq;
        self.prev_seq = self.seq;
        if changed {
            NLM_F_DUMP_INTR
        } else {
            0
        }
    }

    /// `rtnl_dump_all`: the dump goes on with another table.
    pub fn next_table(&mut self) {
        (self.seq, self.prev_seq) = (0, 0);
    }
}

/// The datagram that a pass of a dump fills with messages.
#[derive(Debug)]
pub struct Skb {
    data: Vec<u8>,
    room: usize,
    portid: u32,
}

impl Skb {
    fn new(room: usize, portid: u32) -> Self {
        Self {
            data: Vec::new(),
            room,
            portid,
        }
    }

    /// `skb_tailroom`: how long the next message can be.
    pub fn tailroom(&self) -> usize {
        self.room - self.data.len()
    }

    pub fn len(&self) -> usize {
        self.data.len()
    }

    pub fn is_empty(&self) -> bool {
        self.data.is_empty()
    }

    /// Add `message`, with `flags` besides its own. [`EMSGSIZE`], and nothing
    /// is added, where it does not fit.
    pub fn put(&mut self, message: &[u8], flags: u16) -> Result<(), i32> {
        let len = message.len().next_multiple_of(4);
        if len > self.tailroom() {
            return Err(EMSGSIZE);
        }
        let at = self.data.len();
        self.data.extend_from_slice(message);
        self.data.resize(at + len, 0);
        if let Some(header) = self.data.get_mut(at..at + NLMSG_HDRLEN) {
            let flags = u16::from_ne_bytes([header[6], header[7]]) | flags;
            header[6..8].copy_from_slice(&flags.to_ne_bytes());
            header[12..16].copy_from_slice(&self.portid.to_ne_bytes());
        }
        Ok(())
    }

    /// [`Self::put`] with `NLM_F_DUMP_INTR` where [`Callback::check_consistent`]
    /// says so.
    pub fn put_checked(
        &mut self,
        cb: &mut Callback,
        message: &[u8],
        flags: u16,
    ) -> Result<(), i32> {
        if message.len().next_multiple_of(4) > self.tailroom() {
            return Err(EMSGSIZE);
        }
        self.put(message, flags | cb.check_consistent())
    }
}

/// A listing with its place in the table (`cb->dump`, `cb->args`).
pub trait Walk: Send {
    /// `cb->start`: an error is the answer to the request, and there is no dump.
    fn start(&mut self, _reader: &dyn Reader) -> Result<(), i32> {
        Ok(())
    }

    /// Put the next messages into `skb` until there are no more, or until one
    /// does not fit, which is [`EMSGSIZE`]: the next pass begins with it. Any
    /// other error ends the dump and is the errno of its `NLMSG_DONE`.
    fn pass(&mut self, skb: &mut Skb, cb: &mut Callback, reader: &dyn Reader) -> Result<(), i32>;

    /// Whether `NLMSG_DONE` comes in a datagram of its own: `true` where Linux's
    /// function returns `skb->len`, or has `RTNL_FLAG_DUMP_SPLIT_NLM_DONE`.
    fn done_apart(&self) -> bool {
        true
    }

    /// `cb->min_dump_alloc`: the largest message of the table, asked
    /// before the dump begins, so the first datagram already has room
    /// for it. Zero is [`GOODSIZE`].
    fn min_dump_alloc(&self) -> usize {
        0
    }
}

/// One datagram of a dump.
#[derive(Debug)]
pub struct Datagram {
    pub messages: Vec<u8>,
    /// How large the skb is: its reader is charged for all of it.
    pub room: usize,
}

/// A dump whose reader has not seen its end.
pub struct Dump {
    seq: u32,
    cb: Callback,
    walk: Box<dyn Walk>,
    /// `nlk->dump_done_errno`, once the walk has come to its end.
    result: Option<i32>,
    /// `cb->min_dump_alloc`.
    min_room: usize,
    ended: bool,
}

impl core::fmt::Debug for Dump {
    fn fmt(&self, f: &mut core::fmt::Formatter<'_>) -> core::fmt::Result {
        f.debug_struct("Dump")
            .field("seq", &self.seq)
            .field("result", &self.result)
            .field("ended", &self.ended)
            .finish_non_exhaustive()
    }
}

impl Dump {
    /// The answer to the request with the number `seq`.
    pub fn new(seq: u32, walk: Box<dyn Walk>) -> Box<Self> {
        // `netlink_dump_start`: the table is asked for its largest
        // message (`min_dump_alloc`) before the first datagram.
        let min_room = GOODSIZE.max(walk.min_dump_alloc().min(LARGE));
        Box::new(Self {
            seq,
            cb: Callback::default(),
            walk,
            result: None,
            min_room,
            ended: false,
        })
    }

    /// Before the first datagram ([`Walk::start`]).
    pub fn start(&mut self, reader: &dyn Reader) -> Result<(), i32> {
        self.walk.start(reader)
    }

    /// Whether [`Self::next_datagram`] has given the last one.
    pub fn ended(&self) -> bool {
        self.ended
    }

    /// `netlink_dump`: the next datagram for the socket at `portid`, whose reader
    /// had room for `max_recvmsg_len` bytes. `ext_ack` is its `NETLINK_EXT_ACK`.
    pub fn next_datagram(
        &mut self,
        max_recvmsg_len: usize,
        portid: u32,
        ext_ack: bool,
        reader: &dyn Reader,
    ) -> Datagram {
        let mut room = self.min_room.max(max_recvmsg_len.min(LARGE));
        let mut skb = Skb::new(room, portid);
        while self.result.is_none() {
            self.cb.extack = ExtAck::default();
            match self.walk.pass(&mut skb, &mut self.cb, reader) {
                Ok(()) => self.result = Some(0),
                Err(EMSGSIZE) if !skb.is_empty() => break,
                // A message larger than the table said (`min_dump_alloc`):
                // the room grows, no more than the message needs, for the
                // reader's buffer may have no more.
                Err(EMSGSIZE) if room < LARGE => {
                    room = (2 * room).min(LARGE);
                    self.min_room = room;
                    skb = Skb::new(room, portid);
                }
                Err(errno) => self.result = Some(-errno),
            }
        }
        if let Some(result) = self.result {
            if skb.is_empty() || !self.walk.done_apart() {
                self.ended = self.put_done(&mut skb, result, ext_ack).is_ok();
            }
        }
        Datagram {
            messages: skb.data,
            room,
        }
    }

    /// `netlink_dump_done`: `NLMSG_DONE` with the walk's `result` and, for a
    /// socket with `NETLINK_EXT_ACK`, what the walk has to say about it.
    fn put_done(&mut self, skb: &mut Skb, result: i32, ext_ack: bool) -> Result<(), i32> {
        const DONE: usize = NLMSG_HDRLEN + 4;
        if skb.tailroom() < DONE {
            return Err(EMSGSIZE);
        }
        let mut flags = NLM_F_MULTI | self.cb.answer_flags | self.cb.check_consistent();
        let mut tlvs = Vec::new();
        if ext_ack {
            if let Some(msg) = self.cb.extack.msg {
                let mut text = msg.as_bytes().to_vec();
                text.push(0);
                push_attr(&mut tlvs, NLMSGERR_ATTR_MSG, &text);
            }
            // What points at an attribute is for an error only.
            if let Some(offset) = self.cb.extack.bad_attr.filter(|_| result != 0) {
                push_attr(
                    &mut tlvs,
                    NLMSGERR_ATTR_OFFS,
                    &(offset as u32).to_ne_bytes(),
                );
            }
        }
        if DONE + tlvs.len() > skb.tailroom() {
            tlvs.clear();
        }
        if !tlvs.is_empty() {
            flags |= NLM_F_ACK_TLVS;
        }
        let mut done = Vec::with_capacity(DONE + tlvs.len());
        done.extend_from_slice(&((DONE + tlvs.len()) as u32).to_ne_bytes());
        done.extend_from_slice(&NLMSG_DONE.to_ne_bytes());
        done.extend_from_slice(&flags.to_ne_bytes());
        done.extend_from_slice(&self.seq.to_ne_bytes());
        done.extend_from_slice(&0u32.to_ne_bytes());
        done.extend_from_slice(&result.to_ne_bytes());
        done.extend_from_slice(&tlvs);
        skb.put(&done, 0)
    }

    /// All messages from here to `NLMSG_DONE`, one by one, for a caller that is
    /// no socket.
    pub fn into_messages(mut self, ext_ack: bool, reader: &dyn Reader) -> Vec<Vec<u8>> {
        #[cfg(any(test, feature = "kernel-test"))]
        let (room, between) = *TEST_KNOBS.lock();
        #[cfg(not(any(test, feature = "kernel-test")))]
        let (room, between): (Option<usize>, Option<fn()>) = (None, None);
        if let Some(room) = room {
            self.min_room = room;
        }
        let mut all = Vec::new();
        while !self.ended {
            let datagram = self.next_datagram(room.unwrap_or(LARGE), 0, ext_ack, reader);
            all.extend(messages(&datagram.messages).map(<[u8]>::to_vec));
            if let Some(between) = between.filter(|_| !self.ended) {
                between();
            }
        }
        all
    }
}

fn push_attr(out: &mut Vec<u8>, kind: u16, payload: &[u8]) {
    let len = (4 + payload.len()) as u16;
    out.extend_from_slice(&len.to_ne_bytes());
    out.extend_from_slice(&kind.to_ne_bytes());
    out.extend_from_slice(payload);
    out.resize(out.len().next_multiple_of(4), 0);
}

/// The messages of a datagram, each with its padding.
pub fn messages(mut datagram: &[u8]) -> impl Iterator<Item = &[u8]> {
    core::iter::from_fn(move || {
        let len = u32::from_ne_bytes(*datagram.first_chunk::<4>()?) as usize;
        if len < NLMSG_HDRLEN || len > datagram.len() {
            return None;
        }
        let (message, rest) = datagram.split_at(len.next_multiple_of(4).min(datagram.len()));
        datagram = rest;
        Some(message)
    })
}

/// Where a walk goes on among `rows`: behind the one that `is_last`, which had the
/// number `index`. When that one is gone, the others moved up to its place.
pub fn behind<'a, T: 'a>(
    rows: impl Iterator<Item = &'a T> + Clone,
    index: usize,
    is_last: impl Fn(&T) -> bool,
) -> usize {
    if rows.clone().nth(index).is_some_and(&is_last) {
        return index + 1;
    }
    match rows.clone().position(is_last) {
        Some(at) => at + 1,
        None => index.min(rows.count()),
    }
}

/// See [`TEST_KNOBS`].
#[cfg(any(test, feature = "kernel-test"))]
type Knobs = (Option<usize>, Option<fn()>);

/// For tests of a table: how large the datagrams of [`Dump::into_messages`] are,
/// and what runs between two of them.
#[cfg(any(test, feature = "kernel-test"))]
pub(crate) static TEST_KNOBS: narf_lib::sync::IrqSafeSpinLock<Knobs> =
    narf_lib::sync::IrqSafeSpinLock::new((None, None));

/// The answer to a request.
#[derive(Debug)]
pub enum Answer {
    /// These messages.
    Messages(Vec<Vec<u8>>),
    /// A dump to start, unless the socket still has one.
    Dump(Box<Dump>),
}

impl Answer {
    /// All messages of it, for a caller that is no socket.
    pub fn into_messages(self, ext_ack: bool, reader: &dyn Reader) -> Vec<Vec<u8>> {
        match self {
            Self::Messages(messages) => messages,
            Self::Dump(dump) => dump.into_messages(ext_ack, reader),
        }
    }
}

/// A reader that has no namespaces to name.
#[derive(Debug)]
pub struct NoSocket;

impl Reader for NoSocket {
    fn cond_resched(&self) {}

    fn nets(&self) -> Option<&dyn LinkNets> {
        None
    }
}

#[cfg(any(test, feature = "kernel-test"))]
mod tests {
    use super::*;
    use narf_kernel_test::{kernel_test_in, kt_assert, kt_assert_eq, TestResult};

    /// Numbers from `next` to `end` in messages of `len` bytes, then `result`.
    struct Numbers {
        next: u32,
        end: u32,
        len: usize,
        result: Result<(), i32>,
        generation: fn(u32) -> u32,
        apart: bool,
    }

    impl Walk for Numbers {
        fn pass(
            &mut self,
            skb: &mut Skb,
            cb: &mut Callback,
            _reader: &dyn Reader,
        ) -> Result<(), i32> {
            cb.extack.set("said");
            cb.extack.bad_attr = Some(20);
            while self.next < self.end {
                let mut message = alloc::vec![0; self.len];
                message[..4].copy_from_slice(&(self.len as u32).to_ne_bytes());
                message[4] = 0x20;
                message[16..20].copy_from_slice(&self.next.to_ne_bytes());
                cb.seq = (self.generation)(self.next);
                skb.put_checked(cb, &message, NLM_F_MULTI)?;
                self.next += 1;
            }
            self.result
        }

        fn done_apart(&self) -> bool {
            self.apart
        }
    }

    fn numbers(end: u32, len: usize) -> Numbers {
        Numbers {
            next: 0,
            end,
            len,
            result: Ok(()),
            generation: |_| 1,
            apart: true,
        }
    }

    fn word(message: &[u8], at: usize) -> u32 {
        let bytes = message[at..at + 4].first_chunk::<4>();
        bytes.map_or(0, |bytes| u32::from_ne_bytes(*bytes))
    }

    fn flags(message: &[u8]) -> u16 {
        u16::from_ne_bytes([message[6], message[7]])
    }

    /// Each datagram has as many whole messages as go into what the reader has
    /// room for, from 3776 bytes to 32448, and all of them come in their order.
    fn netlink_dump_fills_a_datagram_at_a_time() -> TestResult {
        for (max_recvmsg_len, room) in [(0, 3776), (100, 3776), (8192, 8192), (1 << 20, 32448)] {
            let mut dump = Dump::new(7, Box::new(numbers(1000, 98)));
            let mut next = 0;
            while !dump.ended() {
                let made = dump.next_datagram(max_recvmsg_len, 55, false, &NoSocket);
                kt_assert_eq!(made.room, room);
                kt_assert!(!made.messages.is_empty() && made.messages.len() <= room);
                if next == 1000 {
                    // `NLMSG_DONE` alone.
                    kt_assert_eq!(made.messages.len(), 20);
                    kt_assert_eq!(made.messages[4..6], NLMSG_DONE.to_ne_bytes());
                    kt_assert_eq!((word(&made.messages, 8), word(&made.messages, 12)), (7, 55));
                    kt_assert_eq!(word(&made.messages, 16), 0);
                    kt_assert!(dump.ended());
                    break;
                }
                let here = messages(&made.messages).count();
                kt_assert!(here == room / 100 || next + here as u32 == 1000);
                for message in messages(&made.messages) {
                    kt_assert_eq!((word(message, 16), word(message, 12)), (next, 55));
                    next += 1;
                }
            }
            kt_assert_eq!(next, 1000);
        }
        TestResult::Pass
    }
    kernel_test_in!("net/netlink_dump", netlink_dump_fills_a_datagram_at_a_time);

    /// A message that is too large for the datagrams doubles them until it fits,
    /// and one that is too large for the largest ends the dump with `EMSGSIZE`.
    fn netlink_dump_makes_room_for_a_large_message() -> TestResult {
        let mut dump = Dump::new(1, Box::new(numbers(3, 20_000)));
        for _ in 0..3 {
            let made = dump.next_datagram(0, 0, false, &NoSocket);
            kt_assert_eq!((made.room, made.messages.len()), (8 * GOODSIZE, 20_000));
        }
        let made = dump.next_datagram(0, 0, false, &NoSocket);
        kt_assert!(dump.ended());
        kt_assert_eq!(word(&made.messages, 16), 0);
        let all = Dump::new(1, Box::new(numbers(3, 40_000))).into_messages(false, &NoSocket);
        kt_assert_eq!(all.len(), 1);
        kt_assert_eq!(word(&all[0], 16) as i32, -EMSGSIZE);
        TestResult::Pass
    }
    kernel_test_in!(
        "net/netlink_dump",
        netlink_dump_makes_room_for_a_large_message
    );

    /// `nl_dump_check_consistent` marks the message behind a change, and
    /// `NLMSG_DONE` has the errno and, where the socket asks for it, the text.
    fn netlink_dump_end_says_what_happened() -> TestResult {
        let walk = || Numbers {
            result: Err(19),
            generation: |number| if number < 2 { 4 } else { 5 },
            apart: false,
            ..numbers(4, 20)
        };
        let mut dump = Dump::new(1, Box::new(walk()));
        let made = dump.next_datagram(0, 0, true, &NoSocket);
        kt_assert!(dump.ended());
        let all: Vec<&[u8]> = messages(&made.messages).collect();
        kt_assert_eq!(all.len(), 5);
        let marks: Vec<u16> = all.iter().map(|message| flags(message)).collect();
        let changed = NLM_F_MULTI | NLM_F_DUMP_INTR;
        kt_assert_eq!(marks[..4], [NLM_F_MULTI, NLM_F_MULTI, changed, NLM_F_MULTI]);
        kt_assert_eq!(marks[4], NLM_F_MULTI | NLM_F_ACK_TLVS);
        kt_assert_eq!(word(all[4], 16) as i32, -19);
        kt_assert_eq!(all[4][20..29], *b"\x09\0\x01\0said\0");
        kt_assert_eq!(all[4][32..40], [8, 0, 2, 0, 20, 0, 0, 0]);
        let plain = Dump::new(1, Box::new(walk())).into_messages(false, &NoSocket);
        kt_assert_eq!(plain.last().map(Vec::len), Some(20));
        TestResult::Pass
    }
    kernel_test_in!("net/netlink_dump", netlink_dump_end_says_what_happened);
}
