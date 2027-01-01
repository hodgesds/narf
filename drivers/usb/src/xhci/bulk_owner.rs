// SPDX-License-Identifier: GPL-2.0-or-later
// SPDX-FileCopyrightText: NARF contributors
// Linux kernel credits: see LICENSES.md.

//! One retained coherent page and one published bulk TD per endpoint.
//!
//! A token is a receipt, not ownership of hardware DMA. Dropping it or a
//! future awaiting it never makes the endpoint scratch page reusable.
//!
//! Isochronous endpoints hold an [`IsochPool`] instead of a single
//! [`State`]: up to [`ISOCH_PIPELINE_DEPTH`] TDs in flight at once
//! (#2060), each with its own owner state, so Transfer Events route
//! by originating TRB pointer to the slot that owns them. Bulk
//! endpoints with xHCI streams (#833) hold a [`StreamPool`] of the
//! same shape, one owner state per stream ID, so a UAS tag's TD on
//! the status/data pipes completes independently of every other
//! tag sharing the endpoint.

use core::sync::atomic::{AtomicU64, Ordering};

use super::burst::WINDOW;

/// The first serial of a new [`State`].
static FIRST_SERIAL: AtomicU64 = AtomicU64::new(1);

/// Have the endpoints that are configured from now on count elsewhere. A
/// device that is addressed again under its old generation needs it, or a
/// receipt from before could name one of its new transfers.
pub(super) fn renew_serials() {
    FIRST_SERIAL.fetch_add(1 << 40, Ordering::Relaxed);
}

#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub enum Direction {
    In,
    Out,
}

#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub enum Error {
    Busy,
    BadLength,
    Stale,
    Exhausted,
    Malformed,
    Completion(u8),
}

/// Where a TD is on its ring. Its last TRB, the one with IOC, stands for it. The others
/// come before it one after the other, and each but the first has [`WINDOW`] bytes: the
/// pieces of a TD end at 64 KiB boundaries ([`super::burst::Td::trbs`]).
#[derive(Clone, Copy, Debug, Default, PartialEq, Eq)]
pub(super) struct Posted {
    pub last: u64,
    pub first: u64,
    /// How many TRBs come before the last.
    pub before: u32,
    /// The bytes of the first, if it is not the last too.
    pub head: u32,
    /// The first TRB of the ring and its Link TRB, which is none of the TD's.
    pub ring: (u64, u64),
}
impl Posted {
    /// A TD of the one TRB at `trb`.
    pub const fn one(trb: u64) -> Self {
        Self {
            last: trb,
            first: trb,
            before: 0,
            head: 0,
            ring: (0, 0),
        }
    }

    /// How many TRBs of the TD come before the one at `trb`. `None` if that is not one of
    /// them.
    fn index(&self, trb: u64) -> Option<u32> {
        if self.before == 0 {
            return (trb == self.last).then_some(0);
        }
        let (start, link) = self.ring;
        if !(start..link).contains(&trb) {
            return None;
        }
        // Behind the Link TRB the ring goes on at its start.
        let ahead = match trb.checked_sub(self.first) {
            Some(ahead) => ahead,
            None => link.checked_sub(self.first)? + (trb - start),
        };
        let index = u32::try_from(ahead / 16).ok()?;
        (index <= self.before).then_some(index)
    }

    /// The bytes of a TD of `length` bytes before the TRB at `trb`, and in that TRB.
    /// `None` if the TRB is not one of the TD.
    pub(super) fn place(&self, trb: u64, length: usize) -> Option<(usize, usize)> {
        let index = self.index(trb)?;
        let (head, window) = (self.head as usize, WINDOW as usize);
        let ahead = match index {
            0 => 0,
            _ => head + (index as usize - 1) * window,
        };
        let own = if index == self.before {
            length.saturating_sub(ahead)
        } else if index == 0 {
            head
        } else {
            window
        };
        Some((ahead, own))
    }
}

/// Whether a packet of an isochronous TD was lost, and the endpoint goes on with the next
/// one: babble, a transaction error, too much for the bandwidth or for the buffer
/// (`process_isoc_td`). Such an endpoint does not halt (xHCI 1.2 §4.10.2.1), and said of its
/// last TRB, the TD is over. An event of an earlier one may have another behind it (§4.9.1).
fn is_lost(code: u8) -> bool {
    matches!(code, 3 | 4 | 8 | 31)
}

/// The TRB that a Transfer Event names.
fn origin(event: &[u32; 4]) -> u64 {
    (u64::from(event[0]) | u64::from(event[1]) << 32) & !15
}

#[derive(Debug)]
pub struct Token {
    generation: u64,
    serial: u64,
    slot: u8,
    endpoint: u8,
    /// xHCI stream ID the TD was posted on; 0 for a non-streamed
    /// endpoint ring (#833).
    stream: u32,
    trb: u64,
    posted: Posted,
    length: usize,
    direction: Direction,
}
impl Token {
    pub(crate) fn slot(&self) -> u8 {
        self.slot
    }
    pub(super) fn endpoint(&self) -> u8 {
        self.endpoint
    }
    pub(super) fn stream(&self) -> u32 {
        self.stream
    }
    pub(crate) fn generation(&self) -> u64 {
        self.generation
    }
    pub(super) fn length(&self) -> usize {
        self.length
    }
    pub(super) fn direction(&self) -> Direction {
        self.direction
    }
    pub(super) fn matches(&self, event: &[u32; 4]) -> bool {
        event[3] & (0x3f << 10) == 32 << 10
            && event[3] & (1 << 2) == 0 // This TD never uses Event Data.
            && event[3] >> 24 == u32::from(self.slot)
            && event[3] & (0x1f << 16) == u32::from(self.endpoint) << 16
            && self.posted.place(origin(event), self.length).is_some()
    }
}

#[derive(Clone, Copy, Debug)]
pub(super) struct Endpoint {
    pub generation: u64,
    pub slot: u8,
    pub dci: u8,
    /// Stream ID within the endpoint; 0 = the default ring.
    pub stream: u32,
}

#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub(super) struct StopIdentity {
    pub generation: u64,
    pub serial: u64,
    pub slot: u8,
    pub dci: u8,
    /// Stream whose ring the Set TR Dequeue Pointer command must
    /// name (dword 2 bits 31:16); 0 for a non-streamed endpoint.
    pub stream: u32,
    /// Originating TRB pointer. Serials are per-owner-state, so
    /// two isoch pipeline slots can hold the same serial at once;
    /// the TRB pointer is what disambiguates them (#2060).
    pub trb: u64,
}

#[derive(Debug)]
struct Pending {
    identity: Endpoint,
    completion: super::completion::Latch,
    serial: u64,
    trb: u64,
    posted: Posted,
    /// The last TRB of a TD that ended before it had its event too.
    closed: bool,
    poisoned: bool,
    stopping: bool,
}

#[derive(Debug)]
pub(super) struct State {
    next: u64,
    pending: Option<Pending>,
    /// Bytes that the last TD had moved when the device stalled it.
    stalled_after: usize,
    /// The last TRB of a TD that ended at an earlier one. A controller may still have
    /// an event for it, which belongs to no TD.
    behind: Option<u64>,
}
impl State {
    pub fn new() -> Self {
        Self {
            next: FIRST_SERIAL.load(Ordering::Relaxed),
            pending: None,
            stalled_after: 0,
            behind: None,
        }
    }
    pub fn stalled_after(&self) -> usize {
        self.stalled_after
    }
    pub fn active(&self) -> bool {
        self.pending.is_some()
    }

    /// Originating TRB pointer of the retained TD, if any. The
    /// isoch pool routes tokens to slots by this pointer (#2060):
    /// ring positions are distinct while a TD is in flight, so it
    /// identifies the slot even when two slots hold the same
    /// per-state serial.
    pub(super) fn pending_trb(&self) -> Option<u64> {
        self.pending.as_ref().map(|pending| pending.trb)
    }

    /// A receipt for the retained TD, for who ends it while the first receipt
    /// is with somebody else. It is good for a stop alone: the TD's length and
    /// direction are not in it.
    pub(super) fn token(&self) -> Option<Token> {
        self.pending.as_ref().map(|pending| Token {
            generation: pending.identity.generation,
            serial: pending.serial,
            slot: pending.identity.slot,
            endpoint: pending.identity.dci,
            stream: pending.identity.stream,
            trb: pending.trb,
            posted: pending.posted,
            length: 0,
            direction: Direction::In,
        })
    }

    /// Latch `event` into the retained TD's completion iff it
    /// pointer-matches that TD. Unlike [`State::record`], no
    /// stopping quarantine: the isoch pool applies quarantine
    /// only after no slot matched exactly, so a stopping TD never
    /// swallows a sibling's genuine completion (#2060).
    ///
    /// A TD of several TRBs ends with the first event of any of them, a short packet or
    /// an error (`process_isoc_td`); what its last TRB says after that changes nothing.
    pub(super) fn record_exact(&mut self, event: super::event_wait::Event) -> bool {
        let Some(pending) = self.pending.as_mut() else {
            return false;
        };
        let (slot, dci) = (pending.identity.slot, pending.identity.dci);
        let names = |trb| super::completion::transfer_matches(&event, slot, dci, trb);
        let ended = pending.completion.peek().map(|first| origin(&first));
        if names(pending.trb) {
            if ended.is_some_and(|trb| trb != pending.trb) {
                pending.closed = true;
            } else {
                pending.completion.record(event);
            }
            return true;
        }
        let trb = origin(&event);
        let earlier = names(trb) && pending.posted.index(trb).is_some();
        if earlier && ended.is_none() {
            pending.completion.record(event);
        }
        earlier
    }

    /// Whether `event` is the one that a TD which ended early left behind. It is taken
    /// once.
    fn take_behind(&mut self, event: &super::event_wait::Event) -> bool {
        let left = self.behind.is_some_and(|trb| trb == origin(event));
        if left {
            self.behind = None;
        }
        left
    }

    /// True when this state is mid-stop and `event` is a Transfer
    /// Event for the retained TD's endpoint: the event must be
    /// quarantined, never latched or queued. Stop Endpoint can
    /// force an event at the successor TRB, which a later TD would
    /// otherwise pointer-match after the ring address is reused.
    pub(super) fn quarantines(&self, event: &super::event_wait::Event) -> bool {
        let Some(pending) = self.pending.as_ref() else {
            return false;
        };
        pending.stopping
            && event[3] & (0x3f << 10) == 32 << 10
            && event[3] >> 24 == u32::from(pending.identity.slot)
            && event[3] & (0x1f << 16) == u32::from(pending.identity.dci) << 16
    }

    /// Drop the retained TD without a terminal completion. Only
    /// the isochronous stop coordinator may call this, after Set
    /// TR Dequeue Pointer proved the endpoint's whole posted
    /// pipeline hardware-dead: a stop retires every in-flight
    /// isoch TD on the endpoint, not just the token it was
    /// claimed for (#2060).
    pub(super) fn force_reset(&mut self) {
        self.pending = None;
    }

    /// The infallible publication closure runs only after exclusive scratch
    /// ownership is recorded. No await or fallible work may be hidden inside
    /// it; configuration, length and address checks must precede begin.
    pub fn begin(
        &mut self,
        id: Endpoint,
        direction: Direction,
        length: usize,
        publish: impl FnOnce() -> u64,
    ) -> Result<Token, Error> {
        // One TRB carries at most 64 KiB; the caller's page bounds the rest.
        self.begin_td(id, direction, length, 65536, || Posted::one(publish()))
    }

    /// [`State::begin`] for a TD of up to `most` bytes in several TRBs.
    fn begin_td(
        &mut self,
        id: Endpoint,
        direction: Direction,
        length: usize,
        most: usize,
        publish: impl FnOnce() -> Posted,
    ) -> Result<Token, Error> {
        if self.active() {
            return Err(Error::Busy);
        }
        self.stalled_after = 0;
        let Endpoint {
            generation,
            slot,
            dci: endpoint,
            stream,
        } = id;
        if generation == 0 || slot == 0 || !(2..=31).contains(&endpoint) {
            return Err(Error::Stale);
        }
        // A zero-length OUT TD is a zero-length packet (xHCI §4.11.2.2);
        // an IN TD always has room for data.
        if length > most || (length == 0 && direction == Direction::In) {
            return Err(Error::BadLength);
        }
        let serial = self.next;
        self.next = self.next.checked_add(1).ok_or(Error::Exhausted)?;
        self.pending = Some(Pending {
            identity: id,
            completion: super::completion::Latch::new(),
            serial,
            trb: 0,
            posted: Posted::one(0),
            closed: false,
            poisoned: false,
            stopping: false,
        });
        let posted = publish();
        let trb = posted.last;
        let pending = self.pending.as_mut().unwrap();
        (pending.trb, pending.posted) = (trb, posted);
        Ok(Token {
            generation,
            serial,
            slot,
            endpoint,
            stream,
            trb,
            posted,
            length,
            direction,
        })
    }

    /// Called by ISR demux before the lossy shared queues, under the
    /// controller's device ownership lock. It must never skip a busy lock.
    pub fn record(&mut self, event: super::event_wait::Event) -> bool {
        let Some(pending) = self.pending.as_mut() else {
            return false;
        };
        if pending.stopping
            && event[3] & (0x3f << 10) == 32 << 10
            && event[3] >> 24 == u32::from(pending.identity.slot)
            && event[3] & (0x1f << 16) == u32::from(pending.identity.dci) << 16
        {
            // Stop can force an event at the successor (not the old token)
            // TRB. Quarantine all this endpoint's TEs until Stop+SetDequeue
            // retire the old schedule; none may enter the lossy global queue.
            return true;
        }
        if super::completion::transfer_matches(
            &event,
            pending.identity.slot,
            pending.identity.dci,
            pending.trb,
        ) {
            pending.completion.record(event);
            true
        } else {
            false
        }
    }
    pub fn take_matching(
        &mut self,
        predicate: &mut dyn FnMut(&super::event_wait::Event) -> bool,
    ) -> Result<Option<super::event_wait::Event>, Error> {
        let Some(pending) = self.pending.as_mut() else {
            return Ok(None);
        };
        if pending.stopping {
            return Ok(None);
        }
        pending.completion.take_matching(predicate).map_err(|_| {
            pending.poisoned = true;
            Error::Malformed
        })
    }

    pub fn validate(&self, generation: u64, token: &Token) -> Result<(), Error> {
        let pending = self.pending.as_ref().ok_or(Error::Stale)?;
        if generation != token.generation
            || pending.identity.generation != generation
            || pending.identity.slot != token.slot
            || pending.identity.dci != token.endpoint
            || pending.identity.stream != token.stream
            || pending.serial != token.serial
            || pending.trb != token.trb
        {
            return Err(Error::Stale);
        }
        if pending.stopping {
            return Err(Error::Busy);
        }
        if pending.poisoned || pending.completion.conflicted() {
            return Err(Error::Malformed);
        }
        Ok(())
    }

    pub fn begin_stop(&mut self, generation: u64, token: &Token) -> Result<StopIdentity, Error> {
        let p = self.pending.as_mut().ok_or(Error::Stale)?;
        if generation != token.generation || p.serial != token.serial || p.trb != token.trb {
            return Err(Error::Stale);
        }
        if p.stopping {
            return Err(Error::Busy);
        }
        p.stopping = true;
        Ok(StopIdentity {
            generation,
            serial: p.serial,
            slot: p.identity.slot,
            dci: p.identity.dci,
            stream: p.identity.stream,
            trb: p.trb,
        })
    }
    pub fn validate_stop(&self, id: StopIdentity) -> Result<(), Error> {
        let p = self.pending.as_ref().ok_or(Error::Stale)?;
        if !p.stopping
            || p.serial != id.serial
            || p.trb != id.trb
            || p.identity.generation != id.generation
            || p.identity.slot != id.slot
            || p.identity.dci != id.dci
            || p.identity.stream != id.stream
        {
            return Err(Error::Stale);
        }
        Ok(())
    }
    /// The TD was not stopped after all, and stays.
    pub fn cancel_stop(&mut self, id: StopIdentity) -> Result<(), Error> {
        self.validate_stop(id)?;
        if let Some(p) = self.pending.as_mut() {
            p.stopping = false;
        }
        Ok(())
    }
    /// Only the completed Stop+SetDequeue coordinator may call this after
    /// context verification and quarantined event-queue removal.
    pub fn finish_stop(&mut self, id: StopIdentity) -> Result<(), Error> {
        self.validate_stop(id)?;
        self.pending = None;
        Ok(())
    }

    /// Begin halt recovery for the retained TD. Mirrors the Stop
    /// coordinator's quarantine: while recovery runs, `record` keeps
    /// every Transfer Event for this endpoint out of the lossy global
    /// queues. Returns the stop identity when a TD is retained, or
    /// `None` when the endpoint is idle (recovery then degenerates to
    /// the bare hardware Reset Endpoint + Set Dequeue sequence).
    /// A token for the retained TD becomes stale the moment
    /// `finish_halt_recovery` clears `pending`.
    pub fn begin_halt_recovery(&mut self, generation: u64) -> Result<Option<StopIdentity>, Error> {
        let Some(p) = self.pending.as_mut() else {
            return Ok(None);
        };
        if generation == 0 || p.identity.generation != generation {
            return Err(Error::Stale);
        }
        if p.stopping {
            return Err(Error::Busy);
        }
        p.stopping = true;
        Ok(Some(StopIdentity {
            generation,
            serial: p.serial,
            slot: p.identity.slot,
            dci: p.identity.dci,
            stream: p.identity.stream,
            trb: p.trb,
        }))
    }
    /// Only the completed Reset Endpoint + Set Dequeue coordinator may
    /// call this, after the output context readback showed the endpoint
    /// Stopped with the requested dequeue pointer and the endpoint's
    /// queued events were purged. Clears the retained TD; any token
    /// for it fails validation as stale from here on.
    pub fn finish_halt_recovery(&mut self, id: Option<StopIdentity>) -> Result<(), Error> {
        match id {
            Some(id) => {
                self.validate_stop(id)?;
                self.pending = None;
                Ok(())
            }
            None => {
                if self.pending.is_some() {
                    return Err(Error::Stale);
                }
                Ok(())
            }
        }
    }

    /// A caller can poll indefinitely without imposing a timeout that drops
    /// the TD. Completion data is copied before reopening the scratch page.
    pub fn complete(
        &mut self,
        generation: u64,
        token: &Token,
        event: &[u32; 4],
        consume: impl FnOnce(usize),
    ) -> Result<Option<usize>, Error> {
        self.validate(generation, token)?;
        if !token.matches(event) {
            return Ok(None);
        }
        let code = (event[2] >> 24) as u8;
        if code != 1 && !(code == 13 && token.direction == Direction::In) {
            self.pending.as_mut().unwrap().poisoned = true;
            const STALL: u8 = 6;
            if code == STALL {
                // What came before the STALL counts.
                let residue = (event[2] & 0xff_ffff) as usize;
                self.stalled_after = token.length.saturating_sub(residue);
                consume(self.stalled_after);
            }
            return Err(Error::Completion(code));
        }
        let residue = (event[2] & 0xff_ffff) as usize;
        if residue > token.length {
            self.pending.as_mut().unwrap().poisoned = true;
            return Err(Error::Malformed);
        }
        let transferred = token.length - residue;
        consume(transferred);
        self.pending = None;
        Ok(Some(transferred))
    }

    /// Isochronous completion (#885): the same pointer-match,
    /// generation, and residue discipline as [`State::complete`],
    /// but a Short Packet (CC 13) is a normal outcome in *either*
    /// direction. An isoch OUT packet may be cut short by the
    /// device's per-frame budget and an isoch IN packet by the
    /// device sourcing fewer bytes than the buffer; xHCI 1.2
    /// §4.11.2.2 / §6.4.2.1 treats CC 13 on an Isoch TRB as a
    /// completed transfer, not an error. Bulk keeps its narrower
    /// rule (CC 13 only for IN) in `complete`.
    pub fn complete_isoch(
        &mut self,
        generation: u64,
        token: &Token,
        event: &[u32; 4],
        consume: impl FnOnce(usize),
    ) -> Result<Option<usize>, Error> {
        self.validate(generation, token)?;
        if !token.matches(event) {
            return Ok(None);
        }
        let Some((ahead, own)) = token.posted.place(origin(event), token.length) else {
            return Ok(None);
        };
        let code = (event[2] >> 24) as u8;
        if code != 1 && code != 13 {
            if is_lost(code) && origin(event) == token.trb {
                self.pending = None;
            } else {
                self.pending.as_mut().unwrap().poisoned = true;
            }
            return Err(Error::Completion(code));
        }
        // What is left is said of the TRB that the event names (`sum_trb_lengths`).
        let residue = (event[2] & 0xff_ffff) as usize;
        if residue > own {
            self.pending.as_mut().unwrap().poisoned = true;
            return Err(Error::Malformed);
        }
        let transferred = if code == 1 && residue == 0 {
            token.length
        } else {
            ahead + own - residue
        };
        consume(transferred);
        let closed = self.pending.take().is_some_and(|pending| pending.closed);
        if origin(event) != token.trb && !closed {
            self.behind = Some(token.trb);
        }
        Ok(Some(transferred))
    }
}

/// Maximum concurrent isochronous TDs on one endpoint (#2060).
/// Matches the UVC pipelined pump's `ISOC_DEPTH` (4,
/// `narf_drivers_video::uvc`): the pump clamps the advertised
/// depth to the smaller of the two, so advertising more would
/// never be used and advertising fewer would waste pump slots.
/// One pool slot owns one 4 KiB DMA page in the endpoint state;
/// the pool itself holds only the owner states.
pub const ISOCH_PIPELINE_DEPTH: usize = 4;

/// Per-endpoint isochronous pipeline (#2060): one single-pending
/// owner state per in-flight TD, so up to
/// [`ISOCH_PIPELINE_DEPTH`] Isoch TDs can be posted on one
/// endpoint at once, each staging in its own DMA page (the
/// endpoint state holds one page per slot, indexed the same
/// way). Completion identity stays per-TD: Transfer Events
/// route by originating TRB pointer, and a stop retires the
/// whole pipeline — Set TR Dequeue Pointer moves the dequeue
/// past every posted TD, so siblings of a stopped TD are
/// hardware-dead too and their tokens go stale with it.
///
/// The pool never touches DMA itself: callers resolve a slot's
/// page from the token's slot ([`IsochPool::slot_of`]) and stage
/// through the publish closure of [`IsochPool::begin_on`].
#[derive(Debug)]
pub(super) struct IsochPool {
    slots: [State; ISOCH_PIPELINE_DEPTH],
}
impl IsochPool {
    pub fn new() -> Self {
        Self {
            slots: core::array::from_fn(|_| State::new()),
        }
    }

    /// Any TD in flight on this endpoint.
    pub fn active(&self) -> bool {
        self.slots.iter().any(State::active)
    }

    /// A receipt for one of the TDs in flight ([`State::token`]). Stopping it
    /// ends all of them.
    pub fn token(&self) -> Option<Token> {
        self.slots.iter().find_map(State::token)
    }

    /// First slot with no TD in flight, if any. Advisory: the
    /// caller must still begin through [`IsochPool::begin_on`],
    /// which re-checks the slot is free and reports `Busy`.
    pub fn free_slot(&self) -> Option<usize> {
        self.slots.iter().position(|slot| !slot.active())
    }

    /// Slot holding `token`'s TD, by originating TRB pointer.
    /// `None` when no slot holds it (completed, retired, or a
    /// foreign token).
    pub fn slot_of(&self, token: &Token) -> Option<usize> {
        self.slots
            .iter()
            .position(|slot| slot.pending_trb() == Some(token.trb))
    }

    /// Begin one TD in `slot` (see [`IsochPool::free_slot`]).
    /// Same contract as [`State::begin`]: the publish closure
    /// runs only after exclusive ownership is recorded, and a
    /// busy slot reports `Busy` without publishing.
    pub fn begin_on(
        &mut self,
        slot: usize,
        id: Endpoint,
        direction: Direction,
        length: usize,
        publish: impl FnOnce() -> Posted,
    ) -> Result<Token, Error> {
        let state = self.slots.get_mut(slot).ok_or(Error::Stale)?;
        let token = state.begin_td(id, direction, length, super::burst::MAX_INTERVAL, publish)?;
        // From now on an event for one of these TRBs is this TD's.
        for state in self.slots.iter_mut() {
            let again = |trb| token.posted.place(trb, length).is_some();
            if state.behind.is_some_and(again) {
                state.behind = None;
            }
        }
        Ok(token)
    }

    /// Route a Transfer Event to the slot whose TD it names.
    /// Exact pointer matches win over the stopping quarantine:
    /// a sibling's genuine completion latches even while another
    /// slot is mid-stop. Only when no slot matched does a
    /// stopping slot quarantine the event (Stop Endpoint can
    /// force one at a successor TRB).
    pub fn record(&mut self, event: super::event_wait::Event) -> bool {
        for slot in self.slots.iter_mut() {
            if slot.record_exact(event) {
                return true;
            }
        }
        self.slots.iter_mut().any(|slot| slot.take_behind(&event))
            || self.slots.iter().any(|slot| slot.quarantines(&event))
    }

    pub fn take_matching(
        &mut self,
        predicate: &mut dyn FnMut(&super::event_wait::Event) -> bool,
    ) -> Result<Option<super::event_wait::Event>, Error> {
        for slot in self.slots.iter_mut() {
            if let Some(event) = slot.take_matching(predicate)? {
                return Ok(Some(event));
            }
        }
        Ok(None)
    }

    /// Route validation to the slot holding `token`'s TD.
    pub fn validate(&self, generation: u64, token: &Token) -> Result<(), Error> {
        let slot = self.slot_of(token).ok_or(Error::Stale)?;
        self.slots[slot].validate(generation, token)
    }

    /// Complete `token`'s TD from its slot's owner state, same
    /// isoch discipline as [`State::complete_isoch`].
    pub fn complete_isoch(
        &mut self,
        generation: u64,
        token: &Token,
        event: &[u32; 4],
        consume: impl FnOnce(usize),
    ) -> Result<Option<usize>, Error> {
        let slot = self.slot_of(token).ok_or(Error::Stale)?;
        self.slots[slot].complete_isoch(generation, token, event, consume)
    }

    /// Route a stop claim to the slot holding `token`'s TD.
    pub fn begin_stop(&mut self, generation: u64, token: &Token) -> Result<StopIdentity, Error> {
        let slot = self.slot_of(token).ok_or(Error::Stale)?;
        self.slots[slot].begin_stop(generation, token)
    }

    pub fn validate_stop(&self, id: StopIdentity) -> Result<(), Error> {
        let slot = self
            .slots
            .iter()
            .position(|slot| slot.pending_trb() == Some(id.trb))
            .ok_or(Error::Stale)?;
        self.slots[slot].validate_stop(id)
    }

    /// Finish a stop: validate the claimed identity, release its
    /// TD, then release every sibling TD too. Set TR Dequeue
    /// Pointer proved the endpoint's dequeue past all posted
    /// TDs, so the siblings are hardware-dead — their tokens go
    /// stale and their waiters report the timeout, never a late
    /// completion aliased onto a future transfer.
    pub fn finish_stop(&mut self, id: StopIdentity) -> Result<(), Error> {
        let slot = self
            .slots
            .iter()
            .position(|slot| slot.pending_trb() == Some(id.trb))
            .ok_or(Error::Stale)?;
        self.slots[slot].finish_stop(id)?;
        for slot in self.slots.iter_mut() {
            slot.force_reset();
        }
        Ok(())
    }
}

/// Per-endpoint bulk-stream pool (#833): one single-pending owner
/// state per stream ID, indexed by stream ID (index 0 is the
/// reserved stream and never begun). The endpoint state holds one
/// transfer ring and one DMA page per stream, indexed the same
/// way. Completion identity stays per-TD: Transfer Events route by
/// originating TRB pointer, exactly as in [`IsochPool`], because
/// the event itself does not name the stream it came from.
///
/// A stop retires only the stopped stream's TD. Stop Endpoint
/// halts the whole endpoint, but the sibling streams' rings and
/// queued TDs survive it; the stop coordinator re-rings their
/// doorbells after Set TR Dequeue Pointer so they resume.
#[derive(Debug)]
pub(super) struct StreamPool {
    slots: alloc::vec::Vec<State>,
}
impl StreamPool {
    /// `entries` is the Primary Stream Array size (a power of
    /// two); usable stream IDs are `1..entries`.
    pub fn new(entries: u32) -> Self {
        Self {
            slots: (0..entries).map(|_| State::new()).collect(),
        }
    }

    /// Any stream TD in flight on this endpoint.
    pub fn active(&self) -> bool {
        self.slots.iter().any(State::active)
    }

    /// Stream IDs with a TD in flight, for doorbell re-ringing
    /// after an endpoint-wide Stop Endpoint.
    pub fn active_streams(&self) -> alloc::vec::Vec<u32> {
        self.slots
            .iter()
            .enumerate()
            .filter(|(_, slot)| slot.active())
            .map(|(stream, _)| stream as u32)
            .collect()
    }

    /// Begin one TD on `stream` (see [`State::begin`] for the
    /// publication contract). Stream 0 and IDs past the array are
    /// stale, never begun.
    pub fn begin_on(
        &mut self,
        stream: u32,
        id: Endpoint,
        direction: Direction,
        length: usize,
        publish: impl FnOnce() -> u64,
    ) -> Result<Token, Error> {
        if stream == 0 || id.stream != stream {
            return Err(Error::Stale);
        }
        let state = self.slots.get_mut(stream as usize).ok_or(Error::Stale)?;
        state.begin(id, direction, length, publish)
    }

    /// Route a Transfer Event to the stream whose TD it names.
    /// Exact pointer matches win over the stopping quarantine, as
    /// in [`IsochPool::record`]: a sibling stream's genuine
    /// completion latches even while another stream is mid-stop. That Stop
    /// Endpoint interrupted its TD (Stopped and its two variants, codes 26 to
    /// 28) is none: the TD goes on when its doorbell rings again.
    pub fn record(&mut self, event: super::event_wait::Event) -> bool {
        if (26..=28).contains(&(event[2] >> 24))
            && self.slots.iter().any(|slot| slot.quarantines(&event))
        {
            return true;
        }
        for slot in self.slots.iter_mut() {
            if slot.record_exact(event) {
                return true;
            }
        }
        self.slots.iter().any(|slot| slot.quarantines(&event))
    }

    pub fn take_matching(
        &mut self,
        predicate: &mut dyn FnMut(&super::event_wait::Event) -> bool,
    ) -> Result<Option<super::event_wait::Event>, Error> {
        for slot in self.slots.iter_mut() {
            if let Some(event) = slot.take_matching(predicate)? {
                return Ok(Some(event));
            }
        }
        Ok(None)
    }

    fn slot_of(&self, token: &Token) -> Option<usize> {
        let stream = token.stream as usize;
        (token.stream != 0
            && self
                .slots
                .get(stream)
                .is_some_and(|slot| slot.pending_trb() == Some(token.trb)))
        .then_some(stream)
    }

    /// Route validation to the stream holding `token`'s TD.
    pub fn validate(&self, generation: u64, token: &Token) -> Result<(), Error> {
        let slot = self.slot_of(token).ok_or(Error::Stale)?;
        self.slots[slot].validate(generation, token)
    }

    /// Complete `token`'s TD from its stream's owner state, with
    /// the bulk completion discipline of [`State::complete`].
    pub fn complete(
        &mut self,
        generation: u64,
        token: &Token,
        event: &[u32; 4],
        consume: impl FnOnce(usize),
    ) -> Result<Option<usize>, Error> {
        let slot = self.slot_of(token).ok_or(Error::Stale)?;
        self.slots[slot].complete(generation, token, event, consume)
    }

    /// Route a stop claim to the stream holding `token`'s TD.
    pub fn begin_stop(&mut self, generation: u64, token: &Token) -> Result<StopIdentity, Error> {
        let slot = self.slot_of(token).ok_or(Error::Stale)?;
        self.slots[slot].begin_stop(generation, token)
    }

    pub fn validate_stop(&self, id: StopIdentity) -> Result<(), Error> {
        let slot = self.slots.get(id.stream as usize).ok_or(Error::Stale)?;
        slot.validate_stop(id)
    }

    pub fn cancel_stop(&mut self, id: StopIdentity) -> Result<(), Error> {
        let slot = self.slots.get_mut(id.stream as usize).ok_or(Error::Stale)?;
        slot.cancel_stop(id)
    }

    /// Finish a stop: release only the stopped stream's TD. The
    /// sibling streams were halted by the endpoint-wide Stop
    /// Endpoint but their TDs remain queued on their rings; the
    /// caller re-rings their doorbells to resume them.
    pub fn finish_stop(&mut self, id: StopIdentity) -> Result<(), Error> {
        let slot = self.slots.get_mut(id.stream as usize).ok_or(Error::Stale)?;
        slot.finish_stop(id)
    }

    /// Begin halt recovery for every stream at once: quarantine
    /// each retained TD so no Transfer Event for this endpoint
    /// enters the lossy global queues while Reset Endpoint + the
    /// per-stream Set TR Dequeue Pointer sequence runs. Returns
    /// one identity per retained TD.
    pub fn begin_halt_recovery(
        &mut self,
        generation: u64,
    ) -> Result<alloc::vec::Vec<StopIdentity>, Error> {
        let mut identities = alloc::vec::Vec::new();
        for slot in self.slots.iter_mut() {
            if let Some(id) = slot.begin_halt_recovery(generation)? {
                identities.push(id);
            }
        }
        Ok(identities)
    }

    /// Finish halt recovery after the hardware sequence proved
    /// every stream ring dead at its canonical cursor: release
    /// every retained TD. Tokens for them go stale.
    pub fn finish_halt_recovery(&mut self, identities: &[StopIdentity]) -> Result<(), Error> {
        for id in identities {
            self.finish_stop(*id)?;
        }
        if self.active() {
            return Err(Error::Stale);
        }
        Ok(())
    }
}

/// Serialize the shared EP0 scratch page. An error or dropped operation does
/// not call complete, so the claim remains terminally busy until one of the
/// two recovery coordinators (halt recovery, timeout cancellation) proves
/// the hardware side dead and calls `force_reset`.
///
/// A control TD retains up to three receipts. `expected` holds the Data
/// and Status Stage TRBs, whose IOC events must both be consumed before
/// the claim completes. `setup` names the Setup Stage TRB: it requests no
/// event of its own, so a Transfer Event against it is always an error
/// (the xHC reports a failed SETUP transaction, or a stall, at the TRB it
/// was executing). Retaining it keeps that event out of the lossy shared
/// queue so the waiter can end the TD on it, as Linux `process_ctrl_td`
/// does for an error on any TRB of the TD.
#[derive(Debug)]
pub(super) struct ControlState {
    busy: bool,
    /// Timeout cancellation in progress: every EP0 Transfer Event for the
    /// slot is quarantined (Stop Endpoint may force one at any TRB) and
    /// no waiter may take a retained event.
    cancelling: bool,
    setup: Option<(u64, super::completion::Latch)>,
    expected: [Option<(u64, super::completion::Latch)>; 2],
}
impl ControlState {
    pub const fn new() -> Self {
        Self {
            busy: false,
            cancelling: false,
            setup: None,
            expected: [None, None],
        }
    }
    pub fn active(&self) -> bool {
        self.busy
    }
    /// Drop the EP0 claim without a terminal completion. Only the
    /// recovery coordinators may call this: halt recovery after the
    /// Reset Endpoint command for DCI 1 completed successfully, or
    /// timeout cancellation after Stop Endpoint (or Reset Endpoint,
    /// when the pipe had halted) completed — and in both cases only
    /// after Set TR Dequeue Pointer moved the dequeue past the TD and
    /// the endpoint's output context read back Stopped at that
    /// pointer. At that point the retained TD is hardware-dead, and
    /// any waiter on its latches times out instead of completing
    /// against a reset pipe. This is the one sanctioned exception to
    /// the "an error does not call complete" rule above — the
    /// hardware state it guards no longer exists.
    pub fn force_reset(&mut self) {
        self.busy = false;
        self.cancelling = false;
        self.setup = None;
        self.expected = [None, None];
    }
    pub fn begin(&mut self, actual: u64, expected: u64) -> Result<(), Error> {
        if actual == 0 || actual != expected {
            return Err(Error::Stale);
        }
        if self.busy {
            return Err(Error::Busy);
        }
        self.busy = true;
        self.cancelling = false;
        self.setup = None;
        self.expected = [None, None];
        Ok(())
    }
    /// Retain the Setup Stage TRB of the claimed TD. Its receipt is
    /// error-only: `complete` never requires it to be consumed.
    pub fn expect_setup(&mut self, pointer: u64) -> Result<(), Error> {
        if !self.busy {
            return Err(Error::Stale);
        }
        if self.setup.is_some() {
            return Err(Error::Busy);
        }
        self.setup = Some((pointer, super::completion::Latch::new()));
        Ok(())
    }
    pub fn expect(&mut self, pointer: u64) -> Result<(), Error> {
        if !self.busy {
            return Err(Error::Stale);
        }
        let empty = self
            .expected
            .iter_mut()
            .find(|entry| entry.is_none())
            .ok_or(Error::Busy)?;
        *empty = Some((pointer, super::completion::Latch::new()));
        Ok(())
    }
    /// Begin timeout cancellation of the retained TD. From here until
    /// `force_reset`, `record` quarantines every EP0 Transfer Event
    /// for the slot and `take_matching` yields nothing. An idle pipe
    /// has nothing to cancel.
    pub fn begin_cancel(&mut self, actual: u64, expected: u64) -> Result<(), Error> {
        if actual == 0 || actual != expected || !self.busy {
            return Err(Error::Stale);
        }
        if self.cancelling {
            return Err(Error::Busy);
        }
        self.cancelling = true;
        Ok(())
    }
    pub fn record(&mut self, slot: u8, event: super::event_wait::Event) -> bool {
        if self.cancelling {
            // Stop Endpoint can force an event at any TRB of the TD or
            // at its successor. None may enter the lossy global queue.
            return event[3] & (0x3f << 10) == 32 << 10
                && event[3] >> 24 == u32::from(slot)
                && event[3] & (0x1f << 16) == 1 << 16;
        }
        for (pointer, completion) in self
            .setup
            .iter_mut()
            .chain(self.expected.iter_mut().flatten())
        {
            if super::completion::transfer_matches(&event, slot, 1, *pointer) {
                completion.record(event);
                return true;
            }
        }
        false
    }
    pub fn take_matching(
        &mut self,
        predicate: &mut dyn FnMut(&super::event_wait::Event) -> bool,
    ) -> Result<Option<super::event_wait::Event>, Error> {
        if self.cancelling {
            return Ok(None);
        }
        for (_, completion) in self
            .setup
            .iter_mut()
            .chain(self.expected.iter_mut().flatten())
        {
            if let Some(event) = completion
                .take_matching(predicate)
                .map_err(|_| Error::Malformed)?
            {
                return Ok(Some(event));
            }
        }
        Ok(None)
    }
    pub fn complete(&mut self, actual: u64, expected: u64) -> Result<(), Error> {
        if actual == 0 || actual != expected || !self.busy {
            return Err(Error::Stale);
        }
        if self.cancelling
            || !self
                .expected
                .iter()
                .flatten()
                .all(|(_, completion)| completion.consumed())
        {
            return Err(Error::Busy);
        }
        self.busy = false;
        self.setup = None;
        self.expected = [None, None];
        Ok(())
    }
    /// Cold-path diagnostics: the retained receipts as
    /// `(TRB pointer, latched event)` — Setup first, then Data/Status in
    /// publication order. Does not consume anything.
    pub fn receipts(&self) -> [Option<(u64, Option<super::event_wait::Event>)>; 3] {
        let mut out = [None; 3];
        for (entry, (pointer, completion)) in out
            .iter_mut()
            .zip(self.setup.iter().chain(self.expected.iter().flatten()))
        {
            *entry = Some((*pointer, completion.peek()));
        }
        out
    }
}

/// Address attempts reserve a generation before publishing any device DMA;
/// published/retired generations never silently return to the unused state.
/// The single sanctioned return path is `reclaim`: the explicit
/// stop/drain/removal API (`Xhci::reclaim_slot`) drives a slot through
/// Disable Slot completion, hardware-event drain, queued-event purge and
/// DMA release first, and only then calls `reclaim` to make the slot id
/// allocatable again. A reclaimed slot is re-addressed under a
/// fresh, never-before-used generation (the controller-global generation
/// counter is monotonic), so a stale handle can never match it. Only a device
/// that goes on after a reset gets its own old generation back (`rename`).
pub(super) struct Slots {
    generations: [u64; 256],
}
impl Slots {
    pub const fn new() -> Self {
        Self {
            generations: [0; 256],
        }
    }
    pub fn begin(&mut self, slot: u8, generation: u64) -> Result<(), Error> {
        if slot == 0 || generation == 0 || generation == u64::MAX {
            return Err(Error::Stale);
        }
        if !self.is_unused(slot) {
            return Err(Error::Busy);
        }
        self.generations[usize::from(slot)] = generation;
        Ok(())
    }
    pub fn is_unused(&self, slot: u8) -> bool {
        slot != 0 && self.generations[usize::from(slot)] == 0
    }
    pub fn matches(&self, slot: u8, generation: u64) -> bool {
        generation != 0 && self.generations[usize::from(slot)] == generation
    }
    /// Give the live occupant of `slot` another generation: the one that the
    /// same device had before it was reset. False if `from` is not live there.
    pub fn rename(&mut self, slot: u8, from: u64, to: u64) -> bool {
        if from == u64::MAX || to == 0 || to == u64::MAX || !self.matches(slot, from) {
            return false;
        }
        self.generations[usize::from(slot)] = to;
        true
    }
    pub fn release_unpublished(&mut self, slot: u8, generation: u64) {
        if self.matches(slot, generation) {
            self.generations[usize::from(slot)] = 0;
        }
    }
    pub fn any_reserved(&self) -> bool {
        self.generations.iter().any(|generation| *generation != 0)
    }
    pub fn retire(&mut self, slot: u8) {
        self.generations[usize::from(slot)] = u64::MAX;
    }
    /// A slot is retired once `retire` has run (Disable Slot path) and
    /// it has not yet been reclaimed. Only retired slots may reclaim.
    pub fn is_retired(&self, slot: u8) -> bool {
        slot != 0 && self.generations[usize::from(slot)] == u64::MAX
    }
    /// Return a retired slot to the unused state so a later `begin`
    /// (under a fresh generation) may reserve it again. The caller
    /// (`Xhci::reclaim_slot`) must already have proven the hardware
    /// side quiesced: Disable Slot completed, the slot's queued and
    /// in-ring events drained/purged, and every DMA page the slot
    /// owned released. Reclaiming a live or unused slot is refused.
    pub fn reclaim(&mut self, slot: u8) -> Result<(), Error> {
        if !self.is_retired(slot) {
            return Err(Error::Stale);
        }
        self.generations[usize::from(slot)] = 0;
        Ok(())
    }
    /// Mark every slot retired. Controller recovery calls this before
    /// the hardware reset so any operation still holding a generation
    /// fails its next `matches` check instead of completing against a
    /// controller whose state is about to be wiped.
    pub fn invalidate_all(&mut self) {
        for generation in self.generations.iter_mut() {
            if *generation != 0 {
                *generation = u64::MAX;
            }
        }
    }
    /// Clear every slot back to unused. Only valid after a completed
    /// hardware reset with all per-slot DMA already released — the
    /// recovery counterpart of `reclaim`, for all slots at once.
    pub fn reset(&mut self) {
        self.generations = [0; 256];
    }
}

pub(super) fn command_pointer_matches(event: &[u32; 4], trb: u64) -> bool {
    let pointer = u64::from(event[0]) | u64::from(event[1]) << 32;
    event[3] & (0x3f << 10) == 33 << 10 && pointer & !15 == trb
}

pub(super) fn command_matches(event: &[u32; 4], slot: u8, trb: u64) -> bool {
    command_pointer_matches(event, trb) && event[3] >> 24 == u32::from(slot)
}

/// Input Context and new endpoint rings are ordinary CPU-owned resources
/// before command publication. After publication only a validated terminal
/// success may adopt them; cancellation/error must retain them indefinitely.
/// This is bounded to one poisoned configuration attempt per device.
pub(super) struct CommandDma<T> {
    resources: Option<T>,
    published: bool,
}
impl<T> CommandDma<T> {
    pub fn new(resources: T) -> Self {
        Self {
            resources: Some(resources),
            published: false,
        }
    }
    pub fn publish(&mut self) {
        self.published = true;
    }
    pub fn complete(mut self) -> T {
        self.resources.take().unwrap()
    }
}
impl<T> Drop for CommandDma<T> {
    fn drop(&mut self) {
        if self.published {
            if let Some(resources) = self.resources.take() {
                core::mem::forget(resources);
            }
        }
    }
}

#[cfg(any(test, feature = "kernel-test"))]
#[path = "bulk_owner_tests.rs"]
mod tests;
