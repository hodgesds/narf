// SPDX-License-Identifier: GPL-2.0-or-later
// SPDX-FileCopyrightText: NARF contributors

//! Uevent broadcast channel — hotplug notifications.
//!
//! Linux reference: `lib/kobject_uevent.c`.
//!
//! Format: one event = a sequence of NUL-terminated `KEY=value` strings
//! packed into a contiguous buffer terminated by a bare NUL (`\0\0`).
//! Mandatory keys per Linux ABI:
//!
//!   ACTION=add|remove|change
//!   DEVPATH=/devices/...
//!   SUBSYSTEM=<class>
//!
//! Linux `kobject_uevent_env` (kobject_uevent.c:544) additionally
//! prepends the action string as the very first "header" line followed
//! by `@<devpath>` — we omit that line because our consumers are
//! kernel-internal only at Stage-4; the formatted text is newline-
//! delimited here for human readability during bring-up.
//!
//! The ring holds `UEVENT_RING_N` events.  The oldest event is
//! overwritten silently when the ring is full (matching Linux's
//! netlink-queue-full behaviour where slow consumers lose events).
//!
//! `UeventReader` is a ticket-style cursor that reads from where
//! it left off; multiple readers advance independently.

extern crate alloc;

use crate::tcb_map::{ArenaString, TcbMap};
use alloc::string::String;
use alloc::sync::{Arc, Weak};
use alloc::vec::Vec;
use core::sync::atomic::{AtomicUsize, Ordering};
use narf_lib::tcb_arena::{TcbArc, TcbDeque, TcbVec};
use narf_lib::tcb_map::TcbChunks;

use narf_lib::sync::{shared_arc, IrqSafeSpinLock};

// ── Poller wake hook ──────────────────────────────────────────────────
//
// A uevent emit must wake any `NETLINK_KOBJECT_UEVENT` monitor parked in
// poll/epoll, else udevd / `udevadm monitor` only see events on the coarse
// fallback tick. The wake lives in the net/socket layer (readiness gen +
// io-waiter wake); this crate can't depend on it, so the userspace layer
// installs it via `set_wake_hook` at boot. Stored as `fn() as usize`.
static WAKE_HOOK: AtomicUsize = AtomicUsize::new(0);

/// Install the post-emit wake callback (typically `narf_net::readiness::
/// notify`). Called once during userspace bring-up.
pub fn set_wake_hook(f: fn()) {
    WAKE_HOOK.store(f as usize, Ordering::Release);
}

fn fire_wake() {
    let h = WAKE_HOOK.load(Ordering::Acquire);
    if h != 0 {
        // SAFETY: only ever stored as `fn() as usize` by `set_wake_hook`.
        let f: fn() = unsafe { core::mem::transmute::<usize, fn()>(h) };
        f();
    }
}

// ── Constants ─────────────────────────────────────────────────────────

/// Minimum ring capacity.  Linux's netlink queue default is 10 MiB;
/// here we're budget-conscious — 256 entries covers typical boot
/// (< 100 hotplug events) plus a headroom factor of ~2.
pub const UEVENT_RING_N: usize = 256;

// ── Action ───────────────────────────────────────────────────────────

/// Hotplug action.  Mirrors Linux `kobject_action` (kobject.h:57).
#[derive(Copy, Clone, Debug, PartialEq, Eq)]
pub enum UeventAction {
    /// Device (or kobject) added.   Linux: `KOBJ_ADD`.
    Add,
    /// Device removed.              Linux: `KOBJ_REMOVE`.
    Remove,
    /// Device state changed.        Linux: `KOBJ_CHANGE`.
    Change,
    /// A driver bound the device.   Linux: `KOBJ_BIND`.
    Bind,
    /// The driver released it.      Linux: `KOBJ_UNBIND`.
    Unbind,
    /// The device got another name. Linux: `KOBJ_MOVE`.
    Move,
    /// Linux: `KOBJ_ONLINE`.
    Online,
    /// Linux: `KOBJ_OFFLINE`.
    Offline,
}

impl UeventAction {
    /// Serialise to the value that appears in `ACTION=<x>`.
    pub fn as_str(self) -> &'static str {
        match self {
            UeventAction::Add => "add",
            UeventAction::Remove => "remove",
            UeventAction::Change => "change",
            UeventAction::Bind => "bind",
            UeventAction::Unbind => "unbind",
            UeventAction::Move => "move",
            UeventAction::Online => "online",
            UeventAction::Offline => "offline",
        }
    }

    /// The action of that name (`kobject_action_type`).
    pub(crate) fn from_name(name: &str) -> Option<Self> {
        const ALL: [UeventAction; 8] = [
            UeventAction::Add,
            UeventAction::Remove,
            UeventAction::Change,
            UeventAction::Move,
            UeventAction::Online,
            UeventAction::Offline,
            UeventAction::Bind,
            UeventAction::Unbind,
        ];
        ALL.into_iter().find(|action| action.as_str() == name)
    }
}

/// `UEVENT_BUFFER_SIZE`: the most bytes that the variables of an event take.
const UEVENT_BUFFER_SIZE: usize = 2048;

/// What `kobject_synth_uevent` makes of the bytes that a program writes to a
/// `uevent` file: the action, and the variables that the event gets.
///
/// The bytes are an action, and after it a UUID, and after that variables
/// `KEY=value` of letters and digits, one space before each. The UUID is 0 if they
/// have none. `None` for anything else.
pub(crate) fn parse_synth(data: &[u8]) -> Option<(UeventAction, Vec<(String, String)>)> {
    /// `UEVENT_NUM_ENVP`.
    const MOST: usize = 64;
    let text = match data {
        [text @ .., b'\n' | b'\0'] => text,
        _ => data,
    };
    let mut words = core::str::from_utf8(text).ok()?.split(' ');
    let action = UeventAction::from_name(words.next()?)?;
    let var = |key: &str, value: &str| (String::from(key), String::from(value));
    let Some(uuid) = words.next() else {
        return Some((action, alloc::vec![var("SYNTH_UUID", "0")]));
    };
    // `uuid_is_valid`.
    let digit = |(at, byte): (usize, u8)| match at {
        8 | 13 | 18 | 23 => byte == b'-',
        _ => byte.is_ascii_hexdigit(),
    };
    if uuid.len() != 36 || !uuid.bytes().enumerate().all(digit) {
        return None;
    }
    let mut vars = alloc::vec![var("SYNTH_UUID", uuid)];
    // `action_arg_word_end`.
    let alnum = |word: &str| !word.is_empty() && word.bytes().all(|b| b.is_ascii_alphanumeric());
    for word in words {
        let (key, value) = word.split_once('=')?;
        if !alnum(key) || !alnum(value) || vars.len() == MOST {
            return None;
        }
        vars.push(var(&alloc::format!("SYNTH_ARG_{key}"), value));
    }
    let size: usize = vars.iter().map(|(k, v)| k.len() + v.len() + 2).sum();
    (size <= UEVENT_BUFFER_SIZE).then_some((action, vars))
}

// ── UeventEnv ────────────────────────────────────────────────────────

/// One uevent: mandatory fields plus optional extras.
///
/// Linux ref: `struct kobj_uevent_env` (kobject.h:80).
#[derive(Clone, Debug)]
pub struct UeventEnv {
    /// `ACTION=<x>`
    pub action: UeventAction,
    /// `DEVPATH=<path>` — absolute path under /sys.
    pub devpath: ArenaString,
    /// `SUBSYSTEM=<x>` — class name.
    pub subsystem: ArenaString,
    /// Sequence number (monotonic, assigned on emit).
    pub seqnum: u64,
    /// Extra `KEY=value` pairs appended after the mandatory trio.
    pub extras: TcbVec<(ArenaString, ArenaString)>,
    /// The network namespace whose event this is, `None` for one of all
    /// (`kobj_ns_ops`).
    pub net_ns: Option<u64>,
    /// The message of a program instead of the above ([`send`]).
    pub sent: Option<SentUevent>,
}

/// A uevent that a program made.
#[derive(Clone, Debug)]
pub struct SentUevent {
    /// All of the event but its number.
    message: TcbVec<u8>,
    /// The process, user and group id that it was sent with, as the host has them.
    pub creds: (u32, u32, u32),
}

/// A string that a device, its firmware or user space supplied, as the value of
/// a variable in the text of a `uevent` attribute. An event takes its variables
/// from the lines of that text, so the value is one line; like any string of an
/// event it ends at its first NUL.
pub fn uevent_value(value: &str) -> String {
    let end = value.find('\0').unwrap_or(value.len());
    value[..end].replace('\n', " ")
}

impl UeventEnv {
    /// Render to newline-separated `KEY=value` text, `\n\n` terminated.
    /// Format mirrors Linux `lib/kobject_uevent.c:uevent_net_broadcast_untagged`
    /// (lines ~560-580 in 6.9) which formats `ACTION=\nDEVPATH=\nSUBSYSTEM=\n…`.
    pub fn to_text(&self) -> String {
        let mut s = alloc::format!(
            "ACTION={}\nDEVPATH={}\nSUBSYSTEM={}\nSEQNUM={}\n",
            self.action.as_str(),
            self.devpath,
            self.subsystem,
            self.seqnum,
        );
        for (k, v) in &self.extras {
            s.push_str(&alloc::format!("{}={}\n", k, v));
        }
        s.push('\n'); // double-newline terminator
        s
    }

    /// Render to the on-the-wire **kernel netlink uevent** format that
    /// libudev / udevd parse off `NETLINK_KOBJECT_UEVENT` (group 1):
    /// a `"<action>@<devpath>\0"` header line, then NUL-separated
    /// `KEY=value\0` records. Linux ref: `kobject_uevent_env`
    /// (lib/kobject_uevent.c) building `env->buf`.
    ///
    /// The event of a program is what that sent, and the number of the event
    /// after it (`uevent_net_broadcast`).
    pub fn to_netlink_bytes(&self) -> Vec<u8> {
        if let Some(sent) = &self.sent {
            let mut message = sent.message.to_vec();
            message.extend_from_slice(&seqnum_var(self.seqnum));
            return message;
        }
        let action = self.action.as_str();
        let mut buf: Vec<u8> = Vec::new();
        // Header: "action@devpath\0"
        // These are C strings on Linux: each ends at its first NUL, and a
        // record holds one variable.
        let c_str = |s: &str, buf: &mut Vec<u8>| {
            buf.extend(s.bytes().take_while(|b| *b != 0));
        };
        buf.extend_from_slice(action.as_bytes());
        buf.push(b'@');
        c_str(&self.devpath, &mut buf);
        buf.push(0);
        let kv = |k: &str, v: &str, buf: &mut Vec<u8>| {
            c_str(k, buf);
            buf.push(b'=');
            c_str(v, buf);
            buf.push(0);
        };
        kv("ACTION", action, &mut buf);
        kv("DEVPATH", &self.devpath, &mut buf);
        kv("SUBSYSTEM", &self.subsystem, &mut buf);
        for (k, v) in &self.extras {
            kv(k, v, &mut buf);
        }
        buf.extend_from_slice(&seqnum_var(self.seqnum));
        buf
    }
}

/// The last variable of an event.
fn seqnum_var(seqnum: u64) -> Vec<u8> {
    alloc::format!("SEQNUM={seqnum}\0").into_bytes()
}

// ── Global ring ───────────────────────────────────────────────────────

/// The events of the network devices of one namespace that is not the initial one:
/// they push none out of the ring that all others read.
#[derive(Debug, Default)]
struct Lane {
    /// Whether a reader listens: each one holds this.
    listener: Weak<()>,
    entries: TcbDeque<TcbArc<UeventEnv>>,
    /// As [`Ring::floor`].
    floor: u64,
}

struct Ring {
    entries: TcbDeque<TcbArc<UeventEnv>>,
    lanes: TcbMap<u64, Lane>,
    /// The readers that hear more than one namespace.
    hearers: TcbChunks<Weak<Hearing>>,
    next_seqnum: u64,
    /// Lowest seqnum still deliverable: one past the newest event the ring
    /// has ever evicted. A reader whose cursor sits below this missed
    /// exactly `floor - cursor` events, which is what lets the netlink
    /// socket raise ENOBUFS instead of resuming at the tail in silence.
    floor: u64,
    /// Whether there has been a reader since boot.
    read: bool,
}

impl Ring {
    const fn new() -> Self {
        Self {
            entries: TcbDeque::new(),
            lanes: TcbMap::new(),
            hearers: TcbChunks::new(),
            next_seqnum: 1,
            floor: 1,
            read: false,
        }
    }

    /// The next number, for a reader that begins there.
    fn begin_read(&mut self) -> u64 {
        self.read = true;
        self.next_seqnum
    }

    /// Number the event `env`, which nobody else has yet, and keep it for the
    /// readers that come for it. The others are returned with it: they get it once
    /// the ring's lock is dropped.
    fn push(
        &mut self,
        mut env: TcbArc<UeventEnv>,
    ) -> Option<(TcbArc<UeventEnv>, TcbChunks<Arc<Hearing>>)> {
        if let Some(env) = TcbArc::get_mut(&mut env) {
            env.seqnum = self.next_seqnum;
        }
        self.next_seqnum += 1;
        let hearers: TcbChunks<Arc<Hearing>> =
            self.hearers.iter().filter_map(Weak::upgrade).collect();
        let heard = (!hearers.is_empty()).then(|| (env.clone(), hearers));
        let (entries, floor) = match env.net_ns.filter(|of| *of != 0) {
            None => (&mut self.entries, &mut self.floor),
            Some(net_ns) => match self.lanes.get_mut(&net_ns) {
                Some(lane) if lane.listener.strong_count() != 0 => {
                    (&mut lane.entries, &mut lane.floor)
                }
                // Nobody listens there.
                _ => return heard,
            },
        };
        if entries.len() >= UEVENT_RING_N {
            // The evicted event can never be delivered again; raise the
            // floor past it so every reader still below it learns it lost
            // data. `pop_front` is the only way an entry leaves a queue,
            // so this is the complete record of what was dropped.
            if let Some(dropped) = entries.pop_front() {
                *floor = dropped.seqnum + 1;
            }
        }
        entries.push_back(env);
        heard
    }

    /// The queue that `scope` has besides the common one.
    fn lane(&self, scope: UeventScope) -> Option<&Lane> {
        match scope {
            UeventScope::Initial => None,
            UeventScope::Namespace(net_ns) | UeventScope::OwnDevices(net_ns) => {
                self.lanes.get(&net_ns)
            }
        }
    }

    /// The floor for a reader of `scope`. What is lost of the common queue is no
    /// loss to one that hears of its own devices only.
    fn floor_of(&self, scope: UeventScope) -> u64 {
        let own = self.lane(scope).map_or(0, |lane| lane.floor);
        match scope {
            UeventScope::OwnDevices(_) => own,
            _ => own.max(self.floor),
        }
    }

    /// Read up to `max` entries whose seqnum >= `from_seqnum` and that `scope`
    /// has. Returns them as a Vec and the next seqnum to read from.
    fn read_from(
        &self,
        from_seqnum: u64,
        max: usize,
        scope: UeventScope,
    ) -> (Vec<TcbArc<UeventEnv>>, u64) {
        let wanted = |ev: &&TcbArc<UeventEnv>| ev.seqnum >= from_seqnum && scope.has(ev);
        let mut common = self.entries.iter().filter(wanted).peekable();
        let own = self.lane(scope).into_iter().flat_map(|lane| &lane.entries);
        let mut own = own.filter(wanted).peekable();
        let mut out: Vec<TcbArc<UeventEnv>> = Vec::new();
        while out.len() < max {
            let own_first = match (common.peek(), own.peek()) {
                (Some(common), Some(own)) => own.seqnum < common.seqnum,
                (common, _) => common.is_none(),
            };
            let next = if own_first { own.next() } else { common.next() };
            let Some(event) = next else {
                return (out, self.next_seqnum.max(from_seqnum));
            };
            out.push(event.clone());
        }
        let next = out.last().map_or(from_seqnum, |event| event.seqnum + 1);
        (out, next)
    }

    fn len(&self) -> usize {
        self.entries.len()
    }

    fn next_seqnum(&self) -> u64 {
        self.next_seqnum
    }
}

static UEVENT_RING: IrqSafeSpinLock<Ring> = IrqSafeSpinLock::new(Ring::new());

// ── Readers of several namespaces ─────────────────────────────────────

/// What a socket with `NETLINK_LISTEN_ALL_NSID` hears.
pub trait UeventEar: core::fmt::Debug + Send + Sync {
    /// `kobject_uevent_net_broadcast` and `do_one_broadcast` for an event of
    /// network namespace `net_ns`, or for one that has none and is sent once for
    /// each: what the socket's namespace calls those that it is heard from. Called
    /// wherever an event is emitted, so it must not wait or emit one itself.
    fn heard_from(&self, net_ns: Option<u64>) -> Vec<Option<i32>>;
}

/// An event, and the id of the namespace that it was heard from.
type Heard = (TcbArc<UeventEnv>, Option<i32>);

/// The receive queue of such a socket.
#[derive(Debug, Default)]
struct HeardQueue {
    entries: TcbDeque<Heard>,
    /// `NETLINK_S_CONGESTED`: an event found no room, and none is taken until the
    /// queue is empty.
    congested: bool,
    /// The reader is not told of that yet.
    overrun: bool,
}

/// The most events that a [`HeardQueue`] begins with: what the common queue and a
/// lane hold.
const HEARD_AT_FIRST: usize = 2 * UEVENT_RING_N;

/// A reader that hears more than one namespace.
#[derive(Debug)]
struct Hearing {
    ear: Arc<dyn UeventEar>,
    /// Taken under the ring's lock or alone.
    queue: IrqSafeSpinLock<HeardQueue>,
}

impl Hearing {
    /// `netlink_broadcast_deliver`.
    fn deliver(&self, event: &TcbArc<UeventEnv>) {
        for nsid in self.ear.heard_from(event.net_ns) {
            let mut queue = self.queue.lock();
            if queue.congested || queue.entries.len() >= UEVENT_RING_N {
                queue.overrun |= !queue.congested;
                queue.congested = true;
                continue;
            }
            // Two events may come here in another order than they were numbered.
            let later = queue.entries.iter().rev();
            let later = later.take_while(|(held, _)| held.seqnum > event.seqnum);
            let at = queue.entries.len() - later.count();
            queue.entries.insert(at, (event.clone(), nsid));
        }
    }

    /// The next `max` events.
    fn take(&self, max: usize) -> Vec<Heard> {
        let mut queue = self.queue.lock();
        let n = max.min(queue.entries.len());
        let taken: Vec<Heard> = (0..n).filter_map(|_| queue.entries.pop_front()).collect();
        // `netlink_rcv_wake`.
        queue.congested &= !queue.entries.is_empty();
        taken
    }
}

// First sequence number in the deliberately replayable boot-coldplug window.
// It is set only after the relevant sysfs device model is complete. Earlier
// bring-up uevents can predate their final kobjects and are not safe to replay
// to a daemon that starts later in boot.
static BOOT_UDEVD_REPLAY_START: AtomicUsize = AtomicUsize::new(0);

// ── Public API ────────────────────────────────────────────────────────

/// Emit a uevent into the ring.  Called by `kobject_emit_uevent`.
/// This is the `kobject_uevent` entry point (kobject_uevent.c:639).
pub fn emit(action: UeventAction, devpath: String, subsystem: String) {
    emit_with_extras(action, devpath, subsystem, Vec::new());
}

/// Emit a uevent with extra `KEY=value` pairs (e.g. `DRIVER`, `MODALIAS`).
/// Matches `add_uevent_var` (kobject_uevent.c:107).
pub fn emit_with_extras(
    action: UeventAction,
    devpath: String,
    subsystem: String,
    extras: Vec<(String, String)>,
) {
    emit_in(None, action, devpath, subsystem, extras);
}

/// [`emit_with_extras`] for an object of network namespace `net_ns`. Every radio
/// is one of the initial namespace, and so is a network device that names no other.
pub(crate) fn emit_in(
    net_ns: Option<u64>,
    action: UeventAction,
    devpath: String,
    subsystem: String,
    extras: Vec<(String, String)>,
) {
    let tagged = matches!(subsystem.as_str(), "net" | "ieee80211");
    let env = UeventEnv {
        net_ns: net_ns.or(tagged.then_some(0)),
        action,
        devpath: ArenaString::copy_from_str(&devpath),
        subsystem: ArenaString::copy_from_str(&subsystem),
        seqnum: 0, // filled in by Ring::push
        extras: extras
            .into_iter()
            .map(|(k, v)| {
                (
                    ArenaString::copy_from_str(&k),
                    ArenaString::copy_from_str(&v),
                )
            })
            .collect(),
        sent: None,
    };
    let env = TcbArc::new(env);
    let heard = UEVENT_RING.lock().push(env);
    deliver(heard);
}

/// [`emit_in`] for the event of a queue of a network device, of which there can be
/// many. Before the first reader, and that is before init, it has a number and nobody
/// gets it: the events that wait for udevd have the ring to themselves.
pub(crate) fn emit_if_read(net_ns: u64, action: UeventAction, devpath: String, subsystem: String) {
    {
        let mut ring = UEVENT_RING.lock();
        if !ring.read {
            ring.next_seqnum += 1;
            return;
        }
    }
    emit_in(Some(net_ns), action, devpath, subsystem, Vec::new());
}

/// `uevent_net_broadcast`: the listeners of network namespace `net_ns` get the
/// `message` of a program, with the next number, from a sender with `creds`
/// ([`SentUevent::creds`]). `false` if it is too long: `others` is the length of
/// what else is in the buffer that it came in, which counts as well.
pub fn send(net_ns: u64, message: &[u8], others: usize, creds: (u32, u32, u32)) -> bool {
    let len = others + message.len();
    // Nothing is copied of what cannot fit whatever its number is.
    let env = (len < UEVENT_BUFFER_SIZE).then(|| {
        TcbArc::new(UeventEnv {
            action: UeventAction::Change,
            devpath: ArenaString::copy_from_str(""),
            subsystem: ArenaString::copy_from_str(""),
            seqnum: 0,
            extras: TcbVec::new(),
            net_ns: Some(net_ns),
            sent: Some(SentUevent {
                message: TcbVec::from(message),
                creds,
            }),
        })
    });
    let mut ring = UEVENT_RING.lock();
    let fits = len + seqnum_var(ring.next_seqnum).len() <= UEVENT_BUFFER_SIZE;
    let Some(env) = env.filter(|_| fits) else {
        // The number is used up all the same.
        ring.next_seqnum += 1;
        return false;
    };
    let heard = ring.push(env);
    drop(ring);
    deliver(heard);
    true
}

/// Give those that listen to several namespaces an event ([`Ring::push`]), and
/// wake whoever waits for one.
fn deliver(heard: Option<(TcbArc<UeventEnv>, TcbChunks<Arc<Hearing>>)>) {
    if let Some((event, hearers)) = heard {
        for hearing in hearers {
            hearing.deliver(&event);
        }
    }
    // Wake any netlink monitor parked in poll/epoll (drop the ring lock
    // first — the hook may take other locks).
    fire_wake();
}

/// How many events are currently in the ring.
pub fn ring_len() -> usize {
    UEVENT_RING.lock().len()
}

/// Boot-coldplug replay health: `(replay_start, next_seqnum, ring_len,
/// overrun)`. `replay_start` is 0 when no boot window was marked.
///
/// `overrun` is the load-bearing field: it is true once the oldest event
/// still in the ring is NEWER than the replay boundary, which means part of
/// the bounded coldplug window this boundary exists to preserve has already
/// been evicted. A `systemd-udevd` started after that point silently resumes
/// at the oldest survivor — `read_from` skips the gap and reports nothing
/// unusual — so the daemon cannot distinguish "no devices to process" from
/// "your device ADDs were dropped". Reported once at end of boot precisely
/// because it is otherwise invisible from inside the guest.
pub fn boot_replay_health() -> (u64, u64, usize, bool) {
    let start = BOOT_UDEVD_REPLAY_START.load(Ordering::Acquire) as u64;
    let ring = UEVENT_RING.lock();
    let oldest = ring.entries.front().map(|e| e.seqnum);
    let overrun = start != 0 && oldest.is_some_and(|o| o > start);
    (start, ring.next_seqnum, ring.entries.len(), overrun)
}

/// `(seqnum, action, subsystem, devpath)` for every event still in the ring,
/// oldest first, capped at `max`.
///
/// The counts from [`boot_replay_health`] say how much udevd was handed, not
/// WHAT — and "udevd has events but writes no database" and "udevd was never
/// told about the device it needs" look identical from outside. A boot
/// coldplug is a handful of events, so listing them outright is cheaper than
/// inferring the answer from the daemon's behaviour.
pub fn boot_replay_dump(max: usize) -> Vec<(u64, &'static str, String, String)> {
    let ring = UEVENT_RING.lock();
    ring.entries
        .iter()
        .take(max)
        .map(|e| {
            (
                e.seqnum,
                e.action.as_str(),
                String::from(e.subsystem.as_str()),
                String::from(e.devpath.as_str()),
            )
        })
        .collect()
}

/// The seqnum that the *next* emit will assign.
pub fn next_seqnum() -> u64 {
    UEVENT_RING.lock().next_seqnum()
}

/// Begin (or extend) the bounded boot coldplug window consumed by
/// `systemd-udevd`.
///
/// Call this after a sysfs device projection is complete and immediately
/// before its corresponding ADD events. The first caller owns the replay
/// boundary: later completed projections keep that earlier boundary instead
/// of moving it forward and silently dropping already-queued devices. Normal
/// uevent monitors remain tail-only.
pub fn begin_boot_udevd_replay() -> u64 {
    let start = next_seqnum();
    match BOOT_UDEVD_REPLAY_START.compare_exchange(
        0,
        start as usize,
        Ordering::AcqRel,
        Ordering::Acquire,
    ) {
        Ok(_) => start,
        Err(existing) => existing as u64,
    }
}

/// Reader for the bounded boot coldplug window.
///
/// If boot did not mark such a window, retain ordinary tail-only netlink
/// semantics instead of replaying arbitrary early bring-up events.
pub fn boot_udevd_replay_reader() -> UeventReader {
    let start = BOOT_UDEVD_REPLAY_START.load(Ordering::Acquire) as u64;
    if start == 0 {
        UeventReader::new()
    } else {
        UEVENT_RING.lock().begin_read();
        // No overrun flag set here even though `start` may already be below
        // the ring's floor — that is the whole failure this fixes, and the
        // first `drain` detects it against the live floor rather than a
        // snapshot taken at construction time.
        UeventReader {
            next_seqnum: start,
            scope: UeventScope::Initial,
            _listens: None,
            hearing: None,
            hears: false,
            overrun: false,
        }
    }
}

// ── UeventReader ──────────────────────────────────────────────────────

/// The events that a reader gets, by the network namespace of its socket
/// (`kobject_uevent_net_broadcast`): those of its own devices, and of everything
/// that has no network namespace ("restrict uevents to initial user namespace") if
/// the initial user namespace owns it.
#[derive(Debug, Clone, Copy, Default, PartialEq, Eq)]
pub enum UeventScope {
    /// The initial network namespace.
    #[default]
    Initial,
    /// Another one that the initial user namespace owns.
    Namespace(u64),
    /// One of another user namespace.
    OwnDevices(u64),
}

impl UeventScope {
    fn has(self, event: &UeventEnv) -> bool {
        match self {
            Self::Initial => event.net_ns.is_none_or(|of| of == 0),
            Self::Namespace(net_ns) => event.net_ns.is_none_or(|of| of == net_ns),
            Self::OwnDevices(net_ns) => event.net_ns == Some(net_ns),
        }
    }
}

/// Read-cursor into the uevent ring.  Create with `UeventReader::new()`
/// to start from the current tail (newest events only); create with
/// `UeventReader::from_start()` to replay from the oldest event in the
/// current ring window.
///
/// Linux analogue: `struct uevent_sock` (kobject_uevent.c:75) — each
/// connected netlink socket gets independent delivery.
#[derive(Debug)]
pub struct UeventReader {
    next_seqnum: u64,
    scope: UeventScope,
    /// Keeps the [`Lane`] of the reader's namespace.
    _listens: Option<Arc<()>>,
    /// The events of [`Self::listen_all`], which come before those of the ring.
    hearing: Option<Arc<Hearing>>,
    /// More come there, and none of the ring.
    hears: bool,
    /// Sticky "you missed events" flag — the analogue of Linux's
    /// `NETLINK_S_CONGESTED` bit. Set when a drain finds the cursor below
    /// the ring's floor, cleared by [`UeventReader::take_overrun`], so an
    /// overrun is reported ONCE per episode rather than once per dropped
    /// event. `netlink_overrun` gets that from `test_and_set_bit`; a
    /// per-event report would hand a lagging udevd an ENOBUFS storm, which
    /// is worse than the silence it replaces.
    overrun: bool,
}

impl Default for UeventReader {
    fn default() -> Self {
        Self::new()
    }
}

impl UeventReader {
    /// Position the reader at the *current* tail — future events only.
    pub fn new() -> Self {
        Self {
            next_seqnum: UEVENT_RING.lock().begin_read(),
            scope: UeventScope::Initial,
            _listens: None,
            hearing: None,
            hears: false,
            overrun: false,
        }
    }

    /// Position the reader at the oldest event still in the ring.
    pub fn from_start() -> Self {
        let mut ring = UEVENT_RING.lock();
        let next = ring.begin_read();
        let oldest = ring.entries.front().map_or(next, |e| e.seqnum);
        Self {
            next_seqnum: oldest,
            scope: UeventScope::Initial,
            _listens: None,
            hearing: None,
            hears: false,
            overrun: false,
        }
    }

    /// The reader gets the events of `scope` from here on.
    pub fn set_scope(&mut self, scope: UeventScope) {
        let mut ring = UEVENT_RING.lock();
        ring.lanes
            .retain(|_, lane| lane.listener.strong_count() != 0);
        self._listens = match scope {
            UeventScope::Initial => None,
            UeventScope::Namespace(net_ns) | UeventScope::OwnDevices(net_ns) => {
                let lane = ring.lanes.get_or_insert_default(net_ns);
                let listens = lane.listener.upgrade().unwrap_or_else(|| shared_arc(()));
                lane.listener = Arc::downgrade(&listens);
                Some(listens)
            }
        };
        self.scope = scope;
    }

    /// From here on the reader gets what `ear` hears, or without one the events of
    /// its scope again. It keeps those that it has not read.
    pub fn listen_all(&mut self, ear: Option<Arc<dyn UeventEar>>) {
        if ear.is_some() == self.hears {
            return;
        }
        self.refresh_overrun();
        let mut ring = UEVENT_RING.lock();
        ring.hearers.retain(|held| held.strong_count() != 0);
        if let Some(ear) = ear {
            let mut queue = HeardQueue::default();
            if let Some(before) = &self.hearing {
                queue.entries = core::mem::take(&mut before.queue.lock().entries);
            }
            let (own, _) = ring.read_from(self.next_seqnum, usize::MAX, self.scope);
            let own = own.into_iter().map(|event| (event, None));
            for item in own {
                queue.entries.push_back(item);
            }
            // The newest are lost, as in [`Hearing::deliver`].
            if queue.entries.len() > HEARD_AT_FIRST {
                while queue.entries.len() > HEARD_AT_FIRST {
                    queue.entries.pop_back();
                }
                queue.congested = true;
                queue.overrun = true;
            }
            let queue = IrqSafeSpinLock::new(queue);
            // Every emitter, in whatever domain, calls it.
            narf_memory::debug_assert_shared(&*ear);
            let hearing = shared_arc(Hearing { ear, queue });
            ring.hearers.push(Arc::downgrade(&hearing));
            self.hearing = Some(hearing);
            self.hears = true;
        } else {
            let own = self.hearing.as_ref().map(Arc::downgrade);
            ring.hearers
                .retain(|held| own.as_ref().is_none_or(|own| !own.ptr_eq(held)));
            self.next_seqnum = ring.next_seqnum;
            self.hears = false;
        }
    }

    /// Drain up to `max` pending events, in FIFO order.  Advances
    /// the cursor so a subsequent call yields only newer events.
    pub fn drain(&mut self, max: usize) -> Vec<UeventEnv> {
        let events = self.drain_heard(max).into_iter();
        events.map(|(event, _)| event).collect()
    }

    /// [`Self::drain`], with the id of the namespace that each event was heard
    /// from.
    pub fn drain_heard(&mut self, max: usize) -> Vec<(UeventEnv, Option<i32>)> {
        self.refresh_overrun();
        let mut events = Vec::new();
        if let Some(hearing) = &self.hearing {
            let taken = hearing.take(max).into_iter();
            events.extend(taken.map(|(event, nsid)| (UeventEnv::clone(&event), nsid)));
        }
        if !self.hears && events.len() < max {
            let left = max - events.len();
            let (own, next) = UEVENT_RING
                .lock()
                .read_from(self.next_seqnum, left, self.scope);
            self.next_seqnum = next;
            events.extend(own.iter().map(|event| (UeventEnv::clone(event), None)));
        }
        events
    }

    /// Compare the cursor against the ring's floor and latch an overrun if
    /// events were evicted from under it.
    ///
    /// Must run BEFORE the cursor is advanced by a read: once it has been
    /// fast-forwarded the evidence is gone, which is exactly how this went
    /// unnoticed. Linux discards the lost messages too — the reader is
    /// expected to re-enumerate /sys rather than replay — so the cursor
    /// resyncs to the floor instead of trying to recover them.
    fn refresh_overrun(&mut self) {
        if let Some(hearing) = &self.hearing {
            self.overrun |= core::mem::take(&mut hearing.queue.lock().overrun);
        }
        if self.hears {
            return;
        }
        let floor = UEVENT_RING.lock().floor_of(self.scope);
        if self.next_seqnum < floor {
            self.overrun = true;
            self.next_seqnum = floor;
        }
    }

    /// Consume the pending overrun signal, if any.
    ///
    /// Mirrors Linux consuming `sk->sk_err`: the netlink socket reports
    /// -ENOBUFS on ONE receive and then resumes normal delivery. Returns
    /// true at most once per congestion episode.
    ///
    /// Refreshes first, so a caller that checks this BEFORE draining (the
    /// recv path does, since the error must precede the data) still sees an
    /// eviction that has not been observed by a read yet.
    pub fn take_overrun(&mut self) -> bool {
        self.refresh_overrun();
        core::mem::take(&mut self.overrun)
    }

    /// Whether an overrun is pending, without consuming it.
    pub fn overrun_pending(&self) -> bool {
        self.overrun
    }

    /// Peek without advancing.
    pub fn peek(&self, max: usize) -> Vec<UeventEnv> {
        let events = self.peek_heard(max).into_iter();
        events.map(|(event, _)| event).collect()
    }

    /// [`Self::peek`], with the id of the namespace that each event was heard
    /// from.
    pub fn peek_heard(&self, max: usize) -> Vec<(UeventEnv, Option<i32>)> {
        let mut events: Vec<Heard> = Vec::new();
        if let Some(hearing) = &self.hearing {
            let queue = hearing.queue.lock();
            events.extend(queue.entries.iter().take(max).cloned());
        }
        if !self.hears && events.len() < max {
            let ring = UEVENT_RING.lock();
            let from = self.next_seqnum.max(ring.floor_of(self.scope));
            let (own, _) = ring.read_from(from, max - events.len(), self.scope);
            drop(ring);
            events.extend(own.into_iter().map(|event| (event, None)));
        }
        let events = events.iter();
        events
            .map(|(event, nsid)| (UeventEnv::clone(event), *nsid))
            .collect()
    }

    /// True if there are events waiting, or an overrun is waiting to be
    /// reported — a pending ENOBUFS has to make the socket readable, or
    /// the reader never calls recv and never learns it lost data.
    pub fn has_pending(&self) -> bool {
        if self.overrun {
            return true;
        }
        // An eviction that no read has observed yet still owes this reader
        // an ENOBUFS, so it must count as readable — otherwise poll says
        // "nothing here", the reader never calls recv, and it never learns
        // it lost data. `&self` here, so compare without latching; the
        // latch happens in `take_overrun` on the recv that follows.
        let lost = if self.hears {
            let queue = self.hearing.as_ref().map(|hearing| hearing.queue.lock());
            queue.is_some_and(|queue| queue.overrun)
        } else {
            self.next_seqnum < UEVENT_RING.lock().floor_of(self.scope)
        };
        lost || !self.peek(1).is_empty()
    }
}

/// Returns the current global uevent ring sequence number.
pub fn current_seqnum() -> u64 {
    UEVENT_RING.lock().next_seqnum
}

// ── /sys/kernel/uevent_seqnum virtual file ────────────────────────────

/// Generate the content of `/sys/kernel/uevent_seqnum`.
/// Linux: `lib/kobject_uevent.c:uevent_seqnum_show` (line ~91).
pub fn gen_uevent_seqnum() -> String {
    alloc::format!("{}\n", next_seqnum().saturating_sub(1))
}

/// Coldplug: broadcast an `add@<devpath>` uevent for every device kobject in
/// `/sys`. This is the `udevadm trigger --action=add` entry point — a freshly
/// started udevd/udevadm receives one ADD per modelled device (block, net,
/// input, tty/console, the class devices) so it can create the matching /dev
/// nodes. Thin re-export of [`crate::sysfs::coldplug`]; returns the number of
/// ADD uevents emitted. Linux ref: `udev_enumerate_scan_devices` +
/// `kobject_uevent(KOBJ_ADD)`.
pub fn coldplug() -> usize {
    // The sysfs device tree only exists under `linux-compat`; without it
    // there are no kobjects to enumerate, so no ADD uevents are emitted.
    {
        crate::sysfs::coldplug()
    }
}

/// Reset the ring for testing.  NOT for production use.
#[doc(hidden)]
pub fn __reset_for_test() {
    let mut ring = UEVENT_RING.lock();
    ring.entries.clear();
    ring.lanes.clear();
    ring.hearers.clear();
    ring.next_seqnum = 1;
    // The floor must rewind with the seqnum counter. Leaving it raised by a
    // previous test's eviction puts it ABOVE the restarted seqnums, so every
    // later reader looks permanently overrun and is fast-forwarded past
    // events that are really there — the whole suite drains nothing.
    ring.floor = 1;
    BOOT_UDEVD_REPLAY_START.store(0, Ordering::Release);
}

#[cfg(feature = "kernel-test")]
mod tests {
    use super::*;
    use narf_kernel_test::{kernel_test_in, TestResult};
    use narf_lib::id::DomainId;

    /// A driver emits the event and another domain's socket frees it, so the
    /// event is nobody's own memory.
    fn smoke_uevent_of_a_driver_is_shared() -> TestResult {
        #[derive(Debug)]
        struct Ear;
        impl UeventEar for Ear {
            fn heard_from(&self, net_ns: Option<u64>) -> Vec<Option<i32>> {
                net_ns.is_none().then_some(None).into_iter().collect()
            }
        }
        let mut reader = UeventReader::new();
        reader.listen_all(Some(shared_arc(Ear)));
        {
            let _driver =
                narf_scheduler::domain_scope::BuiltinDomainScope::enter(DomainId::DRIVER_2);
            emit(
                UeventAction::Change,
                String::from("/devices/virtual/shared-smoke"),
                String::from("shared-smoke"),
            );
        }
        let Some(hearing) = &reader.hearing else {
            return TestResult::Fail("the reader hears nothing");
        };
        let queue = hearing.queue.lock();
        let heard = |event: &UeventEnv| event.subsystem.as_str() == "shared-smoke";
        let shared = queue
            .entries
            .iter()
            .find(|(event, _)| heard(event))
            .map(|(event, _)| narf_memory::is_shared(&**event));
        match shared {
            Some(true) => TestResult::Pass,
            Some(false) => TestResult::Fail("an event is its emitter's own memory"),
            None => TestResult::Fail("the event was not heard"),
        }
    }
    kernel_test_in!("filesystem/uevent", smoke_uevent_of_a_driver_is_shared);
}
