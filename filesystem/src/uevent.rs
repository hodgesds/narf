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

use alloc::collections::VecDeque;
use alloc::string::String;
use alloc::vec::Vec;
use core::sync::atomic::{AtomicUsize, Ordering};

use narf_lib::sync::IrqSafeSpinLock;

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
        }
    }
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
    pub devpath: String,
    /// `SUBSYSTEM=<x>` — class name.
    pub subsystem: String,
    /// Sequence number (monotonic, assigned on emit).
    pub seqnum: u64,
    /// Extra `KEY=value` pairs appended after the mandatory trio.
    pub extras: Vec<(String, String)>,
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
    pub fn to_netlink_bytes(&self) -> Vec<u8> {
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
        let seq = alloc::format!("{}", self.seqnum);
        kv("SEQNUM", &seq, &mut buf);
        for (k, v) in &self.extras {
            kv(k, v, &mut buf);
        }
        buf
    }
}

// ── Global ring ───────────────────────────────────────────────────────

struct Ring {
    entries: VecDeque<UeventEnv>,
    next_seqnum: u64,
    /// Lowest seqnum still deliverable: one past the newest event the ring
    /// has ever evicted. A reader whose cursor sits below this missed
    /// exactly `floor - cursor` events, which is what lets the netlink
    /// socket raise ENOBUFS instead of resuming at the tail in silence.
    floor: u64,
}

impl Ring {
    const fn new() -> Self {
        Self {
            entries: VecDeque::new(),
            next_seqnum: 1,
            floor: 1,
        }
    }

    fn push(&mut self, mut env: UeventEnv) {
        env.seqnum = self.next_seqnum;
        self.next_seqnum += 1;
        if self.entries.len() >= UEVENT_RING_N {
            // The evicted event can never be delivered again; raise the
            // floor past it so every reader still below it learns it lost
            // data. `pop_front` is the only way an entry leaves the ring,
            // so this is the complete record of what was dropped.
            if let Some(dropped) = self.entries.pop_front() {
                self.floor = dropped.seqnum + 1;
            }
        }
        self.entries.push_back(env);
    }

    /// Read up to `max` entries whose seqnum >= `from_seqnum` and that `scope`
    /// has. Returns them as a Vec and the next seqnum to read from.
    fn read_from(&self, from_seqnum: u64, max: usize, scope: UeventScope) -> (Vec<UeventEnv>, u64) {
        let mut out = Vec::new();
        let mut last_seqnum = from_seqnum;
        for ev in &self.entries {
            if ev.seqnum >= from_seqnum {
                if scope.has(ev) {
                    if out.len() >= max {
                        break;
                    }
                    out.push(ev.clone());
                }
                last_seqnum = ev.seqnum + 1;
            }
        }
        (out, last_seqnum)
    }

    fn len(&self) -> usize {
        self.entries.len()
    }

    fn next_seqnum(&self) -> u64 {
        self.next_seqnum
    }
}

static UEVENT_RING: IrqSafeSpinLock<Ring> = IrqSafeSpinLock::new(Ring::new());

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
    let env = UeventEnv {
        action,
        devpath,
        subsystem,
        seqnum: 0, // filled in by Ring::push
        extras,
    };
    UEVENT_RING.lock().push(env);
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
                e.subsystem.clone(),
                e.devpath.clone(),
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
        // No overrun flag set here even though `start` may already be below
        // the ring's floor — that is the whole failure this fixes, and the
        // first `drain` detects it against the live floor rather than a
        // snapshot taken at construction time.
        UeventReader {
            next_seqnum: start,
            scope: UeventScope::Initial,
            overrun: false,
        }
    }
}

// ── UeventReader ──────────────────────────────────────────────────────

/// The events that a reader gets, by the network namespace of its socket
/// (`kobject_uevent_net_broadcast`). Sysfs has the network devices of the initial
/// one, so the events of those are its own.
#[derive(Debug, Clone, Copy, Default, PartialEq, Eq)]
pub enum UeventScope {
    /// The initial network namespace.
    #[default]
    Initial,
    /// Another one that the initial user namespace owns: every event but those
    /// of a class that has a network namespace.
    Untagged,
    /// One of another user namespace ("restrict uevents to initial user
    /// namespace").
    Nothing,
}

impl UeventScope {
    fn has(self, event: &UeventEnv) -> bool {
        match self {
            Self::Initial => true,
            Self::Untagged => !matches!(event.subsystem.as_str(), "net" | "ieee80211"),
            Self::Nothing => false,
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
#[derive(Debug, Clone)]
pub struct UeventReader {
    next_seqnum: u64,
    scope: UeventScope,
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
            next_seqnum: next_seqnum(),
            scope: UeventScope::Initial,
            overrun: false,
        }
    }

    /// Position the reader at the oldest event still in the ring.
    pub fn from_start() -> Self {
        let ring = UEVENT_RING.lock();
        let oldest = ring
            .entries
            .front()
            .map(|e| e.seqnum)
            .unwrap_or(ring.next_seqnum);
        Self {
            next_seqnum: oldest,
            scope: UeventScope::Initial,
            overrun: false,
        }
    }

    /// The reader gets the events of `scope` from here on.
    pub fn set_scope(&mut self, scope: UeventScope) {
        self.scope = scope;
    }

    /// Drain up to `max` pending events.  Returns a vec of
    /// `(UeventEnv, rendered_text)` pairs in FIFO order.  Advances
    /// the cursor so a subsequent call yields only newer events.
    pub fn drain(&mut self, max: usize) -> Vec<UeventEnv> {
        self.refresh_overrun();
        let ring = UEVENT_RING.lock();
        let (evs, next) = ring.read_from(self.next_seqnum, max, self.scope);
        drop(ring);
        self.next_seqnum = next;
        evs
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
        let floor = UEVENT_RING.lock().floor;
        if self.next_seqnum < floor {
            self.overrun = self.scope != UeventScope::Nothing;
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
        let ring = UEVENT_RING.lock();
        let (evs, _) = ring.read_from(self.next_seqnum.max(ring.floor), max, self.scope);
        evs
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
        let floor = UEVENT_RING.lock().floor;
        self.scope != UeventScope::Nothing && (self.next_seqnum < floor || !self.peek(1).is_empty())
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
    ring.next_seqnum = 1;
    // The floor must rewind with the seqnum counter. Leaving it raised by a
    // previous test's eviction puts it ABOVE the restarted seqnums, so every
    // later reader looks permanently overrun and is fast-forwarded past
    // events that are really there — the whole suite drains nothing.
    ring.floor = 1;
    BOOT_UDEVD_REPLAY_START.store(0, Ordering::Release);
}
