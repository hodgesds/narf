// SPDX-License-Identifier: GPL-2.0-only
// SPDX-FileCopyrightText: NARF contributors
// SPDX-FileCopyrightText: 1997-2000, 2008 Pavel Machek <pavel@ucw.cz>
// SPDX-FileCopyrightText: 2000-2002 Steven Whitehouse, James Bottomley, Jens Axboe and others
//
// Linux sources for this file:
//   Derived work from Linux: https://github.com/torvalds/linux/blob/v6.8/drivers/block/nbd.c
// Modified 2026-12-24: rewritten in Rust for NARF; a connection has a task
// that sends and one that receives, requests wait in the connection's own
// queue, and all state of a device's set-up is behind one lock.
// Linux kernel credits: see LICENSES.md.

//! One set-up of a device (`struct nbd_config`): its connections, the requests
//! under way on them, and what becomes of those when a connection is lost.
//!
//! A request takes a tag, which goes to the server and comes back with the
//! reply, and is queued on the connection that the tag belongs to. If that one
//! is dead it goes to another; if none is left it waits for one as long as
//! `dead_conn_timeout` says and fails then. A request that was sent on a
//! connection which died since is sent again on another when its time is up.
//!
//! Nothing here waits and nothing is called under the lock: what a change
//! entails is collected in [`After`] and done once the lock is released.

use alloc::collections::VecDeque;
use alloc::format;
use alloc::string::String;
use alloc::sync::Arc;
use alloc::vec::Vec;
use core::cell::UnsafeCell;
use core::fmt::Write as _;
use core::sync::atomic::{AtomicBool, AtomicU64, Ordering};

use narf_filesystem::stream_socket::KeptSocket;
use narf_io::{sg::PageList, DmaBuffer};
use narf_lib::sync::IrqSafeSpinLock;
use narf_time::monotonic_ns;

use crate::proto::{self, Op, Reply};
use crate::wait::{until, Wakers};

/// Tags of one connection (`tag_set.queue_depth`).
pub const QUEUE_DEPTH: usize = 128;
/// `NBD_DEF_BLKSIZE_BITS`.
pub const DEFAULT_BLOCK_SIZE: u32 = 1024;
const SECOND: u64 = 1_000_000_000;
/// How long a request may take before anyone looks, unless set.
const DEFAULT_TIMEOUT: u64 = 30 * SECOND;

/// The request failed, or nobody can tell whether it did what it should.
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub struct Failed;

/// The data of a request. While the request is under way, only the task that
/// sends or receives it touches the bytes, one at a time: the connection's
/// tasks take it in turns through [`Phase`].
pub enum Payload {
    None,
    /// A write of zeros.
    Zeros,
    Buffer(Arc<DmaBuffer>),
    /// Pages, and where in them the data starts.
    Pages(Arc<PageList>, usize),
    /// A copy of the caller's bytes.
    Bytes(Bytes),
}

impl core::fmt::Debug for Payload {
    fn fmt(&self, f: &mut core::fmt::Formatter<'_>) -> core::fmt::Result {
        f.write_str(match self {
            Self::None => "None",
            Self::Zeros => "Zeros",
            Self::Buffer(_) => "Buffer",
            Self::Pages(..) => "Pages",
            Self::Bytes(_) => "Bytes",
        })
    }
}

/// Bytes that a connection's task fills or reads through a shared request.
pub struct Bytes(alloc::boxed::Box<[UnsafeCell<u8>]>);

impl core::fmt::Debug for Bytes {
    fn fmt(&self, f: &mut core::fmt::Formatter<'_>) -> core::fmt::Result {
        write!(f, "Bytes({})", self.0.len())
    }
}

// SAFETY: the bytes are touched by one task at a time, see [`Payload`].
unsafe impl Sync for Bytes {}

impl Bytes {
    pub fn new(data: Vec<u8>) -> Self {
        Self(data.into_iter().map(UnsafeCell::new).collect())
    }

    /// Copy out what a finished read brought.
    pub fn copy_to(&self, out: &mut [u8]) {
        let n = out.len().min(self.0.len());
        // SAFETY: `n` is within both, and the request is finished, so nothing
        // writes to the bytes.
        unsafe {
            core::ptr::copy_nonoverlapping(self.0.as_ptr().cast::<u8>(), out.as_mut_ptr(), n);
        }
    }
}

static ZEROS: [u8; 4096] = [0; 4096];

impl Payload {
    /// The bytes that lie together at `at` of the data: where, and how many
    /// (0 when there are none).
    fn piece(&self, at: usize) -> (*mut u8, usize) {
        const PAGE: usize = narf_memory::PAGE_SIZE as usize;
        let none = (core::ptr::dangling_mut(), 0);
        match self {
            Self::None => none,
            Self::Zeros => (ZEROS.as_ptr().cast_mut(), ZEROS.len()),
            Self::Buffer(buf) if at < buf.len() => {
                // SAFETY: `at` is inside the buffer.
                (unsafe { buf.cpu_mut_ptr::<u8>().add(at) }, buf.len() - at)
            }
            Self::Pages(list, offset) => match list.cpu_ptr((offset + at) / PAGE) {
                Some(page) => {
                    let within = (offset + at) % PAGE;
                    // SAFETY: `within` is inside the page.
                    (unsafe { page.add(within) }, PAGE - within)
                }
                None => none,
            },
            Self::Bytes(bytes) if at < bytes.0.len() => {
                (UnsafeCell::raw_get(&bytes.0[at]), bytes.0.len() - at)
            }
            Self::Buffer(_) | Self::Bytes(_) => none,
        }
    }
}

/// A request (`struct nbd_cmd`).
#[derive(Debug)]
pub struct Cmd {
    pub op: Op,
    /// Where on the disk, in bytes.
    pub from: u64,
    pub len: u32,
    pub payload: Payload,
    result: IrqSafeSpinLock<Option<Result<(), Failed>>>,
    finished: Wakers,
}

impl Cmd {
    pub fn new(op: Op, from: u64, len: u32, payload: Payload) -> Arc<Self> {
        Arc::new(Self {
            op,
            from,
            len,
            payload,
            result: IrqSafeSpinLock::new(None),
            finished: Wakers::new(),
        })
    }

    fn finish(&self, result: Result<(), Failed>) {
        *self.result.lock() = Some(result);
        self.finished.wake_all();
    }

    /// Wait until it is finished.
    pub async fn wait(&self) -> Result<(), Failed> {
        until(&self.finished, || *self.result.lock()).await
    }

    /// The bytes at `at` of the data, for the task that sends them.
    pub fn outgoing(&self, at: usize) -> &[u8] {
        let (ptr, len) = self.payload.piece(at);
        // SAFETY: `piece` gives memory that the payload keeps, and nothing
        // writes to it: only a read's data is written, by the receiver.
        unsafe { core::slice::from_raw_parts(ptr, len) }
    }

    /// Show `f` the bytes at `at` of a read's data, for the task that receives
    /// them.
    pub fn incoming(&self, at: usize, f: &mut dyn FnMut(&mut [u8]) -> usize) {
        if self.op != Op::Read {
            return;
        }
        let (ptr, len) = self.payload.piece(at);
        // SAFETY: `piece` gives memory that the payload keeps. The request is
        // in `Phase::Receiving`, so no other task of ours touches it, and its
        // submitter left it to the device until the request is finished.
        f(unsafe { core::slice::from_raw_parts_mut(ptr, len) });
    }
}

/// Where a request that has a tag stands.
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
enum Phase {
    /// In a connection's queue.
    Queued,
    /// There is no connection; it waits for one.
    Parked,
    /// The connection's sender is at it.
    Sending,
    /// The server has it (`NBD_CMD_INFLIGHT`).
    Sent,
    /// The connection's receiver is at its data.
    Receiving,
}

#[derive(Debug)]
struct Slot {
    cmd: Arc<Cmd>,
    phase: Phase,
    /// The connection it was sent on, and which socket that had.
    conn: usize,
    cookie: u32,
    /// When someone should look at it.
    deadline: u64,
    retries: u32,
    /// [`State::clears`] when a task of a connection took it.
    clears: u32,
}

/// One socket of a connection, for the two tasks that serve it. A connection
/// that gets another socket gets another of these.
#[derive(Debug)]
pub struct Link {
    dead: AtomicBool,
    /// The sender and the receiver.
    pub tx: Wakers,
    pub rx: Wakers,
    /// Who they are in the socket's wait queue.
    pub id: u64,
}

impl Link {
    fn new() -> Arc<Self> {
        /// Out of the way of the ids of tasks.
        static NEXT: AtomicU64 = AtomicU64::new(0x4e42 << 48);
        Arc::new(Self {
            dead: AtomicBool::new(false),
            tx: Wakers::new(),
            rx: Wakers::new(),
            id: NEXT.fetch_add(2, Ordering::Relaxed),
        })
    }

    /// The socket is shut down, or about to be.
    pub fn is_dead(&self) -> bool {
        self.dead.load(Ordering::Acquire)
    }
}

/// The message that ends the session. Dropping it, sent or not, lets those go
/// on who wait for it.
#[derive(Debug)]
pub struct Goodbye(Arc<Said>);

#[derive(Debug)]
pub struct Said {
    done: AtomicBool,
    wake: Wakers,
}

impl Said {
    pub async fn wait(&self) {
        until(&self.wake, || {
            self.done.load(Ordering::Acquire).then_some(())
        })
        .await;
    }
}

impl Drop for Goodbye {
    fn drop(&mut self) {
        self.0.done.store(true, Ordering::Release);
        self.0.wake.wake_all();
    }
}

#[derive(Debug)]
enum Outgoing {
    Cmd(usize),
    Goodbye(Goodbye),
}

/// `struct nbd_sock`.
struct Conn {
    file: Arc<KeptSocket>,
    link: Arc<Link>,
    dead: bool,
    /// Counts the sockets it has had.
    cookie: u32,
    fallback: Option<usize>,
    queue: VecDeque<Outgoing>,
}

/// What is set and what is going on. The fields that the control interfaces
/// set are theirs to set, under the device's `config_lock`.
#[derive(Default)]
pub struct State {
    /// The server's (`NBD_FLAG_*`).
    pub flags: u32,
    pub block_size: u32,
    pub bytes: u64,
    /// `tag_set.timeout`; 0 is none.
    pub timeout: u64,
    pub dead_conn_timeout: u64,
    /// Set up over netlink (`NBD_RT_BOUND`).
    pub bound: bool,
    /// The set-up itself holds a reference to itself, so that it stays when
    /// all have closed the device (`NBD_RT_HAS_CONFIG_REF`).
    pub self_ref: bool,
    pub disconnect_requested: bool,
    pub disconnected: bool,
    pub disconnect_on_close: bool,
    /// The last one closed the device and it is to be disconnected.
    pub last_close: bool,
    /// The task that sets it up by ioctl.
    pub setup_task: Option<u64>,
    /// Who started it (`nbd->pid`); 0 until then.
    pub pid: u32,
    pub backend: Option<String>,
    conns: Vec<Conn>,
    live: usize,
    /// Receivers that have not returned (`recv_threads`).
    receivers: usize,
    /// By connection, then tag.
    slots: Vec<Option<Slot>>,
    /// How often each tag was sent (`cmd_cookie`), to tell a late reply.
    serials: Vec<u32>,
    /// How often the requests under way were given up.
    clears: u32,
    /// What the timekeeper sleeps until, and that it should look again.
    clock_at: u64,
    clock_kick: bool,
    over: bool,
}

impl core::fmt::Debug for State {
    fn fmt(&self, f: &mut core::fmt::Formatter<'_>) -> core::fmt::Result {
        f.debug_struct("State")
            .field("connections", &self.conns.len())
            .field("live", &self.live)
            .field("receivers", &self.receivers)
            .field("disconnected", &self.disconnected)
            .finish_non_exhaustive()
    }
}

/// What is left to do after a change, without the lock.
#[derive(Default)]
pub struct After {
    shut: Vec<Arc<KeptSocket>>,
    links: Vec<Arc<Link>>,
    done: Vec<(Arc<Cmd>, Result<(), Failed>)>,
    said: Vec<Goodbye>,
    say: Vec<String>,
    /// Listeners are to hear that a connection died.
    link_dead: usize,
    clock: bool,
    idle: bool,
}

impl core::fmt::Debug for After {
    fn fmt(&self, f: &mut core::fmt::Formatter<'_>) -> core::fmt::Result {
        f.debug_struct("After")
            .field("done", &self.done.len())
            .finish_non_exhaustive()
    }
}

impl After {
    /// A message about the device, unless there were many lately.
    pub fn say(&mut self, line: String) {
        self.say.push(line);
    }

    fn run(self, config: &Config) {
        for socket in &self.shut {
            socket.shutdown();
        }
        for link in &self.links {
            link.tx.wake_all();
            link.rx.wake_all();
        }
        let freed = !self.done.is_empty();
        for (cmd, result) in self.done {
            cmd.finish(result);
        }
        if freed {
            config.tags.wake_all();
        }
        if self.clock {
            config.clock.wake_all();
        }
        if self.idle {
            config.idle.wake_all();
        }
        for line in self.say {
            config.say(&line);
        }
        for _ in 0..self.link_dead {
            crate::genl::link_dead(config.index);
        }
    }
}

/// `___ratelimit` with its defaults: at most ten lines in five seconds.
#[derive(Debug)]
struct Quiet(IrqSafeSpinLock<(u64, u32)>);

impl Quiet {
    fn allows(&self) -> bool {
        let now = monotonic_ns();
        let mut held = self.0.lock();
        if now >= held.0 {
            *held = (now + 5 * SECOND, 0);
        }
        held.1 += 1;
        held.1 <= 10
    }
}

#[derive(Debug)]
pub struct Config {
    pub index: u32,
    pub name: &'static str,
    state: IrqSafeSpinLock<State>,
    /// The timekeeper.
    clock: Wakers,
    /// Requests that wait for a tag.
    tags: Wakers,
    /// Whoever waits for the receivers to return.
    idle: Wakers,
    quiet: Quiet,
}

/// The next thing for a sender to do.
#[derive(Debug)]
pub enum Next {
    Send(Sending),
    Goodbye(Goodbye),
    /// The socket is dead.
    Stop,
}

#[derive(Debug)]
pub struct Sending {
    slot: usize,
    pub cmd: Arc<Cmd>,
    pub header: [u8; proto::REQUEST_LEN],
}

/// What a reply is about.
#[derive(Debug)]
pub enum Answer {
    /// That is dealt with.
    Done,
    /// The sender has not noticed yet that the request is sent.
    Early,
    /// The data of this one follows.
    Data(usize, Arc<Cmd>),
    /// Nothing that was asked: the server or the connection is not in order.
    Bad,
}

/// What the timekeeper found.
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub enum Tick {
    /// Nothing before `at`.
    Until {
        at: u64,
        /// The device was closed since the last tick, by the last who had it
        /// open, and is to be disconnected for that.
        closed: bool,
    },
    /// The set-up is gone.
    Over,
}

/// The number on the wire of the tag at `slot` (`blk_mq_unique_tag`).
fn wire_tag(slot: usize) -> u32 {
    (((slot / QUEUE_DEPTH) << 16) | (slot % QUEUE_DEPTH)) as u32
}

fn slot_of(tag: u32) -> Option<usize> {
    let (queue, tag) = ((tag >> 16) as usize, (tag & 0xffff) as usize);
    (tag < QUEUE_DEPTH).then_some(queue * QUEUE_DEPTH + tag)
}

impl Config {
    pub fn new(index: u32, name: &'static str) -> Arc<Self> {
        Arc::new(Self {
            index,
            name,
            state: IrqSafeSpinLock::new(State {
                block_size: DEFAULT_BLOCK_SIZE,
                clock_at: u64::MAX,
                ..State::default()
            }),
            clock: Wakers::new(),
            tags: Wakers::new(),
            idle: Wakers::new(),
            quiet: Quiet(IrqSafeSpinLock::new((0, 0))),
        })
    }

    /// Look at the state or change it, and do then what follows from that.
    pub fn with<R>(&self, f: impl FnOnce(&mut State, &mut After) -> R) -> R {
        let mut after = After::default();
        let out = f(&mut self.state.lock(), &mut after);
        after.run(self);
        out
    }

    pub fn read<R>(&self, f: impl FnOnce(&State) -> R) -> R {
        f(&self.state.lock())
    }

    /// `dev_err_ratelimited`.
    pub fn say(&self, line: &str) {
        if self.quiet.allows() {
            let _ = writeln!(narf_console::Writer, "{}: {line}", self.name);
        }
    }

    /// Take a tag for `cmd` as soon as there is one, and send it on its way.
    pub async fn issue(&self, cmd: &Arc<Cmd>) {
        until(&self.tags, || self.try_issue(cmd)).await;
    }

    fn try_issue(&self, cmd: &Arc<Cmd>) -> Option<()> {
        let cpu = narf_lib::percpu::current_cpu();
        self.with(|st, after| {
            let queues = st.slots.len() / QUEUE_DEPTH;
            if queues == 0 {
                after.done.push((cmd.clone(), Err(Failed)));
                return Some(());
            }
            // The queue of this CPU, or else any.
            let first = cpu % queues * QUEUE_DEPTH;
            let slot = (first..st.slots.len())
                .chain(0..first)
                .find(|&i| st.slots[i].is_none())?;
            st.slots[slot] = Some(Slot {
                cmd: cmd.clone(),
                phase: Phase::Queued,
                conn: 0,
                cookie: 0,
                deadline: u64::MAX,
                retries: 0,
                clears: st.clears,
            });
            st.dispatch(after, slot);
            Some(())
        })
    }

    pub fn in_flight(&self) -> usize {
        self.read(|st| st.slots.iter().flatten().count())
    }

    // ── the tasks of a connection ───────────────────────────────────────

    /// What the sender of `link`, connection `conn`, does next, or `None` to
    /// wait.
    pub fn next_to_send(&self, conn: usize, link: &Arc<Link>) -> Option<Next> {
        self.with(|st, after| loop {
            let Some(c) = st.conns.get_mut(conn).filter(|c| c.serves(link)) else {
                return Some(Next::Stop);
            };
            let cookie = c.cookie;
            let slot = match c.queue.pop_front()? {
                Outgoing::Goodbye(goodbye) => return Some(Next::Goodbye(goodbye)),
                Outgoing::Cmd(slot) => slot,
            };
            let deadline = monotonic_ns().saturating_add(st.request_timeout());
            let (clears, flags) = (st.clears, st.flags);
            let Some(s) = st.slots.get_mut(slot).and_then(Option::as_mut) else {
                continue;
            };
            if s.cmd.op.modifies() && flags & proto::FLAG_READ_ONLY != 0 {
                after.say(String::from("Write on read-only"));
                st.finish(after, slot, Err(Failed));
                continue;
            }
            st.serials[slot] = st.serials[slot].wrapping_add(1);
            let handle = u64::from(st.serials[slot]) << 32 | u64::from(wire_tag(slot));
            s.phase = Phase::Sending;
            s.conn = conn;
            s.cookie = cookie;
            s.deadline = deadline;
            s.retries = 0;
            s.clears = clears;
            let cmd = s.cmd.clone();
            // The place of a flush means nothing.
            let (from, len) = match cmd.op {
                Op::Flush => (0, 0),
                _ => (cmd.from, cmd.len),
            };
            let header = proto::request(cmd.op, handle, from, len);
            st.wake_clock(after, deadline);
            return Some(Next::Send(Sending { slot, cmd, header }));
        })
    }

    /// The sender of `link` is through with a request, which the socket took
    /// or did not.
    pub fn sent(&self, conn: usize, link: &Arc<Link>, sending: &Sending, ok: bool) {
        self.with(|st, after| {
            let clears = st.clears;
            let Some(s) = st
                .slots
                .get_mut(sending.slot)
                .and_then(Option::as_mut)
                .filter(|s| s.phase == Phase::Sending)
            else {
                return;
            };
            if ok {
                s.phase = Phase::Sent;
                if s.clears != clears {
                    // They were given up meanwhile.
                    st.finish(after, sending.slot, Err(Failed));
                }
                // The reply may be here already.
                after.links.push(link.clone());
                return;
            }
            // That may be because the link went down, so it can be tried on
            // another.
            if st.conns.get(conn).is_some_and(|c| c.serves(link)) {
                after.say(String::from("Request send failed, requeueing"));
                st.mark_dead(after, conn, true);
            }
            st.dispatch(after, sending.slot);
        });
    }

    /// `nbd_handle_reply`: the receiver of `link` has the reply `reply`.
    pub fn answer(&self, conn: usize, link: &Arc<Link>, reply: Reply) -> Answer {
        let tag = reply.cookie as u32;
        self.with(|st, after| {
            let current = st
                .conns
                .get(conn)
                .filter(|c| c.serves(link))
                .map(|c| c.cookie);
            let clears = st.clears;
            let Some((slot, s)) =
                slot_of(tag).and_then(|slot| Some((slot, st.slots.get_mut(slot)?.as_mut()?)))
            else {
                after.say(format!("Unexpected reply ({tag})"));
                return Answer::Bad;
            };
            if !matches!(s.phase, Phase::Sending | Phase::Sent) {
                after.say(format!("Suspicious reply {tag} ({:?})", s.phase));
                return Answer::Bad;
            }
            if s.conn != conn || Some(s.cookie) != current {
                after.say(format!(
                    "Unexpected reply {tag} from different sock {conn} (expected {})",
                    s.conn
                ));
                return Answer::Bad;
            }
            if st.serials[slot] != (reply.cookie >> 32) as u32 {
                after.say(format!("Double reply on req {tag}"));
                return Answer::Bad;
            }
            if s.phase == Phase::Sending {
                return Answer::Early;
            }
            if reply.error != 0 {
                after.say(format!("Other side returned error ({})", reply.error));
                st.finish(after, slot, Err(Failed));
                return Answer::Done;
            }
            if s.cmd.op == Op::Read {
                s.phase = Phase::Receiving;
                s.clears = clears;
                return Answer::Data(slot, s.cmd.clone());
            }
            st.finish(after, slot, Ok(()));
            Answer::Done
        })
    }

    /// The receiver has the data of the read at `slot`, or will not get it.
    pub fn received(&self, slot: usize, ok: bool) {
        self.with(|st, after| {
            let (clears, disconnected) = (st.clears, st.disconnected());
            let Some(s) = st
                .slots
                .get_mut(slot)
                .and_then(Option::as_mut)
                .filter(|s| s.phase == Phase::Receiving)
            else {
                return;
            };
            if ok {
                st.finish(after, slot, Ok(()));
                return;
            }
            // Its time will come and it will be sent again, unless there is
            // nobody to send it to.
            s.phase = Phase::Sent;
            let given_up = s.clears != clears;
            after.say(String::from("Receive data failed"));
            if disconnected || given_up {
                st.finish(after, slot, Err(Failed));
            }
        });
    }

    /// The receiver of `link` returns.
    pub fn receiver_returns(&self, conn: usize, link: &Arc<Link>) {
        self.with(|st, after| {
            if st.conns.get(conn).is_some_and(|c| c.serves(link)) {
                st.mark_dead(after, conn, true);
            }
            st.receivers -= 1;
            after.idle = st.receivers == 0;
        });
    }

    /// Wait until no receiver is left.
    pub async fn receivers_gone(&self) {
        until(&self.idle, || {
            self.read(|st| st.receivers == 0).then_some(())
        })
        .await;
    }

    // ── the timekeeper ──────────────────────────────────────────────────

    /// Deal with what is due.
    pub fn tick(&self) -> Tick {
        let now = monotonic_ns();
        self.with(|st, after| {
            if st.over {
                return Tick::Over;
            }
            for slot in 0..st.slots.len() {
                let due = st.slots[slot].as_ref().is_some_and(|s| s.deadline <= now);
                if due {
                    st.timed_out(after, slot, now);
                }
            }
            st.clock_kick = false;
            st.clock_at = st
                .slots
                .iter()
                .flatten()
                .map(|s| s.deadline)
                .min()
                .unwrap_or(u64::MAX);
            Tick::Until {
                at: st.clock_at,
                closed: core::mem::take(&mut st.last_close),
            }
        })
    }

    /// Wait until `at`, or until there is something before that.
    pub async fn sleep_until(&self, at: u64) {
        crate::wait::until_at(&self.clock, at, || {
            self.read(|st| st.clock_kick || st.over || st.last_close)
                .then_some(())
        })
        .await;
    }
}

impl Conn {
    /// `link` is its socket, and alive.
    fn serves(&self, link: &Arc<Link>) -> bool {
        !self.dead && Arc::ptr_eq(&self.link, link)
    }
}

/// A socket and what its two tasks need.
pub struct Session {
    pub conn: usize,
    pub file: Arc<KeptSocket>,
    pub link: Arc<Link>,
}

impl core::fmt::Debug for Session {
    fn fmt(&self, f: &mut core::fmt::Formatter<'_>) -> core::fmt::Result {
        f.debug_struct("Session")
            .field("conn", &self.conn)
            .finish_non_exhaustive()
    }
}

impl State {
    /// `nbd_disconnected`.
    pub fn disconnected(&self) -> bool {
        self.disconnected || self.disconnect_requested
    }

    pub fn connections(&self) -> usize {
        self.conns.len()
    }

    /// `queue->rq_timeout`.
    fn request_timeout(&self) -> u64 {
        match self.timeout {
            0 => DEFAULT_TIMEOUT,
            set => set,
        }
    }

    fn wake_clock(&mut self, after: &mut After, deadline: u64) {
        if deadline < self.clock_at {
            self.clock_kick = true;
            after.clock = true;
        }
    }

    fn finish(&mut self, after: &mut After, slot: usize, result: Result<(), Failed>) {
        if let Some(s) = self.slots[slot].take() {
            after.done.push((s.cmd, result));
        }
    }

    /// `nbd_add_socket`, once it is clear that this may be done.
    pub fn add_connection(&mut self, file: Arc<KeptSocket>) {
        self.conns.push(Conn {
            file,
            link: Link::new(),
            dead: false,
            cookie: 0,
            fallback: None,
            queue: VecDeque::new(),
        });
        self.live += 1;
    }

    /// `nbd_start_device`: there are requests from now on, over the sockets
    /// that are there. Their receivers are counted already.
    pub fn start(&mut self, pid: u32) -> Vec<Session> {
        self.pid = pid.max(1);
        let slots = self.conns.len() * QUEUE_DEPTH;
        self.slots.resize_with(slots, || None);
        self.serials.resize(slots, 0);
        self.receivers += self.conns.len();
        self.conns
            .iter()
            .enumerate()
            .map(|(conn, c)| Session {
                conn,
                file: c.file.clone(),
                link: c.link.clone(),
            })
            .collect()
    }

    /// `nbd_reconnect_socket`: give `file` to a dead connection. `None` when
    /// all of them live.
    pub fn reconnect(&mut self, after: &mut After, file: &Arc<KeptSocket>) -> Option<Session> {
        let conn = self.conns.iter().position(|c| c.dead)?;
        let c = &mut self.conns[conn];
        after
            .shut
            .push(core::mem::replace(&mut c.file, file.clone()));
        c.link = Link::new();
        c.dead = false;
        c.cookie = c.cookie.wrapping_add(1);
        c.fallback = None;
        let link = c.link.clone();
        self.live += 1;
        self.receivers += 1;
        self.disconnected = false;
        for slot in 0..self.slots.len() {
            let parked = self.slots[slot]
                .as_ref()
                .is_some_and(|s| s.phase == Phase::Parked);
            if parked {
                self.dispatch(after, slot);
            }
        }
        Some(Session {
            conn,
            file: file.clone(),
            link,
        })
    }

    /// `nbd_handle_cmd`: queue the request at `slot` on a connection that
    /// lives.
    fn dispatch(&mut self, after: &mut After, slot: usize) {
        let own = slot / QUEUE_DEPTH;
        if own >= self.conns.len() {
            after.say(String::from("Attempted send on invalid socket"));
            self.finish(after, slot, Err(Failed));
            return;
        }
        let conn = if self.conns[own].dead {
            self.find_fallback(after, own)
        } else {
            Some(own)
        };
        let wait = self.dead_conn_timeout;
        let Some(s) = self.slots[slot].as_mut() else {
            return;
        };
        s.deadline = u64::MAX;
        if let Some(conn) = conn {
            s.phase = Phase::Queued;
            let c = &mut self.conns[conn];
            c.queue.push_back(Outgoing::Cmd(slot));
            after.links.push(c.link.clone());
        } else if wait != 0 && !self.disconnected {
            // `wait_for_reconnect`.
            let deadline = monotonic_ns().saturating_add(wait);
            s.phase = Phase::Parked;
            s.deadline = deadline;
            self.wake_clock(after, deadline);
        } else {
            self.finish(after, slot, Err(Failed));
            self.shut_down(after);
        }
    }

    fn find_fallback(&mut self, after: &mut After, conn: usize) -> Option<usize> {
        if self.disconnected {
            return None;
        }
        let lives = |i: &usize| self.conns.get(*i).is_some_and(|c| !c.dead);
        let found = self.conns[conn]
            .fallback
            .filter(lives)
            .or_else(|| (0..self.conns.len()).find(lives));
        self.conns[conn].fallback = found;
        if found.is_none() {
            after.say(String::from("Dead connection, failed to find a fallback"));
        }
        found
    }

    /// `nbd_mark_nsock_dead`.
    fn mark_dead(&mut self, after: &mut After, conn: usize, notify: bool) {
        let disconnected = self.disconnected();
        let c = &mut self.conns[conn];
        if c.dead {
            return;
        }
        c.dead = true;
        c.link.dead.store(true, Ordering::Release);
        after.shut.push(c.file.clone());
        after.links.push(c.link.clone());
        let queue = core::mem::take(&mut c.queue);
        if notify && !disconnected {
            after.link_dead += 1;
        }
        self.live -= 1;
        if self.live == 0 && core::mem::take(&mut self.disconnect_requested) {
            self.disconnected = true;
            after.say(String::from("Disconnected due to user request."));
        }
        // What it had not sent yet goes to another.
        for next in queue {
            match next {
                Outgoing::Cmd(slot) => self.dispatch(after, slot),
                Outgoing::Goodbye(goodbye) => after.said.push(goodbye),
            }
        }
    }

    /// `sock_shutdown`: no connection is to be used any more.
    pub fn shut_down(&mut self, after: &mut After) {
        if self.conns.is_empty() || self.disconnected {
            return;
        }
        self.disconnected = true;
        for conn in 0..self.conns.len() {
            self.mark_dead(after, conn, false);
        }
        // Those who wait for a connection wait no longer.
        for slot in 0..self.slots.len() {
            let parked = self.slots[slot]
                .as_ref()
                .is_some_and(|s| s.phase == Phase::Parked);
            if parked {
                self.finish(after, slot, Err(Failed));
            }
        }
        after.say(String::from("shutting down sockets"));
    }

    /// `nbd_clear_que`: give up what the server has. The tasks of a connection
    /// do that themselves with what they are at.
    pub fn clear_queue(&mut self, after: &mut After) {
        self.clears = self.clears.wrapping_add(1);
        for slot in 0..self.slots.len() {
            let sent = self.slots[slot]
                .as_ref()
                .is_some_and(|s| s.phase == Phase::Sent);
            if sent {
                self.finish(after, slot, Err(Failed));
            }
        }
    }

    /// The last one closed the device.
    pub fn closed(&mut self, after: &mut After) {
        if self.disconnect_on_close {
            self.last_close = true;
            after.clock = true;
        }
    }

    /// `nbd_clear_sock`.
    pub fn clear_sockets(&mut self, after: &mut After) {
        self.shut_down(after);
        self.clear_queue(after);
        self.setup_task = None;
    }

    /// The set-up is given up: whatever still comes fails.
    pub fn end(&mut self, after: &mut After) {
        self.clear_sockets(after);
        self.over = true;
        after.clock = true;
        after.shut.extend(self.conns.drain(..).map(|c| c.file));
    }

    /// `send_disconnects`: tell the server on every connection that this is
    /// all. Gives what to wait for.
    pub fn say_goodbye(&mut self, after: &mut After) -> Vec<Arc<Said>> {
        let mut all = Vec::new();
        for c in self.conns.iter_mut().filter(|c| !c.dead) {
            let said = Arc::new(Said {
                done: AtomicBool::new(false),
                wake: Wakers::new(),
            });
            c.queue.push_back(Outgoing::Goodbye(Goodbye(said.clone())));
            after.links.push(c.link.clone());
            all.push(said);
        }
        all
    }

    /// `nbd_xmit_timeout`: the time of the request at `slot` is up.
    fn timed_out(&mut self, after: &mut After, slot: usize, now: u64) {
        let (wait, nr, live) = (self.request_timeout(), self.conns.len(), self.live);
        let timeout = self.timeout;
        let Some(s) = self.slots[slot].as_mut() else {
            return;
        };
        let (conn, cookie) = (s.conn, s.cookie);
        let same = self.conns.get(conn).is_some_and(|c| c.cookie == cookie);
        match s.phase {
            Phase::Queued => s.deadline = u64::MAX,
            Phase::Parked => {
                self.finish(after, slot, Err(Failed));
                self.shut_down(after);
            }
            Phase::Sending if timeout != 0 && same => {
                // `sk_sndtimeo`; the sender queues it anew.
                s.deadline = now.saturating_add(wait);
                after.say(String::from("Send timed out"));
                self.mark_dead(after, conn, true);
            }
            // Linux waits for the rest of the data for ever. Here it has the
            // time of another request.
            Phase::Receiving if timeout != 0 && same && s.retries != 0 => {
                s.deadline = now.saturating_add(wait);
                after.say(String::from("Receive timed out"));
                self.mark_dead(after, conn, true);
            }
            Phase::Sending | Phase::Receiving => {
                s.retries += 1;
                s.deadline = now.saturating_add(wait);
            }
            Phase::Sent if nr > 1 || timeout != 0 => {
                after.say(format!(
                    "Connection timed out, retrying ({live}/{nr} alive)"
                ));
                // There may be another socket already, which can not help it.
                if same {
                    self.mark_dead(after, conn, true);
                }
                self.dispatch(after, slot);
            }
            Phase::Sent if !same => self.dispatch(after, slot),
            Phase::Sent => {
                // No timeout was asked for, so this only says so.
                s.retries += 1;
                s.deadline = now.saturating_add(wait);
                after.say(format!(
                    "Possible stuck request {slot}: control ({}@{},{}B). Runtime {} seconds",
                    s.cmd.op.name(),
                    s.cmd.from,
                    s.cmd.len,
                    wait / SECOND * u64::from(s.retries)
                ));
            }
        }
    }
}
