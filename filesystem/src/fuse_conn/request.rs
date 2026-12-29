// SPDX-License-Identifier: GPL-2.0-or-later
// SPDX-FileCopyrightText: NARF contributors
// Linux kernel credits: see LICENSES.md.

//! What becomes of a request besides the plain way from its caller to the
//! server and back: requests that go on in the background, those that wait for
//! the FUSE_INIT, those that a server asks for again, and those that it does not
//! answer in time (`fs/fuse/dev.c`, `fs/fuse/dev_uring.c`'s callers aside).

use alloc::boxed::Box;
use alloc::vec::Vec;
use core::future::Future;
use core::pin::Pin;
use core::sync::atomic::Ordering;
use core::task::{Context, Poll};
use narf_lib::tcb_arena::TcbVec;
use narf_lib::tcb_arena::{TcbArc, TcbWeak};

use narf_lib::readiness::WaitQueue;
use narf_lib::sync::{lock_with_spare, snapshot_pre_reserved, IrqSafeSpinLock};
use narf_scheduler::workqueue::{self, DelayedWork, WorkFn, WorkRef};

use super::{
    answer_sizes, errno_to_fs_error, request_context, FuseConnection, FuseReply,
    FuseRequestContext, ENOTCONN, FUSE_INT_REQ_BIT,
};
use crate::fuse::*;
use crate::{FsError, POLL_IN};

/// What follows the end of a background request (`fuse_args::end`): it gets the
/// answer, or the server's error (`-errno`). It runs where the server's answer
/// or the end of the connection came in, and does not wait for anything.
pub(super) type BackgroundEnd = Box<dyn FnOnce(Result<Vec<u8>, i32>) + Send>;

/// Answer slots of the parallel requests in flight, in request order: `None`
/// until that request's answer (or error) has come in.
type ReplySlots = TcbArc<IrqSafeSpinLock<Vec<Option<Result<Vec<u8>, FsError>>>>>;

/// A request that nobody waits for in a [`super::ReplyFuture`].
pub(super) struct Background {
    /// [`answer_sizes`] of the request.
    pub(super) sizes: (usize, usize),
    pub(super) end: Option<BackgroundEnd>,
    /// `fuse_req::create_time`.
    created_ns: u64,
}

/// `fuse_req::in.h.unique` of a whole message.
pub(super) fn wire_unique(message: &[u8]) -> u64 {
    pod_from_bytes::<FuseInHeader>(message).map_or(0, |header| header.unique)
}

/// A request's own number, from what a message or an answer to it names.
pub(super) fn request_of(unique: u64) -> u64 {
    unique & !(FUSE_INT_REQ_BIT | FUSE_UNIQUE_RESEND)
}

/// The message for a request: the header, then the parts of its body.
pub(super) fn encode(
    context: FuseRequestContext,
    opcode: FuseOpcode,
    unique: u64,
    nodeid: u64,
    body: &[&[u8]],
) -> Vec<u8> {
    let len: usize = body.iter().map(|part| part.len()).sum();
    let mut message = Vec::with_capacity(core::mem::size_of::<FuseInHeader>() + len);
    encode_front(&mut message, context, opcode, unique, nodeid, len);
    for part in body {
        message.extend_from_slice(part);
    }
    message
}

/// The header of a request whose body has `len` bytes, into the empty `message`.
pub(super) fn encode_front(
    message: &mut Vec<u8>,
    context: FuseRequestContext,
    opcode: FuseOpcode,
    unique: u64,
    nodeid: u64,
    len: usize,
) {
    message.extend_from_slice(&pod_as_bytes(&FuseInHeader {
        len: (core::mem::size_of::<FuseInHeader>() + len) as u32,
        opcode: opcode as u32,
        unique,
        nodeid,
        uid: context.uid,
        gid: context.gid,
        pid: context.pid,
        ..Default::default()
    }));
}

/// See [`FuseConnection::wait_until`].
struct Until<'a> {
    queue: &'a WaitQueue,
    id: u64,
    ready: &'a (dyn Fn() -> bool + Sync),
}

impl Future for Until<'_> {
    type Output = ();

    fn poll(self: Pin<&mut Self>, cx: &mut Context<'_>) -> Poll<()> {
        let level = || if (self.ready)() { POLL_IN } else { 0 };
        (self.queue)
            .arm(self.id, POLL_IN, cx.waker(), level)
            .map(|_| ())
    }
}

impl Drop for Until<'_> {
    fn drop(&mut self) {
        self.queue.disarm(self.id);
    }
}

impl FuseReply {
    pub(super) fn into_result(self) -> Result<Vec<u8>, FsError> {
        match self.error {
            0 => Ok(self.body),
            error => Err(errno_to_fs_error(error)),
        }
    }
}

impl FuseConnection {
    /// `wait_event_killable`: wait on `queue`, which is woken after `ready` may
    /// have come true.
    pub(super) async fn wait_until(
        &self,
        queue: &WaitQueue,
        ready: &(dyn Fn() -> bool + Sync),
    ) -> Result<(), FsError> {
        let id = self.alloc_unique();
        crate::killable::killable(Until { queue, id, ready })
            .await
            .ok_or(FsError::Interrupted)
    }

    /// `fuse_get_req`: a request waits for the end of the FUSE_INIT, which says
    /// what it may be like, unless its caller is killed. ENOTCONN on a dead
    /// connection, ECONNREFUSED on one whose FUSE_INIT failed.
    pub(super) async fn admit(&self) -> Result<(), FsError> {
        let ended = || !self.init_pending.load(Ordering::Acquire) || !self.is_connected();
        if !ended() {
            self.wait_until(&self.init_wait, &ended).await?;
        }
        if !self.is_connected() {
            return Err(FsError::NotConnected);
        }
        if self.init_failed.load(Ordering::Acquire) {
            return Err(FsError::ConnectionRefused);
        }
        Ok(())
    }

    /// `fuse_get_req` for a background request: its caller waits while there are
    /// as many as the server takes (`fc->blocked`), unless it is killed.
    pub(super) async fn admit_background(&self) -> Result<(), FsError> {
        self.admit().await?;
        let room = || {
            self.background_requests() < self.max_background().max(1) as usize
                || !self.is_connected()
        };
        if !room() {
            self.wait_until(&self.background_wait, &room).await?;
        }
        match self.is_connected() {
            true => Ok(()),
            false => Err(FsError::NotConnected),
        }
    }

    /// [`Self::exchange`] with extensions behind the body (`args->is_ext`).
    pub(super) async fn exchange_extended(
        self: &TcbArc<Self>,
        opcode: FuseOpcode,
        nodeid: u64,
        body: &[u8],
        extensions: &[u8],
    ) -> Result<FuseReply, FsError> {
        self.admit().await?;
        let unique = self.alloc_unique();
        let parts = [body, extensions];
        let mut message = encode(request_context(), opcode, unique, nodeid, &parts);
        let field = core::mem::offset_of!(FuseInHeader, total_extlen);
        let len = (extensions.len() / FUSE_DIRENT_ALIGN) as u16;
        message[field..field + 2].copy_from_slice(&len.to_ne_bytes());
        self.enqueue(unique, answer_sizes(opcode, body), message);
        self.await_reply(opcode, unique).await
    }

    /// [`Self::request`] of an operation that a server need not have: its first
    /// `-ENOSYS` is EOPNOTSUPP for this and all later ones (`fc->no_fallocate`,
    /// `fc->no_setxattr` and so on).
    pub(super) async fn request_if_there(
        self: &TcbArc<Self>,
        opcode: FuseOpcode,
        nodeid: u64,
        body: Vec<u8>,
    ) -> Result<Vec<u8>, FsError> {
        const ENOSYS: i32 = 38;
        let this = 1u64 << opcode as u32;
        if self.missing.load(Ordering::Relaxed) & this != 0 {
            return Err(FsError::Unsupported);
        }
        let reply = self.exchange(opcode, nodeid, &body).await?;
        if reply.error == -ENOSYS {
            self.missing.fetch_or(this, Ordering::Relaxed);
        }
        reply.into_result()
    }

    /// [`Self::request`] for or with the attributes of `nodeid`. None of its errors
    /// becomes `Unsupported`, which would say that the filesystem has no such
    /// attributes; one that has no `FsError` is `EIO`.
    pub(super) async fn request_attributes(
        self: &TcbArc<Self>,
        opcode: FuseOpcode,
        nodeid: u64,
        body: &[u8],
    ) -> Result<Vec<u8>, FsError> {
        let reply = self.exchange(opcode, nodeid, body).await?;
        match reply.error {
            0 => Ok(reply.body),
            -38 => Err(FsError::NotImplemented),
            -95 => Err(FsError::OperationNotSupported),
            -11 => Err(FsError::TryAgain),
            -17 => Err(FsError::AlreadyExists),
            -24 => Err(FsError::TooManyOpenFiles),
            error => Err(match errno_to_fs_error(error) {
                FsError::Unsupported => FsError::Io(narf_block::BlockError::IOError),
                error => error,
            }),
        }
    }

    /// The FUSE_INIT is on its way: from here on requests wait for its end.
    pub(super) fn init_started(&self) {
        if !self.initialized.load(Ordering::Acquire) {
            self.init_pending.store(true, Ordering::Release);
        }
    }

    /// `process_init_reply`: `ok` as there.
    pub(super) fn init_ended(&self, ok: bool) {
        self.init_failed.store(!ok, Ordering::Release);
        self.initialized.store(ok, Ordering::Release);
        self.init_pending.store(false, Ordering::Release);
        self.init_wait.wake(POLL_IN);
    }

    /// `fuse_simple_background`: a request whose caller goes on. `end` follows
    /// its end, whatever that is.
    pub(super) fn submit_background(
        &self,
        context: FuseRequestContext,
        opcode: FuseOpcode,
        nodeid: u64,
        body: &[&[u8]],
        end: Option<BackgroundEnd>,
    ) {
        let unique = self.alloc_unique();
        let message = encode(context, opcode, unique, nodeid, body);
        let sizes = answer_sizes(opcode, body.first().copied().unwrap_or(&[]));
        self.submit_message(message, sizes, end);
    }

    /// [`Self::submit_background`] of a whole `message`, whose answer has the
    /// [`answer_sizes`] `sizes`.
    pub(super) fn submit_message(
        &self,
        message: Vec<u8>,
        sizes: (usize, usize),
        end: Option<BackgroundEnd>,
    ) {
        let unique = wire_unique(&message);
        let message = TcbVec::from(message);
        let background = Background {
            sizes,
            end,
            created_ns: narf_time::monotonic_ns(),
        };
        let refused = {
            let mut active = self.background_active.lock();
            // `disconnect` takes what is here after it cleared this.
            if !self.is_connected() {
                background.end
            } else {
                if active.len() < self.max_background() as usize {
                    active.insert(unique, background);
                    self.queue_request(message);
                } else {
                    self.background_deferred
                        .lock()
                        .push_back((message, background));
                }
                None
            }
        };
        if let Some(end) = refused {
            end(Err(-(ENOTCONN as i32)));
        }
    }

    /// Submit every request before waiting for any answer
    /// (`fuse_async_req_send` for FUSE_ASYNC_DIO), bounded by the
    /// background queue. Answers in request order.
    pub(super) async fn parallel_requests(
        self: &TcbArc<Self>,
        opcode: FuseOpcode,
        nodeid: u64,
        bodies: Vec<Vec<u8>>,
    ) -> Vec<Result<Vec<u8>, FsError>> {
        self.admit().await.ok();
        let mut answers = Vec::with_capacity(bodies.len());
        let slots: ReplySlots = TcbArc::new(IrqSafeSpinLock::new(
            core::iter::repeat_with(|| None)
                .take(bodies.len())
                .collect(),
        ));
        for (index, body) in bodies.into_iter().enumerate() {
            let slots = TcbArc::clone(&slots);
            let conn = TcbArc::clone(self);
            let end: BackgroundEnd = Box::new(move |answer| {
                slots.lock()[index] = Some(answer.map_err(errno_to_fs_error));
                conn.request_wait.wake(POLL_IN);
            });
            self.submit_background(request_context(), opcode, nodeid, &[&body], Some(end));
        }
        let done = || slots.lock().iter().all(Option::is_some);
        let _ = self.wait_until(&self.request_wait, &done).await;
        for slot in slots.lock().iter_mut() {
            answers.push(slot.take().unwrap_or(Err(FsError::Interrupted)));
        }
        answers
    }

    /// End the background requests of a connection that is gone.
    pub(super) fn abort_background(&self) {
        let (active, deferred) = {
            let mut active = self.background_active.lock();
            let mut deferred = self.background_deferred.lock();
            (
                core::mem::take(&mut *active),
                core::mem::take(&mut *deferred),
            )
        };
        let deferred = deferred.into_iter().map(|(_, background)| background);
        for background in active.into_values().chain(deferred) {
            if let Some(end) = background.end {
                end(Err(-(ENOTCONN as i32)));
            }
        }
    }

    /// `fuse_resend`: a server that has started again on the same `/dev/fuse`
    /// gets every request that it has not answered once more, the oldest first
    /// and before the others. The number of such a request has
    /// [`FUSE_UNIQUE_RESEND`], and so has that of its answer.
    pub(super) fn resend(&self) {
        let mut again = core::mem::take(&mut *self.delivered.lock());
        // `struct fuse_in_header`'s `unique`.
        let field = core::mem::offset_of!(FuseInHeader, unique);
        for message in again.values_mut() {
            let unique = wire_unique(message) | FUSE_UNIQUE_RESEND;
            message[field..field + 8].copy_from_slice(&unique.to_ne_bytes());
        }
        // The daemon is told of a signal after it has read the request again.
        (self.interrupts.lock()).retain(|&unique| !again.contains_key(&request_of(unique)));
        let again = Vec::from_iter(again.into_values());
        {
            let mut pending = self.pending.lock();
            // `disconnect` clears the queue, and has ended the callers.
            if !self.is_connected() {
                return;
            }
            for message in again.into_iter().rev() {
                pending.push_front(message);
            }
        }
        self.request_wait.wake(POLL_IN);
    }

    /// Whether a request in the background is older than the server's own limit
    /// (`fuse_request_expired`). Those with a caller watch it themselves.
    fn background_expired(&self, now: u64) -> bool {
        let limit = u64::from(self.request_timeout_secs()) * 1_000_000_000;
        let old = |background: &Background| background.created_ns.saturating_add(limit) < now;
        let active = self.background_active.lock();
        limit != 0
            && (active.values().any(old)
                || (self.background_deferred.lock().front())
                    .is_some_and(|(_, background)| old(background)))
    }

    /// `set_request_timeout`: from here on `conn` is looked at regularly.
    pub(super) fn watch_background(self: &TcbArc<Self>) {
        lock_with_spare(|| TIMED.lock(), 1).push(TcbArc::downgrade(self));
        queue_timeout_check();
    }

    pub(super) fn abort_expired(&self, now: u64) {
        if self.background_expired(now) {
            self.disconnect();
        }
    }
}

/// The connections whose server set a timeout.
static TIMED: IrqSafeSpinLock<TcbVec<TcbWeak<FuseConnection>>> =
    IrqSafeSpinLock::new(TcbVec::new());
static TIMEOUT_WORK: DelayedWork = DelayedWork::new(WorkFn::Sync(check_timeouts), false);

/// `FUSE_TIMEOUT_TIMER_FREQ`.
const TIMEOUT_CHECK_NS: u64 = 15 * 1_000_000_000;

fn queue_timeout_check() {
    // SAFETY: the delayed work is a static.
    unsafe {
        workqueue::queue_delayed_work(
            workqueue::system_unbound_wq(),
            &TIMEOUT_WORK,
            narf_time::timer::ns_to_jiffies(TIMEOUT_CHECK_NS),
        )
    };
}

/// `fuse_check_timeout`: a server that holds a request for longer than it said
/// it would loses its connection.
fn check_timeouts(_: WorkRef) {
    let (conns, gone): (Vec<TcbArc<FuseConnection>>, Vec<_>) = snapshot_pre_reserved(
        || TIMED.lock(),
        |timed| timed.len(),
        |timed, conns| conns.extend(timed.iter().filter_map(TcbWeak::upgrade)),
    )
    .into_iter()
    .partition(|conn| conn.is_connected());
    TIMED.lock().retain(|held| {
        let is_gone = gone
            .iter()
            .any(|conn| held.as_ptr() == TcbArc::as_ptr(conn));
        held.strong_count() != 0 && !is_gone
    });
    let now = narf_time::monotonic_ns();
    for conn in &conns {
        conn.abort_expired(now);
    }
    if !conns.is_empty() {
        queue_timeout_check();
    }
}
