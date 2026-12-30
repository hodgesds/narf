// SPDX-License-Identifier: GPL-2.0-or-later
// SPDX-FileCopyrightText: NARF contributors
// Related Linux source (v7.1-rc5): net/unix/garbage.c, net/unix/af_unix.c
// (unix_attach_fds, unix_detach_fds, unix_peek_fds), net/core/scm.c
// (scm_fp_list)
// Linux kernel credits: see LICENSES.md.

//! Open files in flight: sent with `SCM_RIGHTS` and not received yet.
//!
//! [`QueuedRights`] is what one queued message carries. While it is queued its
//! files are counted for the user who sent them, against RLIMIT_NOFILE, and
//! each AF_UNIX socket among them has an entry in [`IN_FLIGHT`]. Only a send
//! or a receive of an AF_UNIX socket itself takes that lock.
//!
//! A socket may be queued in a socket that is queued itself. Two things follow
//! from that:
//!
//! - Closing one can close the next, and so on. [`drop_files`] closes them one
//!   after the other and not one inside the other.
//! - They can hold each other after every descriptor is closed. [`collect`]
//!   finds such sockets and empties their queues.

use super::{RingInner, SockError, SocketFile, SocketState, AF_UNIX};
use crate::ucounts::{Counted, Ucounts};
use alloc::collections::BTreeMap;
use alloc::vec::Vec;
use core::sync::atomic::{AtomicBool, AtomicUsize, Ordering};
use narf_filesystem::FileOps;
use narf_lib::sync::IrqSafeSpinLock;
use narf_lib::tcb_arena::{TcbArc, TcbWeak};
use narf_lib::tcb_map::TcbChunks;

/// Open-file state transported by `SCM_RIGHTS`.
///
/// Descriptor flags such as `FD_CLOEXEC` belong to the sender's fd slot and
/// are intentionally not carried. File status flags belong to the open file
/// description and therefore must survive installation in the receiver.
#[derive(Clone)]
pub(crate) struct ScmRightsFile {
    pub(crate) ops: TcbArc<dyn FileOps>,
    pub(crate) status_flags: u32,
    pub(crate) description: Option<crate::fd::Description>,
}

/// `unix_get_socket`: the AF_UNIX socket that `file` is, if it is one.
fn unix_socket(file: &ScmRightsFile) -> Option<&SocketFile> {
    socket_of(&file.ops)
}

fn socket_of(ops: &TcbArc<dyn FileOps>) -> Option<&SocketFile> {
    ops.as_any()?
        .downcast_ref::<SocketFile>()
        .filter(|socket| socket.domain == AF_UNIX)
}

fn key(socket: &SocketFile) -> usize {
    core::ptr::from_ref(socket) as usize
}

/// An AF_UNIX socket that is in flight.
struct InFlight {
    socket: TcbWeak<SocketFile>,
    /// How many queued messages it is in (`unix_sock::inflight`). Each holds
    /// one reference to it.
    count: usize,
}

/// The AF_UNIX sockets in flight, by address, which is a live socket's as
/// long as the entry is here (`gc_inflight_list`). May be locked with a socket
/// state or a ring held, so whoever has it only tries those.
static IN_FLIGHT: IrqSafeSpinLock<BTreeMap<usize, InFlight>> =
    IrqSafeSpinLock::new(BTreeMap::new());

/// The number of entries in [`IN_FLIGHT`], for those who only need to know
/// that there are none.
static SOCKETS_IN_FLIGHT: AtomicUsize = AtomicUsize::new(0);

/// Something was closed or discarded that may leave sockets in flight that
/// only hold each other.
static COLLECT: AtomicBool = AtomicBool::new(false);

/// The files that one queued message carries (`scm_fp_list`).
#[derive(Default)]
pub(crate) struct QueuedRights {
    files: Vec<ScmRightsFile>,
    /// Who they are counted for. `None` once they are not.
    user: Option<Ucounts>,
    /// Whether an AF_UNIX socket is among them.
    sockets: bool,
    /// `scm_fp_copy` allocates with GFP_KERNEL_ACCOUNT.
    _memory: narf_memory::KernelCharge,
}

impl QueuedRights {
    /// `unix_attach_fds`: `files` are now in flight, counted for the calling
    /// task's user. -ETOOMANYREFS if that user has more in flight than the
    /// task may have open, unless the task has authority over limits. -ENOMEM if
    /// its memory cgroup has no room for the list.
    pub(super) fn attach(files: Vec<ScmRightsFile>) -> Result<Self, SockError> {
        if files.is_empty() {
            return Ok(Self::default());
        }
        let bytes = size_of::<Self>() + files.capacity() * size_of::<ScmRightsFile>();
        let memory = narf_memory::KernelCharge::current(bytes as u64).ok_or(SockError::NoMemory)?;
        let task = crate::handlers::current_task_id();
        let uid = crate::cred::read(task, |cred| cred.ids.uid);
        let user = Ucounts::of(0, uid, None);
        // `too_many_unix_fds`, after `wait_for_unix_gc` had its turn.
        let limit = crate::handlers::task_nofile_limit(task);
        let too_many = || user.is_over(Counted::RightsInFlight, limit, 0);
        if too_many()
            && !crate::handlers::capable(crate::handlers::CAP_SYS_RESOURCE)
            && !crate::handlers::capable(crate::handlers::CAP_SYS_ADMIN)
        {
            collect();
            if too_many() {
                return Err(SockError::TooManyRefs);
            }
        }
        for _ in &files {
            user.add(Counted::RightsInFlight);
        }
        let sockets = files.iter().any(|file| unix_socket(file).is_some());
        if sockets {
            let mut in_flight = IN_FLIGHT.lock();
            for socket in files.iter().filter_map(unix_socket) {
                let entry = in_flight.entry(key(socket)).or_insert_with(|| InFlight {
                    socket: socket.self_weak.clone(),
                    count: 0,
                });
                entry.count += 1;
            }
            SOCKETS_IN_FLIGHT.store(in_flight.len(), Ordering::Release);
        }
        Ok(Self {
            files,
            user: Some(user),
            sockets,
            _memory: memory,
        })
    }

    pub(super) fn is_empty(&self) -> bool {
        self.files.is_empty()
    }

    pub(super) fn len(&self) -> usize {
        self.files.len()
    }

    /// `unix_detach_fds`: the files, no longer in flight. The receiver has to
    /// come through here before it installs one of them, which keeps it out
    /// while [`collect`] looks.
    pub(super) fn detach(mut self) -> Vec<ScmRightsFile> {
        self.uncount();
        core::mem::take(&mut self.files)
    }

    /// `unix_peek_fds`: a reference to each file for a receive that leaves the
    /// message queued.
    pub(super) fn peek(&self) -> Vec<ScmRightsFile> {
        let copies = self.files.clone();
        if self.sockets {
            // Between taking the references and installing them. A search that
            // starts from here on sees them, and one that did not is over.
            drop(IN_FLIGHT.lock());
        }
        copies
    }

    /// `unix_notinflight` for each file.
    fn uncount(&mut self) {
        let Some(user) = self.user.take() else {
            return;
        };
        for _ in &self.files {
            user.sub(Counted::RightsInFlight);
        }
        if self.sockets {
            let mut in_flight = IN_FLIGHT.lock();
            for socket in self.files.iter().filter_map(unix_socket) {
                let key = key(socket);
                if let Some(entry) = in_flight.get_mut(&key) {
                    entry.count -= 1;
                    if entry.count == 0 {
                        in_flight.remove(&key);
                    }
                }
            }
            SOCKETS_IN_FLIGHT.store(in_flight.len(), Ordering::Release);
        }
    }
}

impl Drop for QueuedRights {
    /// The message was never received.
    fn drop(&mut self) {
        if self.files.is_empty() {
            return;
        }
        self.uncount();
        if self.sockets {
            COLLECT.store(true, Ordering::Release);
        }
        drop_files(core::mem::take(&mut self.files));
    }
}

/// What the task of the key still has to close. There is a list for as long as
/// that task is in the loop of [`drop_files`].
static CLOSING: IrqSafeSpinLock<BTreeMap<u64, TcbChunks<Vec<ScmRightsFile>>>> =
    IrqSafeSpinLock::new(BTreeMap::new());

/// Close `files`. If that closes a socket whose queue holds files as well,
/// those come here too, from inside the first close. They are then closed when
/// it returned, so the stack does not grow with how deep sockets are queued in
/// each other. (Linux allows a depth of four, and its `fput` leaves the last
/// reference to the end of the system call.)
fn drop_files(files: Vec<ScmRightsFile>) {
    let task = crate::handlers::current_task_id();
    {
        let mut closing = CLOSING.lock();
        if let Some(later) = closing.get_mut(&task) {
            later.push(files);
            return;
        }
        closing.insert(task, TcbChunks::new());
    }
    let mut next = Some(files);
    while let Some(files) = next {
        drop(files);
        let mut closing = CLOSING.lock();
        next = closing.get_mut(&task).and_then(TcbChunks::pop);
        if next.is_none() {
            closing.remove(&task);
        }
    }
}

/// `ops`, taken from a descriptor, is about to be dropped. If it is a socket in
/// flight, that may have been the last way to it but for the queues. While
/// something else holds it too, such as another descriptor, it was not.
pub(crate) fn note_close(ops: &TcbArc<dyn FileOps>) {
    if SOCKETS_IN_FLIGHT.load(Ordering::Acquire) == 0 {
        return;
    }
    let Some(socket) = socket_of(ops) else {
        return;
    };
    let last = (IN_FLIGHT.lock().get(&key(socket)))
        .is_some_and(|entry| TcbArc::strong_count(ops) <= entry.count + 1);
    if last {
        COLLECT.store(true, Ordering::Release);
    }
}

/// [`collect`] if something happened since the last time that calls for it.
/// Once after closing any number of files, since it looks at all sockets in
/// flight. Not with a lock held: this closes files.
pub(crate) fn collect_if_needed() {
    if COLLECT.load(Ordering::Acquire) && COLLECT.swap(false, Ordering::AcqRel) {
        collect();
    }
}

/// `unix_gc`: empty the queue of every socket in flight that nothing can
/// receive any more, because all references to it are in the queues of such
/// sockets.
pub(super) fn collect() {
    if SOCKETS_IN_FLIGHT.load(Ordering::Acquire) == 0 {
        return;
    }
    let mut unreachable = Vec::new();
    {
        let in_flight = IN_FLIGHT.lock();
        if search(&in_flight, &mut unreachable).is_none() {
            COLLECT.store(true, Ordering::Release);
        }
    }
    // Closes the sockets, so not under the lock.
    drop(unreachable);
}

/// A socket all of whose references are from queues.
struct Candidate {
    socket: TcbArc<SocketFile>,
    /// How many of those are not in the queue of another candidate.
    outside: usize,
    /// Something that has a reference from elsewhere leads to it.
    reachable: bool,
    /// Where the candidates in its queue begin in the list of all of them.
    first: usize,
}

/// Move the rights in the queues of unreachable sockets to `found`. `None` if
/// there was no memory for it.
///
/// As in `__unix_gc`, the caller's hold of [`IN_FLIGHT`] is what makes one
/// look at each reference count enough. A candidate has no descriptor, and
/// nobody gives it one meanwhile: that takes a message out of a queue, or
/// peeks at it, which goes through the lock before the file is installed. So
/// the queues of candidates only change by what is sent to them, and what is
/// being sent is counted first and thus still counts as outside.
fn search(in_flight: &BTreeMap<usize, InFlight>, found: &mut Vec<QueuedRights>) -> Option<()> {
    let mut candidates: Vec<Candidate> = Vec::new();
    for entry in in_flight.values() {
        if entry.socket.strong_count() != entry.count {
            continue;
        }
        candidates.try_reserve(1).ok()?;
        // Never the last reference to go when it is dropped in here: each
        // queue lets go of its own only after it was here to say so.
        candidates.push(Candidate {
            socket: entry.socket.upgrade()?,
            outside: entry.count,
            reachable: false,
            first: 0,
        });
    }
    // What is in the queue of each, by index. The addresses are in order.
    let mut queued: Vec<usize> = Vec::new();
    for from in 0..candidates.len() {
        candidates[from].first = queued.len();
        let socket = candidates[from].socket.clone();
        let mut enough = true;
        let looked = with_queued_rights(&socket, |rights| {
            for passed in rights.files.iter().filter_map(unix_socket) {
                let address = key(passed);
                let to = candidates.binary_search_by_key(&address, |c| key(&c.socket));
                let Ok(to) = to else { continue };
                if queued.try_reserve(1).is_err() {
                    enough = false;
                    return;
                }
                queued.push(to);
                candidates[to].outside -= 1;
            }
        });
        if !enough {
            return None;
        }
        if !looked {
            // Someone is sending to it. Another time.
            candidates[from].reachable = true;
            COLLECT.store(true, Ordering::Release);
        }
    }
    let mut left: Vec<usize> = Vec::new();
    left.try_reserve(candidates.len()).ok()?;
    for (index, candidate) in candidates.iter_mut().enumerate() {
        candidate.reachable |= candidate.outside != 0;
        if candidate.reachable {
            left.push(index);
        }
    }
    while let Some(from) = left.pop() {
        let end = (candidates.get(from + 1)).map_or(queued.len(), |next| next.first);
        for &to in &queued[candidates[from].first..end] {
            if !core::mem::replace(&mut candidates[to].reachable, true) {
                // Within the capacity: each is pushed once.
                left.push(to);
            }
        }
    }
    for candidate in candidates.iter().filter(|candidate| !candidate.reachable) {
        with_queued_rights(&candidate.socket, |rights| {
            if !rights.is_empty() && found.try_reserve(1).is_ok() {
                found.push(core::mem::take(rights));
            }
        });
    }
    Some(())
}

/// Call `each` with the rights of every message that `socket` could receive.
/// `false` if the queue is in use.
///
/// Connections that a listener has not accepted do not count. A listener has
/// its name for as long as it listens, and a socket with a name is not only
/// in flight.
fn with_queued_rights(socket: &SocketFile, mut each: impl FnMut(&mut QueuedRights)) -> bool {
    let Some(mut state) = socket.state.try_lock() else {
        return false;
    };
    match &mut *state {
        SocketState::UnixConnected { rx, .. } => {
            let Some(mut ring) = rx.inner.try_lock() else {
                return false;
            };
            ring.queued_rights().for_each(each);
        }
        SocketState::UnixDgram { inbox, .. } => {
            inbox.iter_mut().for_each(|packet| each(&mut packet.fds));
        }
        _ => {}
    }
    true
}

impl RingInner {
    /// The rights of each queued message.
    fn queued_rights(&mut self) -> impl Iterator<Item = &mut QueuedRights> {
        let packets = self.packets.iter_mut().map(|packet| &mut packet.fds);
        let controls = self.stream_controls.iter_mut();
        packets.chain(controls.map(|control| &mut control.fds))
    }
}

#[cfg(feature = "kernel-test")]
#[path = "scm_tests.rs"]
mod tests;
