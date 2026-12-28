// SPDX-License-Identifier: GPL-2.0-or-later
// SPDX-FileCopyrightText: NARF contributors
// Linux kernel credits: see LICENSES.md.
//
// Related Linux source: net/socket.c (sock_sendmsg, sock_recvmsg,
// kernel_sock_shutdown), include/net/sock.h (sk_is_tcp, sk_is_stream_unix).

//! A user's stream socket in the hands of a kernel service.
//!
//! Some drivers are given a connected socket by a user program and do their
//! I/O on it from then on: the network block device is one. The socket layer
//! is above the drivers, so they reach it through [`FileOps::stream_socket`],
//! which only TCP and `AF_UNIX` stream sockets answer.
//!
//! [`recv_exact`] and [`send_all`] move whole buffers and wait in between.
//! What they wait for besides the socket is the caller's: `stop` ends the
//! wait, and the caller sees to it that the task is woken when it changes.

use narf_lib::tcb_arena::TcbArc;
use alloc::sync::Arc;
use core::future::Future;
use core::pin::Pin;
use core::task::{Context, Poll};

use narf_time::{Deadline, SleepUntil};

use crate::{FileOps, FsError, POLL_ERR, POLL_HUP, POLL_IN, POLL_OUT};

/// What a kernel service may do with a stream socket. None of it waits.
pub trait StreamSocket: Send + Sync {
    /// Take received bytes. `Ok(0)` is the end of the stream, `WouldBlock`
    /// that there is nothing yet.
    fn recv_now(&self, buf: &mut [u8]) -> Result<usize, FsError>;
    /// Queue bytes to be sent. `more` says that others follow at once
    /// (`MSG_MORE`). `WouldBlock` when there is no room. A broken connection
    /// is an error and no signal (`MSG_NOSIGNAL`).
    fn send_now(&self, buf: &[u8], more: bool) -> Result<usize, FsError>;
    /// `kernel_sock_shutdown(sock, SHUT_RDWR)`: whoever waits for the socket
    /// is told.
    fn shutdown(&self);
    /// A service keeps the socket from now on: it stays as it is when the
    /// program that gave it closes its descriptors, or ends. [`KeptSocket`]
    /// calls this.
    fn keep(&self) {}
    /// The service is done with the socket, which is `file`. If no other keeps
    /// it and no descriptor is left, this closes it.
    fn let_go(&self, _file: &TcbArc<dyn FileOps>) {}
}

/// A stream socket that a kernel service keeps (Linux: the reference that
/// `sockfd_lookup` takes). Dropping it may close the socket, so do that where
/// no lock is held.
pub struct KeptSocket(TcbArc<dyn FileOps>);

impl KeptSocket {
    /// `None` if `file` is no stream socket.
    pub fn new(file: TcbArc<dyn FileOps>) -> Option<Self> {
        file.stream_socket()?.keep();
        Some(Self(file))
    }

    pub fn shutdown(&self) {
        if let Some(socket) = self.0.stream_socket() {
            socket.shutdown();
        }
    }
}

impl Drop for KeptSocket {
    fn drop(&mut self) {
        if let Some(socket) = self.0.stream_socket() {
            socket.let_go(&self.0);
        }
    }
}

impl core::ops::Deref for KeptSocket {
    type Target = dyn FileOps;

    fn deref(&self) -> &Self::Target {
        &*self.0
    }
}

impl core::fmt::Debug for KeptSocket {
    fn fmt(&self, f: &mut core::fmt::Formatter<'_>) -> core::fmt::Result {
        f.debug_struct("KeptSocket").finish_non_exhaustive()
    }
}

/// How often a socket without a wait queue is looked at.
const POLL_MS: u64 = 2;

/// Waits until `file` may be ready for `interest`, or `stop` says so.
struct Ready<'a> {
    file: &'a dyn FileOps,
    /// Whose registration it is in the file's wait queue.
    id: u64,
    interest: u32,
    stop: &'a (dyn Fn() -> bool + Sync),
    armed: bool,
    nap: Option<SleepUntil>,
}

impl Future for Ready<'_> {
    type Output = ();

    fn poll(mut self: Pin<&mut Self>, cx: &mut Context<'_>) -> Poll<()> {
        let this = &mut *self;
        if (this.stop)() {
            return Poll::Ready(());
        }
        match this.file.arm_readiness(this.id, this.interest, cx.waker()) {
            Some(Poll::Ready(_)) => return Poll::Ready(()),
            Some(Poll::Pending) => this.armed = true,
            None => {
                let nap = this
                    .nap
                    .get_or_insert_with(|| narf_time::sleep_until(Deadline::after_ms(POLL_MS)));
                if Pin::new(nap).poll(cx).is_ready() {
                    return Poll::Ready(());
                }
            }
        }
        // It may have changed before the registration.
        if (this.stop)() {
            Poll::Ready(())
        } else {
            Poll::Pending
        }
    }
}

impl Drop for Ready<'_> {
    fn drop(&mut self) {
        if self.armed {
            self.file.disarm_readiness(self.id);
        }
    }
}

/// Hands the caller's room from an offset on, or a part of it, to what fills it
/// and passes on how much that was.
pub type Room<'a> = dyn FnMut(usize, &mut dyn FnMut(&mut [u8]) -> usize) + Send + 'a;

/// The same for bytes to be sent.
pub type Bytes<'a> = dyn Fn(usize, &mut dyn FnMut(&[u8]) -> usize) + Sync + 'a;

/// Fill the `len` bytes that `at` hands out, piece by piece, from the stream
/// of `file`. `id` tells the waiter from others on the same socket, as a task
/// id does. `BrokenPipe` when the stream ends before, `Canceled` when `stop`
/// ended the wait.
pub async fn recv_exact(
    file: &dyn FileOps,
    id: u64,
    len: usize,
    stop: &(dyn Fn() -> bool + Sync),
    at: &mut Room<'_>,
) -> Result<(), FsError> {
    let mut done = 0;
    while done < len {
        if stop() {
            return Err(FsError::Canceled);
        }
        let mut result = Err(FsError::Unsupported);
        if let Some(socket) = file.stream_socket() {
            at(done, &mut |piece| {
                let n = piece.len().min(len - done);
                result = socket.recv_now(&mut piece[..n]);
                result.unwrap_or(0)
            });
        }
        match result {
            Ok(0) => return Err(FsError::BrokenPipe),
            Ok(n) => done += n,
            Err(FsError::WouldBlock) => ready(file, id, POLL_IN, stop).await,
            Err(e) => return Err(e),
        }
    }
    Ok(())
}

/// Send the `len` bytes that `at` hands out piece by piece; see
/// [`recv_exact`]. `more` holds for the last of them.
pub async fn send_all(
    file: &dyn FileOps,
    id: u64,
    len: usize,
    more: bool,
    stop: &(dyn Fn() -> bool + Sync),
    at: &Bytes<'_>,
) -> Result<(), FsError> {
    let mut done = 0;
    while done < len {
        if stop() {
            return Err(FsError::Canceled);
        }
        let mut result = Err(FsError::Unsupported);
        if let Some(socket) = file.stream_socket() {
            at(done, &mut |piece| {
                let n = piece.len().min(len - done);
                result = socket.send_now(&piece[..n], more || done + n < len);
                result.unwrap_or(0)
            });
        }
        match result {
            Ok(0) | Err(FsError::WouldBlock) => ready(file, id, POLL_OUT, stop).await,
            Ok(n) => done += n,
            Err(e) => return Err(e),
        }
    }
    Ok(())
}

async fn ready(file: &dyn FileOps, id: u64, interest: u32, stop: &(dyn Fn() -> bool + Sync)) {
    Ready {
        file,
        id,
        interest: interest | POLL_ERR | POLL_HUP,
        stop,
        armed: false,
        nap: None,
    }
    .await;
}
