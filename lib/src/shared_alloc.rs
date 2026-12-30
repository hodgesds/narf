// SPDX-License-Identifier: GPL-2.0-or-later
// SPDX-FileCopyrightText: NARF contributors
// Linux kernel credits: see LICENSES.md.

//! [`with_shared_alloc`](crate::sync::with_shared_alloc) in the two forms
//! a closure cannot take: a guard over the rest of a function, and a future
//! whose every poll allocates shared memory.
//!
//! Both are for a layer whose objects every domain uses, called in whatever
//! domain its caller is in. A block device is the example: a request that a
//! system call submits is finished by a block worker, so what the driver
//! allocates for it, or for itself while it handles it, must be memory that
//! all of them reach. Rights are not touched, and a domain scope that keeps
//! its allocations to itself (dm-crypt's KEYS scope) closes the window for as
//! long as it lasts.

use core::future::Future;
use core::marker::PhantomData;
use core::pin::Pin;
use core::task::{Context, Poll};

use alloc::boxed::Box;

use crate::sync::{shared_alloc_enter, shared_alloc_exit, with_shared_alloc};

/// While it lives, what this task allocates is shared memory. The depth goes
/// with the task when it sleeps, but a future must not keep one over an
/// `.await`: see [`SharedAllocFuture`].
#[derive(Debug)]
#[must_use = "allocations are shared only while the guard lives"]
pub struct SharedAllocScope {
    _not_send: PhantomData<*mut ()>,
}

impl SharedAllocScope {
    /// Open the window.
    #[inline]
    pub fn enter() -> Self {
        shared_alloc_enter();
        Self {
            _not_send: PhantomData,
        }
    }
}

impl Drop for SharedAllocScope {
    #[inline]
    fn drop(&mut self) {
        shared_alloc_exit();
    }
}

/// A future that is polled and dropped with a [`SharedAllocScope`] open. The
/// box around it is the caller's to allocate; [`shared_future`] makes one that
/// is shared as well.
#[derive(Debug)]
pub struct SharedAllocFuture<F> {
    inner: Option<F>,
}

impl<F: Future> SharedAllocFuture<F> {
    /// Wrap `inner`.
    pub const fn new(inner: F) -> Self {
        Self { inner: Some(inner) }
    }
}

impl<F: Future> Future for SharedAllocFuture<F> {
    type Output = F::Output;

    #[inline]
    fn poll(self: Pin<&mut Self>, cx: &mut Context<'_>) -> Poll<F::Output> {
        let _shared = SharedAllocScope::enter();
        // SAFETY: structural pinning of the one field. It is never moved out:
        // only `Drop` changes it, by dropping it in place, and there is no
        // `Unpin` implementation beyond the automatic one.
        let inner = unsafe { self.map_unchecked_mut(|this| &mut this.inner) };
        match inner.as_pin_mut() {
            Some(inner) => inner.poll(cx),
            None => Poll::Pending,
        }
    }
}

impl<F> Drop for SharedAllocFuture<F> {
    fn drop(&mut self) {
        let _shared = SharedAllocScope::enter();
        // Assigning drops the pinned value where it is.
        self.inner = None;
    }
}

/// `inner` as a [`SharedAllocFuture`] in a shared box: for a request that one
/// domain submits and another may poll or drop.
pub fn shared_future<'a, T>(
    inner: impl Future<Output = T> + Send + 'a,
) -> Pin<Box<dyn Future<Output = T> + Send + 'a>> {
    with_shared_alloc(|| -> Pin<Box<dyn Future<Output = T> + Send + 'a>> {
        Box::pin(SharedAllocFuture::new(inner))
    })
}

/// A copy of `value` whose buffers are shared memory, whoever made `value`:
/// for the strings and lists a registry takes over from its caller.
#[inline]
pub fn shared_clone<T: Clone>(value: &T) -> T {
    with_shared_alloc(|| value.clone())
}

/// `text` for the life of the kernel, in shared memory: a name that many
/// registries hold as `&'static str`.
pub fn shared_static_str(text: &str) -> &'static str {
    with_shared_alloc(|| Box::leak(Box::<str>::from(text)))
}

#[cfg(test)]
mod tests {
    use super::*;
    use alloc::string::String;
    use alloc::sync::Arc;
    use alloc::vec;
    use core::task::Waker;

    /// Which memory the allocations are in shows only in the kernel; here the
    /// wrapper must be the future it wraps.
    #[test]
    fn a_shared_future_is_its_inner_future() {
        let held = Arc::new(());
        let kept = Arc::clone(&held);
        let mut polls = 0;
        let mut future = shared_future(core::future::poll_fn(move |_| {
            let _ = &kept;
            polls += 1;
            if polls < 3 {
                Poll::Pending
            } else {
                Poll::Ready(polls)
            }
        }));
        let mut cx = Context::from_waker(Waker::noop());
        assert_eq!(future.as_mut().poll(&mut cx), Poll::Pending);
        assert_eq!(future.as_mut().poll(&mut cx), Poll::Pending);
        assert_eq!(future.as_mut().poll(&mut cx), Poll::Ready(3));
        assert_eq!(Arc::strong_count(&held), 2);
        drop(future);
        assert_eq!(Arc::strong_count(&held), 1);
    }

    /// Dropped before it is ready, it drops what it holds.
    #[test]
    fn a_shared_future_can_be_given_up() {
        let held = Arc::new(());
        let kept = Arc::clone(&held);
        let mut future = shared_future(async move {
            core::future::pending::<()>().await;
            drop(kept);
        });
        let mut cx = Context::from_waker(Waker::noop());
        assert_eq!(future.as_mut().poll(&mut cx), Poll::Pending);
        assert_eq!(Arc::strong_count(&held), 2);
        drop(future);
        assert_eq!(Arc::strong_count(&held), 1);
    }

    #[test]
    fn a_copy_is_its_own() {
        let mut first = vec![String::from("a")];
        let second = shared_clone(&first);
        first[0].push('b');
        assert_eq!(second, ["a"]);
        let name: &'static str = {
            let made = String::from("loop7");
            shared_static_str(&made)
        };
        assert_eq!(name, "loop7");
    }
}
