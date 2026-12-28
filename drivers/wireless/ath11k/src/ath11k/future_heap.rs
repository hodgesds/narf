// SPDX-License-Identifier: GPL-2.0-or-later
// SPDX-FileCopyrightText: NARF contributors
// Linux driver family: drivers/net/wireless/ath/ath11k/. See LICENSES.md.

//! Keep large transport reconstruction futures out of their caller's stack.
//!
//! The inner future is type-erased (`Pin<Box<dyn Future>>`): polling it
//! is an indirect call, so LLVM cannot inline the child's whole poll
//! state machine into this wrapper's frame (the generic form reached
//! ~29 KiB, #4035) nor into the awaiting parent's frame, and the
//! direct-call worst path cannot chain through it. Construction still
//! happens in a separate frame so a parent's poll does not reserve the
//! child's full state, and cancellation still drops the original
//! future and its guards.
use alloc::boxed::Box;
use core::{
    future::Future,
    pin::Pin,
    task::{Context, Poll},
};

/// Construct without polling, then retain the original future and its
/// cancellation guards in pinned heap storage. The separate construction
/// frame prevents a parent's poll from reserving its child's full state.
#[inline(never)]
pub(super) fn build<'a, F: Future + 'a>(make: impl FnOnce() -> F) -> HeapFuture<'a, F::Output, F> {
    HeapFuture {
        inner: Erased(Box::pin(make())),
        _marker: core::marker::PhantomData,
    }
}

/// Type-erased heap future. `F` is retained only as a phantom marker so
/// this type is `Send`/`Sync` exactly when the erased future is — the
/// same auto traits `Pin<Box<F>>` had before type erasure (#4035) — while
/// the future itself lives behind a `dyn` pointer and polls indirectly.
pub(super) struct HeapFuture<'a, T, F = ()> {
    inner: Erased<'a, T>,
    _marker: core::marker::PhantomData<F>,
}

struct Erased<'a, T>(Pin<Box<dyn Future<Output = T> + 'a>>);

// SAFETY: `Erased` is private and reachable only through `HeapFuture`,
// whose `PhantomData<F>` gates `Send`/`Sync` on the erased future `F`
// itself, so moving/sharing a `HeapFuture` moves/shares `F` only when
// `F: Send`/`F: Sync` allows it. Polling needs `&mut HeapFuture` and
// dropping needs ownership, so `&HeapFuture` cannot touch the future.
unsafe impl<T> Send for Erased<'_, T> {}
// SAFETY: as for `Send`.
unsafe impl<T> Sync for Erased<'_, T> {}
// The erased future is heap-pinned behind the box, so moving a
// `HeapFuture` never moves it, whatever `F`'s own `Unpin` is.
impl<T, F> Unpin for HeapFuture<'_, T, F> {}

impl<T, F> HeapFuture<'_, T, F> {
    /// Pin-projection for manual polling, as `Pin::as_mut` was used on
    /// the `pin!`ed futures this type replaces.
    pub(super) fn as_mut(&mut self) -> Pin<&mut Self> {
        Pin::new(self)
    }
}

impl<T, F> core::fmt::Debug for HeapFuture<'_, T, F> {
    fn fmt(&self, f: &mut core::fmt::Formatter<'_>) -> core::fmt::Result {
        f.debug_struct("HeapFuture").finish_non_exhaustive()
    }
}

impl<T, F> Future for HeapFuture<'_, T, F> {
    type Output = T;

    // Keep reconstruction/control polling separate under fat LTO too.
    // For infrequent recovery, and for a netdev's two workers, whose task
    // calls its poll through a pointer anyway.
    #[inline(never)]
    fn poll(self: Pin<&mut Self>, cx: &mut Context<'_>) -> Poll<Self::Output> {
        self.get_mut().inner.0.as_mut().poll(cx)
    }
}
