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
pub(super) fn build<'a, F: Future + Send + 'a>(
    make: impl FnOnce() -> F,
) -> HeapFuture<'a, F::Output> {
    HeapFuture {
        inner: Box::pin(make()),
    }
}

pub(super) struct HeapFuture<'a, T> {
    inner: Pin<Box<dyn Future<Output = T> + Send + 'a>>,
}

impl<T> core::fmt::Debug for HeapFuture<'_, T> {
    fn fmt(&self, f: &mut core::fmt::Formatter<'_>) -> core::fmt::Result {
        f.debug_struct("HeapFuture").finish_non_exhaustive()
    }
}

impl<T> Future for HeapFuture<'_, T> {
    type Output = T;

    // Keep reconstruction/control polling separate under fat LTO too.
    // This indirection is used only outside packet/IRQ fast paths.
    #[inline(never)]
    fn poll(self: Pin<&mut Self>, cx: &mut Context<'_>) -> Poll<Self::Output> {
        self.get_mut().inner.as_mut().poll(cx)
    }
}
