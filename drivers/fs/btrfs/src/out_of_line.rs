// SPDX-License-Identifier: GPL-2.0-or-later
// SPDX-FileCopyrightText: NARF contributors
// Linux kernel credits: see LICENSES.md.

//! Await a large sub-future in its own stack frame.
//!
//! An `async fn` that awaits another inlines the callee's poll into its
//! own, so a mount step's poll frame holds every nested step's locals at
//! once: `registry::mount` reached 13,544 bytes that way, over the 8 KiB
//! kernel stack-frame budget (`build/frame-budget.txt`). `Box::pin(step)`
//! moves the step's state to the heap but neither stops LLVM inlining its
//! poll (`Pin<Box<F>>::poll` is a direct call) nor keeps the future off the
//! caller's frame: the future is built on the caller's stack (at its full
//! size) and then moved into the box. [`boxed!`] builds it in a function of
//! its own, called and returned from before the caller awaits, straight
//! into the allocation, and polls it through a function of its own, entered
//! only while the step runs. Same pattern as `drivers/gpu`'s
//! `out_of_line` module.
use alloc::boxed::Box;
use core::future::Future;
use core::pin::Pin;
use core::task::{Context, Poll};

/// `boxed!(future)`: the future built on the heap out of line and polled
/// out of line. The expression is evaluated in a closure: it may not use
/// `?` or `.await`.
macro_rules! boxed {
    ($fut:expr) => {
        $crate::out_of_line::OutOfLine::build(|| $fut)
    };
}
pub(crate) use boxed;

/// See [`boxed!`].
#[must_use = "futures do nothing unless awaited"]
pub(crate) struct OutOfLine<F>(Pin<Box<F>>);

impl<F> OutOfLine<F> {
    /// `make`'s future, built in this frame (not the caller's) into a fresh
    /// allocation.
    #[inline(never)]
    pub(crate) fn build(make: impl FnOnce() -> F) -> Self {
        let mut slot = Box::<F>::new_uninit();
        slot.write(make());
        // SAFETY: `slot` was initialised by the `write` just above.
        Self(Box::into_pin(unsafe { slot.assume_init() }))
    }
}

impl<F: Future> Future for OutOfLine<F> {
    type Output = F::Output;

    #[inline(never)]
    fn poll(mut self: Pin<&mut Self>, cx: &mut Context<'_>) -> Poll<F::Output> {
        self.0.as_mut().poll(cx)
    }
}
